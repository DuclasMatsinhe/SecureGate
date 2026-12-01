"""EXP-05: SecureGate with a realistic rule pack on the thirteen real projects (no injected faults).

EXP-02 (level R) and EXP-03 (level H) ran Semgrep with two synthetic probe rules. Here Semgrep runs
the public `p/python` pack instead, downloaded once per workflow run and pinned by SHA-256, together
with the same pinned pip-audit and Gitleaks. Nothing is injected. The question is what each
strategy decides on unmodified real projects, and in particular how often S1-S3P return INCOMPLETE
(a candidate false alarm) and why.

Each repetition scans a project ONCE with the real binaries (live run under arm S3P). The recorded
outputs (exit code, stdout, stderr, Gitleaks report) are then replayed through the same engine
under every arm, so all arms judge identical evidence. The replayed S3P verdict must equal the live
one; the row records whether it does. Recordings are kept: EXP-06 mutates them.

  python realistic.py run --rules p_python.yml --shard 1/13 --reps 3 --out results/X-1
  python realistic.py probe --rules p_python.yml --out results/probe     # Python 2 parse probe
"""
import argparse
import csv
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPS = HERE.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load("exp02_harness", EXPS / "EXP-02" / "harness.py")
heldout = _load("exp03_heldout", EXPS / "EXP-03" / "heldout.py")

from security_engine.execution import CommandRunner  # noqa: E402
from security_engine.gate import SecureGate  # noqa: E402
from security_engine.policy import policy_from_dict  # noqa: E402

PROTOCOL_VERSION = "EXP-05 v1"
LEVEL = "X"
REPOS = {**{k: ("R", *v) for k, v in h.REAL_REPOS.items()}, **{k: ("H", *v) for k, v in heldout.HELDOUT_REPOS.items()}}
ARMS = h.LEVEL_ARMS["R"]  # S0 S1 S2 S3 S3P
LIVE_ARM = "S3P"


def policy(arm, rules, semgrep_only=False):
    strategy, parse_check = h.ARMS[arm]
    raw = {
        "version": PROTOCOL_VERSION, "strategy": strategy, "on_incomplete": "block",
        "scanners": {
            "semgrep": {"config": str(rules), "timeout": 900, "parse_check": parse_check},
            "pip-audit": {"timeout": 300, "extra_args": h.PIP_AUDIT_ARGS},
            "gitleaks": {"leak_exit_code": h.LEAK_CODE, "timeout": 300},
        },
    }
    if semgrep_only:  # the Python 2 probe judges Semgrep alone
        raw["required_scanners"] = ["semgrep"]
        raw["scanners"]["pip-audit"] = {"enabled": False}
        raw["scanners"]["gitleaks"] = {"enabled": False}
    return policy_from_dict(raw)


class RecordingRunner(CommandRunner):
    """Runs the real command and keeps what the scanner produced, for replay and for EXP-06."""

    def __init__(self):
        super().__init__()
        self.recorded = {}

    def run(self, command, timeout, cwd=None):
        rec = super().run(command, timeout, cwd=cwd)
        argv = [str(c) for c in command]
        tool = next((t for t in h.SCANNERS if t in Path(argv[0]).name), None)
        if tool and not ("--version" in argv or argv[1:2] == ["version"]):
            b = {"exit": rec.exit_code, "stdout": rec.stdout, "stderr": rec.stderr}
            if rec.launch_error:
                b = {"launch_error": rec.launch_error}
            if tool == "gitleaks" and "--report-path" in argv:
                p = Path(argv[argv.index("--report-path") + 1])
                b["report"] = p.read_text(encoding="utf-8", errors="replace") if p.exists() else None
            self.recorded[tool] = b
        return rec


def summarise(manifest):
    out = {}
    for s in manifest["scanners"]:
        out[s["scanner"]] = {"category": s["category"] or "VALID", "findings": s["findings_count"],
                             "coverage": s["coverage"], "problems": [p["message"][:300] for p in s["problems"]]}
    return out


def run(args):
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"refusing to write into non-empty {out}: results are never overwritten")
    out.mkdir(parents=True, exist_ok=True)
    rules = Path(args.rules).resolve()
    selected = heldout.shard_repos(REPOS, args.shard)
    rows, root = [], Path(tempfile.mkdtemp(prefix="sg_exp05_"))
    try:
        for name, (origin, commit, url) in selected.items():
            target = h.fetch_repo(root, name, url, commit)
            cell = h._cell(f"X-{name}", LEVEL, "B", realisation=f"{url} @ {commit[:7]}, p/python, no fault",
                           target={"repo": name, "url": url, "commit": commit})
            for rep in range(1, args.reps + 1):
                rec_runner = RecordingRunner()
                started = time.perf_counter()
                live = SecureGate(policy(LIVE_ARM, rules), runner=rec_runner).run(
                    target=str(target), out_dir=str(out / "runs" / name / f"r{rep}-live"))
                live_wall = time.perf_counter() - started
                rdir = out / "recordings" / f"{name}-r{rep}"
                rdir.mkdir(parents=True)
                for tool, b in rec_runner.recorded.items():
                    (rdir / f"{tool}.json").write_text(json.dumps(b))
                for arm in ARMS:
                    t0 = time.perf_counter()
                    res = SecureGate(policy(arm, rules), runner=h.ReplayRunner(rec_runner.recorded)).run(
                        target=str(target), out_dir=str(out / "runs" / name / f"r{rep}-{arm}"))
                    r = h.row(cell, arm, rep, res.manifest, res.verdict.exit_code, time.perf_counter() - t0)
                    r.update({"origin": origin, "repo": name,
                              "live_verdict": live.verdict.verdict if arm == LIVE_ARM else "",
                              "replay_matches_live": (res.verdict.verdict == live.verdict.verdict) if arm == LIVE_ARM else "",
                              "live_wall_s": round(live_wall, 3),
                              "scanners": json.dumps(summarise(res.manifest))})
                    rows.append(r)
                    print(f"{name:20} r{rep} {arm:3} -> {r['verdict']:10} {r['reason_codes'][:90]}", flush=True)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    env = {**h.environment(LEVEL, {s: shutil.which(s) for s in h.SCANNERS if shutil.which(s)}), "protocol": PROTOCOL_VERSION,
           "shard": args.shard, "reps": args.reps, "rules_file": rules.name,
           "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(), "finished_utc": h.utc_now()}
    (out / "environment.json").write_text(json.dumps(env, indent=2))
    if rows:
        with open(out / "runs.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print(f"{len(rows)} rows written to {out}")


# ---------------------------------------------------------------- Python 2 parse probe
PROBE_FILES = {
    "py3_eval.py": "def run(x):\n    return eval(x)\n",
    "py2_print_eval.py": 'print "starting"\n\ndef run(x):\n    return eval(x)\n',
    "py2_except_eval.py": "def run(x):\n    try:\n        return eval(x)\n    except Exception, e:\n        return None\n",
    "py2_exec_eval.py": 'exec "y = 1"\n\ndef run(x):\n    return eval(x)\n',
    "py2_backticks_eval.py": "def show(v):\n    return `v`\n\ndef run(x):\n    return eval(x)\n",
}


def probe(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="sg_py2_"))
    try:
        for f, text in PROBE_FILES.items():
            (work / f).write_text(text)
        probe_rules = work.parent / f"{work.name}-probe-rules.yml"
        probe_rules.write_text(h.RULES)
        report = {}
        for label, config in (("probe_rules", probe_rules), ("p_python", Path(args.rules).resolve())):
            p = subprocess.run(["semgrep", "--config", str(config), "--json", "--metrics=off", "--disable-version-check", "."],
                               cwd=work, capture_output=True, text=True, timeout=900)
            (out / f"semgrep_{label}.json").write_text(p.stdout)
            data = json.loads(p.stdout)
            scanned = set(data.get("paths", {}).get("scanned", []))
            per_file = {}
            for f in PROBE_FILES:
                per_file[f] = {
                    "in_paths_scanned": f in scanned,
                    "findings": sorted({r["check_id"].split(".")[-1] for r in data.get("results", []) if r["path"] == f}),
                    "errors": [{"type": e.get("type"), "level": e.get("level"), "message": str(e.get("message"))[:200]}
                               for e in data.get("errors", [])
                               if f in json.dumps(e)],
                    "skipped": [s for s in data.get("paths", {}).get("skipped", []) if s.get("path") == f],
                }
            report[label] = {"exit_code": p.returncode, "errors_total": len(data.get("errors", [])), "files": per_file}
            for arm in ("S3", "S3P"):
                res = SecureGate(policy(arm, config, semgrep_only=True)).run(target=str(work), out_dir=str(out / "gate" / f"{label}-{arm}"))
                report[label][f"gate_{arm}"] = {"verdict": res.verdict.verdict,
                                                "semgrep": summarise(res.manifest).get("semgrep")}
        version = subprocess.run(["semgrep", "--version"], capture_output=True, text=True).stdout.strip()
        report["semgrep_version"] = version
        (out / "py2_probe.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--rules", required=True)
    r.add_argument("--shard", default="1/1")
    r.add_argument("--reps", type=int, default=3)
    r.add_argument("--out", required=True)
    p = sub.add_parser("probe")
    p.add_argument("--rules", required=True)
    p.add_argument("--out", required=True)
    args = ap.parse_args()
    {"run": run, "probe": probe}[args.cmd](args)


if __name__ == "__main__":
    main()
