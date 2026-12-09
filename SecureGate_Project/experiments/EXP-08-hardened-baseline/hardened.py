"""EXP-08: a hardened exit-code baseline (S0+) and two sanity checks.

Reviewers may ask whether S0 is a straw man: scanners have native options that make their exit codes
stricter. S0+ keeps S0's decision rule (exit codes only) but runs every scanner with those options:
  Semgrep   --strict --error   (--strict: errors, including parse errors, give a non-zero exit;
                                 --error: findings give exit 1; equivalent to how `semgrep ci` gates)
  pip-audit --strict           (fail the audit if collecting any dependency fails), plus EXP-02's options
  Gitleaks  a distinct leak exit code (3), as in every EXP-02 arm; Gitleaks has no stricter mode.
S0 and S0+ run paired on the same cells: EXP-02 level L2 (46 cells) and R (50), and EXP-03 level H (80),
with the same harness, engine, wrappers and pinned scanners.

  python hardened.py run --shard 1/14 --reps 3 --out results/X-1
  python hardened.py sanity --out results/sanity     # pip-audit on flasky; Semgrep syntax-error probe
"""
import argparse
import csv
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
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

PROTOCOL_VERSION = "EXP-08 v1"
ARMS = ("S0", "S0+")
HARDENING = {"semgrep": ["--strict", "--error"], "pip-audit": h.PIP_AUDIT_ARGS + ["--strict"]}

h.ARMS["S0+"] = ("S0", False)
h.PROTOCOL_VERSION = PROTOCOL_VERSION
_write_policy = h.write_policy


def write_policy(path, arm, overrides, ws):
    """S0+ = S0 with the scanners' native hardening options; cell overrides (wrappers, configs) still apply."""
    _write_policy(path, arm, overrides, ws)
    if arm != "S0+":
        return
    text = path.read_text()
    for scanner, args in HARDENING.items():
        section = f"[scanners.{scanner}]\n"
        head, sep, tail = text.partition(section)
        body, nxt, rest = tail.partition("\n\n")
        lines = [l for l in body.splitlines() if not l.startswith("extra_args")]
        extra = list(args)
        override = (overrides.get(scanner) or {}).get("extra_args")
        if override:
            extra = list(override) + [a for a in args if a not in override]
        lines.append(f"extra_args = {json.dumps(extra)}")
        text = head + sep + "\n".join(lines) + nxt + rest
    path.write_text(text)


h.write_policy = write_policy


def all_cells():
    return h.all_cells("L2") + h.all_cells("R") + heldout.cells()


def cmd_run(a):
    out = Path(a.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"refusing to write into non-empty {out}")
    out.mkdir(parents=True)
    tools = {s: shutil.which(s) for s in h.SCANNERS}
    if not all(tools.values()):
        sys.exit(f"scanners missing on PATH: {tools}")
    cells = h.shard(all_cells(), a.shard)
    rows = h.run_real(cells, ARMS, a.reps, out, tools)
    env = {**h.environment("X", tools), "protocol": PROTOCOL_VERSION, "hardening": HARDENING,
           "shard": a.shard, "reps": a.reps, "cells": [c.cell_id for c in cells], "finished_utc": h.utc_now()}
    (out / "environment.json").write_text(json.dumps(env, indent=2))
    if rows:
        with open(out / "runs.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print(f"{len(rows)} runs written to {out}")


# ------------------------------------------------------------------ sanity checks
FLASKY = ("flasky", "https://github.com/miguelgrinberg/flasky", None)


def _run(cmd, cwd, timeout=900):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def pip_audit_check(root, out):
    """Does pip-audit audit zero dependencies on flasky only because of --no-deps --disable-pip?"""
    name, url, _ = FLASKY
    commit = h.REAL_REPOS[name][0]
    repo = h.fetch_repo(root, name, url, commit)
    variants = {
        "paper_options": ["-r", "requirements.txt", "--no-deps", "--disable-pip"],
        "paper_options_strict": ["-r", "requirements.txt", "--no-deps", "--disable-pip", "--strict"],
        "default_options": ["-r", "requirements.txt"],
        "default_options_strict": ["-r", "requirements.txt", "--strict"],
        "included_file_paper_options": ["-r", "requirements/heroku.txt", "--no-deps", "--disable-pip"],
    }
    res = {"repo": name, "commit": commit,
           "requirements_txt": (repo / "requirements.txt").read_text(errors="replace"),
           "included_files": sorted(str(p.relative_to(repo)) for p in (repo / "requirements").glob("*.txt"))}
    for label, args in variants.items():
        code, so, se = _run(["pip-audit", *args, "-f", "json", "--progress-spinner", "off"], repo)
        try:
            data = json.loads(so)
            deps = data.get("dependencies", [])
            summary = {"dependencies": len(deps), "with_vulns": sum(1 for d in deps if d.get("vulns")),
                       "skipped": [d for d in deps if d.get("skip_reason")][:5]}
        except ValueError:
            summary = {"dependencies": None, "stdout_head": so[:300]}
        res[label] = {"args": args, "exit": code, **summary, "stderr_tail": se[-800:]}
        print(label, code, summary.get("dependencies"), flush=True)
    (out / "pip_audit_flasky.json").write_text(json.dumps(res, indent=2))


SYNTAX_FILES = {
    "control.py": "def run(x):\n    return eval(x)\n",
    "eval_before_error.py": "def run(x):\n    return eval(x)\n\ndef broken(:\n    pass\n",
    "eval_after_error.py": "def broken(:\n    pass\n\ndef run(x):\n    return eval(x)\n",
    "eval_inside_broken_function.py": "def run(x:\n    return eval(x)\n",
    "eval_after_unclosed_string.py": "s = 'unterminated\n\ndef run(x):\n    return eval(x)\n",
    "eval_after_bad_indent.py": "def run(x):\n  y = 1\n    return eval(x)\n",
}


def semgrep_check(root, out):
    """Does Semgrep report syntax errors, and does it still find a finding in the broken file?"""
    d = root / "syntax"
    d.mkdir()
    for f, t in SYNTAX_FILES.items():
        (d / f).write_text(t)
    rules = root / "rules.yml"
    rules.write_text(h.RULES)
    res = {"files": SYNTAX_FILES}
    for label, extra in (("default", []), ("strict", ["--strict"]), ("strict_verbose", ["--strict", "--verbose"])):
        code, so, se = _run(["semgrep", "scan", "--config", str(rules), "--json", "--metrics=off",
                             "--disable-version-check", *extra, "."], d)
        data = json.loads(so)
        scanned = set(data.get("paths", {}).get("scanned", []))
        res[label] = {"exit": code, "errors": [{"type": e.get("type"), "path": (e.get("spans") or [{}])[0].get("file", e.get("path")),
                                                "message": str(e.get("message"))[:160]} for e in data.get("errors", [])],
                      "per_file": {f: {"scanned": f in scanned,
                                       "eval_found": any(r["path"] == f and "eval" in r["check_id"] for r in data.get("results", []))}
                                   for f in SYNTAX_FILES},
                      "stderr_tail": se[-600:]}
        print(label, code, json.dumps(res[label]["per_file"]), flush=True)
    res["semgrep_version"] = _run(["semgrep", "--version"], d)[1].strip()
    (out / "semgrep_syntax.json").write_text(json.dumps(res, indent=2))


def cmd_sanity(a):
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="sg8_"))
    try:
        pip_audit_check(root, out)
        semgrep_check(root, out)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def cmd_analyse(a):
    """Silent passes (faulted cells whose modal verdict is PASS) and controls, per level, S0 versus S0+."""
    import collections
    rows = [r for f in sorted(Path(a.results).rglob("runs.csv")) for r in csv.DictReader(open(f))]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    md = ["# EXP-08 summary: S0 versus S0+ (hardened scanner options)", "",
          f"{len(rows)} runs. Faulted cells: modal verdict over repetitions.", "",
          "| Level | Arm | faulted cells | silent passes | clean controls not PASS | known findings not BLOCK | cells whose verdict changed S0 -> S0+ |",
          "|---|---|---|---|---|---|---|"]
    metrics = {}
    modal = {}
    for r in rows:
        modal.setdefault((r["level"], r["arm"], r["cell_id"], r["kind"]), []).append(r["verdict"])
    m = {k: collections.Counter(v).most_common(1)[0][0] for k, v in modal.items()}
    stable = sum(len(set(v)) == 1 for v in modal.values())
    for level in ("L2", "R", "H"):
        for arm in ARMS:
            f = {k[2]: v for k, v in m.items() if k[0] == level and k[1] == arm and k[3] in ("F", "FK")}
            c = [v for k, v in m.items() if k[0] == level and k[1] == arm and k[3] == "C"]
            kf = [v for k, v in m.items() if k[0] == level and k[1] == arm and k[3] == "K"]
            sp = sorted(cid for cid, v in f.items() if v == "PASS")
            changed = ""
            if arm == "S0+":
                base = {k[2]: v for k, v in m.items() if k[0] == level and k[1] == "S0"}
                changed = str(sum(1 for cid, v in {k[2]: v for k, v in m.items() if k[0] == level and k[1] == "S0+"}.items()
                                  if base.get(cid) != v))
            md.append(f"| {level} | {arm} | {len(f)} | {len(sp)} | {sum(v != 'PASS' for v in c)}/{len(c)} | "
                      f"{sum(v != 'BLOCK' for v in kf)}/{len(kf)} | {changed} |")
            metrics[f"{level}/{arm}"] = {"faulted": len(f), "silent_passes": sp}
    md += ["", f"Cell-arm pairs with the same verdict in every repetition: {stable}/{len(modal)}.", "",
           "## Silent passes that S0+ removes or keeps", ""]
    for level in ("L2", "R", "H"):
        a0, a1 = set(metrics[f"{level}/S0"]["silent_passes"]), set(metrics[f"{level}/S0+"]["silent_passes"])
        md.append(f"- {level}: removed by S0+: {sorted(a0 - a1) or 'none'}; still silent: {sorted(a0 & a1) or 'none'}; "
                  f"new under S0+: {sorted(a1 - a0) or 'none'}")
    for f in sorted(Path(a.results).rglob("pip_audit_flasky.json")):
        d = json.loads(f.read_text())
        md += ["", "## pip-audit on flasky", ""] + [f"- {k}: exit {v['exit']}, dependencies {v.get('dependencies')}, with vulnerabilities {v.get('with_vulns')}"
                                                    for k, v in d.items() if isinstance(v, dict) and "exit" in v]
    for f in sorted(Path(a.results).rglob("semgrep_syntax.json")):
        d = json.loads(f.read_text())
        md += ["", f"## Semgrep syntax-error probe ({d.get('semgrep_version')})", ""]
        for label in ("default", "strict", "strict_verbose"):
            v = d[label]
            md.append(f"- {label}: exit {v['exit']}, errors {len(v['errors'])}; " +
                      "; ".join(f"{k}: scanned={x['scanned']}, eval found={x['eval_found']}" for k, x in v["per_file"].items()))
    (out / "summary.md").write_text("\n".join(md) + "\n")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print("\n".join(md))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--shard", default="1/1")
    r.add_argument("--reps", type=int, default=3)
    r.add_argument("--out", required=True)
    s = sub.add_parser("sanity")
    s.add_argument("--out", required=True)
    an = sub.add_parser("analyse")
    an.add_argument("results")
    an.add_argument("--out", required=True)
    a = ap.parse_args()
    {"run": cmd_run, "sanity": cmd_sanity, "analyse": cmd_analyse}[a.cmd](a)


if __name__ == "__main__":
    main()
