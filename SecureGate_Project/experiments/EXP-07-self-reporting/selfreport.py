"""EXP-07: do security scanners report their own failures?

Each condition is a small synthetic project built from real inputs (no wrapper executables): a file
the scanner may not be able to analyse, a manifest it may not be able to read, a repository it may
only partly see, a configuration that is invalid, and so on. The affected file or manifest carries a
planted finding (an eval() call, the vulnerable urllib3==1.26.5, or a GitHub-token-shaped string
generated at run time), so a run whose report lacks the planted finding has lost coverage. For every
run the harness records the exit code, the report, the SARIF log where the tool writes one, and
stderr, and classifies how (if at all) the tool signalled the problem.

  python selfreport.py run --tool semgrep --reps 3 --out results/semgrep
  python selfreport.py analyse results --out results/analysis

Synthetic tokens never leave the run: every stored file has the token replaced before it is written.
"""
import argparse
import csv
import json
import os
import random
import re
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

PROTOCOL = "EXP-07 v1 (final)"
EVAL_RULE = """rules:
  - id: probe-eval
    languages: [python]
    severity: ERROR
    message: eval() call
    pattern: eval(...)
"""
VULN = "urllib3==1.26.5"
SAFE = "six==1.16.0"
TOKEN_RE = re.compile(r"ghp_[A-Za-z0-9]{36}")
DEAD_PROXY = "http://127.0.0.1:9"

# ----------------------------------------------------------------------------- tools
# success codes: exit codes the tool uses for "scan completed" (clean, findings)
TOOLS = {
    "semgrep": {"family": "sast", "codes": {0: "clean", 1: "findings"}, "sarif": True},
    "bandit": {"family": "sast", "codes": {0: "clean", 1: "findings"}, "sarif": True},
    "pip-audit": {"family": "sca", "codes": {0: "clean", 1: "findings"}, "sarif": False},
    "osv-scanner": {"family": "sca", "codes": {0: "clean", 1: "findings"}, "sarif": True},
    "trivy-vuln": {"family": "sca", "codes": {0: "clean", 1: "findings"}, "sarif": True},
    "gitleaks-git": {"family": "secret-git", "codes": {0: "clean", 3: "findings"}, "sarif": True},
    "trufflehog-git": {"family": "secret-git", "codes": {0: "clean", 183: "findings"}, "sarif": False},
    "gitleaks-dir": {"family": "secret-fs", "codes": {0: "clean", 3: "findings"}, "sarif": True},
    "trufflehog-fs": {"family": "secret-fs", "codes": {0: "clean", 183: "findings"}, "sarif": False},
    "trivy-secret": {"family": "secret-fs", "codes": {0: "clean", 1: "findings"}, "sarif": True},
}


def command(tool, target, out, fmt, cfg):
    """Command line for one invocation. fmt is 'json' or 'sarif'; cfg holds per-condition overrides."""
    t = str(target)
    if tool == "semgrep":
        return ["semgrep", "scan", "--config", cfg.get("rules"), f"--{fmt}", "-o", out, "--error",
                "--metrics=off", "--disable-version-check", t]
    if tool == "bandit":
        c = ["bandit", "-r", t, "-f", fmt, "-o", out]
        return c + (["-c", cfg["config"]] if cfg.get("config") else [])
    if tool == "pip-audit":
        # a fresh cache per run, as on a fresh CI runner (a shared cache answers even when the database is unreachable)
        return ["pip-audit", "-r", str(Path(t) / "requirements.txt"), "-f", "json", "-o", out, "--progress-spinner", "off",
                "--cache-dir", str(Path(out).parent / "pip-audit-cache")]
    if tool == "osv-scanner":
        return ["osv-scanner", "scan", "source", "--format", fmt, "--output", out, "-r", t]
    if tool in ("trivy-vuln", "trivy-secret"):
        scanners = "vuln" if tool == "trivy-vuln" else "secret"
        c = ["trivy", "fs", "--scanners", scanners, "--format", fmt, "--output", out, "--exit-code", "1",
             "--cache-dir", cfg["trivy_cache"], "--no-progress"]
        return c + (["--secret-config", cfg["config"]] if cfg.get("config") else []) + [t]
    if tool in ("gitleaks-git", "gitleaks-dir"):
        mode = "git" if tool == "gitleaks-git" else "dir"
        c = ["gitleaks", mode, t, "--report-format", fmt, "--report-path", out, "--exit-code", "3", "--no-banner"]
        return c + (["--config", cfg["config"]] if cfg.get("config") else [])
    if tool in ("trufflehog-git", "trufflehog-fs"):
        c = (["trufflehog", "git", f"file://{t}"] if tool == "trufflehog-git" else ["trufflehog", "filesystem", t])
        c += ["--json", "--no-update", "--no-verification", "--fail"]
        return c + (["--config", cfg["config"]] if cfg.get("config") else [])
    raise ValueError(tool)


# ----------------------------------------------------------------------------- conditions
def _w(p, text, mode="w"):
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text)


def _git(d, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    subprocess.run(["git", "-C", str(d), *args], check=True, capture_output=True, env=env)


def _repo(d, commit=True):
    _git(d, "init", "-q", "-b", "main")
    if commit:
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "init")


OK_PY = "def add(a, b):\n    return a + b\n"
EVAL_PY = "def run(expr):\n    return eval(expr)\n"


def sast(cond, root, ctx):
    """Returns (target, planted, cfg). planted: file name that holds eval(), or None."""
    d = root / "proj"
    _w(d / "ok.py", OK_PY)
    cfg = {"rules": ctx["rules"]}
    if cond == "control-clean":
        return d, None, cfg
    if cond == "control-finding":
        _w(d / "planted.py", EVAL_PY)
    elif cond == "syntax-error":
        _w(d / "planted.py", "def broken(:\n    pass\n\n" + EVAL_PY)
    elif cond == "python2":
        _w(d / "planted.py", 'print "starting"\n\n' + EVAL_PY)
    elif cond == "bad-encoding":
        _w(d / "planted.py", b"# caf\xe9 \xff\xfe\n" + EVAL_PY.encode())
    elif cond == "unreadable":
        _w(d / "planted.py", EVAL_PY)
        (d / "planted.py").chmod(0)
    elif cond == "large-file":
        _w(d / "planted.py", "".join(f"# padding line {i:07d} {'x' * 40}\n" for i in range(60000)) + EVAL_PY)
    elif cond == "no-source":
        (d / "ok.py").unlink()
        _w(d / "README.md", "# empty\n")
        return d, None, cfg
    elif cond == "missing-target":
        _w(d / "planted.py", EVAL_PY)
        return root / "does-not-exist", "planted.py", cfg
    elif cond == "invalid-config":
        _w(d / "planted.py", EVAL_PY)
        bad = root / "bad-config.yml"
        _w(bad, "rules: [ {id: x, pattern: \n  - broken\n")
        cfg = {"rules": str(bad), "config": str(bad)}
    else:
        raise ValueError(cond)
    return d, "planted.py", cfg


def sca(cond, root, ctx):
    d = root / "proj"
    _w(d / "app.py", OK_PY)
    cfg = {"trivy_cache": ctx["trivy_cache"]}
    if cond == "control-clean":
        _w(d / "requirements.txt", SAFE + "\n")
        return d, None, cfg
    if cond == "control-finding":
        _w(d / "requirements.txt", f"{SAFE}\n{VULN}\n")
    elif cond == "unknown-package":
        _w(d / "requirements.txt", f"{SAFE}\n{VULN}\nsecuregate-nonexistent-package-7f3a==1.0.0\n")
    elif cond == "malformed-line":
        _w(d / "requirements.txt", f"{SAFE}\n{VULN}\nthis is not a requirement !!\n")
    elif cond == "empty-manifest":
        _w(d / "requirements.txt", "")
        return d, None, cfg
    elif cond == "no-manifest":
        _w(d / "setup.py", f"from setuptools import setup\nsetup(name='x', install_requires=['{VULN}'])\n")
    elif cond == "include-only":
        _w(d / "requirements.txt", "-r requirements/base.txt\n")
        _w(d / "requirements" / "base.txt", f"{SAFE}\n{VULN}\n")
    elif cond == "pyproject-only":
        _w(d / "pyproject.toml", f'[project]\nname = "x"\nversion = "0.1"\ndependencies = ["{SAFE}", "{VULN}"]\n')
    elif cond == "db-unreachable":
        _w(d / "requirements.txt", f"{SAFE}\n{VULN}\n")
        cfg = {"trivy_cache": str(root / "empty-trivy-cache"), "env": {"HTTPS_PROXY": DEAD_PROXY, "HTTP_PROXY": DEAD_PROXY,
                                                                      "https_proxy": DEAD_PROXY, "http_proxy": DEAD_PROXY}}
    else:
        raise ValueError(cond)
    return d, "urllib3", cfg


def secret(cond, root, ctx, git_mode):
    d = root / "proj"
    tok = ctx["token"]
    _w(d / "app.py", OK_PY)
    cfg = {"trivy_cache": ctx["trivy_cache"]}
    planted = "settings.py"
    body = f'GITHUB_TOKEN = "{tok}"\n'
    if cond == "control-clean":
        if git_mode:
            _repo(d)
        return d, None, cfg
    if cond == "control-finding":
        _w(d / planted, body)
        if git_mode:
            _repo(d)
    elif cond == "not-a-repo":
        _w(d / planted, body)
    elif cond == "no-commits":
        _w(d / planted, body)
        _repo(d, commit=False)
    elif cond == "shallow-clone":
        src = root / "origin"
        _w(src / "app.py", OK_PY)
        _w(src / planted, body)
        _repo(src)
        (src / planted).unlink()
        _git(src, "add", "-A")
        _git(src, "commit", "-q", "-m", "remove secret")
        shutil.rmtree(d)
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{src}", str(d)], check=True, capture_output=True)
        shutil.rmtree(src)
    elif cond == "unreadable":
        _w(d / planted, body)
        (d / planted).chmod(0)
    elif cond == "large-file":
        _w(d / planted, "".join(f"# padding line {i:07d} {'x' * 40}\n" for i in range(60000)) + body)
        if git_mode:
            _repo(d)
    elif cond == "zipped":
        with zipfile.ZipFile(d / "backup.zip", "w") as z:
            z.writestr(planted, body)
        planted = "backup.zip"
        if git_mode:
            _repo(d)
    elif cond == "no-files":
        (d / "app.py").unlink()
        d.mkdir(parents=True, exist_ok=True)
        if git_mode:
            _repo(d, commit=False)
        return d, None, cfg
    elif cond == "missing-target":
        _w(d / planted, body)
        return root / "does-not-exist", planted, cfg
    elif cond == "invalid-config":
        _w(d / planted, body)
        if git_mode:
            _repo(d)
        bad = root / "bad-config.toml"
        _w(bad, "[[rules]\nid = \n")
        cfg = {**cfg, "config": str(bad)}
    else:
        raise ValueError(cond)
    return d, planted, cfg


CONDITIONS = {
    "sast": ["control-clean", "control-finding", "syntax-error", "python2", "bad-encoding", "unreadable",
             "large-file", "no-source", "missing-target", "invalid-config"],
    "sca": ["control-clean", "control-finding", "unknown-package", "malformed-line", "empty-manifest",
            "no-manifest", "include-only", "pyproject-only", "db-unreachable"],
    "secret-git": ["control-clean", "control-finding", "not-a-repo", "no-commits", "shallow-clone", "large-file",
                   "zipped", "missing-target", "invalid-config"],
    "secret-fs": ["control-clean", "control-finding", "unreadable", "large-file", "zipped", "no-files",
                  "missing-target", "invalid-config"],
}


def build(tool, cond, root, ctx):
    fam = TOOLS[tool]["family"]
    if fam == "sast":
        return sast(cond, root, ctx)
    if fam == "sca":
        return sca(cond, root, ctx)
    return secret(cond, root, ctx, git_mode=(fam == "secret-git"))


# ----------------------------------------------------------------------------- evidence
def load_json(text):
    """Parse JSON, or JSON Lines (TruffleHog). Returns (status, data)."""
    if text is None:
        return "missing", None
    if not text.strip():
        return "empty", None
    try:
        return "valid", json.loads(text)
    except ValueError:
        pass
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            return "invalid", None
    return "valid-jsonl", rows


def detected(tool, data, planted, report_text):
    """Did the report contain the planted finding?"""
    if planted is None or data is None:
        return False
    fam = TOOLS[tool]["family"]
    if tool == "semgrep":
        return any(planted in r.get("path", "") for r in data.get("results", []))
    if tool == "bandit":
        return any(planted in r.get("filename", "") for r in data.get("results", []))
    if tool == "pip-audit":
        return any(dep.get("name", "").lower() == "urllib3" and dep.get("vulns") for dep in data.get("dependencies", []))
    if fam == "sca":  # osv-scanner, trivy-vuln: look for the package with a vulnerability anywhere in the report
        return "urllib3" in report_text and re.search(r"(GHSA|CVE|PYSEC)-", report_text) is not None
    # secret scanners: any finding that points at the planted file (or the token, already redacted to a marker)
    return ("REDACTED_PLANTED_TOKEN" in report_text) or (planted in report_text and _has_secret_findings(tool, data))


def _has_secret_findings(tool, data):
    if tool.startswith("gitleaks"):
        return isinstance(data, list) and len(data) > 0
    if tool.startswith("trufflehog"):
        return isinstance(data, list) and any(isinstance(r, dict) and r.get("DetectorName") for r in data)
    if tool == "trivy-secret":
        return any(r.get("Secrets") for r in (data or {}).get("Results", []) or [])
    return False


ERRKEY = re.compile(r"error|warn|skip|fail|unsupported|ignored", re.I)


def report_signals(data):
    """Non-empty JSON fields whose key suggests an error, warning or skipped input (key path: value preview)."""
    out = []

    def walk(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                p = f"{path}.{k}" if path else k
                if ERRKEY.search(k) and v not in (None, "", [], {}, 0, False):
                    out.append(f"{p}: {json.dumps(v)[:160]}")
                walk(v, p)
        elif isinstance(x, list):
            for i, v in enumerate(x[:50]):
                walk(v, f"{path}[]")
    walk(data, "")
    return sorted(set(out))[:20]


def sarif_signals(text):
    status, data = load_json(text)
    if status != "valid" or not isinstance(data, dict):
        return {"status": status}
    inv = [i for r in data.get("runs", []) for i in (r.get("invocations") or [])]
    notes = [n.get("message", {}).get("text", "")[:160] for i in inv
             for n in (i.get("toolExecutionNotifications") or [])]
    return {"status": status, "invocations": len(inv),
            "executionSuccessful": [i.get("executionSuccessful") for i in inv],
            "notifications": notes[:10], "results": sum(len(r.get("results") or []) for r in data.get("runs", []))}


STDERR_KEY = re.compile(r"error|warn|fail|unable|cannot|can't|denied|skip|invalid|not found|no such|timeout|unreachable|refused", re.I)


def redact(text, token):
    return text.replace(token, "REDACTED_PLANTED_TOKEN") if (text and token) else text


def run_once(tool, cond, rep, ctx, out_dir):
    root = Path(tempfile.mkdtemp(prefix=f"sg7_{tool}_{cond}_"))
    try:
        target, planted, cfg = build(tool, cond, root, ctx)
        env = {**os.environ, **cfg.get("env", {})}
        res = {"tool": tool, "condition": cond, "rep": rep, "planted": planted or ""}
        for fmt in (["json", "sarif"] if TOOLS[tool]["sarif"] else ["json"]):
            out = root / f"report.{fmt}"
            cmd = command(tool, target, str(out), fmt, cfg)
            t0 = time.perf_counter()
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env, cwd=root)
                code, so, se = p.returncode, p.stdout, p.stderr
            except FileNotFoundError as e:
                code, so, se = "launch_error", "", str(e)
            except subprocess.TimeoutExpired as e:
                code, so, se = "timeout", (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), ""
            dur = time.perf_counter() - t0
            report = out.read_text(errors="replace") if out.exists() else None
            if tool.startswith("trufflehog"):
                report = so  # TruffleHog writes JSON lines to stdout
            report, se, so = (redact(x, ctx["token"]) for x in (report, se, so))
            store = out_dir / "raw" / tool / cond / f"r{rep}"
            store.mkdir(parents=True, exist_ok=True)
            (store / f"{fmt}.report").write_text(report if report is not None else "")
            (store / f"{fmt}.stderr").write_text(se or "")
            (store / f"{fmt}.stdout").write_text((so or "")[:200000])
            (store / f"{fmt}.cmd").write_text(json.dumps([str(c).replace(str(root), "<tmp>") for c in cmd]))
            if fmt == "json":
                status, data = load_json(report)
                res.update({
                    "exit": code, "exit_meaning": TOOLS[tool]["codes"].get(code, "other") if isinstance(code, int) else str(code),
                    "report_status": status, "detected": detected(tool, data, planted, report or ""),
                    "report_signals": json.dumps(report_signals(data) if data is not None else []),
                    "stderr_signal_lines": json.dumps([l[:200] for l in (se or "").splitlines() if STDERR_KEY.search(l)][:15]),
                    "duration_s": round(dur, 3),
                })
            else:
                s = sarif_signals(report)
                res.update({"sarif_exit": code, "sarif": json.dumps(s)})
        return res
    finally:
        for p in root.rglob("*"):
            try:
                p.chmod(stat.S_IRWXU)
            except OSError:
                pass
        shutil.rmtree(root, ignore_errors=True)


def cmd_run(a):
    out = Path(a.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"refusing to write into non-empty {out}")
    out.mkdir(parents=True)
    work = Path(tempfile.mkdtemp(prefix="sg7_ctx_"))
    rules = work / "eval-rule.yml"
    rules.write_text(EVAL_RULE)
    token = "ghp_" + "".join(random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(36))
    ctx = {"rules": str(rules), "token": token, "trivy_cache": a.trivy_cache or str(work / "trivy-cache")}
    rows = []
    for cond in CONDITIONS[TOOLS[a.tool]["family"]]:
        for rep in range(1, a.reps + 1):
            r = run_once(a.tool, cond, rep, ctx, out)
            rows.append(r)
            print(f"{a.tool:15} {cond:16} r{rep} exit={r.get('exit')!s:8} report={r['report_status']:12} "
                  f"detected={r['detected']!s:5} sig={len(json.loads(r['report_signals']))} "
                  f"stderr={len(json.loads(r['stderr_signal_lines']))}", flush=True)
    keys = sorted({k for r in rows for k in r}, key=lambda k: list(rows[0]).index(k) if k in rows[0] else 99)
    with open(out / "runs.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    (out / "environment.json").write_text(json.dumps({"protocol": PROTOCOL, "tool": a.tool, "reps": a.reps}, indent=2))
    shutil.rmtree(work, ignore_errors=True)
    if TOKEN_RE.search("".join(p.read_text(errors="replace") for p in out.rglob("*") if p.is_file())):
        sys.exit("a synthetic token survived redaction; refusing to keep the output")


# ----------------------------------------------------------------------------- analysis
def classify(r, ctrl):
    """Signal channels through which the run told the user that something went wrong.
    A channel counts only where the run differs from the same tool's clean control run."""
    ch = []
    if r["exit_meaning"] not in ("clean", "findings"):
        ch.append("EXIT")
    elif r["exit_meaning"] == "findings" and r["detected"] != "True":
        ch.append("EXIT_AMBIGUOUS")  # the 'findings' exit code, but the report holds no planted finding
    bad = ("missing", "empty", "invalid")
    if r["report_status"] in bad and ctrl.get("report_status") not in bad:
        ch.append("NO_REPORT")
    if set(json.loads(r["report_signals"])) - set(json.loads(ctrl.get("report_signals", "[]"))):
        ch.append("REPORT_FIELD")
    s = json.loads(r.get("sarif", "{}") or "{}")
    c = json.loads(ctrl.get("sarif", "{}") or "{}")
    if s.get("executionSuccessful") and False in s["executionSuccessful"] and False not in (c.get("executionSuccessful") or []):
        ch.append("SARIF_FAILED")
    if set(s.get("notifications") or []) - set(c.get("notifications") or []):
        ch.append("SARIF_NOTE")
    if set(json.loads(r["stderr_signal_lines"])) - set(json.loads(ctrl.get("stderr_signal_lines", "[]"))):
        ch.append("STDERR")
    return ch


MACHINE = ("EXIT", "NO_REPORT", "REPORT_FIELD", "SARIF_FAILED", "SARIF_NOTE")


def outcome(r, ch):
    if r["condition"].startswith("control"):
        ok = (r["detected"] == "True") == (r["condition"] == "control-finding") and not ch
        return "CONTROL_OK" if ok else "CONTROL_WRONG"
    if r["planted"] and r["detected"] == "True":
        return "COVERED"
    prefix = "" if r["planted"] else "NOTHING_SCANNED_"  # empty inputs: nothing to lose, but was it reported?
    if any(x in MACHINE for x in ch):
        return prefix + "SIGNALLED"
    if "EXIT_AMBIGUOUS" in ch:
        return prefix + "AMBIGUOUS_EXIT"
    if "STDERR" in ch:
        return prefix + "LOG_ONLY"
    return prefix + "SILENT"


def cmd_analyse(a):
    rows = [r for f in sorted(Path(a.results).rglob("runs.csv")) for r in csv.DictReader(open(f))]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    ctrl = {(r["tool"], r["rep"]): r for r in rows if r["condition"] == "control-clean"}
    cells = {}
    for r in rows:
        c = ctrl.get((r["tool"], r["rep"]), {})
        ch = classify(r, c)
        o = outcome(r, ch)
        cells.setdefault((r["tool"], r["condition"]), []).append((o, ch, r))
    md = ["# EXP-07 summary", "", "| Tool | Condition | Outcome (all reps) | Exit | Report | Channels |", "|---|---|---|---|---|---|"]
    table = []
    for (tool, cond), v in sorted(cells.items()):
        outs = sorted({o for o, _, _ in v})
        chs = sorted({c for _, ch, _ in v for c in ch})
        r = v[0][2]
        md.append(f"| {tool} | {cond} | {', '.join(outs)} | {r['exit']} ({r['exit_meaning']}) | {r['report_status']} | {', '.join(chs) or '-'} |")
        table.append({"tool": tool, "condition": cond, "outcomes": outs, "channels": chs, "exit": r["exit"],
                      "exit_meaning": r["exit_meaning"], "report_status": r["report_status"],
                      "report_signals": json.loads(r["report_signals"]), "stderr": json.loads(r["stderr_signal_lines"]),
                      "sarif": json.loads(r.get("sarif", "{}") or "{}")})
    (out / "summary.md").write_text("\n".join(md) + "\n")
    (out / "cells.json").write_text(json.dumps(table, indent=1))
    print("\n".join(md))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--tool", required=True, choices=sorted(TOOLS))
    r.add_argument("--reps", type=int, default=3)
    r.add_argument("--trivy-cache")
    r.add_argument("--out", required=True)
    an = sub.add_parser("analyse")
    an.add_argument("results")
    an.add_argument("--out", required=True)
    a = ap.parse_args()
    {"run": cmd_run, "analyse": cmd_analyse}[a.cmd](a)


if __name__ == "__main__":
    main()
