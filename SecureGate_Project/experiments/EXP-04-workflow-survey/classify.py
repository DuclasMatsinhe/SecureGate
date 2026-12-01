"""EXP-04 step 2: classify how each sampled workflow uses the scanner's result.

For each (workflow, tool) the classifier finds the steps that run the tool and assigns one category:
  NOT_RUN          no step in this file runs the tool directly: it is only mentioned, or it runs through a
                   script, Makefile, local action or reusable workflow that the file does not contain
  INVALID_YAML     the file is not valid YAML, so GitHub cannot run it
  IGNORED          no step that runs the tool can fail the job (continue-on-error, `|| true`, `--exit-code 0`, ...)
  EXIT_CODE_ONLY   a non-zero exit fails the job; the report is not uploaded or read by any step
  UPLOADED         as EXIT_CODE_ONLY, and the report is uploaded (SARIF to code scanning, or an artifact), not read
  REPORT_READ      a later step reads the report with a script (jq, grep, test -s, python, ...)
Secondary flags: FINDINGS_DO_NOT_FAIL (e.g. `semgrep scan` without --error), CHECKS_REPORT_EXISTS
(an explicit presence/emptiness/JSON test of the report), CHECKS_EXECUTION (SARIF executionSuccessful or errors).

  python classify.py SAMPLEDIR       # reads sample.json and files/, writes classified.json and summary.md
"""
import collections
import json
import re
import sys
from pathlib import Path

import yaml

TOOLS = {
    "semgrep": {"action": r"(returntocorp|semgrep)/semgrep-action", "cmd": r"\bsemgrep\b"},
    "gitleaks": {"action": r"gitleaks/gitleaks-action|zricethezav/gitleaks-action", "cmd": r"\bgitleaks\b"},
    "pip-audit": {"action": r"pypa/gh-action-pip-audit", "cmd": r"\bpip-audit\b|\bpip_audit\b"},
}
NOT_INVOCATION = re.compile(r"(pip3?|uv pip|pipx|poetry|brew|apt(-get)?|npm|go) (install|add)|--version|\bversion\b|releases/download|"
                            r"curl |wget |tar |chmod |which |command -v|echo |^\s*#|\.toml|\.yml|\.yaml|mkdir|ln -s|cp |mv ",
                            re.I)
IGNORE_PATTERNS = re.compile(r"\|\|\s*(true|:|exit 0|echo)\b|--exit-code[ =]0\b|--exit-zero|exit-code:\s*['\"]?0\b", re.I | re.M)
READ = re.compile(r"\bjq\b|\bgrep\b|test -[sfe]|\[\[? -[sfe] |python3? -c|python3? [\w/.-]+\.py|\bcat\b|wc -[lc]|"
                  r"fromJSON|github-script|node -e|yq\b", re.I)
EXISTS = re.compile(r"test -[sf]|\[\[? -[sf] |\[\[? ! -[sf] |jq (-e )?empty|jq -e|wc -c|json\.load", re.I)
OUTFILE = re.compile(r"(?:--output|--sarif-output|--json-output|--report-path|-o|--report|-r)[ =]\"?([\w./${}-]+\.(?:sarif|json|txt|xml|csv))|"
                     r">\s*\"?([\w./${}-]+\.(?:sarif|json|txt|xml|csv))", re.I)


def as_list(x):
    return x if isinstance(x, list) else []


def truthy(v):
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "${{ true }}"))


def classify(text, tool):
    spec = TOOLS[tool]
    try:
        wf = yaml.safe_load(text)
    except yaml.YAMLError:
        return {"category": "INVALID_YAML"}
    if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
        return {"category": "NOT_RUN", "why": "no jobs"}
    steps = []
    for jname, job in wf["jobs"].items():
        if not isinstance(job, dict):
            continue
        if isinstance(job.get("uses"), str) and re.search(spec["action"] + "|" + tool, job["uses"], re.I):
            steps.append({"job": jname, "kind": "reusable", "uses": job["uses"], "can_fail": not truthy(job.get("continue-on-error")),
                          "text": "", "outfiles": set(), "index": 0, "jobsteps": []})
            continue
        jsteps = [s for s in as_list(job.get("steps")) if isinstance(s, dict)]
        for i, st in enumerate(jsteps):
            uses, run = str(st.get("uses") or ""), str(st.get("run") or "")
            by_action = bool(re.search(spec["action"], uses, re.I))
            segs = [seg for l in run.splitlines() for seg in re.split(r"&&|;|\|\|", l)]
            # a report file name such as semgrep.json or gitleaks-report.sarif is not an invocation
            segs = [re.sub(r"[\w-]*(" + tool + r")[\w-]*\.(json|sarif|txt|xml|csv|log)", "", g, flags=re.I) for g in segs]
            # nor is the tool's name inside a quoted display string ("Semgrep JSON Report")
            segs = [re.sub(r"\"[^\"]*\b(Semgrep|Gitleaks|Pip-audit)\b[^\"]*\"", "", g) for g in segs]
            lines = [g for g in segs if re.search(spec["cmd"], g, re.I) and not NOT_INVOCATION.search(g)]
            # a command continued over several lines counts as one invocation
            if not (by_action or lines):
                continue
            inv = run if not by_action else json.dumps(st.get("with") or {})
            ignored = truthy(st.get("continue-on-error")) or truthy(job.get("continue-on-error")) or bool(IGNORE_PATTERNS.search(inv))
            outs = {a or b for a, b in OUTFILE.findall(inv)}
            with_ = st.get("with") or {}
            for k in ("sarif_file", "output", "report", "output-file"):
                if isinstance(with_, dict) and with_.get(k):
                    outs.add(str(with_[k]))
            findings_no_fail = tool == "semgrep" and bool(lines) and not re.search(r"semgrep ci|--error", run) and not by_action
            steps.append({"job": jname, "kind": "action" if by_action else "run", "uses": uses, "can_fail": not ignored,
                          "text": inv, "outfiles": outs, "index": i, "jobsteps": jsteps, "findings_no_fail": findings_no_fail})
    if not steps:
        return {"category": "NOT_RUN", "why": "tool not invoked in a step"}
    can_fail = any(s["can_fail"] for s in steps)
    uploaded = read = exists = execution = False
    for s in steps:
        names = {Path(o).name for o in s["outfiles"] if o} | {o for o in s["outfiles"] if o}
        for later in s["jobsteps"][s["index"] + 1:] if s["kind"] != "reusable" else []:
            u, r = str(later.get("uses") or ""), str(later.get("run") or "")
            w = json.dumps(later.get("with") or {})
            refers = any(n and (n in r or n in w) for n in names)
            if re.search(r"upload-sarif|upload-artifact|codeql-action/upload", u) and (refers or not names):
                uploaded = True
            if r and refers and READ.search(r):
                read = True
                exists = exists or bool(EXISTS.search(r))
                execution = execution or bool(re.search(r"executionSuccessful|\.errors|toolExecutionNotifications", r))
            if re.search(r"github-script", u) and refers:
                read = True
    if not can_fail:
        cat = "IGNORED"
    elif read:
        cat = "REPORT_READ"
    elif uploaded:
        cat = "UPLOADED"
    else:
        cat = "EXIT_CODE_ONLY"
    return {"category": cat, "steps": len(steps), "kinds": sorted({s["kind"] for s in steps}),
            "findings_do_not_fail": any(s.get("findings_no_fail") for s in steps if s["can_fail"]),
            "checks_report_exists": exists, "checks_execution": execution}


def main():
    d = Path(sys.argv[1])
    sample = json.loads((d / "sample.json").read_text())
    out = []
    for s in sample:
        f = d / "files" / f"{s['n']:03d}.yml"
        res = classify(f.read_text(errors="replace"), s["tool"]) if f.exists() else {"category": "MISSING"}
        out.append({**{k: s[k] for k in ("n", "tool", "repo", "path", "sha") if k in s}, "commit": s.get("commit"), **res})
    (d / "classified.json").write_text(json.dumps(out, indent=1))
    cats = ["IGNORED", "EXIT_CODE_ONLY", "UPLOADED", "REPORT_READ", "NOT_RUN", "INVALID_YAML", "MISSING"]
    lines = ["| Tool | n | " + " | ".join(cats) + " | report presence checked | execution checked |", "|---" * (len(cats) + 4) + "|"]
    for tool in list(TOOLS) + ["all"]:
        rows = [r for r in out if tool in ("all", r["tool"])]
        c = collections.Counter(r["category"] for r in rows)
        lines.append(f"| {tool} | {len(rows)} | " + " | ".join(str(c.get(k, 0)) for k in cats) +
                     f" | {sum(r.get('checks_report_exists', False) for r in rows)} | {sum(r.get('checks_execution', False) for r in rows)} |")
    (d / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
