"""Summarise EXP-05: verdicts and evidence categories per arm on unmodified real projects.

  python analyse.py RESULTS_DIR --out RESULTS_DIR/analysis

Reads every runs.csv and py2_probe.json below RESULTS_DIR. Counts are reported per project
(modal verdict over repetitions) and per run. Because no fault is injected and the real projects
have no ground truth, an INCOMPLETE verdict, or any non-VALID evidence category, is a candidate
false alarm: the cause is listed so each one can be judged.
"""
import argparse
import collections
import csv
import json
from pathlib import Path

ARMS = ("S0", "S1", "S2", "S3", "S3P")
SCANNERS = ("semgrep", "pip-audit", "gitleaks")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    root, out = Path(a.results), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = [r for f in sorted(root.rglob("runs.csv")) for r in csv.DictReader(open(f))]
    md = ["# EXP-05 summary", ""]
    metrics = {"runs": len(rows)}
    if rows:
        repos = sorted({r["repo"] for r in rows})
        reps = sorted({r["rep"] for r in rows})
        md.append(f"{len(repos)} projects x {len(reps)} repetitions; each real scan judged under {len(ARMS)} arms "
                  f"({len(rows)} rows).")
        live = [r for r in rows if r["replay_matches_live"] != ""]
        ok = sum(r["replay_matches_live"] == "True" for r in live)
        md.append(f"Replayed S3P verdict equals the live S3P verdict in {ok}/{len(live)} scans.")
        metrics["replay_matches_live"] = [ok, len(live)]
        md += ["", "## Verdicts per arm (modal verdict per project; runs in brackets)", "",
               "| Arm | PASS | BLOCK | INCOMPLETE | projects with the same verdict in every repetition |", "|---|---|---|---|---|"]
        metrics["arms"] = {}
        for arm in ARMS:
            ar = [r for r in rows if r["arm"] == arm]
            per = collections.defaultdict(list)
            for r in ar:
                per[r["repo"]].append(r["verdict"])
            modal = {k: collections.Counter(v).most_common(1)[0][0] for k, v in per.items()}
            stable = sum(len(set(v)) == 1 for v in per.values())
            cm, cr = collections.Counter(modal.values()), collections.Counter(r["verdict"] for r in ar)
            md.append(f"| {arm} | " + " | ".join(f"{cm.get(v, 0)} ({cr.get(v, 0)})" for v in ("PASS", "BLOCK", "INCOMPLETE"))
                      + f" | {stable}/{len(per)} |")
            metrics["arms"][arm] = {"modal": dict(cm), "runs": dict(cr), "stable": [stable, len(per)], "per_project": modal}
        md += ["", "## Evidence categories per arm and scanner (runs)", "", "| Arm | Scanner | categories |", "|---|---|---|"]
        for arm in ARMS:
            for s in SCANNERS:
                c = collections.Counter(json.loads(r["scanners"])[s]["category"] for r in rows if r["arm"] == arm)
                md.append(f"| {arm} | {s} | " + ", ".join(f"{k} {v}" for k, v in sorted(c.items())) + " |")
        md += ["", "## Candidate false alarms: projects with a non-VALID category (first repetition)", "",
               "| Project | Arm | Scanner | Category | Cause (engine message) |", "|---|---|---|---|---|"]
        alarms = []
        for r in rows:
            if r["rep"] != reps[0]:
                continue
            for s, e in json.loads(r["scanners"]).items():
                if e["category"] != "VALID":
                    alarms.append((r["repo"], r["arm"], s, e["category"], "; ".join(e["problems"])[:240].replace("|", "/")))
        for x in sorted(alarms):
            md.append("| " + " | ".join(x) + " |")
        metrics["alarms_first_rep"] = alarms
        md += ["", "## Findings per project (S3, first repetition)", "", "| Project | Origin | Semgrep | pip-audit | Gitleaks | Semgrep files scanned / errors |",
               "|---|---|---|---|---|---|"]
        for r in rows:
            if r["arm"] == "S3" and r["rep"] == reps[0]:
                sc = json.loads(r["scanners"])
                cov = sc["semgrep"]["coverage"]
                md.append(f"| {r['repo']} | {r['origin']} | " + " | ".join(str(sc[s]["findings"]) for s in SCANNERS)
                          + f" | {cov.get('files_scanned')} / {cov.get('errors')} |")
    probe = next(iter(sorted(root.rglob("py2_probe.json"))), None)
    if probe:
        p = json.loads(probe.read_text())
        metrics["py2_probe"] = p
        md += ["", "## Python 2 parse probe", "", f"Semgrep: {p.get('semgrep_version')}", "",
               "| Rules | File | in paths.scanned | findings | errors | S3 verdict | S3P verdict |", "|---|---|---|---|---|---|---|"]
        for label in ("probe_rules", "p_python"):
            for f, d in p[label]["files"].items():
                md.append(f"| {label} | {f} | {d['in_paths_scanned']} | {', '.join(d['findings']) or '-'} | "
                          f"{'; '.join(str(e['type']) for e in d['errors']) or '-'} | "
                          f"{p[label]['gate_S3']['verdict']} | {p[label]['gate_S3P']['verdict']} |")
    (out / "summary.md").write_text("\n".join(md) + "\n")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print("\n".join(md))


if __name__ == "__main__":
    main()
