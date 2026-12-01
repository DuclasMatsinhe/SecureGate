"""EXP-06: random corruption of real scanner reports (mutation analysis of the evidence checks).

EXP-02 injected ten hand-designed fault classes. Here the faults are random. The inputs are the real
reports recorded in EXP-05 (pinned Semgrep with the p/python pack, pip-audit and Gitleaks on the
thirteen real projects, first repetition). Each report is corrupted many times by a randomly chosen
operator at a random position; the scanner's exit code, stderr and the other two scanners are left
exactly as recorded. Every corrupted run is replayed through arms S0-S3 (S3P adds a check of the
project's source files, not of the report, so it is not part of this experiment).

Operators. Byte-level (the report is usually no longer JSON): truncate, delete_span, byte_flip.
Structure-level (the report stays valid JSON): drop_key, type_swap, drop_element, empty_container.

Outcome of one corrupted run under one arm, compared with the same arm on the uncorrupted recording:
  DETECTED          the corrupted scanner's evidence is not VALID (the corruption was noticed)
  ACCEPTED_SAME     accepted, and the verdict and the scanner's finding count are unchanged
  ACCEPTED_CHANGED  accepted, but the verdict or the finding count changed (a silent corruption)
SILENT_PASS marks an ACCEPTED_CHANGED run whose verdict became PASS while the uncorrupted verdict was
not PASS. Ground truth: a corrupted report is never trustworthy evidence, but a corruption that does
not change its meaning (ACCEPTED_SAME) does no harm.

  python mutate.py RECORDINGS_DIR --per-report 40 --seed 20261201 --out results/
"""
import argparse
import collections
import copy
import csv
import json
import math
import random
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
sys.path.insert(0, str(HERE.parent / "EXP-05-realistic-rules"))

import realistic  # noqa: E402  (loads the EXP-02 harness and the engine)
from security_engine.gate import SecureGate  # noqa: E402

h = realistic.h
ARMS = ("S0", "S1", "S2", "S3")
BYTE_OPS = ("truncate", "delete_span", "byte_flip")
JSON_OPS = ("drop_key", "type_swap", "drop_element", "empty_container")
OPERATORS = BYTE_OPS + JSON_OPS


def payload_key(scanner):
    return "report" if scanner == "gitleaks" else "stdout"


def _nodes(x, path=()):
    """All (path, value) pairs in a JSON value, root included."""
    yield path, x
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _nodes(v, path + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from _nodes(v, path + (i,))


def _get(x, path):
    for p in path:
        x = x[p]
    return x


def _set(x, path, value):
    _get(x, path[:-1])[path[-1]] = value


def _other_type(v, rng):
    choices = [None, 0, "x", [], {}, True]
    return rng.choice([c for c in choices if type(c) is not type(v)])


def mutate(text, op, rng):
    """Return (mutated text, description) or None if the operator cannot apply to this report."""
    b = text
    if op == "truncate":
        if not b:
            return None
        cut = rng.randrange(0, len(b))
        return b[:cut], f"cut at char {cut} of {len(b)}"
    if op == "delete_span":
        if len(b) < 2:
            return None
        i = rng.randrange(0, len(b) - 1)
        n = rng.randint(1, min(64, len(b) - i))
        return b[:i] + b[i + n:], f"deleted {n} chars at {i}"
    if op == "byte_flip":
        if not b:
            return None
        i = rng.randrange(0, len(b))
        c = rng.choice([ch for ch in '{}[]",:0123456789abcdefxyz \n' if ch != b[i]])
        return b[:i] + c + b[i + 1:], f"char {i} {b[i]!r} -> {c!r}"
    try:
        data = json.loads(b)
    except (ValueError, TypeError):
        return None
    data = copy.deepcopy(data)
    nodes = list(_nodes(data))
    if op == "drop_key":
        dicts = [(p, v) for p, v in nodes if isinstance(v, dict) and v]
        if not dicts:
            return None
        p, d = rng.choice(dicts)
        k = rng.choice(list(d))
        del _get(data, p)[k]
        return json.dumps(data), f"deleted key {'/'.join(map(str, p + (k,)))}"
    if op == "type_swap":
        cand = [(p, v) for p, v in nodes if p]
        if not cand:
            return None
        p, v = rng.choice(cand)
        new = _other_type(v, rng)
        _set(data, p, new)
        return json.dumps(data), f"{'/'.join(map(str, p))}: {type(v).__name__} -> {type(new).__name__}"
    if op == "drop_element":
        lists = [(p, v) for p, v in nodes if isinstance(v, list) and v]
        if not lists:
            return None
        p, lst = rng.choice(lists)
        n = len(lst)
        i = rng.randrange(n)
        _get(data, p).pop(i)
        return json.dumps(data), f"removed element {i} of {'/'.join(map(str, p)) or 'root'} ({n} elements before)"
    if op == "empty_container":
        cont = [(p, v) for p, v in nodes if isinstance(v, (list, dict)) and v]
        if not cont:
            return None
        p, v = rng.choice(cont)
        if p:
            _set(data, p, type(v)())
        else:
            data = type(v)()
        return json.dumps(data), f"emptied {'/'.join(map(str, p)) or 'root'} ({type(v).__name__})"
    raise ValueError(op)


def judge(behaviours, arm, target):
    res = SecureGate(realistic.policy(arm, "p_python.yml"), runner=h.ReplayRunner(behaviours)).run(
        target=str(target), out_dir=tempfile.mkdtemp(prefix="sg_exp06_"))
    by = realistic.summarise(res.manifest)
    return res.verdict.verdict, by


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - m), min(1.0, c + m))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("recordings", help="EXP-05 recordings/ directory (one sub-folder per project and repetition)")
    ap.add_argument("--rep", default="r1", help="which repetition's recordings to use")
    ap.add_argument("--per-report", type=int, default=40)
    ap.add_argument("--seed", type=int, default=20261201)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"refusing to write into non-empty {out}")
    out.mkdir(parents=True)
    rng = random.Random(a.seed)
    target = Path(tempfile.mkdtemp(prefix="sg_exp06_target_"))  # reports are replayed; the target is not read
    rows = []
    for rec_dir in sorted(p for p in Path(a.recordings).iterdir() if p.is_dir() and p.name.endswith(f"-{a.rep}")):
        project = rec_dir.name[: -len(a.rep) - 1]
        base = {s: json.loads((rec_dir / f"{s}.json").read_text()) for s in h.SCANNERS}
        baseline = {arm: judge(base, arm, target) for arm in ARMS}
        for scanner in h.SCANNERS:
            key = payload_key(scanner)
            original = base[scanner].get(key)
            if not isinstance(original, str):
                continue
            made = 0
            attempts = 0
            while made < a.per_report and attempts < a.per_report * 20:
                attempts += 1
                op = rng.choice(OPERATORS)
                m = mutate(original, op, rng)
                if m is None or m[0] == original:
                    continue
                made += 1
                text, how = m
                behaviours = {**base, scanner: {**base[scanner], key: text}}
                for arm in ARMS:
                    verdict, by = judge(behaviours, arm, target)
                    b_verdict, b_by = baseline[arm]
                    cat = by[scanner]["category"]
                    if cat != "VALID":
                        outcome = "DETECTED"
                    elif verdict == b_verdict and by[scanner]["findings"] == b_by[scanner]["findings"]:
                        outcome = "ACCEPTED_SAME"
                    else:
                        outcome = "ACCEPTED_CHANGED"
                    rows.append({"project": project, "scanner": scanner, "mutant": made, "operator": op,
                                 "operator_kind": "byte" if op in BYTE_OPS else "json", "how": how[:160],
                                 "arm": arm, "baseline_verdict": b_verdict, "verdict": verdict, "category": cat,
                                 "baseline_findings": b_by[scanner]["findings"], "findings": by[scanner]["findings"],
                                 "outcome": outcome,
                                 "silent_pass": outcome == "ACCEPTED_CHANGED" and verdict == "PASS" and b_verdict != "PASS"})
            print(f"{project:20} {scanner:9} {made} mutants", flush=True)
    with open(out / "mutants.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summarise(rows, out, a)


def summarise(rows, out, a):
    md = ["# EXP-06 summary", "",
          f"Seed {a.seed}; {a.per_report} mutants per report; repetition {a.rep} of the EXP-05 recordings.", ""]
    n_mut = len({(r['project'], r['scanner'], r['mutant']) for r in rows})
    md.append(f"{n_mut} corrupted reports, each judged under {len(ARMS)} arms.")
    metrics = {"mutants": n_mut, "by_arm": {}}
    for title, sel in (("All operators", lambda r: True), ("Byte-level operators", lambda r: r["operator_kind"] == "byte"),
                       ("Structure-level operators (valid JSON)", lambda r: r["operator_kind"] == "json")):
        md += ["", f"## {title}", "", "| Arm | n | DETECTED | ACCEPTED_SAME | ACCEPTED_CHANGED | silent passes |", "|---|---|---|---|---|---|"]
        for arm in ARMS:
            rs = [r for r in rows if r["arm"] == arm and sel(r)]
            c = collections.Counter(r["outcome"] for r in rs)
            n = len(rs)
            sp = sum(r["silent_pass"] for r in rs)

            def cell(k):
                lo, hi = wilson(k, n)
                return f"{k} ({100 * k / n:.1f}%, {100 * lo:.1f}–{100 * hi:.1f})" if n else "-"
            md.append(f"| {arm} | {n} | {cell(c['DETECTED'])} | {cell(c['ACCEPTED_SAME'])} | {cell(c['ACCEPTED_CHANGED'])} | {cell(sp)} |")
            metrics["by_arm"].setdefault(title, {})[arm] = {"n": n, **c, "silent_pass": sp}
    md += ["", "## Per operator and scanner (arm S3): DETECTED / ACCEPTED_SAME / ACCEPTED_CHANGED", "",
           "| Operator | semgrep | pip-audit | gitleaks |", "|---|---|---|---|"]
    for op in OPERATORS:
        cells = []
        for s in h.SCANNERS:
            c = collections.Counter(r["outcome"] for r in rows if r["arm"] == "S3" and r["operator"] == op and r["scanner"] == s)
            cells.append(f"{c['DETECTED']} / {c['ACCEPTED_SAME']} / {c['ACCEPTED_CHANGED']}")
        md.append(f"| {op} | " + " | ".join(cells) + " |")
    md += ["", "## Accepted changed corruptions under S3 (all of them)", "", "| Project | Scanner | Operator | Change | Verdict | Findings |", "|---|---|---|---|---|---|"]
    for r in rows:
        if r["arm"] == "S3" and r["outcome"] == "ACCEPTED_CHANGED":
            md.append(f"| {r['project']} | {r['scanner']} | {r['operator']} | {r['how'][:90].replace('|', '/')} | "
                      f"{r['baseline_verdict']} -> {r['verdict']} | {r['baseline_findings']} -> {r['findings']} |")
    (out / "summary.md").write_text("\n".join(md) + "\n")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print("\n".join(md[:40]))


if __name__ == "__main__":
    main()
