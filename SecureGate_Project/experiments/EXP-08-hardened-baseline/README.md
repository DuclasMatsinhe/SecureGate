# EXP-08: hardened exit-code baseline (S0+) and two sanity checks

**Why.** Review of the journal draft (9 Dec 2026): S0 could look like a straw man, because each scanner has native options that make its exit code stricter. Two claims also needed a sanity check: the pip-audit "zero dependencies" result on flasky, and Semgrep's handling of syntax errors.

**What.** `hardened.py` adds an arm **S0+**. It keeps S0's rule (the exit code alone decides) but runs:
- Semgrep with `--strict --error`;
- pip-audit with `--strict` (plus the EXP-02 options `--no-deps --disable-pip`).

Gitleaks keeps its distinct leak exit code (3), as in every arm.

S0 and S0+ run on the same cells: EXP-02 L2 (37 faulted cells, 3 clean controls, 6 known-finding controls), EXP-02 R (45 faulted cells) and EXP-03 H (72 faulted cells), 3 repetitions each, real scanner binaries. Versions: Semgrep 1.180.0, pip-audit 2.10.1, Gitleaks 8.30.1. Workflow: `.github/workflows/experiments-exp08.yml`, run 48241224410. Results: `EXP-08/run-48241224410/` on `semester8-exp02-results`.

## Results

| Level | S0 silent passes | S0+ silent passes | S0+ false blocks on clean controls |
|---|---|---|---|
| L2 (synthetic projects) | 17/37 | 16/37 | 0/3 |
| R (5 real projects) | 10/45 | 10/45 | n/a |
| H (8 held-out projects) | 9/72 | 9/72 | n/a |

All 352 cell-arm pairs gave the same verdict in all 3 repetitions. Known-finding controls were blocked by both arms (6/6).

- **S0+ removes one silent pass: L2-F9-pip-audit** (partial coverage; `--strict` turns the skipped requirement into exit 1).
- **The rest stay silent.** These are report faults (F4–F8: missing, empty, schema-invalid, truncated, no coverage). They happen after the scanner has exited 0, so no scanner option can change the exit code.
- **L2-F9-semgrep also stays silent.** In that cell Semgrep 1.180.0 parses the broken file without reporting any error (`errors: 0` in the report), so `--strict` has nothing to act on. This is also the one L2 cell that S2/S3 miss in EXP-02.

So hardening the exit code does not change the paper's S0 result: 16 of 17 L2 silent passes and all R and H silent passes remain.

## Sanity check 1: pip-audit on flasky

flasky's `requirements.txt` contains only `-r requirements/heroku.txt`.

| Options | Exit | Dependencies in report | Note |
|---|---|---|---|
| `-r requirements.txt --no-deps --disable-pip` (paper) | 0 | 0 | "No known vulnerabilities found" |
| same + `--strict` | 0 | 0 | |
| `-r requirements.txt` (pip-audit defaults) | 1 | no report | dependency resolution fails: building an old package needs the removed `imp` module (Python 3.13) |
| same + `--strict` | 1 | no report | same error |
| `-r requirements/heroku.txt --no-deps --disable-pip` | 1 | 3 | 4 known vulnerabilities in 1 package |

**Reading.** The zero-dependency result depends on the options. Under `--no-deps --disable-pip`, pip-audit did not follow the `-r` include, audited nothing and exited 0 (with or without `--strict`). Pointed at the included file directly, the same options find 3 dependencies and 4 vulnerabilities. With pip-audit's default options the run fails outright (exit 1, no report), so a default-options S0 gate would have blocked, for the wrong reason (a build failure, not a finding). The paper should present this as an interaction between the include file and `--no-deps --disable-pip`, not as general pip-audit behaviour.

## Sanity check 2: Semgrep and syntax errors (1.180.0)

Six small files, each with `eval(x)` that the rule should flag:

| File | Error reported | `eval` found |
|---|---|---|
| control (no error) | no | yes |
| error before the `eval` function | no | yes |
| error after it | no | yes |
| `eval` inside a function whose header does not parse | yes (PartialParsing) | **no** |
| unterminated string before it | yes (PartialParsing) | yes |
| bad indentation inside it | no | yes |

- Default options: **exit 0** with 2 errors in the JSON `errors` array; one finding lost.
- `--strict`: exit 3 with the same 2 errors.

**Reading.** By default Semgrep exits 0 even when it reports parse errors, and a finding inside the unparseable code is lost. `--strict` exposes the errors that Semgrep reports, but Semgrep silently recovers from some syntax errors (3 of 5 here, and the L2-F9 fixture), and those produce no error to act on.

## Limits

- One version of each scanner. Only the options named above were tried.
- S0+ was run on the same cells as S0, not on new projects.
