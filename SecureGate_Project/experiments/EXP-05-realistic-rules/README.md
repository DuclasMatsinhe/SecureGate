# EXP-05: a realistic rule pack on the thirteen real projects, and a Python 2 parse probe

**Questions.** (1) With a realistic Semgrep rule pack instead of the two synthetic probe rules used in EXP-02 and EXP-03, what does each strategy decide on unmodified real projects, and how often, and why, do S1–S3P report evidence as not valid? (2) Does Semgrep analyse Python 2 files, which the S3P parse check (CPython 3) cannot parse?

No fault is injected. The real projects have no ground truth, so a non-VALID evidence category is a *candidate* false alarm; its cause is examined below.

## Method

- **Projects:** the 5 EXP-02 level-R and the 8 EXP-03 held-out projects, at the same pinned commits.
- **Scanners:** Semgrep 1.180.0, pip-audit 2.10.1 (`--no-deps --disable-pip`) and Gitleaks 8.30.1, as before.
- **Rules:** the public Semgrep `p/python` pack, downloaded once per workflow run and checked by SHA-256 in every job. Run 46579238842 used 151 rules, SHA-256 `de5bc79d…62e23f5`. The pack is copied into the results.
- **Design:** each project is scanned 3 times with the real binaries (the live run is under S3P). Each scan's recorded outputs are then replayed through the engine under all five arms, so every arm judges identical evidence.
- **Replay check:** the replayed S3P verdict is compared with the live one: 39/39 equal.
- **Python 2 probe:** one Python 3 file and four Python 2 files (`print` statement, `except X, e`, `exec` statement, backticks), each containing `eval(x)`. Semgrep runs on them with the probe rules and with `p/python`, and SecureGate judges them under S3 and S3P with Semgrep alone.
- **Workflow:** `.github/workflows/experiments-exp05.yml`. Results are on `semester8-exp02-results` under `EXP-05/run-46579238842`.

**Two runs.** Run 46578505613 completed all 13 projects, but its token check stopped one shard on `AKIAIOSFODNN7EXAMPLE`, AWS's published documentation example key, which is quoted in a public advisory that pip-audit reports for flask-by-example. Because of a workflow flaw since fixed, that shard was still stored. The check was changed to allow only AWS's two documentation example keys, and run 46579238842 was made clean. **Both runs give identical verdicts for all 13 projects under all five arms.** Run 46579238842 is the one reported.

## Results

Verdict per project (all 3 repetitions identical for every project and arm):

| Arm | PASS | BLOCK | INCOMPLETE |
|---|---|---|---|
| S0 | 1 | 12 | 0 |
| S1 | 1 | 12 | 0 |
| S2 | 0 | 13 | 0 |
| S3 | 0 | 10 | 3 |
| S3P | 0 | 7 | 6 |

- **12 of 13 projects have at least one real finding**, and S0, S1 and S2 block all 12. pip-audit reports known vulnerabilities in pinned dependencies in 10 projects. The one project S0 and S1 pass is cookiecutter-flask, which has no findings.
- **Non-VALID evidence under S2 and S3: 3 projects.** In each case the scanner itself reported the gap:
  - cookiecutter-flask: Semgrep reported 5 `PartialParsing` errors on Jinja-templated `.py` files. These files are templates, not Python.
  - traefik-manager: Semgrep reported 3 rule `Timeout` errors, so some rules did not finish on some files.
  - flasky: pip-audit audited no dependencies. The root `requirements.txt` contains only comments and one include line (`-r requirements/heroku.txt`), and with these options pip-audit reported zero dependencies.

  These are true coverage gaps, not engine errors. Whether they should stop a pipeline is a policy choice. S0 and S1 ignore all three, so cookiecutter-flask passes under them although 5 of its files were not analysed.
- **S3P adds 3 more projects:** discover-flask (`manage.py`), git-webhook (`manage.py`) and rq-dashboard (`fabfile.py`). Each contains a Python 2 file that CPython 3 cannot parse.
- **Python 2 probe:** Semgrep 1.180.0 lists all five probe files as scanned and reports no errors. With the probe rules it finds `eval` in all four Python 2 files. Semgrep therefore analyses Python 2, and **the three extra S3P alarms above are false alarms**: the parse check flags files that Semgrep did analyse. (`p/python` has no rule for bare `eval(x)`, so it reports nothing in the probe files.)

## What this means for the paper

- With realistic rules, S2 and S3 raise no evidence alarm that the scanners did not report themselves: 0 of 13 projects. Each of the 3 alarms traces to a coverage gap the scanner reported.
- The S3P parse check, as implemented, is wrong for Python 2 code: 3 of 13 projects. It should only be enabled for code bases known to be Python 3, or it should skip files Semgrep parsed without errors.
- On unmodified projects, S3 changes the verdict from BLOCK to INCOMPLETE in 2 projects (flasky, traefik-manager) and from PASS to INCOMPLETE in 1 (cookiecutter-flask). Both BLOCK and INCOMPLETE stop the pipeline, with different exit codes.

## Threats to validity

- Thirteen small, mostly Flask, projects. `p/python` is the version downloaded on 1 December 2026.
- The arms judge a replay of one real scan, not separate scans. The live/replay check (39/39) and the stability across repetitions and runs support this, but do not prove it for every possible output.
