# EXP-06: random corruption of real scanner reports

**Question.** EXP-02 tested ten fault classes designed with the validator in mind, so its results are partly true by construction. How do the strategies behave on faults nobody designed: random corruption of real reports?

## Method

- **Inputs:** the real reports recorded in EXP-05 (run 46579238842, repetition r1): Semgrep with `p/python`, pip-audit and Gitleaks on the 13 real projects, 39 reports in total.
- **Mutants:** each report is corrupted 40 times (seed 20261201), each time by one randomly chosen operator at a random position, giving 1,560 corrupted reports.
  - **Byte-level** (the report is usually no longer JSON): `truncate`, `delete_span` (1–64 characters), `byte_flip`.
  - **Structure-level** (the report stays valid JSON): `drop_key`, `type_swap`, `drop_element`, `empty_container`.
- **Unchanged:** the corrupted scanner's exit code and stderr, and the other two scanners, stay exactly as recorded.
- **Judging:** each corrupted run is replayed under S0–S3 and compared with the same arm on the uncorrupted recording. S3P is left out because its parse check reads the project's source files, not the report.
- **Outcomes:**
  - DETECTED: the scanner's evidence is not VALID.
  - ACCEPTED_SAME: accepted, with the same verdict and finding count. Text inside fields may have changed.
  - ACCEPTED_CHANGED: accepted, but the verdict or the finding count changed.
  - SILENT_PASS: ACCEPTED_CHANGED, and the verdict became PASS where it was not PASS before.
- **Running it:** offline and deterministic: `python mutate.py RECORDINGS --per-report 40 --seed 20261201 --out OUT`. Results are on `semester8-exp02-results` under `EXP-06/local-2026-12-01`.

## Results (1,560 corrupted reports per arm; Wilson 95% CIs)

| Arm | Detected | Accepted, same decision | Accepted, changed | Silent pass |
|---|---|---|---|---|
| S0 | 0 (0.0%) | 1,271 (81.5%) | 289 (18.5%, 16.7–20.5) | 10 (0.6%, 0.3–1.2) |
| S1 | 648 (41.5%) | 863 (55.3%) | 49 (3.1%, 2.4–4.1) | 3 (0.2%, 0.1–0.6) |
| S2 | 738 (47.3%) | 784 (50.3%) | 38 (2.4%, 1.8–3.3) | 0 (0.0%, 0.0–0.2) |
| S3 | 738 (47.3%) | 784 (50.3%) | 38 (2.4%, 1.8–3.3) | 0 (0.0%, 0.0–0.2) |

**By operator kind:**

- **Byte-level (859 per arm):**
  - S1–S3 accept no changed report (0, CI 0–0.4%). They detect 68.5–70.3%, and the rest leave the decision and finding count unchanged (for example, a flipped character inside a description string, or a trailing newline removed).
  - S0 accepts 227 changed reports (26.4%) and silently passes 10. All 10 are truncations or deletions of flasky's Semgrep report: Semgrep holds flasky's only findings and exits 0 with findings, so once its report no longer parses, S0 finds nothing to block on.
- **Structure-level (701 per arm):**
  - S2 and S3 detect 19.1% and accept 38 changed reports (5.4%).
  - All 38 remove findings while the report stays well formed: 29 removed one element of a findings list (19 Gitleaks leaks, 7 pip-audit vulnerabilities, 3 Semgrep results), 6 emptied a list (pip-audit `vulns` or Semgrep `results`), and 3 deleted a pip-audit `vulns` key.
  - None of the 38 changed a verdict, because every affected project still had other findings.

## What this means for the paper

- S2/S3 stop every byte-level corruption that changes the outcome, and turn none of the 1,560 corruptions into a silent pass. Exit-code-only gating (S0) is fooled by 18.5% of corruptions, 10 of them silent passes.
- The limit is semantic. A corruption that removes findings while keeping a valid report cannot be detected by checking the report alone, by any arm: 38 such cases under S3. Detecting them would need an independent source, such as a second scan or the scanner's own counts. This is a limitation to state in the paper, not a defect to hide.

## Threats to validity

- Random operators are not a model of real-world corruption frequencies; they test the checks, not how often corruption happens.
- Mutants are not de-duplicated. A clean Gitleaks report is the 3 bytes `[]\n`, so its mutants repeat.
- Exit codes are kept as recorded. Corruption that also changes the exit code is covered by EXP-02's F10.
