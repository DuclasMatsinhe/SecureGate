# EXP-04: How public GitHub workflows use scanner results

**Question.** When a public GitHub Actions workflow runs Semgrep, Gitleaks or pip-audit, what decides whether the job passes? In particular, does anything check that the scanner actually ran and produced usable evidence, or does the decision rest on the exit code alone (SecureGate's S0 arm)?

This is an observational study of workflow files. It does not run any workflow, and it says nothing about how often scanners fail in practice.

## Method

1. **Search** (`collect.py`, 1 December 2026). GitHub code search, one query per tool:
   `<tool> path:.github/workflows language:YAML`. Total hits: Semgrep 22,848; Gitleaks 72,128; pip-audit 29,184. The API returns at most 1,000 results per query, in best-match order, so the sampling frame is the first 1,000 results per tool, not all hits.
2. **Sample.** Forks were dropped. 100 files per tool were drawn at random from the frame (seed 20261201): 300 files in total.
3. **Download.** Each file was read with `git` from the head of its repository's default branch. All 300 were still the exact blob the search returned (`status = same_blob` in `sample.json`). The files themselves are third-party code and are not committed; `sample.json` records repository, path, blob SHA and commit, so every file can be retrieved again.
4. **Classify** (`classify.py`). For each file, the steps that run the tool directly are found, and the file gets one category:

| Category | Meaning |
|---|---|
| IGNORED | no step that runs the tool can fail the job (`continue-on-error`, `\|\| true`, `--exit-code 0`, ...) |
| EXIT_CODE_ONLY | a non-zero exit fails the job; no later step uploads or reads the report |
| UPLOADED | as EXIT_CODE_ONLY, and the report is uploaded (SARIF or artifact) but not read |
| REPORT_READ | a later step reads the report with a script (`jq`, `grep`, `test -s`, Python, ...) |
| NOT_RUN | no step in this file runs the tool directly: it is only mentioned, or it runs through a script, Makefile, local action or reusable workflow the file does not contain |
| INVALID_YAML | the file is not valid YAML, so GitHub cannot run it |

   Flags record an explicit check of the report (presence, emptiness or valid JSON), a check of scanner execution status (SARIF `executionSuccessful`, an `errors` field), and Semgrep steps whose findings cannot fail the job (`semgrep scan` without `--error`).
5. **Validate.** 30 files (seed 7) were labelled by hand and used to fix the classifier (`manual_labels.json`); after the fixes it agrees on 30/30. Because that set was used for tuning, a second set of 20 files (seed 11, `manual_labels_blind.json`) was labelled by hand before looking at the classifier's labels. **Blind agreement: 17/20 = 85% (95% CI 64–95%).** All three disagreements are files the classifier counted as gating that do not gate (a tool name inside an install argument, another tool's job, or embedded JavaScript), so the classifier, if anything, overstates gating.

## Results

Of the 300 files, 48 do not run the tool directly and 3 are invalid YAML. For the remaining **249**:

| Category | Semgrep (81) | Gitleaks (78) | pip-audit (90) | All (249) | 95% CI |
|---|---|---|---|---|---|
| IGNORED | 25 | 3 | 17 | 45 (18.1%) | 13.8–23.3% |
| EXIT_CODE_ONLY | 36 | 67 | 68 | 171 (68.7%) | 62.7–74.1% |
| UPLOADED | 18 | 8 | 5 | 31 (12.4%) | 8.9–17.1% |
| REPORT_READ | 2 | 0 | 0 | 2 (0.8%) | 0.2–2.9% |

- In **202/249 (81.1%, CI 75.8–85.5%)** the pass/fail decision rests on the scanner's exit code alone: this is the S0 arm in EXP-02 and EXP-03.
- **3/249 (1.2%, CI 0.4–3.5%)** explicitly check that the report exists, is non-empty or is valid JSON.
- **0/249 (CI 0.0–1.5%)** check whether the scanner reported a successful execution.
- **20/81 Semgrep files (24.7%)** run Semgrep in a way that findings alone cannot fail the job.

Full numbers: `results/results.md` and `results/summary.md`; per-file labels: `results/classified.json`.

## What this supports, and what it does not

- It supports the claim that exit-code-only gating, the baseline SecureGate is compared against, is the common practice in public workflows, not a straw man.
- It does **not** show that these workflows silently pass in practice: that needs a scanner to fail, which this study does not observe.
- It describes the files as of 1 December 2026; workflows change.

## Threats to validity

- **Sampling frame.** Code search returns the first 1,000 results in best-match order. The sample is random within that frame, not within all matching files, and the ranking is not documented.
- **Static reading.** Logic in scripts, local actions and reusable workflows is not followed; such files are NOT_RUN and excluded from the 249. Third-party actions (for example `gitleaks/gitleaks-action`) are classified by their documented default behaviour, not by reading their source.
- **Classifier error.** Blind agreement is 85% on 20 files; the interval is wide. The direction of the observed errors would lower, not raise, the share of files with no evidence check.
- **Search terms.** Files that run a tool under another name (for example `opengrep`, or a wrapper script) are missed.

## Reproduce

```bash
python collect.py OUTDIR      # needs gh authenticated for code search; git for the downloads
python classify.py OUTDIR     # writes classified.json and summary.md
```
