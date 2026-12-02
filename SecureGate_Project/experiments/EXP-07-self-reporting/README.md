# EXP-07: do security scanners report their own failures?

Protocol: `PROTOCOL.md` (frozen before the final run). Harness: `selfreport.py`. Installer: `install_tool.sh` with
`pins.env`. Workflow: `.github/workflows/experiments-exp07.yml`. Final run: **46815947923** (2 December 2026),
results on `semester8-exp02-results` under `EXP-07/run-46815947923`. Pilot runs 46814865741 and 46815442406 are
kept there too and are not reported.

Tools: Semgrep 1.180.0, Bandit 1.9.4, pip-audit 2.10.1, OSV-Scanner 2.7.1, Trivy 0.77.0 (vuln and secret),
Gitleaks 8.30.1 (git and dir), TruffleHog 3.100.1 (git and filesystem): 10 configurations.

## Results (89 condition cells x 3 repetitions; every cell gave the same outcome in all 3)

- **Controls:** 20/20 as expected (clean: success and no finding; finding: the planted finding reported).
- **61 conditions with a planted finding:** the finding was still reported in 17. Coverage was lost in **44**:
  - **28 signalled** through a channel a pipeline can read: an error exit code (15), a missing report (15),
    an error field in the report (7), a SARIF notification (2) (a cell can use several);
  - **6 log only:** the problem appears only in human-readable stderr;
  - **10 silent:** exit code, report and log are indistinguishable from a clean scan.
- **Exit codes:** in 29 of the 44 the scanner exited with a success code (clean or findings). In 8 of them
  (pip-audit 5, Trivy 3) the code was the "findings" code while the report was missing.
- **Bandit** reported all 5 of its read and parse failures only in the report's `errors` field, with exit 0.
- **SARIF:** OSV-Scanner, Trivy and Gitleaks write no `invocations` object. Semgrep and Bandit do, and set
  `executionSuccessful: true` in every run, including Semgrep's invalid configuration (exit 7) and missing
  target (exit 2), where only `toolExecutionNotifications` carries the error.
- **Nothing to scan** (8 conditions): 7 silent; only OSV-Scanner signals (exit 128).

Silent cells: Gitleaks (git) on a repository with no commits, a shallow clone and a secret in a .zip;
Gitleaks (dir) on the .zip; Trivy (secret) on an unreadable file and the .zip; Trivy (vuln) on an include-only
requirements file, a setup.py-only project and a pyproject.toml-only project; TruffleHog (git) on a shallow clone.
Log-only cells: Semgrep on an unreadable file and a file over 1 MB; Gitleaks (dir) on an unreadable file;
Gitleaks (git) on a folder that is not a repository (logs ERR, exits 0); TruffleHog (filesystem) on an unreadable
file and on a target that does not exist (logs "error", exits 0).

Every silent and log-only cell was checked by hand against its raw output (stderr, JSON and SARIF).

## Threats

Synthetic minimal projects; conditions chosen by us, not sampled by frequency; default flags as a CI gate would
use them (some silent cases may change with non-default options); one Linux runner, non-root; report-field and
stderr signals found by keyword and compared with the tool's clean control, with all silent and log-only cells
checked by hand.
