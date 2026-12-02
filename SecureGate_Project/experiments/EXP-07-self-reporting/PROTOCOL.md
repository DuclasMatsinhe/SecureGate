# EXP-07 protocol (frozen before the final run)

**Question.** When a security scanner cannot analyse part of its input, does it say so, and through
which channel: its exit code, its machine-readable report, its SARIF log, or only its human-readable
log? Or not at all?

**Scanners (10 configurations).** SAST: Semgrep 1.180.0 (one local rule matching `eval(...)`),
Bandit 1.9.4. SCA: pip-audit 2.10.1 (`-r requirements.txt`), OSV-Scanner 2.7.1 (`scan source -r`),
Trivy 0.77.0 (`fs --scanners vuln`). Secrets: Gitleaks 8.30.1 (`git` and `dir`), TruffleHog 3.100.1
(`git` and `filesystem`, `--no-verification --fail`), Trivy 0.77.0 (`fs --scanners secret`). Each tool
is run as a CI gate would run it (Semgrep `--error`, Trivy `--exit-code 1`, Gitleaks `--exit-code 3`,
TruffleHog `--fail`), once with JSON output and, where supported, once with SARIF output.

**Conditions.** Real inputs, no wrapper executables (selfreport.py, CONDITIONS). Every condition except
the "nothing to scan" ones plants a known finding in the affected file or manifest: `eval()`,
`urllib3==1.26.5`, or a GitHub-token-shaped string generated at run time and redacted before storage.
Two controls per tool: clean (expected: success, no finding) and finding (expected: the planted finding).

**Measures per run.** Exit code; whether the report exists and parses; whether the planted finding is in
it; non-empty report fields whose key suggests an error, warning or skipped input; SARIF
`executionSuccessful` and `toolExecutionNotifications`; stderr lines with error or warning words. A
channel counts only where it differs from the same tool's clean control.

**Outcomes per condition.** COVERED (planted finding reported); otherwise SIGNALLED (a machine-readable
channel: an exit code outside the tool's success codes, a missing or unparsable report, a report field
or a SARIF signal), AMBIGUOUS_EXIT (only the tool's "findings" exit code, with no finding in the
report), LOG_ONLY (only stderr), or SILENT (indistinguishable from a clean scan). Conditions with
nothing to scan get the same labels with the prefix NOTHING_SCANNED_.

**Runs.** Three repetitions per condition, on GitHub-hosted ubuntu-24.04 runners. Every SILENT and
LOG_ONLY cell is checked by hand against its raw output before it is reported.

**Pilot.** Runs 46814865741 and 46815442406 (latest releases, before pinning) were used to fix the
harness: virtual environments created in place, signals relative to the control, and a fresh pip-audit
cache per run (a shared cache answered pip-audit's queries in the unreachable-database condition). The
pilot results are kept on the results branch and are not reported as results.
