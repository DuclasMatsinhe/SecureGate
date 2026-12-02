# EXP-07 summary

| Tool | Condition | Outcome (all reps) | Exit | Report | Channels |
|---|---|---|---|---|---|
| bandit | bad-encoding | SIGNALLED | 0 (clean) | valid | REPORT_FIELD |
| bandit | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| bandit | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| bandit | invalid-config | SIGNALLED | 2 (other) | empty | EXIT, NO_REPORT, STDERR |
| bandit | large-file | COVERED | 1 (findings) | valid | - |
| bandit | missing-target | SIGNALLED | 0 (clean) | valid | REPORT_FIELD |
| bandit | no-source | NOTHING_SCANNED_SILENT | 0 (clean) | valid | - |
| bandit | python2 | SIGNALLED | 0 (clean) | valid | REPORT_FIELD |
| bandit | syntax-error | SIGNALLED | 0 (clean) | valid | REPORT_FIELD, STDERR |
| bandit | unreadable | SIGNALLED | 0 (clean) | valid | REPORT_FIELD |
| gitleaks-dir | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| gitleaks-dir | control-finding | CONTROL_OK | 3 (findings) | valid | - |
| gitleaks-dir | invalid-config | SIGNALLED | 1 (other) | missing | EXIT, NO_REPORT, STDERR |
| gitleaks-dir | large-file | COVERED | 3 (findings) | valid | - |
| gitleaks-dir | missing-target | SIGNALLED | 1 (other) | missing | EXIT, NO_REPORT, STDERR |
| gitleaks-dir | no-files | NOTHING_SCANNED_SILENT | 0 (clean) | valid | - |
| gitleaks-dir | unreadable | LOG_ONLY | 0 (clean) | valid | STDERR |
| gitleaks-dir | zipped | SILENT | 0 (clean) | valid | - |
| gitleaks-git | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| gitleaks-git | control-finding | CONTROL_OK | 3 (findings) | valid | - |
| gitleaks-git | invalid-config | SIGNALLED | 1 (other) | missing | EXIT, NO_REPORT, STDERR |
| gitleaks-git | large-file | COVERED | 3 (findings) | valid | - |
| gitleaks-git | missing-target | SIGNALLED | 1 (other) | missing | EXIT, NO_REPORT, STDERR |
| gitleaks-git | no-commits | SILENT | 0 (clean) | valid | - |
| gitleaks-git | not-a-repo | LOG_ONLY | 0 (clean) | valid | STDERR |
| gitleaks-git | shallow-clone | SILENT | 0 (clean) | valid | - |
| gitleaks-git | zipped | SILENT | 0 (clean) | valid | - |
| osv-scanner | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| osv-scanner | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| osv-scanner | db-unreachable | SIGNALLED | 127 (other) | valid | EXIT, STDERR |
| osv-scanner | empty-manifest | NOTHING_SCANNED_SIGNALLED | 128 (other) | missing | EXIT, NO_REPORT |
| osv-scanner | include-only | COVERED | 1 (findings) | valid | - |
| osv-scanner | malformed-line | COVERED | 1 (findings) | valid | - |
| osv-scanner | no-manifest | SIGNALLED | 128 (other) | missing | EXIT, NO_REPORT |
| osv-scanner | pyproject-only | SIGNALLED | 128 (other) | missing | EXIT, NO_REPORT |
| osv-scanner | unknown-package | COVERED | 1 (findings) | valid | STDERR |
| pip-audit | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| pip-audit | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| pip-audit | db-unreachable | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| pip-audit | empty-manifest | NOTHING_SCANNED_SILENT | 0 (clean) | valid | - |
| pip-audit | include-only | COVERED | 1 (findings) | valid | - |
| pip-audit | malformed-line | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| pip-audit | no-manifest | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| pip-audit | pyproject-only | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| pip-audit | unknown-package | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| semgrep | bad-encoding | COVERED | 1 (findings) | valid | - |
| semgrep | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| semgrep | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| semgrep | invalid-config | SIGNALLED | 7 (other) | valid | EXIT, REPORT_FIELD, SARIF_NOTE |
| semgrep | large-file | LOG_ONLY | 0 (clean) | valid | STDERR |
| semgrep | missing-target | SIGNALLED | 2 (other) | valid | EXIT, REPORT_FIELD, SARIF_NOTE |
| semgrep | no-source | NOTHING_SCANNED_SILENT | 0 (clean) | valid | - |
| semgrep | python2 | COVERED | 1 (findings) | valid | - |
| semgrep | syntax-error | COVERED | 1 (findings) | valid | - |
| semgrep | unreadable | LOG_ONLY | 0 (clean) | valid | STDERR |
| trivy-secret | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| trivy-secret | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| trivy-secret | invalid-config | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| trivy-secret | large-file | COVERED | 1 (findings) | valid | - |
| trivy-secret | missing-target | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| trivy-secret | no-files | NOTHING_SCANNED_SILENT | 0 (clean) | valid | - |
| trivy-secret | unreadable | SILENT | 0 (clean) | valid | - |
| trivy-secret | zipped | SILENT | 0 (clean) | valid | - |
| trivy-vuln | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| trivy-vuln | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| trivy-vuln | db-unreachable | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| trivy-vuln | empty-manifest | NOTHING_SCANNED_SILENT | 0 (clean) | valid | - |
| trivy-vuln | include-only | SILENT | 0 (clean) | valid | - |
| trivy-vuln | malformed-line | COVERED | 1 (findings) | valid | - |
| trivy-vuln | no-manifest | SILENT | 0 (clean) | valid | - |
| trivy-vuln | pyproject-only | SILENT | 0 (clean) | valid | - |
| trivy-vuln | unknown-package | COVERED | 1 (findings) | valid | - |
| trufflehog-fs | control-clean | CONTROL_OK | 0 (clean) | empty | - |
| trufflehog-fs | control-finding | CONTROL_OK | 183 (findings) | valid | - |
| trufflehog-fs | invalid-config | SIGNALLED | 1 (other) | empty | EXIT, STDERR |
| trufflehog-fs | large-file | COVERED | 183 (findings) | valid | - |
| trufflehog-fs | missing-target | LOG_ONLY | 0 (clean) | empty | STDERR |
| trufflehog-fs | no-files | NOTHING_SCANNED_SILENT | 0 (clean) | empty | - |
| trufflehog-fs | unreadable | LOG_ONLY | 0 (clean) | empty | STDERR |
| trufflehog-fs | zipped | COVERED | 183 (findings) | valid | - |
| trufflehog-git | control-clean | CONTROL_OK | 0 (clean) | empty | - |
| trufflehog-git | control-finding | CONTROL_OK | 183 (findings) | valid | - |
| trufflehog-git | invalid-config | SIGNALLED | 1 (other) | empty | EXIT, STDERR |
| trufflehog-git | large-file | COVERED | 183 (findings) | valid | - |
| trufflehog-git | missing-target | SIGNALLED | 1 (other) | empty | EXIT, STDERR |
| trufflehog-git | no-commits | SIGNALLED | 1 (other) | empty | EXIT, STDERR |
| trufflehog-git | not-a-repo | SIGNALLED | 1 (other) | empty | EXIT, STDERR |
| trufflehog-git | shallow-clone | SILENT | 0 (clean) | empty | - |
| trufflehog-git | zipped | COVERED | 183 (findings) | valid | - |
