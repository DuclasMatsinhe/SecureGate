# EXP-07 summary

| Tool | Condition | Outcome (all reps) | Exit | Report | Channels |
|---|---|---|---|---|---|
| gitleaks-dir | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| gitleaks-dir | control-finding | CONTROL_OK | 3 (findings) | valid | - |
| gitleaks-dir | invalid-config | SIGNALLED | 1 (other) | missing | EXIT, NO_REPORT, STDERR |
| gitleaks-dir | large-file | COVERED | 3 (findings) | valid | - |
| gitleaks-dir | missing-target | SIGNALLED | 1 (other) | missing | EXIT, NO_REPORT, STDERR |
| gitleaks-dir | no-files | SILENT | 0 (clean) | valid | - |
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
| osv-scanner | empty-manifest | SIGNALLED | 128 (other) | missing | EXIT, NO_REPORT |
| osv-scanner | include-only | COVERED | 1 (findings) | valid | - |
| osv-scanner | malformed-line | COVERED | 1 (findings) | valid | - |
| osv-scanner | no-manifest | SIGNALLED | 128 (other) | missing | EXIT, NO_REPORT |
| osv-scanner | pyproject-only | SIGNALLED | 128 (other) | missing | EXIT, NO_REPORT |
| osv-scanner | unknown-package | COVERED | 1 (findings) | valid | STDERR |
| trivy-secret | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| trivy-secret | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| trivy-secret | invalid-config | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| trivy-secret | large-file | COVERED | 1 (findings) | valid | - |
| trivy-secret | missing-target | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| trivy-secret | no-files | SILENT | 0 (clean) | valid | - |
| trivy-secret | unreadable | SILENT | 0 (clean) | valid | - |
| trivy-secret | zipped | SILENT | 0 (clean) | valid | - |
| trivy-vuln | control-clean | CONTROL_OK | 0 (clean) | valid | - |
| trivy-vuln | control-finding | CONTROL_OK | 1 (findings) | valid | - |
| trivy-vuln | db-unreachable | SIGNALLED | 1 (findings) | missing | EXIT_AMBIGUOUS, NO_REPORT, STDERR |
| trivy-vuln | empty-manifest | SILENT | 0 (clean) | valid | - |
| trivy-vuln | include-only | SILENT | 0 (clean) | valid | - |
| trivy-vuln | malformed-line | COVERED | 1 (findings) | valid | - |
| trivy-vuln | no-manifest | SILENT | 0 (clean) | valid | - |
| trivy-vuln | pyproject-only | SILENT | 0 (clean) | valid | - |
| trivy-vuln | unknown-package | COVERED | 1 (findings) | valid | - |
| trufflehog-fs | control-clean | CONTROL_OK | 0 (clean) | empty | NO_REPORT |
| trufflehog-fs | control-finding | CONTROL_OK | 183 (findings) | valid | - |
| trufflehog-fs | invalid-config | SIGNALLED | 1 (other) | empty | EXIT, NO_REPORT, STDERR |
| trufflehog-fs | large-file | COVERED | 183 (findings) | valid | - |
| trufflehog-fs | missing-target | SIGNALLED | 0 (clean) | empty | NO_REPORT, STDERR |
| trufflehog-fs | no-files | SIGNALLED | 0 (clean) | empty | NO_REPORT |
| trufflehog-fs | unreadable | SIGNALLED | 0 (clean) | empty | NO_REPORT, STDERR |
| trufflehog-fs | zipped | COVERED | 183 (findings) | valid | - |
| trufflehog-git | control-clean | CONTROL_OK | 0 (clean) | empty | NO_REPORT |
| trufflehog-git | control-finding | CONTROL_OK | 183 (findings) | valid | - |
| trufflehog-git | invalid-config | SIGNALLED | 1 (other) | empty | EXIT, NO_REPORT, STDERR |
| trufflehog-git | large-file | COVERED | 183 (findings) | valid | - |
| trufflehog-git | missing-target | SIGNALLED | 1 (other) | empty | EXIT, NO_REPORT, STDERR |
| trufflehog-git | no-commits | SIGNALLED | 1 (other) | empty | EXIT, NO_REPORT, STDERR |
| trufflehog-git | not-a-repo | SIGNALLED | 1 (other) | empty | EXIT, NO_REPORT, STDERR |
| trufflehog-git | shallow-clone | SIGNALLED | 0 (clean) | empty | NO_REPORT |
| trufflehog-git | zipped | COVERED | 183 (findings) | valid | - |
