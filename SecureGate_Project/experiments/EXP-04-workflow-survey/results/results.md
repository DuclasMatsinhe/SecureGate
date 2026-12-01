Directly invoked, valid workflows: 249 of 300
- IGNORED: 45/249 = 18.1% (95% CI 13.8–23.3%)
- EXIT_CODE_ONLY: 171/249 = 68.7% (95% CI 62.7–74.1%)
- UPLOADED: 31/249 = 12.4% (95% CI 8.9–17.1%)
- REPORT_READ: 2/249 = 0.8% (95% CI 0.2–2.9%)
- verdict rests on the exit code alone (EXIT_CODE_ONLY+UPLOADED): 202/249 = 81.1% (95% CI 75.8–85.5%)
- report presence/emptiness/JSON explicitly checked: 3/249 = 1.2% (95% CI 0.4–3.5%)
- scanner execution status checked (executionSuccessful/errors): 0/249 = 0.0% (95% CI 0.0–1.5%)
- Semgrep steps where findings cannot fail the job (no --error, not semgrep ci/action): 20/81 = 24.7% (95% CI 16.6–35.1%)
  semgrep: n=81 {'EXIT_CODE_ONLY': 36, 'IGNORED': 25, 'UPLOADED': 18, 'REPORT_READ': 2}
  gitleaks: n=78 {'EXIT_CODE_ONLY': 67, 'IGNORED': 3, 'UPLOADED': 8}
  pip-audit: n=90 {'EXIT_CODE_ONLY': 68, 'IGNORED': 17, 'UPLOADED': 5}
Classifier validation: tuning set 30/30 after fixes; blind set 17/20 = 85.0% (95% CI 64.0–94.8%)
