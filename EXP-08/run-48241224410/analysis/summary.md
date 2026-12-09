# EXP-08 summary: S0 versus S0+ (hardened scanner options)

1056 runs. Faulted cells: modal verdict over repetitions.

| Level | Arm | faulted cells | silent passes | clean controls not PASS | known findings not BLOCK | cells whose verdict changed S0 -> S0+ |
|---|---|---|---|---|---|---|
| L2 | S0 | 37 | 17 | 0/3 | 0/6 |  |
| L2 | S0+ | 37 | 16 | 0/3 | 0/6 | 1 |
| R | S0 | 45 | 10 | 0/0 | 0/0 |  |
| R | S0+ | 45 | 10 | 0/0 | 0/0 | 0 |
| H | S0 | 72 | 9 | 0/0 | 0/0 |  |
| H | S0+ | 72 | 9 | 0/0 | 0/0 | 0 |

Cell-arm pairs with the same verdict in every repetition: 352/352.

## Silent passes that S0+ removes or keeps

- L2: removed by S0+: ['L2-F9-pip-audit']; still silent: ['L2-F4-gitleaks', 'L2-F4-pip-audit', 'L2-F4-semgrep', 'L2-F5-gitleaks', 'L2-F5-pip-audit', 'L2-F5-semgrep', 'L2-F6-gitleaks', 'L2-F6-pip-audit', 'L2-F6-semgrep', 'L2-F7-gitleaks', 'L2-F7-pip-audit', 'L2-F7-semgrep', 'L2-F8-gitleaks', 'L2-F8-pip-audit', 'L2-F8-semgrep', 'L2-F9-semgrep']; new under S0+: none
- R: removed by S0+: none; still silent: ['R-discover-flask-F4-pip-audit', 'R-flask-by-example-F4-pip-audit', 'R-flasky-F4-gitleaks', 'R-flasky-F4-pip-audit', 'R-flasky-F4-semgrep', 'R-flasky-F7-gitleaks', 'R-flasky-F7-pip-audit', 'R-flasky-F7-semgrep', 'R-microblog-F4-pip-audit', 'R-microblog-api-F4-pip-audit']; new under S0+: none
- H: removed by S0+: none; still silent: ['H-cookiecutter-flask-F4-gitleaks', 'H-cookiecutter-flask-F4-pip-audit', 'H-cookiecutter-flask-F4-semgrep', 'H-cookiecutter-flask-F7-gitleaks', 'H-cookiecutter-flask-F7-pip-audit', 'H-cookiecutter-flask-F7-semgrep', 'H-flask-ask-F4-pip-audit', 'H-rq-dashboard-F4-pip-audit', 'H-traefik-manager-F4-gitleaks']; new under S0+: none

## pip-audit on flasky

- paper_options: exit 0, dependencies 0, with vulnerabilities 0
- paper_options_strict: exit 0, dependencies 0, with vulnerabilities 0
- default_options: exit 1, dependencies None, with vulnerabilities None
- default_options_strict: exit 1, dependencies None, with vulnerabilities None
- included_file_paper_options: exit 1, dependencies 3, with vulnerabilities 1

## Semgrep syntax-error probe (1.180.0)

- default: exit 0, errors 2; control.py: scanned=True, eval found=True; eval_before_error.py: scanned=True, eval found=True; eval_after_error.py: scanned=True, eval found=True; eval_inside_broken_function.py: scanned=True, eval found=False; eval_after_unclosed_string.py: scanned=True, eval found=True; eval_after_bad_indent.py: scanned=True, eval found=True
- strict: exit 3, errors 2; control.py: scanned=True, eval found=True; eval_before_error.py: scanned=True, eval found=True; eval_after_error.py: scanned=True, eval found=True; eval_inside_broken_function.py: scanned=True, eval found=False; eval_after_unclosed_string.py: scanned=True, eval found=True; eval_after_bad_indent.py: scanned=True, eval found=True
- strict_verbose: exit 3, errors 2; control.py: scanned=True, eval found=True; eval_before_error.py: scanned=True, eval found=True; eval_after_error.py: scanned=True, eval found=True; eval_inside_broken_function.py: scanned=True, eval found=False; eval_after_unclosed_string.py: scanned=True, eval found=True; eval_after_bad_indent.py: scanned=True, eval found=True
