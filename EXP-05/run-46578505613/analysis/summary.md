# EXP-05 summary

13 projects x 3 repetitions; each real scan judged under 5 arms (195 rows).
Replayed S3P verdict equals the live S3P verdict in 39/39 scans.

## Verdicts per arm (modal verdict per project; runs in brackets)

| Arm | PASS | BLOCK | INCOMPLETE | projects with the same verdict in every repetition |
|---|---|---|---|---|
| S0 | 1 (3) | 12 (36) | 0 (0) | 13/13 |
| S1 | 1 (3) | 12 (36) | 0 (0) | 13/13 |
| S2 | 0 (0) | 13 (39) | 0 (0) | 13/13 |
| S3 | 0 (0) | 10 (30) | 3 (9) | 13/13 |
| S3P | 0 (0) | 7 (21) | 6 (18) | 13/13 |

## Evidence categories per arm and scanner (runs)

| Arm | Scanner | categories |
|---|---|---|
| S0 | semgrep | VALID 39 |
| S0 | pip-audit | VALID 39 |
| S0 | gitleaks | VALID 39 |
| S1 | semgrep | VALID 39 |
| S1 | pip-audit | VALID 39 |
| S1 | gitleaks | VALID 39 |
| S2 | semgrep | PARTIAL_COVERAGE 6, VALID 33 |
| S2 | pip-audit | NO_COVERAGE 3, VALID 36 |
| S2 | gitleaks | VALID 39 |
| S3 | semgrep | PARTIAL_COVERAGE 6, VALID 33 |
| S3 | pip-audit | NO_COVERAGE 3, VALID 36 |
| S3 | gitleaks | VALID 39 |
| S3P | semgrep | PARTIAL_COVERAGE 15, VALID 24 |
| S3P | pip-audit | NO_COVERAGE 3, VALID 36 |
| S3P | gitleaks | VALID 39 |

## Candidate false alarms: projects with a non-VALID category (first repetition)

| Project | Arm | Scanner | Category | Cause (engine message) |
|---|---|---|---|---|
| cookiecutter-flask | S2 | semgrep | PARTIAL_COVERAGE | Semgrep reported 5 error(s) during the scan (['PartialParsing', [{'path': '{{cookiecutter.app_name}}/autoapp.py', 'start': {'line': 3, 'col': 1, 'offset': 0}, 'end': {'line': 3, 'col': 35, 'offset': 34}}]], ['PartialParsing', [{'path': '{{c |
| cookiecutter-flask | S3 | semgrep | PARTIAL_COVERAGE | Semgrep reported 5 error(s) during the scan (['PartialParsing', [{'path': '{{cookiecutter.app_name}}/autoapp.py', 'start': {'line': 3, 'col': 1, 'offset': 0}, 'end': {'line': 3, 'col': 35, 'offset': 34}}]], ['PartialParsing', [{'path': '{{c |
| cookiecutter-flask | S3P | semgrep | PARTIAL_COVERAGE | Semgrep reported 5 error(s) during the scan (['PartialParsing', [{'path': '{{cookiecutter.app_name}}/autoapp.py', 'start': {'line': 3, 'col': 1, 'offset': 0}, 'end': {'line': 3, 'col': 35, 'offset': 34}}]], ['PartialParsing', [{'path': '{{c |
| discover-flask | S3P | semgrep | PARTIAL_COVERAGE | 1 Python file(s) listed by Semgrep as scanned cannot be parsed (manage.py); Semgrep reported no error, so their analysis may be incomplete |
| flasky | S2 | pip-audit | NO_COVERAGE | pip-audit audited no dependencies |
| flasky | S3 | pip-audit | NO_COVERAGE | pip-audit audited no dependencies |
| flasky | S3P | pip-audit | NO_COVERAGE | pip-audit audited no dependencies |
| git-webhook | S3P | semgrep | PARTIAL_COVERAGE | 1 Python file(s) listed by Semgrep as scanned cannot be parsed (manage.py); Semgrep reported no error, so their analysis may be incomplete |
| rq-dashboard | S3P | semgrep | PARTIAL_COVERAGE | 1 Python file(s) listed by Semgrep as scanned cannot be parsed (fabfile.py); Semgrep reported no error, so their analysis may be incomplete |
| traefik-manager | S2 | semgrep | PARTIAL_COVERAGE | Semgrep reported 3 error(s) during the scan (Timeout) |
| traefik-manager | S3 | semgrep | PARTIAL_COVERAGE | Semgrep reported 3 error(s) during the scan (Timeout) |
| traefik-manager | S3P | semgrep | PARTIAL_COVERAGE | Semgrep reported 3 error(s) during the scan (Timeout) |

## Findings per project (S3, first repetition)

| Project | Origin | Semgrep | pip-audit | Gitleaks | Semgrep files scanned / errors |
|---|---|---|---|---|---|
| microblog | R | 1 | 100 | 0 | 34 / 0 |
| flask-jwt-extended | H | 3 | 37 | 5 | 26 / 0 |
| git-webhook | H | 3 | 45 | 6 | 32 / 0 |
| rq-dashboard | H | 0 | 27 | 0 | 10 / 0 |
| flask-oauthlib | H | 23 | 4 | 12 | 30 / 0 |
| microblog-api | R | 3 | 76 | 0 | 21 / 0 |
| flasky | R | 3 | 0 | 0 | 33 / 0 |
| flask-by-example | R | 1 | 189 | 0 | 8 / 0 |
| discover-flask | R | 0 | 61 | 0 | 18 / 0 |
| cookiecutter-flask | H | 0 | 0 | 0 | 21 / 5 |
| nyaa | H | 15 | 78 | 2 | 50 / 0 |
| flask-ask | H | 9 | 48 | 0 | 21 / 0 |
| traefik-manager | H | 4 | 0 | 2 | 42 / 3 |

## Python 2 parse probe

Semgrep: 1.180.0

| Rules | File | in paths.scanned | findings | errors | S3 verdict | S3P verdict |
|---|---|---|---|---|---|---|
| probe_rules | py3_eval.py | True | probe-eval | - | BLOCK | INCOMPLETE |
| probe_rules | py2_print_eval.py | True | probe-eval | - | BLOCK | INCOMPLETE |
| probe_rules | py2_except_eval.py | True | probe-eval | - | BLOCK | INCOMPLETE |
| probe_rules | py2_exec_eval.py | True | probe-eval | - | BLOCK | INCOMPLETE |
| probe_rules | py2_backticks_eval.py | True | probe-eval | - | BLOCK | INCOMPLETE |
| p_python | py3_eval.py | True | - | - | PASS | INCOMPLETE |
| p_python | py2_print_eval.py | True | - | - | PASS | INCOMPLETE |
| p_python | py2_except_eval.py | True | - | - | PASS | INCOMPLETE |
| p_python | py2_exec_eval.py | True | - | - | PASS | INCOMPLETE |
| p_python | py2_backticks_eval.py | True | - | - | PASS | INCOMPLETE |
