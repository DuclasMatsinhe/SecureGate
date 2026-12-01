# EXP-06 summary

Seed 20261201; 40 mutants per report; repetition r1 of the EXP-05 recordings.

1560 corrupted reports, each judged under 4 arms.

## All operators

| Arm | n | DETECTED | ACCEPTED_SAME | ACCEPTED_CHANGED | silent passes |
|---|---|---|---|---|---|
| S0 | 1560 | 0 (0.0%, 0.0–0.2) | 1271 (81.5%, 79.5–83.3) | 289 (18.5%, 16.7–20.5) | 10 (0.6%, 0.3–1.2) |
| S1 | 1560 | 648 (41.5%, 39.1–44.0) | 863 (55.3%, 52.8–57.8) | 49 (3.1%, 2.4–4.1) | 3 (0.2%, 0.1–0.6) |
| S2 | 1560 | 738 (47.3%, 44.8–49.8) | 784 (50.3%, 47.8–52.7) | 38 (2.4%, 1.8–3.3) | 0 (0.0%, 0.0–0.2) |
| S3 | 1560 | 738 (47.3%, 44.8–49.8) | 784 (50.3%, 47.8–52.7) | 38 (2.4%, 1.8–3.3) | 0 (0.0%, 0.0–0.2) |

## Byte-level operators

| Arm | n | DETECTED | ACCEPTED_SAME | ACCEPTED_CHANGED | silent passes |
|---|---|---|---|---|---|
| S0 | 859 | 0 (0.0%, 0.0–0.4) | 632 (73.6%, 70.5–76.4) | 227 (26.4%, 23.6–29.5) | 10 (1.2%, 0.6–2.1) |
| S1 | 859 | 588 (68.5%, 65.3–71.5) | 271 (31.5%, 28.5–34.7) | 0 (0.0%, 0.0–0.4) | 0 (0.0%, 0.0–0.4) |
| S2 | 859 | 604 (70.3%, 67.2–73.3) | 255 (29.7%, 26.7–32.8) | 0 (0.0%, 0.0–0.4) | 0 (0.0%, 0.0–0.4) |
| S3 | 859 | 604 (70.3%, 67.2–73.3) | 255 (29.7%, 26.7–32.8) | 0 (0.0%, 0.0–0.4) | 0 (0.0%, 0.0–0.4) |

## Structure-level operators (valid JSON)

| Arm | n | DETECTED | ACCEPTED_SAME | ACCEPTED_CHANGED | silent passes |
|---|---|---|---|---|---|
| S0 | 701 | 0 (0.0%, 0.0–0.5) | 639 (91.2%, 88.8–93.0) | 62 (8.8%, 7.0–11.2) | 0 (0.0%, 0.0–0.5) |
| S1 | 701 | 60 (8.6%, 6.7–10.9) | 592 (84.5%, 81.6–86.9) | 49 (7.0%, 5.3–9.1) | 3 (0.4%, 0.1–1.3) |
| S2 | 701 | 134 (19.1%, 16.4–22.2) | 529 (75.5%, 72.1–78.5) | 38 (5.4%, 4.0–7.4) | 0 (0.0%, 0.0–0.5) |
| S3 | 701 | 134 (19.1%, 16.4–22.2) | 529 (75.5%, 72.1–78.5) | 38 (5.4%, 4.0–7.4) | 0 (0.0%, 0.0–0.5) |

## Per operator and scanner (arm S3): DETECTED / ACCEPTED_SAME / ACCEPTED_CHANGED

| Operator | semgrep | pip-audit | gitleaks |
|---|---|---|---|
| truncate | 61 / 0 / 0 | 80 / 0 / 0 | 102 / 31 / 0 |
| delete_span | 45 / 30 / 0 | 23 / 58 / 0 | 129 / 13 / 0 |
| byte_flip | 29 / 51 / 0 | 26 / 47 / 0 | 109 / 25 / 0 |
| drop_key | 11 / 71 / 0 | 15 / 59 / 3 | 0 / 25 / 0 |
| type_swap | 20 / 59 / 0 | 24 / 46 / 0 | 1 / 35 / 0 |
| drop_element | 12 / 53 / 3 | 0 / 61 / 7 | 0 / 0 / 19 |
| empty_container | 17 / 56 / 2 | 26 / 41 / 4 | 8 / 23 / 0 |

## Accepted changed corruptions under S3 (all of them)

| Project | Scanner | Operator | Change | Verdict | Findings |
|---|---|---|---|---|---|
| flask-by-example | semgrep | drop_element | removed element 0 of results (1 elements before) | BLOCK -> BLOCK | 1 -> 0 |
| flask-by-example | semgrep | drop_element | removed element 0 of results (1 elements before) | BLOCK -> BLOCK | 1 -> 0 |
| flask-jwt-extended | pip-audit | empty_container | emptied dependencies/1/vulns (list) | BLOCK -> BLOCK | 37 -> 26 |
| flask-jwt-extended | gitleaks | drop_element | removed element 2 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-jwt-extended | gitleaks | drop_element | removed element 2 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-jwt-extended | gitleaks | drop_element | removed element 3 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-jwt-extended | gitleaks | drop_element | removed element 0 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-jwt-extended | gitleaks | drop_element | removed element 2 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-jwt-extended | gitleaks | drop_element | removed element 0 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-jwt-extended | gitleaks | drop_element | removed element 1 of root (5 elements before) | BLOCK -> BLOCK | 5 -> 4 |
| flask-oauthlib | pip-audit | drop_element | removed element 1 of dependencies/0/vulns (2 elements before) | BLOCK -> BLOCK | 4 -> 3 |
| flask-oauthlib | pip-audit | drop_element | removed element 1 of dependencies/0/vulns (2 elements before) | BLOCK -> BLOCK | 4 -> 3 |
| flask-oauthlib | pip-audit | drop_element | removed element 1 of dependencies/2/vulns (2 elements before) | BLOCK -> BLOCK | 4 -> 3 |
| flask-oauthlib | gitleaks | drop_element | removed element 4 of root (12 elements before) | BLOCK -> BLOCK | 12 -> 11 |
| flasky | semgrep | drop_element | removed element 1 of results (3 elements before) | INCOMPLETE -> INCOMPLETE | 3 -> 2 |
| git-webhook | semgrep | empty_container | emptied results (list) | BLOCK -> BLOCK | 3 -> 0 |
| git-webhook | pip-audit | drop_element | removed element 12 of dependencies/3/vulns (14 elements before) | BLOCK -> BLOCK | 45 -> 44 |
| git-webhook | pip-audit | empty_container | emptied dependencies/3/vulns (list) | BLOCK -> BLOCK | 45 -> 31 |
| git-webhook | pip-audit | drop_key | deleted key dependencies/3/vulns | BLOCK -> BLOCK | 45 -> 31 |
| git-webhook | pip-audit | drop_element | removed element 0 of dependencies/2/vulns (2 elements before) | BLOCK -> BLOCK | 45 -> 44 |
| git-webhook | pip-audit | drop_element | removed element 0 of dependencies/8/vulns (2 elements before) | BLOCK -> BLOCK | 45 -> 44 |
| git-webhook | pip-audit | drop_key | deleted key dependencies/2/vulns | BLOCK -> BLOCK | 45 -> 43 |
| git-webhook | gitleaks | drop_element | removed element 1 of root (6 elements before) | BLOCK -> BLOCK | 6 -> 5 |
| git-webhook | gitleaks | drop_element | removed element 1 of root (6 elements before) | BLOCK -> BLOCK | 6 -> 5 |
| git-webhook | gitleaks | drop_element | removed element 0 of root (6 elements before) | BLOCK -> BLOCK | 6 -> 5 |
| git-webhook | gitleaks | drop_element | removed element 2 of root (6 elements before) | BLOCK -> BLOCK | 6 -> 5 |
| git-webhook | gitleaks | drop_element | removed element 0 of root (6 elements before) | BLOCK -> BLOCK | 6 -> 5 |
| git-webhook | gitleaks | drop_element | removed element 1 of root (6 elements before) | BLOCK -> BLOCK | 6 -> 5 |
| microblog | semgrep | empty_container | emptied results (list) | BLOCK -> BLOCK | 1 -> 0 |
| microblog | pip-audit | drop_key | deleted key dependencies/43/vulns | BLOCK -> BLOCK | 100 -> 94 |
| microblog | pip-audit | empty_container | emptied dependencies/47/vulns (list) | BLOCK -> BLOCK | 100 -> 93 |
| nyaa | pip-audit | drop_element | removed element 0 of dependencies/53/vulns (1 elements before) | BLOCK -> BLOCK | 78 -> 77 |
| nyaa | pip-audit | empty_container | emptied dependencies/7/vulns (list) | BLOCK -> BLOCK | 78 -> 75 |
| nyaa | gitleaks | drop_element | removed element 1 of root (2 elements before) | BLOCK -> BLOCK | 2 -> 1 |
| nyaa | gitleaks | drop_element | removed element 0 of root (2 elements before) | BLOCK -> BLOCK | 2 -> 1 |
| traefik-manager | gitleaks | drop_element | removed element 1 of root (2 elements before) | INCOMPLETE -> INCOMPLETE | 2 -> 1 |
| traefik-manager | gitleaks | drop_element | removed element 0 of root (2 elements before) | INCOMPLETE -> INCOMPLETE | 2 -> 1 |
| traefik-manager | gitleaks | drop_element | removed element 0 of root (2 elements before) | INCOMPLETE -> INCOMPLETE | 2 -> 1 |
