# Drafts: maintainer reports

Post each from your own GitHub account. Before posting, read the issue named under "Check first"; if it already covers the problem, post the text as a comment there instead of opening a new issue.

---

## 1. pip-audit (github.com/pypa/pip-audit → Issues → New issue → Bug report)

**Check first:** search the open issues for "disable-pip" and "-r". On 9 December 2026 there was no issue about nested `-r` lines being skipped under `--disable-pip`.

**Title:** `--disable-pip` silently skips `-r` includes in requirements files and reports "No known vulnerabilities found"

**Body:**

### Bug description

When a requirements file only includes other files (`-r other.txt`) and pip-audit runs with `--no-deps --disable-pip`, the included files are not read. pip-audit audits zero dependencies, prints "No known vulnerabilities found" and exits 0, with or without `--strict`. Pointing pip-audit at the included file directly finds vulnerabilities.

### Reproduction steps

Using the public project miguelgrinberg/flasky at commit `3beedd640b9146b0bd65c8c2ecf402b01798bc33`, whose `requirements.txt` contains only:

```
-r requirements/heroku.txt
```

1. `pip-audit -r requirements.txt --no-deps --disable-pip --format json`
   → exit 0, `"dependencies": []`, stderr "No known vulnerabilities found"
2. Same command with `--strict` → same result (exit 0, zero dependencies)
3. `pip-audit -r requirements/heroku.txt --no-deps --disable-pip --format json`
   → exit 1, 3 dependencies, "Found 4 known vulnerabilities in 1 package"

### Expected behavior

Either follow `-r` includes under `--disable-pip`, as pip does in the default mode, or warn (and, under `--strict`, fail) when the include is not followed or when zero dependencies were collected.

### Likely cause

In `pip_audit/_dependency_source/requirement.py` (2.10.1), `_collect_from_files` calls `RequirementsFile.from_file(filename)`. In pip-requirements-parser, `from_file` has `include_nested=False` by default, so `-r` lines are not loaded, and they are not reported as invalid lines either. Passing `include_nested=True`, or warning when `rf.options` contains `-r`/`--requirement`, would avoid the silent result.

### Platform information

- pip-audit 2.10.1
- Python 3.13, ubuntu-24.04 (GitHub-hosted runner)

### Context

We found this while measuring how CI security gates behave when scanners lose coverage (a gate that reads only the exit code would pass this run). Thank you for pip-audit.

---

## 2. Semgrep (github.com/semgrep/semgrep → Issues)

**Check first:** read issue **#11443 "semgrep silently ignoring Python parsing errors"**. If it describes the same thing (Python syntax errors not reported), post part B below as a comment there with the reproduction, and open a new issue only for part A if it is not covered.

**Title (new issue, if needed):** `semgrep scan` exits 0 when it reports Python PartialParsing errors, and some syntax errors are recovered without any error

**Body:**

### Describe the bug

With Semgrep 1.180.0 and a local rule that matches `eval($X)`, we scanned six small Python files, each containing `eval(x)`:

| File | Content | Error in JSON `errors` | `eval` found |
|---|---|---|---|
| control.py | `def run(x):\n    return eval(x)` | no | yes |
| eval_before_error.py | the function, then `def broken(:\n    pass` | **no** | yes |
| eval_after_error.py | `def broken(:\n    pass`, then the function | **no** | yes |
| eval_inside_broken_function.py | `def run(x:\n    return eval(x)` | yes (PartialParsing) | **no** |
| eval_after_unclosed_string.py | `s = 'unterminated`, then the function | yes (PartialParsing) | yes |
| eval_after_bad_indent.py | `def run(x):\n  y = 1\n    return eval(x)` | **no** | yes |

A. `semgrep scan --config rules.yml --json .` exits **0** although the JSON lists two PartialParsing errors and one finding is lost (`eval_inside_broken_function.py`). With `--strict` it exits 3. In CI, a step that checks only the exit code passes.

B. Three files that CPython cannot parse produce no error at all, with or without `--strict` or `--verbose`. Their `eval` calls are still found, so no finding was lost here, but the scan does not record that these files were not fully parsed.

### To Reproduce

```
mkdir t && cd t
printf 'def run(x):\n    return eval(x)\n' > control.py
printf 'def run(x):\n    return eval(x)\n\ndef broken(:\n    pass\n' > eval_before_error.py
printf 'def broken(:\n    pass\n\ndef run(x):\n    return eval(x)\n' > eval_after_error.py
printf 'def run(x:\n    return eval(x)\n' > eval_inside_broken_function.py
printf "s = 'unterminated\n\ndef run(x):\n    return eval(x)\n" > eval_after_unclosed_string.py
printf 'def run(x):\n  y = 1\n    return eval(x)\n' > eval_after_bad_indent.py
cat > ../rules.yml <<'EOF'
rules:
  - id: eval-call
    pattern: eval($X)
    message: eval
    languages: [python]
    severity: ERROR
EOF
semgrep scan --config ../rules.yml --json --metrics=off . ; echo "exit $?"
semgrep scan --config ../rules.yml --json --metrics=off --strict . ; echo "exit $?"
```

### Expected behavior

A: a non-zero exit code by default when findings may have been lost to parse errors, or clear documentation that only `--strict` signals this (the GitLab analyzer notes suggest a change to exit code 3 for partial analysis in some versions; we saw 3 only with `--strict` in 1.180.0).
B: files that do not parse should be reported (for example as PartialParsing or in a "partially analyzed" list), even when the parser recovers.

### Environment

- Semgrep 1.180.0 (pip), Python 3.13, ubuntu-24.04 (GitHub-hosted runner)

### Context

Found while measuring how CI security gates behave when scanners lose coverage. Thank you for Semgrep.

---

## Verification

Both reproductions were run exactly as written above on a fresh GitHub-hosted runner (ubuntu-24.04, Python 3.13, semgrep 1.180.0, pip-audit 2.10.1), workflow run 48259048610 on the branch semester8-issue-repro, on 9 December 2026:

- Semgrep: default exit 0, `--strict` exit 3; errors: PartialParsing in eval_after_unclosed_string.py and eval_inside_broken_function.py; findings in all files except eval_inside_broken_function.py.
- pip-audit: `-r requirements.txt --no-deps --disable-pip` exit 0, 0 dependencies (same with `--strict`); `-r requirements/heroku.txt --no-deps --disable-pip` exit 1, 3 dependencies, 4 vulnerabilities in 1 package.
