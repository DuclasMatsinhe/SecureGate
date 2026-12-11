# Evidence-aware security gating for CI/CD pipelines: detecting silent passes when SAST, SCA and secret scanners fail — a study of Python projects on GitHub Actions

**Dharmendrasinh Zala** and **Duclas Argentina Francisco Matsinhe**

Department of Information and Communication Technology, Faculty of Engineering and Technology, Marwadi University, Rajkot, Gujarat, India

## Abstract

We study security gates for Python projects on GitHub Actions that decide whether code may proceed from three scanners: Semgrep (static analysis), pip-audit (software composition analysis) and Gitleaks (secret detection). A gate verifies code, so its own verdict needs verifying: if a scanner crashes, writes nothing or scans nothing, a gate that reads only exit codes can report PASS without evidence, a silent pass. In 249 public workflows that run one of these tools, the exit code alone decided in 81%, and none checked the scanner's reported execution status. We present SecureGate, which validates each scanner's evidence (execution, report, schema, exit-code consistency and coverage), returns PASS, BLOCK or INCOMPLETE, and offers five evidence-handling strategies. On designed faults injected around real scanner binaries, exit-code-only gating passed 17 of 37 faulted cells, and still passed 16 with the scanners' strict options; full validation passed one, a Semgrep parse failure the scanner does not report. On inputs we did not design, validation passed none of 72 faulted cells on eight pre-registered unseen projects and allowed no silent pass in 1,560 random corruptions of real reports, against 10 for exit-code-only gating. With a public rule pack on 13 real projects it returned INCOMPLETE for three, each where the scanner reported a coverage gap. Validation costs under 1 ms per run. The limits are one language, three tools and one continuous integration platform; a well-formed report from which findings were removed cannot be detected; and INCOMPLETE verdicts add alerts that teams must handle.

**Keywords:** Security gates, Continuous integration, DevSecOps, Static analysis, Fault injection, Verification evidence

## 1 Introduction

A security gate is only as trustworthy as the evidence it reads. DevSecOps guidance recommends running SAST, SCA and secret detection inside CI/CD pipelines and enforcing a policy on their results [1]. The gate that enforces this policy usually reads two things: each scanner's exit code and, sometimes, its report. Both can mislead. When a scanner crashes, times out, scans no files, or writes an empty report, it can appear as if it found nothing.

From the viewpoint of software quality, a security gate is a verifier. Like a test oracle, it decides whether observed results are acceptable [2], and like a test suite, its verdict means only as much as the evidence behind it [3]. We call a run a *silent pass* when the gate returns PASS although at least one required scanner did not produce valid evidence of a complete analysis: it did not run, ran but wrote no well-formed report, wrote a report that contradicts its exit code, or did not cover all of its input. A silent pass is a defect in the verification process, not in the code under review. Like a flaky test, whose outcome can change without any change to the code [4], [5], it makes a CI verdict depend on something other than the code being checked. This paper measures how often such defects occur and how far validating the evidence prevents them.

The consequences are visible in recent work. In a study of static security gates on LLM-generated code, the pipeline reached success in all 21 conditions while the scanners missed exploitable artefacts, and null scanner results were interpreted only after the runs [6]. In GitHub Actions, a crashed security tool and a genuine security block both surface as a failed check; in a taxonomy of 375 failed workflow runs, vulnerabilities reported by scanners form one failure category among 16 [7]. An evaluation of SCA tools includes only the successful runs of each tool [8], and a study running 24 analysers on 4,947 repositories through GitHub Actions completed analysis on 4,865, with 60 runs ending in a timeout, and reports its results over the completed runs [9]. Industry gates show the same gap: a GitLab issue reports that an approval policy set to fail closed showed a merge request as ready to merge when one of several scanners failed with `allow_failure: true` [10], and `semgrep ci` exits 0 on internal errors unless configured otherwise [11].

Mechanisms for an error state already exist: GitLab's `fallback_behavior`, which requires approval when policy rules cannot be evaluated [12], the OWASP gate's ERROR state, with its advice to block when a scanner report is missing [13], and the incomplete-scan exit code of AWS Automated Security Helper [14]. Silent failures in CI have been observed in industrial pipelines through reruns of green jobs [15] and catalogued as a CI bad practice [16], and a promotion gate that quarantines artefacts with insufficient evidence has been proposed [17]. What is missing is measurement: how public pipelines actually decide on scanner results, how often a gate silently passes when its scanners fail, which checks prevent it, and what those checks cost. This paper asks:

- **RQ1 (practice).** How do public CI workflows decide whether a scanner's result lets the build pass?
- **RQ2 (failure modes).** Which scanner faults make an exit-code-only gate report PASS?
- **RQ3 (effectiveness).** How far do evidence-validation strategies reduce silent passes, on designed faults, on unseen projects and on random corruption of real reports, and how accurately do they name the cause?
- **RQ4 (cost).** Do they add false blocks or false INCOMPLETE verdicts, lose true blocks, or add run time?
- **RQ5 (partial failure).** When one scanner fails, are the genuine findings of the others kept?

We make four contributions:

- **A survey of 300 public GitHub workflows** that run Semgrep, Gitleaks or pip-audit. In 81% of the 249 that run the tool directly the exit code alone decides; 3 check that the report exists or parses, and none checks the scanner's reported execution status.
- **SecureGate**, an open evidence-aware gate for GitHub Actions, released as a reusable Action, with three verdicts (PASS, BLOCK, INCOMPLETE), an 11-category failure taxonomy, five evidence-handling strategies selectable by policy, and a schema-checked run manifest for every decision.
- **An evaluation in two parts.** A verification of the design against a catalogue of ten fault classes (F1–F10) realised for Semgrep, pip-audit and Gitleaks, with expected outcomes recorded in a hashed protocol before the final run (one of them, for a Semgrep syntax error, after a pilot had shown the behaviour); a comparison with a hardened exit-code baseline that enables the scanners' own strict options; and three tests on evidence we did not design: a pre-registered transfer to eight unseen public projects, the public p/python rule pack on 13 real projects, and 1,560 random corruptions of real scanner reports.
- **A replication package:** the gate, harnesses, recorded scanner outputs, per-run manifests and CI workflows with pinned versions.

Section 2 reviews related work. Section 3 describes SecureGate. Section 4 gives the experimental method and Section 5 the results. Section 6 discusses them, Section 7 examines threats to validity, ethics, and sustainability, and Section 8 provides the conclusion.

## 2 Related work

Prior work has integrated scanners into pipelines and measured scanner accuracy, but has not measured how gates behave when the scanners themselves fail.

### 2.1 Scanner output as evidence

Scanners show their result in two ways. The exit code is coarse and tool-specific: Semgrep exits 0 even when it has findings unless it runs with `--error` [18] or as `semgrep ci` [11]; Gitleaks uses exit code 1 both for leaks and for errors [19]; and pip-audit documents exit code 1 only for vulnerabilities, with dependency-collection failures failing the audit only under `--strict` [20], although in our runs it also exited 1 when dependency resolution failed (EXP-00, EXP-08). Reports provide more: Semgrep's JSON provides scanned and skipped paths and errors, pip-audit's provides every audited dependency with any skip reason, and Gitleaks logs provide how many commits it scanned. The SARIF 2.1.0 standard gives each run an array of `invocations` objects, each with an `executionSuccessful` flag and `toolExecutionNotifications`, and an informative appendix describes how a consumer can detect an incomplete result set [21]. The reports often provide the information the gate needs; the question is whether gates read it.

### 2.2 Security gates in CI/CD pipelines

Combining SAST, SCA and secret detection in one pipeline is established practice [1], [22], [23]. FaaSGuard gates serverless deployments on SAST, SCA, secret and policy checks and is described as fail-closed; it injects infrastructure and traffic faults, but scanner crashes and missing reports are not discussed [22]. Voggenreiter et al. aggregate findings from several tools in industrial DevOps but do not gate on them [23]. Zampetti et al. studied how open-source projects use static analysis in CI [24], and later listed a build that succeeds although a task failed among CI bad practices [16]. Aïdasso et al. studied reruns among 142,387 jobs from 81 industrial GitLab projects to locate silent failures (green jobs that failed, at least partly, to do their work), and in 92 public GitLab issues found 11 kinds of silent failure, including security scans that failed while the job still passed [15]; their study is observational and evaluates no gate logic. Developers restart at least 1.72% of CI builds, mostly after failures caused by tests, network problems or limits such as timeouts [25].

Nogueira and Resende evaluate policy-as-code reused across CI/CD and Kubernetes admission control on synthetic fixtures and exclude malformed input from the analysis [26]. Bedjaoui et al. evaluate static security gates on LLM-generated code; their pipeline reached success in all 21 conditions, and whether each scanner had read its input was established after the runs from the tools' own records (file and line counts, enabled rules, packages scanned), to interpret null results [6]. GitLab [12] defines a fail-closed fallback for policy rules that cannot be evaluated, and OWASP [13] and AWS Automated Security Helper [14] define an error or incomplete gate state; OWASP also warns that a severity-only gate passes when a scanner never ran. These are documented mechanisms, not evaluated ones. Tan et al. propose an allow, quarantine or block promotion gate for LLM pipelines that quarantines artefacts with insufficient evidence; it is a design without experiments [17].

### 2.3 Accuracy and reliability of security scanners

Detector-level studies are many: the best Java SAST tool found 12.7% of 165 real CVEs [27], even the best single C analyser missed 47–80% of vulnerabilities, depending on the setting [28], Python SAST tools are studied in [29], secret detectors in [30] and SCA tools in [8], [31]. Eight of twelve static analysers behave nondeterministically [32]. Failed scans are excluded from results rather than studied [8], [9]: Hashmat et al. completed analysis on 4,865 of 4,947 repositories, 60 runs ending in a timeout [9]. Zheng et al. classify why GitHub Actions workflows fail and list scanner-reported vulnerabilities as one cause [7]; the check status itself does not say whether a tool broke or found a problem.

### 2.4 Execution integrity and fault-based evaluation

Supply-chain frameworks attest which steps ran and what they produced: in-toto links each step's inputs and outputs in signed metadata [33], and SLSA specifies provenance for build artefacts [34]. An attestation can show that a scanner step ran, but not that the scanner analysed its input, so it complements evidence validation rather than replacing it. Our method follows fault injection and robustness testing, which judge a system by its response to deliberately injected faults and exceptional inputs [35], [36], and mutation analysis, which seeds small, operator-defined syntactic changes to measure whether checks detect them [37]; EXP-06 adapts this idea to scanner reports.

### 2.5 Reliability of verification as a quality concern

Software-quality research treats the reliability of verification as a quality concern in its own right. Test suites are judged by adequacy criteria such as coverage [3], practitioners link the quality attributes of test cases and suites to their confidence in testing [38], and mutation testing measures whether a suite detects seeded faults [37], [39]. Continuous integration adds time pressure and non-determinism: test runs must be prioritised within tight budgets [40], and flaky tests make outcomes depend on more than the code [4], [5]. Static analysis rules are themselves hard to write correctly [41], and pipeline architectures keep adding security steps [42]. These studies do not ask whether a security gate's verdict rests on valid evidence, which is the question this paper addresses.

### 2.6 Positioning of this study

Table 1 places the closest work against the properties this study needs.

*Table 1. Closest work compared with this study.*

| Work | Multi-scanner gate | Scanner failure handled | Fault injection | False-block rate reported |
| --- | --- | --- | --- | --- |
| Bedjaoui et al. 2026 [6] | Several gate types, one scanner per condition; no combined verdict | Null results classified after the runs from tool evidence | No | No |
| FaaSGuard 2025 [22] | Yes | Fail-closed for findings; scanner failure not discussed | Infrastructure and traffic faults, not scanner faults | Partly: precision of its gates and legitimate traffic lost; not under scanner failure |
| Nogueira & Resende 2026 [26] | Policy only | Malformed input excluded | No | Yes (synthetic fixtures) |
| Voggenreiter et al. 2024 [23] | Findings management, no gate | No | No | No |
| Zheng et al. 2026 [7] | Not a gate study | Scanner findings one failure type; tool breakage not separated | No | No |
| Aïdasso et al. 2025 [15] | Not a gate study (all CI jobs) | Silent failures observed via reruns | No | No |
| Tan et al. 2026 [17] | Promotion gate (design) | Quarantine on insufficient evidence | No | No |
| Li / Lipp / Liu [27], [28], [29] | Single tool | Handling of failed runs not reported | No | Detector level only |
| GitLab [12], OWASP [13], AWS ASH [14] | Yes | OWASP error state and ASH incomplete-scan exit code defined, not evaluated; GitLab fallback covers rules that cannot be evaluated | No | No |
| SARIF 2.1.0 [21] | Report format, not a gate | Execution status defined; consumers decide | No | No |
| in-toto [33], SLSA [34] | Attestation, not a gate | Records that a step ran, not what it covered | No | No |
| **This study** | **Yes (3 scanners)** | **Validated and labelled** | **Yes (F1–F10 and random corruption)** | **Synthetic controls; false INCOMPLETE on 13 real projects** |

To our knowledge, no study injects scanner faults into a multi-scanner gate and measures silent passes, cause labelling and false blocks across handling strategies, or measures how public workflows decide on scanner results. Silent failures have been observed [15], evidence-gated states proposed [17] or implemented in tooling [14], blocking on a missing report recommended [13] and an execution-status field standardised [21], but none has been compared under controlled faults. On 9 December 2026 we searched Scopus (title, abstract and keywords), IEEE Xplore (all metadata) and Google Scholar for 2016–2026, and the ACM Digital Library (abstracts, ACM Full-Text Collection), with strings that combine a pipeline term, a gate or scanner term and a failure or evaluation term (exact strings and per-query counts in the supplementary material). The 14 queries returned 178 records, 165 after removing duplicates, and we screened all of them by title and abstract. None measured how a security gate decides when its scanners fail; the closest inject faults into the application under test rather than the scanners [43], or tune gate thresholds without considering scanner failure [44].

## 3 The SecureGate approach

SecureGate treats each scanner's output as evidence that must be validated before its findings are trusted, and gives INCOMPLETE when required evidence fails validation. It is a Python 3.13 package (`security_engine`, standard library only) run as a CLI in GitHub Actions; Figure 1 shows one run.

[embedded content: Figure 1. SecureGate pipeline for one run · 6 steps]

### 3.1 Policy, scanner execution and evidence validation

A TOML file sets the strategy, the blocking severity threshold (per scanner if needed), which scanners are required, per-scanner timeouts, pinned rule sources and expiring suppressions. It is validated strictly; an invalid policy stops the run with exit code 3. Its canonical SHA-256 is recorded in every manifest.

SecureGate starts each scanner directly, not through a shell, and stops it after the time limit set in the policy. When it stops a scanner, it also stops every process that scanner started. Raw reports go to a fresh folder per run, so a report left by an earlier run can never be read as current evidence.

One adapter per scanner knows its success exit codes, report location, report schema, how its exit code relates to its findings, and how it reports coverage. Validation assigns the first failing category of the taxonomy in Table 2, or VALID. Semgrep skips caused by analysis failures count as partial coverage; deliberate skips (ignore files, other languages) do not. Gitleaks coverage is read from its log (commits scanned, "not a git repository").

*Table 2. Evidence failure taxonomy, in the order checks are applied.*

| Category | Meaning |
| --- | --- |
| TOOL\_MISSING | Executable not found |
| LAUNCH\_ERROR | Process could not start |
| TIMEOUT | Killed after the policy timeout |
| NONZERO\_EXIT | Exit code outside the tool's success codes |
| NO\_OUTPUT | Report missing or empty |
| INVALID\_JSON | Report is not valid JSON (e.g. truncated) |
| SCHEMA\_INVALID | JSON lacks the tool's expected structure |
| INCONSISTENT\_EXIT | Exit code contradicts the report (e.g. "findings" with none listed) |
| NO\_COVERAGE | The tool scanned nothing |
| PARTIAL\_COVERAGE | Part of the input failed to be analysed |
| ENGINE\_ERROR | The gate itself failed (never results in PASS) |

### 3.2 Evidence-handling strategies and verdict computation

The strategy decides which checks run and what invalid evidence becomes (Table 3). Only the policy changes between strategies, never the code path. The fault classes of Section 4 were designed together with these checks, so how each strategy handles them is largely set by which checks it enables: the designed-fault experiment verifies that the implementation does what the design says. The experiments whose inputs we did not design (Section 4) test whether the checks also hold outside that catalogue. S3P is a fifth strategy: S3 plus the optional parse check described below.

*Table 3. Evidence-handling strategies.*

| Strategy | Checks applied | Invalid evidence becomes |
| --- | --- | --- |
| S0 | execution, exit code (no report checks: only a failed execution is invalid) | BLOCK |
| S1 | + report present, valid JSON, valid schema | BLOCK |
| S2 | + exit-code consistency, coverage | BLOCK |
| S3 | same checks as S2 | INCOMPLETE |
| S3P | S3 + independent CPython parse check of the files Semgrep lists as scanned | INCOMPLETE |

If a scanner ran correctly and reported a finding at or above the threshold, the verdict is BLOCK. Under strategy S3, if any required scanner failed validation, the verdict is INCOMPLETE. Findings from scanners that did work still appear as reasons to block, and any findings recovered from a failed scanner's output are kept but labelled as untrusted. Even if the policy turns INCOMPLETE into a warning, a confirmed finding from a scanner that worked still fails the job. The verdict is a deterministic function of the evidence and the policy, which the test suite checks; pip-audit's live advisory data make the evidence itself depend on the date. Exit codes are 0 (PASS), 1 (BLOCK), 2 (INCOMPLETE) and 3 (invalid policy); in CI the exit code alone decides whether the job, and therefore the Docker build, continues.

Formally, let $S$ be the set of enabled scanners and $R \subseteq S$ the required ones. For each scanner $i$, $e_i$ is its evidence category (VALID or one of the failure categories in Table 2), $F_i$ its findings and $\tau_i$ its blocking threshold. The blocking findings and the required scanners with invalid evidence are

$$B = \{\, f \in \textstyle\bigcup_{i \in S} F_i : f \text{ not suppressed},\ \operatorname{sev}(f) \ge \tau_i \,\} \qquad\qquad (1)$$

$$I = \{\, i \in R : e_i \neq \text{VALID} \,\} \qquad\qquad (2)$$

Under S3 the verdict is

$$V = \begin{cases} \text{INCOMPLETE} & \text{if } I \neq \emptyset \\ \text{BLOCK} & \text{if } I = \emptyset \text{ and } B \neq \emptyset \\ \text{PASS} & \text{otherwise} \end{cases} \qquad\qquad (3)$$

and under S0–S2 it is

$$V = \begin{cases} \text{BLOCK} & \text{if } I \neq \emptyset \text{ or } B \neq \emptyset \text{ or } X \neq \emptyset \\ \text{PASS} & \text{otherwise} \end{cases} \qquad\qquad (4)$$

where $X$ is empty except under S0, where it holds the scanners whose exit code signals findings that their report does not show. The strategies therefore differ only in which checks can make $e_i \neq \text{VALID}$ (Table 3) and in what a non-empty $I$ becomes. Under S3 with on_incomplete = warn, an INCOMPLETE run exits with code 0 only if $B = \emptyset$, so a confirmed finding always fails the job.

### 3.3 Independent parse check

Semgrep's parser recovers from syntax errors without reporting them, so a file it could not fully analyse can be listed as scanned with no error (EXP-00). When the policy enables the parse check (S3P), every Python file that Semgrep lists as scanned is parsed with CPython; a file that cannot be parsed gives PARTIAL\_COVERAGE. Only files Semgrep itself lists are checked, so its ignore rules are respected. The check does not read scanner evidence, and CPython 3's grammar need not match the project's: Section 5 shows that it flags Python 2 files that Semgrep does analyse. It is therefore off by default and evaluated separately.

### 3.4 Traceability and packaging

Each run writes a JSON manifest (schema version 1.2, validated by a JSON Schema) holding the engine version, target commit, policy hash, scanner versions and full commands, rule-source hashes, the checks applied, per-scanner evidence status and coverage, findings, the verdict with its reasons, and separate timings for scanner execution, evidence validation and decision. Secrets and home paths are redacted from every output file, and the experiment workflows refuse to store any output that still matches a GitHub-token or AWS-key pattern (apart from AWS's two published documentation example keys).

SecureGate is also released as a reusable GitHub Action that a repository adds with a few lines of workflow YAML. A self-test workflow checks the expected decision for a clean project (PASS), a SAST, an SCA and a secret finding (BLOCK), a missing scanner with and without another finding (INCOMPLETE), an invalid policy (exit 3), and use of the Action by reference from another workflow. In the project's own pipeline the gate runs after the tests and before the Docker build, so BLOCK and INCOMPLETE stop the build.

## 4 Research methodology

### 4.1 Experimental overview

The evaluation has two parts (Table 4). The first verifies the design: ten fault classes that we defined are injected into the three scanners at three levels (EXP-02), with the expected outcome of every cell recorded before the final run. Because the faults and the checks were designed together, these results show that the implementation behaves as designed, not that the checks generalise. The second part tests the design on inputs we did not design: a pre-registered transfer to eight unseen projects (EXP-03), the public p/python rule pack on all thirteen real projects (EXP-05), and random corruption of the real reports that EXP-05 recorded (EXP-06). A hardened exit-code baseline (EXP-08) checks whether S0 is a fair representative of exit-code gating. A survey of public workflows (EXP-04) measures how gates decide in practice.

*Table 4. Experiments, inputs and units of analysis.*

| Experiment | RQ | Inputs | Strategies | Unit |
| --- | --- | --- | --- | --- |
| EXP-04 workflow survey | RQ1 | 300 public workflow files from GitHub code search | – | workflow file |
| EXP-02 designed faults | RQ2–RQ5 | F1–F10 at L1 (simulated, 59 cells), L2 (real binaries, synthetic projects, 46 cells) and R (5 real projects, F2/F4/F7, 50 cells) | S0–S3; S3P at L2 and R | cell, 10 runs |
| EXP-03 transfer (pre-registered) | RQ3 | 8 unseen real projects, F2/F4/F7 (80 cells) | S0–S3P | cell, 10 runs |
| EXP-05 realistic rules | RQ4 | 13 real projects, p/python pack, no injected fault | S0–S3P | project, 3 scans |
| EXP-06 random corruption | RQ3 | 1,560 random corruptions of 39 real reports from EXP-05 | S0–S3 | corrupted report |
| EXP-08 hardened baseline | RQ2 | EXP-02 L2 and R cells and EXP-03 H cells | S0, S0+ | cell, 3 runs |

### 4.2 Experimental setup

Semgrep 1.180.0 (SAST), pip-audit 2.10.1 (SCA) and Gitleaks 8.30.1 (secrets, release binary checked against its SHA-256), on GitHub-hosted ubuntu-24.04 runners with Python 3.13. All GitHub Actions are pinned to commit SHAs. In EXP-02 and EXP-03 Semgrep uses two local probe rules (`eval` and `pickle.loads`) kept outside the targets, so that verdicts do not depend on a registry pack that changes over time; EXP-05 uses the public p/python pack instead. pip-audit audits pinned requirements as written (`--no-deps --disable-pip`), without dependency resolution or package builds. We chose this so that audits are fast, reproducible and independent of building old packages; typical CI usage instead installs the project and audits the resulting environment, including transitive dependencies. Its vulnerability data are queried live, so each run's date is its audit date.

### 4.3 Preliminary study (EXP-00)

Before the main experiments, we ran the three scanners on 26 prepared cases: 10 where the correct result was known and 16 designed to make a tool fail. We used what we observed to build the fault catalogue. Three observations affected the design. First, Gitleaks returned exit code 0 and an empty report when the target folder was not a git repository, so it reported success without scanning anything. Second, with default settings, pip-audit and Gitleaks returned exit code 1 both when they found a problem and when they crashed. Third, Semgrep did not report any error for a Python file that contained a syntax error.

### 4.4 Fault model and evaluation levels

Table 5 contains the ten fault classes and the category the gate is expected to assign to them, recorded before the final run.

*Table 5. Fault classes and expected evidence category.*

| ID | Fault | Expected category |
| --- | --- | --- |
| F1 | Executable missing | TOOL\_MISSING |
| F2 | Crash: unexpected exit code, no report | NONZERO\_EXIT |
| F3 | Hang past the timeout | TIMEOUT |
| F4 | Report not written (exit 0) | NO\_OUTPUT |
| F5 | Empty or whitespace-only report | NO\_OUTPUT |
| F6 | Schema-invalid report (`{}`) | SCHEMA\_INVALID |
| F7 | Report truncated at 50% of its bytes | INVALID\_JSON |
| F8 | Scanned nothing | NO\_COVERAGE |
| F9 | Part of the input failed or was skipped | PARTIAL\_COVERAGE |
| F10 | Exit code inconsistent with the report | INCONSISTENT\_EXIT or NONZERO\_EXIT |

The three levels are never pooled. L1 (simulated) replays real outputs recorded in EXP-00 at the adapter boundary with deterministic edits for each fault; no scanner runs, so L1 checks the decision logic and largely reproduces L2 by construction. L2 (real binaries) runs the real scanners through the SecureGate CLI on synthetic projects created at run time. R (real projects) runs the same binaries on five public Python projects pinned to a commit and fetched read-only. At L2 and R, F1 uses a non-existent executable path, and F2–F7 and F10 use wrapper executables around the real tool: a crash; a hang past a 3 s timeout; exit 0 without running the tool, so no report (F4); a whitespace-only report; `{}`; output cut at 50%; an exit code that contradicts the report. F8–F10 are also induced by real inputs: a project with no Python files, a folder that is not a git repository, an empty requirements file, a file with a syntax error, a pinned requirement absent from PyPI, and an invalid Gitleaks configuration.

### 4.5 Experimental units, metrics and protocol

A cell is one target, fault and set of faulted scanners. Controls at L2: three clean projects (expected PASS) and six with a known finding (`eval()`, `pickle.loads()`, `urllib3==1.26.5`, `jinja2==2.10`, and a GitHub-token-shaped and an AWS-key-shaped string generated at run time), each expected BLOCK; L1 has one clean and three known-finding cells. Fault cells inject one fault class into one or all three scanners. Partial-failure cells inject a fault into one scanner while another holds a known finding: 6 at L2 and 24 at L1. At R, F2, F4 and F7 are applied to each scanner of each project, and each unmodified project is run as an observed baseline with no ground truth. L1 has 59 cells, L2 46 and R 50. Strategies: S0–S3 at every level, and S3P at L2 and R.

The unit of analysis is the cell, because cells are designed and deterministic; repetitions only test stability. Silent-pass rate (SPR, cells): faulted cells whose modal verdict is PASS, over all faulted cells. Correct cause (CC, cells): faulted cells that got INCOMPLETE with the expected category. Run-level metrics: misattributed BLOCK (MAB), runs with a fault and no finding anywhere that got BLOCK; false-block rate (FBR), clean-control runs not given PASS; true-block rate (TBR), known-finding runs given BLOCK; finding preservation (FPP), partial-failure runs that list the known finding as a blocking reason. Because the cells are a designed set, not a sample, these rates describe the catalogue: they depend on how many cells each fault class has and do not estimate how often gates fail in practice. We therefore report counts, give no confidence intervals for designed cells and do not test differences between strategies for significance. Wilson 95% confidence intervals [45] are given only where the unit is randomly sampled: the survey files (EXP-04) and the corruptions (EXP-06). Overhead is the evidence-validation time measured inside the engine, separately from scanner execution, as a median over runs without an injected fault.

A harness writes every cell with its expected verdict and category to a protocol file; the protocol's SHA-256 is committed before the final run, and the harness refuses to run a protocol that differs. The protocol was fixed by the authors, without external review, after a pilot (EXP-01, 844 runs, run twice) whose results changed some fault realisations; Section 7 lists the changes and their reasons. Each cell runs under each strategy of its level 10 times, in parallel GitHub Actions shards. Every manifest is validated against the JSON Schema and archived with its policy and raw scanner output, and one analysis script computes every number reported.

### 4.6 Generalisation to unseen projects (EXP-03)

The five R projects were also used while the method was developed. EXP-03 repeats level R unchanged (same harness file, engine, strategies, scanners, rules and faults F2, F4, F7; 10 repetitions) on eight public Flask projects not used before, as level H: 8 unmodified and 72 faulted cells. The projects were the first eight results of one recorded GitHub search (Flask, Python, 200–5,000 stars, not archived, sorted by stars) with a fully pinned root requirements file, 10–300 Python files and no earlier use in this study; only requirements files and file counts were inspected before selection. Six predictions with refutation conditions (Table 7) were archived on Zenodo before the run (doi:10.5281/zenodo.24456056) and are decided by a script tested beforehand on the EXP-02 data. The predictions are low-risk by design: they test whether the implementation transfers to new code, dependencies and histories, not a new hypothesis. In particular, P3 restates the exit-code rule that defines S0 (a faulted cell passes exactly when the faulted scanner exits 0 under the fault and the other two exit 0 on the unmodified project), so its confirmation checks the harness, not S0's quality.

### 4.7 Survey of public workflows (EXP-04)

On 1 December 2026 we searched GitHub code for workflow files (`path:.github/workflows`) that mention each tool. The search API returns the first 1,000 of 22,848 (Semgrep), 72,128 (Gitleaks) and 29,184 (pip-audit) hits in best-match order; from these we drew 100 non-fork files per tool at random (seed 20261201) and read each from its repository's default branch, where all 300 were still the searched version. A static classifier assigns each file one category: the tool cannot fail the job (`continue-on-error`, `|| true`, `--exit-code 0`); the exit code alone decides; the exit code decides and the report is uploaded but not read; a later step reads the report; or the tool is not run directly in the file (only mentioned, or run through a script, local action or reusable workflow). It also flags explicit checks that the report exists, is non-empty or parses, and checks of the scanner's execution status. The sample is therefore random only within the first 1,000 hits that GitHub ranks highest for each tool; the ranking is not documented and may favour popular or recently changed repositories, so the results describe that frame, not all workflows. We labelled 30 files by hand to develop the classifier and a further 20, blind, to validate it.

### 4.8 Realistic rule pack and random corruption (EXP-05, EXP-06)

EXP-05 runs Semgrep with the public p/python pack (151 rules, downloaded once and pinned by SHA-256), together with the same pip-audit and Gitleaks, on all 13 real projects with no injected fault. Each project is scanned three times with the real binaries; each scan's recorded outputs are replayed through the engine under all five strategies, so that the strategies judge identical evidence, and the replayed S3P verdict is checked against the live one. With no injected fault, any non-VALID evidence category is a candidate false alarm whose cause we examine. A probe of five small files, one in Python 3 and four in Python 2 (a print statement, `except X, e`, an exec statement, backticks), each containing `eval(x)`, tests whether Semgrep analyses Python 2.

EXP-06 corrupts the 39 real reports recorded in EXP-05 (first repetition). Each report is corrupted 40 times (seed 20261201) by one of seven operators chosen at random: three byte-level (truncate, delete a span of 1–64 characters, change one character) and four that keep valid JSON (delete a key, change a value's type, delete a list element, empty a list or object). The scanner's exit code and the other two scanners stay as recorded. Each of the 1,560 corrupted runs is judged under S0–S3 against the same strategy on the uncorrupted recording: detected (evidence not VALID), accepted with the same decision (same verdict and finding count), or accepted with a changed decision; a silent pass is an accepted change whose verdict became PASS. S3P is not included because its check reads source files, not reports.

### 4.9 Hardened baseline (EXP-08)

Scanners offer options that make their exit codes stricter. S0+ keeps S0's rule, that the exit code alone decides, but runs Semgrep with `--strict --error` and pip-audit with `--strict`; Gitleaks already uses a distinct leak exit code in every strategy. S0 and S0+ were run on the same 37 faulted L2 cells and their controls, the 45 R cells and the 72 H cells, three times each, with the same binaries. Two further checks re-examined claims from EXP-00 and EXP-05: pip-audit on flasky with and without `--no-deps --disable-pip`, and Semgrep on six small files in which an `eval` call sits before, after or inside different syntax errors.

### 4.10 Use of generative AI

An AI assistant (Claude, Anthropic) was used throughout this work: to write and test code for the gate, the experiment harnesses, the analysis scripts and the CI workflows; to help search and summarise literature and check the references against their sources; to carry out a critical review of an earlier draft, whose points this version addresses; and to draft and edit the text of this paper. The research questions, the decisions recorded in the project's decision log, and the approval of the protocols before the final runs were made by the authors. All reported numbers are produced by the released scripts from the archived run data, not written by hand. The code is checked by an automated test suite (174 tests) that traces every requirement to at least one test, and the gate's decisions were checked against expected outcomes recorded before each final run. The authors reviewed the code, results and text, and take full responsibility for the content of this paper.

## 5 Results

Results are reported once each, in the order of the research questions. All verdicts were stable: every cell–strategy pair of EXP-02 (716) and EXP-03 (400) gave the same verdict in all 10 repetitions, and every EXP-05 project gave the same verdict in all three scans and in two separate workflow runs; this is not repeated below. Workflow run identifiers are listed under Data availability.

### 5.1 RQ1: Decision logic of public workflows

Of the 300 sampled workflow files, 249 run the tool directly; 48 run it only through a script, local action or reusable workflow, or only mention it, and 3 are not valid YAML. In 202 of the 249 (81.1%, 95% CI 75.8–85.5%) the exit code alone decides; excluding the 45 files in which the tool cannot fail the job, it decides in 202 of 204 (99.0%): 171 do nothing else with the report and 31 upload it, for example as SARIF to code scanning, without reading it. In 45 (18.1%) the tool cannot fail the job at all, for example through `continue-on-error` or `|| true`. Two read the report in a later step, 3 (1.2%) check explicitly that the report exists, is non-empty or parses, and none (0/249, CI 0–1.5%) checks the scanner's reported execution status. In 20 of the 81 Semgrep files, findings alone cannot fail the job, because `semgrep scan` runs without `--error`. The classifier agreed with the hand labels on 17 of 20 blind files (85%, CI 64–95%); all three disagreements were files it counted as gating that do not gate, so it overstates rather than understates gating. Exit-code-only gating, our S0, is the common practice, not a straw man.

### 5.2 RQ2: Failure modes of exit-code-only gating

With real binaries on synthetic projects (L2), S0 silently passed 17 of 37 faulted cells (45.9%; Table 6): every fault that leaves the exit code at 0, which by its definition S0 cannot see, except in partial-failure cells, where another scanner's finding blocked the run. These are a report never written (F4), empty (F5), schema-invalid (F6) or truncated (F7), for every scanner, and every no-coverage (F8) and partial-coverage (F9) case. Missing executables, crashes and hangs (F1–F3) were stopped by every strategy, but under S0–S2 as BLOCK, indistinguishable from a finding. Simulation (L1) shows the same pattern (S0: 17 of 55 cells). Hardening the exit code does not remove these cases (EXP-08): with Semgrep's and pip-audit's strict options, S0+ still passed 16 of the 37 L2 cells, 10 of 45 at R and 9 of 72 at H, the same cells as S0 except one. It removed only the pip-audit partial-coverage cell, where `--strict` turns a skipped requirement into exit code 1. The report faults (F4–F8) occur after the scanner has exited 0, so no scanner option can change the exit code, and in the Semgrep F9 cell Semgrep reported no error to act on. S0+ blocked no clean control (0/9 runs), blocked every known finding, and gave the same verdict in all three runs of every cell.

*Table 6. Faulted cells whose modal verdict was PASS, by fault class and strategy (real binaries, synthetic projects, L2). Values are cell counts; lower is better.*

| Fault | Cells | S0 | S1 | S2 | S3 | S3P |
| --- | --- | --- | --- | --- | --- | --- |
| F1 executable missing | 5 | 0 | 0 | 0 | 0 | 0 |
| F2 crash | 4 | 0 | 0 | 0 | 0 | 0 |
| F3 hang past timeout | 4 | 0 | 0 | 0 | 0 | 0 |
| F4 report not written | 4 | 3 | 0 | 0 | 0 | 0 |
| F5 empty report | 3 | 3 | 0 | 0 | 0 | 0 |
| F6 schema-invalid report | 4 | 3 | 0 | 0 | 0 | 0 |
| F7 truncated report | 4 | 3 | 0 | 0 | 0 | 0 |
| F8 nothing scanned | 3 | 3 | 3 | 0 | 0 | 0 |
| F9 part not scanned | 2 | 2 | 2 | 1 | 1 | 0 |
| F10 exit code contradicts report | 4 | 0 | 2 | 0 | 0 | 0 |
| **All faulted cells** | **37** | **17** | **7** | **1** | **1** | **0** |

### 5.3 RQ3: Effectiveness of evidence validation

On designed faults at L2, silent passes fell from 17 of 37 faulted cells under S0 (45.9%) to 7 under S1 (18.9%), 1 under S2 and S3 (2.7%) and none under S3P (Figure 2); at L1, from 17 to 7 to 0 of 55. S1's schema checks catch broken reports but not coverage faults or an exit code that contradicts its report (F8–F10), which need S2; S2 and S3 stop exactly the same cells. Under S3, 36 of 37 faulted L2 cells got INCOMPLETE with the expected category, and every faulted cell at L1, R and H did. The one miss is the Semgrep syntax-error case (F9): Semgrep lists the file as scanned and reports no error, so the protocol predicted a pass under S2 and S3 while keeping PARTIAL\_COVERAGE as the ground truth; only S3P catches it. For F10 the protocol accepted either INCONSISTENT\_EXIT or NONZERO\_EXIT: the pip-audit and Gitleaks cells got INCONSISTENT\_EXIT, while the Semgrep cell and the real-input Gitleaks cell (an invalid configuration) got NONZERO\_EXIT, because their exit code is not one of the tool's success codes.

[embedded content: Figure 2. Share of faulted cells whose modal verdict was PASS, by strategy and level (EXP-02; 37 cells at L2, 45 at R, 55 at L1; 10 runs per cell)]

On the five real projects (R), S0 passed 10 of 45 faulted cells (22.2%) and S1–S3P none. The lower S0 rate reflects masking, not safety: four projects have 61–189 known-vulnerability findings in their pinned dependencies, so a fault in Semgrep or Gitleaks hides behind pip-audit's BLOCK. Conversely, when the pip-audit wrapper exited 0 without running the tool (F4), S0 passed all five projects, including those four: by construction of F4, the gate never saw their findings.

In the transfer to eight unseen projects (EXP-03), all six predictions held (Table 7). S1, S2, S3 and S3P passed none of the 72 faulted cells, and S3 named an expected cause in all 72. S0 passed 9 (12.5%), exactly the cells its exit-code rule predicts: every F4 and F7 cell of the one project whose unmodified state passes (cookiecutter-flask), and F4 on pip-audit (two projects) or Gitleaks (one) where the other scanners found nothing. The other seven projects were blocked by real findings under every strategy, which again masks scanner faults under S0.

*Table 7. EXP-03 pre-registered predictions and outcomes (72 faulted and 8 unmodified cells, 10 repetitions).*

| Prediction | Refuted if | Observed | Result |
| --- | --- | --- | --- |
| P1: no silent pass under S3 or S3P | any faulted cell passes | S3 0/72, S3P 0/72 | Confirmed |
| P2: no silent pass under S1 or S2 | any faulted cell passes | S1 0/72, S2 0/72 | Confirmed |
| P3: S0 outcome follows from unmodified exit codes | any cell differs from the rule | 72/72 as predicted (9 silent passes) | Confirmed |
| P4: S3 names an expected cause | fewer than 69/72 | 72/72 | Confirmed |
| P5: verdicts consistent over repetitions | fewer than 396/400 pairs | 400/400 | Confirmed |
| P6: median validation < 50 ms (S3), < 1,000 ms (S3P) | either at or above its limit | 0.47 ms, 12.2 ms | Confirmed |

With random corruption of real reports (EXP-06, Table 8), S0 detected none of the 1,560 corruptions, by design, and accepted 289 (18.5%) that changed its verdict or finding count, 10 of them silent passes. S2 and S3 detected 738 (47.3%) and accepted no byte-level corruption that changed the outcome (0 of 859, CI 0–0.4%); their remaining accepted changes were 38 structure-level corruptions (5.4% of 701), each of which removed findings while leaving a well-formed report, and none of which changed a verdict. S1 accepted 49 changes, 3 of them silent passes, because it does not compare the exit code with the report. The silent passes are concentrated: all 10 under S0 came from one project, flasky, whose only findings are Semgrep's (Semgrep exits 0 even with findings, so once its report no longer parsed, S0 had nothing to block on), and the 3 under S1 came from two projects. No corruption in the other twelve projects gave a silent pass under S0: cookiecutter-flask already passed without corruption, and the other eleven stayed blocked, by another scanner's findings or by the corrupted scanner's own exit code. Most of S0's accepted changes (227 of 289) come from byte-level corruptions such as truncation, which any JSON parser rejects; they show the cost of not parsing the report at all, not a subtle weakness. The structure-level corruptions, which keep the report valid JSON, are the harder test: S0 accepted 62 that changed the outcome and S2 and S3 accepted 38.

*Table 8. Random corruption of 39 real reports (EXP-06): outcome of 1,560 corrupted runs per strategy. "Changed" means that the verdict or the scanner's finding count differs from the uncorrupted run.*

| Strategy | Detected | Accepted, same decision | Accepted, changed | Silent passes |
| --- | --- | --- | --- | --- |
| S0 | 0 (0.0%) | 1,271 (81.5%) | 289 (18.5%) | 10 (0.6%) |
| S1 | 648 (41.5%) | 863 (55.3%) | 49 (3.1%) | 3 (0.2%) |
| S2 | 738 (47.3%) | 784 (50.3%) | 38 (2.4%) | 0 |
| S3 | 738 (47.3%) | 784 (50.3%) | 38 (2.4%) | 0 |

### 5.4 RQ4: Cost of evidence validation

No strategy blocked a clean synthetic control (0/30 runs at L2; 0/10 at L1), and every strategy blocked every known finding (60/60). These controls are three small synthetic projects, so they bound false blocks only loosely. The realistic test is EXP-05, with the p/python pack on the 13 unmodified real projects. Twelve have at least one real finding, and S0, S1 and S2 block all twelve. S2 and S3 raised evidence alarms on three projects, and in each the scanner itself had reported the gap: Semgrep could not parse five Jinja-templated `.py` files in cookiecutter-flask, Semgrep rules timed out on three files in traefik-manager, and pip-audit audited zero dependencies in flasky. S0 and S1 ignore all three, so cookiecutter-flask passes under them although five of its files were not analysed. Under S3 the three projects are INCOMPLETE, two of them instead of BLOCK. The flasky case is a real gap that needs no injected fault, but it depends on our options: its root requirements file contains only an include line (`-r requirements/heroku.txt`), and with `--no-deps --disable-pip` pip-audit 2.10.1 did not follow the include, audited zero dependencies, printed "No known vulnerabilities found" and exited 0, also with `--strict` (EXP-08). Pointed at the included file, the same options found 3 dependencies and 4 known vulnerabilities. With pip-audit's default options the audit failed outright (exit 1, no report) because an old package could not be built under Python 3.13. With the two probe rules of EXP-02, flasky had no other finding, so S0 and S1 passed it.

The parse check (S3P) raised false alarms on three further projects, each because of one Python 2 file (`manage.py` in discover-flask and git-webhook, `fabfile.py` in rq-dashboard). The probe shows that Semgrep 1.180.0 lists Python 2 files as scanned, reports no error and finds `eval` in each of them, so these files were analysed and the alarms are false. Evidence validation took a median 0.42 ms per run at L2 and 0.97 ms at R under S3 (about 0.01% and 0.02% of the engine's run time), and S3P took 0.75 ms and 13.9 ms; median wall time did not differ between strategies. Misattribution fell with S3: a tool failure was reported as BLOCK, as if the code were at fault, in 45.2% of fault-only runs under S0, 77.4% under S1 and 96.8% under S2, and in none under S3 (0/310).

### 5.5 RQ5: Behaviour under partial failure

In every partial-failure cell (6 at L2, 24 at L1) the known finding was listed as a blocking reason in every run under every strategy (60/60 and 240/240 runs). Under S3 these runs are INCOMPLETE (exit 2) with the finding listed, so a reviewer sees both problems at once; the build stops either way.

## 6 Discussion

The results support a narrower claim than "validation works". The designed-fault results show that the checks do what they were designed to do. The evidence that they matter comes from the other experiments: exit-code-only gating is what most public workflows do (EXP-04); validation transfers to unseen projects (EXP-03); on real projects it raises evidence alarms only where the scanners themselves reported gaps (EXP-05); and it lets no random corruption of a real report through as a silent pass (EXP-06).

### 6.1 Exit codes as insufficient evidence

Every silent pass under S0 had exit code 0. Scanners exit 0 when they write nothing, write garbage or scan nothing, and two of the three tools use the same non-zero code for findings and for some failures. A gate that reads only exit codes is therefore both too permissive (F4–F8) and uninformative when it does block (F1–F3 look like findings). Random corruption shows the same without designed faults: S0 accepted 18.5% of corruptions that changed its verdict or finding count. Yet the exit code alone decides in 81% of the public workflows we sampled. Configuring a distinct leak exit code for Gitleaks (we use 3) removes one ambiguity, and pip-audit's and Semgrep's strict options turn some unanalysed input into a non-zero exit. EXP-08 shows the limit of this hardening: it removed one of 17 silent passes, because most faults happen to the report after the scanner has exited 0. S0 is therefore not a straw man that a careful configuration would fix.

### 6.2 Limits of schema validation

S1 successfully identified malformed reports, but it passed every no-coverage case, where a report was correctly formatted but empty because the scanner had covered nothing. Detecting these cases requires understanding how each tool reports its coverage: Semgrep uses the list of scanned paths, pip-audit provides a dependency list, and Gitleaks reports the number of commits scanned.

In some situations, S1 was actually less reliable than S0. For example, if pip-audit or Gitleaks returned an exit code indicating findings but produced an empty report, S0 would block the pipeline based on the exit code, whereas S1 would trust the empty report and allow it to pass. This behaviour occurred in two test cases with real binaries (F10), making them the only cases where S1 silently passed something that S0 would have blocked. The check that exit codes and report contents agree is only introduced in S2.

### 6.3 Limits of scanner evidence and of independent checks

The only designed fault that none of the evidence checks managed to detect was related to a limitation in Semgrep. In version 1.180.0, Semgrep sometimes lists a Python file containing a syntax error as successfully scanned without reporting any error. This behaviour remained even when using `--strict` and `--verbose` (EXP-00, EXP-08).

Semgrep does detect some syntax errors, but not all of them. In our EXP-08 probe, it reported two out of five syntax errors. It exited with code 0 by default and code 3 when `--strict` was enabled. However, it also missed an `eval` call located inside a function whose header it could not parse. The remaining three files were recovered without any error being reported, and their `eval` calls were still detected.

An independent Python parse check (S3P) closes this case. However, it introduces another problem: the check no longer relies on evidence provided by the scanner itself. More importantly, it sometimes produces incorrect warnings. When tested on real projects, it flagged Python 2 files in three out of thirteen projects, even though Semgrep was able to analyse those files.

Overall, the coverage information provided by the scanners themselves proved more reliable. Every warning raised by S2 and S3 on projects without intentionally introduced faults could be traced back to an actual issue reported by a scanner. These included templates that could not be parsed, rule timeouts, and cases where no dependencies were audited.

The pip-audit case is particularly important because it demonstrates why checking the number of audited dependencies matters. The tool displayed the message "No known vulnerabilities found" even though it had not audited any dependencies.

These findings also highlight some improvements that could be made to the scanning tools themselves:

- Semgrep: it could provide a list of files that were only partially analysed, rather than simply marking them as scanned.
- pip-audit: it could issue a warning or return an error when no dependencies have been audited, for example when `--no-deps` leaves an include line unresolved.
- All scanners: they could include SARIF's `executionSuccessful` flag in their reports. None of the workflows examined in this study currently checks this field.

### 6.4 Separating tool failure from findings

Although S2 and S3 block exactly the same pipeline runs, they differ in the information they provide to developers.

With S2, a scanner crash and a genuine security vulnerability both result in a BLOCK decision. This means that developers cannot immediately tell whether the pipeline stopped because a security issue was found or because one of the scanning tools failed.

S3 provides more useful feedback. Instead of reporting a plain BLOCK, it states that the evidence is incomplete, explains what caused the problem, and still displays any genuine security findings reported by the other scanners (RQ5).

This distinction could help development teams handle problems more effectively. Scanner failures could be sent to the teams responsible for maintaining the tools, while genuine security findings could be directed to developers for investigation and correction. However, we have not yet tested whether developers actually experience this improvement in practice.

There is also a policy option that allows INCOMPLETE results to generate a warning instead of blocking the pipeline. Although this provides more flexibility, it also creates a risk: a run whose scanners failed could pass as long as no valid finding was reported, which is the silent pass this paper is about. Therefore, this option should only be used when a clear warning is displayed to developers. Importantly, if a genuine security finding is confirmed, the pipeline still fails even when this more relaxed policy is enabled.

### 6.5 The operational cost of INCOMPLETE

On the 13 real projects, S3 returned INCOMPLETE for 3 (23%), and in a pipeline each such run stops the build until someone looks at it. Two of the three were blocked by real findings anyway, so the INCOMPLETE verdict changed the label, not the outcome, but in daily use frequent INCOMPLETE verdicts risk the alert fatigue that makes teams relax a gate altogether. Two policy controls can limit this without reopening silent passes: a coverage tolerance, under which a small share of skipped files (for example, under 1% and none in changed files) gives a warning instead of INCOMPLETE; and an allowlist of known, reviewed gaps (here, the Jinja-templated files of cookiecutter-flask), each with an owner and an expiry date like the suppressions SecureGate already supports. Choosing such tolerances is a trade-off between escaped risk, false blocks and review load, of the kind studied for gate thresholds [44]. We have not evaluated either control, and the 23% rate comes from 13 small projects.

### 6.6 Failures an attacker can cause

We injected faults to model accidents, but some can be caused on purpose. A contributor who controls the code under review can add a file that the scanner cannot parse, as in the Semgrep probe where an `eval` call inside a function that did not parse went unreported (EXP-08), or input that makes a scan time out; in both cases an exit-code-only gate passes. Evidence validation turns these cases into INCOMPLETE or BLOCK. It does not stop an attacker who can alter a well-formed report after the scan, for example by deleting a finding; that requires provenance for scan results, such as signed attestations [33], [34].

### 6.7 Rule packs and coverage

In our own pipeline, we initially encountered parsing errors when using Semgrep's p/github-actions ruleset to scan the gate's workflow files. The problem came from workflow expressions being written inside shell scripts. This is actually a pattern that the ruleset itself warns against. As a result, the gate correctly identified that the scan had only achieved partial coverage. The issue was resolved after we fixed the workflow files.

### 6.8 Implications for practice and tool builders

For developers and security teams, the main lesson is that a security pipeline should not rely on exit codes alone to decide whether a scan has passed. It should also check that a report was generated, that the report is valid, that its contents are consistent with the scanner's exit code, and that the scanner actually covered the intended input. Scanner failures should also be reported separately from genuine security findings.

Tool developers could make this process much safer by introducing separate exit codes for security findings and execution errors, providing machine-readable coverage information, and including a clear flag indicating whether the scan completed successfully.

However, there is still one limitation that affects all these checks. If a report is correctly formatted but has had its security findings removed, the problem cannot be detected by examining the report alone. This happened in 38 out of the 1,560 corruption cases we tested. Detecting this type of manipulation would require an independent source of verification, such as a second security scanner or a digitally signed report.

## 7 Threats to validity, ethics and sustainability

**Construct validity.** One limitation of our study is that we designed the faults ourselves and then developed checks to detect them. Because of this, the results of the EXP-02 comparison are largely expected by design. We therefore present this experiment mainly as a verification of the proposed checks, rather than using it as the main basis for our empirical conclusions. Our empirical findings are instead drawn from EXP-03 to EXP-06.

Another important limitation is how we interpret silent-pass rates. These rates are based on the specific sets of test cases we created, not on the actual frequency of scanner failures in real development environments. For this reason, we report the results as raw counts rather than presenting confidence intervals that could suggest broader statistical conclusions.

In EXP-06, we also introduced random report corruption to test whether our checks could detect problems beyond the faults we had deliberately designed. Although this provided an additional way to evaluate the system, the corruption methods used do not represent how frequently reports are actually corrupted in real-world environments.

Finally, our workflow survey was based on a static analysis of workflow files. We examined their configurations and classified how they were structured, but we did not observe their scanners running or measure how often they experienced failures.

**Internal validity.** L1 replays recorded outputs and is reported separately from L2 and R, never pooled. Wrapper executables at L2 and R imitate faults around real tools; real-input faults (F8–F10) exercise the tools themselves. The gate and its evaluation were built by the same authors, with an AI assistant (Section 4.10); expected outcomes recorded before the final runs (one, for a Semgrep syntax error, after the pilot), a pre-registered transfer, archived raw data, scripted metrics and inputs we did not design limit this bias. In EXP-05 the five strategies judge one replayed scan rather than separate scans; the replayed S3P verdict equalled the live one in 39 of 39 scans. The survey classifier was developed on 30 files and validated on 20 others; its 85% agreement on 20 files leaves wide uncertainty (95% CI 64–95%), although every error observed overstates gating.

**External validity.** Our study focuses on a single programming language (Python), three security scanning tools with fixed versions, and one CI platform (GitHub Actions). Although we tested the pipeline on thirteen publicly available Flask projects, which gave us access to realistic code, dependencies and development history, these projects are relatively small and cannot represent the full range of Python applications.

There are also some limitations in how we tested faults on real projects. We used only three of the ten fault categories, and only EXP-05 involved a realistic security rule pack. In addition, pip-audit was configured to audit the pinned requirements exactly as they were provided, rather than including transitive dependencies. Since vulnerability databases are regularly updated, the SCA results are also dependent on the date when each scan was performed. The results obtained for flasky, in particular, depend on the options used, as explained in Section 5.

The hardened baseline (EXP-08) also has some limitations. We tested one set of strict configuration options for each scanner, using only one version of each tool. Therefore, the results may differ with other configurations or versions.

Our workflow survey has similar limitations. We examined the first 1,000 GitHub search results for each tool, following GitHub's undocumented best-match ordering. This means we did not examine every available workflow, and popular repositories may be over-represented in the results. Applying the same approach to other programming languages, security scanners or CI platforms would also require additional adapters and testing.

**Reliability.** To make our experiments reproducible, we recorded the versions of all tools, the complete commands used, the hashes of the policy and rule files, and the execution times for every run. We also repeated the experiments to check whether the results remained consistent. The verdicts were identical across repetitions, different shards, and both workflow runs in EXP-05.

One limitation concerns execution time. Since the experiments ran on shared hosted runners, other workloads could affect the measured performance. For this reason, we report the median execution overhead measured directly inside the security engine rather than relying on individual runner timings.

**Study status.** The EXP-02 protocol fixed cells, expected outcomes, repetitions and metrics before the final run, after a pilot (EXP-01) whose results changed the design: larger controls, real-binary F5 and F10 for every tool, a pip-audit F9 realisation replaced because pip's resolver failed instead of skipping the missing package, a real-project level and the S3P strategy. The expected Semgrep F9 outcome (a pass under S2 and S3) was also written after the pilot had shown it. Each change is recorded with its reason in the decision log. EXP-03 was pre-registered by the authors on Zenodo before its only final run; it was not reviewed by an external registry, and its project-selection rule was written down after it was applied (it used no scanner output). EXP-04 to EXP-06 and EXP-08 were not pre-registered.

**Ethics.** Only synthetic secrets are used; they are generated at run time and never stored, and every archived output is checked for token shapes. Public projects are only fetched and scanned read-only, Gitleaks runs with redaction, and findings in them are reported in aggregate only. Gitleaks reported secret-like strings in some of these projects; we did not test whether any is a live credential, recorded them only in redacted form and report them only in aggregate. The scanner limitations found during the study (the unreported Semgrep parse failure and pip-audit's audit of zero dependencies) will be reported to the maintainers before publication.

**Dual use.** The fault catalogue lists ways in which scanners fail without saying so, and could guide someone who wants code to pass a gate unscanned. We limited this risk in three ways: we report only behaviours that the tools already show with default or documented options; we release the catalogue together with a gate that detects these failures; and we reported the undocumented behaviours to the tool maintainers before publication.

**Sustainability.** The study supports UN SDG target 9.5 through open empirical evidence and tools, and, read broadly to include digital infrastructure, target 9.1 through gates that do not report security without evidence [46]. It uses free and open-source tools only, and the evidence checks add about 0.01–0.02% to the engine's run time (S3).

## 8 Conclusions and future work

A security gate verifies code, and like any verifier it can fail; its verdict should rest on evidence that the verification actually happened. Most public workflows we sampled let a scanner's exit code alone decide whether code passes, and none checked whether the scanner reported a successful run. With real scanners, an exit-code-only gate passed 17 of 37 designed faulted cells, and 16 when the scanners' strict options were enabled; checking each scanner's evidence (that it ran, wrote a well-formed report consistent with its exit code, and covered its input) passed one, named the cause in all the others, kept every genuine finding and cost under a millisecond per run. Beyond our own fault catalogue, validation transferred to eight unseen projects without a silent pass, flagged on thirteen real projects only the coverage gaps that the scanners themselves reported, and let no random corruption of a real report through as a silent pass. Two limits remain. A scanner that does not report what it failed to analyse can only be caught by an independent check, and our parse check raises false alarms on Python 2 code. A well-formed report from which findings were removed cannot be detected from the report alone.

Next, we will extend SecureGate to other ecosystems (JavaScript, containers) and CI platforms, read SARIF execution status where scanners provide it, restrict the parse check to files the scanner itself could not parse, and measure how often scanner failures occur in the field rather than by injection.


## Declarations

**Funding.** This research received no specific grant from any funding agency in the public, commercial or not-for-profit sectors.

**Competing interests.** The authors declare no competing interests.

**Ethics approval and consent to participate.** Not applicable: the study involves no human participants, personal data or animals. It uses public repositories and synthetic test data only (Section 7).

**Data availability.** The per-run manifests, policies and raw scanner outputs are archived on Zenodo: EXP-02 as doi:10.5281/zenodo.24454737; the EXP-03 pre-registration as doi:10.5281/zenodo.24456056; and the results of EXP-03 to EXP-06 and EXP-08 in version 3 of the results record, doi:10.5281/zenodo.24999658 (CC BY 4.0; all versions: doi:10.5281/zenodo.24454736). The GitHub Actions run identifiers are: EXP-02 final run 44892918564 (candidate 44875857860; pilot 44083865707 and 44089989905), EXP-03 45122960084, EXP-05 46579238842 and 46578505613, EXP-08 48241224410; EXP-06 ran offline (seed 20261201).

**Code availability.** SecureGate (including the reusable GitHub Action), the experiment harnesses, the frozen protocols and their SHA-256, the analysis and prediction-checking scripts, the survey collector and classifier with both sets of hand labels, and the CI workflows are public at github.com/DuclasMatsinhe/SecureGate; the software release v1.1.0 is archived as doi:10.5281/zenodo.24999268 (MIT licence; all versions: doi:10.5281/zenodo.24454542). VERIFY.md and each experiment's README explain how to reproduce each number.

**Author contributions (CRediT).** Dharmendrasinh Zala: Supervision, Methodology, Validation, Writing – review and editing. Duclas Argentina Francisco Matsinhe: Conceptualization, Methodology, Software, Investigation, Data curation, Formal analysis, Visualization, Writing – original draft.

**Use of generative AI.** The use of an AI assistant is documented in Section 4.10.

**Corresponding author.** Dharmendrasinh Zala, dharmendrasinh.zala@marwadieducation.edu.in

**ORCID.** Dharmendrasinh Zala: 0000-0002-6247-9091; Duclas Argentina Francisco Matsinhe: 0009-0005-2339-7148.

## References

[1] R. Chandramouli, F. Kautz, and S. Torres-Arias, "Strategies for the Integration of Software Supply Chain Security in DevSecOps CI/CD Pipelines," Nat. Inst. Standards Technol., Gaithersburg, MD, USA, NIST Special Publication 800-204D, Feb. 2024, doi: 10.6028/NIST.SP.800-204D.

[2] E. T. Barr, M. Harman, P. McMinn, M. Shahbaz, and S. Yoo, "The oracle problem in software testing: A survey," *IEEE Trans. Softw. Eng.*, vol. 41, no. 5, pp. 507–525, 2015, doi: 10.1109/TSE.2014.2372785.

[3] H. Zhu, P. A. V. Hall, and J. H. R. May, "Software unit test coverage and adequacy," *ACM Comput. Surv.*, vol. 29, no. 4, pp. 366–427, 1997, doi: 10.1145/267580.267590.

[4] Q. Luo, F. Hariri, L. Eloussi, and D. Marinov, "An empirical analysis of flaky tests," in *Proc. 22nd ACM SIGSOFT Int. Symp. Foundations of Software Engineering (FSE)*, 2014, pp. 643–653, doi: 10.1145/2635868.2635920.

[5] O. Parry, G. M. Kapfhammer, M. Hilton, and P. McMinn, "A survey of flaky tests," *ACM Trans. Softw. Eng. Methodol.*, vol. 31, no. 1, pp. 1–74, 2022, doi: 10.1145/3476105.

[6] M. Bedjaoui, M. Y. Kazi Tani, and S. M. Benslimane, "Evaluating Static Security Gates and Learned Detectors on LLM-Generated Code in CI/CD Pipelines," *IEEE Access*, vol. 14, pp. 161159–161182, 2026, doi: 10.1109/ACCESS.2026.3743230.

[7] L. Zheng et al., "Why Do GitHub Actions Workflows Fail? An Empirical Study," *ACM Trans. Softw. Eng. Methodol.*, vol. 35, no. 5, Art. no. 139, Apr. 2026, doi: 10.1145/3749371.

[8] L. Zhao et al., "Software Composition Analysis for Vulnerability Detection: An Empirical Study on Java Projects," in *Proc. ESEC/FSE '23*, San Francisco, CA, USA, Dec. 2023, pp. 960–972, doi: 10.1145/3611643.3616299.

[9] F. Hashmat, Z. A. Aljaali, M. Shen, and A. Machiry, "Insights from Running 24 Static Analysis Tools on Open Source Software Repositories," in *Information Systems Security (ICISS 2024)*, Jaipur, India, Dec. 2024, Lecture Notes in Computer Science, vol. 15416. Springer, 2025, pp. 225–245, doi: 10.1007/978-3-031-80020-7_13.

[10] GitLab, "Security gap: failed dependency scanner with allow_failure:true bypasses approval policy," gitlab-org/gitlab issue #604648, last edited Sep. 1, 2026. Accessed: Nov. 2026. [Online]. Available: https://gitlab.com/gitlab-org/gitlab/-/issues/604648

[11] Semgrep, "Handling blocking findings and errors," *Semgrep Docs*. Accessed: Nov. 2026. [Online]. Available: https://semgrep.dev/docs/semgrep-ci/configuring-blocking-and-errors-in-ci

[12] GitLab, "Merge request approval policies," *GitLab Docs*. Accessed: Nov. 2026. [Online]. Available: https://docs.gitlab.com/ee/user/application_security/policies/scan-result-policies

[13] OWASP Foundation, "Security Gates," *OWASP DevSecOps Guideline*, Sec. 2-3-5. Accessed: Nov. 2026. [Online]. Available: https://owasp.github.io/DevSecOpsGuideline/2-Process/2-3-Build/2-3-5-Security-Gates/

[14] AWS Labs, "Set the gate," *ASH – Automated Security Helper Documentation*. Accessed: Nov. 2026. [Online]. Available: https://awslabs.github.io/automated-security-helper/main/how-to/set-the-gate/

[15] H. Aïdasso, F. Bordeleau, and A. Tizghadam, "On the Illusion of Success: An Empirical Study of Job Reruns and Silent Failures in Industrial CI," arXiv:2509.14347, Sep. 2025 (v2, Oct. 2026).

[16] F. Zampetti, C. Vassallo, S. Panichella, G. Canfora, H. Gall, and M. Di Penta, "An Empirical Characterization of Bad Practices in Continuous Integration," *Empirical Softw. Eng.*, vol. 25, no. 2, pp. 1095–1135, Mar. 2020, doi: 10.1007/s10664-019-09785-8.

[17] Z. Tan, J. Singer, and C. Anagnostopoulos, "Attesting LLM Pipelines: Enforcing Verifiable Training and Release Claims," in *Companion Proc. 34th ACM Symp. Foundations of Software Engineering (FSE Companion '26)*, Montreal, Canada, Jun. 2026; arXiv:2603.28988.

[18] Semgrep, "CLI reference," *Semgrep Docs*. Accessed: Dec. 2026. [Online]. Available: https://docs.semgrep.dev/cli-reference

[19] Gitleaks, "Gitleaks" (README, section "Exit Codes"), GitHub repository gitleaks/gitleaks. Accessed: Dec. 2026. [Online]. Available: https://github.com/gitleaks/gitleaks

[20] "pip-audit 2.10.1," project description and documentation, Python Package Index (PyPI), Jun. 2026. Accessed: Nov. 2026. [Online]. Available: https://pypi.org/project/pip-audit/

[21] M. C. Fanning and L. J. Golding, Eds., "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, Mar. 27, 2020. [Online]. Available: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html

[22] A. Barrak, E. Ksontini, R. Atike, and F. Jaafar, "FaaSGuard: Secure CI/CD for Serverless Applications – An OpenFaaS Case Study," in *Proc. 2025 IEEE Int. Conf. Source Code Analysis and Manipulation (SCAM)*, Auckland, New Zealand, 2025, pp. 110–115, doi: 10.1109/SCAM67354.2025.00018.

[23] M. Voggenreiter, F. Angermeir, F. Moyón, U. Schöpp, and P. Bonvin, "Automated Security Findings Management: A Case Study in Industrial DevOps," in *Proc. Int. Conf. Software Engineering: Software Engineering in Practice (ICSE-SEIP '24)*, Lisbon, Portugal, Apr. 2024, doi: 10.1145/3639477.3639744.

[24] F. Zampetti, S. Scalabrino, R. Oliveto, G. Canfora, and M. Di Penta, "How Open Source Projects Use Static Code Analysis Tools in Continuous Integration Pipelines," in *Proc. 14th Working Conf. Mining Software Repositories (MSR)*, 2017, pp. 334–344, doi: 10.1109/MSR.2017.2.

[25] T. Durieux, C. Le Goues, M. Hilton, and R. Abreu, "Empirical Study of Restarted and Flaky Builds on Travis CI," in *Proc. 17th Int. Conf. Mining Software Repositories (MSR '20)*, pp. 254–264, doi: 10.1145/3379597.3387460.

[26] L. Nogueira and A. Resende, "Reusing Policy-as-Code Across CI/CD and Kubernetes Admission Control: An Empirical Assessment of Governance Consistency," *Computers*, vol. 15, no. 7, Art. no. 453, Jul. 2026, doi: 10.3390/computers15070453.

[27] K. Li et al., "Comparison and Evaluation on Static Application Security Testing (SAST) Tools for Java," in *Proc. ESEC/FSE '23*, San Francisco, CA, USA, Dec. 2023, pp. 921–933, doi: 10.1145/3611643.3616262.

[28] S. Lipp, S. Banescu, and A. Pretschner, "An Empirical Study on the Effectiveness of Static C Code Analyzers for Vulnerability Detection," in *Proc. ISSTA '22*, virtual event, Jul. 2022, pp. 544–555, doi: 10.1145/3533767.3534380.

[29] Z. Liu, Z. Wang, H. Liu, and W. Li, "An Empirical Study on Static Application Security Testing (SAST) Tools for Python," in *Proc. IEEE/ACM Int. Conf. Software Engineering (ICSE 2026)*, Apr. 2026.

[30] S. K. Basak, J. Cox, B. Reaves, and L. Williams, "A Comparative Study of Software Secrets Reporting by Secret Detection Tools," in *Proc. ACM/IEEE Int. Symp. Empirical Software Engineering and Measurement (ESEM)*, New Orleans, LA, USA, Oct. 2023, doi: 10.1109/ESEM56168.2023.10304853; arXiv:2307.00714.

[31] P. Mandl, P. Mandl, M. Häusl, and M. Auch, "A Ground-Truth-Based Evaluation of Vulnerability Detection Across Multiple Ecosystems," arXiv:2604.21111, Apr. 2026.

[32] M. Miao, A. Mordahl, D. Soles, A. Beideck, and S. Wei, "An Extensive Empirical Study of Nondeterministic Behavior in Static Analysis Tools," in *Proc. IEEE/ACM Int. Conf. Software Engineering (ICSE)*, 2025, pp. 1064–1076, doi: 10.1109/ICSE55347.2025.00125.

[33] S. Torres-Arias, H. Afzali, T. K. Kuppusamy, R. Curtmola, and J. Cappos, "in-toto: Providing farm-to-table guarantees for bits and bytes," in *Proc. 28th USENIX Security Symp.*, Santa Clara, CA, USA, 2019, pp. 1393–1410. [Online]. Available: https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias

[34] Open Source Security Foundation (OpenSSF), "Supply-chain Levels for Software Artifacts (SLSA) Specification, Version 1.0," Apr. 2023. Accessed: Dec. 2026. [Online]. Available: https://slsa.dev/spec/v1.0

[35] M.-C. Hsueh, T. K. Tsai, and R. K. Iyer, "Fault injection techniques and tools," *Computer*, vol. 30, no. 4, pp. 75–82, Apr. 1997, doi: 10.1109/2.585157.

[36] N. P. Kropp, P. J. Koopman, and D. P. Siewiorek, "Automated robustness testing of off-the-shelf software components," in *Dig. Papers 28th Annu. Int. Symp. Fault-Tolerant Computing (FTCS-28)*, Munich, Germany, Jun. 1998, pp. 230–239, doi: 10.1109/FTCS.1998.689474.

[37] Y. Jia and M. Harman, "An analysis and survey of the development of mutation testing," *IEEE Trans. Softw. Eng.*, vol. 37, no. 5, pp. 649–678, 2011, doi: 10.1109/TSE.2010.62.

[38] H. K. V. Tran, N. bin Ali, M. Unterkalmsteiner, J. Börstler, and P. Chatzipetrou, "Quality attributes of test cases and test suites – importance & challenges from practitioners' perspectives," *Software Quality Journal*, vol. 33, no. 1, Art. no. 9, 2025, doi: 10.1007/s11219-024-09698-w.

[39] M. Leotta, D. Paparella, and F. Ricca, "Mutta: a novel tool for E2E web mutation testing," *Software Quality Journal*, vol. 32, no. 1, pp. 5–26, 2024, doi: 10.1007/s11219-023-09616-6.

[40] D. Marijan, "Comparative study of machine learning test case prioritization for continuous integration testing," *Software Quality Journal*, vol. 31, no. 4, pp. 1415–1438, 2023, doi: 10.1007/s11219-023-09646-0.

[41] D. S. Mendonça and M. Kalinowski, "An empirical investigation on the challenges of creating custom static analysis rules for defect localization," *Software Quality Journal*, vol. 30, no. 3, pp. 781–808, 2022, doi: 10.1007/s11219-021-09580-z.

[42] F. Lombardi and A. Fanton, "From DevOps to DevSecOps is not enough. CyberDevOps: an extreme shifting-left architecture to bring cybersecurity within software security lifecycle pipeline," *Software Quality Journal*, vol. 31, no. 2, pp. 619–654, 2023, doi: 10.1007/s11219-023-09619-3.

[43] Y. K. Gangaiah, K. Pappu, and Y. S. Thanvi, "DevSecOps-driven security controls for ERP release pipelines," in *Proc. 14th Int. Symp. Digital Forensics and Security (ISDFS)*, 2026, pp. 1–6, doi: 10.1109/ISDFS69419.2026.11459076.

[44] T.-V. Nguyen, "Cost-sensitive security controls for continuous integration pipelines," *Computers & Security*, vol. 171, Art. no. 105124, 2026, doi: 10.1016/j.cose.2026.105124.

[45] E. B. Wilson, "Probable inference, the law of succession, and statistical inference," *J. Amer. Statist. Assoc.*, vol. 22, no. 158, pp. 209–212, 1927, doi: 10.1080/01621459.1927.10502953.

[46] United Nations, Department of Economic and Social Affairs, "Goal 9: Build resilient infrastructure, promote inclusive and sustainable industrialization and foster innovation." Accessed: Nov. 2026. [Online]. Available: https://sdgs.un.org/goals/goal9
