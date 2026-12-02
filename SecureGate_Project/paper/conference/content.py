# Content of the conference paper. Paragraph markup: **bold**, *italic*, `code`.
TITLE = "Do Security Scanners Report Their Own Failures? An Empirical Study of Silent Coverage Loss in SAST, SCA and Secret Scanners"
AUTHORS = [
    ("Duclas Argentina Francisco Matsinhe", "Dept. of Information and Communication Technology\nFaculty of Engineering and Technology\nMarwadi University, Rajkot, Gujarat, India\n[email]"),
    ("Dr. Dharmendrasinh Zala", "Dept. of Information and Communication Technology\nFaculty of Engineering and Technology\nMarwadi University, Rajkot, Gujarat, India\n[email]"),
]
ABSTRACT = ("Continuous integration (CI) pipelines run static application security testing (SAST), software composition "
            "analysis (SCA) and secret scanners, and let their results decide whether code may proceed. A gate can tell a "
            "clean scan from a failed one only if the scanner reports the failure. We measure whether it does. We ran ten "
            "configurations of seven widely used open-source scanners (Semgrep, Bandit, pip-audit, OSV-Scanner, Trivy, "
            "Gitleaks and TruffleHog) on 28 everyday failure conditions built from real inputs, such as an unreadable or "
            "oversized file, an unsupported dependency manifest, an unreachable vulnerability database, a shallow git clone "
            "and a secret inside an archive. Every affected input carries a planted finding, so a missing finding marks lost "
            "coverage. Coverage was lost in 44 of 61 condition–scanner pairs. In 28 the scanner signalled the problem in a form "
            "a pipeline can read; in 6 the problem appeared only in the human-readable log, and in 10 the run was "
            "indistinguishable from a clean scan. In 21 of the 44 the scanner exited with code 0, and no scanner ever set the "
            "SARIF executionSuccessful flag to false. When there was nothing to scan, 7 of 8 configurations reported a clean "
            "result. We derive checks that CI gates can apply today and changes that would let scanners report incomplete coverage.")
KEYWORDS = "DevSecOps, continuous integration, static analysis, software composition analysis, secret detection, robustness, SARIF"

SECTIONS = [
 ("I. Introduction", [
  ("p", "Security gates in CI/CD pipelines decide whether code may be merged or deployed from the output of security scanners: "
        "SAST tools that analyse source code, SCA tools that look up dependencies in vulnerability databases, and secret "
        "scanners that search files and history for credentials. The gate usually reads the scanner's exit code and, "
        "sometimes, its report. Both assume that the scanner analysed its whole input. A scanner that could not read a "
        "file, did not understand a manifest or saw only part of the history may still finish normally and report "
        "nothing, and a gate then records a pass for code that was never checked."),
  ("p", "A concrete case shows the risk. GitHub's checkout action fetches a single commit by default [16]. A secret "
        "scanner run on that checkout sees one commit; a token committed and later removed lies outside it. In our runs "
        "Gitleaks reported \u201c1 commits scanned\u201d and \u201cno leaks found\u201d and exited 0, and TruffleHog wrote nothing and exited "
        "0. Neither output says that the history was incomplete, and a gate reading them would pass the run."),
  ("p", "In a companion study of 249 public GitHub workflows that run Semgrep, Gitleaks or pip-audit, the exit code alone "
        "decided the result in 81%, and none read the scanner's execution status [1]. An evidence-aware gate can check "
        "that a report exists, parses and agrees with the exit code [1], but it can only detect a lost input if the scanner "
        "reveals it somewhere. Evaluations of security scanners measure how many real vulnerabilities or secrets they find "
        "[2]–[5] and how stable their results are [6]; scans that fail are counted as misses [3] or as noise [7]. We found no "
        "study that asks whether scanners report when they cannot analyse part of their input."),
  ("p", "We therefore ask three research questions:"),
  ("b", "**RQ1.** When a scanner loses coverage of part of its input, how often does it say so, and through which channel?"),
  ("b", "**RQ2.** Which channel must a CI gate read to notice: the exit code, the report, the SARIF log or the human-readable log?"),
  ("b", "**RQ3.** Which conditions lead to silent coverage loss, and why?"),
  ("p", "We contribute (i) a catalogue of 28 failure conditions built from real inputs, each with a planted finding, that "
        "applies to any scanner of its category; (ii) measurements for ten configurations of seven open-source scanners, "
        "with every silent and log-only case checked by hand; (iii) concrete checks for gate builders and requests to tool "
        "builders; and (iv) the open harness, protocol and raw outputs."),
 ]),
 ("II. Background and Related Work", [
  ("p", "**Scanner outputs.** Exit codes are tool-specific: Semgrep exits 0 even with findings unless run with `--error`, "
        "Gitleaks and TruffleHog use configurable codes for leaks, and several tools use code 1 both for findings and for "
        "errors. Reports carry more detail but no common structure. The SARIF 2.1.0 standard gives each run an "
        "`invocations` record with an `executionSuccessful` flag and `toolExecutionNotifications`, and describes how a "
        "consumer can detect an incomplete result set [8]."),
  ("p", "**Robustness testing.** Fault injection judges a system by its response to injected faults [9], and robustness "
        "testing feeds components exceptional inputs and classifies their reactions [10]. Our conditions are exceptional "
        "but everyday inputs; we judge not whether a scanner crashes but whether its output tells the truth about what it "
        "analysed."),
  ("p", "**Scanners in CI.** Studies compare the detection of SAST tools [2], [3], SCA tools [4] and secret detectors [5], "
        "and observe nondeterministic results [6]. Running 24 static analysers on 4,947 repositories, Hashmat et al. saw "
        "analysis fail on 82 of them, 60 by timeout [7]. Zampetti et al. describe how projects use static analysis in CI [11] and catalogue "
        "CI bad practices [12]; Aïdasso et al. observe silent failures in industrial CI through reruns of green jobs [13]; "
        "and Zheng et al. find that a broken security tool and a genuine finding look alike in GitHub Actions [14]. "
        "Bedjaoui et al. evaluated static security gates and classified empty scanner results only after the fact [15]. "
        "Our companion study [1] compares how a gate should decide when scanner evidence is invalid. This paper studies "
        "the scanners' side: what evidence of failure they provide at all."),
 ]),
 ("III. Study Design", [
  ("h2", "A. Scanners"),
  ("p", "We chose seven open-source scanners that are widely used in CI and cover the three categories (Table I). Gitleaks "
        "and TruffleHog run in two modes, git history and plain files, giving ten configurations. Each is invoked as a "
        "gate would run it, so that findings change the exit code: Semgrep with `--error`, Trivy with `--exit-code 1`, "
        "Gitleaks with `--exit-code 3` and TruffleHog with `--fail` (and `--no-verification`, so that no token is sent to "
        "any service). Semgrep uses one local rule matching `eval(...)`. Each run writes JSON and, where supported, a "
        "separate SARIF log."),
  ("table", "I", "Scanners and configurations",
   ["Scanner (mode)", "Version", "Type", "Success codes", "SARIF"],
   [["Semgrep", "1.180.0", "SAST", "0, 1", "yes"],
    ["Bandit", "1.9.4", "SAST", "0, 1", "yes"],
    ["pip-audit", "2.10.1", "SCA", "0, 1", "no"],
    ["OSV-Scanner", "2.7.1", "SCA", "0, 1", "yes"],
    ["Trivy (vuln)", "0.77.0", "SCA", "0, 1", "yes"],
    ["Gitleaks (git, dir)", "8.30.1", "Secrets", "0, 3", "yes"],
    ["TruffleHog (git, fs)", "3.100.1", "Secrets", "0, 183", "no"],
    ["Trivy (secret)", "0.77.0", "Secrets", "0, 1", "yes"]],
   [1.1, 0.55, 0.55, 0.65, 0.55]),
  ("h2", "B. Conditions and Planted Findings"),
  ("p", "Each condition is a small synthetic project built from real inputs; no wrapper executables or simulated outputs "
        "are used (Table II). The affected file or manifest carries a planted finding: an `eval()` call for SAST, the "
        "vulnerable `urllib3==1.26.5` next to the safe `six==1.16.0` for SCA, and for secrets a GitHub-token-shaped "
        "string generated at random in every run and redacted before anything is stored. Four conditions have nothing to "
        "scan and carry no finding. Applied to every configuration of their category, the 28 conditions give 69 "
        "condition–scanner pairs, 61 of them with a planted finding. Two controls per configuration, a clean project and "
        "one with the planted finding in an ordinary file, check that the scanner and its parser work."),
  ("table", "II", "Failure conditions (S = SAST, C = SCA, G = secrets in git mode, F = secrets in file mode)",
   ["Condition", "Real input", "For"],
   [["Syntax error", "file with a syntax error before the finding", "S"],
    ["Python 2", "file with a print statement", "S"],
    ["Invalid encoding", "file with non-UTF-8 bytes", "S"],
    ["Unreadable file", "file mode 000 (runner is not root)", "S, F"],
    ["Large file", "3.8 MB file, finding at the end", "S, G, F"],
    ["Nothing to scan", "no source files / empty manifest / no files", "S, C, F"],
    ["Missing target", "scan path does not exist", "S, G, F"],
    ["Invalid config", "malformed rule or configuration file", "S, G, F"],
    ["Unknown package", "pinned package absent from PyPI", "C"],
    ["Malformed line", "requirements line that is not a requirement", "C"],
    ["No requirements.txt", "dependency only in setup.py", "C"],
    ["Include only", "`-r requirements/base.txt`", "C"],
    ["pyproject only", "dependency only in pyproject.toml", "C"],
    ["DB unreachable", "proxy to a closed port, fresh caches", "C"],
    ["Not a repository", "files without .git", "G"],
    ["No commits", "repository with untracked files only", "G"],
    ["Shallow clone", "secret removed; clone with depth 1", "G"],
    ["Archive", "secret inside a .zip file", "G, F"]],
   [0.95, 1.95, 0.5]),
  ("h2", "C. Measures and Outcomes"),
  ("p", "For every run we record the exit code; whether the report exists and parses; whether it contains the planted "
        "finding (tool-specific parsers); non-empty report fields whose name suggests an error, warning or skipped input; "
        "the SARIF `executionSuccessful` values and `toolExecutionNotifications`; and stderr lines with error or warning "
        "words. A channel counts only where it differs from the same configuration's clean control, since some tools write "
        "nothing on a clean scan. A pair is COVERED if the planted finding is reported. Otherwise coverage was lost, and "
        "the pair is SIGNALLED if a machine-readable channel shows a problem (an exit code outside the success codes, the "
        "“findings” code with no finding, a missing or unparsable report, a report error field or a SARIF signal), LOG-ONLY "
        "if only stderr does, and SILENT otherwise."),
  ("h2", "D. Procedure"),
  ("p", "All runs used GitHub-hosted ubuntu-24.04 runners with Python 3.13. Python tools were installed from PyPI at pinned "
        "versions; release binaries were checked against the publisher's SHA-256 list (Gitleaks against a pinned checksum). "
        "Two pilot runs with the latest releases were used to fix the harness: virtual environments, signals relative to "
        "the control, and a fresh pip-audit cache per run, after a shared cache had answered queries in the unreachable-"
        "database condition. Versions were then pinned and the protocol frozen before the final run (GitHub Actions run "
        "46815947923, 2 December 2026), which repeated every pair three times. Every silent and log-only pair was checked "
        "by hand against its raw stderr, JSON and SARIF output."),
 ]),
 ("IV. Results", [
  ("p", "All 20 controls behaved as expected, and every pair gave the same outcome in all three repetitions."),
  ("h2", "A. RQ1: How Often Do Scanners Report Lost Coverage?"),
  ("p", "Of the 61 pairs with a planted finding, 17 still reported it (Fig. 1). In the other 44 coverage was lost: 28 were "
        "signalled in a machine-readable form, 6 only in the log and 10 not at all. By category, SAST lost coverage in 10 "
        "of 14 pairs (8 signalled, 2 log-only), SCA in 12 of 18 (9 signalled, 3 silent) and secret scanners in 22 of 29 "
        "(11 signalled, 4 log-only, 7 silent). Since the conditions are a designed set, these counts describe the catalogue, "
        "not how often each condition occurs in practice."),
  ("fig", "fig_outcomes.png", "Outcome of the 61 condition–scanner pairs with a planted finding, per configuration "
          "(SAST, SCA and secret scanners separated by dashed lines)."),
  ("p", "Several tools handled conditions well. Semgrep still reported the finding in files with a syntax error, Python 2 "
        "syntax or invalid UTF-8; OSV-Scanner and pip-audit followed the `-r` include; OSV-Scanner and Trivy reported the "
        "vulnerable package despite an unknown package or a malformed line; every secret configuration found the token "
        "at the end of the 3.8 MB file, and TruffleHog found it inside the archive in both modes. "
        "Inputs with nothing to scan were reported as a clean success, without any signal, by 7 of 8 configurations; only "
        "OSV-Scanner exited with an error (code 128)."),
  ("h2", "B. RQ2: Which Channel Carries the Signal?"),
  ("p", "**Exit code.** In 15 of the 44 lost pairs the scanner exited with a code outside its success codes. In 8 it used "
        "its “findings” code, 1, with no report: pip-audit for every error (unknown package, malformed line, missing or "
        "pyproject-only manifest, unreachable database) and Trivy for fatal errors (invalid configuration, missing target, "
        "database download failure). A gate would block these runs, but as if vulnerabilities had been found. In the "
        "remaining 21 the scanner exited with code 0, so an exit-code-only gate would have passed them."),
  ("p", "**Report.** Every missing report (15 pairs) coincided with a non-zero exit code, so checking that the report exists "
        "and parses added no detection here, although it does separate errors from findings in the 8 ambiguous cases. "
        "Report fields added 5 detections, all from Bandit, which listed every read and parse failure in its `errors` "
        "array while exiting 0."),
  ("p", "**SARIF.** OSV-Scanner, Trivy and Gitleaks wrote SARIF logs without any `invocations` object. Semgrep and Bandit "
        "wrote one and set `executionSuccessful` to true in every run, including Semgrep runs that exited with code 7 "
        "(invalid configuration) and 2 (missing target), where only `toolExecutionNotifications` carried the error. Bandit's "
        "five read and parse failures appear in its JSON report but not in its SARIF log. SARIF added no detection."),
  ("p", "**Log.** Reading stderr for error and warning words would detect 6 more pairs, but log text is not a stable "
        "interface. In total, a gate reading exit codes, reports and SARIF would notice 28 of the 44 lost pairs; 10 cannot "
        "be noticed from any output."),
  ("p", "Table III summarises what a gate would notice if it read more channels, adding one at a time. The exit code "
        "alone flags 23 of the 44 lost pairs, 8 of them for the wrong reason. Reading the report's error fields raises "
        "this to 28; SARIF adds nothing. Only the human-readable log reveals 6 more, and 10 remain invisible."),
  ("table", "III", "Lost-coverage pairs a gate would notice, by channels read (cumulative, of 44)",
   ["Channels read", "Noticed", "Not noticed"],
   [["Exit code (error or \u201cfindings\u201d code)", "23 (8 as findings)", "21"],
    ["+ report exists and parses", "23", "21"],
    ["+ report error fields", "28", "16"],
    ["+ SARIF execution status and notifications", "28", "16"],
    ["+ stderr error and warning lines", "34", "10"]],
   [1.85, 0.95, 0.6]),
  ("h2", "C. RQ3: Why Is Coverage Lost Silently?"),
  ("p", "Table IV lists the 16 pairs without a machine-readable signal. They have three causes."),
  ("table", "IV", "Lost coverage without a machine-readable signal",
   ["Scanner (mode)", "Condition", "What the output shows"],
   [["Gitleaks (git)", "No commits", "0 commits scanned; exit 0"],
    ["Gitleaks (git)", "Shallow clone", "1 commits scanned; exit 0"],
    ["Gitleaks (git)", "Archive", "no leaks found; exit 0"],
    ["Gitleaks (git)", "Not a repository", "ERR in log; exit 0 (log only)"],
    ["Gitleaks (dir)", "Archive", "no leaks found; exit 0"],
    ["Gitleaks (dir)", "Unreadable file", "WRN skipping file; exit 0 (log only)"],
    ["TruffleHog (git)", "Shallow clone", "nothing; exit 0"],
    ["TruffleHog (fs)", "Unreadable file", "error in log; exit 0 (log only)"],
    ["TruffleHog (fs)", "Missing target", "error in log; exit 0 (log only)"],
    ["Trivy (secret)", "Unreadable file", "nothing; exit 0"],
    ["Trivy (secret)", "Archive", "nothing; exit 0"],
    ["Trivy (vuln)", "Include only", "0 language files (info); exit 0"],
    ["Trivy (vuln)", "No requirements.txt", "0 language files (info); exit 0"],
    ["Trivy (vuln)", "pyproject only", "0 language files (info); exit 0"],
    ["Semgrep", "Unreadable file", "skipped in summary; exit 0 (log only)"],
    ["Semgrep", "Large file", "skipped (over 1 MB) in summary; exit 0 (log only)"]],
   [0.95, 0.95, 1.5]),
  ("p", "A worked example illustrates the first cause. In the archive condition the token sits in `settings.py` inside "
        "`backup.zip`. Gitleaks in git mode logged \u201c1 commits scanned\u201d, \u201cscanned ~32 bytes\u201d and \u201cno leaks found\u201d, "
        "wrote an empty JSON array and a SARIF log with no results and no `invocations` object, and exited 0. Trivy wrote a "
        "report with no `Results` section and exited 0. TruffleHog opened the archive and reported the token. The two "
        "silent outputs are byte-for-byte as informative as those of a clean project."),
  ("p", "**Undisclosed scope decisions (9 pairs).** The scanner decides not to look and does not say so: Gitleaks and Trivy "
        "do not open archives; Gitleaks and TruffleHog scan only the history present, so a secret in a commit beyond a "
        "depth-1 clone, the default of GitHub's checkout action [16], goes unseen; Trivy ignores dependency manifests it "
        "does not support (an include-only requirements file, setup.py, pyproject.toml without a lock file); and Gitleaks "
        "treats a repository without commits as clean. In several of these the information is present but not marked as a "
        "problem: an informational log line counts commits or language files scanned."),
  ("p", "**Read errors downgraded to log lines (5 pairs).** Unreadable files are skipped with a warning (Gitleaks), an "
        "error-level log entry (TruffleHog) or a line in Semgrep's summary, which also lists files over its 1 MB default "
        "size limit; Trivy skips an unreadable file without any message. In each case the JSON and SARIF outputs describe "
        "a complete, successful scan."),
  ("p", "**Invalid targets accepted (2 pairs).** TruffleHog in filesystem mode logs an error for a path that does not "
        "exist and exits 0, and Gitleaks in git mode logs that the folder is not a git repository and exits 0; for the same "
        "missing path, TruffleHog in git mode exits with an error."),
 ]),
 ("V. Discussion", [
  ("p", "**For gate builders.** No single channel is enough. A gate should (1) treat exit code 0 as a claim, not as proof; "
        "(2) require a report that exists and parses, which separates errors from findings when a tool uses one code for "
        "both; (3) read tool-specific error fields, such as Bandit's and Semgrep's `errors`; (4) compare the scanned scope "
        "with the repository, for example the number of commits scanned against the history and the manifests present "
        "against those the tool supports, and fetch full history for secret scanning; and (5) treat a scan of nothing as "
        "incomplete rather than clean. SecureGate [1] implements checks 2 and 3 for its scanners and reads Gitleaks's commit count; the "
        "silent cases in Table IV show where further scope checks are needed."),
  ("p", "**Why the tools behave this way.** Most silent cases are reasonable design choices made invisible. Skipping "
        "archives, large files or unsupported manifests keeps scans fast and avoids false failures, and a scanner that "
        "aborted on every unreadable file would break many pipelines. The problem is not the choice but its invisibility: the "
        "decision is made inside the tool, recorded at most in a log line meant for people, and absent from the outputs "
        "that pipelines consume. The same holds for SARIF. The standard defines an execution-status flag and notifications "
        "precisely so that consumers can detect incomplete results [8], yet three of the five tools that write SARIF omit "
        "the invocation record and the other two never set the flag to false."),
  ("p", "**For tool builders.** Four changes would make every downstream gate safer: a distinct exit code for an incomplete "
        "scan; a machine-readable list of skipped inputs and the reason for each; SARIF `executionSuccessful` set to false, "
        "with a notification, whenever any input was skipped or the run failed; and a warning, in the report, when nothing "
        "was scanned or the history is shallow. We will report the silent cases to the maintainers before publication."),
 ]),
 ("VI. Threats to Validity", [
  ("p", "**Construct.** A missing planted finding is our marker of lost coverage; in minimal projects it is unambiguous, "
        "but real projects may lose coverage in ways that leave other findings intact. **Internal.** Report fields and "
        "stderr are classified by keywords relative to each tool's clean control; every silent and log-only pair was "
        "checked by hand, but a signal in an unusually named field could be missed. **External.** The conditions are our "
        "selection, not a sample of real failures; we studied Python inputs, seven tools at versions current in December "
        "2026, one Linux runner and default options. Non-default options, such as larger size limits or archive scanning, "
        "may change individual outcomes; our results describe the behaviour a pipeline gets without them. **Reliability.** "
        "Every pair gave the same outcome in three repetitions; tool versions are pinned and release binaries checked "
        "against published checksums, and the harness and raw outputs are public, so each outcome can be re-run."),
 ]),
 ("VII. Conclusion", [
  ("p", "Security scanners often lose part of their input without saying so in a form a CI gate can read. In our catalogue "
        "they lost coverage in 44 of 61 condition–scanner pairs; 16 of these left no machine-readable trace, 21 exited with "
        "code 0, and none set SARIF's execution-status flag to false. Gates that rely on exit codes inherit these gaps; "
        "gates that read reports and check scope close part of them, and the rest needs changes in the tools themselves."),
  ("p", "**Data availability.** The harness, protocol, pinned versions and workflow are in github.com/DuclasMatsinhe/SecureGate "
        "(SecureGate_Project/experiments/EXP-07-self-reporting); raw outputs of the final run are on branch "
        "semester8-exp02-results under EXP-07/run-46815947923. [AUTHORS: add the Zenodo DOI once archived.]"),
  ("p", "**Use of AI tools.** [DRAFT – to be confirmed by the authors.] An AI assistant (Claude, Anthropic) was used to write "
        "and test the harness and to draft the text. The authors defined the study, reviewed every result and the text, "
        "and take full responsibility for the paper."),
 ]),
]

REFERENCES = [
 "D. A. F. Matsinhe and D. Zala, “Evidence-aware security gating for CI/CD pipelines: Detecting silent passes when SAST, SCA and secret scanners fail,” manuscript in preparation, 2026.",
 "K. Li et al., “Comparison and evaluation on static application security testing (SAST) tools for Java,” in Proc. ESEC/FSE, 2023, pp. 921–933.",
 "S. Lipp, S. Banescu, and A. Pretschner, “An empirical study on the effectiveness of static C code analyzers for vulnerability detection,” in Proc. ISSTA, 2022, pp. 544–555.",
 "L. Zhao et al., “Software composition analysis for vulnerability detection: An empirical study on Java projects,” in Proc. ESEC/FSE, 2023, pp. 960–972.",
 "S. K. Basak, J. Cox, B. Reaves, and L. Williams, “A comparative study of software secrets reporting by secret detection tools,” in Proc. ESEM, 2023, pp. 1–12.",
 "M. Miao, A. Mordahl, D. Soles, A. Beideck, and S. Wei, “An extensive empirical study of nondeterministic behavior in static analysis tools,” in Proc. ICSE, 2025, pp. 1064–1076.",
 "F. Hashmat, Z. A. Aljaali, M. Shen, and A. Machiry, “Insights from running 24 static analysis tools on open source software repositories,” in Proc. ICISS, LNCS 15416, Springer, 2024, pp. 225–245.",
 "OASIS, “Static Analysis Results Interchange Format (SARIF) Version 2.1.0,” OASIS Standard, Mar. 2020.",
 "M.-C. Hsueh, T. K. Tsai, and R. K. Iyer, “Fault injection techniques and tools,” Computer, vol. 30, no. 4, pp. 75–82, 1997.",
 "N. P. Kropp, P. J. Koopman, and D. P. Siewiorek, “Automated robustness testing of off-the-shelf software components,” in Proc. 28th Int. Symp. Fault-Tolerant Computing, 1998, pp. 230–239.",
 "F. Zampetti, S. Scalabrino, R. Oliveto, G. Canfora, and M. Di Penta, “How open source projects use static code analysis tools in continuous integration pipelines,” in Proc. MSR, 2017.",
 "F. Zampetti, C. Vassallo, S. Panichella, G. Canfora, H. Gall, and M. Di Penta, “An empirical characterization of bad practices in continuous integration,” Empirical Softw. Eng., vol. 25, 2020.",
 "H. Aïdasso, F. Bordeleau, and A. Tizghadam, “On the illusion of success: An empirical study of build reruns and silent failures in industrial CI,” arXiv:2509.14347, 2025.",
 "L. Zheng et al., “Why do GitHub Actions workflows fail? An empirical study,” ACM Trans. Softw. Eng. Methodol., vol. 35, no. 5, 2026.",
 "M. Bedjaoui, M. Y. Kazi Tani, and S. M. Benslimane, “Evaluating static security gates and learned detectors on LLM-generated code in CI/CD pipelines,” IEEE Access, vol. 14, pp. 161159–161182, 2026.",
 "GitHub, “actions/checkout,” README (fetch-depth input, default 1), github.com/actions/checkout. Accessed Dec. 2026.",
]
