# Cover letter

Dharmendrasinh Zala and Duclas Argentina Francisco Matsinhe\
Department of ICT, Faculty of Engineering and Technology, Marwadi University, Rajkot, Gujarat, India

9 December 2026

To the Editor-in-Chief, Software Quality Journal

Dear Editor,

We submit the manuscript "Evidence-aware security gating for CI/CD pipelines: detecting silent passes when SAST, SCA and secret scanners fail — a study of Python projects on GitHub Actions" for consideration as a research article in Software Quality Journal.

**Problem.** Security gates in CI/CD pipelines decide whether a change may proceed based on what static analysis, dependency and secret scanners report. When a scanner crashes, times out, writes no report or covers only part of the code, many gates still see a zero exit code and let the change through. We call this a silent pass. The gate's verdict looks like verification evidence, but the evidence was never produced.

**Contribution.** We define the silent pass formally, release SecureGate, a gate that validates scanner evidence before using it, and compare five handling strategies under controlled faults. Exit-code-only gating passed 17 of 37 faulted cells (45.9%) on synthetic projects and 10 of 45 on real projects; evidence validation removed all silent passes in a pre-registered transfer to eight unseen projects. A survey of 249 public workflows found that 202 (81.1%) gate on exit codes alone. We also report two scanner behaviours that cause silent passes even under the tools' strict options.

**Fit to SQJ.** The paper treats a security gate as a verifier whose own verdict needs verifying. It draws on test-oracle, test-adequacy and flaky-test research, and on fault injection, and it cites earlier SQJ work on CI quality and static analysis rules. We think it fits the journal's interest in software verification, testing and quality assurance in practice.

**Reuse of material.** The manuscript has not been published and is not under consideration elsewhere. It builds on the B.Tech project of Duclas Argentina Francisco Matsinhe (Marwadi University, subject 01CT3801), supervised by Dharmendrasinh Zala. The same authors have a separate conference paper in preparation, "Do Security Scanners Report Their Own Failures? An Empirical Study of Silent Coverage Loss in SAST, SCA and Secret Scanners", which measures whether seven scanners report their own failures (EXP-07). That study is not reported in this manuscript, and this manuscript's experiments are not reported there. [CONFIRM: the conference paper's status and venue, that the two papers share no text, and whether the project report is public.] The research data and software are archived on Zenodo, as listed below.

**Replication package.** All code, frozen protocols, run manifests, scanner outputs and per-run results are public:

- Software (SecureGate v1.1.0): https://doi.org/10.5281/zenodo.24999268
- Results of EXP-03 to EXP-08: https://doi.org/10.5281/zenodo.24999658
- EXP-02 data: https://doi.org/10.5281/zenodo.24454737
- EXP-03 pre-registration: https://doi.org/10.5281/zenodo.24456056

Each experiment folder has a README that explains how to reproduce its numbers.

**Responsible disclosure.** The two scanner behaviours (an unreported Semgrep parse failure and a pip-audit audit of zero dependencies) will be reported to the Semgrep and pip-audit maintainers before publication, as stated in Section 7. [If already reported before submission: replace with the date and issue links.]

The authors declare no competing interests and received no specific funding for this work. Both authors approved the submission.

Yours sincerely,

Dharmendrasinh Zala (corresponding author)

dharmendrasinh.zala@marwadieducation.edu.in

ORCID 0000-0002-6247-9091

Duclas Argentina Francisco Matsinhe

ORCID 0009-0005-2339-7148

# Suggested reviewers

None of the people below has collaborated with either author, belongs to Marwadi University, or was contacted about this work. Several wrote papers that the manuscript cites, which is not a conflict, but please confirm that neither author knows them personally. Affiliations were checked against public pages on 9 December 2026.

| Name | Institution, country | Contact or record | Expertise relevant to the paper |
|---|---|---|---|
| Dr. Fiorella Zampetti | University of Sannio, Italy | https://conf.researchr.org/profile/fiorellazampetti | Continuous integration bad practices, static analysis tools in CI |
| Dr. Dusica Marijan | Simula Research Laboratory, Norway | dusica@simula.no | Testing in continuous integration, test prioritisation |
| Prof. Phil McMinn | University of Sheffield, United Kingdom | p.mcminn@sheffield.ac.uk | Test oracles, flaky tests, mutation analysis |
| Prof. Alexander Pretschner | Technical University of Munich, Germany | alexander.pretschner@tum.de | Software testing and information security; static analyser evaluation |
| Prof. Santiago Torres-Arias | Purdue University, United States | Purdue ECE faculty page [CONFIRM e-mail] | Software supply chain security, in-toto, CI/CD security guidance |

Note: Thomas Durieux (restarted and flaky CI builds) was considered but left out, because he now works at Endor Labs, a company that sells dependency-scanning tools.
