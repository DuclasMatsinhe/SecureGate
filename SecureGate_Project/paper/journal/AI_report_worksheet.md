# Turnitin AI report: what it flagged and what to rewrite

Report: Turnitin AI writing check run by Dr. Zala on 9 December 2026 on the 2 December draft (submission ID trn:oid:::3618:161244544). Result: 24% of the text flagged as likely AI-generated.

## 1 What this means

The flags are fair: an AI assistant helped draft the text, as the paper's "Use of AI tools" statement already says. Software Quality Journal allows this when it is declared in Methods, and the statement in the current manuscript declares it, so the statement stays as it is whatever the score.

The score drops only if the flagged passages are rewritten in your own words. Rewriting them with another AI tool would not make them yours, and the guide asked for human accountability for every sentence. Keep every number, citation and technical term; change how the sentence is built.

Turnitin itself warns that its score can be wrong and is not a basis for decisions on its own. Technical text (method steps, definitions, lists of options) is often flagged because it is written plainly.

## 2 Flagged passages still in the current manuscript

Each item gives the section where the passage is now and the current wording. Of the 68 flagged sentences, about 51 are still in the manuscript word for word. Items marked "changed" were already reworded since 2 December; check them anyway.

### 1 Introduction

1. A scanner that crashed, timed out, scanned no files or wrote an empty report can look exactly like a scanner that found nothing.

2. Section 6 discusses them, Section 7 covers threats to validity, ethics and sustainability, and Section 8 concludes.

### 2 Background and related work

3. Scanners signal their result in two ways.

4. Reports carry more: Semgrep's JSON lists scanned and skipped paths and errors, pip-audit's lists every audited dependency with any skip reason, and Gitleaks logs how many commits it scanned.

5. The information a gate needs often exists; the question is whether gates read it.

6. Combining SAST, SCA and secret detection in one pipeline is established practice [1], [22], [23]. (changed)

### 3 SecureGate design

7. Each scanner runs as an argument list (never through a shell) with its policy timeout; on timeout the whole process group is killed.

8. Valid evidence with a finding at or above the threshold gives BLOCK.

9. Under S3, any required scanner with invalid evidence gives INCOMPLETE; findings from valid scanners are still listed as blocking reasons, and findings parsed from invalid evidence are kept but marked.

10. A run with a confirmed finding from a valid scanner always fails the job, even when the policy relaxes INCOMPLETE to a warning.

11. Exit codes are 0 (PASS), 1 (BLOCK), 2 (INCOMPLETE) and 3 (invalid policy); in CI the exit code alone decides whether the job, and therefore the Docker build, continues. (changed)

12. The sentence defining each scanner\'s evidence category, findings and blocking threshold, just before equation (1). (changed)

### 4 Methodology

13. Before the experiment we ran the real tools on 26 controlled cases (10 controls and 16 failure cases) to ground the fault catalogue in observed behaviour.

14. Three findings shaped the design: Gitleaks run on a folder that is not a git repository exited 0 with an empty report (a real silent pass); pip-audit and Gitleaks (with default settings) use exit code 1 both for findings and for crashes; and Semgrep reported no error for a Python file with a syntax error.

15. Table 5 lists the ten fault classes and the category the gate is expected to assign, recorded before the final run. (changed)

16. R (real projects) runs the same binaries on five public Python projects pinned to a commit and fetched read-only.

17. Because the cells are a designed set, not a sample, these rates describe the catalogue: they depend on how many cells each fault class has and do not estimate how often gates fail in practice.

18. We therefore report counts, give no confidence intervals for designed cells and do not test differences between strategies for significance. (changed)

19. Overhead is the evidence-validation time measured inside the engine, separately from scanner execution, as a median over runs without an injected fault. (changed)

20. S3P is not included because its check reads source files, not reports.

21. All reported numbers are produced by the released scripts from the archived run data, not written by hand.

22. The authors reviewed the code, results and text, and take full responsibility for the content of this paper.

### 5 Results

23. Simulation (L1) shows the same pattern (S0: 17 of 55 cells).

24. Faulted cells whose modal verdict was PASS, by fault class and strategy (real binaries, synthetic projects, L2).

25. Values are cell counts; lower is better.

26. S1's schema checks catch broken reports but not coverage faults or an exit code that contradicts its report (F8–F10), which need S2; S2 and S3 stop exactly the same cells.

27. Under S3, 36 of 37 faulted L2 cells got INCOMPLETE with the expected category, and every faulted cell at L1, R and H did.

28. The one miss is the Semgrep syntax-error case (F9): Semgrep lists the file as scanned and reports no error, so the protocol predicted a pass under S2 and S3 while keeping PARTIAL\_COVERAGE as the ground truth; only S3P catches it.

29. The lower S0 rate reflects masking, not safety: four projects have 61–189 known-vulnerability findings in their pinned dependencies, so a fault in Semgrep or Gitleaks hides behind pip-audit's BLOCK.

30. Misattribution fell with S3: a tool failure was reported as BLOCK, as if the code were at fault, in 45. (changed)

### 6 Discussion

31. Yet the exit code alone decides in 81% of the public workflows we sampled. (changed)

32. Configuring a distinct leak exit code for Gitleaks (we use 3) removes one ambiguity, and pip-audit's and Semgrep's strict options turn some unanalysed input into a non-zero exit. (changed)

33. Schema checks are not enough.

34. Coverage needs tool-specific knowledge: Semgrep's list of scanned paths, pip-audit's dependency list and Gitleaks' commit count.

35. S1 can also be less safe than S0: when pip-audit or Gitleaks exits with its findings code but its report lists nothing, S0 blocks on the exit code while S1 trusts the empty report and passes.

36. With real binaries this happened in two cells (F10), the only cells silent under S1 but not under S0.

37. The scanners' own coverage information proved more reliable: every alarm that S2 and S3 raised on unmodified projects traced to a gap the scanner reported (unparsable templates, rule timeouts, zero audited dependencies).

38. The pip-audit case shows the value of a check that counts what was audited, since the tool printed "No known vulnerabilities found" after auditing nothing.

39. This suggests concrete requests to tool builders: Semgrep could list files it parsed only partially; pip-audit could warn, or exit with an error, when it audited zero dependencies, for example because `--no-deps` left an include line unresolved; and every scanner could emit SARIF's `executionSuccessful` flag, which none of the surveyed workflows reads. (changed)

40. INCOMPLETE separates tool failure from findings: a design argument.

41. S2 and S3 stop the same runs; the difference is what the developer learns.

42. Under S2 a crashed scanner and a real vulnerability both read as BLOCK, so the failed check alone does not reveal which occurred. (changed)

43. Under S3 the verdict says the evidence failed, names the cause, and still lists the genuine findings from the other scanners (RQ5), which should let teams route scanner breakage to tooling owners and findings to developers.

44. We have not measured this benefit with developers.

45. The policy option that relaxes INCOMPLETE to a warning reopens the silent-pass channel for runs with no valid finding, so it should be used only with a visible alert; a confirmed finding still fails the job under it.

46. Rule packs interact with coverage.

47. In our own pipeline, Semgrep's p/github-actions pack first reported parse errors on the gate's workflow files.

48. The cause was workflow expressions written inside shell scripts, the pattern the pack itself warns about, and the gate rightly reported partial coverage until it was fixed.

49. For practitioners: do not let a security job pass on exit code alone; check that a report exists, parses, agrees with the exit code and covers the input, and give scanner failure its own verdict.

50. For tool builders: separate exit codes for findings and errors, machine-readable coverage and an execution-status flag would make every downstream gate safer.

51. One limit remains for everyone: a well-formed report from which findings were removed cannot be detected from the report alone (38 of 1,560 corruptions).

52. Detecting it needs an independent source, such as a second scanner or a signed report. (changed)

### 7 Threats to validity, ethics and sustainability

53. The designed faults are defined by us and mapped to checks we built, so the EXP-02 comparison is largely true by construction; we present it as a verification and draw empirical conclusions only from EXP-03 to EXP-06.

54. Silent-pass rates describe designed cell sets, not how often scanners fail in practice, and their Wilson intervals describe uncertainty within those sets.

55. Random corruption (EXP-06) tests the checks against faults we did not design, but its operators are not a model of how often real reports are corrupted.

56. The workflow survey classifies files statically and does not observe whether their scanners ever fail.

57. pip-audit audits only the pinned requirements as written, not transitive dependencies, and its data change over time, so SCA findings are tied to their run date; on flasky the result depends on these options (Section 5). (changed)

58. The survey covers the first 1,000 search hits per tool in GitHub's undocumented best-match order, not all workflows, and may over-represent popular repositories. (changed)

59. Every run records tool versions, full commands, policy and rule-file hashes and timings, and verdicts were identical across repetitions, shards and the two EXP-05 workflow runs.

60. Timing on shared hosted runners is noisy, so overhead is reported as medians measured inside the engine.

Also flagged but split across lines in the report, so not matched automatically: the keywords line (now replaced by the SQJ keywords), the sentence on GitHub Actions showing a broken tool and a security block as the same failed check (Introduction), the SARIF sentence in "Background: what scanners report", the first equation sentence ("Formally, let S be ..."), the Figure 2 caption, and the misattribution sentence in RQ4.

## 3 Paragraphs added after 2 December (not in the report)

These were written after the draft Dr. Zala checked, with the same AI help, so a new check would likely flag them too:

- Abstract (rewritten for the 250-word limit)
- Introduction: the paragraph that defines a silent pass ("From the viewpoint of software quality, a security gate is a verifier ...")
- Section 2: the "Verification quality" paragraph, and the new sentences in "Integrated DevSecOps pipelines", "Scanner accuracy and reliability" and "Gap" (database search, Gangaiah et al., Nguyen)
- Section 4: "Hardened baseline (EXP-08)"
- Section 6: "INCOMPLETE has an operational cost" and "Failures an attacker can cause"
- Section 7: "Dual use"
- Section 8: the opening sentences of the Conclusion
- Statements and Declarations (short and factual; rewording is optional)

## 4 Suggested order

1. Abstract and Introduction first: editors and reviewers read them first.
2. Discussion (section 6): the largest flagged block (most of pages 18–20 of the report).
3. The new paragraphs listed in part 3.
4. Methods and Results last: they are mostly numbers and definitions, so keep changes small there.
5. Send the edited Word file back; I will rebuild the LaTeX, check that no number, citation or reference changed, and Dr. Zala can run the check again.
