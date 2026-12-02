# Conference paper: "Do Security Scanners Report Their Own Failures?"

IEEE two-column conference draft on EXP-07 (scanner failure self-reporting), companion to the journal paper
in `../` (gate design). It reports EXP-07 only and cites the journal paper for the workflow-survey result.

- `content.py`: the text, tables and references; `build.py`: writes the Word file (python-docx).
- `make_fig.py cells.json .`: draws Figure 1 from `cells.json`, the analysis output of EXP-07 final run
  46815947923 (copied from `EXP-07/run-46815947923/analysis/cells.json` on the results branch).

Every number in the text was checked against `cells.json`.
