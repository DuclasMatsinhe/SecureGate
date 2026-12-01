EXP-06 (random corruption of real scanner reports), run offline on 2026-12-01 in the authors' workspace (no scanner runs; the engine replays recorded outputs).
Script: SecureGate_Project/experiments/EXP-06-random-corruption/mutate.py (branch semester8-final, with the drop_element description fix).
Input: recordings of EXP-05 workflow run 46579238842 (EXP-05/run-46579238842, repetition r1, 13 projects).
SHA-256 over the sorted recording files' digests: 6fd068ec6dc261b2926efac873d188ee27fa645525e6a6f52b5444a48950158e
Command: python mutate.py recordings --per-report 40 --seed 20261201 --out .
Deterministic: the same seed and recordings give the same mutants.csv.
Note: mutants are not de-duplicated; very small reports (a clean Gitleaks report is the 3 bytes "[]\n") give repeated identical mutants.
