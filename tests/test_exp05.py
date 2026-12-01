"""EXP-05 realistic-rules harness: covers all thirteen real projects, and replay judges identical evidence."""

import csv
import importlib.util
import json
import subprocess
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXP05 = ROOT / "SecureGate_Project" / "experiments" / "EXP-05-realistic-rules"


def _load():
    spec = importlib.util.spec_from_file_location("exp05_realistic", EXP05 / "realistic.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_project_set_is_the_five_r_and_eight_h_projects():
    m = _load()
    assert len(m.REPOS) == 13
    assert sum(v[0] == "R" for v in m.REPOS.values()) == 5
    assert sum(v[0] == "H" for v in m.REPOS.values()) == 8
    shards = [m.heldout.shard_repos(m.REPOS, f"{i}/13") for i in range(1, 14)]
    assert sorted(k for s in shards for k in s) == sorted(m.REPOS)


def test_dry_run_replays_one_recording_under_every_arm(tmp_path, monkeypatch):
    m = _load()
    h = m.h

    def fake_repo(root, name, url, commit):
        d = tmp_path / "repos" / name
        d.mkdir(parents=True)
        (d / "app.py").write_text("x = 1\n")
        return d

    class FakeRecorder(h.ReplayRunner):  # stands in for the real scanners
        def __init__(self):
            super().__init__({t: h._base(t, t == "semgrep") for t in h.SCANNERS})
            self.recorded = self.behaviours

    monkeypatch.setattr(h, "fetch_repo", fake_repo)
    monkeypatch.setattr(m, "RecordingRunner", FakeRecorder)
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n")
    out = tmp_path / "out"
    m.run(types.SimpleNamespace(out=str(out), rules=str(rules), shard="1/13", reps=2))
    rows = list(csv.DictReader(open(out / "runs.csv")))
    assert len(rows) == 2 * len(m.ARMS)
    assert {r["arm"] for r in rows} == set(m.ARMS)
    assert all(r["replay_matches_live"] == "True" for r in rows if r["arm"] == "S3P")
    assert (out / "recordings" / "microblog-r1" / "semgrep.json").exists()
    summary = subprocess.run([sys.executable, str(EXP05 / "analyse.py"), str(out), "--out", str(tmp_path / "a")],
                             capture_output=True, text=True, check=True).stdout
    assert "Replayed S3P verdict equals the live S3P verdict in 2/2 scans." in summary
    assert json.loads((tmp_path / "a" / "metrics.json").read_text())["runs"] == len(rows)


def test_exp06_mutation_runs_on_recordings(tmp_path, monkeypatch):
    """EXP-06 corrupts recorded reports and judges each corruption under S0-S3."""
    test_dry_run_replays_one_recording_under_every_arm(tmp_path, monkeypatch)
    script = ROOT / "SecureGate_Project" / "experiments" / "EXP-06-random-corruption" / "mutate.py"
    out = tmp_path / "exp06"
    subprocess.run([sys.executable, str(script), str(tmp_path / "out" / "recordings"), "--per-report", "5",
                    "--out", str(out)], capture_output=True, text=True, check=True)
    rows = list(csv.DictReader(open(out / "mutants.csv")))
    assert len(rows) == 3 * 5 * 4  # three scanners, five mutants each, four arms
    assert all(r["outcome"] in ("DETECTED", "ACCEPTED_SAME", "ACCEPTED_CHANGED") for r in rows)
    assert not any(r["outcome"] == "DETECTED" for r in rows if r["arm"] == "S0")
