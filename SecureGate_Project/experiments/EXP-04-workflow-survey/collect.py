"""EXP-04 step 1: sample public GitHub Actions workflows that run Semgrep, Gitleaks or pip-audit.

For each tool, one GitHub code search (query below), first 1,000 results (the API maximum, in
GitHub's best-match order), then a seeded random sample of SAMPLE files per tool. Each sampled
file is read with git from the head of the repository's default branch, and whether it is still the blob
the search returned is recorded. Requires the gh CLI (authenticated).

  python collect.py OUTDIR          # writes OUTDIR/search_<tool>.json, sample.json, files/<n>.yml
"""
import json
import random
import subprocess
import sys
import time
from pathlib import Path

QUERIES = {
    "semgrep": "semgrep path:.github/workflows language:YAML",
    "gitleaks": "gitleaks path:.github/workflows language:YAML",
    "pip-audit": "pip-audit path:.github/workflows language:YAML",
}
SAMPLE = 100
SEED = 20261201


def gh(args):
    for attempt in range(6):
        p = subprocess.run(["gh", "api", *args], capture_output=True, text=True)
        if p.returncode == 0:
            return json.loads(p.stdout)
        if "rate limit" in p.stderr.lower() or "403" in p.stderr or "secondary" in p.stderr.lower():
            time.sleep(65)
            continue
        raise RuntimeError(p.stderr[:500])
    raise RuntimeError("rate limited")


def main():
    out = Path(sys.argv[1]); (out / "files").mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    sample = []
    for tool, q in QUERIES.items():
        f = out / f"search_{tool}.json"
        if f.exists():
            items = json.loads(f.read_text())
        else:
            items, total = [], None
            for page in range(1, 11):
                r = gh(["-X", "GET", "search/code", "-f", f"q={q}", "-f", "per_page=100", "-f", f"page={page}"])
                total = r["total_count"]
                items += [{"repo": i["repository"]["full_name"], "path": i["path"], "sha": i["sha"],
                           "fork": i["repository"].get("fork", False)} for i in r["items"]]
                if len(r["items"]) < 100:
                    break
                time.sleep(7)  # code search allows 10 requests per minute
            f.write_text(json.dumps({"query": q, "total_count": total, "retrieved": len(items),
                                     "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "items": items}, indent=1))
            items = json.loads(f.read_text())
        pool = sorted({(i["repo"], i["path"], i["sha"]) for i in items["items"] if not i["fork"]})
        for repo, path, sha in rng.sample(pool, min(SAMPLE, len(pool))):
            sample.append({"tool": tool, "repo": repo, "path": path, "sha": sha})
    def fetch(s):
        """Shallow, blob-less fetch of the default branch; read the file at HEAD; record whether it is the searched blob."""
        tmp = out / "git" / f"{s['n']:03d}"
        dest = out / "files" / f"{s['n']:03d}.yml"
        if dest.exists():
            return
        subprocess.run(["rm", "-rf", str(tmp)]); tmp.mkdir(parents=True)
        g = lambda *a: subprocess.run(["git", "-C", str(tmp), *a], capture_output=True, text=True, timeout=120)
        g("init", "-q")
        r = g("fetch", "-q", "--depth", "1", "--filter=blob:none", f"https://github.com/{s['repo']}", "HEAD")
        if r.returncode:
            s["status"] = "fetch_failed"; return
        s["commit"] = g("rev-parse", "FETCH_HEAD").stdout.strip()
        blob = g("rev-parse", f"FETCH_HEAD:{s['path']}").stdout.strip()
        if not blob:
            s["status"] = "file_gone"; return
        s["head_blob"] = blob
        s["status"] = "same_blob" if blob == s["sha"] else "changed_since_search"
        dest.write_bytes(subprocess.run(["git", "-C", str(tmp), "cat-file", "blob", blob], capture_output=True, timeout=120).stdout)
        subprocess.run(["rm", "-rf", str(tmp)])

    from concurrent.futures import ThreadPoolExecutor
    for n, s in enumerate(sample):
        s["n"] = n
    with ThreadPoolExecutor(12) as ex:
        list(ex.map(fetch, sample))
    (out / "sample.json").write_text(json.dumps(sample, indent=1))
    print(len(sample), "files")


if __name__ == "__main__":
    main()
