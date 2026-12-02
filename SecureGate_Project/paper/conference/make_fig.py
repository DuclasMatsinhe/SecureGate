"""Figure 1 of the conference paper: outcome per scanner configuration (EXP-07 final run 46815947923).
  python make_fig.py cells.json OUTDIR      # writes fig_outcomes.png (600 dpi) and fig_outcomes.pdf
Colours: the validated categorical palette (blue, aqua, yellow, magenta); counts are labelled in every segment."""
import collections, json, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm

for f in ("/usr/share/texmf/fonts/opentype/public/tex-gyre/texgyretermes-regular.otf",):
    try:
        fm.fontManager.addfont(f)
        plt.rcParams["font.family"] = "TeX Gyre Termes"
    except Exception:
        plt.rcParams["font.family"] = "serif"
plt.rcParams["font.size"] = 8
cells = json.load(open(sys.argv[1]))
out = sys.argv[2]
order = ["semgrep", "bandit", "pip-audit", "osv-scanner", "trivy-vuln", "gitleaks-git", "gitleaks-dir", "trufflehog-git", "trufflehog-fs", "trivy-secret"]
names = {"semgrep": "Semgrep", "bandit": "Bandit", "pip-audit": "pip-audit", "osv-scanner": "OSV-Scanner", "trivy-vuln": "Trivy (vuln)",
         "gitleaks-git": "Gitleaks (git)", "gitleaks-dir": "Gitleaks (dir)", "trufflehog-git": "TruffleHog (git)",
         "trufflehog-fs": "TruffleHog (fs)", "trivy-secret": "Trivy (secret)"}
cats = [("COVERED", "Finding still reported", "#257de0", "white"), ("SIGNALLED", "Lost, signalled (machine-readable)", "#00b894", "white"),
        ("LOG_ONLY", "Lost, log only", "#f2a600", "#222222"), ("SILENT", "Lost, silent", "#e24d8b", "white")]
cnt = {t: collections.Counter(c["outcomes"][0] for c in cells if c["tool"] == t and not c["condition"].startswith("control")
                              and not c["outcomes"][0].startswith("NOTHING")) for t in order}
fig, ax = plt.subplots(figsize=(3.5, 2.75))
ys = list(range(len(order)))[::-1]
for t, y in zip(order, ys):
    left = 0
    for k, _, col, tc in cats:
        v = cnt[t][k]
        if v:
            ax.barh(y, v, left=left, color=col, edgecolor="white", linewidth=1.0, height=0.72)
            ax.text(left + v / 2, y, str(v), ha="center", va="center", fontsize=7, color=tc)
            left += v
ax.set_yticks(ys)
ax.set_yticklabels([names[t] for t in order])
ax.set_xlabel("Conditions with a planted finding")
ax.set_xlim(0, 7.2)
ax.set_xticks(range(0, 8))
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
for s in ("left", "bottom"):
    ax.spines[s].set_color("#999999")
ax.tick_params(colors="#333333", length=2)
ax.xaxis.grid(True, color="#e5e5e5", linewidth=0.6)
ax.set_axisbelow(True)
for y in (7.5, 4.5):  # SAST | SCA | secrets
    ax.axhline(y, color="#bbbbbb", linewidth=0.6, linestyle=(0, (2, 2)))
handles = [plt.Rectangle((0, 0), 1, 1, color=c) for _, _, c, _ in cats]
fig.legend(handles, [l for _, l, _, _ in cats], loc="upper center", ncol=2, frameon=False, fontsize=7, handlelength=1,
           columnspacing=1, bbox_to_anchor=(0.56, 1.0))
fig.tight_layout(rect=(0, 0, 1, 0.88))
fig.savefig(f"{out}/fig_outcomes.png", dpi=600)
fig.savefig(f"{out}/fig_outcomes.pdf")
print({t: dict(cnt[t]) for t in order})
