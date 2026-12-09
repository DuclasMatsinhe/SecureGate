"""Print-quality figures for the SecureGate paper.

Figure 1: the gate's pipeline for one run (drawn).
Figure 2: silent-pass rate per strategy and level, read from the EXP-02 final run's metrics.json.

  python make_figures.py METRICS_JSON OUTDIR
Writes fig1_pipeline.{pdf,png} and fig2_silent_pass.{pdf,png} (PDF is vector; PNG is 600 dpi).
"""
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch

for f in Path("/usr/share/texmf/fonts/opentype/public/tex-gyre").glob("texgyretermes-*.otf"):
    font_manager.fontManager.addfont(str(f))
plt.rcParams.update({"font.family": "TeX Gyre Termes", "font.size": 9, "pdf.fonttype": 42, "ps.fonttype": 42,
                     "hatch.linewidth": 0.8,
                     "axes.spines.top": False, "axes.spines.right": False})
INK, QUIET, AXIS, GRID = "#1a1a1a", "#555555", "#8c8c8c", "#e3e3e3"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"   # validated categorical slots 1-3


def save(fig, out, name):
    for ext, kw in (("pdf", {}), ("png", {"dpi": 600}), ("eps", {})):
        fig.savefig(out / f"{name}.{ext}", bbox_inches="tight", pad_inches=0.03, **kw)
    plt.close(fig)


def figure1(out):
    fig, ax = plt.subplots(figsize=(6.8, 2.5))
    ax.set_xlim(0, 830); ax.set_ylim(310, 40); ax.axis("off")
    W, H, ra, rb, cols = 254, 76, 110, 250, (142, 415, 688)
    boxes = [
        (cols[0], ra, "Policy file (TOML)", ["strategy, thresholds,", "timeouts, pinned rules"], False),
        (cols[1], ra, "Run scanners", ["Semgrep, pip-audit, Gitleaks;", "killed after the timeout"], False),
        (cols[2], ra, "Validate evidence", ["execution, report, JSON, schema,", "consistency, coverage (+ parse)"], True),
        (cols[2], rb, "Decide verdict", ["PASS, BLOCK or", "INCOMPLETE (S3)"], False),
        (cols[1], rb, "Write run manifest", ["versions, hashes, timings,", "reasons; schema-checked"], False),
        (cols[0], rb, "Exit code gates CI", ["0 PASS · 1 BLOCK", "2 INCOMPLETE · 3 invalid policy"], False),
    ]
    for cx, cy, name, lines, main in boxes:
        ax.add_patch(FancyBboxPatch((cx - W / 2, cy - H / 2), W, H, boxstyle="round,pad=0,rounding_size=8",
                                    fc=BLUE if main else "white", alpha=0.12 if main else 1, ec="none"))
        ax.add_patch(FancyBboxPatch((cx - W / 2, cy - H / 2), W, H, boxstyle="round,pad=0,rounding_size=8",
                                    fc="none", ec=BLUE if main else AXIS, lw=1.6 if main else 1.0))
        ax.text(cx, cy - 14, name, ha="center", va="center", fontsize=10, fontweight="bold", color=INK)
        for k, t in enumerate(lines):
            ax.text(cx, cy + 6 + 15 * k, t, ha="center", va="center", fontsize=7.3, color=INK if main else QUIET)
    arrows = [((cols[0] + W / 2, ra), (cols[1] - W / 2, ra)), ((cols[1] + W / 2, ra), (cols[2] - W / 2, ra)),
              ((cols[2], ra + H / 2), (cols[2], rb - H / 2)), ((cols[2] - W / 2, rb), (cols[1] + W / 2, rb)),
              ((cols[1] - W / 2, rb), (cols[0] + W / 2, rb))]
    for (x0, y0), (x1, y1) in arrows:
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle="-|>", color=AXIS, lw=1.0, mutation_scale=9))
    save(fig, out, "fig1_pipeline")


def figure2(metrics, out):
    m = json.load(open(metrics))
    arms = ["S0", "S1", "S2", "S3", "S3P"]
    # colour plus a distinct fill pattern per series, so the figure also reads in greyscale
    series = [("L2", "Real scanners, synthetic projects (L2, 37 cells)", BLUE, ""),
              ("R", "Real scanners, public projects (R, 45 cells)", ORANGE, "////"),
              ("L1", "Simulated outputs (L1, 55 cells)", AQUA, "...")]
    fig, ax = plt.subplots(figsize=(6.4, 2.9))
    bw, gap = 0.24, 0.02
    for i, (lvl, label, color, hatch) in enumerate(series):
        per = m["levels"][lvl]["per_arm"]
        xs, ys = [], []
        for j, a in enumerate(arms):
            if a in per:
                xs.append(j + (i - 1) * (bw + gap)); spr = per[a]["SPR_cells"]; ys.append(100 * spr["k"] / spr["n"])  # from counts: the stored rate is rounded
        ax.bar(xs, ys, width=bw, color=color, label=label, zorder=3, hatch=hatch, edgecolor="white", linewidth=0)
        for x, y in zip(xs, ys):
            ax.text(x, y + 1.2, f"{y:.1f}" if y else "0", ha="center", va="bottom", fontsize=7.5, color=INK)
        if lvl == "L1":   # L1 has no S3P arm
            ax.text(len(arms) - 1 + (i - 1) * (bw + gap), 1.2, "n/a", ha="center", va="bottom", fontsize=7, color=QUIET)
    ax.set_xticks(range(len(arms)), arms)
    ax.set_ylabel("Faulted cells that got PASS (%)", color=INK)
    ax.set_ylim(0, 55)
    ax.yaxis.grid(True, color=GRID, lw=0.6, zorder=0)
    ax.tick_params(colors=QUIET, length=0)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(AXIS); ax.spines[s].set_linewidth(0.6)
    ax.legend(frameon=False, fontsize=8, loc="upper right")
    save(fig, out, "fig2_silent_pass")


if __name__ == "__main__":
    out = Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
    figure1(out)
    figure2(sys.argv[1], out)
    print("ok")
