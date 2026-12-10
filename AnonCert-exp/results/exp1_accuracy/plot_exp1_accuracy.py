"""Experiment 1 (revocation-check accuracy): redraw exp1_accuracy.pdf / .png from exp1_accuracy.csv.

Put this file next to exp1_accuracy.csv and run:

    python plot_exp1_accuracy.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CSV_PATH = os.path.join(HERE, "exp1_accuracy.csv")
OUT_PDF = os.path.join(HERE, "exp1_accuracy.pdf")
OUT_PNG = os.path.join(HERE, "exp1_accuracy.png")

# ---------------------------------------------------------------- style
plt.rcParams.update({
        "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "mathtext.fontset": "stix",   # 公式里的 $n$ 也用类 Times 字体
    "font.size": 8,
    "axes.titlesize": 8.5,
    "axes.labelsize": 8,
    "xtick.labelsize": 7,
    "ytick.labelsize": 7,
    "legend.fontsize": 7,
    "axes.grid": True,
    "grid.alpha": 0.3,
    "lines.linewidth": 1.2,
    "lines.markersize": 4,
    "figure.dpi": 300,
    "savefig.bbox": "tight",
    "pdf.fonttype": 42,        # embed TrueType fonts (required by many venues)
})
FIGSIZE = (7.2, 2.4)           # double-column full width
WSPACE = 0.38
FPR_FLOOR = 1e-7               # FPR = 0 is drawn here, with hollow markers

# color, marker (measured = solid line, theory = dashed line)
STYLE = {
    "BCCBF":         ("#C0392B", "o"),
    "BCCBF (W=32)":  ("#E67E22", "^"),
    "CBF (8-bit)":   ("#2E86C1", "s"),
    "CBF (256-bit)": ("#8E44AD", "D"),
    "CGBF":          ("#27AE60", "v"),
}
FPR_SCHEMES = ["BCCBF", "BCCBF (W=32)", "CBF (8-bit)", "CBF (256-bit)"]

# ---------------------------------------------------------------- data
NUM_KEYS = ("memory_kb", "revoked", "fpr", "fpr_theory", "insert_fail_rate", "rate")

rows = []
with open(CSV_PATH, newline="") as f:
    for r in csv.DictReader(f):
        for k in NUM_KEYS:
            r[k] = float(r[k]) if r.get(k) not in (None, "") else None
        rows.append(r)

mem_rows = [r for r in rows if r["sweep"] == "memory"]
rate_rows = [r for r in rows if r["sweep"] == "rate"]
n_def = int(mem_rows[0]["revoked"])
fixed_kb = int(rate_rows[0]["memory_kb"])


def series(sel, scheme, x_key):
    pts = sorted(((r[x_key], r) for r in sel if r["scheme"] == scheme), key=lambda p: p[0])
    return [p[0] for p in pts], [p[1] for p in pts]


def plot_fpr(ax, x, ys, name):
    """Solid line for measured FPR; hollow markers on the floor where FPR = 0."""
    c, m = STYLE[name]
    ax.plot(x, [max(y, FPR_FLOOR) for y in ys], "-", color=c, marker=m)
    zx = [xi for xi, y in zip(x, ys) if y <= 0]
    if zx:
        ax.plot(zx, [FPR_FLOOR] * len(zx), m, color=c, markerfacecolor="white", linestyle="none")


def mark_floor(ax):
    ax.axhline(FPR_FLOOR, color="gray", lw=0.6, ls=(0, (2, 2)), zorder=0)
    ax.text(0.98, FPR_FLOOR * 1.6, "FPR = 0", transform=ax.get_yaxis_transform(),
            ha="right", va="bottom", fontsize=6.5, color="gray")


# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(1, 3, figsize=FIGSIZE, gridspec_kw={"wspace": WSPACE})
mem_ticks = sorted({r["memory_kb"] for r in mem_rows})

for name in FPR_SCHEMES:
    c, _ = STYLE[name]
    # (a) FPR vs memory: measured (solid) + theory (dashed)
    x, rs = series(mem_rows, name, "memory_kb")
    plot_fpr(axes[0], x, [r["fpr"] for r in rs], name)
    axes[0].plot(x, [max(r["fpr_theory"], FPR_FLOOR) for r in rs], "--", color=c, lw=0.9, alpha=0.7)
    # (b) FPR vs revocation rate
    x, rs = series(rate_rows, name, "rate")
    plot_fpr(axes[1], [100 * v for v in x], [r["fpr"] for r in rs], name)

# (c) insertion failure rate at equal memory
c, m = STYLE["CGBF"]
x, rs = series(mem_rows, "CGBF", "memory_kb")
axes[2].plot(x, [100 * r["insert_fail_rate"] for r in rs], "-", color=c, marker=m)
x, rs = series(mem_rows, "BCCBF", "memory_kb")
if rs and all(r["insert_fail_rate"] is not None for r in rs):
    c, m = STYLE["BCCBF"]
    axes[2].plot(x, [100 * r["insert_fail_rate"] for r in rs], "-", color=c, marker=m)

# axes
for ax in (axes[0], axes[2]):
    ax.set_xscale("log", base=2)
    ax.set_xticks(mem_ticks)
    ax.set_xticklabels([f"{int(v)}" for v in mem_ticks])
    ax.xaxis.set_minor_locator(NullLocator())
for ax in (axes[0], axes[1]):
    ax.set_yscale("log")
    ax.set_ylim(bottom=FPR_FLOOR / 3)
    mark_floor(ax)

axes[0].set(xlabel="Filter memory (KB)", ylabel="False positive rate",
            title=f"(a) FPR vs. memory (revoked = {n_def:,})")
axes[1].set(xlabel="Revocation rate (%)", ylabel="False positive rate",
            title=f"(b) FPR vs. revocation rate ({fixed_kb} KB)")
axes[2].set(xlabel="Filter memory (KB)", ylabel="Insertion failure rate (%)",
            title="(c) Insertion failures", ylim=(-3, 103))

# remove y-axis minor ticks (must come after set_yscale)
for ax in axes:
    ax.yaxis.set_minor_locator(NullLocator())

# shared legend on top: all schemes + theory
handles = [Line2D([], [], color=STYLE[n][0], marker=STYLE[n][1], ls="-", label=n)
           for n in FPR_SCHEMES + ["CGBF"]]
handles.append(Line2D([], [], color="gray", ls="--", label="Theory"))
fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0),
           ncol=len(handles), frameon=False, columnspacing=1.2, handlelength=2.2)

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")