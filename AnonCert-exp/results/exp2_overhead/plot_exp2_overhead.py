"""Experiment 2 (revocation structure overhead): redraw exp2_overhead.pdf / .png from the CSV files.

Put this file next to exp2_gas_summary.csv and exp2_storage_curves.csv and run:

    python plot_exp2_overhead.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
GAS_CSV = os.path.join(HERE, "exp2_gas_summary.csv")
STORAGE_CSV = os.path.join(HERE, "exp2_storage_curves.csv")
OUT_PDF = os.path.join(HERE, "exp2_overhead.pdf")
OUT_PNG = os.path.join(HERE, "exp2_overhead.png")

# ---------------------------------------------------------------- style
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8,
    "axes.titlesize": 8.5,
    "axes.labelsize": 8,
    "xtick.labelsize": 7.5,
    "ytick.labelsize": 7.5,
    "legend.fontsize": 7.5,
    "axes.grid": False,
    "lines.linewidth": 1.4,
    "lines.markersize": 5,
    "figure.dpi": 300,
    "savefig.bbox": "tight",
    "pdf.fonttype": 42,
})
FIGSIZE = (7.2, 2.6)
WSPACE = 0.45

SCHEMES = ["AnonCert", "CertChain", "PROCESS"]
STYLE = {                  # color, marker
    "AnonCert":  ("#E8333A", "o"),
    "CertChain": ("#4F7FD9", "s"),
    "PROCESS":   ("#1E8449", "^"),
}
LABEL = {"AnonCert": "AnonCert", "CertChain": "CertChain", "PROCESS": "PROCESS (on-chain + local CGBF)"}


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def num(v):
    return float(v) if v not in (None, "") else None


def fmt_gas(v):
    return f"{v / 1e3:.0f}k" if v >= 1e4 else (f"{v / 1e3:.1f}k" if v >= 1e3 else f"{v:.0f}")


def storage(c):
    """Total storage per scheme: PROCESS adds its local CGBF to the on-chain part."""
    return c["onchain_MB"] + (c["local_cgbf_MB"] or 0)


# ---------------------------------------------------------------- data
gas = read_csv(GAS_CSV)
for g in gas:
    g["gas_mean"] = float(g["gas_mean"])
curves = read_csv(STORAGE_CSV)
for c in curves:
    for k in ("total", "rate", "structure_MB", "records_MB", "onchain_MB", "local_cgbf_MB"):
        c[k] = num(c.get(k))

# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(1, 3, figsize=FIGSIZE, gridspec_kw={"wspace": WSPACE,
                                                            "width_ratios": [1.15, 1, 1]})

# (a) gas per operation: horizontal bars, grouped by scheme, log scale
ax = axes[0]
ypos, y = [], 0.0
for s in SCHEMES:
    for g in (g for g in gas if g["scheme"] == s):
        ypos.append((y, g))
        y += 1
    y += 0.5
for yi, g in ypos:
    ax.barh(yi, g["gas_mean"], height=0.75, facecolor=STYLE[g["scheme"]][0],
            edgecolor="black", linewidth=0.5)
    ax.text(g["gas_mean"] * 1.15, yi, fmt_gas(g["gas_mean"]), va="center", ha="left", fontsize=6.5)
ax.set_yticks([yi for yi, _ in ypos])
ax.set_yticklabels([g["op"] for _, g in ypos])
ax.invert_yaxis()
ax.set_xscale("log")
ax.set_xlim(right=max(g["gas_mean"] for g in gas) * 6)
ax.xaxis.set_minor_locator(NullLocator())
ax.set(xlabel="Gas per operation", title="(a) On-chain cost per operation")

# (b) storage vs revocation rate, (c) storage vs total certificates: line charts
for ax, sweep, xl, title in (
        (axes[1], "rate", "Revocation rate (%)", "(b) Storage vs. revocation rate\n(1M certificates)"),
        (axes[2], "total", "Total certificates (M)", "(c) Storage vs. total certificates\n(8% revoked)")):
    for s in SCHEMES:
        sel = sorted((c for c in curves if c["sweep"] == sweep and c["scheme"] == s),
                     key=lambda c: c[sweep])
        xs = [100 * c["rate"] if sweep == "rate" else c["total"] / 1e6 for c in sel]
        col, m = STYLE[s]
        ax.plot(xs, [storage(c) for c in sel], "-", color=col, marker=m,
                markeredgecolor="black", markeredgewidth=0.5)
    ax.set_xticks(xs)
    ax.set_xticklabels([f"{v:g}" for v in xs])
    ax.set_ylim(bottom=0)
    ax.set(xlabel=xl, ylabel="Storage (MB)", title=title)

# shared legend on top
handles = [Line2D([], [], color=STYLE[s][0], marker=STYLE[s][1], markeredgecolor="black",
                  markeredgewidth=0.5, label=LABEL[s]) for s in SCHEMES]
fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0),
           ncol=len(handles), frameon=False, columnspacing=1.8, handlelength=2.2)

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")