"""Experiment 6 (anonymity overhead, ablation): redraw exp6_ablation.pdf / .png from the CSV file.

(a) total issuance time of each variant at the default (N, t) (no per-phase breakdown);
(b) off-chain issuance time of each variant as (N, t) grows.
N = number of CAs, t = threshold (t of the N CAs must cooperate to sign / to trace).
Put this file next to exp6_ablation.csv and run:

    python plot_exp6_ablation.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CSV = os.path.join(HERE, "exp6_ablation.csv")
OUT_PDF = os.path.join(HERE, "exp6_ablation.pdf")
OUT_PNG = os.path.join(HERE, "exp6_ablation.png")

# ---------------------------------------------------------------- style (same as exp1 - exp5)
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
WSPACE = 0.32
DEFAULT_NT = (7, 3)

# three depths of the AnonCert red: dark -> base -> light
VARIANTS = [   # CSV name, legend label, color, marker, line style
    ("full",      "AnonCert (full)",               "#9E1B21", "o", "-"),
    ("no_escrow", "w/o identity escrow",           "#E8333A", "s", "--"),
    ("single_ca", "w/o escrow, single CA (ECDSA)", "#F4A3A6", "^", "-."),
]
EDGE = {"markeredgecolor": "black", "markeredgewidth": 0.5}

# ---------------------------------------------------------------- data
with open(CSV, newline="") as f:
    rows = list(csv.DictReader(f))
for r in rows:
    r["N"], r["t"] = int(r["N"]), int(r["t"])
    for k in ("issue_ms", "issue_std_ms", "issue_offchain_ms"):
        r[k] = float(r[k])
nts = sorted({(r["N"], r["t"]) for r in rows})
get = {(r["variant"], r["N"], r["t"]): r for r in rows}

# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(1, 2, figsize=FIGSIZE, gridspec_kw={"wspace": WSPACE})

# (a) total issuance time at the default (N, t), mean +/- std
ax = axes[0]
for x, (v, _, col, _, _) in enumerate(VARIANTS):
    r = get[(v, *DEFAULT_NT)]
    ax.bar(x, r["issue_ms"], width=0.55, yerr=r["issue_std_ms"], facecolor=col,
           edgecolor="black", linewidth=0.5, error_kw={"elinewidth": 0.6, "capsize": 2, "capthick": 0.6})
    ax.text(x, r["issue_ms"] / 2, f"{r['issue_ms']:.0f} ms", ha="center", va="center", fontsize=6.8,
            color="white" if v != "single_ca" else "black")
ax.set_xticks(range(len(VARIANTS)))
ax.set_xticklabels(["Full", "w/o escrow", "Single CA"])
ax.set_ylim(0, max(get[(v[0], *DEFAULT_NT)]["issue_ms"] + get[(v[0], *DEFAULT_NT)]["issue_std_ms"]
                   for v in VARIANTS) * 1.15)
ax.yaxis.set_minor_locator(NullLocator())
ax.set(ylabel="Total issuance time (ms)",
       title=f"(a) Total issuance time ($N$={DEFAULT_NT[0]}, $t$={DEFAULT_NT[1]})")

# (b) off-chain issuance time vs (N, t)
ax = axes[1]
xs = range(len(nts))
for v, _, col, m, ls in VARIANTS:
    ax.plot(list(xs), [get[(v, n, t)]["issue_offchain_ms"] for n, t in nts], ls, color=col,
            marker=m, **EDGE)
ax.set_xticks(list(xs))
ax.set_xticklabels([f"({n}, {t})" for n, t in nts])
ax.set_ylim(bottom=0)
ax.yaxis.set_minor_locator(NullLocator())
ax.set(xlabel="($N$, $t$): $N$ = number of CAs, $t$ = threshold", ylabel="Off-chain issuance time (ms)",
       title="(b) Off-chain issuance time vs. ($N$, $t$)")

# shared legend on top
handles = [Line2D([], [], color=col, marker=m, linestyle=ls, label=lab, **EDGE)
           for _, lab, col, m, ls in VARIANTS]
fig.legend(handles=handles, loc="lower center", ncol=3, frameon=False,
           bbox_to_anchor=(0.5, 1.0), handlelength=2.6, columnspacing=1.6)

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")
