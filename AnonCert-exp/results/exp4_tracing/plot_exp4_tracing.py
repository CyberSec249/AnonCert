"""Experiment 4 (operation traceability): redraw exp4_tracing.pdf / .png from the CSV files.

(a) on-chain cost (gas) of one operation record, per operation type;
(b) time to trace back h historical operation records.
Put this file next to exp4_record_cost.csv and exp4_history_tracing.csv and run:

    python plot_exp4_tracing.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
COST_CSV = os.path.join(HERE, "exp4_record_cost.csv")
TRACE_CSV = os.path.join(HERE, "exp4_history_tracing.csv")
OUT_PDF = os.path.join(HERE, "exp4_tracing.pdf")
OUT_PNG = os.path.join(HERE, "exp4_tracing.png")

# ---------------------------------------------------------------- style (same as exp1 / exp2 / exp3)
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
WSPACE = 0.35

COLOR = {"AnonCert": "#E8333A", "CertChain": "#4F7FD9", "PROCESS": "#1E8449"}
# CSV scheme in exp4_history_tracing.csv -> (color, marker, line style, legend label)
TRACE = [
    ("AnonCert (RPC)",                  COLOR["AnonCert"],  "o", "-",  "AnonCert (remote procedure call)"),
    ("AnonCert (local, full verifier)", COLOR["AnonCert"],  "D", "--", "AnonCert (local, full verifier)"),
    ("CertChain (RPC)",                 COLOR["CertChain"], "s", "-",  "CertChain (remote procedure call)"),
]


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def fmt_gas(v):
    return f"{v / 1e3:.0f}k"


# ---------------------------------------------------------------- data
cost = read_csv(COST_CSV)
trace = read_csv(TRACE_CSV)
OPS = [op for op in ("issue", "update", "revoke", "rollback") if any(r["op"] == op for r in cost)]
gas = {(r["scheme"], r["op"]): float(r["gas_mean"]) for r in cost}
rec_bytes = {r["scheme"]: int(float(r["storage_bytes"])) for r in cost}

# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(1, 2, figsize=FIGSIZE, gridspec_kw={"wspace": WSPACE})

# (a) gas per operation record: grouped bars (AnonCert | CertChain)
ax = axes[0]
width = 0.36
for i, s in enumerate(("AnonCert", "CertChain")):
    for j, op in enumerate(OPS):
        if (s, op) not in gas:
            continue
        x = j + (i - 0.5) * width
        v = gas[(s, op)]
        ax.bar(x, v / 1e3, width=width, facecolor=COLOR[s], edgecolor="black", linewidth=0.5)
        ax.text(x, v / 1e3 + 12, fmt_gas(v), ha="center", va="bottom", fontsize=6.3)
ax.set_xticks(range(len(OPS)))
ax.set_xticklabels([op.capitalize() for op in OPS])
ax.set_ylim(0, max(gas.values()) / 1e3 * 1.25)
ax.yaxis.set_minor_locator(NullLocator())
ax.set(ylabel=r"Gas per record ($\times 10^3$)",
       title="(a) On-chain cost per operation record")
ax.text(0.03, 0.97, f"Record size: AnonCert {rec_bytes['AnonCert']} B, CertChain {rec_bytes['CertChain']} B",
        transform=ax.transAxes, ha="left", va="top", fontsize=6.8)

# (b) history tracing time vs number of records h (log-log)
ax = axes[1]
for name, col, m, ls, _ in TRACE:
    sel = sorted((r for r in trace if r["scheme"] == name), key=lambda r: int(r["h"]))
    hs = [int(r["h"]) for r in sel]
    ax.plot(hs, [float(r["ms"]) for r in sel], ls, color=col, marker=m,
            markeredgecolor="black", markeredgewidth=0.5)
ax.set_xscale("log", base=2)
ax.set_yscale("log")
ax.set_xticks(hs)
ax.set_xticklabels([str(h) for h in hs])
ax.xaxis.set_minor_locator(NullLocator())
ax.yaxis.set_minor_locator(NullLocator())
ax.set(xlabel="Number of traced records $h$", ylabel="Tracing time (ms)",
       title="(b) History tracing time")

# shared legend on top
handles = [Line2D([], [], color=col, marker=m, linestyle=ls, markeredgecolor="black",
                  markeredgewidth=0.5, label=lab) for _, col, m, ls, lab in TRACE]
fig.legend(handles=handles, loc="lower center", ncol=3, frameon=False,
           bbox_to_anchor=(0.5, 1.0), handlelength=2.6, columnspacing=1.6)

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")
