"""Experiment 3 (certificate status-check latency): redraw exp3_latency.pdf / .png from the CSV file.

Only the total status-check latency of each scheme is shown (mean +/- std over all runs).
Put this file next to exp3_latency.csv and run:

    python plot_exp3_latency.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CSV = os.path.join(HERE, "exp3_latency.csv")
OUT_PDF = os.path.join(HERE, "exp3_latency.pdf")
OUT_PNG = os.path.join(HERE, "exp3_latency.png")

# ---------------------------------------------------------------- style (same as exp1 / exp2)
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
    "figure.dpi": 300,
    "savefig.bbox": "tight",
    "pdf.fonttype": 42,
})
FIGSIZE = (3.5, 2.4)       # one panel, single column

COLOR = {"AnonCert": "#E8333A", "CertChain": "#4F7FD9", "PROCESS": "#1E8449"}

# CSV scheme name -> (family for the color, x tick label)
BARS = [
    ("AnonCert (lightweight)",  "AnonCert",  "AnonCert\n(lightweight)"),
    ("AnonCert (full verifier)", "AnonCert", "AnonCert\n(full verifier)"),
    ("CertChain",               "CertChain", "CertChain"),
    ("PROCESS (len=200, num=2)", "PROCESS",  "PROCESS\n(len=200)"),
    ("PROCESS (len=800, num=2)", "PROCESS",  "PROCESS\n(len=800)"),
]

# ---------------------------------------------------------------- data
with open(CSV, newline="") as f:
    rows = {r["scheme"]: r for r in csv.DictReader(f)}
bars = [(fam, label, float(rows[name]["total_ms"]), float(rows[name]["total_std_ms"] or 0))
        for name, fam, label in BARS if name in rows]

# ---------------------------------------------------------------- figure
fig, ax = plt.subplots(figsize=FIGSIZE)
xs = range(len(bars))
for x, (fam, _, mean, std) in zip(xs, bars):
    ax.bar(x, mean, width=0.6, yerr=std, facecolor=COLOR[fam], edgecolor="black", linewidth=0.5,
           error_kw={"elinewidth": 0.6, "capsize": 2, "capthick": 0.6})
    ax.text(x, mean + std + 0.2, f"{mean:.2f}", ha="center", va="bottom", fontsize=6.5)
ax.set_xticks(list(xs))
ax.set_xticklabels([b[1] for b in bars], fontsize=6.8)
ax.set_ylim(0, max(m + s for _, _, m, s in bars) * 1.15)
ax.yaxis.set_minor_locator(NullLocator())
ax.set(ylabel="Total status-check latency (ms)")

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")
