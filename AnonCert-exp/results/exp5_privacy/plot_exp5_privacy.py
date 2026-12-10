"""Experiment 5 (verifier privacy): redraw exp5_privacy.pdf / .png from the CSV files.

(a) anonymity set of one status check vs PROCESS query length len (8% revoked);
(b) PROCESS: bytes sent per status check vs len, for num = 2..5 nodes;
(c) AnonCert: one-time BCCBF snapshot synchronisation time vs snapshot size.
Put this file next to exp5_anonymity_set.csv, exp5_process_query_cost.csv and
exp5_anoncert_sync.csv and run:

    python plot_exp5_privacy.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ANON_CSV = os.path.join(HERE, "exp5_anonymity_set.csv")
QUERY_CSV = os.path.join(HERE, "exp5_process_query_cost.csv")
SYNC_CSV = os.path.join(HERE, "exp5_anoncert_sync.csv")
OUT_PDF = os.path.join(HERE, "exp5_privacy.pdf")
OUT_PNG = os.path.join(HERE, "exp5_privacy.png")

# ---------------------------------------------------------------- style (same as exp1 - exp4)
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
FIGSIZE = (7.2, 2.5)
WSPACE = 0.42
RATE = 0.08                     # revocation rate used in (a)

COLOR = {"AnonCert": "#E8333A", "CertChain": "#4F7FD9", "PROCESS": "#1E8449"}
EDGE = {"markeredgecolor": "black", "markeredgewidth": 0.5}
NUM_MARKER = {2: "^", 3: "v", 4: "D", 5: "p"}
NUM_LS = {2: "-", 3: "--", 4: "-.", 5: ":"}


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def num(v):
    return float(v) if v not in (None, "") else None


# ---------------------------------------------------------------- data
anon = sorted((r for r in read_csv(ANON_CSV) if abs(float(r["rate"]) - RATE) < 1e-9),
              key=lambda r: int(r["len"]))
lens = [int(r["len"]) for r in anon]
query = read_csv(QUERY_CSV)
sync = read_csv(SYNC_CSV)

# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(1, 3, figsize=FIGSIZE, gridspec_kw={"wspace": WSPACE})

# (a) anonymity set size (log)
ax = axes[0]
ax.plot(lens, [float(r["AnonCert"]) for r in anon], "-", color=COLOR["AnonCert"], marker="o", **EDGE)
ax.plot(lens, [float(r["PROCESS_theory"]) for r in anon], "-", color=COLOR["PROCESS"], marker="^", **EDGE)
emp = [(l, num(r["PROCESS_empirical"])) for l, r in zip(lens, anon) if num(r["PROCESS_empirical"])]
ax.plot([e[0] for e in emp], [e[1] for e in emp], linestyle="none", marker="x", color="black", markersize=5)
allr = [(l, num(r["PROCESS_all_ranges_observed"])) for l, r in zip(lens, anon)
        if num(r["PROCESS_all_ranges_observed"])]
ax.plot([a[0] for a in allr], [a[1] for a in allr], "--", color=COLOR["PROCESS"], marker="^",
        markerfacecolor="white", markeredgecolor=COLOR["PROCESS"], markeredgewidth=1.0, markersize=8)
# CertChain (always 1) drawn last with smaller markers so both curves at 1 stay visible
ax.plot(lens, [float(r["CertChain"]) for r in anon], "-", color=COLOR["CertChain"], marker="s",
        markersize=3.5, **EDGE)
ax.set_yscale("log")
ax.set_ylim(0.4, 1e7)
ax.set_xticks(lens)
ax.yaxis.set_minor_locator(NullLocator())
ax.set(xlabel="PROCESS query length len", ylabel="Anonymity set size",
       title=f"(a) Anonymity set ({RATE:.0%} revoked)")

# (b) PROCESS bytes per status check vs len
ax = axes[1]
for n in sorted({int(r["num"]) for r in query}):
    sel = sorted((r for r in query if int(r["num"]) == n), key=lambda r: int(r["len"]))
    ax.plot([int(r["len"]) for r in sel],
            [(float(r["query_bytes"]) + float(r["response_bytes"])) / 1e3 for r in sel],
            NUM_LS[n], color=COLOR["PROCESS"], marker=NUM_MARKER[n], label=f"num = {n}", **EDGE)
ax.set_xticks(lens)
ax.set_ylim(bottom=0)
ax.yaxis.set_minor_locator(NullLocator())
ax.legend(loc="upper left", frameon=False, fontsize=6.8, handlelength=2.2)
ax.text(0.97, 0.04, "AnonCert: 0 B per check", transform=ax.transAxes, ha="right", va="bottom",
        fontsize=6.8, color=COLOR["AnonCert"])
ax.set(xlabel="PROCESS query length len", ylabel="Traffic per check (KB)",
       title="(b) PROCESS query traffic")

# (c) AnonCert one-time snapshot sync
ax = axes[2]
sync = sorted(sync, key=lambda r: int(r["memory_kb"]))
xs = range(len(sync))
for x, r in zip(xs, sync):
    v = float(r["sync_ms"])
    ax.bar(x, v, width=0.55, facecolor=COLOR["AnonCert"], edgecolor="black", linewidth=0.5)
    ax.text(x, v + 3, f"{v:.1f}", ha="center", va="bottom", fontsize=6.5)
ax.set_xticks(list(xs))
ax.set_xticklabels([f"{int(r['memory_kb'])} KB\nFPR {float(r['fpr_theory']):.0e}".replace("e-0", "e-")
                    for r in sync], fontsize=6.8)
ax.set_ylim(0, max(float(r["sync_ms"]) for r in sync) * 1.2)
ax.yaxis.set_minor_locator(NullLocator())
ax.set(xlabel="BCCBF snapshot size", ylabel="Sync time (ms)", title="(c) AnonCert snapshot sync")

# shared legend on top (schemes of panel (a))
handles = [
    Line2D([], [], color=COLOR["AnonCert"], marker="o", label="AnonCert", **EDGE),
    Line2D([], [], color=COLOR["CertChain"], marker="s", label="CertChain", **EDGE),
    Line2D([], [], color=COLOR["PROCESS"], marker="^", label="PROCESS (theory)", **EDGE),
    Line2D([], [], color="black", marker="x", linestyle="none", label="PROCESS (measured)"),
    Line2D([], [], color=COLOR["PROCESS"], marker="^", linestyle="--", markerfacecolor="white",
           markeredgecolor=COLOR["PROCESS"], label="PROCESS (all $k$ ranges observed)"),
]
fig.legend(handles=handles, loc="lower center", ncol=5, frameon=False,
           bbox_to_anchor=(0.5, 1.0), handlelength=2.2, columnspacing=1.2)

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")
