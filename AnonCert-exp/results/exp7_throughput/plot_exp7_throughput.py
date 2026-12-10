"""Experiment 7 (system throughput): redraw exp7_throughput.pdf / .png from the CSV file.

(a) confirmed on-chain transactions per second vs concurrent clients;
(b) certificates fully verified per second vs concurrent verifier processes;
(c) revocation status checks per second vs concurrent verifier processes.
Put this file next to exp7_throughput.csv and run:

    python plot_exp7_throughput.py
"""
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import FixedFormatter, FixedLocator, LogLocator, NullFormatter, NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CSV = os.path.join(HERE, "exp7_throughput.csv")
OUT_PDF = os.path.join(HERE, "exp7_throughput.pdf")
OUT_PNG = os.path.join(HERE, "exp7_throughput.png")

# ---------------------------------------------------------------- style (same as exp1 - exp6)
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
WSPACE = 0.40
VCPUS = 8                 # vCPUs of the test VM, marked in (b)(c); set to None to hide

SCHEMES = ["AnonCert", "CertChain", "PROCESS"]
COLOR = {"AnonCert": "#E8333A", "CertChain": "#4F7FD9", "PROCESS": "#1E8449"}
MARKER = {"AnonCert": "o", "CertChain": "s", "PROCESS": "^"}
EDGE = {"markeredgecolor": "black", "markeredgewidth": 0.5}
# (a): solid = issue / register / revocation info, dashed = revoke
TX_SERIES = [  # scheme, op in the CSV, line style, hollow marker
    ("AnonCert", "issue", "-", False),
    ("AnonCert", "revoke", "--", True),
    ("CertChain", "register", "-", False),
    ("CertChain", "revoke", "--", True),
    ("PROCESS", "revocation info", "-", False),
]

# ---------------------------------------------------------------- data
with open(CSV, newline="") as f:
    rows = list(csv.DictReader(f))
for r in rows:
    r["workers"] = int(r["workers"])
    r["tps"] = float(r["tps"])


def series(part, scheme, op):
    sel = sorted((r for r in rows if r["part"] == part and r["scheme"] == scheme and r["op"] == op),
                 key=lambda r: r["workers"])
    return [r["workers"] for r in sel], [r["tps"] for r in sel]


def log2_axis(ax, ticks):
    ax.set_xscale("log", base=2)
    ax.xaxis.set_major_locator(FixedLocator(ticks))
    ax.xaxis.set_major_formatter(FixedFormatter([str(t) for t in ticks]))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_xlim(ticks[0] / 1.4, ticks[-1] * 1.4)


def log_y(ax):
    ax.set_yscale("log")
    ax.yaxis.set_minor_locator(LogLocator(base=10, subs=range(2, 10)))
    ax.yaxis.set_minor_formatter(NullFormatter())
    ax.tick_params(axis="y", which="minor", length=0)   # no visible y minor ticks


# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(1, 3, figsize=FIGSIZE, gridspec_kw={"wspace": WSPACE, "width_ratios": [1.15, 1, 1]})

# (a) on-chain transaction throughput, linear axes so that the gap at high concurrency stays visible
ax = axes[0]
for scheme, op, ls, hollow in TX_SERIES:
    x, y = series("tx", scheme, op)
    ax.plot(x, y, ls, color=COLOR[scheme], marker=MARKER[scheme],
            markerfacecolor="white" if hollow else COLOR[scheme], **EDGE)
tx_max = max(r["workers"] for r in rows if r["part"] == "tx")
ax.set_xticks(list(range(0, tx_max + 1, 64)))
ax.set_xlim(-tx_max * 0.04, tx_max * 1.06)
ax.set_ylim(0, max(r["tps"] for r in rows if r["part"] == "tx") * 1.12)
ax.xaxis.set_minor_locator(NullLocator())
ax.yaxis.set_minor_locator(NullLocator())
ax.legend(handles=[Line2D([], [], color="0.3", ls="-", marker="o", markerfacecolor="0.3", **EDGE,
                          label="Issue / register"),
                   Line2D([], [], color="0.3", ls="--", marker="o", markerfacecolor="white", **EDGE,
                          label="Revoke")],
          loc="upper left", frameon=False, fontsize=6.8, handlelength=2.4)
ax.set(xlabel="Concurrent clients", ylabel="Throughput (tx/s)", title="(a) On-chain transactions")

# (b) full verification, (c) revocation check only (log y: AnonCert ~10^6 vs baselines ~10^3 in (c))
vw = sorted({r["workers"] for r in rows if r["part"] == "verify"})
for ax, op, ylabel, title in ((axes[1], "full verification", "Verifications per second", "(b) Full verification"),
                              (axes[2], "revocation check only", "Checks per second", "(c) Revocation check only")):
    for scheme in SCHEMES:
        x, y = series("verify", scheme, op)
        ax.plot(x, y, "-", color=COLOR[scheme], marker=MARKER[scheme], **EDGE)
    log_y(ax)
    log2_axis(ax, vw)
    if VCPUS:
        ax.axvline(VCPUS, color="0.55", lw=0.8, ls=":", zorder=0)
        ax.text(VCPUS * 1.1, 0.03, f"{VCPUS} vCPUs", transform=ax.get_xaxis_transform(),
                ha="left", va="bottom", fontsize=6.5, color="0.4")
    ax.set(xlabel="Concurrent verifiers", ylabel=ylabel, title=title)
axes[2].set_ylim(1e2, 5e6)

# shared legend on top
handles = [Line2D([], [], color=COLOR[s], marker=MARKER[s], label=s, **EDGE) for s in SCHEMES]
fig.legend(handles=handles, loc="lower center", ncol=3, frameon=False,
           bbox_to_anchor=(0.5, 1.0), handlelength=2.4, columnspacing=1.8)

fig.savefig(OUT_PDF)
fig.savefig(OUT_PNG)
print(f"saved {OUT_PDF}\nsaved {OUT_PNG}")
