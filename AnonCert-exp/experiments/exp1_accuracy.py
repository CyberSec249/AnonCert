"""Experiment 1 - revocation check accuracy.

False positive rate of the revocation filter (fraction of non-revoked
certificates reported as "possibly revoked") under the same memory budget:
  BCCBF (AnonCert) | CBF with 8-bit counters (CertChain's DCBF) |
  CBF with 256-bit counters | CGBF (PROCESS, 160-bit share + counter per cell).
For CGBF the relevant error at equal memory is the insertion-failure rate
(revocations that cannot be stored and would be missed).
Runs off-chain with exactly the hash derivation used by the contracts.
"""
from common import (COLORS, load_config, outdir, parse_args, positions_from_chunks, random_ids, raw_chunks,
                    setup_plot, write_csv)

import math  # noqa: E402

import numpy as np  # noqa: E402

from acx.filters.bccbf import BCCBF  # noqa: E402
from acx.filters.cbf import CBF  # noqa: E402
from acx.filters.cgbf import CGBF  # noqa: E402


def k_opt(m, n, kmax):
    return int(min(kmax, max(1, round(m / max(n, 1) * math.log(2)))))


def eval_point(mem_bits, n, rev_chunks, q_chunks, bf, kmax, cgbf_q, rng):
    rows = []
    # BCCBF: W chosen for the memory budget (kappa = W / w), and the fixed configuration
    for name, b in (("BCCBF", BCCBF.optimal(mem_bits, n, bf["w"], kmax)),
                    (f"BCCBF (W={bf['W']})", BCCBF.for_memory(mem_bits, bf["W"], bf["w"], bf["kappa"]))):
        b.bulk_insert_positions(positions_from_chunks(rev_chunks[:n], b.kappa, b.mu))
        fp = b.query_positions(positions_from_chunks(q_chunks, b.kappa, b.mu)).mean()
        rows.append(dict(scheme=name, counters=b.mu * b.kappa, k=b.kappa, W=b.W, fpr=fp,
                         fpr_theory=b.theoretical_fpr(n), insert_fail_rate=0.0))
    # CBF 8-bit and 256-bit
    for width, name in ((8, "CBF (8-bit)"), (256, "CBF (256-bit)")):
        m = max(1, mem_bits // width)
        k = k_opt(m, n, kmax)
        c = CBF(m, k, width)
        c.bulk_insert_positions(positions_from_chunks(rev_chunks[:n], k, m))
        fp = c.query_positions(positions_from_chunks(q_chunks, k, m)).mean()
        rows.append(dict(scheme=name, counters=m, k=k, fpr=fp, fpr_theory=c.theoretical_fpr(n),
                         insert_fail_rate=0.0))
    # CGBF at the same memory
    m = max(16, mem_bits // 8 // 21)
    g = CGBF(m, 3)
    rs_list = [rng.bytes(20) for _ in range(n)]
    for rs in rs_list:
        g.insert(rs)
    fails = g.failures / n
    fp = sum(g.contains(rng.bytes(20)) for _ in range(cgbf_q)) / cgbf_q
    rows.append(dict(scheme="CGBF", counters=m, k=3, fpr=fp, fpr_theory=2.0 ** -160, insert_fail_rate=fails))
    return rows


def main():
    args = parse_args(__doc__)
    cfg = load_config(args.config)
    E = cfg["exp1_accuracy"]
    D = cfg["dataset"]
    bf = cfg["anoncert"]["bccbf"]
    out = outdir(cfg, "exp1_accuracy")
    rng = np.random.default_rng(7)

    n_max = int(D["total_certs"] * max(D["revocation_rates"]))
    groups = math.ceil(max(E["cbf_k_max"], bf["kappa"]) / 8)
    print(f"[exp1] hashing {n_max} revoked and {E['queries']} query identifiers ...")
    rev_chunks = raw_chunks(random_ids(n_max, 1), groups)
    q_chunks = raw_chunks(random_ids(E["queries"], 2), groups)

    n_def = int(D["total_certs"] * D["default_rate"])
    rows = []
    for kb in E["memory_kb"]:
        for r in eval_point(kb * 8192, n_def, rev_chunks, q_chunks, bf, E["cbf_k_max"], E["cgbf_queries"], rng):
            rows.append(dict(sweep="memory", memory_kb=kb, revoked=n_def, **r))
        print(f"  memory {kb} KB done")
    for rate in D["revocation_rates"]:
        n = int(D["total_certs"] * rate)
        for r in eval_point(E["fixed_memory_kb"] * 8192, n, rev_chunks, q_chunks, bf, E["cbf_k_max"],
                            E["cgbf_queries"], rng):
            rows.append(dict(sweep="rate", memory_kb=E["fixed_memory_kb"], revoked=n, rate=rate, **r))
        print(f"  revocation rate {rate} done")
    write_csv(f"{out}/exp1_accuracy.csv", rows)

    plt = setup_plot()
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.4))
    fixed = f"BCCBF (W={bf['W']})"
    COLORS[fixed] = "#E59866"
    for name in ("BCCBF", fixed, "CBF (8-bit)", "CBF (256-bit)"):
        sel = [r for r in rows if r["sweep"] == "memory" and r["scheme"] == name]
        axes[0].plot([r["memory_kb"] for r in sel], [max(r["fpr"], 1e-7) for r in sel], "o-",
                     color=COLORS[name], label=name)
        axes[0].plot([r["memory_kb"] for r in sel], [max(r["fpr_theory"], 1e-7) for r in sel], ":",
                     color=COLORS[name], alpha=0.6)
        sel = [r for r in rows if r["sweep"] == "rate" and r["scheme"] == name]
        axes[1].plot([100 * r["rate"] for r in sel], [max(r["fpr"], 1e-7) for r in sel], "o-",
                     color=COLORS[name], label=name)
    sel = [r for r in rows if r["sweep"] == "memory" and r["scheme"] == "CGBF"]
    axes[2].plot([r["memory_kb"] for r in sel], [r["insert_fail_rate"] for r in sel], "s-", color=COLORS["CGBF"],
                 label="CGBF insertion failures")
    axes[0].set(xscale="log", yscale="log", xlabel="Memory (KB)", ylabel="False positive rate",
                title=f"FPR vs memory (n={n_def})")
    axes[1].set(yscale="log", xlabel="Revocation rate (%)", ylabel="False positive rate",
                title=f"FPR vs revocation rate ({E['fixed_memory_kb']} KB)")
    axes[2].set(xscale="log", xlabel="Memory (KB)", ylabel="Insertion failure rate",
                title="PROCESS CGBF at equal memory")
    for a in axes:
        a.legend(fontsize=8)
    fig.savefig(f"{out}/exp1_accuracy.pdf")
    fig.savefig(f"{out}/exp1_accuracy.png")
    print("[exp1] done")


if __name__ == "__main__":
    main()
