"""Experiment 5 - verifier privacy and its cost.

(a) Anonymity set of a status query: number of certificates an observer
    cannot distinguish from the one being verified.
      CertChain: 1 (the certificate hash is sent to a node)
      PROCESS  : certificates mapped into the queried ranges (Theorem 2 of
                 PROCESS, plus an empirical count over the certificate set)
      AnonCert : all certificates (no certificate-specific query)
(b) Cost of privacy: PROCESS query generation / node response time and
    bytes vs len and num; AnonCert snapshot synchronisation size and time.
"""
from common import COLORS, backend, load_config, mean_std, outdir, parse_args, random_ids, setup_plot, write_csv

import hashlib  # noqa: E402
import time  # noqa: E402

import numpy as np  # noqa: E402

from acx.filters.bccbf import BCCBF  # noqa: E402
from acx.filters.cgbf import CGBF, anonymity_set, m_for, node_response, query_gen  # noqa: E402

HASHES = (hashlib.sha1, hashlib.sha384, hashlib.sha512)


def empirical_set(idx_all: np.ndarray, m: int, length: int, runs: int, rng):
    """idx_all: (n_total, 3) CGBF indices of all certificates.

    Returns (single, joint):
      single - certificates with an index in ONE observed range (PROCESS Thm. 2 view)
      joint  - certificates whose k indices fall into the k observed ranges, i.e. what
               nodes learn when they see the ranges of all k indices (the range start
               and len are sent in clear to every queried node).
    """
    single, joint = [], []
    for _ in range(runs):
        tgt = idx_all[rng.integers(len(idx_all))]
        ranges = []
        for i in tgt:
            start = max(0, min(int(i) - int(rng.integers(length)), m - length))
            ranges.append((start, start + length))
        in_r = [np.any((idx_all >= a) & (idx_all < b), axis=1) for a, b in ranges]
        single.append(in_r[0].sum())
        both = np.ones(len(idx_all), dtype=bool)
        for j, (a, b) in enumerate(ranges):
            both &= (idx_all[:, j] >= a) & (idx_all[:, j] < b)
        joint.append(both.sum())
    return float(np.mean(single)), float(np.mean(joint))


def main():
    args = parse_args(__doc__)
    cfg = load_config(args.config)
    E, D, A = cfg["exp5_privacy"], cfg["dataset"], cfg["anoncert"]
    out = outdir(cfg, "exp5_privacy")
    rng = np.random.default_rng(5)
    total = D["total_certs"]

    # ---------------- (a) anonymity set ----------------
    print("[exp5] computing CGBF indices of all certificates ...")
    ids = random_ids(total, 51)
    rows = []
    for rate in D["revocation_rates"]:
        m = m_for(int(total * rate))
        idx_all = np.array([[int.from_bytes(h(x[:20]).digest(), "big") % m for h in HASHES] for x in ids],
                           dtype=np.int64) if rate == D["default_rate"] else None
        for ln in E["lens"]:
            row = dict(rate=rate, len=ln, m=m, PROCESS_theory=anonymity_set(m, total, ln),
                       PROCESS_bound_inverse=total * ln / m, CertChain=1, AnonCert=total)
            if idx_all is not None:
                single, joint = empirical_set(idx_all, m, ln, min(E["runs"], 20), rng)
                row["PROCESS_empirical"] = single
                row["PROCESS_all_ranges_observed"] = joint
            rows.append(row)
    write_csv(f"{out}/exp5_anonymity_set.csv", rows)

    # ---------------- (b1) PROCESS query cost ----------------
    n_def = int(total * D["default_rate"])
    cg = CGBF(m_for(n_def), 3)
    for rs in random_ids(min(n_def, 200000), 52):
        cg.insert(rs[:20])
    crow = []
    for ln in E["lens"]:
        for num in E["nums"]:
            gen, resp = [], []
            for _ in range(E["runs"]):
                rs = bytes(rng.bytes(20))
                t0 = time.perf_counter()
                q, _ = query_gen(rs, cg, ln, num)
                gen.append((time.perf_counter() - t0) * 1000)
                start, length, pads = q[0]
                t0 = time.perf_counter()
                node_response(cg, start, length, pads[0])
                resp.append((time.perf_counter() - t0) * 1000)
            crow.append(dict(len=ln, num=num, query_gen_ms=mean_std(gen)[0], node_response_ms=mean_std(resp)[0],
                             query_bytes=3 * num * (8 + (ln + 7) // 8), response_bytes=3 * num * 20))
    write_csv(f"{out}/exp5_process_query_cost.csv", crow)

    # ---------------- (b2) AnonCert snapshot synchronisation ----------------
    be = backend(cfg)
    srows = []
    for kb in (64, 256, 1024) if not args.quick else (16,):
        p = BCCBF.optimal_params(kb * 8192, n_def, A["bccbf"]["w"])
        cas = [be.address_of(f"ca{j}") for j in range(1, A["N"] + 1)]
        c = be.deploy("AnonCertRegistry", [cas, A["t"], p["mu"], p["W"], p["w"], p["kappa"]])
        total_slots = (p["mu"] * p["W"] + 255) // 256
        t0 = time.perf_counter()
        got = 0
        for start in range(0, total_slots, 512):
            got += len(be.call(c, "getSlots", [start, 512]))
        ms = (time.perf_counter() - t0) * 1000
        srows.append(dict(memory_kb=kb, slots=got, snapshot_bytes=32 * got, sync_ms=ms,
                          records_bytes_per_cert=5 * 32, fpr_theory=p["fpr"]))
        print(f"  BCCBF {kb} KB: synced {got} slots in {ms:.1f} ms")
    write_csv(f"{out}/exp5_anoncert_sync.csv", srows)
    be.close()

    plt = setup_plot()
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.4))
    sel = [r for r in rows if r["rate"] == D["default_rate"]]
    axes[0].plot([r["len"] for r in sel], [r["PROCESS_theory"] for r in sel], "o-", color=COLORS["PROCESS"],
                 label="PROCESS (theory)")
    if "PROCESS_empirical" in sel[0]:
        axes[0].plot([r["len"] for r in sel], [r["PROCESS_empirical"] for r in sel], "s--", color=COLORS["PROCESS"],
                     label="PROCESS (empirical, one range)")
        axes[0].plot([r["len"] for r in sel], [max(r["PROCESS_all_ranges_observed"], 0.8) for r in sel], "^:",
                     color=COLORS["PROCESS"], label="PROCESS (all k ranges observed)")
    axes[0].axhline(total, color=COLORS["AnonCert"], label="AnonCert (all certificates)")
    axes[0].axhline(1, color=COLORS["CertChain"], label="CertChain")
    axes[0].set(yscale="log", xlabel="Index range len", ylabel="Anonymity set (certificates)",
                title=f"Query anonymity ({total} certs, {int(100 * D['default_rate'])}% revoked)")
    axes[0].legend(fontsize=8)
    for num in E["nums"]:
        s2 = [r for r in crow if r["num"] == num]
        axes[1].plot([r["len"] for r in s2], [r["query_gen_ms"] for r in s2], "o-", label=f"PROCESS num={num}")
    axes[1].set(xlabel="Index range len", ylabel="Query generation (ms)", title="PROCESS client cost")
    axes[1].legend(fontsize=8)
    fig.savefig(f"{out}/exp5_privacy.pdf")
    fig.savefig(f"{out}/exp5_privacy.png")
    print("[exp5] done")


if __name__ == "__main__":
    main()
