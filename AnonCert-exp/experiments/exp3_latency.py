"""Experiment 3 - certificate status check latency (per step, cf. PROCESS Table I).

Steps per scheme:
  ownership proof (AnonCert: VRF challenge-response; baselines: ECDSA
  CertificateVerify), signature, validity period, revocation check
  (AnonCert: local BCCBF snapshot + local record lookup on positives;
   CertChain: checkStatus RPC to a node; PROCESS: Alg. 7 range queries to
   num nodes), plus CID recomputation and history check for AnonCert.
Background revocations are preloaded into the filters before measuring.
"""
from common import COLORS, backend, chunked, load_config, mean_std, outdir, parse_args, random_ids, setup_plot, \
    write_csv, write_json

import random  # noqa: E402
import time  # noqa: E402

from acx.anoncert.system import AnonCertSystem, Subject, Verifier  # noqa: E402
from acx.baselines.certchain import CertChainSystem  # noqa: E402
from acx.baselines.process import ProcessSystem  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402
from acx.filters.cbf import CBF  # noqa: E402
from acx.filters.cgbf import revocation_status  # noqa: E402

STEPS = ["cid_recompute", "ownership_proof", "vrf_challenge_response", "signature", "validity_period",
         "history_check", "revocation_check"]


def bulk_load(contract, fn, slots, sender="admin", extra=(), chunk=200):
    nz = [(i, v) for i, v in enumerate(slots) if v]
    for part in chunked(nz, chunk):
        r = contract.tx(sender, fn, *extra, [i for i, _ in part], [v for _, v in part])
        if not r.ok:
            raise RuntimeError(f"{fn} failed: {r.output}")
    return len(nz)


def summarize(name, timers, rows, extra=None):
    row = dict(scheme=name, runs=len(timers))
    total = []
    for st in STEPS:
        vals = [t.phases.get(st, 0.0) for t in timers]
        if any(vals):
            row[f"{st}_ms"] = round(mean_std(vals)[0], 4)
    for t in timers:
        total.append(t.total)
    row["total_ms"], row["total_std_ms"] = (round(x, 4) for x in mean_std(total))
    if extra:
        row.update(extra)
    rows.append(row)
    print(f"  {name:28s} total {row['total_ms']:.3f} ms")


def main():
    args = parse_args(__doc__)
    cfg = load_config(args.config)
    E, A, D = cfg["exp3_latency"], cfg["anoncert"], cfg["dataset"]
    out = outdir(cfg, "exp3_latency")
    be = backend(cfg)
    n_bg = int(E["background_certs"] * D["default_rate"])
    mem_bits = E["memory_kb"] * 8192
    rows, raw = [], []
    print(f"[exp3] backend={be.name}, background revoked={n_bg}")

    # ------------------------------------------------------------- AnonCert
    p = BCCBF.optimal_params(mem_bits, n_bg, A["bccbf"]["w"])
    sysA = AnonCertSystem(be, A["N"], A["t"], p, escrow_cache=f"{cfg['results_dir']}/params", L_si=A["L_si"])
    bg = BCCBF(p["mu"], p["W"], p["w"], p["kappa"])
    for cid in random_ids(n_bg, 31):
        bg.insert(cid)
    loaded = bulk_load(sysA.contract, "bulkLoadSlots", bg.to_slots())
    print(f"  AnonCert: preloaded {loaded} BCCBF slots (W={p['W']}, kappa={p['kappa']})")
    certs = [sysA.issue(Subject(f"subject-{i}".encode())) for i in range(E["test_certs"])]
    revoked = set()
    for c in certs[: len(certs) // 2]:
        sysA.revoke_by_subject(c)
        revoked.add(c.cid)
    for full in (False, True):
        v = Verifier(sysA, full=full)
        t0 = time.perf_counter()
        nbytes = v.sync()
        sync_ms = (time.perf_counter() - t0) * 1000
        timers, wrong = [], 0
        for _ in range(E["runs"]):
            c = random.choice(certs)
            ok, why, T = v.verify(c)
            wrong += ok == (c.cid in revoked)
            timers.append(T)
        name = "AnonCert (full verifier)" if full else "AnonCert (lightweight)"
        summarize(name, timers, rows, dict(sync_ms=round(sync_ms, 1), sync_bytes=nbytes, wrong_decisions=wrong))

    # ------------------------------------------------------------- CertChain
    m2 = mem_bits // 8
    k2 = min(16, max(1, round(m2 / max(n_bg, 1) * 0.693)))
    cc = CertChainSystem(be, A["N"], m1=m2 * max(1, int(1 / D["default_rate"]) - 1), m2=m2, k=k2)
    cbf2 = CBF(m2, k2, 8)
    for h in random_ids(n_bg, 32):
        cbf2.insert(h)
    loaded = bulk_load(cc.contract, "bulkLoad", cbf2.to_slots(), extra=(2,))
    print(f"  CertChain: preloaded {loaded} CBF2 slots (k={k2})")
    ccerts = [cc.register(f"site{i}.example.com") for i in range(E["test_certs"])]
    crev = set()
    for c in ccerts[: len(ccerts) // 2]:
        cc.revoke(c)
        crev.add(c.cert_hash)
    timers, wrong, paths = [], 0, []
    for _ in range(E["runs"]):
        c = random.choice(ccerts)
        ok, why, T = cc.validate(c)
        wrong += ok == (c.cert_hash in crev)
        paths.append(getattr(T, "path", -1))
        timers.append(T)
    summarize("CertChain", timers, rows, dict(wrong_decisions=wrong, chain_lookups=paths.count(2)))

    # ------------------------------------------------------------- PROCESS
    ps = ProcessSystem(be, A["N"], n_total=E["background_certs"], n_revoked_capacity=n_bg + E["test_certs"],
                       n_nodes=cfg["fisco"]["nodes"])
    try:
        for rs in random_ids(n_bg, 33):
            ps.cgbf.insert(rs[:20])
        pcerts = [ps.issue(f"site{i}.example.com") for i in range(E["test_certs"])]
        ps.revoke_batch(pcerts[: len(pcerts) // 2])
        prev = {revocation_status(c.der) for c in pcerts[: len(pcerts) // 2]}
        for ln in E["process_len"]:
            timers, wrong, qb = [], 0, 0
            for _ in range(E["runs"]):
                c = random.choice(pcerts)
                ok, why, T = ps.status_check(c, length=ln, num=E["process_num"])
                wrong += ok == (c.rs in prev)
                qb = getattr(T, "query_bytes", 0)
                timers.append(T)
            summarize(f"PROCESS (len={ln}, num={E['process_num']})", timers, rows,
                      dict(wrong_decisions=wrong, query_bytes=qb))
    finally:
        ps.close()

    write_csv(f"{out}/exp3_latency.csv", rows)
    write_json(f"{out}/exp3_meta.json", dict(backend=be.name, background_revoked=n_bg, bccbf=p))
    plt = setup_plot()
    fig, ax = plt.subplots(figsize=(7.5, 3.6))
    bottom = [0.0] * len(rows)
    for st in STEPS:
        vals = [r.get(f"{st}_ms", 0.0) for r in rows]
        if any(vals):
            ax.bar(range(len(rows)), vals, bottom=bottom, label=st.replace("_", " "))
            bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_xticks(range(len(rows)))
    ax.set_xticklabels([r["scheme"] for r in rows], rotation=20, fontsize=8)
    ax.set(ylabel="Time (ms)", title="Certificate status check latency")
    ax.legend(fontsize=7, ncol=2)
    fig.savefig(f"{out}/exp3_latency.pdf")
    fig.savefig(f"{out}/exp3_latency.png")
    be.close()
    print("[exp3] done")
    _ = COLORS


if __name__ == "__main__":
    main()
