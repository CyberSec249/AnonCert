"""Experiment 7 - system throughput.

(a) On-chain transaction throughput (TPS) of certificate operations with w
    concurrent clients: AnonCert issue / revoke (DPCEOper + BCCBF),
    CertChain register / revoke (CertOper + DCBF), PROCESS revocation info.
(b) Full verification throughput (certificates verified per second) with w
    concurrent verifiers: ownership proof + signature + validity + revocation.
(c) Revocation-check-only throughput: AnonCert local BCCBF snapshot lookup,
    CertChain checkStatus RPC, PROCESS Alg. 7 range queries.
AnonCert verifiers are processes (CPU bound, no RPC); CertChain and PROCESS
verifiers are threads (dominated by RPC / HTTP round trips).
"""
from common import COLORS, backend, load_config, outdir, parse_args, random_ids, setup_plot, write_csv

import multiprocessing as mp  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

from acx.anoncert.system import AnonCertSystem, Subject, Verifier  # noqa: E402
from acx.baselines.certchain import CertChainSystem, encode_certoper  # noqa: E402
from acx.baselines.process import ProcessSystem  # noqa: E402
from acx.crypto.hashes import keccak256  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402


def run_tx_load(workers, per_worker, job):
    """job(worker_id, i) sends one transaction and returns its receipt."""
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(lambda w=w: [job(w, i) for i in range(per_worker)]) for w in range(workers)]
        results = [r for f in futs for r in f.result()]
    elapsed = time.perf_counter() - t0
    ok = sum(1 for r in results if r.ok)
    return ok / elapsed, ok, len(results), elapsed


# --------------------------------------------------------------------------- AnonCert verify worker
# Workers are forked, so the synced Verifier (BCCBF snapshot + DPCEOper records)
# is inherited by every process without pickling. verify() never touches the chain.
_W = {}


def _init_worker(verifier, certs):
    _W["v"], _W["certs"] = verifier, certs


def _verify_loop(args):
    seconds, mode = args
    v, certs = _W["v"], _W["certs"]
    count, i = 0, 0
    t_end = time.perf_counter() + seconds
    while time.perf_counter() < t_end:
        c = certs[i % len(certs)]
        if mode == "full":
            ok = v.verify(c)[0]
        else:
            ok = not v.is_revoked(c.cid)
        count += 1 if ok else 0
        i += 1
    return count


def main():
    args = parse_args(__doc__)
    cfg = load_config(args.config)
    E, A = cfg["exp7_throughput"], cfg["anoncert"]
    out = outdir(cfg, "exp7_throughput")
    be = backend(cfg)
    N = A["N"]
    unit = be.time_unit_per_second()
    na = int(time.time() + 365 * 86400) * unit
    print(f"[exp7] backend={be.name}")
    p = BCCBF.optimal_params(512 * 8192, 80000, A["bccbf"]["w"])
    sysA = AnonCertSystem(be, N, A["t"], p, escrow_cache=f"{cfg['results_dir']}/params", L_si=A["L_si"])
    cc = CertChainSystem(be, N, m1=1 << 20, m2=1 << 17, k=8)
    ps = ProcessSystem(be, N, n_total=100000, n_revoked_capacity=20000, n_nodes=cfg["fisco"]["nodes"],
                       base_port=18800)
    rows = []
    try:
        for w in E["workers"]:
            n = w * E["tx_per_worker"]
            cids = random_ids(n, 70 + w)
            hashes = random_ids(n, 170 + w)
            key = cc.cas[1]
            blob = encode_certoper(3, "ecdsa-with-SHA256", "", "x.example.com", key.name, "registration", 0, na,
                                   b"\x00" * 32, 0) + b"|" + b"\x30" * 71

            def ac_issue(wk, i, cids=cids, w=w):
                return sysA.contract.tx(f"ca{1 + wk % N}", "issue", cids[wk * E["tx_per_worker"] + i], na)

            def ac_revoke(wk, i, cids=cids):
                cid = cids[wk * E["tx_per_worker"] + i]
                pre = be.call(sysA.contract, "latestOper", [cid])
                return sysA.contract.tx(f"ca{1 + wk % N}", "revoke", cid, pre)

            def cc_register(wk, i, hashes=hashes):
                h = hashes[wk * E["tx_per_worker"] + i]
                return cc.contract.tx(f"ca{1 + wk % N}", "register", keccak256(h), h, na, blob)

            def cc_revoke(wk, i, hashes=hashes):
                h = hashes[wk * E["tx_per_worker"] + i]
                return cc.contract.tx(f"ca{1 + wk % N}", "revoke", keccak256(h), h, na, blob)

            def pr_revoke(wk, i):
                revo = int(na).to_bytes(8, "big") + os.urandom(20)
                return ps.contract.tx(f"node{1 + wk % cfg['fisco']['nodes']}", "submitRevocation", revo, b"\x30" * 71)

            for scheme, op, job in (("AnonCert", "issue", ac_issue), ("AnonCert", "revoke", ac_revoke),
                                    ("CertChain", "register", cc_register), ("CertChain", "revoke", cc_revoke),
                                    ("PROCESS", "revocation info", pr_revoke)):
                tps, ok, total, el = run_tx_load(w, E["tx_per_worker"], job)
                rows.append(dict(part="tx", scheme=scheme, op=op, workers=w, tps=tps, ok=ok, sent=total, seconds=el))
                print(f"  w={w:2d} {scheme:9s} {op:16s} {tps:8.1f} tx/s ({ok}/{total} ok)")

        # ---------------- (b) status-check throughput ----------------
        certs = [sysA.issue(Subject(f"tp-{i}".encode())) for i in range(4)]
        v = Verifier(sysA, full=E.get("full_verifier", False))
        v.sync()
        ccerts = [cc.register(f"tp{i}.example.com") for i in range(4)]
        pcerts = [ps.issue(f"tp{i}.example.com") for i in range(4)]
        secs = E["verify_seconds"]
        length, num = E.get("process_len", 200), E.get("process_num", 2)

        def loop(fn, seconds=secs):
            c, t_end = 0, time.perf_counter() + seconds
            while time.perf_counter() < t_end:
                fn()
                c += 1
            return c

        for w in E["workers"]:
            for mode, label in (("full", "full verification"), ("status", "revocation check only")):
                ctx = mp.get_context("fork")
                with ctx.Pool(w, initializer=_init_worker, initargs=(v, certs)) as pool:
                    counts = pool.map(_verify_loop, [(secs, mode)] * w)
                rows.append(dict(part="verify", scheme="AnonCert", op=label, workers=w, tps=sum(counts) / secs))
                if mode == "full":
                    jobs = (("CertChain", lambda: cc.validate(ccerts[0])),
                            ("PROCESS", lambda: ps.status_check(pcerts[0], length=length, num=num, parallel=False)))
                else:
                    jobs = (("CertChain", lambda: cc.check_status(ccerts[0])),
                            ("PROCESS", lambda: ps.revocation_check(pcerts[0], length, num, parallel=False)))
                for scheme, fn in jobs:
                    with ThreadPoolExecutor(max_workers=w) as pool:
                        counts = list(pool.map(lambda _, fn=fn: loop(fn), range(w)))
                    rows.append(dict(part="verify", scheme=scheme, op=label, workers=w, tps=sum(counts) / secs))
                print(f"  w={w:2d} {label:22s}: " + ", ".join(f"{r['scheme']} {r['tps']:.1f}/s" for r in rows[-3:]))
    finally:
        ps.close()
        be.close()
    write_csv(f"{out}/exp7_throughput.csv", rows)

    plt = setup_plot()
    fig, axes = plt.subplots(1, 3, figsize=(14, 3.6))
    for (scheme, op), style in zip(sorted({(r["scheme"], r["op"]) for r in rows if r["part"] == "tx"}),
                                   ("o-", "s--", "^-", "v--", "d-")):
        sel = [r for r in rows if r["part"] == "tx" and r["scheme"] == scheme and r["op"] == op]
        axes[0].plot([r["workers"] for r in sel], [r["tps"] for r in sel], style, color=COLORS[scheme],
                     label=f"{scheme} {op}")
    axes[0].set(xlabel="Concurrent clients", ylabel="Throughput (tx/s)", title="(a) On-chain operations")
    axes[0].legend(fontsize=7)
    for ax, op, title in ((axes[1], "full verification", "(b) Full verification"),
                          (axes[2], "revocation check only", "(c) Revocation check only")):
        for scheme in ("AnonCert", "CertChain", "PROCESS"):
            sel = [r for r in rows if r["part"] == "verify" and r["scheme"] == scheme and r["op"] == op]
            ax.plot([r["workers"] for r in sel], [r["tps"] for r in sel], "o-", color=COLORS[scheme], label=scheme)
        ax.set(xlabel="Concurrent verifiers", ylabel="Checks per second", title=title, yscale="log")
        ax.legend(fontsize=8)
    fig.savefig(f"{out}/exp7_throughput.pdf")
    fig.savefig(f"{out}/exp7_throughput.png")
    print("[exp7] done")


if __name__ == "__main__":
    main()
