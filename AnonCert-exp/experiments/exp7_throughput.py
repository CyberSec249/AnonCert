"""Experiment 7 - system throughput.

(a) On-chain throughput (confirmed tx/s) of certificate operations under w
    concurrent clients that send transactions back to back for a fixed time:
    AnonCert issue / revoke (DPCEOper + BCCBF), CertChain register / revoke
    (CertOper + DCBF) and PROCESS revocation information. All SDK clients are
    created before timing; the load threads share a few clients per account, so
    the concurrency can grow until the chain itself saturates.
(b) Full verification throughput (certificates verified per second) with w
    concurrent verifiers: ownership proof + signature + validity + revocation.
(c) Revocation-check-only throughput: AnonCert local BCCBF snapshot lookup,
    CertChain checkStatus RPC, PROCESS Alg. 7 range queries.
In (b) and (c) every verifier is a separate process for all three schemes, and
the PROCESS node services run in their own processes as well.

Results are written to results/exp7_throughput/exp7_throughput.csv after every
measurement, so a failure in a later part does not lose the earlier ones.

Rerun only one part (rows of the other part already in the CSV are kept):
    python experiments/exp7_throughput.py --part tx                 # (a) only
    python experiments/exp7_throughput.py --part tx --workers 256   # (a) at 256 clients only
    python experiments/exp7_throughput.py --part verify             # (b)(c) only
"""
from common import COLORS, backend, load_config, outdir, parse_args, setup_plot, write_csv

import csv  # noqa: E402
import faulthandler  # noqa: E402
import multiprocessing as mp  # noqa: E402
import os  # noqa: E402
import statistics  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import traceback  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

from acx.anoncert.system import AnonCertSystem, Subject, Verifier  # noqa: E402
from acx.baselines.certchain import CertChainSystem, encode_certoper  # noqa: E402
from acx.baselines.process import ProcessSystem  # noqa: E402
from acx.bench import workers as W  # noqa: E402
from acx.crypto.hashes import keccak256  # noqa: E402
from acx.crypto.symm import public_key_der  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402


# --------------------------------------------------------------------------- (a) on-chain load
def tx_load(workers: int, seconds: float, job, ramp: float = 0.0):
    """`workers` threads call job(worker_id) back to back for ramp + seconds.

    job returns a Receipt, or None when that worker has nothing left to send.
    Only transactions confirmed inside the steady-state window [ramp, ramp + seconds]
    are counted, so the initial burst of all threads does not distort the rate."""
    t0 = time.perf_counter()
    stop = t0 + ramp + seconds

    def worker(wk):
        recs, errs = [], []
        while time.perf_counter() < stop:
            try:
                r = job(wk)
            except Exception as e:  # noqa: BLE001  (counted and reported, the run continues)
                errs.append(f"{type(e).__name__}: {e}"[:200])
                time.sleep(0.05)
                continue
            if r is None:
                break
            recs.append((time.perf_counter(), r.ok, r.latency_ms))
        return recs, errs

    with ThreadPoolExecutor(max_workers=workers) as pool:
        res = list(pool.map(worker, range(workers)))
    recs = [x for r in res for x in r[0]]
    errs = [e for r in res for e in r[1]]
    w_start = t0 + ramp
    w_end = min(stop, max((t for t, _, _ in recs), default=stop))  # item-limited phases may end early
    win = [x for x in recs if w_start <= x[0] <= w_end]
    if not win or w_end - w_start < 0.2 * seconds:  # fall back to the whole run
        w_start, w_end, win = t0, max((t for t, _, _ in recs), default=stop), recs
    span = max(w_end - w_start, 1e-9)
    lat = sorted(x[2] for x in win if x[1])
    ok = sum(1 for x in win if x[1])
    return dict(tps=ok / span, ok=ok, sent=len(win), errors=len(errs), seconds=span,
                latency_ms=statistics.mean(lat) if lat else 0.0,
                latency_p95_ms=lat[int(0.95 * (len(lat) - 1))] if lat else 0.0,
                first_error=errs[0] if errs else "")


def onchain_part(be, cfg, E, sysA, cc, rows, save, levels):
    A = cfg["anoncert"]
    N = A["N"]
    unit = be.time_unit_per_second()
    na = int(time.time() + 365 * 86400) * unit
    roles = [f"ca{j}" for j in range(1, N + 1)]
    # PROCESS revocation information is submitted by the same accounts (registered as nodes),
    # so all schemes are driven by the same pre-created clients.
    pr = be.deploy("ProcessRegistry", [[be.address_of(r) for r in roles]])
    blob = encode_certoper(3, "ecdsa-with-SHA256", "", "x.example.com", "CertChain-CA-1", "registration", 0, na,
                           b"\x00" * 32, 0) + b"|" + b"\x30" * 71
    cpr = E.get("clients_per_role", 4)
    t0 = time.perf_counter()
    be.warmup({**{r: cpr for r in roles}, "admin": cpr})
    be.set_shared(True)
    if be.name != "mock":
        print(f"  {cpr} SDK clients per account ready in {time.perf_counter() - t0:.1f}s", flush=True)
    secs, ramp = E["tx_seconds"], E.get("ramp_seconds", 0.0)
    try:
        for w in levels:
            issued = [[] for _ in range(w)]
            registered = [[] for _ in range(w)]
            pre = {}

            def role(wk):
                return roles[wk % N]

            def ac_issue(wk):
                cid = os.urandom(32)
                r = sysA.contract.tx(role(wk), "issue", cid, na)
                if r.ok:
                    issued[wk].append(cid)
                return r

            def ac_revoke(wk):
                if not issued[wk]:
                    return None
                cid = issued[wk].pop()
                return sysA.contract.tx(role(wk), "revoke", cid, pre[cid])

            def cc_register(wk):
                h = os.urandom(32)
                r = cc.contract.tx(role(wk), "register", keccak256(h), h, na, blob)
                if r.ok:
                    registered[wk].append(h)
                return r

            def cc_revoke(wk):
                if not registered[wk]:
                    return None
                h = registered[wk].pop()
                return cc.contract.tx(role(wk), "revoke", keccak256(h), h, na, blob)

            def pr_submit(wk):
                revo = int(na).to_bytes(8, "big") + os.urandom(20)
                return pr.tx(role(wk), "submitRevocation", revo, b"\x30" * 71)

            def prefetch_pre():  # expected previous operation of each issued CID (not timed)
                cids = [c for lst in issued for c in lst]
                with ThreadPoolExecutor(max_workers=16) as pool:
                    for cid, op in zip(cids, pool.map(lambda c: be.call(sysA.contract, "latestOper", [c]), cids)):
                        pre[cid] = op

            for scheme, op, job, before in (("AnonCert", "issue", ac_issue, None),
                                            ("AnonCert", "revoke", ac_revoke, prefetch_pre),
                                            ("CertChain", "register", cc_register, None),
                                            ("CertChain", "revoke", cc_revoke, None),
                                            ("PROCESS", "revocation info", pr_submit, None)):
                if before:
                    before()
                m = tx_load(w, secs, job, ramp)
                rows.append(dict(part="tx", scheme=scheme, op=op, workers=w, **m))
                save()
                warn = f"  !! {m['errors']} errors, e.g. {m['first_error']}" if m["errors"] else ""
                print(f"  w={w:3d} {scheme:9s} {op:16s} {m['tps']:8.1f} tx/s  latency {m['latency_ms']:7.1f} ms "
                      f"(p95 {m['latency_p95_ms']:.0f} ms, {m['ok']}/{m['sent']} ok){warn}", flush=True)
    finally:
        be.set_shared(False)


# --------------------------------------------------------------------------- (b)(c) verification
def verify_part(be, cfg, E, sysA, cc, ps, rows, save, levels):
    secs = E["verify_seconds"]
    length, num = E.get("process_len", 200), E.get("process_num", 2)
    certs = [sysA.issue(Subject(f"tp-{i}".encode())) for i in range(4)]
    v = Verifier(sysA, full=E.get("full_verifier", False))
    v.sync()
    ccerts = [cc.register(f"tp{i}.example.com") for i in range(4)]
    pcerts = [ps.issue(f"tp{i}.example.com") for i in range(4)]
    ps.start_external_nodes()
    fork, spawn = mp.get_context("fork"), mp.get_context("spawn")
    if be.name == "mock":  # the mock chain lives in this process: fork so workers can query it
        cc_ctx, cc_payload = fork, dict(system=cc, certs=ccerts)
    else:
        cc_ctx = spawn
        cc_payload = dict(cfg=cfg, address=cc.contract.address, abi=cc.contract.abi,
                          ca_pk=public_key_der(cc.cas[1].pk), certs=ccerts)
    pr_payload = dict(certs=pcerts, ca_pk=public_key_der(ps.cas[1].pk), m=ps.cgbf.m, k=ps.cgbf.k,
                      ports=ps.ports, length=length, num=num)
    for scheme, ctx, init, args, task in (
            ("AnonCert", fork, W.init_anoncert, (v, certs), W.anoncert_task),
            ("CertChain", cc_ctx, W.init_certchain, (cc_payload, cc_ctx.Lock()), W.certchain_task),
            ("PROCESS", spawn, W.init_process, (pr_payload,), W.process_task)):
        t0 = time.perf_counter()
        pool = W.VerifierPool(ctx, max(levels), init, args)
        print(f"  {scheme}: {max(levels)} verifier processes ready in {time.perf_counter() - t0:.1f}s", flush=True)
        try:
            for w in levels:
                for mode, label in (("full", "full verification"), ("status", "revocation check only")):
                    tps = pool.measure(task, w, secs, mode)
                    rows.append(dict(part="verify", scheme=scheme, op=label, workers=w, tps=tps))
                    save()
                    print(f"    w={w:3d} {label:22s} {tps:12.1f}/s", flush=True)
        finally:
            pool.close()


def _load_rows(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            for k, v in r.items():
                if k in ("part", "scheme", "op", "first_error"):
                    continue
                try:
                    r[k] = float(v) if v not in ("", None) else ""
                except ValueError:
                    pass
            r["workers"] = int(r["workers"])
            out.append(r)
    return out


def main():
    faulthandler.enable()  # print a stack trace even if a native library crashes

    def extra(ap):
        ap.add_argument("--part", choices=("all", "tx", "verify"), default="all",
                        help="tx = (a) on-chain throughput, verify = (b)(c) verification throughput")
        ap.add_argument("--workers", type=int, nargs="+",
                        help="concurrency levels to (re)measure instead of those in the config")

    args = parse_args(__doc__, extra)
    cfg = load_config(args.config)
    E, A = cfg["exp7_throughput"], cfg["anoncert"]
    out = outdir(cfg, "exp7_throughput")
    csv_path = f"{out}/exp7_throughput.csv"
    tx_levels = args.workers or E["workers"]
    verify_levels = args.workers or E.get("verify_workers", E["workers"])
    rows, failed = [], []
    if args.part != "all":  # keep what was measured before, replace only what is rerun now
        redo = {"tx": ("tx", tx_levels), "verify": ("verify", verify_levels)}[args.part]
        rows = [r for r in _load_rows(csv_path) if not (r["part"] == redo[0] and r["workers"] in redo[1])]
        print(f"[exp7] keeping {len(rows)} rows from {csv_path}", flush=True)

    def save():
        write_csv(csv_path, rows, quiet=True)

    be = backend(cfg)
    N = A["N"]
    print(f"[exp7] backend={be.name}, results -> {csv_path}", flush=True)
    p = BCCBF.optimal_params(512 * 8192, 80000, A["bccbf"]["w"])
    sysA = AnonCertSystem(be, N, A["t"], p, escrow_cache=f"{cfg['results_dir']}/params", L_si=A["L_si"])
    cc = CertChainSystem(be, N, m1=1 << 20, m2=1 << 17, k=8)
    ps = ProcessSystem(be, N, n_total=100000, n_revoked_capacity=20000, n_nodes=cfg["fisco"]["nodes"],
                       base_port=18800)
    parts = [("tx", "(a) on-chain throughput", lambda: onchain_part(be, cfg, E, sysA, cc, rows, save, tx_levels)),
             ("verify", "(b)(c) verification throughput",
              lambda: verify_part(be, cfg, E, sysA, cc, ps, rows, save, verify_levels))]
    try:
        for key, name, part in parts:
            if args.part not in ("all", key):
                continue
            print(f"[exp7] {name}", flush=True)
            try:
                part()
            except Exception:  # noqa: BLE001  keep the other part and the rows measured so far
                traceback.print_exc()
                failed.append(name)
            save()
    finally:
        ps.close()
        be.close()
    rows.sort(key=lambda r: (r["part"] != "tx", r["workers"]))
    write_csv(csv_path, rows)

    plt = setup_plot()
    fig, axes = plt.subplots(1, 3, figsize=(14, 3.6))
    for (scheme, op), style in zip(sorted({(r["scheme"], r["op"]) for r in rows if r["part"] == "tx"}),
                                   ("o-", "s--", "^-", "v--", "d-")):
        sel = [r for r in rows if r["part"] == "tx" and r["scheme"] == scheme and r["op"] == op]
        axes[0].plot([r["workers"] for r in sel], [r["tps"] for r in sel], style, color=COLORS[scheme],
                     label=f"{scheme} {op}")
    axes[0].set(xlabel="Concurrent clients", ylabel="Throughput (tx/s)", title="(a) On-chain operations",
                xscale="log")
    axes[0].set_xscale("log", base=2)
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
    if failed:
        print(f"[exp7] FAILED parts: {failed} (rows measured before the failure are in {csv_path})")
        sys.exit(1)
    print("[exp7] done")


if __name__ == "__main__":
    main()
