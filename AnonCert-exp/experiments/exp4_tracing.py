"""Experiment 4 - certificate operation tracing (DPCEOper vs CertOper).

(a) Per-record on-chain cost: gas and storage of issuance / update /
    revocation (and AnonCert rollback, which CertChain does not support).
(b) History tracing time vs number of operations h on one certificate:
    AnonCert follows pre_oper pointers (RPC by an auditor, or locally after a
    full-verifier sync); CertChain follows Last Operation pointers via RPC.
"""
from common import COLORS, backend, load_config, mean_std, outdir, parse_args, setup_plot, write_csv

import math  # noqa: E402
import time  # noqa: E402

from acx.anoncert.system import AnonCertSystem, Subject, Verifier  # noqa: E402
from acx.baselines.certchain import CertChainSystem  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402


def trace_rpc_anoncert(be, contract, cid):
    oid = int(be.call(contract, "latestOper", [cid]))
    hops = 0
    while oid:
        rec = be.call(contract, "getOper", [oid])
        hops += 1
        oid = int(rec[5])  # preOper
    return hops


def certchain_params(cfg):
    """CertChain configuration of exp2: both CBFs sized for the target FPR, k = round(-ln f / ln 2).

    Using the same configuration in exp2 and exp4 keeps the CertChain gas figures consistent.
    """
    f = cfg["exp2_overhead"]["target_fpr"]
    total = int(cfg["dataset"]["total_certs"])
    n_rev = int(total * cfg["dataset"]["default_rate"])

    def m(n):
        return math.ceil(-n * math.log(f) / math.log(2) ** 2)

    return dict(m1=m(total - n_rev), m2=m(n_rev), k=max(1, round(-math.log(f) / math.log(2))))


def build_anoncert_history(sysA, iss, h):
    """Issue + alternating revoke / rollback until the history has h records."""
    n = 1
    while n < h:
        sysA.revoke_by_ca(iss, 1 + n % sysA.N)
        n += 1
        if n < h:
            sysA.rollback(iss)
            n += 1


def main():
    args = parse_args(__doc__, extra=lambda ap: ap.add_argument(
        "--part", choices=("all", "cost", "tracing"), default="all",
        help="cost: only (a) per-record cost; tracing: only (b) history tracing"))
    cfg = load_config(args.config)
    E, A = cfg["exp4_tracing"], cfg["anoncert"]
    out = outdir(cfg, "exp4_tracing")
    be = backend(cfg)
    print(f"[exp4] backend={be.name}")
    p = BCCBF.optimal_params(512 * 8192, 80000, A["bccbf"]["w"])
    sysA = AnonCertSystem(be, A["N"], A["t"], p, escrow_cache=f"{cfg['results_dir']}/params", L_si=A["L_si"])
    cp = certchain_params(cfg)
    print(f"[exp4] CertChain m1={cp['m1']} m2={cp['m2']} k={cp['k']} (same as exp2)")
    cc = CertChainSystem(be, A["N"], m1=cp["m1"], m2=cp["m2"], k=cp["k"])

    summary, trows = [], []
    if args.part in ("all", "cost"):
        summary = part_cost(E, be, sysA, cc, out)
    if args.part in ("all", "tracing"):
        trows = part_tracing(E, be, sysA, cc, out)
    if args.part == "all":
        quick_plot(summary, trows, out)
    be.close()
    print("[exp4] done")


def part_cost(E, be, sysA, cc, out):
    # ---------------- (a) per-record cost ----------------
    rec_rows = []
    for _ in range(E["runs"]):
        iss = sysA.issue(Subject(b"tracing-subject"))
        rec_rows.append(dict(scheme="AnonCert", op="issue", gas=iss.timer.gas, storage_bytes=96))
        new, T = sysA.update(iss)
        rec_rows.append(dict(scheme="AnonCert", op="update(old record)", gas=0, storage_bytes=96))
        r = sysA.revoke_by_ca(new)
        rec_rows.append(dict(scheme="AnonCert", op="revoke", gas=r.gas_used, storage_bytes=96))
        T = sysA.rollback(new)
        rec_rows.append(dict(scheme="AnonCert", op="rollback", gas=T.gas, storage_bytes=96))
        c = cc.register(f"trace-{time.time_ns()}.example.com")
        rec_rows.append(dict(scheme="CertChain", op="issue", gas=c.timer.gas,
                             storage_bytes=32 * (5 + (len(cc.backend.call(cc.contract, "getOper",
                                                                           [c.oper_idx])[4]) + 31) // 32)))
        c2 = cc.update(c)
        rec_rows.append(dict(scheme="CertChain", op="update", gas=c2.timer.gas, storage_bytes=rec_rows[-1]["storage_bytes"]))
        r = cc.revoke(c2)
        rec_rows.append(dict(scheme="CertChain", op="revoke", gas=r.gas_used, storage_bytes=rec_rows[-1]["storage_bytes"]))
    # update gas for AnonCert: measure directly
    iss = sysA.issue(Subject(b"upd"))
    pre = be.call(sysA.contract, "latestOper", [iss.cid])
    r = sysA.contract.tx("ca1", "update", iss.cid, pre)
    for row in rec_rows:
        if row["op"] == "update(old record)":
            row["op"], row["gas"] = "update", r.gas_used
    summary = []
    for key in sorted({(r["scheme"], r["op"]) for r in rec_rows}):
        sel = [r for r in rec_rows if (r["scheme"], r["op"]) == key]
        summary.append(dict(scheme=key[0], op=key[1], gas_mean=round(mean_std(r["gas"] for r in sel)[0]),
                            storage_bytes=sel[0]["storage_bytes"], gas_is_estimate=be.gas_is_estimate))
    write_csv(f"{out}/exp4_record_cost.csv", summary)
    for row in summary:
        print(f"  {row['scheme']:9s} {row['op']:8s} gas {row['gas_mean']}")
    return summary


def part_tracing(E, be, sysA, cc, out):
    # ---------------- (b) history tracing ----------------
    trows = []
    for h in E["history_lengths"]:
        iss = sysA.issue(Subject(f"history-{h}".encode()))
        build_anoncert_history(sysA, iss, h)
        v = Verifier(sysA, full=True)
        v.sync()
        rpc, loc = [], []
        for _ in range(E["runs"]):
            t0 = time.perf_counter()
            hops = trace_rpc_anoncert(be, sysA.contract, iss.cid)
            rpc.append((time.perf_counter() - t0) * 1000)
            t0 = time.perf_counter()
            assert v.history_ok(iss.cid)
            loc.append((time.perf_counter() - t0) * 1000)
        trows.append(dict(scheme="AnonCert (RPC)", h=hops, ms=mean_std(rpc)[0]))
        trows.append(dict(scheme="AnonCert (local, full verifier)", h=hops, ms=mean_std(loc)[0]))
        c = cc.register(f"hist-{h}-{time.time_ns()}.example.com")
        for _ in range(h - 1):
            c = cc.update(c)
        ts = []
        for _ in range(E["runs"]):
            t0 = time.perf_counter()
            hops_c = cc.trace_history(c)
            ts.append((time.perf_counter() - t0) * 1000)
        trows.append(dict(scheme="CertChain (RPC)", h=hops_c, ms=mean_std(ts)[0]))
        print(f"  h={h}: AnonCert RPC {trows[-3]['ms']:.2f} ms, local {trows[-2]['ms']:.4f} ms, "
              f"CertChain RPC {trows[-1]['ms']:.2f} ms")
    write_csv(f"{out}/exp4_history_tracing.csv", trows)
    return trows


def quick_plot(summary, trows, out):
    plt = setup_plot()
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.4))
    ops = sorted({s["op"] for s in summary})
    for i, scheme in enumerate(("AnonCert", "CertChain")):
        vals = [next((s["gas_mean"] for s in summary if s["scheme"] == scheme and s["op"] == op), 0) for op in ops]
        axes[0].bar([x + 0.4 * i for x in range(len(ops))], vals, width=0.4, color=COLORS[scheme], label=scheme)
    axes[0].set_xticks([x + 0.2 for x in range(len(ops))])
    axes[0].set_xticklabels(ops, fontsize=8)
    axes[0].set(ylabel="Gas per record", title="Operation record cost")
    axes[0].legend(fontsize=8)
    for name, style in (("AnonCert (RPC)", "o-"), ("AnonCert (local, full verifier)", "s--"), ("CertChain (RPC)", "^-")):
        sel = [r for r in trows if r["scheme"] == name]
        axes[1].plot([r["h"] for r in sel], [r["ms"] for r in sel], style,
                     color=COLORS["AnonCert" if "AnonCert" in name else "CertChain"], label=name)
    axes[1].set(xlabel="Operations in history", ylabel="Tracing time (ms)", title="History tracing", yscale="log")
    axes[1].legend(fontsize=8)
    fig.savefig(f"{out}/exp4_tracing.pdf")
    fig.savefig(f"{out}/exp4_tracing.png")


if __name__ == "__main__":
    main()
