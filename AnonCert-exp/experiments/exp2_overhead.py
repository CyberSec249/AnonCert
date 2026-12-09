"""Experiment 2 - revocation structure overhead.

Part A (measured on chain): gas, calldata and record size per operation
  AnonCert : revoke (DPCEOper + BCCBF insert), issue, rollback (t approvals)
  CertChain: revoke (CertOper + CBF1 delete + CBF2 insert), register
  PROCESS  : revocation info + BORL node + confirmation, amortised per revocation
Part B (analytic, sized for a target FPR): on-chain storage of revocation
  status vs revocation rate and vs total certificates (cf. PROCESS Fig. 4/5).
"""
from common import COLORS, backend, load_config, mean_std, outdir, parse_args, random_ids, setup_plot, write_csv

import math  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

from acx.baselines.certchain import encode_certoper  # noqa: E402
from acx.crypto.hashes import keccak256  # noqa: E402
from acx.crypto.symm import EcdsaKey  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402

LN2 = math.log(2)


def bccbf_for_fpr(n, f, w=4, max_kappa=16):
    best = None
    for W in (4, 8, 16, 32, 64, 128, 256):
        kappa = W // w
        if kappa < 1 or kappa > max_kappa:
            continue
        mu = math.ceil(-n / math.log(1 - f ** (1 / kappa)))
        bits = mu * W
        if best is None or bits < best["bits"]:
            best = dict(mu=mu, W=W, w=w, kappa=kappa, bits=bits)
    return best


def cbf_bits_for_fpr(n, f, width=8):
    m = math.ceil(-n * math.log(f) / LN2 ** 2)
    return m * width


def part_a(cfg, be, out):
    E = cfg["exp2_overhead"]
    A = cfg["anoncert"]
    R = E["ops"]
    n_def = int(cfg["dataset"]["total_certs"] * cfg["dataset"]["default_rate"])
    p = bccbf_for_fpr(n_def, E["target_fpr"], A["bccbf"]["w"], 16)
    rows = []
    unit = be.time_unit_per_second()
    na = int(time.time() + 365 * 86400) * unit

    # ---------------- AnonCert ----------------
    N, t = A["N"], A["t"]
    cas = [be.address_of(f"ca{j}") for j in range(1, N + 1)]
    ac = be.deploy("AnonCertRegistry", [cas, t, p["mu"], p["W"], p["w"], p["kappa"]])
    cids = random_ids(R, 11)
    for i, cid in enumerate(cids):
        r = ac.tx(f"ca{1 + i % N}", "issue", cid, na)
        rows.append(dict(scheme="AnonCert", op="issue", gas=r.gas_used, calldata=r.calldata_bytes,
                         record_bytes=96, ok=r.ok))
    for i, cid in enumerate(cids):
        pre = be.call(ac, "latestOper", [cid])
        r = ac.tx(f"ca{1 + i % N}", "revoke", cid, pre)
        rows.append(dict(scheme="AnonCert", op="revoke", gas=r.gas_used, calldata=r.calldata_bytes,
                         record_bytes=96, ok=r.ok))
    for cid in cids[: max(1, R // 10)]:
        rev = be.call(ac, "latestOper", [cid])
        gas = 0
        for j in range(1, t + 1):
            gas += ac.tx(f"ca{j}", "approveRollback", cid, rev).gas_used
        rows.append(dict(scheme="AnonCert", op="rollback", gas=gas, calldata=0, record_bytes=96, ok=True))

    # ---------------- CertChain ----------------
    m2 = cbf_bits_for_fpr(n_def, E["target_fpr"]) // 8
    m1 = cbf_bits_for_fpr(int(cfg["dataset"]["total_certs"]) - n_def, E["target_fpr"]) // 8
    k = max(1, round(-math.log(E["target_fpr"]) / LN2))
    cc = be.deploy("CertChainRegistry", [cas, m1, m2, k, 8])
    key = EcdsaKey()
    hashes = random_ids(R, 12)
    for i, h in enumerate(hashes):
        subj = f"site{i}.example.com"
        content = encode_certoper(3, "ecdsa-with-SHA256", "", subj, "CertChain-CA-1", "registration",
                                  int(time.time()), na, h, 0)
        blob = content + b"|" + key.sign(content)
        r = cc.tx(f"ca{1 + i % N}", "register", keccak256(subj.encode()), h, na, blob)
        rows.append(dict(scheme="CertChain", op="register", gas=r.gas_used, calldata=r.calldata_bytes,
                         record_bytes=32 * (5 + math.ceil(len(blob) / 32)), ok=r.ok))
    for i, h in enumerate(hashes):
        subj = f"site{i}.example.com"
        content = encode_certoper(3, "ecdsa-with-SHA256", "", subj, "CertChain-CA-1", "revocation",
                                  int(time.time()), na, h, 0)
        blob = content + b"|" + key.sign(content)
        r = cc.tx(f"ca{1 + i % N}", "revoke", keccak256(subj.encode()), h, na, blob)
        rows.append(dict(scheme="CertChain", op="revoke", gas=r.gas_used, calldata=r.calldata_bytes,
                         record_bytes=32 * (5 + math.ceil(len(blob) / 32)), ok=r.ok))

    # ---------------- PROCESS ----------------
    from acx.filters.cgbf import CGBF, m_for

    nodes = [be.address_of(f"node{i}") for i in range(1, cfg["fisco"]["nodes"] + 1)]
    pr = be.deploy("ProcessRegistry", [nodes])
    cg = CGBF(m_for(max(n_def, R), 1e-4), 3)
    for B in E["process_batch"]:
        done = 0
        while done < R:
            batch = [os.urandom(20) for _ in range(min(B, R - done))]
            revo = b"".join(int(na).to_bytes(8, "big") + rs for rs in batch)
            sig = key.sign(revo)
            r1 = pr.tx("node1", "submitRevocation", revo, sig)
            update = b""
            for rs in batch:
                upd = cg.insert(rs) or []
                for i, share in upd:
                    update += int(i).to_bytes(4, "big") + share
            r2 = pr.tx("node1", "submitBorl", 0, update, keccak256(b"hs"), keccak256(b"hc"))
            nid = be.call(pr, "nodeCount", [])
            r3 = pr.tx("node1", "confirmBorl", nid)
            per = len(batch)
            rows.append(dict(scheme="PROCESS", op=f"revoke(batch={B})",
                             gas=(r1.gas_used + r2.gas_used + r3.gas_used) / per,
                             calldata=(r1.calldata_bytes + r2.calldata_bytes + r3.calldata_bytes) / per,
                             record_bytes=(len(revo) + len(sig) + len(update) + 4 * 32) / per,
                             ok=r1.ok and r2.ok and r3.ok))
            done += per
    write_csv(f"{out}/exp2_gas_raw.csv", rows)

    summary = []
    for (scheme, op) in sorted({(r["scheme"], r["op"]) for r in rows}):
        sel = [r for r in rows if r["scheme"] == scheme and r["op"] == op]
        g = mean_std(r["gas"] for r in sel)
        summary.append(dict(scheme=scheme, op=op, n=len(sel), gas_mean=round(g[0]), gas_std=round(g[1]),
                            calldata_mean=round(mean_std(r["calldata"] for r in sel)[0]),
                            record_bytes_mean=round(mean_std(r["record_bytes"] for r in sel)[0]),
                            all_ok=all(r["ok"] for r in sel), gas_is_estimate=be.gas_is_estimate))
    write_csv(f"{out}/exp2_gas_summary.csv", summary)
    return summary, rows


def part_b(cfg, rows, out):
    E = cfg["exp2_overhead"]
    D = cfg["dataset"]
    f = E["target_fpr"]

    def avg(scheme, op, field):
        sel = [r[field] for r in rows if r["scheme"] == scheme and r["op"] == op]
        return sum(sel) / len(sel) if sel else 0

    cc_rec = avg("CertChain", "revoke", "record_bytes")
    big = max(E["process_batch"])
    pr_rec = avg("PROCESS", f"revoke(batch={big})", "record_bytes")
    curves = []

    def point(total, rate):
        n = int(total * rate)
        b = bccbf_for_fpr(n, f)
        bc_bytes = b["bits"] / 8
        dcbf_bytes = (cbf_bits_for_fpr(total - n, f) + cbf_bits_for_fpr(n, f)) / 8
        cgbf_m = math.ceil(-n * math.log(1e-4) / LN2 ** 2)
        blocks = max(1, math.ceil(n / 500))
        return [
            dict(scheme="AnonCert", structure_MB=bc_bytes / 1e6, records_MB=n * 96 / 1e6),
            dict(scheme="CertChain", structure_MB=dcbf_bytes / 1e6, records_MB=n * cc_rec / 1e6),
            dict(scheme="CertChain (DCBF per block)", structure_MB=blocks * dcbf_bytes / 1e6,
                 records_MB=n * cc_rec / 1e6),
            dict(scheme="PROCESS", structure_MB=0.0, records_MB=n * pr_rec / 1e6,
                 local_cgbf_MB=cgbf_m * 21 / 1e6),
        ]

    for rate in D["revocation_rates"]:
        for r in point(D["total_certs"], rate):
            curves.append(dict(sweep="rate", total=D["total_certs"], rate=rate, **r))
    for total in E["total_certs_list"]:
        for r in point(total, D["default_rate"]):
            curves.append(dict(sweep="total", total=total, rate=D["default_rate"], **r))
    for c in curves:
        c["onchain_MB"] = c["structure_MB"] + c["records_MB"]
    write_csv(f"{out}/exp2_storage_curves.csv", curves)
    return curves


def plot(summary, curves, out):
    plt = setup_plot()
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.6))
    labels = [f"{s['scheme']}\n{s['op']}" for s in summary]
    axes[0].bar(range(len(summary)), [s["gas_mean"] for s in summary], yerr=[s["gas_std"] for s in summary],
                color=[COLORS.get(s["scheme"], "grey") for s in summary])
    axes[0].set_xticks(range(len(summary)))
    axes[0].set_xticklabels(labels, rotation=60, fontsize=7)
    axes[0].set(ylabel="Gas per operation", title="On-chain cost per operation")
    for ax, sweep, xkey, xl in ((axes[1], "rate", "rate", "Revocation rate (%)"),
                                (axes[2], "total", "total", "Total certificates (M)")):
        for scheme in ("AnonCert", "CertChain", "PROCESS"):
            sel = [c for c in curves if c["sweep"] == sweep and c["scheme"] == scheme]
            xs = [100 * c[xkey] if sweep == "rate" else c[xkey] / 1e6 for c in sel]
            ax.plot(xs, [c["onchain_MB"] for c in sel], "o-", color=COLORS[scheme], label=scheme)
        ax.set(xlabel=xl, ylabel="On-chain storage (MB)", title=f"Revocation status storage ({sweep})")
        ax.legend(fontsize=8)
    fig.savefig(f"{out}/exp2_overhead.pdf")
    fig.savefig(f"{out}/exp2_overhead.png")


def main():
    args = parse_args(__doc__)
    cfg = load_config(args.config)
    out = outdir(cfg, "exp2_overhead")
    be = backend(cfg)
    print(f"[exp2] backend={be.name}")
    summary, rows = part_a(cfg, be, out)
    curves = part_b(cfg, rows, out)
    plot(summary, curves, out)
    be.close()
    print("[exp2] done")


if __name__ == "__main__":
    main()
