"""Experiment 6 - anonymity overhead (ablation).

Variants:
  full       AnonCert (CRT identity escrow + FROST threshold signature)
  no_escrow  FROST threshold signature, no escrow / encrypted subject information
  single_ca  one CA, ECDSA P-256 signature, no escrow
for each (N, t): issuance phase breakdown, update, subject-initiated revocation,
verification, authorized tracing (full only) and one-time DKG cost.
"""
from common import backend, load_config, mean_std, outdir, parse_args, setup_plot, write_csv

import time  # noqa: E402

from acx.anoncert.system import VARIANTS, AnonCertSystem, Subject, Verifier  # noqa: E402
from acx.crypto import frost  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402


def main():
    args = parse_args(__doc__)
    cfg = load_config(args.config)
    E, A = cfg["exp6_ablation"], cfg["anoncert"]
    out = outdir(cfg, "exp6_ablation")
    be = backend(cfg)
    p = BCCBF.optimal_params(512 * 8192, 80000, A["bccbf"]["w"])
    rows, phase_rows = [], []
    print(f"[exp6] backend={be.name}")
    for N, t in E["Nt"]:
        t0 = time.perf_counter()
        frost.run_dkg(N, t)
        dkg_ms = (time.perf_counter() - t0) * 1000
        for var in VARIANTS:
            sysA = AnonCertSystem(be, N, t, p, escrow_cache=f"{cfg['results_dir']}/params", L_si=A["L_si"],
                                  variant=var, use_dkg=False)
            issue_t, issue_off, upd_t, rev_t, ver_t, tr_t = [], [], [], [], [], []
            phases = {}
            last = None
            sysA.issue(Subject(f"warmup-{var}".encode() * 4), ca_index=1)  # untimed warm-up issuance
            for i in range(E["runs"]):
                iss = sysA.issue(Subject(f"ablation-{var}-{i}".encode() * 4), ca_index=1 + i % N)
                issue_t.append(iss.timer.total)
                issue_off.append(iss.timer.total - iss.timer.phases.get("onchain_record", 0.0))
                for k, v in iss.timer.phases.items():
                    phases.setdefault(k, []).append(v)
                last = iss
            v = Verifier(sysA)
            v.sync()
            for _ in range(E["runs"]):
                ver_t.append(v.verify(last)[2].total)
            if var == "full":
                for _ in range(max(1, E["runs"] // 2)):
                    si, T = sysA.trace(last)
                    tr_t.append(T.total - T.phases.get("onchain_approvals", 0.0))
            cur = last
            for _ in range(max(1, E["runs"] // 4)):
                cur, T = sysA.update(cur)
                upd_t.append(T.total)
            rev_t.append(sysA.revoke_by_subject(cur).total)
            row = dict(N=N, t=t, variant=var, dkg_ms=dkg_ms if var != "single_ca" else 0.0,
                       issue_ms=mean_std(issue_t)[0], issue_offchain_ms=mean_std(issue_off)[0],
                       issue_std_ms=mean_std(issue_t)[1], update_ms=mean_std(upd_t)[0],
                       revoke_ms=mean_std(rev_t)[0], verify_ms=mean_std(ver_t)[0],
                       trace_offchain_ms=mean_std(tr_t)[0] if tr_t else 0.0,
                       cert_bytes=len(last.der))
            rows.append(row)
            phase_rows.append(dict(N=N, t=t, variant=var, **{k: mean_std(v)[0] for k, v in phases.items()}))
            print(f"  N={N:2d} t={t} {var:9s} issue {row['issue_ms']:.1f} ms (off-chain {row['issue_offchain_ms']:.1f}),"
                  f" verify {row['verify_ms']:.2f} ms, cert {row['cert_bytes']} B")
    write_csv(f"{out}/exp6_ablation.csv", rows)
    write_csv(f"{out}/exp6_issue_phases.csv", phase_rows)

    plt = setup_plot()
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6))
    N0, t0 = A["N"], A["t"]
    sel = [r for r in phase_rows if r["N"] == N0 and r["t"] == t0] or phase_rows[:3]
    keys = [k for k in sel[0] if k not in ("N", "t", "variant")]
    for r in sel:
        for k in keys:
            r.setdefault(k, 0.0)
    bottom = [0.0] * len(sel)
    for k in keys:
        vals = [r.get(k, 0.0) for r in sel]
        if any(vals):
            axes[0].bar([r["variant"] for r in sel], vals, bottom=bottom, label=k.replace("_", " "))
            bottom = [b + v for b, v in zip(bottom, vals)]
    axes[0].set(ylabel="Issuance time (ms)", title=f"Issuance breakdown (N={sel[0]['N']}, t={sel[0]['t']})")
    axes[0].legend(fontsize=6, ncol=2)
    for var, style in zip(VARIANTS, ("o-", "s--", "^:")):
        s2 = [r for r in rows if r["variant"] == var]
        axes[1].plot([f"({r['N']},{r['t']})" for r in s2], [r["issue_offchain_ms"] for r in s2], style, label=var)
    axes[1].set(xlabel="(N, t)", ylabel="Off-chain issuance time (ms)", title="Scaling with N and t")
    axes[1].legend(fontsize=8)
    fig.savefig(f"{out}/exp6_ablation.pdf")
    fig.savefig(f"{out}/exp6_ablation.png")
    be.close()
    print("[exp6] done")


if __name__ == "__main__":
    main()
