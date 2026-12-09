"""Run all experiments in order and keep a log per experiment.

    python experiments/run_all.py                                   # full scale on FISCO BCOS
    python experiments/run_all.py --config config/experiment.mock.yaml   # quick smoke test, no chain
    python experiments/run_all.py --only 3 7                        # a subset
"""
import argparse
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
EXPS = {
    1: ("exp1_accuracy.py", "revocation-check accuracy (FPR)"),
    2: ("exp2_overhead.py", "revocation-structure overhead (gas / storage)"),
    3: ("exp3_latency.py", "certificate status-check latency"),
    4: ("exp4_tracing.py", "operation traceability"),
    5: ("exp5_privacy.py", "verifier privacy"),
    6: ("exp6_ablation.py", "anonymity overhead + ablation"),
    7: ("exp7_throughput.py", "system throughput"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(ROOT, "config", "experiment.yaml"))
    ap.add_argument("--only", nargs="*", type=int, default=sorted(EXPS))
    a = ap.parse_args()
    logdir = os.path.join(ROOT, "logs", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(logdir, exist_ok=True)
    summary = []
    for n in a.only:
        script, title = EXPS[n]
        print(f"\n===== exp{n}: {title} =====", flush=True)
        t0 = time.time()
        with open(os.path.join(logdir, script.replace(".py", ".log")), "w") as log:
            p = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, script), "--config", a.config],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
            for line in p.stdout:
                sys.stdout.write(line)
                log.write(line)
            rc = p.wait()
        summary.append((n, title, rc, time.time() - t0))
    print("\n===== summary =====")
    for n, title, rc, sec in summary:
        print(f"exp{n} {'ok    ' if rc == 0 else 'FAILED'} {sec / 60:6.1f} min  {title}")
    print(f"logs: {os.path.relpath(logdir, ROOT)}")
    sys.exit(0 if all(rc == 0 for *_, rc, _ in summary) else 1)


if __name__ == "__main__":
    main()
