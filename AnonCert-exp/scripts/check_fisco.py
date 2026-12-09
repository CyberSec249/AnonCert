"""Check that the FISCO BCOS chain, the Python SDK, the accounts and the contracts work.

    python scripts/check_fisco.py [--config config/experiment.yaml]

Run this once before the experiments. It
  1. connects with every account and prints its address and the block number;
  2. deploys the three contracts and checks msg.sender-based access control
     (a non-CA account must not be able to write a DPCEOper record);
  3. checks that the on-chain BCCBF hash positions (keccak256 in Solidity) equal
     the off-chain ones (acx/filters/positions.py) - required by every experiment;
  4. runs the full end-to-end tests of tests/test_e2e_mock.py on the real chain.
"""
import argparse
import importlib.util
import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "experiments"))

from common import load_config  # noqa: E402

from acx.chain.fisco import make_backend  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402

OK, FAIL = "\033[32mPASS\033[0m", "\033[31mFAIL\033[0m"
results = []


def check(name, fn):
    t0 = time.perf_counter()
    try:
        info = fn()
        results.append((name, True))
        print(f"[{OK}] {name} ({time.perf_counter() - t0:.1f}s) {info or ''}")
    except Exception as e:  # noqa: BLE001
        results.append((name, False))
        print(f"[{FAIL}] {name}: {e!r}")
        traceback.print_exc()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(ROOT, "config", "experiment.yaml"))
    cfg = load_config(ap.parse_args().config)
    cfg["backend"] = "fisco"
    be = make_backend(cfg)
    try:
        check("connect + block number", lambda: f"block={be.block_number()}, chain_time={be.chain_time()} ms")
        check("account addresses", lambda: ", ".join(f"{r}={be.address_of(r)[:10]}" for r in be.roles()[:4]) + ", ...")

        state = {}

        def deploy():
            bf = dict(mu=1024, W=32, w=4, kappa=8)
            cas = [be.address_of(f"ca{i}") for i in range(1, 5)]
            c = be.deploy("AnonCertRegistry", [cas, 2, bf["mu"], bf["W"], bf["w"], bf["kappa"]])
            state.update(c=c, bf=bf)
            return f"AnonCertRegistry at {c.address}"

        check("deploy AnonCertRegistry", deploy)

        def access_control():
            c = state["c"]
            na = (int(time.time()) + 86400) * be.time_unit_per_second()
            cid = os.urandom(32)
            bad = c.tx("admin", "issue", cid, na)
            assert not bad.ok, "a non-CA account could issue"
            good = c.tx("ca1", "issue", cid, na)
            assert good.ok, f"CA issue failed: {good.raw}"
            state["cid"] = cid
            return f"issue gas={good.gas_used}, calldata={good.calldata_bytes} B, latency={good.latency_ms:.0f} ms"

        check("msg.sender access control", access_control)

        def bccbf_positions():
            c, bf, cid = state["c"], state["bf"], state["cid"]
            pre = be.call(c, "latestOper", [cid])
            r = c.tx("ca2", "revoke", cid, pre)
            assert r.ok, r.raw
            assert be.call(c, "query", [cid]), "revoked CID not found in the on-chain BCCBF"
            slots = []
            total = (bf["mu"] * bf["W"] + 255) // 256
            for s in range(0, total, 64):
                slots.extend(int(x) for x in be.call(c, "getSlots", [s, 64]))
            off = BCCBF(bf["mu"], bf["W"], bf["w"], bf["kappa"])
            off.insert(cid)
            assert off.to_slots() == slots, "on-chain BCCBF differs from the off-chain BCCBF"
            return f"revoke gas={r.gas_used}"

        check("BCCBF on-chain == off-chain", bccbf_positions)

        # load by path: python-sdk also has a top-level "tests" package on sys.path
        spec = importlib.util.spec_from_file_location("acx_e2e", os.path.join(ROOT, "tests", "test_e2e_mock.py"))
        t = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(t)

        for name in ("test_anoncert_lifecycle", "test_variants", "test_certchain", "test_process"):
            check(f"e2e {name}", lambda name=name: getattr(t, name)(be))
    finally:
        be.close()
    bad = [n for n, ok in results if not ok]
    print("\nall checks passed - you can run the experiments" if not bad else f"\n{len(bad)} check(s) failed: {bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
