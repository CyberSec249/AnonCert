"""End-to-end protocol tests.

Run on the mock backend with ``python3 tests/test_e2e_mock.py``; the same
functions are reused by ``scripts/check_fisco.py`` with a FISCO BCOS backend.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402

from acx.anoncert.system import AnonCertSystem, Subject, Verifier  # noqa: E402
from acx.baselines.certchain import CertChainSystem  # noqa: E402
from acx.baselines.process import ProcessSystem  # noqa: E402
from acx.cert.anoncert_x509 import AnonCertificate  # noqa: E402
from acx.chain.mock import MockBackend  # noqa: E402
from acx.filters.bccbf import BCCBF  # noqa: E402
from acx.filters.positions import positions  # noqa: E402

BF = dict(mu=4096, W=32, w=4, kappa=8)


def test_anoncert_lifecycle(be=None):
    be = be or MockBackend(n_cas=7)
    sysA = AnonCertSystem(be, N=7, t=3, bccbf=BF, escrow_cache="/tmp/acx_params")
    alice = Subject(b"name=Alice;id=110101199001011234;org=XDU")
    iss = sysA.issue(alice, ca_index=2)
    parsed = AnonCertificate.from_der(iss.der)
    assert parsed.commitments == iss.cert.commitments and parsed.ciphertext == iss.cert.ciphertext
    v = Verifier(sysA, full=True)
    v.sync()
    ok, why, _ = v.verify(iss)
    assert ok, why
    # wrong CID presented with a valid certificate -> rejected
    ok, why, _ = v.verify(iss, presented_cid=b"\x00" * 32)
    assert not ok and why == "CID mismatch"
    # tracing recovers the identity
    si, _ = sysA.trace(iss)
    assert si == alice.si
    # subject-initiated revocation
    sysA.revoke_by_subject(iss, ca_index=3)
    v.sync()
    ok, why, _ = v.verify(iss)
    assert not ok and why == "revoked", why
    # replayed revocation with stale pre_oper is rejected
    r = sysA.contract.tx("ca1", "revoke", iss.cid, 1)
    assert not r.ok
    # rollback with t approvals -> valid again, removed from BCCBF
    sysA.rollback(iss)
    v.sync()
    ok, why, _ = v.verify(iss)
    assert ok, why
    assert not be.call(sysA.contract, "inFilter", [iss.cid])
    oid = be.call(sysA.contract, "latestOper", [iss.cid])
    rec = be.call(sysA.contract, "getOper", [oid])
    assert rec[0] == 3 and rec[4] == oid  # rollback points latest_valid_oper to itself
    # update: old invalid, new valid, unlinkable record
    new, _ = sysA.update(iss, ca_index=1)
    v.sync()
    assert v.verify(new)[0]
    assert not v.verify(iss)[0]
    # snapshot equals an off-chain BCCBF built from the same revoked set
    off = BCCBF(BF["mu"], BF["W"], BF["w"], BF["kappa"])
    off.insert(iss.cid)
    assert off.to_slots() == v.snapshot.slots
    print("anoncert lifecycle ok; issue phases:", {k: round(x, 2) for k, x in new.timer.phases.items()})


def test_variants(be=None):
    be = be or MockBackend(n_cas=4)
    for var in ("no_escrow", "single_ca"):
        s = AnonCertSystem(be, N=4, t=2, bccbf=BF, escrow_cache="/tmp/acx_params", variant=var)
        iss = s.issue(Subject(b"bob"))
        v = Verifier(s)
        v.sync()
        assert v.verify(iss)[0], var


def test_certchain(be=None):
    be = be or MockBackend(n_cas=2)
    cc = CertChainSystem(be, 2, m1=8192, m2=2048, k=4)
    a = cc.register("a.example.com")
    b = cc.register("b.example.com")
    assert cc.validate(a)[0]
    cc.revoke(a)
    ok, why, _ = cc.validate(a)
    assert not ok and why == "revoked"
    b2 = cc.update(b)
    assert cc.validate(b2)[0]
    assert cc.trace_history(b2) == 2


def test_process(be=None):
    be = be or MockBackend(n_cas=1)
    ps = ProcessSystem(be, 1, n_total=1000, n_revoked_capacity=200, base_port=18700)
    try:
        certs = [ps.issue(f"d{i}.example.com") for i in range(5)]
        ps.revoke_batch(certs[:2])
        assert not ps.status_check(certs[0], length=64, num=2)[0]
        assert ps.status_check(certs[3], length=64, num=3)[0]
    finally:
        ps.close()


def test_bccbf_bulk_matches_incremental():
    rng = np.random.default_rng(1)
    xs = [rng.bytes(32) for _ in range(300)]
    a = BCCBF(1024, 32, 4, 8)
    b = BCCBF(1024, 32, 4, 8)
    for x in xs:
        a.insert(x)
    b.bulk_insert_positions(np.array([positions(x, 8, 1024) for x in xs]))
    assert (a.counters == b.counters).all()
    for x in xs[:100]:
        assert a.delete(x)
    for x in xs[100:]:
        assert a.query(x)  # no false negatives after deletions


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
