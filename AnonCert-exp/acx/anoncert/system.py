"""AnonCert protocol (Section 4 of the paper) on top of a chain backend.

Variants (for the anonymity-overhead ablation):
  * "full"       : CRT identity escrow + FROST threshold signing (AnonCert)
  * "no_escrow"  : FROST threshold signing, no escrow / encrypted subject info
  * "single_ca"  : one CA signs with ECDSA P-256, no escrow (conventional issuance)
All variants record DPCEOper entries on-chain and use VRF proofs of possession.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from ..cert.anoncert_x509 import AnonCertificate, cid_digest, new_serial
from ..crypto import crt, ec, ecvrf, frost
from ..crypto.hashes import sha256
from ..crypto.symm import EcdsaKey, aead_decrypt, aead_encrypt, ecdsa_verify, hkdf, pad, unpad
from ..filters.bccbf import BCCBFSnapshot
from ..util.timer import OffchainStore, PhaseTimer

VARIANTS = ("full", "no_escrow", "single_ca")


@dataclass
class CA:
    index: int
    role: str
    frost_share: int
    frost_pub: tuple
    ecdsa: EcdsaKey
    shares: dict = field(default_factory=dict)  # eid -> y_{j,k}
    nonces: dict = field(default_factory=dict)


@dataclass
class Subject:
    si: bytes
    vrf_sk: int = 0
    vrf_pk: tuple = None

    def new_key(self):
        self.vrf_sk, self.vrf_pk = ecvrf.keygen()


@dataclass
class Issued:
    cert: AnonCertificate
    der: bytes
    cid: bytes
    subject: Subject
    timer: PhaseTimer


def _enc_ext(*parts: bytes) -> bytes:
    """Unambiguous (length-prefixed) encoding of VRF inputs and signed messages."""
    return b"".join(len(p).to_bytes(2, "big") + p for p in parts)


class AnonCertSystem:
    def __init__(self, backend, N: int, t: int, bccbf: dict, escrow_cache: str = "results/params",
                 L_si: int = 256, validity_days: int = 365, variant: str = "full", use_dkg: bool = True):
        if N < 3 * t - 2:
            raise ValueError("threat model requires N >= 3t - 2")
        self.backend, self.N, self.t, self.variant = backend, N, t, variant
        self.L_si, self.validity_days = L_si, validity_days
        self.store = OffchainStore()
        self.escrow = crt.load_or_generate(N, t, escrow_cache)
        if use_dkg:
            self.group_pk, shares, pubs = frost.run_dkg(N, t)
        else:
            self.group_pk, shares, pubs = frost.trusted_dealer_keygen(N, t)
        self.cas = {j: CA(j, f"ca{j}", shares[j], pubs[j], EcdsaKey()) for j in range(1, N + 1)}
        self.ca_ecdsa_pk = {j: c.ecdsa.pk for j, c in self.cas.items()}
        self.root_ecdsa = self.cas[1].ecdsa  # signer for the single_ca variant
        self.bccbf = bccbf
        cas_addr = [backend.address_of(f"ca{j}") for j in range(1, N + 1)]
        self.contract = backend.deploy("AnonCertRegistry",
                                       [cas_addr, t, bccbf["mu"], bccbf["W"], bccbf["w"], bccbf["kappa"]])
        self.unit = backend.time_unit_per_second()

    # ------------------------------------------------------------------ helpers
    def _validity(self):
        now = int(time.time())
        return now - 60, now + self.validity_days * 86400

    def _chain_not_after(self, not_after_s: int) -> int:
        return not_after_s * self.unit

    def latest_oper(self, cid: bytes) -> int:
        return int(self.backend.call(self.contract, "latestOper", [cid]))

    # ------------------------------------------------------------------ issuance
    def issue(self, subject: Subject, ca_index: int = 1, record_onchain: bool = True) -> Issued:
        T = PhaseTimer()
        ca = self.cas[ca_index]
        v = self.variant
        if subject.vrf_pk is None:
            subject.new_key()
        pk_enc = ec.encode(subject.vrf_pk)

        # 4.4.1 request and proof of possession
        with T.phase("pop_prove"):
            eta = os.urandom(16)
            alpha = _enc_ext(b"pop", eta, ca.role.encode())
            pi_pop = ecvrf.prove(subject.vrf_sk, alpha, subject.vrf_pk)
        with T.phase("pop_verify"):
            if ecvrf.verify(subject.vrf_pk, alpha, pi_pop) is None:
                raise RuntimeError("invalid proof of possession")

        commitments, attestation, acks = [], b"", []
        ciphertext = b""
        if v == "full":
            P = self.escrow
            # 4.4.2 escrow seed, escrow integer, masking (subject side)
            with T.phase("escrow_gen"):
                omega = int.from_bytes(os.urandom(48), "big") % P.m0
                y = crt.escrow_integer(P, omega)
                K = hkdf(omega.to_bytes((P.l0 + 7) // 8, "big"), b"mask" + pk_enc)
                ciphertext = aead_encrypt(K, pad(subject.si, self.L_si), pk_enc)
                eid = sha256(b"eid", pk_enc, ciphertext)
            # 4.4.3 (1) escrow verification (CA side)
            with T.phase("escrow_verify"):
                if not (0 <= y < P.Mt):
                    raise RuntimeError("escrow integer out of range")
                w = y % P.m0
                K2 = hkdf(w.to_bytes((P.l0 + 7) // 8, "big"), b"mask" + pk_enc)
                if aead_decrypt(K2, ciphertext, pk_enc) != pad(subject.si, self.L_si):
                    raise RuntimeError("escrow verification failed")
            # (2) share generation and attestation
            with T.phase("share_gen_attest"):
                ys = crt.shares(P, y)
                commitments = [sha256(b"share", eid, crt.share_bytes(P, ys[j])) for j in range(1, self.N + 1)]
                attestation = ca.ecdsa.sign(_enc_ext(b"att", eid, *commitments))
                ca.shares[eid] = ys[ca_index]
            # (3) share distribution and acknowledgements (each CA j verifies and acks)
            with T.phase("share_distribution_ack"):
                acks = []
                for j, other in self.cas.items():
                    if j == ca_index:
                        acks.append((j, other.ecdsa.sign(_enc_ext(b"ack", eid, commitments[j - 1]))))
                        continue
                    if not ecdsa_verify(ca.ecdsa.pk, _enc_ext(b"att", eid, *commitments), attestation):
                        continue
                    if sha256(b"share", eid, crt.share_bytes(P, ys[j])) != commitments[j - 1]:
                        continue
                    other.shares[eid] = ys[j]
                    acks.append((j, other.ecdsa.sign(_enc_ext(b"ack", eid, commitments[j - 1]))))
                if len(acks) < 2 * self.t - 1:
                    raise RuntimeError("not enough acknowledgements")
            del y, omega, K, K2  # erased by the issuing CA

        # 4.4.3 (4) certificate generation
        with T.phase("cert_build"):
            nb, na = self._validity()
            cert = AnonCertificate(new_serial(), nb, na, ciphertext, pk_enc, ca_index if v == "full" else 0,
                                   commitments, attestation)
            tbs = cert.tbs()

        # (5) signing
        if v == "single_ca":
            with T.phase("sign"):
                cert.signature = self.root_ecdsa.sign(tbs)
        else:
            signers = [ca_index] + [j for j in self.cas if j != ca_index][: self.t - 1]
            with T.phase("frost_commit"):
                nonces, clist = {}, []
                for j in signers:
                    n, c = frost.commit(self.cas[j].frost_share, j)
                    nonces[j] = n
                    clist.append(c)
            with T.phase("frost_sign_shares"):
                sig_shares = {}
                for j in signers:
                    if v == "full":
                        # checks (i)-(iii) by each signer
                        if not ecdsa_verify(self.ca_ecdsa_pk[ca_index],
                                            _enc_ext(b"att", sha256(b"eid", pk_enc, ciphertext), *commitments),
                                            attestation):
                            raise RuntimeError("bad attestation")
                        valid = 0
                        for (aj, asig) in acks[: 2 * self.t - 1]:
                            if ecdsa_verify(self.ca_ecdsa_pk[aj], _enc_ext(b"ack", sha256(b"eid", pk_enc, ciphertext),
                                                                           commitments[aj - 1]), asig):
                                valid += 1
                        if valid < 2 * self.t - 1:
                            raise RuntimeError("bad acknowledgements")
                    sig_shares[j] = frost.sign_share(j, self.cas[j].frost_share, self.group_pk, nonces[j], tbs,
                                                     clist)
            with T.phase("frost_aggregate"):
                for j in signers:
                    if not frost.verify_share(j, self.cas[j].frost_pub, sig_shares[j], clist, self.group_pk, tbs):
                        raise RuntimeError(f"bad signature share from {j}")
                cert.signature = frost.aggregate(clist, tbs, self.group_pk, sig_shares)
                if not frost.verify(self.group_pk, tbs, cert.signature):
                    raise RuntimeError("aggregate signature invalid")

        # 4.4.4 off-chain storage and on-chain persistence
        with T.phase("offchain_store"):
            der = cert.to_der()
            cid = cid_digest(der)
            self.store.put(cid, der)
        if record_onchain:
            r = self.contract.tx(ca.role, "issue", cid, self._chain_not_after(na))
            if not r.ok:
                raise RuntimeError(f"issue tx failed: {r.output}")
            T.add("onchain_record", r.latency_ms)
            T.gas = r.gas_used
        return Issued(cert, der, cid, subject, T)

    # ------------------------------------------------------------------ tracing
    def trace(self, issued: Issued, approvers=None):
        T = PhaseTimer()
        P = self.escrow
        cert = issued.cert
        req = os.urandom(32)
        approvers = approvers or list(self.cas)[: self.t]
        for j in approvers:
            r = self.contract.tx(f"ca{j}", "approveTracing", issued.cid, req)
            T.add("onchain_approvals", r.latency_ms)
        with T.phase("share_release_validate"):
            eid = sha256(b"eid", cert.vrf_pk, cert.ciphertext)
            released = {}
            for j in approvers:
                y_j = self.cas[j].shares.get(eid)
                if y_j is not None and sha256(b"share", eid, crt.share_bytes(P, y_j)) == cert.commitments[j - 1]:
                    released[j] = y_j
            if len(released) < self.t:
                raise RuntimeError("not enough valid shares")
        with T.phase("crt_reconstruct"):
            y = crt.reconstruct(P, released)
        with T.phase("decrypt"):
            omega = y % P.m0
            K = hkdf(omega.to_bytes((P.l0 + 7) // 8, "big"), b"mask" + cert.vrf_pk)
            si = unpad(aead_decrypt(K, cert.ciphertext, cert.vrf_pk))
        return si, T

    # ------------------------------------------------------------------ revocation / update / rollback
    def revoke_by_subject(self, issued: Issued, ca_index: int = 1):
        T = PhaseTimer()
        ca = self.cas[ca_index]
        with T.phase("rev_prove"):
            eta = os.urandom(16)
            alpha = _enc_ext(b"rev", eta, ca.role.encode(), issued.cid)
            pi = ecvrf.prove(issued.subject.vrf_sk, alpha, issued.subject.vrf_pk)
        with T.phase("rev_verify"):
            if ecvrf.verify(ec.decode(issued.cert.vrf_pk), alpha, pi) is None:
                raise RuntimeError("invalid revocation proof")
        pre = self.backend.call(self.contract, "latestOper", [issued.cid])
        r = self.contract.tx(ca.role, "revoke", issued.cid, pre)
        if not r.ok:
            raise RuntimeError(f"revoke failed: {r.output}")
        T.add("onchain_record", r.latency_ms)
        T.gas = r.gas_used
        return T

    def revoke_by_ca(self, issued: Issued, ca_index: int = 1):
        pre = self.backend.call(self.contract, "latestOper", [issued.cid])
        return self.contract.tx(f"ca{ca_index}", "revoke", issued.cid, pre)

    def update(self, issued: Issued, ca_index: int = 1):
        T = PhaseTimer()
        ca = self.cas[ca_index]
        old_sk, old_pk = issued.subject.vrf_sk, issued.subject.vrf_pk
        new_sk, new_pk = ecvrf.keygen()
        with T.phase("upd_prove_verify"):
            eta = os.urandom(16)
            alpha = _enc_ext(b"upd", eta, ca.role.encode(), issued.cid, ec.encode(new_pk))
            pi = ecvrf.prove(old_sk, alpha, old_pk)
            if ecvrf.verify(old_pk, alpha, pi) is None:
                raise RuntimeError("invalid update proof")
        pre = self.backend.call(self.contract, "latestOper", [issued.cid])
        r = self.contract.tx(ca.role, "update", issued.cid, pre)
        if not r.ok:
            raise RuntimeError(f"update failed: {r.output}")
        T.add("onchain_update_record", r.latency_ms)
        subj = Subject(issued.subject.si, new_sk, new_pk)
        new = self.issue(subj, ca_index)
        for k, v in new.timer.phases.items():
            T.add("reissue_" + k, v)
        return new, T

    def rollback(self, issued: Issued, approvers=None):
        T = PhaseTimer()
        revoked = self.backend.call(self.contract, "latestOper", [issued.cid])
        approvers = approvers or list(self.cas)[: self.t]
        gas = 0
        for j in approvers:
            r = self.contract.tx(f"ca{j}", "approveRollback", issued.cid, revoked)
            if not r.ok:
                raise RuntimeError(f"rollback approval failed: {r.output}")
            T.add("onchain_approvals", r.latency_ms)
            gas += r.gas_used
        T.gas = gas
        return T


# ============================================================================
# Verifier (full or lightweight) with a local snapshot
# ============================================================================
class Verifier:
    def __init__(self, system: AnonCertSystem, full: bool = False, chunk: int = 512):
        self.sys, self.full, self.chunk = system, full, chunk
        self.snapshot = None
        self.records = {}  # oper_id -> (type, state, cid, latestValid, pre)
        self.latest = {}  # cid -> latest oper id
        self.synced_opers = 0
        self.sync_bytes = 0

    def sync(self):
        """Download the BCCBF snapshot and all new DPCEOper records."""
        b, c = self.sys.backend, self.sys.contract
        bf = self.sys.bccbf
        total = (bf["mu"] * bf["W"] + 255) // 256
        slots = []
        for start in range(0, total, self.chunk):
            part = b.call(c, "getSlots", [start, self.chunk])
            slots.extend(int(x) for x in part)
        self.snapshot = BCCBFSnapshot(slots, bf["mu"], bf["W"], bf["w"], bf["kappa"])
        self.sync_bytes = 32 * len(slots)
        count = int(b.call(c, "operCount", []))
        start = self.synced_opers + 1
        while start <= count:
            n = min(self.chunk, count - start + 1)
            types, states, cids, lv, pre = b.call(c, "getOpers", [start, n])
            for i in range(n):
                oid = start + i
                cid = bytes(cids[i])
                self.records[oid] = (int(types[i]), int(states[i]), cid, int(lv[i]), int(pre[i]))
                self.latest[cid] = oid
            start += n
        self.synced_opers = count
        self.sync_bytes += 32 * 5 * count
        return self.sync_bytes

    def history_ok(self, cid: bytes) -> bool:
        oid = self.latest.get(cid)
        if not oid:
            return False
        while True:
            t, _s, c, _lv, pre = self.records[oid]
            if c != cid:
                return False
            if pre == 0:
                return t == 0  # history begins with issuance
            if pre >= oid:
                return False
            oid = pre

    def verify(self, issued: Issued, timer: PhaseTimer = None, presented_cid: bytes = None):
        """Return (accepted, reason, timer)."""
        T = timer or PhaseTimer()
        der = issued.der
        cid = presented_cid if presented_cid is not None else issued.cid
        with T.phase("cid_recompute"):
            if cid_digest(der) != cid:
                return False, "CID mismatch", T
            cert = AnonCertificate.from_der(der)
        with T.phase("vrf_challenge_response"):
            eta = os.urandom(16)
            tau = sha256(b"transcript", eta)
            alpha = _enc_ext(b"verify", eta, cid, tau)
            pi = ecvrf.prove(issued.subject.vrf_sk, alpha, issued.subject.vrf_pk)  # subject side
            if ecvrf.verify(ec.decode(cert.vrf_pk), alpha, pi) is None:
                return False, "bad proof of possession", T
        with T.phase("validity_period"):
            now = int(time.time())
            if not (cert.not_before <= now <= cert.not_after):
                return False, "expired", T
        with T.phase("signature"):
            tbs = cert.tbs()
            if self.sys.variant == "single_ca":
                ok = ecdsa_verify(self.sys.root_ecdsa.pk, tbs, cert.signature)
            else:
                ok = frost.verify(self.sys.group_pk, tbs, cert.signature)
            if not ok:
                return False, "bad signature", T
        if self.full:
            with T.phase("history_check"):
                if not self.history_ok(cid):
                    return False, "incomplete operation history", T
        with T.phase("revocation_check"):
            if self.is_revoked(cid):
                return False, "revoked", T
        return True, "valid", T

    def is_revoked(self, cid: bytes) -> bool:
        """Local revocation check: BCCBF snapshot; a positive is resolved with the
        locally synced DPCEOper record (no certificate-specific query is sent)."""
        if not self.snapshot.query(cid):
            return False
        oid = self.latest.get(cid)
        return bool(oid and self.records[oid][1] == 0)
