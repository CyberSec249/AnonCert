"""CertChain baseline: CA operations, CertOper records and client validation.

Validation follows Algorithm 2 of CertChain: (1) verify the certificate
signature, (2) check NotAfter, (3)+(4) send VerReq{hash, height} to a node,
which runs BCHECK (operation existence + DCBF revocation check). Steps 3-4 are a
certificate-specific RPC query to a blockchain node.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec as cec

from ..cert import std_x509
from ..crypto.hashes import keccak256, sha256
from ..crypto.symm import EcdsaKey, ecdsa_verify
from ..util.timer import PhaseTimer


@dataclass
class CCIssued:
    domain: str
    der: bytes
    cert_hash: bytes
    oper_idx: int
    key: EcdsaKey
    timer: PhaseTimer


def encode_certoper(version, sig_alg, ext, subject, operator, op_type, ts, not_after, cert_hash, last_height):
    body = {
        "Version Number": version, "Signature Algorithm ID": sig_alg, "Extension Field": ext,
        "Subject Name": subject, "Operator Name": operator, "Operation Type": op_type,
        "Timestamp": ts, "NotAfter": not_after, "Current Certificate Hash": cert_hash.hex(),
        "Last Operation Height": last_height,
    }
    return json.dumps(body, separators=(",", ":")).encode()


class CertChainSystem:
    def __init__(self, backend, n_cas: int, m1: int, m2: int, k: int, width: int = 8):
        self.backend = backend
        self.cas = {j: std_x509.StdCA(f"CertChain-CA-{j}") for j in range(1, n_cas + 1)}
        cas_addr = [backend.address_of(f"ca{j}") for j in range(1, n_cas + 1)]
        self.contract = backend.deploy("CertChainRegistry", [cas_addr, m1, m2, k, width])
        self.params = dict(m1=m1, m2=m2, k=k, width=width)

    def _operate(self, fn, ca_index, domain, cert_der, op_type, extra_args=()):
        ca = self.cas[ca_index]
        cert = std_x509.load(cert_der)
        h = sha256(cert_der)
        subj_hash = keccak256(domain.encode())
        na = std_x509.not_after(cert)
        content = encode_certoper(3, "ecdsa-with-SHA256", "", domain, ca.name, op_type, int(time.time()), na, h, 0)
        sig = ca.sk.sign(content, cec.ECDSA(std_x509.hashes.SHA256()))
        certoper = content + b"|" + sig
        args = [subj_hash] + list(extra_args) + [h, na, certoper] if fn != "update" else \
            [subj_hash, extra_args[0], h, na, certoper]
        r = self.contract.tx(f"ca{ca_index}", fn, *args)
        if not r.ok:
            raise RuntimeError(f"{fn} failed: {r.output}")
        idx = int(self.backend.call(self.contract, "latestByCert", [h]))
        return h, idx, r

    def register(self, domain: str, ca_index: int = 1) -> CCIssued:
        T = PhaseTimer()
        key = EcdsaKey()
        with T.phase("ca_issue_cert"):
            der = self.cas[ca_index].issue(domain, key.pk)
        h, idx, r = self._operate("register", ca_index, domain, der, "registration")
        T.add("onchain_record", r.latency_ms)
        T.gas = r.gas_used
        return CCIssued(domain, der, h, idx, key, T)

    def revoke(self, iss: CCIssued, ca_index: int = 1):
        h, idx, r = self._operate("revoke", ca_index, iss.domain, iss.der, "revocation")
        return r

    def update(self, iss: CCIssued, ca_index: int = 1) -> CCIssued:
        T = PhaseTimer()
        key = EcdsaKey()
        with T.phase("ca_issue_cert"):
            der = self.cas[ca_index].issue(iss.domain, key.pk)
        h, idx, r = self._operate("update", ca_index, iss.domain, der, "update", (iss.cert_hash,))
        T.add("onchain_record", r.latency_ms)
        T.gas = r.gas_used
        return CCIssued(iss.domain, der, h, idx, key, T)

    # ------------------------------------------------------------------ client side
    def validate(self, iss: CCIssued, ca_index: int = 1, timer: PhaseTimer = None):
        return validate_cert(iss, self.cas[ca_index].pk, self.check_status, timer)

    def check_status(self, iss: CCIssued):
        """Certificate-specific status query (checkStatus RPC): (exists, status, path length)."""
        exists, status, path = self.backend.call(self.contract, "checkStatus", [iss.cert_hash, iss.oper_idx])
        return bool(exists), int(status), int(path)

    def trace_history(self, iss: CCIssued):
        """Follow Last Operation pointers back to registration (forward traceability)."""
        idx, hops = iss.oper_idx, 0
        while idx:
            op_type, last, _h, _ch, _data = self.backend.call(self.contract, "getOper", [idx])
            hops += 1
            idx = int(last)
        return hops


def validate_cert(iss: CCIssued, ca_pk, check_status, timer: PhaseTimer = None):
    """Client validation (Algorithm 2 of CertChain); check_status(iss) -> (exists, status, path)."""
    T = timer or PhaseTimer()
    with T.phase("ownership_proof"):
        nonce = os.urandom(16)
        sig = iss.key.sign(b"transcript" + nonce)  # server side (TLS CertificateVerify)
        if not ecdsa_verify(iss.key.pk, b"transcript" + nonce, sig):
            return False, "bad proof of possession", T
    with T.phase("signature"):
        cert = std_x509.load(iss.der)
        if not std_x509.verify_signature(cert, ca_pk):
            return False, "bad signature", T
    with T.phase("validity_period"):
        if std_x509.not_after(cert) < time.time():
            return False, "expired", T
    with T.phase("revocation_check"):  # VerReq to a bookkeeper (RPC)
        exists, status, path = check_status(iss)
        T.path = path
        if not exists:
            return False, "operation not on chain", T
        if status == 0:
            return False, "revoked", T
    return True, "valid", T
