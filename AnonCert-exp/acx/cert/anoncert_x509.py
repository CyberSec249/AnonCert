"""AnonCert certificate encoding (X.509 v3 structure, RFC 5280 layout).

* subjectPublicKeyInfo: id-ecPublicKey / prime256v1 carrying the ECVRF key
* subject: one attribute (private OID) whose value is the ciphertext C_k
* escrow extension (private OID): SEQUENCE { issuerIndex, SEQUENCE OF h_j,
  attestation }
* signatureAlgorithm: private OID for FROST(P-256, SHA-256); signatureValue
  is the 65-byte FROST signature.

The private OIDs below use the example arc 1.3.6.1.4.1.99999; replace them
with your organisation's arc before publication if needed.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
from dataclasses import dataclass

from . import der

OID_FROST_P256 = "1.3.6.1.4.1.99999.1.1"
OID_ENC_SUBJECT = "1.3.6.1.4.1.99999.2.1"
OID_ESCROW_EXT = "1.3.6.1.4.1.99999.2.2"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_PRIME256V1 = "1.2.840.10045.3.1.7"
OID_CN = "2.5.4.3"


def _gt(ts: dt.datetime) -> str:
    return ts.strftime("%Y%m%d%H%M%SZ")


@dataclass
class AnonCertificate:
    serial: int
    not_before: int  # unix seconds
    not_after: int
    ciphertext: bytes  # C_k
    vrf_pk: bytes  # compressed point (33 bytes)
    issuer_index: int
    commitments: list  # [h_1..h_N]
    attestation: bytes  # sigma^att
    signature: bytes = b""  # FROST signature (65 bytes)
    issuer_cn: str = "AnonCert Root"

    def tbs(self) -> bytes:
        nb = dt.datetime.fromtimestamp(self.not_before, dt.timezone.utc)
        na = dt.datetime.fromtimestamp(self.not_after, dt.timezone.utc)
        alg = der.seq(der.oid(OID_FROST_P256))
        issuer = der.seq(der.set_(der.seq(der.oid(OID_CN), der.utf8(self.issuer_cn))))
        subject = der.seq(der.set_(der.seq(der.oid(OID_ENC_SUBJECT), der.octets(self.ciphertext))))
        spki = der.seq(der.seq(der.oid(OID_EC_PUBLIC_KEY), der.oid(OID_PRIME256V1)),
                       der.bitstring(self.vrf_pk))
        escrow = der.seq(der.integer(self.issuer_index),
                         der.seq(*[der.octets(h) for h in self.commitments]),
                         der.octets(self.attestation))
        exts = der.explicit(3, der.seq(der.seq(der.oid(OID_ESCROW_EXT), der.octets(escrow))))
        return der.seq(der.explicit(0, der.integer(2)), der.integer(self.serial), alg, issuer,
                       der.seq(der.gentime(_gt(nb)), der.gentime(_gt(na))), subject, spki, exts)

    def to_der(self) -> bytes:
        return der.seq(self.tbs(), der.seq(der.oid(OID_FROST_P256)), der.bitstring(self.signature))

    @staticmethod
    def from_der(data: bytes) -> "AnonCertificate":
        _, cert_v, _, _ = der.parse(data)
        parts = der.children(cert_v)
        tbs_v = parts[0][1]
        sig = parts[2][1][1:]
        f = der.children(tbs_v)
        serial = der.to_int(f[1][1])
        validity = der.children(f[4][1])
        nb = int(dt.datetime.strptime(validity[0][1].decode(), "%Y%m%d%H%M%SZ")
                 .replace(tzinfo=dt.timezone.utc).timestamp())
        na = int(dt.datetime.strptime(validity[1][1].decode(), "%Y%m%d%H%M%SZ")
                 .replace(tzinfo=dt.timezone.utc).timestamp())
        subj_attr = der.children(der.children(der.children(f[5][1])[0][1])[0][1])
        ciphertext = subj_attr[1][1]
        spki = der.children(f[6][1])
        vrf_pk = spki[1][1][1:]
        ext_seq = der.children(der.children(f[7][1])[0][1])
        ext = der.children(ext_seq[0][1])
        escrow = der.children(der.parse(ext[1][1])[1])
        issuer_index = der.to_int(escrow[0][1])
        commitments = [c[1] for c in der.children(escrow[1][1])]
        attestation = escrow[2][1]
        return AnonCertificate(serial, nb, na, ciphertext, vrf_pk, issuer_index,
                               commitments, attestation, sig)


def new_serial() -> int:
    return int.from_bytes(os.urandom(16), "big") >> 1


def cid_digest(cert_der: bytes) -> bytes:
    """32-byte sha2-256 digest used on-chain as cert_addr (CIDv1, raw codec)."""
    return hashlib.sha256(cert_der).digest()


def cid_string(cert_der: bytes) -> str:
    import base64

    raw = b"\x01\x55\x12\x20" + cid_digest(cert_der)
    return "b" + base64.b32encode(raw).decode().lower().rstrip("=")
