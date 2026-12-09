"""Standard X.509 certificates (ECDSA P-256) for the CertChain and PROCESS
baselines, issued with the ``cryptography`` package."""
from __future__ import annotations

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec as cec
from cryptography.x509.oid import NameOID


class StdCA:
    def __init__(self, name: str):
        self.name = name
        self.sk = cec.generate_private_key(cec.SECP256R1())
        self.pk = self.sk.public_key()
        now = dt.datetime.now(dt.timezone.utc)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
                     .public_key(self.pk).serial_number(x509.random_serial_number())
                     .not_valid_before(now - dt.timedelta(days=1))
                     .not_valid_after(now + dt.timedelta(days=3650))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .sign(self.sk, hashes.SHA256()))

    def issue(self, domain: str, subject_pk, days: int = 90) -> bytes:
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
                .issuer_name(self.cert.subject).public_key(subject_pk)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=1))
                .not_valid_after(now + dt.timedelta(days=days))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
                .sign(self.sk, hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.DER)


def load(der_bytes: bytes) -> x509.Certificate:
    return x509.load_der_x509_certificate(der_bytes)


def verify_signature(cert: x509.Certificate, ca_pk) -> bool:
    try:
        ca_pk.verify(cert.signature, cert.tbs_certificate_bytes, cec.ECDSA(hashes.SHA256()))
        return True
    except Exception:  # noqa: BLE001
        return False


def not_after(cert: x509.Certificate) -> int:
    na = getattr(cert, "not_valid_after_utc", None)
    if na is None:  # cryptography < 42
        na = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    return int(na.timestamp())
