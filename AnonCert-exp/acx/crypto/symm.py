"""HKDF-SHA256, AES-256-GCM, ECDSA P-256 and padding (via ``cryptography``)."""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec as cec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

GCM_NONCE = 12


def hkdf(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(ikm)


def aead_encrypt(key: bytes, plaintext: bytes, ad: bytes) -> bytes:
    nonce = os.urandom(GCM_NONCE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, ad)


def aead_decrypt(key: bytes, ct: bytes, ad: bytes):
    try:
        return AESGCM(key).decrypt(ct[:GCM_NONCE], ct[GCM_NONCE:], ad)
    except InvalidTag:
        return None


def pad(data: bytes, length: int) -> bytes:
    if len(data) + 1 > length:
        raise ValueError("subject information longer than L_si")
    return data + b"\x80" + b"\x00" * (length - len(data) - 1)


def unpad(data: bytes) -> bytes:
    i = data.rstrip(b"\x00")
    if not i.endswith(b"\x80"):
        raise ValueError("bad padding")
    return i[:-1]


class EcdsaKey:
    """ECDSA P-256 key used for CA attestations, acknowledgements and the
    baselines' X.509 signatures."""

    def __init__(self, sk=None):
        self.sk = sk or cec.generate_private_key(cec.SECP256R1())
        self.pk = self.sk.public_key()

    def sign(self, msg: bytes) -> bytes:
        return self.sk.sign(msg, cec.ECDSA(hashes.SHA256()))

    def pk_bytes(self) -> bytes:
        return self.pk.public_bytes(serialization.Encoding.X962,
                                    serialization.PublicFormat.CompressedPoint)

    # picklable, so keys can be handed to worker processes
    def __getstate__(self):
        return {"der": self.sk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())}

    def __setstate__(self, state):
        self.sk = serialization.load_der_private_key(state["der"], password=None)
        self.pk = self.sk.public_key()


def public_key_der(pk) -> bytes:
    return pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public_key_der(der: bytes):
    return serialization.load_der_public_key(der)


def ecdsa_verify(pk, msg: bytes, sig: bytes) -> bool:
    try:
        pk.verify(sig, msg, cec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
