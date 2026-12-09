"""ECVRF-P256-SHA256-TAI (RFC 9381, suite_string = 0x01).

Proofs are 81 bytes: point_to_string(Gamma) || c (16 bytes) || s (32 bytes).
"""
from __future__ import annotations

import hashlib
import hmac

from . import ec

SUITE = b"\x01"
C_LEN = 16
Q_LEN = 32
PROOF_LEN = 33 + C_LEN + Q_LEN


def _hash(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def keygen(sk: int | None = None):
    x = ec.random_scalar() if sk is None else sk
    return x, ec.mul_base(x)


def encode_to_curve(pk_string: bytes, alpha: bytes):
    for ctr in range(256):
        hs = _hash(SUITE, b"\x01", pk_string, alpha, bytes([ctr]), b"\x00")
        try:
            pt = ec.decode(b"\x02" + hs)
        except ValueError:
            continue
        return pt
    raise RuntimeError("encode_to_curve failed")


def _nonce_rfc6979(x: int, h_string: bytes) -> int:
    q = ec.N
    h1 = hashlib.sha256(h_string).digest()
    x_oct = x.to_bytes(32, "big")
    h1_oct = (int.from_bytes(h1, "big") % q).to_bytes(32, "big")
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x_oct + h1_oct, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x_oct + h1_oct, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < q:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def _challenge(*points) -> int:
    s = SUITE + b"\x02" + b"".join(ec.encode(p) for p in points) + b"\x00"
    return int.from_bytes(_hash(s)[:C_LEN], "big")


def prove(sk: int, alpha: bytes, pk=None) -> bytes:
    Y = ec.mul_base(sk) if pk is None else pk
    pk_string = ec.encode(Y)
    H = encode_to_curve(pk_string, alpha)
    h_string = ec.encode(H)
    gamma = ec.mul(sk, H)
    k = _nonce_rfc6979(sk, h_string)
    U = ec.mul_base(k)
    V = ec.mul(k, H)
    c = _challenge(Y, H, gamma, U, V)
    s = (k + c * sk) % ec.N
    return ec.encode(gamma) + c.to_bytes(C_LEN, "big") + s.to_bytes(Q_LEN, "big")


def proof_to_hash(pi: bytes) -> bytes:
    gamma = ec.decode(pi[:33])
    return _hash(SUITE, b"\x03", ec.encode(gamma), b"\x00")


def verify(pk, alpha: bytes, pi: bytes):
    """Return beta (32 bytes) if valid, otherwise None."""
    if len(pi) != PROOF_LEN or pk is None or not ec.is_on_curve(pk):
        return None
    try:
        gamma = ec.decode(pi[:33])
    except ValueError:
        return None
    c = int.from_bytes(pi[33:33 + C_LEN], "big")
    s = int.from_bytes(pi[33 + C_LEN:], "big")
    if s >= ec.N:
        return None
    H = encode_to_curve(ec.encode(pk), alpha)
    U = ec.sub(ec.mul_base(s), ec.mul(c, pk))
    V = ec.sub(ec.mul(s, H), ec.mul(c, gamma))
    if U is None or V is None:
        return None
    if _challenge(pk, H, gamma, U, V) != c:
        return None
    return _hash(SUITE, b"\x03", ec.encode(gamma), b"\x00")
