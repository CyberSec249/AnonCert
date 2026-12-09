"""Hash helpers: SHA-256, RFC 9380 expand_message_xmd / hash_to_field, Keccak-256.

Keccak-256 (the EVM ``keccak256``) uses pycryptodome when available and falls
back to a pure-Python implementation, so filters computed off-chain match
the values computed by the smart contracts.
"""
from __future__ import annotations

import hashlib

from . import ec


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def i2osp(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def expand_message_xmd(msg: bytes, dst: bytes, len_in_bytes: int) -> bytes:
    """RFC 9380 Section 5.3.1 with SHA-256."""
    b_in_bytes, s_in_bytes = 32, 64
    ell = -(-len_in_bytes // b_in_bytes)
    if ell > 255 or len(dst) > 255:
        raise ValueError("expand_message_xmd: bad parameters")
    dst_prime = dst + i2osp(len(dst), 1)
    z_pad = b"\x00" * s_in_bytes
    l_i_b_str = i2osp(len_in_bytes, 2)
    b0 = sha256(z_pad, msg, l_i_b_str, b"\x00", dst_prime)
    b1 = sha256(b0, b"\x01", dst_prime)
    out = [b1]
    prev = b1
    for i in range(2, ell + 1):
        prev = sha256(bytes(a ^ b for a, b in zip(b0, prev)), i2osp(i, 1), dst_prime)
        out.append(prev)
    return b"".join(out)[:len_in_bytes]


def hash_to_scalar(msg: bytes, dst: bytes) -> int:
    """hash_to_field(msg, 1) over the P-256 scalar field (L = 48)."""
    uniform = expand_message_xmd(msg, dst, 48)
    return int.from_bytes(uniform, "big") % ec.N


# ----------------------------------------------------------------------------
# Keccak-256
# ----------------------------------------------------------------------------
try:  # pragma: no cover - environment dependent
    from Crypto.Hash import keccak as _pyc_keccak

    def keccak256(data: bytes) -> bytes:
        k = _pyc_keccak.new(digest_bits=256)
        k.update(data)
        return k.digest()

    KECCAK_BACKEND = "pycryptodome"
except Exception:  # noqa: BLE001
    _RC = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    _ROT = [
        [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
    ]
    _M64 = (1 << 64) - 1

    def _rol(v, n):
        n %= 64
        return ((v << n) | (v >> (64 - n))) & _M64 if n else v

    def _keccak_f(a):
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
        return a

    def keccak256(data: bytes) -> bytes:
        rate = 136
        msg = bytearray(data)
        msg.append(0x01)
        while len(msg) % rate:
            msg.append(0)
        msg[-1] |= 0x80
        a = [[0] * 5 for _ in range(5)]
        for off in range(0, len(msg), rate):
            block = msg[off:off + rate]
            for i in range(rate // 8):
                x, y = i % 5, i // 5
                a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
            a = _keccak_f(a)
        out = b""
        for i in range(4):
            x, y = i % 5, i // 5
            out += a[x][y].to_bytes(8, "little")
        return out

    KECCAK_BACKEND = "python"
