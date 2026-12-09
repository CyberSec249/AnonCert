"""P-256 group arithmetic used by FROST and ECVRF.

Points are affine tuples ``(x, y)``; ``None`` is the point at infinity.
If the C-backed ``fastecdsa`` package is installed (recommended on the VM),
scalar multiplication uses it; otherwise a pure-Python Jacobian
implementation is used (correct but roughly 10-50x slower).
"""
from __future__ import annotations

import os

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)

SCALAR_LEN = 32
POINT_LEN = 33  # compressed SEC1

_BACKEND = "python"
if os.environ.get("ACX_PURE_PYTHON_EC") != "1":
    try:  # pragma: no cover - depends on the VM environment
        from fastecdsa.curve import P256 as _FP256
        from fastecdsa.point import Point as _FPoint

        _BACKEND = "fastecdsa"
    except Exception:  # noqa: BLE001
        _BACKEND = "python"


def backend() -> str:
    return _BACKEND


# ----------------------------------------------------------------------------
# Pure-Python Jacobian arithmetic
# ----------------------------------------------------------------------------
def _inv(a: int, m: int = P) -> int:
    return pow(a, -1, m)


def _jdouble(X1, Y1, Z1):
    if Y1 == 0 or Z1 == 0:
        return 0, 1, 0
    # a = -3 optimisation
    delta = Z1 * Z1 % P
    gamma = Y1 * Y1 % P
    beta = X1 * gamma % P
    alpha = 3 * (X1 - delta) * (X1 + delta) % P
    X3 = (alpha * alpha - 8 * beta) % P
    Z3 = ((Y1 + Z1) ** 2 - gamma - delta) % P
    Y3 = (alpha * (4 * beta - X3) - 8 * gamma * gamma) % P
    return X3, Y3, Z3


def _jadd(X1, Y1, Z1, X2, Y2, Z2):
    if Z1 == 0:
        return X2, Y2, Z2
    if Z2 == 0:
        return X1, Y1, Z1
    Z1Z1 = Z1 * Z1 % P
    Z2Z2 = Z2 * Z2 % P
    U1 = X1 * Z2Z2 % P
    U2 = X2 * Z1Z1 % P
    S1 = Y1 * Z2 * Z2Z2 % P
    S2 = Y2 * Z1 * Z1Z1 % P
    if U1 == U2:
        if S1 != S2:
            return 0, 1, 0
        return _jdouble(X1, Y1, Z1)
    H = (U2 - U1) % P
    I = (2 * H) ** 2 % P
    J = H * I % P
    r = 2 * (S2 - S1) % P
    V = U1 * I % P
    X3 = (r * r - J - 2 * V) % P
    Y3 = (r * (V - X3) - 2 * S1 * J) % P
    Z3 = ((Z1 + Z2) ** 2 - Z1Z1 - Z2Z2) * H % P
    return X3, Y3, Z3


def _to_affine(X, Y, Z):
    if Z == 0:
        return None
    zi = _inv(Z)
    zi2 = zi * zi % P
    return X * zi2 % P, Y * zi2 * zi % P


def _py_mul(k: int, pt):
    k %= N
    if k == 0 or pt is None:
        return None
    X, Y, Z = 0, 1, 0
    px, py = pt
    for bit in bin(k)[2:]:
        X, Y, Z = _jdouble(X, Y, Z)
        if bit == "1":
            X, Y, Z = _jadd(X, Y, Z, px, py, 1)
    return _to_affine(X, Y, Z)


# Fixed-base comb table for G (4-bit windows) to speed up k*G in pure Python.
_GTABLE = None


def _gtable():
    global _GTABLE
    if _GTABLE is None:
        table = []
        base = (GX, GY, 1)
        for _ in range(64):  # 64 windows of 4 bits
            row = [(0, 1, 0)]
            acc = (0, 1, 0)
            for _j in range(15):
                acc = _jadd(*acc, *base)
                row.append(acc)
            row = [_to_affine(*r) for r in row]
            table.append(row)
            for _d in range(4):
                base = _jdouble(*base)
        _GTABLE = table
    return _GTABLE


def _py_mul_base(k: int):
    k %= N
    if k == 0:
        return None
    table = _gtable()
    X, Y, Z = 0, 1, 0
    for i in range(64):
        nib = (k >> (4 * i)) & 0xF
        if nib:
            ax, ay = table[i][nib]
            X, Y, Z = _jadd(X, Y, Z, ax, ay, 1)
    return _to_affine(X, Y, Z)


# ----------------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------------
def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if _BACKEND == "fastecdsa":
        r = _FPoint(p1[0], p1[1], curve=_FP256) + _FPoint(p2[0], p2[1], curve=_FP256)
        return (r.x, r.y)
    return _to_affine(*_jadd(p1[0], p1[1], 1, p2[0], p2[1], 1))


def neg(pt):
    if pt is None:
        return None
    return pt[0], (-pt[1]) % P


def sub(p1, p2):
    return add(p1, neg(p2))


def mul(k: int, pt):
    k %= N
    if k == 0 or pt is None:
        return None
    if _BACKEND == "fastecdsa":
        r = k * _FPoint(pt[0], pt[1], curve=_FP256)
        return (r.x, r.y)
    return _py_mul(k, pt)


def mul_base(k: int):
    k %= N
    if k == 0:
        return None
    if _BACKEND == "fastecdsa":
        r = k * _FP256.G
        return (r.x, r.y)
    return _py_mul_base(k)


def is_on_curve(pt) -> bool:
    if pt is None:
        return False
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def encode(pt) -> bytes:
    """Compressed SEC1 encoding (33 bytes)."""
    if pt is None:
        raise ValueError("cannot encode the identity")
    x, y = pt
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def decode(data: bytes):
    """Decode a compressed SEC1 point; raises ValueError if invalid."""
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("bad point encoding")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise ValueError("x out of range")
    rhs = (x * x * x + A * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs:
        raise ValueError("not on curve")
    if (y & 1) != (data[0] & 1):
        y = P - y
    return (x, y)


def scalar_bytes(k: int) -> bytes:
    return (k % N).to_bytes(SCALAR_LEN, "big")


def random_scalar() -> int:
    while True:
        k = int.from_bytes(os.urandom(48), "big") % N
        if k:
            return k
