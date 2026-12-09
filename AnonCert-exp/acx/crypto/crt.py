"""Asmuth-Bloom CRT secret sharing with the strengthened condition
(Kaya & Selcuk, 2007), used for AnonCert identity escrow.

m_0 is an l0-bit prime defining the seed space Z_{m0}; m_1 < ... < m_N are
l-bit primes, one per CA. Condition: M_t > m_0^2 * prod_{j=1}^{t-1} m_{N-j+1}.
"""
from __future__ import annotations

import json
import os
import random
import secrets
from dataclasses import dataclass

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p ** 0.5) + 1, 2))]


def is_probable_prime(n: int, rounds: int = 40, rng=None) -> bool:
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = rng or random.SystemRandom()
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int, rng) -> int:
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(c, rng=rng):
            return c


@dataclass
class EscrowParams:
    N: int
    t: int
    l0: int
    l: int
    m0: int
    moduli: list  # m_1..m_N (ascending)

    @property
    def Mt(self) -> int:
        out = 1
        for m in self.moduli[: self.t]:
            out *= m
        return out

    def check(self) -> bool:
        ms = [self.m0] + self.moduli
        if any(ms[i] >= ms[i + 1] for i in range(len(ms) - 1)):
            return False
        rhs = self.m0 ** 2
        for j in range(1, self.t):
            rhs *= self.moduli[self.N - j]
        return self.Mt > rhs

    def to_json(self) -> dict:
        return {"N": self.N, "t": self.t, "l0": self.l0, "l": self.l,
                "m0": hex(self.m0), "moduli": [hex(m) for m in self.moduli]}

    @staticmethod
    def from_json(d: dict) -> "EscrowParams":
        return EscrowParams(d["N"], d["t"], d["l0"], d["l"], int(d["m0"], 16),
                            [int(m, 16) for m in d["moduli"]])


def generate_params(N: int, t: int, l0: int = 256, l: int = 576, seed: int = 20261208) -> EscrowParams:
    if l < 2 * l0 + t:
        raise ValueError("need l >= 2*l0 + t for the sufficient bound")
    rng = random.Random(seed)
    m0 = random_prime(l0, rng)
    moduli = set()
    while len(moduli) < N:
        moduli.add(random_prime(l, rng))
    params = EscrowParams(N, t, l0, l, m0, sorted(moduli))
    assert params.check(), "strengthened Asmuth-Bloom condition violated"
    return params


def load_or_generate(N: int, t: int, cache_dir: str, **kw) -> EscrowParams:
    os.makedirs(cache_dir, exist_ok=True)
    path = os.path.join(cache_dir, f"escrow_N{N}_t{t}.json")
    if os.path.exists(path):
        with open(path) as f:
            p = EscrowParams.from_json(json.load(f))
        if p.check():
            return p
    p = generate_params(N, t, **kw)
    with open(path, "w") as f:
        json.dump(p.to_json(), f, indent=1)
    return p


def escrow_integer(params: EscrowParams, omega: int) -> int:
    upper = params.Mt // params.m0  # alpha in [0, floor(Mt/m0) - 1]
    alpha = secrets.randbelow(upper)
    y = omega + alpha * params.m0
    assert 0 <= y < params.Mt
    return y


def shares(params: EscrowParams, y: int) -> dict:
    return {j + 1: y % m for j, m in enumerate(params.moduli)}


def reconstruct(params: EscrowParams, share_map: dict) -> int:
    idx = sorted(share_map)[: params.t]
    MJ = 1
    for j in idx:
        MJ *= params.moduli[j - 1]
    y = 0
    for j in idx:
        mj = params.moduli[j - 1]
        Mj = MJ // mj
        y += share_map[j] * pow(Mj, -1, mj) * Mj
    return y % MJ


def share_bytes(params: EscrowParams, value: int) -> bytes:
    return value.to_bytes((params.l + 7) // 8, "big")
