"""Standard counting Bloom filter with byte- or integer-wide counters and
CertChain's Dual Counting Bloom Filter (DCBF, Chen et al. INFOCOM 2018).

Counters of `width` bits are packed into 256-bit slots exactly as in the
CertChain contract (width 8 -> 32 counters per slot, width 256 -> 1).
"""
from __future__ import annotations

import math

import numpy as np

from .positions import positions


class CBF:
    def __init__(self, m: int, k: int, width: int = 8):
        if 256 % width:
            raise ValueError("width must divide 256")
        self.m, self.k, self.width = m, k, width
        self.maxv = (1 << min(width, 62)) - 1
        dt = np.uint16 if width <= 16 else np.uint64
        self.counters = np.zeros(m, dtype=dt)

    @property
    def memory_bits(self) -> int:
        return self.m * self.width

    @property
    def storage_slots(self) -> int:
        return math.ceil(self.m * self.width / 256)

    @staticmethod
    def for_memory(memory_bits: int, k: int, width: int = 8) -> "CBF":
        return CBF(max(1, memory_bits // width), k, width)

    def insert(self, x: bytes):
        for p in positions(x, self.k, self.m):
            if self.counters[p] < self.maxv:
                self.counters[p] += 1

    def delete(self, x: bytes):
        for p in positions(x, self.k, self.m):
            if 0 < self.counters[p] < self.maxv:
                self.counters[p] -= 1

    def query(self, x: bytes) -> bool:
        return all(self.counters[p] > 0 for p in positions(x, self.k, self.m))

    def bulk_insert_positions(self, pos: np.ndarray):
        cnt = np.bincount(pos.ravel(), minlength=self.m).astype(self.counters.dtype)
        self.counters = np.minimum(self.counters + cnt, self.counters.dtype.type(self.maxv))

    def query_positions(self, pos: np.ndarray) -> np.ndarray:
        return np.all(self.counters[pos] > 0, axis=1)

    def theoretical_fpr(self, n: int) -> float:
        return (1.0 - (1.0 - 1.0 / self.m) ** (self.k * n)) ** self.k

    def to_slots(self) -> list:
        per = 256 // self.width
        slots = [0] * self.storage_slots
        for p in np.nonzero(self.counters)[0]:
            p = int(p)
            slots[p // per] |= int(self.counters[p]) << ((p % per) * self.width)
        return slots


def optimal_k(m: int, n: int) -> int:
    return max(1, round(m / max(n, 1) * math.log(2)))


class DCBF:
    """CBF1 holds valid certificates, CBF2 revoked ones (Fig. 4 of CertChain)."""

    VALID, REVOKED, AMBIGUOUS = 1, 0, 2

    def __init__(self, m1: int, m2: int, k: int, width: int = 8):
        self.cbf1 = CBF(m1, k, width)
        self.cbf2 = CBF(m2, k, width)

    def register(self, h: bytes):
        self.cbf1.insert(h)

    def revoke(self, h: bytes):
        self.cbf1.delete(h)
        self.cbf2.insert(h)

    def check(self, h: bytes) -> int:
        if not self.cbf2.query(h):
            return self.VALID
        if not self.cbf1.query(h):
            return self.REVOKED
        return self.AMBIGUOUS  # resolved by querying the blockchain

    @property
    def memory_bits(self) -> int:
        return self.cbf1.memory_bits + self.cbf2.memory_bits
