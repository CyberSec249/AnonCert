"""Bit Compressed Counting Bloom Filter (BCCBF), Algorithms 1 and 2.

mu cells of W bits; each cell packs kappa counters of w bits (kappa*w <= W).
Hash function H_iota addresses only slot iota of the selected cell, so the
filter is a partitioned counting Bloom filter with mu counters per partition.
Storage layout matches the contract: cells are packed into 256-bit storage
slots (256 % W == 0); counter (p, iota) sits at bit offset p*W + iota*w.
"""
from __future__ import annotations

import math

import numpy as np

from .positions import positions


class BCCBF:
    def __init__(self, mu: int, W: int = 32, w: int = 4, kappa: int = 8):
        if 256 % W or kappa * w > W or w < 1:
            raise ValueError("require 256 % W == 0 and kappa*w <= W")
        self.mu, self.W, self.w, self.kappa = mu, W, w, kappa
        self.mask = (1 << w) - 1
        self.counters = np.zeros((kappa, mu), dtype=np.uint16)
        self.in_filter = {}  # CID -> True (absent / deleted -> False)

    # ---- sizes -------------------------------------------------------------
    @property
    def memory_bits(self) -> int:
        return self.mu * self.W

    @property
    def storage_slots(self) -> int:
        return math.ceil(self.mu * self.W / 256)

    @staticmethod
    def for_memory(memory_bits: int, W: int = 32, w: int = 4, kappa: int = 8) -> "BCCBF":
        return BCCBF(max(1, memory_bits // W), W, w, kappa)

    @staticmethod
    def optimal_params(memory_bits: int, n: int, w: int = 4, max_kappa: int = 16) -> dict:
        """Choose the cell width W (a divisor of 256, multiple of w) with kappa = W/w
        that minimises the theoretical FPR for n elements in `memory_bits`."""
        best = None
        for W in (4, 8, 16, 32, 64, 128, 256):
            if W % w or W < w or W // w > max_kappa:
                continue
            kappa = W // w
            mu = max(1, memory_bits // W)
            fpr = (1.0 - (1.0 - 1.0 / mu) ** n) ** kappa
            if best is None or fpr < best["fpr"]:
                best = dict(mu=mu, W=W, w=w, kappa=kappa, fpr=fpr)
        return best

    @staticmethod
    def optimal(memory_bits: int, n: int, w: int = 4, max_kappa: int = 16) -> "BCCBF":
        p = BCCBF.optimal_params(memory_bits, n, w, max_kappa)
        return BCCBF(p["mu"], p["W"], p["w"], p["kappa"])

    # ---- Algorithm 1 --------------------------------------------------------
    def insert(self, x: bytes) -> bool:
        if self.in_filter.get(x):
            return True
        for iota, p in enumerate(positions(x, self.kappa, self.mu)):
            if self.counters[iota, p] < self.mask:
                self.counters[iota, p] += 1
        self.in_filter[x] = True
        return True

    # ---- Algorithm 2 --------------------------------------------------------
    def delete(self, x: bytes) -> bool:
        if not self.in_filter.get(x):
            return False
        pos = positions(x, self.kappa, self.mu)
        vals = [self.counters[i, p] for i, p in enumerate(pos)]
        if any(v == 0 for v in vals):
            return False
        for i, p in enumerate(pos):
            if vals[i] < self.mask:
                self.counters[i, p] -= 1
        self.in_filter[x] = False
        return True

    def query(self, x: bytes) -> bool:
        return all(self.counters[i, p] > 0 for i, p in enumerate(positions(x, self.kappa, self.mu)))

    # ---- bulk (vectorised) insertion for large experiments -------------------
    def bulk_insert_positions(self, pos: np.ndarray):
        """pos: array (n, kappa) of cell indices; insertion-only saturating add."""
        for iota in range(self.kappa):
            cnt = np.bincount(pos[:, iota], minlength=self.mu)
            self.counters[iota] = np.minimum(self.counters[iota] + cnt, self.mask)

    def query_positions(self, pos: np.ndarray) -> np.ndarray:
        ok = np.ones(pos.shape[0], dtype=bool)
        for iota in range(self.kappa):
            ok &= self.counters[iota][pos[:, iota]] > 0
        return ok

    # ---- theory -------------------------------------------------------------
    def theoretical_fpr(self, n: int) -> float:
        return (1.0 - (1.0 - 1.0 / self.mu) ** n) ** self.kappa

    # ---- snapshot (256-bit storage slots, identical to the contract) --------
    def to_slots(self) -> list:
        cps = 256 // self.W
        if self.W <= 64:
            dt = np.uint32 if self.W <= 32 else np.uint64
            cells = np.zeros(self.mu, dtype=dt)
            for iota in range(self.kappa):
                cells |= self.counters[iota].astype(dt) << dt(iota * self.w)
            if self.W < 32:
                # repack sub-32-bit cells
                return self._slots_slow()
            nslots = self.storage_slots
            pad = nslots * cps - self.mu
            if pad:
                cells = np.concatenate([cells, np.zeros(pad, dtype=dt)])
            raw = cells.astype("<u4" if self.W == 32 else "<u8").tobytes()
            return [int.from_bytes(raw[i * 32:(i + 1) * 32], "little") for i in range(nslots)]
        return self._slots_slow()

    def _slots_slow(self) -> list:
        slots = [0] * self.storage_slots
        for iota in range(self.kappa):
            row = self.counters[iota]
            for p in np.nonzero(row)[0]:
                off = int(p) * self.W + iota * self.w
                slots[off >> 8] |= int(row[p]) << (off & 255)
        return slots


class BCCBFSnapshot:
    """Read-only view used by verifiers: queries the 256-bit slots directly,
    exactly as the contract stores them."""

    def __init__(self, slots: list, mu: int, W: int, w: int, kappa: int):
        self.slots, self.mu, self.W, self.w, self.kappa = slots, mu, W, w, kappa
        self.mask = (1 << w) - 1

    def counter(self, p: int, iota: int) -> int:
        off = p * self.W + iota * self.w
        return (self.slots[off >> 8] >> (off & 255)) & self.mask

    def query(self, x: bytes) -> bool:
        return all(self.counter(p, i) > 0 for i, p in enumerate(positions(x, self.kappa, self.mu)))

    @property
    def size_bytes(self) -> int:
        return 32 * len(self.slots)
