"""PROCESS (Jia et al., INFOCOM 2021): Counting Garbled Bloom Filter and the
privacy-preserving status query of Algorithm 7.

Parameters follow the PROCESS evaluation: lambda = 160, k = 3,
H = {sha1, sha384, sha512}, insertion-failure probability P = 1e-4, and
m = -n ln P / (ln 2)^2.
"""
from __future__ import annotations

import hashlib
import math
import os

import numpy as np

LAMBDA_BYTES = 20
_HASHES = (hashlib.sha1, hashlib.sha384, hashlib.sha512)


def revocation_status(cert_der: bytes) -> bytes:
    """rs = H(cert) with H: {0,1}* -> {0,1}^160."""
    return hashlib.sha1(cert_der).digest()


def m_for(n: int, P: float = 1e-4) -> int:
    return max(16, math.ceil(-n * math.log(P) / (math.log(2) ** 2)))


class CGBF:
    def __init__(self, m: int, k: int = 3):
        if k > len(_HASHES):
            raise ValueError("k <= 3 with the PROCESS hash family")
        self.m, self.k = m, k
        self.shares = np.zeros((m, LAMBDA_BYTES), dtype=np.uint8)
        self.counter = np.zeros(m, dtype=np.uint16)
        self.failures = 0

    def idx(self, rs: bytes) -> list:
        return [int.from_bytes(_HASHES[j](rs).digest(), "big") % self.m for j in range(self.k)]

    @property
    def memory_bytes(self) -> int:
        return self.m * (LAMBDA_BYTES + 1)  # 160-bit share + 1-byte counter

    # Algorithm 3 (element insertion); returns the update list for a BORL node
    def insert(self, rs: bytes):
        idx = self.idx(rs)
        empty = -1
        share = np.zeros(LAMBDA_BYTES, dtype=np.uint8)
        sset = []
        seen = set()
        for i in idx:
            if self.counter[i] == 0 and i not in seen:
                if empty == -1:
                    empty = i
                    self.shares[i] = 0
                else:
                    self.shares[i] = np.frombuffer(os.urandom(LAMBDA_BYTES), dtype=np.uint8)
            seen.add(i)
            self.counter[i] += 1
            share ^= self.shares[i]
            sset.append(i)
        if empty == -1:
            self.failures += 1
            return None
        self.shares[empty] = share ^ np.frombuffer(rs, dtype=np.uint8)
        return [(i, bytes(self.shares[i])) for i in sorted(set(sset))]

    # Algorithm 4 (element deletion)
    def delete(self, rs: bytes):
        idx = self.idx(rs)
        for i in idx:
            if self.counter[i] > 0:
                self.counter[i] -= 1
        return idx

    def contains(self, rs: bytes) -> bool:
        acc = np.zeros(LAMBDA_BYTES, dtype=np.uint8)
        for i in self.idx(rs):
            acc ^= self.shares[i]
        return bytes(acc) == rs

    def apply_update(self, update):
        for i, share in update:
            self.shares[i] = np.frombuffer(share, dtype=np.uint8)


class CGBFIndex:
    """Hash positions only (m, k): all a client needs to build an Alg. 7 query."""

    def __init__(self, m: int, k: int = 3):
        self.m, self.k = m, k

    idx = CGBF.idx


# ----------------------------------------------------------------------------
# Algorithm 7 and the node response
# ----------------------------------------------------------------------------
def query_gen(rs: bytes, cg: CGBF, length: int, num: int):
    """Return (query, positions): for each of the k indices, a start index,
    the range length, and `num` pad strings (one per blockchain node)."""
    query, poss = [], []
    for i in cg.idx(rs):
        pos = int.from_bytes(os.urandom(4), "big") % length
        start = i - pos
        if start < 0:
            start, pos = 0, i
        if start + length > cg.m:
            start = cg.m - length
            pos = i - start
        target = np.zeros(length, dtype=np.uint8)
        target[pos] = 1
        pads = []
        for _ in range(num - 1):
            pad = np.frombuffer(os.urandom(length), dtype=np.uint8) & 1
            pads.append(pad)
            target = target ^ pad
        pads.append(target)
        query.append((start, length, pads))
        poss.append(pos)
    return query, poss


def node_response(cg: CGBF, start: int, length: int, pad: np.ndarray) -> bytes:
    sel = cg.shares[start:start + length][pad.astype(bool)]
    if sel.shape[0] == 0:
        return bytes(LAMBDA_BYTES)
    return bytes(np.bitwise_xor.reduce(sel, axis=0))


def restore(responses_per_index: list) -> bytes:
    acc = bytes(LAMBDA_BYTES)
    for resps in responses_per_index:
        for r in resps:
            acc = bytes(a ^ b for a, b in zip(acc, r))
    return acc


def anonymity_set(m: int, n_total: int, length: int, k: int = 3) -> float:
    """Expected number of certificates mapped into a query range (Theorem 2)."""
    p = 1.0 - (1.0 - length / m) ** k
    return n_total * p
