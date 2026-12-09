"""Phase timer used to break protocol runs into measured steps."""
from __future__ import annotations

import time
from collections import OrderedDict
from contextlib import contextmanager


class PhaseTimer:
    def __init__(self):
        self.phases = OrderedDict()

    @contextmanager
    def phase(self, name: str):
        t0 = time.perf_counter()
        try:
            yield
        finally:
            self.phases[name] = self.phases.get(name, 0.0) + (time.perf_counter() - t0) * 1000

    def add(self, name: str, ms: float):
        self.phases[name] = self.phases.get(name, 0.0) + ms

    @property
    def total(self) -> float:
        return sum(self.phases.values())


class OffchainStore:
    """Content-addressed storage (stands in for IPFS storage nodes)."""

    def __init__(self):
        self.data = {}

    def put(self, cid: bytes, blob: bytes):
        self.data[cid] = blob

    def get(self, cid: bytes) -> bytes:
        return self.data[cid]
