"""Backend-independent chain interface used by all protocols and experiments."""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Receipt:
    ok: bool
    gas_used: int
    block_number: int
    output: tuple = ()
    latency_ms: float = 0.0
    tx_hash: str = ""
    calldata_bytes: int = 0
    raw: dict = field(default_factory=dict)


class Contract:
    def __init__(self, backend, name: str, address: str, abi: list):
        self.backend, self.name, self.address, self.abi = backend, name, address, abi

    def tx(self, sender: str, fn: str, *args) -> Receipt:
        t0 = time.perf_counter()
        r = self.backend.send(self, sender, fn, list(args))
        r.latency_ms = (time.perf_counter() - t0) * 1000
        return r

    def call(self, fn: str, *args):
        return self.backend.call(self, fn, list(args))


class Backend:
    name = "abstract"
    gas_is_estimate = False

    def roles(self) -> list:
        raise NotImplementedError

    def address_of(self, role: str) -> str:
        raise NotImplementedError

    def deploy(self, contract_name: str, ctor_args: list, sender: str = "admin") -> Contract:
        raise NotImplementedError

    def send(self, contract: Contract, sender: str, fn: str, args: list) -> Receipt:
        raise NotImplementedError

    def call(self, contract: Contract, fn: str, args: list):
        raise NotImplementedError

    def block_number(self) -> int:
        raise NotImplementedError

    def chain_time(self) -> int:
        """Current block.timestamp in the chain's own unit."""
        raise NotImplementedError

    def time_unit_per_second(self) -> int:
        """block.timestamp units per second (FISCO BCOS 3.x uses milliseconds)."""
        return 1000

    def warmup(self, counts: dict):
        """Prepare connections/clients for {role: count} before a timed measurement."""

    def set_shared(self, shared: bool):
        """Let concurrent callers share connections (no-op unless the backend pools clients)."""

    def close(self):
        pass
