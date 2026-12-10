"""Worker-process entry points for the verification throughput test (exp7).

Every verifier runs in its own process, so no scheme is limited by Python's GIL:
  AnonCert   forked from the parent (local verification, no chain access);
  CertChain  spawned with its own SDK client on FISCO BCOS (forked on the mock chain);
  PROCESS    spawned; it talks to node services that also run in separate processes.
All workers of one measurement start at the same wall-clock instant and stop after
the same number of seconds, so their windows overlap exactly.
"""
from __future__ import annotations

import itertools
import os
import time

_S = {}


def pid_probe(_):
    time.sleep(0.05)
    return os.getpid()


def _loop(start_at: float, seconds: float, fn) -> int:
    delay = start_at - time.time()
    if delay > 0:
        time.sleep(delay)
    end, count = start_at + seconds, 0
    while time.time() < end:
        if fn():
            count += 1
    return count


# ------------------------------------------------------------------ AnonCert (fork)
def init_anoncert(verifier, certs):
    _S.update(v=verifier, certs=certs)


def anoncert_task(args):
    start_at, seconds, mode = args
    v, it = _S["v"], itertools.cycle(_S["certs"])
    if mode == "full":
        def fn():
            return v.verify(next(it))[0]
    else:
        def fn():
            return not v.is_revoked(next(it).cid)
    return _loop(start_at, seconds, fn)


# ------------------------------------------------------------------ CertChain
def init_certchain(payload, lock=None):
    if "system" in payload:  # forked on the mock chain: use the parent's objects
        system = payload["system"]
        _S.update(check=system.check_status, ca_pk=system.cas[1].pk, certs=payload["certs"])
        return
    from acx.chain.base import Contract
    from acx.chain.fisco import make_backend
    from acx.crypto.symm import load_public_key_der

    be = make_backend(payload["cfg"])
    if lock is not None:  # one keystore decryption / SDK start-up at a time (bounded memory)
        with lock:
            be.warmup({"admin": 1})
    else:
        be.warmup({"admin": 1})
    contract = Contract(be, "CertChainRegistry", payload["address"], payload["abi"])

    def check(iss):
        exists, status, path = be.call(contract, "checkStatus", [iss.cert_hash, iss.oper_idx])
        return bool(exists), int(status), int(path)

    _S.update(be=be, check=check, ca_pk=load_public_key_der(payload["ca_pk"]), certs=payload["certs"])


def certchain_task(args):
    from acx.baselines.certchain import validate_cert

    start_at, seconds, mode = args
    it, check, ca_pk = itertools.cycle(_S["certs"]), _S["check"], _S["ca_pk"]
    if mode == "full":
        def fn():
            return validate_cert(next(it), ca_pk, check)[0]
    else:
        def fn():
            return check(next(it))[0]
    return _loop(start_at, seconds, fn)


# ------------------------------------------------------------------ PROCESS (spawn)
def init_process(payload):
    from acx.crypto.symm import load_public_key_der
    from acx.filters.cgbf import CGBFIndex

    _S.update(certs=payload["certs"], ca_pk=load_public_key_der(payload["ca_pk"]),
              index=CGBFIndex(payload["m"], payload["k"]), ports=payload["ports"],
              length=payload["length"], num=payload["num"])


def process_task(args):
    from acx.baselines.process import revocation_check, status_check
    from acx.filters.cgbf import revocation_status

    start_at, seconds, mode = args
    it, ca_pk = itertools.cycle(_S["certs"]), _S["ca_pk"]

    def rev(iss):
        return revocation_check(revocation_status(iss.der), _S["index"], _S["ports"], _S["length"], _S["num"],
                                keepalive=True)

    if mode == "full":
        def fn():
            return status_check(next(it), ca_pk, rev)[0]
    else:
        def fn():
            return not rev(next(it))[0]
    return _loop(start_at, seconds, fn)


# ------------------------------------------------------------------ driver
class VerifierPool:
    """A pool of verifier processes created once; each measurement runs `w` of them for
    the same `seconds`-long window (the other workers stay idle)."""

    def __init__(self, ctx, size: int, initializer, initargs, timeout: float = 600.0):
        self.size = size
        self.pool = ctx.Pool(size, initializer=initializer, initargs=initargs)
        seen, t_end = set(), time.time() + timeout
        while len(seen) < size:
            if time.time() > t_end:
                raise RuntimeError(f"only {len(seen)}/{size} verifier processes started")
            seen.update(self.pool.map(pid_probe, range(2 * size), chunksize=1))

    def measure(self, task, workers: int, seconds: float, mode: str) -> float:
        """Completed checks per second of `workers` concurrent processes."""
        start_at = time.time() + 0.5
        counts = self.pool.map(task, [(start_at, seconds, mode)] * workers, chunksize=1)
        return sum(counts) / seconds

    def close(self):
        self.pool.terminate()
        self.pool.join()
