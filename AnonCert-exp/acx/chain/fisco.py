"""FISCO BCOS 3.x backend through the official Python SDK (bcos3sdk).

Each role (admin, ca1..caN, node1..node4) signs with its own account: before a
``Bcos3Client`` is created, ``client_config.account_keyfile`` is pointed at the
role's keystore and the class-level signer is set to that role's signer.

Creating a client (keystore decryption + C-SDK start-up) takes a noticeable
fraction of a second, so experiments call ``warmup()`` before timing anything;
otherwise the first use of a role inside a measured region would include it.
"""
from __future__ import annotations

import collections
import contextlib
import itertools
import json
import os
import sys
import threading
import time

from .abi import calldata_size, constructor_types, encode
from .base import Backend, Contract, Receipt


def _as_int(v) -> int:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v, 16) if v.startswith("0x") else int(v)
    return int(v)


class FiscoBackend(Backend):
    name = "fisco"
    gas_is_estimate = False

    def __init__(self, sdk_path: str, build_dir: str, accounts: dict, password: str, tx_timeout: float = 60.0):
        """accounts: role -> keystore file name inside <sdk>/bin/accounts."""
        self.sdk_path = os.path.abspath(sdk_path)
        self.build_dir = os.path.abspath(build_dir)
        self.accounts = accounts
        self.password = password
        if self.sdk_path not in sys.path:
            sys.path.insert(0, self.sdk_path)
        from client_config import client_config  # noqa: E402  (python-sdk module)
        from bcos3sdk.bcos3client import Bcos3Client  # noqa: E402

        self._cfg = client_config
        self._Client = Bcos3Client
        _harden_callback_futures(tx_timeout)
        cfg = self._cfg
        cfg.bcos3_lib_path = os.path.join(self.sdk_path, "bcos3sdklib")
        cfg.bcos3_config_file = os.path.join(self.sdk_path, "bcos3sdklib", "bcos3_sdk_config.ini")
        cfg.account_keyfile_path = os.path.join(self.sdk_path, "bin", "accounts")
        self._lock = threading.Lock()
        self._idle = {}          # role -> clients not in use (exclusive mode)
        self._clients = {}       # role -> every client created for the role
        self._signers = {}       # role -> decrypted signer, reused for further clients of the role
        self._rr = {}            # role -> round-robin counter (shared mode)
        self.shared = False
        self._all_clients = []
        self._addr = {}
        for role in accounts:
            self._addr[role] = self._address_from_keystore(role)

    # ---- accounts / clients ----------------------------------------------------
    def _address_from_keystore(self, role: str) -> str:
        path = os.path.join(self.sdk_path, "bin", "accounts", self.accounts[role])
        with open(path) as f:
            ks = json.load(f)
        addr = ks.get("address", "")
        if not addr:
            raise RuntimeError(f"keystore {path} has no address field")
        return "0x" + addr.lower().replace("0x", "")

    def _new_client(self, role: str):
        with self._lock:
            cwd = os.getcwd()
            os.chdir(self.sdk_path)  # the SDK resolves some paths relative to its root
            try:
                self._cfg.account_keyfile = self.accounts[role]
                self._cfg.account_password = self.password
                # load_default_account() skips the keystore when a signer is already set;
                # the signer is only used to hand the private key to the C SDK.
                try:
                    self._Client.default_from_account_signer = self._signers.get(role)
                except Exception:  # noqa: BLE001
                    pass
                cli = self._Client()
                signer = getattr(cli, "default_from_account_signer", None)
                if signer is not None:
                    self._signers.setdefault(role, signer)
                try:
                    self._Client.default_from_account_signer = None
                except Exception:  # noqa: BLE001
                    pass
            finally:
                os.chdir(cwd)
            self._all_clients.append(cli)
            self._clients.setdefault(role, []).append(cli)
        return cli

    def warmup(self, counts: dict):
        """Create clients ahead of a measurement: counts = {role: number of clients}."""
        for role, n in counts.items():
            while len(self._clients.get(role, [])) < n:
                cli = self._new_client(role)
                with self._lock:
                    self._idle.setdefault(role, []).append(cli)

    def set_shared(self, shared: bool):
        """Shared mode: calls pick the role's existing clients round-robin instead of
        borrowing one exclusively, so many threads can use a few C-SDK instances."""
        self.shared = shared

    @contextlib.contextmanager
    def client(self, role: str):
        """Borrow an idle client of this role (or create one).

        Clients are pooled per role, so the number of C-SDK instances is bounded
        by the peak concurrency instead of growing with every new worker thread.
        """
        if self.shared and self._clients.get(role):
            pool = self._clients[role]
            with self._lock:
                i = next(self._rr.setdefault(role, itertools.count()))
            yield pool[i % len(pool)]
            return
        with self._lock:
            idle = self._idle.setdefault(role, [])
            cli = idle.pop() if idle else None
        if cli is None:
            cli = self._new_client(role)
        try:
            yield cli
        finally:
            with self._lock:
                self._idle[role].append(cli)

    def roles(self):
        return list(self.accounts)

    def address_of(self, role):
        return self._addr[role]

    # ---- chain info ------------------------------------------------------------
    def block_number(self) -> int:
        with self.client("admin") as cli:
            return _as_int(cli.getBlockNumber())

    def chain_time(self) -> int:
        with self.client("admin") as cli:
            n = _as_int(cli.getBlockNumber())
            blk = cli.getBlockByNumber(n, only_header=1)
        return _as_int(blk.get("timestamp", int(time.time() * 1000)))

    # ---- contracts -------------------------------------------------------------
    def _artifact(self, name: str):
        with open(os.path.join(self.build_dir, f"{name}.abi")) as f:
            abi = json.load(f)
        with open(os.path.join(self.build_dir, f"{name}.bin")) as f:
            bin_hex = f.read().strip()
        return abi, bin_hex

    def deploy(self, contract_name, ctor_args, sender="admin"):
        abi, bin_hex = self._artifact(contract_name)
        types = constructor_types(abi)
        args = [list(a) if isinstance(a, (list, tuple)) else a for a in ctor_args]
        code = bin_hex + encode(types, args).hex()
        with self.client(sender) as cli:
            res = cli.deploy(code)
            rec = self._receipt(cli, res)
        addr = rec.get("contractAddress") if isinstance(rec, dict) else None
        status = _as_int(rec.get("status", 0)) if isinstance(rec, dict) else -1
        if not addr or status != 0:
            raise RuntimeError(f"deploy of {contract_name} failed (status={status}): {rec}")
        return Contract(self, contract_name, addr, abi)

    def _receipt(self, cli, res) -> dict:
        if isinstance(res, dict) and ("status" in res or "gasUsed" in res):
            return res
        tx_hash = res if isinstance(res, str) else (res or {}).get("transactionHash")
        for _ in range(600):
            try:
                rec = cli.getTransactionReceipt(tx_hash)
                if rec:
                    return rec
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.05)
        raise TimeoutError(f"no receipt for {tx_hash}")

    def send(self, contract, sender, fn, args):
        with self.client(sender) as cli:
            res = cli.sendRawTransaction(contract.address, contract.abi, fn, args)
            rec = self._receipt(cli, res)
        status = _as_int(rec.get("status", 0))
        try:
            cd = calldata_size(contract.abi, fn, args)
        except Exception:  # noqa: BLE001
            cd = 0
        return Receipt(ok=(status == 0), gas_used=_as_int(rec.get("gasUsed", 0)),
                       block_number=_as_int(rec.get("blockNumber", 0)), output=(),
                       tx_hash=rec.get("transactionHash", ""), calldata_bytes=cd, raw=rec)

    def call(self, contract, fn, args):
        with self.client("admin") as cli:
            res = cli.call(contract.address, contract.abi, fn, args)
        outs = next((len(i.get("outputs", [])) for i in contract.abi
                     if i.get("type") == "function" and i.get("name") == fn), 1)
        if isinstance(res, (list, tuple)):
            res = tuple(res)
            if outs == 1 and len(res) == 1:
                return res[0]
            return res
        return res

    def close(self):
        with self._lock:
            clients, self._all_clients, self._idle, self._clients = self._all_clients, [], {}, {}
        for cli in clients:
            try:
                cli.finish()
            except Exception:  # noqa: BLE001
                pass


_KEEP_SECONDS = 180.0


def _harden_callback_futures(tx_timeout: float):
    """Two fixes for python-sdk under heavy load (patched once per process).

    1. BcosCallbackFuture.wait() gives up after 5 s by default; under saturation a
       receipt can take longer, and the call then fails although the transaction is
       committed later. The wait is raised to `tx_timeout`.
    2. The ctypes callbacks live only as long as their future. If a wait times out and
       the future is garbage-collected, the C SDK later calls freed memory when the
       late response arrives and the process crashes. Futures are therefore kept alive
       for a few minutes after creation.
    """
    try:
        from bcos3sdk import bcos3callbackfuture as mod
    except Exception:  # noqa: BLE001  (other SDK layout: leave it alone)
        return
    cls = getattr(mod, "BcosCallbackFuture", None)
    if cls is None or getattr(cls, "_acx_hardened", False):
        return
    keep = collections.deque()
    keep_lock = threading.Lock()
    orig_init, orig_wait = cls.__init__, cls.wait

    def __init__(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        now = time.monotonic()
        with keep_lock:
            keep.append((now, self))
            while keep and now - keep[0][0] > _KEEP_SECONDS:
                keep.popleft()

    def wait(self, timeout=5):
        return orig_wait(self, max(timeout or 0, tx_timeout))

    cls.__init__, cls.wait, cls._acx_hardened = __init__, wait, True


def make_backend(cfg: dict) -> Backend:
    """Create the backend selected in config/experiment.yaml."""
    if cfg["backend"] == "mock":
        from .mock import MockBackend

        return MockBackend(n_cas=cfg["anoncert"]["max_N"], n_nodes=cfg["fisco"]["nodes"],
                           rpc_delay_ms=cfg.get("mock", {}).get("rpc_delay_ms", 0.0))
    f = cfg["fisco"]
    roles = {"admin": "admin.keystore"}
    roles.update({f"ca{i}": f"ca{i}.keystore" for i in range(1, cfg["anoncert"]["max_N"] + 1)})
    roles.update({f"node{i}": f"node{i}.keystore" for i in range(1, f["nodes"] + 1)})
    return FiscoBackend(f["python_sdk"], f["build_dir"], roles, f["account_password"],
                        tx_timeout=f.get("tx_timeout", 60.0))
