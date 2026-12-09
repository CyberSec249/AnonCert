"""In-process mock chain: Python twins of the three contracts.

The twins follow the Solidity code statement by statement so that the whole
protocol stack can be tested without a FISCO BCOS node. Gas values are an
EVM-style *estimate* (cold/warm SLOAD, SSTORE set/reset, KECCAK, LOG,
calldata); on the VM use the FISCO backend for measured gas.
"""
from __future__ import annotations

import hashlib
import threading
import time

from ..crypto.hashes import keccak256
from .base import Backend, Contract, Receipt


class Revert(Exception):
    pass


class Gas:
    def __init__(self):
        self.used = 21000
        self.warm = set()
        self.orig = {}

    def calldata(self, nbytes_nonzero: int, nbytes_zero: int = 0):
        self.used += 16 * nbytes_nonzero + 4 * nbytes_zero

    def sload(self, st, key):
        self.used += 100 if key in self.warm else 2100
        self.warm.add(key)
        return st.get(key, 0)

    def sstore(self, st, key, val):
        cur = st.get(key, 0)
        cold = key not in self.warm
        self.warm.add(key)
        if key not in self.orig:
            self.orig[key] = cur
        orig = self.orig[key]
        cost = 2100 if cold else 0
        if cur == val:
            cost += 100
        elif orig == cur:
            cost += 20000 if orig == 0 else 2900
        else:
            cost += 100
        self.used += cost
        if val == 0:
            st.pop(key, None)
        else:
            st[key] = val

    def keccak(self, nbytes):
        self.used += 30 + 6 * ((nbytes + 31) // 32)

    def log(self, topics, nbytes):
        self.used += 375 + 375 * topics + 8 * nbytes

    def mem(self, words):
        self.used += 3 * words


def _calldata_size(args) -> int:
    n = 4
    for a in args:
        if isinstance(a, (bytes, bytearray)) and len(a) != 32:
            n += 64 + 32 * ((len(a) + 31) // 32)
        elif isinstance(a, list):
            n += 64 + 32 * len(a)
        else:
            n += 32
    return n


# ============================================================================
# AnonCertRegistry twin
# ============================================================================
class AnonCertSim:
    ISSUE, UPDATE, REVOKE, ROLLBACK = 0, 1, 2, 3

    def __init__(self, ctx, cas, t, mu, W, w, kappa):
        if 256 % W or kappa * w > W or w == 0 or kappa == 0:
            raise Revert("bad BCCBF params")
        self.ctx = ctx
        self.admin = ctx["sender"]
        self.threshold = t
        self.isCA = {a: True for a in cas}
        self.opers = []  # list of dicts
        self.latestOper, self.notAfterOf = {}, {}  # public mappings (getters via MockBackend.call)
        self.mu, self.cellW, self.ctrW, self.kappa = mu, W, w, kappa
        self.ctrMask = (1 << w) - 1
        self.st = {}  # storage slots (BCCBF + mappings) for gas accounting
        self.inFilter, self.filterCount = {}, 0
        self.rbApproved, self.rbApprovals = {}, {}
        self.trApproved, self.trApprovals = {}, {}
        self.events = []

    # --- helpers -------------------------------------------------------------
    def _g(self):
        return self.ctx["gas"]

    def _onlyCA(self):
        if not self.isCA.get(self.ctx["sender"]):
            raise Revert("not a registered CA")

    def _push(self, operType, state, certAddr, latestValid, pre):
        g = self._g()
        idx = len(self.opers)
        for f in range(3):
            g.sstore(self.st, ("oper", idx, f), 1)
        g.sstore(self.st, ("opers.len",), idx + 1)
        self.opers.append(dict(operType=operType, state=state, ca=self.ctx["sender"], certAddr=certAddr,
                               latestValidOper=latestValid, preOper=pre, timestamp=self.ctx["time"]))
        oid = idx + 1
        g.sstore(self.st, ("latestOper", certAddr), oid)
        self.latestOper[certAddr] = oid
        g.log(3, 64)
        self.events.append(("OperRecorded", oid, certAddr, operType, state))
        return oid

    def _pos(self, x: bytes, i: int) -> int:
        self._g().keccak(33)
        word = int.from_bytes(keccak256(x + bytes([i // 8])), "big")
        return ((word >> (32 * (i % 8))) & 0xFFFFFFFF) % self.mu

    def _read(self, off):
        return (self._g().sload(self.st, ("slot", off >> 8)) >> (off & 255)) & self.ctrMask

    def _write(self, off, v):
        s, sh = off >> 8, off & 255
        cur = self.st.get(("slot", s), 0)
        self._g().sstore(self.st, ("slot", s), (cur & ~(self.ctrMask << sh)) | (v << sh))

    def _bfInsert(self, x):
        g = self._g()
        if g.sload(self.st, ("inFilter", x)):
            return True
        for i in range(self.kappa):
            off = self._pos(x, i) * self.cellW + i * self.ctrW
            c = self._read(off)
            if c < self.ctrMask:
                self._write(off, c + 1)
        g.sstore(self.st, ("inFilter", x), 1)
        self.inFilter[x] = True
        self.filterCount += 1
        g.sstore(self.st, ("filterCount",), self.filterCount)
        return True

    def _bfDelete(self, x):
        g = self._g()
        if not g.sload(self.st, ("inFilter", x)):
            return False
        offs, vals = [], []
        for i in range(self.kappa):
            off = self._pos(x, i) * self.cellW + i * self.ctrW
            v = self._read(off)
            if v == 0:
                return False
            offs.append(off)
            vals.append(v)
        for off, v in zip(offs, vals):
            if v < self.ctrMask:
                self._write(off, v - 1)
        g.sstore(self.st, ("inFilter", x), 0)
        self.inFilter[x] = False
        self.filterCount -= 1
        g.sstore(self.st, ("filterCount",), self.filterCount)
        return True

    # --- external functions ---------------------------------------------------
    def issue(self, certAddr, notAfter):
        self._onlyCA()
        if self._g().sload(self.st, ("latestOper", certAddr)):
            raise Revert("CID already registered")
        oid = self._push(self.ISSUE, 1, certAddr, 0, 0)
        self._g().sstore(self.st, ("notAfter", certAddr), notAfter)
        self.notAfterOf[certAddr] = notAfter
        return oid

    def _invalidate(self, operType, certAddr, expectedPre):
        pre = self._g().sload(self.st, ("latestOper", certAddr))
        if pre == 0 or pre != expectedPre:
            raise Revert("pre_oper is not the latest operation")
        self._g().sload(self.st, ("oper", pre - 1, 0))
        if self.opers[pre - 1]["state"] != 1:
            raise Revert("certificate is not valid")
        oid = self._push(operType, 0, certAddr, pre, pre)
        self._bfInsert(certAddr)
        return oid

    def revoke(self, certAddr, expectedPre):
        self._onlyCA()
        return self._invalidate(self.REVOKE, certAddr, expectedPre)

    def update(self, certAddr, expectedPre):
        self._onlyCA()
        return self._invalidate(self.UPDATE, certAddr, expectedPre)

    def approveRollback(self, certAddr, revokedOper):
        self._onlyCA()
        g = self._g()
        if g.sload(self.st, ("latestOper", certAddr)) != revokedOper or revokedOper == 0:
            raise Revert("not the latest operation")
        r = self.opers[revokedOper - 1]
        if not (r["operType"] == self.REVOKE and r["state"] == 0):
            raise Revert("not a revocation")
        key = (revokedOper, self.ctx["sender"])
        if g.sload(self.st, ("rbApproved",) + key):
            raise Revert("already approved")
        g.sstore(self.st, ("rbApproved",) + key, 1)
        cnt = self.rbApprovals.get(revokedOper, 0) + 1
        self.rbApprovals[revokedOper] = cnt
        g.sstore(self.st, ("rbApprovals", revokedOper), cnt)
        if cnt >= self.threshold:
            new_id = len(self.opers) + 1
            oid = self._push(self.ROLLBACK, 1, certAddr, new_id, revokedOper)
            self._bfDelete(certAddr)
            return oid
        return 0

    def deleteExpired(self, certAddr):
        if not self.inFilter.get(certAddr):
            raise Revert("not in filter")
        if not self.ctx["time"] > self.notAfterOf.get(certAddr, 0):
            raise Revert("certificate not expired")
        return self._bfDelete(certAddr)

    def approveTracing(self, certAddr, requestHash):
        self._onlyCA()
        g = self._g()
        key = (requestHash, self.ctx["sender"])
        if g.sload(self.st, ("trApproved",) + key):
            raise Revert("already approved")
        g.sstore(self.st, ("trApproved",) + key, 1)
        cnt = self.trApprovals.get(requestHash, 0) + 1
        self.trApprovals[requestHash] = cnt
        g.sstore(self.st, ("trApprovals", requestHash), cnt)
        if cnt == self.threshold:
            g.log(3, 0)
            self.events.append(("TracingAuthorized", requestHash, certAddr))
        return cnt >= self.threshold

    def bulkLoadSlots(self, idx, values):
        if self.ctx["sender"] != self.admin:
            raise Revert("not admin")
        for i, v in zip(idx, values):
            self._g().sstore(self.st, ("slot", i), v)

    # --- views ----------------------------------------------------------------
    def query(self, x):
        return all(self._read(self._pos(x, i) * self.cellW + i * self.ctrW) > 0 for i in range(self.kappa))

    def slotCount(self):
        return (self.mu * self.cellW + 255) // 256

    def getSlots(self, start, count):
        total = self.slotCount()
        if start >= total:
            return []
        count = min(count, total - start)
        return [self.st.get(("slot", start + i), 0) for i in range(count)]

    def operCount(self):
        return len(self.opers)

    def getOper(self, oid):
        o = self.opers[oid - 1]
        return (o["operType"], o["state"], o["ca"], o["certAddr"], o["latestValidOper"], o["preOper"],
                o["timestamp"])

    def getOpers(self, start, count):
        start = max(start, 1)
        sel = self.opers[start - 1:start - 1 + count]
        return ([o["operType"] for o in sel], [o["state"] for o in sel], [o["certAddr"] for o in sel],
                [o["latestValidOper"] for o in sel], [o["preOper"] for o in sel])


# ============================================================================
# CertChainRegistry twin
# ============================================================================
class CertChainSim:
    REG, UPD, REV = 0, 1, 2

    def __init__(self, ctx, cas, m1, m2, k, width):
        if 256 % width:
            raise Revert("bad width")
        self.ctx, self.admin = ctx, ctx["sender"]
        self.isCA = {a: True for a in cas}
        self.m1, self.m2, self.k, self.width = m1, m2, k, width
        self.maxv = (1 << 256) - 1 if width >= 256 else (1 << width) - 1
        self.st = {}
        self.opers = []
        self.latestBySubject, self.latestByCert = {}, {}

    def _g(self):
        return self.ctx["gas"]

    def _onlyCA(self):
        if not self.isCA.get(self.ctx["sender"]):
            raise Revert("not a CA")

    def _record(self, operType, subjectHash, certHash, notAfter, data: bytes):
        g = self._g()
        idx = len(self.opers)
        nslots = 4 + 1 + (((len(data) + 31) // 32) if len(data) >= 32 else 0)
        for f in range(nslots):
            g.sstore(self.st, ("oper", idx, f), 1)
        g.sstore(self.st, ("opers.len",), idx + 1)
        last = 0 if operType == self.REG else g.sload(self.st, ("latestBySubject", subjectHash))
        self.opers.append(dict(operType=operType, lastOperIdx=last, blockHeight=self.ctx["block"],
                               certHash=certHash, data=data))
        oid = idx + 1
        g.sstore(self.st, ("latestBySubject", subjectHash), oid)
        g.sstore(self.st, ("latestByCert", certHash), oid)
        self.latestBySubject[subjectHash] = oid
        self.latestByCert[certHash] = oid
        g.log(3, 32)
        return oid

    def _pos(self, x, i, m):
        self._g().keccak(33)
        word = int.from_bytes(keccak256(x + bytes([i // 8])), "big")
        return ((word >> (32 * (i % 8))) & 0xFFFFFFFF) % m

    def _key(self, which, p):
        per = 256 // self.width
        return (f"cbf{which}", p // per), (p % per) * self.width

    def _read(self, which, p):
        key, sh = self._key(which, p)
        word = self._g().sload(self.st, key)
        return word if self.width == 256 else (word >> sh) & self.maxv

    def _write(self, which, p, v):
        key, sh = self._key(which, p)
        word = self.st.get(key, 0)
        nw = v if self.width == 256 else (word & ~(self.maxv << sh)) | (v << sh)
        self._g().sstore(self.st, key, nw)

    def _cbfInsert(self, which, x):
        m = self.m1 if which == 1 else self.m2
        for i in range(self.k):
            p = self._pos(x, i, m)
            c = self._read(which, p)
            if c < self.maxv:
                self._write(which, p, c + 1)

    def _cbfDelete(self, which, x):
        m = self.m1 if which == 1 else self.m2
        for i in range(self.k):
            p = self._pos(x, i, m)
            c = self._read(which, p)
            if 0 < c < self.maxv:
                self._write(which, p, c - 1)

    def _contains(self, which, x):
        m = self.m1 if which == 1 else self.m2
        return all(self._read(which, self._pos(x, i, m)) > 0 for i in range(self.k))

    def register(self, subjectHash, certHash, notAfter, certOper):
        self._onlyCA()
        idx = self._record(self.REG, subjectHash, certHash, notAfter, certOper)
        self._cbfInsert(1, certHash)
        return idx

    def update(self, subjectHash, oldCertHash, newCertHash, notAfter, certOper):
        self._onlyCA()
        idx = self._record(self.UPD, subjectHash, newCertHash, notAfter, certOper)
        self._cbfDelete(1, oldCertHash)
        self._cbfInsert(1, newCertHash)
        return idx

    def revoke(self, subjectHash, certHash, notAfter, certOper):
        self._onlyCA()
        idx = self._record(self.REV, subjectHash, certHash, notAfter, certOper)
        self._cbfDelete(1, certHash)
        self._cbfInsert(2, certHash)
        return idx

    def checkStatus(self, certHash, operIdx):
        exists = 0 < operIdx <= len(self.opers) and self.opers[operIdx - 1]["certHash"] == certHash
        if not self._contains(2, certHash):
            return (exists, 1, 0)
        if not self._contains(1, certHash):
            return (exists, 0, 1)
        li = self.latestByCert.get(certHash, 0)
        revoked = li != 0 and self.opers[li - 1]["operType"] == self.REV
        return (exists, 0 if revoked else 1, 2)

    def operCount(self):
        return len(self.opers)

    def getOper(self, idx):
        o = self.opers[idx - 1]
        return (o["operType"], o["lastOperIdx"], o["blockHeight"], o["certHash"], o["data"])

    def bulkLoad(self, which, idx, values):
        if self.ctx["sender"] != self.admin:
            raise Revert("not admin")
        for i, v in zip(idx, values):
            self._g().sstore(self.st, (f"cbf{which}", i), v)


# ============================================================================
# ProcessRegistry twin
# ============================================================================
class ProcessSim:
    def __init__(self, ctx, nodes):
        self.ctx, self.admin = ctx, ctx["sender"]
        self.isNode = {a: True for a in nodes}
        self.st = {}
        self.nodes = []
        self.tail = self.addrIns = self.addrDel = 0
        self.revoCount = 0

    def _g(self):
        return self.ctx["gas"]

    def _onlyNode(self):
        if not self.isNode.get(self.ctx["sender"]):
            raise Revert("not a blockchain node account")

    def submitRevocation(self, revo, sig):
        self._onlyNode()
        self.revoCount += 1
        self._g().sstore(self.st, ("revoCount",), self.revoCount)
        self._g().log(2, 64 + len(revo) + len(sig) + 64)
        return self.revoCount

    def submitBorl(self, nodeType, update, hs, hc):
        self._onlyNode()
        g = self._g()
        idx = len(self.nodes)
        g.keccak(len(update))
        for f in range(4):
            g.sstore(self.st, ("node", idx, f), 1)
        g.sstore(self.st, ("nodes.len",), idx + 1)
        self.nodes.append(dict(nodeType=nodeType, prev=self.tail, next=0, height=self.ctx["block"],
                               updateHash=keccak256(update)))
        g.log(2, 64 + len(update) + 32)
        return idx + 1

    def confirmBorl(self, nid):
        self._onlyNode()
        g = self._g()
        n = self.nodes[nid - 1]
        g.sload(self.st, ("node", nid - 1, 0))
        if n["prev"] != self.tail:
            raise Revert("stale BORL node")
        if self.tail:
            self.nodes[self.tail - 1]["next"] = nid
            g.sstore(self.st, ("node", self.tail - 1, 0), nid + 1)
        self.tail = nid
        g.sstore(self.st, ("tail",), nid)
        if n["nodeType"] == 0:
            self.addrIns = nid
            g.sstore(self.st, ("addrIns",), nid)
        else:
            self.addrDel = nid
            g.sstore(self.st, ("addrDel",), nid)

    def nodeCount(self):
        return len(self.nodes)

    def getNode(self, nid):
        n = self.nodes[nid - 1]
        return (n["nodeType"], n["prev"], n["next"], n["height"], n["updateHash"])


_SIMS = {"AnonCertRegistry": AnonCertSim, "CertChainRegistry": CertChainSim, "ProcessRegistry": ProcessSim}


class MockBackend(Backend):
    name = "mock"
    gas_is_estimate = True

    def __init__(self, n_cas: int = 16, n_nodes: int = 4, rpc_delay_ms: float = 0.0):
        self._roles = ["admin"] + [f"ca{i}" for i in range(1, n_cas + 1)] + \
                      [f"node{i}" for i in range(1, n_nodes + 1)]
        self._addr = {r: "0x" + hashlib.sha256(r.encode()).hexdigest()[:40] for r in self._roles}
        self.block = 0
        self.rpc_delay_ms = rpc_delay_ms
        self.lock = threading.Lock()
        self.ctx = {"sender": None, "gas": Gas(), "time": self.chain_time(), "block": 0}

    def roles(self):
        return list(self._roles)

    def address_of(self, role):
        return self._addr[role]

    def chain_time(self) -> int:
        return int(time.time() * 1000)

    def block_number(self) -> int:
        return self.block

    def _delay(self):
        if self.rpc_delay_ms:
            time.sleep(self.rpc_delay_ms / 1000)

    def deploy(self, contract_name, ctor_args, sender="admin"):
        with self.lock:
            self.ctx.update(sender=self._addr[sender], gas=Gas(), time=self.chain_time(), block=self.block)
            inst = _SIMS[contract_name](self.ctx, *ctor_args)
            self.block += 1
        addr = "0x" + hashlib.sha256(f"{contract_name}{time.time()}".encode()).hexdigest()[:40]
        c = Contract(self, contract_name, addr, [])
        c.sim = inst
        return c

    def send(self, contract, sender, fn, args):
        self._delay()
        with self.lock:
            g = Gas()
            cd = _calldata_size(args)
            g.calldata(cd)
            self.block += 1
            self.ctx.update(sender=self._addr[sender], gas=g, time=self.chain_time(), block=self.block)
            try:
                out = getattr(contract.sim, fn)(*args)
                ok = True
            except Revert as e:
                out, ok = (str(e),), False
            if not isinstance(out, tuple):
                out = (out,)
            return Receipt(ok, g.used, self.block, out, calldata_bytes=cd)

    def call(self, contract, fn, args):
        self._delay()
        with self.lock:
            self.ctx.update(sender=None, gas=Gas(), time=self.chain_time(), block=self.block)
            attr = getattr(contract.sim, fn)
            if callable(attr):
                out = attr(*args)
            elif isinstance(attr, dict):  # public mapping getter
                out = attr.get(args[0], 0)
            else:  # public state variable getter
                out = attr
        return out
