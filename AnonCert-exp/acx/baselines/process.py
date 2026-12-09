"""PROCESS baseline: revocation (Alg. 1-2), BORL update (Alg. 3-6),
and the privacy-preserving status check (Alg. 7) against node services.

Each blockchain node runs an HTTP service that answers XOR range queries over
its local CGBF. The CGBF of all node services is kept consistent by applying
the same confirmed BORL updates (here: the same in-memory object, which is
equivalent for latency and avoids duplicating ~30 MB per node).
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec as cec

from ..cert import std_x509
from ..crypto.hashes import keccak256
from ..crypto.symm import EcdsaKey, ecdsa_verify
from ..filters.cgbf import CGBF, node_response, query_gen, restore, revocation_status
from ..util.timer import PhaseTimer


@dataclass
class PIssued:
    domain: str
    der: bytes
    rs: bytes
    key: EcdsaKey


class _Handler(BaseHTTPRequestHandler):
    cgbf: CGBF = None

    def log_message(self, *a):  # silence
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n))
        pad = np.unpackbits(np.frombuffer(bytes.fromhex(req["pad"]), dtype=np.uint8))[: req["len"]]
        res = node_response(self.server.cgbf, req["start"], req["len"], pad)
        body = json.dumps({"res": res.hex()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class NodeService:
    def __init__(self, cgbf: CGBF, port: int):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.httpd.cgbf = cgbf
        self.port = port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()


class ProcessSystem:
    def __init__(self, backend, n_cas: int, n_total: int, n_revoked_capacity: int, n_nodes: int = 4,
                 base_port: int = 18600, P: float = 1e-4):
        from ..filters.cgbf import m_for

        self.backend = backend
        self.cas = {j: std_x509.StdCA(f"PROCESS-CA-{j}") for j in range(1, n_cas + 1)}
        self.ca_keys = {j: EcdsaKey(self.cas[j].sk) for j in self.cas}
        nodes = [backend.address_of(f"node{i}") for i in range(1, n_nodes + 1)]
        self.contract = backend.deploy("ProcessRegistry", [nodes])
        self.cgbf = CGBF(m_for(n_revoked_capacity, P), 3)
        self.n_total = n_total
        self.n_nodes = n_nodes
        self.services = [NodeService(self.cgbf, base_port + i) for i in range(n_nodes)]
        self.ports = [s.port for s in self.services]
        self.pool = ThreadPoolExecutor(max_workers=32)
        self.borl_state = []

    def close(self):
        for s in self.services:
            s.stop()
        self.pool.shutdown(wait=False)

    def issue(self, domain: str, ca_index: int = 1) -> PIssued:
        key = EcdsaKey()
        der = self.cas[ca_index].issue(domain, key.pk)
        return PIssued(domain, der, revocation_status(der), key)

    # Algorithms 1-6 for a batch of certificates
    def revoke_batch(self, certs: list, ca_index: int = 1, leader: str = "node1"):
        T = PhaseTimer()
        with T.phase("ca_sign_revo"):
            revo = b"".join(int(std_x509.not_after(std_x509.load(c.der))).to_bytes(8, "big") + c.rs for c in certs)
            sig = self.ca_keys[ca_index].sign(f"CA{ca_index}".encode() + revo)
        with T.phase("node_verify_revo"):
            if not ecdsa_verify(self.ca_keys[ca_index].pk, f"CA{ca_index}".encode() + revo, sig):
                raise RuntimeError("bad revocation signature")
        r1 = self.contract.tx(leader, "submitRevocation", revo, sig)
        T.add("onchain_revocation_info", r1.latency_ms)
        with T.phase("cgbf_insert"):
            hs = keccak256(json.dumps(len(self.borl_state)).encode())
            hc = keccak256(bytes(self.cgbf.shares[:64].tobytes()))
            update = b""
            for c in certs:
                upd = self.cgbf.insert(c.rs)
                if upd is None:
                    continue
                for i, share in upd:
                    update += int(i).to_bytes(4, "big") + share
                self.borl_state.append(c.rs)
        r2 = self.contract.tx(leader, "submitBorl", 0, update, hs, hc)
        nid = int(self.backend.call(self.contract, "nodeCount", []))
        r3 = self.contract.tx(leader, "confirmBorl", nid)
        T.add("onchain_borl", r2.latency_ms + r3.latency_ms)
        T.gas = r1.gas_used + r2.gas_used + r3.gas_used
        T.bytes = len(revo) + len(sig) + len(update)
        return T

    # Certificate status check (Fig. 3, Alg. 7)
    def status_check(self, iss: PIssued, length: int = 200, num: int = 2, ca_index: int = 1,
                     timer: PhaseTimer = None, parallel: bool = True):
        T = timer or PhaseTimer()
        with T.phase("ownership_proof"):
            nonce = os.urandom(16)
            sig = iss.key.sign(b"transcript" + nonce)
            if not ecdsa_verify(iss.key.pk, b"transcript" + nonce, sig):
                return False, "bad proof of possession", T
        with T.phase("signature"):
            cert = std_x509.load(iss.der)
            if not std_x509.verify_signature(cert, self.cas[ca_index].pk):
                return False, "bad signature", T
        with T.phase("validity_period"):
            if std_x509.not_after(cert) < time.time():
                return False, "expired", T
        with T.phase("revocation_check"):
            revoked, T.query_bytes = self.revocation_check(iss, length, num, parallel)
            if revoked:
                return False, "revoked", T
        return True, "valid", T

    def revocation_check(self, iss: PIssued, length: int = 200, num: int = 2, parallel: bool = True):
        """Alg. 7: k range queries, each split into num XOR shares sent to different nodes.

        Returns (revoked, bytes sent to the nodes)."""
        rs = revocation_status(iss.der)
        query, _ = query_gen(rs, self.cgbf, length, num)
        jobs = []
        for start, ln, pads in query:
            for pad in pads:
                port = self.ports[len(jobs) % len(self.ports)]
                jobs.append((port, start, ln, pad))
        sent = sum(8 + (ln + 7) // 8 for _p, _s, ln, _pad in jobs)
        if parallel:
            res = list(self.pool.map(lambda j: _post(*j), jobs))
        else:
            res = [_post(*j) for j in jobs]
        grouped = [res[i * num:(i + 1) * num] for i in range(len(query))]
        return restore(grouped) == rs, sent


def _post(port: int, start: int, length: int, pad) -> bytes:
    body = json.dumps({"start": int(start), "len": int(length),
                       "pad": np.packbits(np.asarray(pad, dtype=np.uint8)).tobytes().hex()}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return bytes.fromhex(json.loads(resp.read())["res"])


_ = cec
