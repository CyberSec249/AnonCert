"""PROCESS baseline: revocation (Alg. 1-2), BORL update (Alg. 3-6),
and the privacy-preserving status check (Alg. 7) against node services.

Each blockchain node runs an HTTP service that answers XOR range queries over
its local CGBF. The CGBF of all node services is kept consistent by applying
the same confirmed BORL updates (here: the same in-memory object, which is
equivalent for latency and avoids duplicating ~30 MB per node).
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import threading
import time
import urllib.error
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
    protocol_version = "HTTP/1.1"  # persistent connections when the client keeps them open
    disable_nagle_algorithm = True  # headers and body are separate writes; avoid 40 ms delayed-ACK stalls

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


class _NodeHTTPServer(ThreadingHTTPServer):
    request_queue_size = 1024  # default is 5: bursts from many verifiers would be reset
    daemon_threads = True


class NodeService:
    """Node service as a thread of the current process (shares the live CGBF)."""

    def __init__(self, cgbf: CGBF, port: int):
        self.httpd = _NodeHTTPServer(("127.0.0.1", port), _Handler)
        self.httpd.cgbf = cgbf
        self.port = port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def node_main(cgbf: CGBF, port: int, ready):
    """Node service in its own process (entry point for multiprocessing)."""
    httpd = _NodeHTTPServer(("127.0.0.1", port), _Handler)
    httpd.cgbf = cgbf
    ready.set()
    httpd.serve_forever()


class ExternalNodeService:
    """Node service in a separate process, holding a snapshot of the CGBF. Used for
    throughput tests, so the node side does not share a Python interpreter with clients."""

    def __init__(self, cgbf: CGBF, port: int, ctx):
        ready = ctx.Event()
        self.proc = ctx.Process(target=node_main, args=(cgbf, port, ready), daemon=True)
        self.proc.start()
        if not ready.wait(60):
            raise RuntimeError(f"node service on port {port} did not start")
        self.port = port

    def stop(self):
        self.proc.terminate()
        self.proc.join(5)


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

    def start_external_nodes(self):
        """Move the node services to separate processes (snapshot of the current CGBF)."""
        import multiprocessing as mp

        for svc in self.services:
            svc.stop()
        ctx = mp.get_context("spawn")
        self.services = [ExternalNodeService(self.cgbf, port, ctx) for port in self.ports]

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
        return status_check(iss, self.cas[ca_index].pk,
                            lambda c: self.revocation_check(c, length, num, parallel), timer)

    def revocation_check(self, iss: PIssued, length: int = 200, num: int = 2, parallel: bool = True):
        """Alg. 7: k range queries, each split into num XOR shares sent to different nodes.

        Returns (revoked, bytes sent to the nodes)."""
        return revocation_check(revocation_status(iss.der), self.cgbf, self.ports, length, num,
                                self.pool if parallel else None)


def status_check(iss: PIssued, ca_pk, revocation_fn, timer: PhaseTimer = None):
    """Client-side status check; revocation_fn(iss) -> (revoked, query bytes)."""
    T = timer or PhaseTimer()
    with T.phase("ownership_proof"):
        nonce = os.urandom(16)
        sig = iss.key.sign(b"transcript" + nonce)
        if not ecdsa_verify(iss.key.pk, b"transcript" + nonce, sig):
            return False, "bad proof of possession", T
    with T.phase("signature"):
        cert = std_x509.load(iss.der)
        if not std_x509.verify_signature(cert, ca_pk):
            return False, "bad signature", T
    with T.phase("validity_period"):
        if std_x509.not_after(cert) < time.time():
            return False, "expired", T
    with T.phase("revocation_check"):
        revoked, T.query_bytes = revocation_fn(iss)
        if revoked:
            return False, "revoked", T
    return True, "valid", T


def revocation_check(rs: bytes, index, ports: list, length: int, num: int, pool=None, keepalive: bool = False):
    """index: CGBF or CGBFIndex (hash positions). Returns (revoked, bytes sent).
    keepalive: reuse one HTTP connection per node (used by the throughput test)."""
    query, _ = query_gen(rs, index, length, num)
    jobs = []
    for start, ln, pads in query:
        for pad in pads:
            port = ports[len(jobs) % len(ports)]
            jobs.append((port, start, ln, pad))
    sent = sum(8 + (ln + 7) // 8 for _p, _s, ln, _pad in jobs)
    if pool is not None:
        res = list(pool.map(lambda j: _post(*j, keepalive=keepalive), jobs))
    else:
        res = [_post(*j, keepalive=keepalive) for j in jobs]
    grouped = [res[i * num:(i + 1) * num] for i in range(len(query))]
    return restore(grouped) == rs, sent


_TLS = threading.local()
_RETRY = (ConnectionError, http.client.HTTPException, TimeoutError, OSError)


def _keepalive_post(port: int, body: bytes) -> bytes:
    conns = getattr(_TLS, "conns", None)
    if conns is None:
        conns = _TLS.conns = {}
    for attempt in range(3):
        conn = conns.get(port)
        try:
            if conn is None:
                conn = conns[port] = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.connect()
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.request("POST", "/", body, {"Content-Type": "application/json"})
            resp = conn.getresponse()
            return resp.read()
        except _RETRY:
            if conn is not None:
                conn.close()
            conns.pop(port, None)
            if attempt == 2:
                raise
            time.sleep(0.01 * (attempt + 1))


def _post(port: int, start: int, length: int, pad, keepalive: bool = False) -> bytes:
    body = json.dumps({"start": int(start), "len": int(length),
                       "pad": np.packbits(np.asarray(pad, dtype=np.uint8)).tobytes().hex()}).encode()
    if keepalive:
        return bytes.fromhex(json.loads(_keepalive_post(port, body))["res"])
    for attempt in range(3):
        req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return bytes.fromhex(json.loads(resp.read())["res"])
        except (ConnectionError, urllib.error.URLError):
            if attempt == 2:
                raise
            time.sleep(0.01 * (attempt + 1))


_ = cec
