"""FROST(P-256, SHA-256) as specified in RFC 9591, plus a Pedersen-style
DKG with Schnorr proofs of knowledge (Komlo & Goldberg, SAC 2020).

Signatures are encoded as SerializeElement(R) || SerializeScalar(z) (65 bytes).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import ec
from .hashes import hash_to_scalar, sha256

CONTEXT = b"FROST-P256-SHA256-v1"


def H1(m: bytes) -> int:
    return hash_to_scalar(m, CONTEXT + b"rho")


def H2(m: bytes) -> int:
    return hash_to_scalar(m, CONTEXT + b"chal")


def H3(m: bytes) -> int:
    return hash_to_scalar(m, CONTEXT + b"nonce")


def H4(m: bytes) -> bytes:
    return sha256(CONTEXT + b"msg", m)


def H5(m: bytes) -> bytes:
    return sha256(CONTEXT + b"com", m)


def nonce_generate(secret: int, random_bytes: bytes | None = None) -> int:
    rb = os.urandom(32) if random_bytes is None else random_bytes
    return H3(rb + ec.scalar_bytes(secret))


@dataclass
class Nonces:
    hiding: int
    binding: int


@dataclass
class Commitment:
    identifier: int
    hiding: tuple
    binding: tuple


def commit(sk_i: int, identifier: int, hiding_rand: bytes | None = None,
           binding_rand: bytes | None = None):
    hn = nonce_generate(sk_i, hiding_rand)
    bn = nonce_generate(sk_i, binding_rand)
    return Nonces(hn, bn), Commitment(identifier, ec.mul_base(hn), ec.mul_base(bn))


def encode_commitment_list(clist):
    out = b""
    for c in sorted(clist, key=lambda c: c.identifier):
        out += ec.scalar_bytes(c.identifier) + ec.encode(c.hiding) + ec.encode(c.binding)
    return out


def binding_factors(group_pk, clist, msg: bytes) -> dict:
    prefix = ec.encode(group_pk) + H4(msg) + H5(encode_commitment_list(clist))
    return {c.identifier: H1(prefix + ec.scalar_bytes(c.identifier))
            for c in sorted(clist, key=lambda c: c.identifier)}


def group_commitment(clist, bfs):
    R = None
    for c in clist:
        R = ec.add(R, ec.add(c.hiding, ec.mul(bfs[c.identifier], c.binding)))
    return R


def challenge(R, group_pk, msg: bytes) -> int:
    return H2(ec.encode(R) + ec.encode(group_pk) + msg)


def lagrange(identifiers, x_i: int) -> int:
    num, den = 1, 1
    for x_j in identifiers:
        if x_j == x_i:
            continue
        num = num * x_j % ec.N
        den = den * (x_j - x_i) % ec.N
    return num * pow(den, -1, ec.N) % ec.N


def sign_share(identifier: int, sk_i: int, group_pk, nonces: Nonces, msg: bytes, clist) -> int:
    bfs = binding_factors(group_pk, clist, msg)
    R = group_commitment(clist, bfs)
    lam = lagrange([c.identifier for c in clist], identifier)
    c = challenge(R, group_pk, msg)
    return (nonces.hiding + nonces.binding * bfs[identifier] + lam * sk_i * c) % ec.N


def verify_share(identifier: int, pk_i, sig_share: int, clist, group_pk, msg: bytes) -> bool:
    bfs = binding_factors(group_pk, clist, msg)
    R = group_commitment(clist, bfs)
    comm = next(c for c in clist if c.identifier == identifier)
    lam = lagrange([c.identifier for c in clist], identifier)
    c = challenge(R, group_pk, msg)
    lhs = ec.mul_base(sig_share)
    rhs = ec.add(ec.add(comm.hiding, ec.mul(bfs[identifier], comm.binding)), ec.mul(c * lam % ec.N, pk_i))
    return lhs == rhs


def aggregate(clist, msg: bytes, group_pk, sig_shares: dict) -> bytes:
    bfs = binding_factors(group_pk, clist, msg)
    R = group_commitment(clist, bfs)
    z = sum(sig_shares.values()) % ec.N
    return ec.encode(R) + ec.scalar_bytes(z)


def verify(group_pk, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 65:
        return False
    try:
        R = ec.decode(sig[:33])
    except ValueError:
        return False
    z = int.from_bytes(sig[33:], "big")
    if z >= ec.N:
        return False
    c = challenge(R, group_pk, msg)
    return ec.mul_base(z) == ec.add(R, ec.mul(c, group_pk))


# ----------------------------------------------------------------------------
# Distributed key generation (Pedersen DKG with Schnorr PoK, FROST paper Fig. 1)
# ----------------------------------------------------------------------------
@dataclass
class DKGParticipant:
    identifier: int
    t: int
    coeffs: list = field(default_factory=list)
    commitments: list = field(default_factory=list)
    pok: tuple = None
    received: dict = field(default_factory=dict)
    secret_share: int = 0

    def round1(self, context: bytes = b"AnonCert-DKG"):
        self.coeffs = [ec.random_scalar() for _ in range(self.t)]
        self.commitments = [ec.mul_base(a) for a in self.coeffs]
        k = ec.random_scalar()
        R = ec.mul_base(k)
        c = _dkg_challenge(self.identifier, context, self.commitments[0], R)
        mu = (k + self.coeffs[0] * c) % ec.N
        self.pok = (R, mu)
        return self.commitments, self.pok

    def share_for(self, other_id: int) -> int:
        x, acc = other_id, 0
        for a in reversed(self.coeffs):
            acc = (acc * x + a) % ec.N
        return acc


def _dkg_challenge(identifier: int, context: bytes, phi0, R) -> int:
    return hash_to_scalar(ec.scalar_bytes(identifier) + context + ec.encode(phi0) + ec.encode(R),
                          CONTEXT + b"dkg")


def verify_pok(identifier: int, commitments, pok, context: bytes = b"AnonCert-DKG") -> bool:
    R, mu = pok
    c = _dkg_challenge(identifier, context, commitments[0], R)
    return R == ec.sub(ec.mul_base(mu), ec.mul(c, commitments[0]))


def verify_dkg_share(receiver_id: int, share: int, commitments) -> bool:
    rhs, xpow = None, 1
    for phi in commitments:
        rhs = ec.add(rhs, ec.mul(xpow, phi))
        xpow = xpow * receiver_id % ec.N
    return ec.mul_base(share) == rhs


def run_dkg(n: int, t: int):
    """Run the DKG among identifiers 1..n in-process.

    Returns (group_public_key, {id: secret_share}, {id: public_share}).
    """
    parts = {i: DKGParticipant(i, t) for i in range(1, n + 1)}
    broadcasts = {i: p.round1() for i, p in parts.items()}
    for i, (comms, pok) in broadcasts.items():
        if not verify_pok(i, comms, pok):
            raise RuntimeError(f"DKG: invalid proof of knowledge from {i}")
    for i, p in parts.items():
        for j in parts:
            share = p.share_for(j)
            if not verify_dkg_share(j, share, broadcasts[i][0]):
                raise RuntimeError(f"DKG: invalid share from {i} to {j}")
            parts[j].received[i] = share
    shares, pub_shares = {}, {}
    for j, p in parts.items():
        p.secret_share = sum(p.received.values()) % ec.N
        shares[j] = p.secret_share
        pub_shares[j] = ec.mul_base(p.secret_share)
    group_pk = None
    for comms, _ in broadcasts.values():
        group_pk = ec.add(group_pk, comms[0])
    return group_pk, shares, pub_shares


def trusted_dealer_keygen(n: int, t: int, secret: int | None = None, coeffs=None):
    s = ec.random_scalar() if secret is None else secret
    cs = [ec.random_scalar() for _ in range(t - 1)] if coeffs is None else coeffs
    poly = [s] + list(cs)
    shares = {}
    for i in range(1, n + 1):
        acc = 0
        for a in reversed(poly):
            acc = (acc * i + a) % ec.N
        shares[i] = acc
    pub = {i: ec.mul_base(v) for i, v in shares.items()}
    return ec.mul_base(s), shares, pub
