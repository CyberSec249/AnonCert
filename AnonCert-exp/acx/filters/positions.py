"""Index derivation shared by the Python filters and the Solidity contracts.

For element x (bytes32) and hash index i:
    word_g = keccak256(x || uint8(g)),  g = i // 8
    p_i    = ((word_g >> (32 * (i % 8))) & 0xffffffff) % size
This equals the contract expression
    uint256(keccak256(abi.encodePacked(x, uint8(i / 8)))) >> (32 * (i % 8))
so off-chain snapshots and on-chain state agree bit for bit.
"""
from __future__ import annotations

from ..crypto.hashes import keccak256


def positions(x: bytes, count: int, size: int) -> list:
    out, word = [], 0
    for i in range(count):
        if i % 8 == 0:
            word = int.from_bytes(keccak256(x + bytes([i // 8])), "big")
        out.append(((word >> (32 * (i % 8))) & 0xFFFFFFFF) % size)
    return out
