"""Minimal Solidity ABI encoder for constructor arguments.

``Bcos3Client.deploy`` does not encode constructor arguments, so they are
appended to the bytecode here. Supports uint*/int*, bool, address, bytes32,
dynamic ``bytes``/``string`` and dynamic arrays of static types (e.g. address[]).
Also used to report the calldata size of a transaction on FISCO BCOS.
"""
from __future__ import annotations


def _word(v: int) -> bytes:
    return (v % (1 << 256)).to_bytes(32, "big")


def _static(t: str, v) -> bytes:
    if t.startswith("uint") or t.startswith("int"):
        return _word(int(v))
    if t == "bool":
        return _word(1 if v else 0)
    if t == "address":
        return _word(int(v, 16) if isinstance(v, str) else int.from_bytes(v, "big"))
    if t == "bytes32":
        b = bytes.fromhex(v[2:] if v.startswith("0x") else v) if isinstance(v, str) else bytes(v)
        return b.ljust(32, b"\x00")
    raise ValueError(f"unsupported static type {t}")


def _dynamic_bytes(v) -> bytes:
    b = v.encode() if isinstance(v, str) else bytes(v)
    return _word(len(b)) + b + b"\x00" * ((-len(b)) % 32)


def encode(types: list, values: list) -> bytes:
    heads, tails = [], []
    head_len = 32 * len(types)
    for t, v in zip(types, values):
        if t.endswith("[]") or t in ("bytes", "string"):
            offset = head_len + sum(len(x) for x in tails)
            heads.append(_word(offset))
            if t in ("bytes", "string"):
                tails.append(_dynamic_bytes(v))
            else:
                tails.append(_word(len(v)) + b"".join(_static(t[:-2], x) for x in v))
        else:
            heads.append(_static(t, v))
    return b"".join(heads) + b"".join(tails)


def function_types(abi: list, fn: str) -> list:
    for item in abi:
        if item.get("type") == "function" and item.get("name") == fn:
            return [i["type"] for i in item.get("inputs", [])]
    raise KeyError(fn)


def calldata_size(abi: list, fn: str, args: list) -> int:
    """4-byte selector + ABI-encoded arguments."""
    return 4 + len(encode(function_types(abi, fn), args))


def constructor_types(abi: list) -> list:
    for item in abi:
        if item.get("type") == "constructor":
            return [i["type"] for i in item.get("inputs", [])]
    return []
