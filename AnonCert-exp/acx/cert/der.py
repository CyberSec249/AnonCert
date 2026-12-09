"""Minimal DER encoder/decoder sufficient for the AnonCert certificate."""
from __future__ import annotations


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def set_(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def integer(v: int) -> bytes:
    if v == 0:
        return tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 8) // 8, "big")  # keeps a leading 0 when needed
    return tlv(0x02, b)


def octets(b: bytes) -> bytes:
    return tlv(0x04, b)


def bitstring(b: bytes) -> bytes:
    return tlv(0x03, b"\x00" + b)


def utf8(s: str) -> bytes:
    return tlv(0x0C, s.encode())


def gentime(s: str) -> bytes:
    return tlv(0x18, s.encode())


def explicit(n: int, inner: bytes) -> bytes:
    return tlv(0xA0 | n, inner)


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, bytes(out))


def parse(data: bytes, off: int = 0):
    """Return (tag, value, header_len, next_offset)."""
    tag = data[off]
    ln = data[off + 1]
    hl = 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(data[off + 2:off + 2 + k], "big")
        hl += k
    start = off + hl
    return tag, data[start:start + ln], hl, start + ln


def children(value: bytes):
    out, off = [], 0
    while off < len(value):
        tag, v, hl, nxt = parse(value, off)
        out.append((tag, v, value[off:nxt]))
        off = nxt
    return out


def to_int(v: bytes) -> int:
    return int.from_bytes(v, "big")
