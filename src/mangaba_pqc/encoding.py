"""Unambiguous length-prefixed encoding used by every wire format in the package."""
from __future__ import annotations

import base64
import json
import struct
from typing import Any

_MAX_PARTS = 4096


def pack(*parts: bytes) -> bytes:
    """Encode byte strings as ``u32 count || (u32 len || bytes)*``."""
    out = bytearray(struct.pack(">I", len(parts)))
    for part in parts:
        out += struct.pack(">I", len(part))
        out += part
    return bytes(out)


def unpack(data: bytes, expected: int | None = None) -> list[bytes]:
    """Inverse of :func:`pack`. Rejects truncation, trailing bytes and wrong arity."""
    if len(data) < 4:
        raise ValueError("truncated container")
    (count,) = struct.unpack_from(">I", data, 0)
    if count > _MAX_PARTS:
        raise ValueError("too many parts")
    if expected is not None and count != expected:
        raise ValueError(f"expected {expected} parts, got {count}")
    offset, parts = 4, []
    for _ in range(count):
        if offset + 4 > len(data):
            raise ValueError("truncated length")
        (length,) = struct.unpack_from(">I", data, offset)
        offset += 4
        if offset + length > len(data):
            raise ValueError("truncated part")
        parts.append(data[offset:offset + length])
        offset += length
    if offset != len(data):
        raise ValueError("trailing bytes")
    return parts


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON (sorted keys, no whitespace) for signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode(), validate=True)
