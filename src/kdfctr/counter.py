"""NIST SP 800-108 counter mode key derivation with HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac

_MAX_KEY = 4096
_MAX_LABEL = 255
_MAX_CONTEXT = 1023
_MIN_LENGTH = 1
_MAX_LENGTH = 1024


def derive(key, label, context, length_bytes):
    """Derive ``length_bytes`` bytes with the counter mode KDF.

    Each block's MAC input is::

        counter(4 bytes, big-endian) || label || 0x00 || context || L(4 bytes, big-endian)

    where ``L`` is the requested output length in bits. Blocks are
    concatenated and the result is truncated to ``length_bytes``.
    """
    if not isinstance(key, (bytes, bytearray)):
        raise ValueError("invalid key")
    if len(key) == 0 or len(key) > _MAX_KEY:
        raise ValueError("invalid key length")
    if not isinstance(label, (bytes, bytearray)):
        raise ValueError("invalid label")
    if len(label) > _MAX_LABEL:
        raise ValueError("invalid label length")
    if not isinstance(context, (bytes, bytearray)):
        raise ValueError("invalid context")
    if len(context) > _MAX_CONTEXT:
        raise ValueError("invalid context length")
    if not isinstance(length_bytes, int) or isinstance(length_bytes, bool):
        raise ValueError("invalid output length")
    if length_bytes < _MIN_LENGTH or length_bytes > _MAX_LENGTH:
        raise ValueError("output length out of range")

    length_field = (length_bytes * 8).to_bytes(4, "big")
    output = bytearray()
    counter = 1
    while len(output) < length_bytes:
        message = (
            counter.to_bytes(4, "big")
            + bytes(label)
            + b"\x00"
            + bytes(context)
            + length_field
        )
        output.extend(
            hmac.new(bytes(key), message, hashlib.sha256).digest()
        )
        counter += 1
    return bytes(output[:length_bytes])
