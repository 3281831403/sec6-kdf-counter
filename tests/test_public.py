"""Public contract tests for the counter mode KDF."""

from __future__ import annotations

import hashlib
import hmac

from kdfctr import derive


def _expected(key, label, context, length):
    output = b""
    counter = 1
    bits = length * 8
    while len(output) < length:
        message = (
            counter.to_bytes(4, "big")
            + label
            + b"\x00"
            + context
            + bits.to_bytes(4, "big")
        )
        output += hmac.new(key, message, hashlib.sha256).digest()
        counter += 1
    return output[:length]


KEY = b"master-key-material"


def test_single_block_vector() -> None:
    assert derive(KEY, b"enc", b"", 32) == _expected(KEY, b"enc", b"", 32)


def test_two_block_vector() -> None:
    assert derive(KEY, b"enc", b"session", 64) == _expected(
        KEY, b"enc", b"session", 64
    )


def test_label_and_context_are_bound() -> None:
    assert derive(KEY, b"mac", b"context-1", 32) == _expected(
        KEY, b"mac", b"context-1", 32
    )


def test_partial_block_is_truncated() -> None:
    assert derive(KEY, b"iv", b"", 48) == _expected(KEY, b"iv", b"", 48)


def test_odd_length_output() -> None:
    assert derive(KEY, b"enc", b"x", 33) == _expected(KEY, b"enc", b"x", 33)