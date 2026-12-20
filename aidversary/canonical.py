"""Canonical serialization and hashing. The basis for the scope signature and
the hash-chained trace. Deterministic: same inputs, same hash.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Canonical JSON: sorted keys, no variable spacing, UTF-8.

    Two equivalent objects produce exactly the same string, so their hash is
    stable across machines and runs.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hash_object(obj: Any) -> str:
    """Stable hash of a serializable object."""
    return sha256_hex(canonical_json(obj))


def hmac_sign(key: str, payload: str) -> str:
    """HMAC-SHA256 signature in hex. In production the key comes from a secrets
    manager; in phase 1 from an environment variable."""
    return hmac.new(key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def hmac_verify(key: str, payload: str, signature: str) -> bool:
    expected = hmac_sign(key, payload)
    return hmac.compare_digest(expected, signature)
