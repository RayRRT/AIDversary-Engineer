"""Serializacion canonica y hashing. Base de la firma del alcance y de la
traza encadenada por hash. Determinista: mismas entradas, mismo hash.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """JSON canonico: claves ordenadas, sin espacios variables, UTF-8.

    Dos objetos equivalentes producen exactamente la misma cadena, para que su
    hash sea estable entre maquinas y ejecuciones.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hash_object(obj: Any) -> str:
    """Hash estable de un objeto serializable."""
    return sha256_hex(canonical_json(obj))


def hmac_sign(key: str, payload: str) -> str:
    """Firma HMAC-SHA256 en hex. En produccion la clave viene de un gestor de
    secretos; en fase 1 de una variable de entorno."""
    return hmac.new(key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def hmac_verify(key: str, payload: str, signature: str) -> bool:
    expected = hmac_sign(key, payload)
    return hmac.compare_digest(expected, signature)
