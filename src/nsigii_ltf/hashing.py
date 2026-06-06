from __future__ import annotations

import hashlib


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sha256_bytes(data: bytes | str) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).digest()


def compute_file_hash(payload: bytes, channels_hash: bytes) -> str:
    digest = hashlib.sha256()
    digest.update(payload)
    digest.update(channels_hash)
    return digest.hexdigest()
