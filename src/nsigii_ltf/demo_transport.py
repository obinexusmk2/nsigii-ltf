from __future__ import annotations

import socket
from pathlib import Path

from .core import extract_file, verify_file

DEFAULT_CHANNELS = {
    "ch0": ("127.0.0.1", 7001),
    "ch1": ("127.0.0.2", 7002),
    "ch2": ("127.0.0.3", 7003),
}


def parse_endpoint(value: str) -> tuple[str, int]:
    host, port = value.rsplit(":", 1)
    return host, int(port)


def send_artifact(path: str | Path, ch0: tuple[str, int], ch1: tuple[str, int], ch2: tuple[str, int]) -> dict:
    data = Path(path).resolve().read_bytes()
    received = _roundtrip(data, ch0)
    relayed = _roundtrip(received, ch1)
    verified = _roundtrip(relayed, ch2)
    temp_path = Path(path).resolve().with_suffix(".transport-copy.nsigii")
    temp_path.write_bytes(verified)
    result = verify_file(temp_path)
    return {
        "artifact": str(Path(path).resolve()),
        "copy": str(temp_path),
        "channels": {"ch0": ch0, "ch1": ch1, "ch2": ch2},
        "verification": result.to_dict(),
    }


def receive_and_extract(path: str | Path, output_path: str | Path | None = None) -> dict:
    extracted = extract_file(path, output_path=output_path)
    return extracted.to_dict()


def _roundtrip(payload: bytes, endpoint: tuple[str, int]) -> bytes:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(endpoint)
    listener.listen(1)

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(endpoint)
    conn, _ = listener.accept()
    try:
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        data = bytearray()
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)
    finally:
        conn.close()
        client.close()
        listener.close()
