from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from nsigii_ltf.constants import NSIGII_FOOTER_MAGIC, NSIGII_MAGIC
from nsigii_ltf.core import extract_file, inspect_file, link_artifacts, resolve_topology, verify_file, wrap_file


def test_roundtrip_text(tmp_path: Path) -> None:
    source = tmp_path / "hello.txt"
    source.write_text("hello world\n", encoding="utf-8")

    artifact = wrap_file(source)
    info = inspect_file(artifact)
    result = verify_file(artifact)
    restored = extract_file(artifact)

    assert artifact.suffix == ".nsigii"
    assert info.header.original_filename == "hello.txt"
    assert info.footer.final_hash
    assert result.consensus == "YES"
    assert restored.output_path.read_text(encoding="utf-8") == "hello world\n"


def test_roundtrip_binary(tmp_path: Path) -> None:
    source = tmp_path / "blob.bin"
    payload = bytes(range(256))
    source.write_bytes(payload)

    artifact = wrap_file(source)
    restored = extract_file(artifact, output_path=tmp_path / "restored.bin")
    assert restored.output_path.read_bytes() == payload


def test_footer_signature_and_magic(tmp_path: Path) -> None:
    source = tmp_path / "payload.txt"
    source.write_text("footer", encoding="utf-8")
    artifact = wrap_file(source)
    data = bytearray(artifact.read_bytes())
    footer_pos = data.rfind(NSIGII_FOOTER_MAGIC)
    assert footer_pos >= 0
    signature_offset = footer_pos + 8 + 8 + 64
    data[signature_offset : signature_offset + 7] = b"sigtest"
    artifact.write_bytes(data)

    info = inspect_file(artifact)
    assert info.footer.signature == "sigtest"
    assert verify_file(artifact).consensus == "YES"


def test_missing_footer_magic_fails(tmp_path: Path) -> None:
    source = tmp_path / "payload.txt"
    source.write_text("footerless", encoding="utf-8")
    artifact = wrap_file(source)
    data = artifact.read_bytes().replace(NSIGII_FOOTER_MAGIC, b"BADSIGII", 1)
    artifact.write_bytes(data)
    with pytest.raises(ValueError, match="footer not found"):
        inspect_file(artifact)


def test_corrupted_final_hash_detected(tmp_path: Path) -> None:
    source = tmp_path / "payload.txt"
    source.write_text("tamper", encoding="utf-8")
    artifact = wrap_file(source)
    data = bytearray(artifact.read_bytes())
    footer_pos = data.rfind(NSIGII_FOOTER_MAGIC)
    final_hash_offset = footer_pos + 8 + 8
    data[final_hash_offset] = ord("0") if data[final_hash_offset] != ord("0") else ord("1")
    artifact.write_bytes(data)
    result = verify_file(artifact)
    assert result.final_hash_match is False
    assert result.consensus in {"MAYBE", "NO"}


def test_bad_magic_detected(tmp_path: Path) -> None:
    source = tmp_path / "payload.txt"
    source.write_text("bad magic", encoding="utf-8")
    artifact = wrap_file(source)
    data = bytearray(artifact.read_bytes())
    data[:7] = b"BADSIG!"
    artifact.write_bytes(data)
    with pytest.raises(ValueError, match="Not a valid NSIGII file"):
        inspect_file(artifact)


def test_broken_rwx_chain_detected(tmp_path: Path) -> None:
    source = tmp_path / "payload.txt"
    source.write_text("rwx", encoding="utf-8")
    artifact = wrap_file(source)
    info = inspect_file(artifact)
    data = bytearray(artifact.read_bytes())
    rwx_offset = info.segment_table_offset + 33 + 64
    data[rwx_offset] = 0
    artifact.write_bytes(data)
    result = verify_file(artifact)
    assert result.rwx_chain_valid is False


def test_link_and_topology(tmp_path: Path) -> None:
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text("a", encoding="utf-8")
    b.write_text("b", encoding="utf-8")
    aa = wrap_file(a)
    bb = wrap_file(b)
    artifacts = link_artifacts([aa, bb, tmp_path / "missing.nsigii"])
    assert resolve_topology(artifacts) == "NOSIGNAL"


def test_cli_help_and_flow(tmp_path: Path) -> None:
    source = tmp_path / "cli.txt"
    source.write_text("cli", encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

    help_result = subprocess.run([sys.executable, "-m", "nsigii_ltf.cli", "--help"], capture_output=True, text=True, check=True, env=env)
    assert "nsigii-ltf" in help_result.stdout

    wrap_result = subprocess.run([sys.executable, "-m", "nsigii_ltf.cli", "wrap", str(source)], capture_output=True, text=True, check=True, env=env)
    artifact = Path(wrap_result.stdout.strip())
    inspect_result = subprocess.run([sys.executable, "-m", "nsigii_ltf.cli", "inspect", str(artifact)], capture_output=True, text=True, check=True, env=env)
    verify_result = subprocess.run([sys.executable, "-m", "nsigii_ltf.cli", "verify", str(artifact)], capture_output=True, text=True, check=True, env=env)
    topology_result = subprocess.run([sys.executable, "-m", "nsigii_ltf.cli", "topology", str(artifact)], capture_output=True, text=True, check=True, env=env)

    assert json.loads(inspect_result.stdout)["header"]["original_filename"] == "cli.txt"
    assert json.loads(verify_result.stdout)["consensus"] == "YES"
    topology_payload = json.loads(topology_result.stdout)
    assert topology_payload["topology"] == "SIGNAL"
    assert topology_payload["consensus"] == "YES"
    assert len(topology_payload["channels"]) == 3


def test_python_example_runs_from_checkout() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, str(repo_root / "examples" / "python_example.py")],
        capture_output=True,
        text=True,
        check=True,
        cwd=repo_root,
    )
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 2
    assert "'original_filename': 'sample.txt'" in lines[0]
    assert "'consensus': 'YES'" in lines[1]


def test_decode_script_extracts_payload(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    source = tmp_path / "movie.mp4"
    payload = b"\x00\x00\x00\x20ftyp" + b"payload-bytes"
    source.write_bytes(payload)
    artifact = wrap_file(source)

    result = subprocess.run(
        [sys.executable, str(repo_root / "decode.py"), str(artifact)],
        capture_output=True,
        text=True,
        check=True,
        cwd=repo_root,
    )

    extracted = repo_root / "decoded" / "movie.mp4"
    assert extracted.read_bytes() == payload
    assert "Consensus: YES" in result.stdout


def test_detects_jpeg_as_binary(tmp_path: Path) -> None:
    source = tmp_path / "image.jpg"
    source.write_bytes(bytes([0xFF, 0xD8, 0xFF, 0xE0]) + b"JFIF" + b"\x00" * 16)
    artifact = wrap_file(source)
    info = inspect_file(artifact)
    assert info.header.format_hint == "binary"


def test_manual_ts_layout_fixture_is_readable(tmp_path: Path) -> None:
    source = tmp_path / "fixture.bin"
    source.write_bytes(b"fixture")
    artifact = wrap_file(source)
    data = artifact.read_bytes()
    assert data[:7] == NSIGII_MAGIC
    assert data[-(8 + 8 + 64 + 64) :].startswith(NSIGII_FOOTER_MAGIC)
    info = inspect_file(artifact)
    assert info.header.version == "7.0.0"


def test_truncated_final_hash_fails_bounds(tmp_path: Path) -> None:
    source = tmp_path / "truncated.bin"
    source.write_bytes(b"truncate")
    artifact = wrap_file(source)
    data = artifact.read_bytes()[:-10]
    artifact.write_bytes(data)
    with pytest.raises(Exception):
        inspect_file(artifact)
