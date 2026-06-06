from __future__ import annotations

import json
import struct
import time
import uuid
from dataclasses import asdict
from pathlib import Path

from .constants import (
    BYTE_TO_CLASS,
    BYTE_TO_CONSENSUS,
    BYTE_TO_FORMAT,
    BYTE_TO_HR,
    CHANNEL_COUNT,
    CLASS_TO_BYTE,
    CONSENSUS_TO_BYTE,
    CREATED_AT_LENGTH,
    FILE_ID_LENGTH,
    FOOTER_SIZE,
    FORMAT_HINT_LENGTH,
    FORMAT_TO_BYTE,
    HASH_HEX_LENGTH,
    HR_TO_BYTE,
    NSIGII_FOOTER_MAGIC,
    NSIGII_MAGIC,
    NSIGII_VERSION,
    ORIGINAL_FILENAME_LENGTH,
    RWX_CHAIN,
    SEGMENT_ENTRY_SIZE,
    SIGNATURE_LENGTH,
    TRIDENT_SEGMENT_COUNT,
    VERIFICATION_BLOCK_SIZE,
)
from .format_detection import detect_format_hint
from .hashing import compute_file_hash, sha256, sha256_bytes
from .models import (
    ExtractResult,
    InspectResult,
    LinkedArtifact,
    NSIGIIChannel,
    NSIGIIContainer,
    NSIGIIFooter,
    NSIGIIHeader,
    NSIGIISegment,
    NSIGIIVerification,
    VerifyResult,
)


def _pad_string(value: str | None, length: int) -> bytes:
    raw = (value or "").encode("utf-8")[:length]
    return raw + (b"\x00" * (length - len(raw)))


def _read_padded_string(data: bytes, start: int, length: int) -> str:
    return data[start : start + length].split(b"\x00", 1)[0].decode("utf-8", errors="strict")


def _serialize_header(header: NSIGIIHeader) -> tuple[bytearray, int, int, int]:
    buf = bytearray(512)
    offset = 0
    buf[offset : offset + 7] = _pad_string(header.magic, 7)
    offset += 7
    major, minor, patch = (int(part) for part in header.version.split("."))
    buf[offset : offset + 4] = struct.pack("<BBBB", major, minor, patch, FORMAT_TO_BYTE[header.format_hint])
    offset += 4
    buf[offset] = 0
    offset += 1
    header_size_offset = offset
    struct.pack_into("<I", buf, offset, 0)
    offset += 4
    struct.pack_into("<Q", buf, offset, header.payload_size)
    offset += 8
    buf[offset] = CHANNEL_COUNT
    offset += 1
    channel_table_offset_pos = offset
    struct.pack_into("<Q", buf, offset, 0)
    offset += 8
    segment_table_offset_pos = offset
    struct.pack_into("<Q", buf, offset, 0)
    offset += 8
    payload_offset_pos = offset
    struct.pack_into("<Q", buf, offset, 0)
    offset += 8
    for value, length in (
        (header.payload_hash, HASH_HEX_LENGTH),
        (header.file_id, FILE_ID_LENGTH),
        (header.created_at, CREATED_AT_LENGTH),
        (header.original_filename, ORIGINAL_FILENAME_LENGTH),
        (header.format_hint, FORMAT_HINT_LENGTH),
    ):
        buf[offset : offset + length] = _pad_string(value, length)
        offset += length
    struct.pack_into("<I", buf, header_size_offset, offset)
    return buf[:offset], channel_table_offset_pos, segment_table_offset_pos, payload_offset_pos


def _build_channels(payload_hash: str) -> list[NSIGIIChannel]:
    return [
        NSIGIIChannel(0, "TRANSMIT", payload_hash, "SIGNAL"),
        NSIGIIChannel(1, "RECEIVE", payload_hash, "SIGNAL"),
        NSIGIIChannel(2, "VERIFY", payload_hash, "SIGNAL"),
    ]


def _serialize_channels(channels: list[NSIGIIChannel]) -> bytes:
    parts = bytearray()
    for channel in channels:
        role = channel.role.encode("utf-8")
        parts.extend(struct.pack("<BB", channel.id, len(role)))
        parts.extend(role)
        parts.extend(_pad_string(channel.hash, HASH_HEX_LENGTH))
        parts.extend(struct.pack("<B", CLASS_TO_BYTE[channel.state]))
    return bytes(parts)


def _build_segments(payload_offset: int, payload_size: int, payload_hash: str) -> list[NSIGIISegment]:
    now = time.time_ns()
    return [
        NSIGIISegment(0, 0, now, payload_offset, payload_size, payload_hash, RWX_CHAIN[0], "SIGNAL"),
        NSIGIISegment(1, 1, now + 1, payload_offset, payload_size, payload_hash, RWX_CHAIN[1], "SIGNAL"),
        NSIGIISegment(2, 2, now + 2, payload_offset, payload_size, payload_hash, RWX_CHAIN[2], "SIGNAL"),
    ]


def _serialize_segments(segments: list[NSIGIISegment]) -> bytes:
    buf = bytearray(len(segments) * SEGMENT_ENTRY_SIZE)
    offset = 0
    for segment in segments:
        struct.pack_into(
            "<QBQQQ",
            buf,
            offset,
            segment.segment_id,
            segment.channel_id,
            segment.timestamp_ns,
            segment.payload_offset,
            segment.payload_size,
        )
        offset += 33
        buf[offset : offset + HASH_HEX_LENGTH] = _pad_string(segment.payload_hash, HASH_HEX_LENGTH)
        offset += HASH_HEX_LENGTH
        struct.pack_into("<BB", buf, offset, segment.rwx_flags, CLASS_TO_BYTE[segment.state])
        offset += 2
        offset += 2
    return bytes(buf)


def _build_verification(payload_hash: str) -> NSIGIIVerification:
    return NSIGIIVerification(2, payload_hash, payload_hash, payload_hash, "YES", 1.0, "VERIFY")


def _serialize_verification(verification: NSIGIIVerification) -> bytes:
    buf = bytearray(VERIFICATION_BLOCK_SIZE)
    offset = 0
    struct.pack_into("<Q", buf, offset, verification.segment_id)
    offset += 8
    for value in (verification.transmit_hash, verification.receive_hash, verification.verify_hash):
        buf[offset : offset + HASH_HEX_LENGTH] = _pad_string(value, HASH_HEX_LENGTH)
        offset += HASH_HEX_LENGTH
    struct.pack_into(
        "<BfB",
        buf,
        offset,
        CONSENSUS_TO_BYTE[verification.consensus],
        verification.consensus_score,
        HR_TO_BYTE[verification.human_rights_tag],
    )
    return bytes(buf)


def _serialize_footer(footer: NSIGIIFooter) -> bytes:
    buf = bytearray(FOOTER_SIZE)
    offset = 0
    buf[offset : offset + 8] = NSIGII_FOOTER_MAGIC
    offset += 8
    struct.pack_into("<Q", buf, offset, footer.segment_count)
    offset += 8
    buf[offset : offset + HASH_HEX_LENGTH] = _pad_string(footer.final_hash, HASH_HEX_LENGTH)
    offset += HASH_HEX_LENGTH
    buf[offset : offset + SIGNATURE_LENGTH] = _pad_string(footer.signature, SIGNATURE_LENGTH)
    return bytes(buf)


def wrap_file(
    path: str | Path,
    *,
    output_path: str | Path | None = None,
    format_hint: str | None = None,
    original_filename: str | None = None,
    file_id: str | None = None,
) -> Path:
    source = Path(path).resolve()
    payload = source.read_bytes()
    payload_hash = sha256(payload)
    header = NSIGIIHeader(
        magic="NSIGII",
        version=NSIGII_VERSION,
        file_id=file_id or str(uuid.uuid4()),
        created_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z",
        original_filename=original_filename or source.name,
        format_hint=(format_hint or detect_format_hint(payload)),  # type: ignore[arg-type]
        payload_size=len(payload),
        payload_hash=payload_hash,
    )

    header_bytes, channel_offset_pos, segment_offset_pos, payload_offset_pos = _serialize_header(header)
    channels = _build_channels(payload_hash)
    channels_bytes = _serialize_channels(channels)
    segments = _build_segments(0, len(payload), payload_hash)
    segments_bytes = _serialize_segments(segments)
    verification = _build_verification(payload_hash)
    verification_bytes = _serialize_verification(verification)

    channel_table_offset = len(header_bytes)
    segment_table_offset = channel_table_offset + len(channels_bytes)
    payload_offset = segment_table_offset + len(segments_bytes) + len(verification_bytes)

    struct.pack_into("<Q", header_bytes, channel_offset_pos, channel_table_offset)
    struct.pack_into("<Q", header_bytes, segment_offset_pos, segment_table_offset)
    struct.pack_into("<Q", header_bytes, payload_offset_pos, payload_offset)

    for segment in segments:
        segment.payload_offset = payload_offset
    segments_bytes = _serialize_segments(segments)

    final_hash = compute_file_hash(payload, sha256_bytes(channels_bytes))
    footer = NSIGIIFooter(segment_count=len(segments), final_hash=final_hash, signature=None)
    footer_bytes = _serialize_footer(footer)

    out = bytes(header_bytes) + channels_bytes + segments_bytes + verification_bytes + payload + footer_bytes
    destination = Path(output_path).resolve() if output_path else source.with_suffix(source.suffix + ".nsigii")
    destination.write_bytes(out)
    return destination


def inspect_file(path: str | Path) -> InspectResult:
    artifact = Path(path).resolve()
    data = artifact.read_bytes()
    if data[:6] != NSIGII_MAGIC[:6]:
        raise ValueError("Not a valid NSIGII file")

    footer_pos = data.rfind(NSIGII_FOOTER_MAGIC)
    if footer_pos < 0:
        raise ValueError("NSIGII footer not found")
    if footer_pos + FOOTER_SIZE > len(data):
        raise ValueError("NSIGII footer is truncated")

    offset = 7
    major, minor, patch, fmt_byte = struct.unpack_from("<BBBB", data, offset)
    offset += 4
    offset += 1
    header_size = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    payload_size = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    channel_count = data[offset]
    offset += 1
    channel_table_offset = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    segment_table_offset = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    payload_offset = struct.unpack_from("<Q", data, offset)[0]
    offset += 8

    _validate_size("header_size", header_size, len(data))
    _validate_offset("channel_table_offset", channel_table_offset, len(data))
    _validate_offset("segment_table_offset", segment_table_offset, len(data))
    _validate_offset("payload_offset", payload_offset, len(data))
    _validate_bounds("payload", payload_offset, payload_size, len(data))

    payload_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
    offset += HASH_HEX_LENGTH
    file_id = _read_padded_string(data, offset, FILE_ID_LENGTH)
    offset += FILE_ID_LENGTH
    created_at = _read_padded_string(data, offset, CREATED_AT_LENGTH)
    offset += CREATED_AT_LENGTH
    original_filename = _read_padded_string(data, offset, ORIGINAL_FILENAME_LENGTH) or None
    offset += ORIGINAL_FILENAME_LENGTH
    format_hint = _read_padded_string(data, offset, FORMAT_HINT_LENGTH) or BYTE_TO_FORMAT.get(fmt_byte, "unknown")

    header = NSIGIIHeader(
        magic="NSIGII",
        version=f"{major}.{minor}.{patch}",
        file_id=file_id,
        created_at=created_at,
        original_filename=original_filename,
        format_hint=format_hint,  # type: ignore[arg-type]
        payload_size=payload_size,
        payload_hash=payload_hash,
    )

    channels: list[NSIGIIChannel] = []
    offset = channel_table_offset
    for _ in range(channel_count):
        channel_id = data[offset]
        role_len = data[offset + 1]
        offset += 2
        role = data[offset : offset + role_len].decode("utf-8")
        offset += role_len
        channel_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
        offset += HASH_HEX_LENGTH
        state = BYTE_TO_CLASS.get(data[offset], "NOISE")
        offset += 1
        channels.append(NSIGIIChannel(channel_id, role, channel_hash, state))  # type: ignore[arg-type]

    segments: list[NSIGIISegment] = []
    offset = segment_table_offset
    for _ in range(TRIDENT_SEGMENT_COUNT):
        segment_id, channel_id, timestamp_ns, seg_payload_offset, seg_payload_size = struct.unpack_from("<QBQQQ", data, offset)
        offset += 33
        _validate_offset(f"segment {segment_id} payload_offset", seg_payload_offset, len(data))
        _validate_bounds(f"segment {segment_id} payload", seg_payload_offset, seg_payload_size, len(data))
        seg_payload_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
        offset += HASH_HEX_LENGTH
        rwx_flags, state_byte = struct.unpack_from("<BB", data, offset)
        offset += 2
        offset += 2
        segments.append(
            NSIGIISegment(
                segment_id,
                channel_id,
                timestamp_ns,
                seg_payload_offset,
                seg_payload_size,
                seg_payload_hash,
                rwx_flags,
                BYTE_TO_CLASS.get(state_byte, "NOISE"),  # type: ignore[arg-type]
            )
        )

    verification_offset = segment_table_offset + (TRIDENT_SEGMENT_COUNT * SEGMENT_ENTRY_SIZE)
    _validate_offset("verification_offset", verification_offset, len(data))
    offset = verification_offset
    v_segment_id = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    transmit_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
    offset += HASH_HEX_LENGTH
    receive_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
    offset += HASH_HEX_LENGTH
    verify_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
    offset += HASH_HEX_LENGTH
    consensus_byte = data[offset]
    offset += 1
    consensus_score = struct.unpack_from("<f", data, offset)[0]
    offset += 4
    hr_byte = data[offset]
    verification = NSIGIIVerification(
        v_segment_id,
        transmit_hash,
        receive_hash,
        verify_hash,
        BYTE_TO_CONSENSUS.get(consensus_byte, "MAYBE"),  # type: ignore[arg-type]
        consensus_score,
        BYTE_TO_HR.get(hr_byte, "NONE"),  # type: ignore[arg-type]
    )

    offset = footer_pos + 8
    segment_count = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    final_hash = _read_padded_string(data, offset, HASH_HEX_LENGTH)
    offset += HASH_HEX_LENGTH
    signature = _read_padded_string(data, offset, SIGNATURE_LENGTH) or None
    if len(final_hash) != HASH_HEX_LENGTH:
        raise ValueError("NSIGII final hash is truncated")
    footer = NSIGIIFooter(segment_count, final_hash, signature)

    return InspectResult(
        header=header,
        channels=channels,
        segments=segments,
        verification=verification,
        footer=footer,
        channel_table_offset=channel_table_offset,
        segment_table_offset=segment_table_offset,
        verification_offset=verification_offset,
        payload_offset=payload_offset,
        payload_size=payload_size,
    )


def verify_file(path: str | Path) -> VerifyResult:
    artifact = Path(path).resolve()
    data = artifact.read_bytes()
    info = inspect_file(artifact)
    payload = data[info.payload_offset : info.payload_offset + info.payload_size]
    recomputed_payload_hash = sha256(payload)
    payload_hash_match = recomputed_payload_hash == info.header.payload_hash

    channels_blob = data[info.channel_table_offset : info.segment_table_offset]
    channel_hash_match = all(channel.hash == recomputed_payload_hash for channel in info.channels)
    recomputed_final_hash = compute_file_hash(payload, sha256_bytes(channels_blob))
    final_hash_match = recomputed_final_hash == info.footer.final_hash
    rwx_chain_valid = all(segment.rwx_flags == RWX_CHAIN[index] for index, segment in enumerate(info.segments))

    if payload_hash_match and channel_hash_match and final_hash_match and rwx_chain_valid:
        return VerifyResult("YES", "SIGNAL", True, True, True, True)
    if not payload_hash_match and not final_hash_match:
        return VerifyResult("NO", "NOISE", False, channel_hash_match, False, rwx_chain_valid)
    return VerifyResult("MAYBE", "NOSIGNAL", payload_hash_match, channel_hash_match, final_hash_match, rwx_chain_valid)


def extract_file(path: str | Path, output_path: str | Path | None = None, verify: bool = True) -> ExtractResult:
    artifact = Path(path).resolve()
    data = artifact.read_bytes()
    info = inspect_file(artifact)
    verification = verify_file(artifact) if verify else VerifyResult("MAYBE", "NOSIGNAL", False, False, False, False)
    if verify and verification.consensus == "NO":
        raise ValueError("NSIGII container verification failed - extraction blocked")

    payload = data[info.payload_offset : info.payload_offset + info.payload_size]
    destination = Path(output_path).resolve() if output_path else artifact.with_name(info.header.original_filename or artifact.stem + ".extracted")
    destination.write_bytes(payload)
    return ExtractResult(destination, verification.consensus == "YES", verification.consensus)


def link_artifacts(paths: list[str | Path]) -> list[LinkedArtifact]:
    linked: list[LinkedArtifact] = []
    for candidate in paths:
        artifact = Path(candidate).resolve()
        if not artifact.exists():
            linked.append(LinkedArtifact(artifact, "", False))
            continue
        try:
            info = inspect_file(artifact)
        except Exception:
            linked.append(LinkedArtifact(artifact, "", False))
        else:
            linked.append(LinkedArtifact(artifact, info.header.payload_hash, True))
    return linked


def resolve_topology(artifacts: list[LinkedArtifact]) -> str:
    valid = [artifact for artifact in artifacts if artifact.verified]
    if not valid:
        return "NOISE"
    if len(valid) == len(artifacts):
        return "SIGNAL"
    return "NOSIGNAL"


def inspect_json(path: str | Path) -> str:
    return json.dumps(inspect_file(path).to_dict(), indent=2)


def verify_json(path: str | Path) -> str:
    return json.dumps(verify_file(path).to_dict(), indent=2)


def wrap_to_container(path: str | Path) -> NSIGIIContainer:
    artifact = wrap_file(path)
    info = inspect_file(artifact)
    payload = Path(artifact).read_bytes()[info.payload_offset : info.payload_offset + info.payload_size]
    return NSIGIIContainer(info.header, info.channels, info.segments, info.verification, info.footer, payload)


def _validate_offset(name: str, offset: int, length: int) -> None:
    if offset < 0 or offset >= length:
        raise ValueError(f"Invalid NSIGII offset {name}: {offset} outside file bounds 0-{length - 1}")


def _validate_size(name: str, size: int, length: int) -> None:
    if size < 0 or size > length:
        raise ValueError(f"Invalid NSIGII {name}: {size} outside file length {length}")


def _validate_bounds(name: str, offset: int, size: int, length: int) -> None:
    if size < 0 or offset + size > length:
        raise ValueError(f"Invalid NSIGII {name} bounds: {offset} + {size} exceeds file length {length}")
