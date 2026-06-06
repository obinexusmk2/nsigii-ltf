from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

ConsensusState = Literal["YES", "NO", "MAYBE"]
Classification = Literal["SIGNAL", "NOSIGNAL", "NOISE", "NONOISE"]
ChannelRole = Literal["TRANSMIT", "RECEIVE", "VERIFY"]
FormatHint = Literal["archive", "video", "audio", "text", "wasm", "binary", "mixed", "unknown"]
HumanRightsTag = Literal["NONE", "TRANSMIT", "RECEIVE", "VERIFY", "ARCHIVE", "EVIDENCE"]


@dataclass(slots=True)
class NSIGIIHeader:
    magic: str
    version: str
    file_id: str
    created_at: str
    original_filename: str | None
    format_hint: FormatHint
    payload_size: int
    payload_hash: str


@dataclass(slots=True)
class NSIGIIChannel:
    id: int
    role: ChannelRole
    hash: str
    state: Classification

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class NSIGIISegment:
    segment_id: int
    channel_id: int
    timestamp_ns: int
    payload_offset: int
    payload_size: int
    payload_hash: str
    rwx_flags: int
    state: Classification


@dataclass(slots=True)
class NSIGIIVerification:
    segment_id: int
    transmit_hash: str
    receive_hash: str
    verify_hash: str
    consensus: ConsensusState
    consensus_score: float
    human_rights_tag: HumanRightsTag


@dataclass(slots=True)
class NSIGIIFooter:
    segment_count: int
    final_hash: str
    signature: str | None


@dataclass(slots=True)
class NSIGIIContainer:
    header: NSIGIIHeader
    channels: list[NSIGIIChannel]
    segments: list[NSIGIISegment]
    verification: NSIGIIVerification
    footer: NSIGIIFooter
    payload: bytes


@dataclass(slots=True)
class InspectResult:
    header: NSIGIIHeader
    channels: list[NSIGIIChannel]
    segments: list[NSIGIISegment]
    verification: NSIGIIVerification
    footer: NSIGIIFooter
    channel_table_offset: int
    segment_table_offset: int
    verification_offset: int
    payload_offset: int
    payload_size: int

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class VerifyResult:
    consensus: ConsensusState
    classification: Classification
    payload_hash_match: bool
    channel_hash_match: bool
    final_hash_match: bool
    rwx_chain_valid: bool

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class ExtractResult:
    output_path: Path
    verified: bool
    consensus: ConsensusState

    def to_dict(self) -> dict:
        data = asdict(self)
        data["output_path"] = str(self.output_path)
        return data


@dataclass(slots=True)
class LinkedArtifact:
    path: Path
    header_hash: str
    verified: bool

    def to_dict(self) -> dict:
        return {"path": str(self.path), "header_hash": self.header_hash, "verified": self.verified}
