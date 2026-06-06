from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from nsigii_ltf import extract_file, inspect_file, verify_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="decode.py",
        description="Decode a NSIGII container by verifying it and extracting the embedded payload.",
    )
    parser.add_argument("input_file", help="Path to the .nsigii file to decode")
    parser.add_argument(
        "-o",
        "--output",
        help="Optional output path for the extracted payload. Defaults to decoded/<original filename>.",
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Extract without blocking on verification failure.",
    )
    return parser


def default_output_path(input_path: Path, original_filename: str | None) -> Path:
    output_dir = REPO_ROOT / "decoded"
    output_dir.mkdir(exist_ok=True)
    filename = original_filename or input_path.stem.replace(".nsigii", "") or "decoded_payload.bin"
    return output_dir / filename


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    artifact = Path(args.input_file).resolve()
    if not artifact.exists():
        parser.error(f"input file does not exist: {artifact}")

    info = inspect_file(artifact)
    verification = verify_file(artifact)
    output_path = Path(args.output).resolve() if args.output else default_output_path(artifact, info.header.original_filename)
    extracted = extract_file(artifact, output_path=output_path, verify=not args.skip_verify)

    print(f"Artifact: {artifact}")
    print(f"Version: {info.header.version}")
    print(f"Original filename: {info.header.original_filename}")
    print(f"Format hint: {info.header.format_hint}")
    print(f"Payload size: {info.payload_size}")
    print(f"Payload offset: {info.payload_offset}")
    print(f"Consensus: {verification.consensus}")
    print(f"Classification: {verification.classification}")
    print(f"Output: {extracted.output_path}")
    print(json.dumps(verification.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
