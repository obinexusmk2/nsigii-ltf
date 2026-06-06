from __future__ import annotations

import argparse
import json
from pathlib import Path

from .core import extract_file, inspect_file, link_artifacts, resolve_topology, verify_file, wrap_file
from .demo_transport import DEFAULT_CHANNELS, parse_endpoint, receive_and_extract, send_artifact


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nsigii-ltf",
        description="NSIGII - Linkable Then Format Runtime\nOBINexus Constitutional Verification System",
    )
    parser.add_argument("-v", "--version", action="version", version="0.7.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    wrap_parser = subparsers.add_parser("wrap", help="Wrap any file into a NSIGII constitutional container")
    wrap_parser.add_argument("file")
    wrap_parser.add_argument("-o", "--output")
    wrap_parser.add_argument("-f", "--format")

    inspect_parser = subparsers.add_parser("inspect", help="Inspect NSIGII container metadata")
    inspect_parser.add_argument("file")

    verify_parser = subparsers.add_parser("verify", help="Verify payload integrity against stored hashes")
    verify_parser.add_argument("file")

    extract_parser = subparsers.add_parser("extract", help="Extract payload from NSIGII container")
    extract_parser.add_argument("file")
    extract_parser.add_argument("-o", "--output")

    link_parser = subparsers.add_parser("link", help="Link and resolve multiple NSIGII artifacts")
    link_parser.add_argument("files", nargs="+")

    topology_parser = subparsers.add_parser("topology", help="Inspect trident topology")
    topology_parser.add_argument("files", nargs="*")

    run_parser = subparsers.add_parser("run", help="Execute verified payload (adapter-based, future)")
    run_parser.add_argument("file")

    sign_parser = subparsers.add_parser("sign", help="Sign NSIGII container (future)")
    sign_parser.add_argument("file")

    demo_send = subparsers.add_parser("demo-send", help="Send a NSIGII artifact across the trident transport demo")
    demo_send.add_argument("file")
    demo_send.add_argument("--ch0", default=f"{DEFAULT_CHANNELS['ch0'][0]}:{DEFAULT_CHANNELS['ch0'][1]}")
    demo_send.add_argument("--ch1", default=f"{DEFAULT_CHANNELS['ch1'][0]}:{DEFAULT_CHANNELS['ch1'][1]}")
    demo_send.add_argument("--ch2", default=f"{DEFAULT_CHANNELS['ch2'][0]}:{DEFAULT_CHANNELS['ch2'][1]}")

    demo_extract = subparsers.add_parser("demo-extract", help="Verify and extract a transported NSIGII artifact")
    demo_extract.add_argument("file")
    demo_extract.add_argument("-o", "--output")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "wrap":
        output = wrap_file(args.file, output_path=args.output, format_hint=args.format)
        print(output)
        return 0
    if args.command == "inspect":
        info = inspect_file(args.file)
        print(json.dumps(info.to_dict(), indent=2))
        return 0
    if args.command == "verify":
        result = verify_file(args.file)
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.consensus != "NO" else 1
    if args.command == "extract":
        result = extract_file(args.file, output_path=args.output)
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    if args.command == "link":
        artifacts = link_artifacts(args.files)
        payload = {"artifacts": [artifact.to_dict() for artifact in artifacts], "topology": resolve_topology(artifacts)}
        print(json.dumps(payload, indent=2))
        return 0
    if args.command == "topology":
        if args.files:
            artifacts = link_artifacts(args.files)
            payload: dict[str, object] = {
                "artifacts": [artifact.to_dict() for artifact in artifacts],
                "topology": resolve_topology(artifacts),
                "rwx_chain": ["WRITE", "READ", "EXECUTE"],
            }
            if len(artifacts) == 1 and artifacts[0].verified:
                info = inspect_file(args.files[0])
                verification = verify_file(args.files[0])
                payload["channels"] = [channel.to_dict() for channel in info.channels]
                payload["consensus"] = verification.consensus
                payload["classification"] = verification.classification
            print(json.dumps(payload, indent=2))
            return 0
        print("CH0 TRANSMIT -> WRITE -> 127.0.0.1")
        print("CH1 RECEIVE  -> READ -> 127.0.0.2")
        print("CH2 VERIFY   -> EXECUTE -> 127.0.0.3")
        print("Consensus threshold: 2/3 (0.67)")
        print("RWX chain: WRITE -> READ -> EXECUTE")
        return 0
    if args.command == "run":
        print(f"Run adapter not yet implemented in v0.7.0.\nTarget: {Path(args.file).resolve()}")
        return 0
    if args.command == "sign":
        print(f"Digital signing not yet implemented in v0.7.0.\nTarget: {Path(args.file).resolve()}")
        return 0
    if args.command == "demo-send":
        result = send_artifact(args.file, parse_endpoint(args.ch0), parse_endpoint(args.ch1), parse_endpoint(args.ch2))
        print(json.dumps(result, indent=2))
        return 0 if result["verification"]["consensus"] != "NO" else 1
    if args.command == "demo-extract":
        print(json.dumps(receive_and_extract(args.file, args.output), indent=2))
        return 0
    parser.error("Unsupported command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
