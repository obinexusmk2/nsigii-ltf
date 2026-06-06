from __future__ import annotations

import json
from pathlib import Path

from .core import extract_file, inspect_file, verify_file, wrap_file


def nsigii_wrap_file(input_path: str, output_path: str | None = None) -> str:
    return str(wrap_file(input_path, output_path=output_path))


def nsigii_inspect_file_json(input_path: str) -> str:
    return json.dumps(inspect_file(input_path).to_dict())


def nsigii_verify_file_json(input_path: str) -> str:
    return json.dumps(verify_file(input_path).to_dict())


def nsigii_extract_file(input_path: str, output_path: str | None = None) -> str:
    return str(extract_file(input_path, output_path=output_path).output_path)


def nsigii_free_string(_value: str) -> None:
    return None


def favicon_demo_to_nsigii(input_path: str, output_path: str | None = None) -> str:
    source = Path(input_path)
    default_output = output_path or str(source.with_suffix(".nsigii"))
    return str(wrap_file(source, output_path=default_output))
