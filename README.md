# nsigii-ltf

`nsigii-ltf` is a standalone Python reference implementation of the NSIGII Linkable-Then-Format container. It preserves the current TypeScript binary layout for `.nsigii` files while exposing a Python API, CLI, loopback transport demo, and FFI-facing helper layer.

## Features

- Read and write TS-compatible `.nsigii` containers
- Inspect, verify, extract, link, and topology operations
- Raw-byte, format-agnostic payload handling
- `ENDNSIGII` footer with canonical final hash and optional signature
- Loopback transport demo for CH0/CH1/CH2 flow
- Thin C ABI bridge design for foreign-language consumers

## Install

```bash
python -m pip install -e .
```

## CLI

```bash
nsigii-ltf wrap path/to/file.bin
nsigii-ltf inspect path/to/file.bin.nsigii
nsigii-ltf verify path/to/file.bin.nsigii
nsigii-ltf extract path/to/file.bin.nsigii
nsigii-ltf topology
nsigii-ltf topology path/to/file.bin.nsigii
```

## Python API

```python
from nsigii_ltf import wrap_file, inspect_file, verify_file, extract_file

artifact = wrap_file("document.pdf")
info = inspect_file(artifact)
result = verify_file(artifact)
restored = extract_file(artifact)
```

## Favicon Demo

The transport demo treats the trident IP/port mapping as an example network topology, not as part of the file format:

- `CH0 TRANSMIT -> 127.0.0.1`
- `CH1 RECEIVE -> 127.0.0.2`
- `CH2 VERIFY -> 127.0.0.3`

Example:

```bash
nsigii-ltf wrap "favicon.jpg" -o favicon.nsigii
nsigii-ltf demo-send favicon.nsigii --ch0 127.0.0.1:7001 --ch1 127.0.0.2:7002 --ch2 127.0.0.3:7003
```

## Repository Layout

```text
src/nsigii_ltf/    Python package
tests/             Pytest coverage
examples/          Go, Lua, Python, Rust, C, and Node examples
ffi/               Thin C shim source/header
```

## Example Notes

The checked-in examples use [examples/sample.txt](/C:/Users/Public/Public%20Online%20Workspace/nsigii-ltf/examples/sample.txt) so they run from a fresh checkout without needing an out-of-repo `sample.bin`.

```bash
python examples/python_example.py
node examples/node_example.mjs
```

The FFI examples in `examples/c`, `examples/go`, `examples/lua`, and `examples/rust` require a compiled `nsigii_ffi` shared library from `ffi/nsigii_ffi.c` and Python development headers/libraries.

`topology` now supports two modes:

- `nsigii-ltf topology` prints the static trident channel map.
- `nsigii-ltf topology path/to/file.nsigii` prints a JSON topology summary for one or more artifacts.

- Lua must be LuaJIT because the example uses `require("ffi")`.
- Rust needs explicit native link flags or a Cargo build script; invoking bare `rustc` will leave `nsigii_verify_file_json` unresolved.
- Go needs a 64-bit-capable cgo compiler on Windows.
