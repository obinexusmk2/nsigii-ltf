# Examples

Each example targets the same `nsigii-ltf` surfaces.

- `sample.txt`: checked-in payload used by every example
- `python_example.py`: direct Python import
- `node_example.mjs`: CLI-driven Node usage
- `c/example.c`: thin C ABI usage
- `go/main.go`: cgo bridge usage
- `lua/example.lua`: LuaJIT FFI usage
- `rust/main.rs`: C ABI usage from Rust

Run the self-contained Python and Node examples from the repository root:

```bash
python examples/python_example.py
node examples/node_example.mjs
```

The C, Go, Lua, and Rust examples all call into `ffi/nsigii_ffi.c`, so they need a compiled `nsigii_ffi` shared library plus a Python development toolchain.

- Lua requires LuaJIT, not stock Lua, because it imports `ffi`.
- Rust needs explicit native linking to the compiled shim; `rustc examples/rust/main.rs` by itself is not enough.
- Go needs a working 64-bit cgo toolchain on Windows; the failure shown by a 32-bit-only GCC build is environmental rather than a package bug.
