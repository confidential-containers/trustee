# Fuzzing

Fuzz targets for Trustee, using [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).
cargo-fuzz needs a nightly toolchain to run the fuzzers. Building Trustee itself does not.

## Targets

| Target | Crate | Input |
|---|---|---|
| `tdx_quote` | `verifier` | Intel TDX quote (DCAP v4 and v5) |

## Running

```sh
cargo install cargo-fuzz
cd fuzz
mkdir -p corpus/tdx_quote
cp ../deps/verifier/test_data/tdx_quote_*.dat corpus/tdx_quote/
cargo +nightly fuzz run tdx_quote
```

The quotes from `deps/verifier/test_data` are the seeds. New inputs are added to `corpus/tdx_quote`.
Crashing inputs are written to `artifacts/tdx_quote` and can be replayed with:

```sh
cargo +nightly fuzz run tdx_quote artifacts/tdx_quote/<crash-file>
```
