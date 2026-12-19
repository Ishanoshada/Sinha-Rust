
# sinha

[![docs.rs](https://docs.rs/sinha/badge.svg)](https://docs.rs/sinha)
[![PyPI](https://img.shields.io/pypi/v/Sinha.svg)](https://pypi.org/project/Sinha/)
[![npm](https://img.shields.io/npm/v/@ishanoshada/sinha.svg)](https://www.npmjs.com/package/@ishanoshada/sinha)
[![Go Reference](https://pkg.go.dev/badge/github.com/Ishanoshada/Sinha-GoLang.svg)](https://pkg.go.dev/github.com/Ishanoshada/Sinha-GoLang)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)


A Rust port of the [`sinha`](https://pypi.org/project/Sinha/) Python package:
a custom 512-bit wide-trail permutation, a sponge hash/MAC/XOF, a
Sinhala-letter encoding, a memory-hard KDF (ROMix), an authenticated duplex
cipher, RSA-OAEP/PSS, and a JSON Web Token implementation (Sinhala-JWT).


The Rust, Python, Node.js, Go, and C++ implementations are wire-compatible: the
permutation, sponge XOF, hash, MAC, and AEAD wrap produce byte-for-byte
identical output (see [Known-answer tests](#known-answer-tests)), so you can
mix languages in one system.

## Installation

## Links

- **crates.io:** <https://crates.io/crates/sinha>
- **API docs:** <https://docs.rs/sinha>
- **Source:** <https://github.com/Ishanoshada/Sinha-Rust>
- **Website:** <https://sinha.ishanoshada.com>
- **Web app:** <https://github.com/Ishanoshada/Sinha-Web>
- **Python package (PyPI):** <https://pypi.org/project/Sinha/>
- **Python source:** <https://github.com/Ishanoshada/Sinha>
- **Node.js package (npm):** <https://www.npmjs.com/package/@ishanoshada/sinha>
- **Node.js source:** <https://github.com/Ishanoshada/Sinha-Node>
- **Go package (pkg.go.dev):** <https://pkg.go.dev/github.com/Ishanoshada/Sinha-GoLang>
- **Go source:** <https://github.com/Ishanoshada/Sinha-GoLang>
- **C++ source:** <https://github.com/Ishanoshada/Sinha-C-plus-plus>
- **C++ releases:** <https://github.com/Ishanoshada/Sinha-C-plus-plus/releases/latest>


### As a CLI

```sh
cargo install sinha
```

Installs the `sinha` binary into `~/.cargo/bin/`.

### As a library

```sh
cargo add sinha
```

Or in `Cargo.toml`:

```toml
[dependencies]
sinha = "1.2"
```

The library crate is `sinha` (import as `use sinha::…`).

## Build from source

```sh
git clone https://github.com/Ishanoshada/Sinha-Rust
cd Sinha-Rust
cargo build --release
```

Produces the library (`target/release/libsinha.rlib`) and a CLI binary
(`target/release/sinha`).

## Test

```sh
cargo test --release
```

60 tests, including known-answer tests (KATs) copied verbatim from the
Python package's test suite (`tests/kat_core.rs`), verifying the permutation,
sponge XOF, hash, MAC, and AEAD wrap are byte-for-byte identical to the
original Python implementation.

## Benchmarks

The benchmark suite is a Rust `harness = false` Cargo bench target. It runs
directly against the library with no Python or extra dependencies, printing
GitHub-flavoured Markdown (and optionally JSON).

```sh
cargo bench --bench benchmark                              # full run, Markdown to stdout
cargo bench --bench benchmark -- --quick                   # CI smoke run (skips 1 MB)
cargo bench --bench benchmark -- --json benchmark_results.json > benchmark_results.md
cargo bench --bench benchmark -- --only jwt rsa            # sections: aead kdf rsa jwt
```

Each operation is warmed up, its loop count is auto-scaled so a timing sample
lasts at least ~0.2 s, and several samples are taken; the median and best
sample are reported. It covers AEAD/hashing, KDF/rolling hash/check codes,
RSA, and Sinhala-JWT.

## CLI

```sh
sinha genkey
sinha hash "some text"
sinha mac <key> "some text"
sinha encrypt <password> "secret"
sinha decrypt <password> <ciphertext>
sinha rsa-keygen 2048
sinha rsa-encrypt <pubkey-letters> "secret"
sinha rsa-decrypt <privkey-letters> <ciphertext>
sinha jwt-encode <key-letters> <subject>
sinha jwt-decode <key-letters> <token>
```

This CLI is a compact, idiomatic re-exposure of the library's public API; it
is **not** a flag-for-flag clone of the original Python `argparse` CLI
(which has ~30 subcommands). Everything the Python CLI can do is available
as a library function in `src/`.

## Companion projects

`sinha` ships in multiple languages against the same wire format. Pick whichever
fits your stack; they interoperate.

| Project | CLI install | Library install | Source |
|---|---|---|---|
| **Website** | - | - | <https://sinha.ishanoshada.com> |
| **Web app** | - | - | <https://github.com/Ishanoshada/Sinha-Web> |
| **Python** | `pip install Sinha` | `pip install Sinha` | <https://github.com/Ishanoshada/Sinha> |
| **Node.js** | `npm install -g @ishanoshada/sinha` | `npm install @ishanoshada/sinha` | <https://github.com/Ishanoshada/Sinha-Node> |
| **Go** | `go install github.com/Ishanoshada/Sinha-GoLang/cmd/sinha@latest` | `go get github.com/Ishanoshada/Sinha-GoLang` | <https://github.com/Ishanoshada/Sinha-GoLang> |
| **Rust** (this crate) | `cargo install sinha` | `cargo add sinha` | <https://github.com/Ishanoshada/Sinha-Rust> |
| **C++** | Release ZIPs (`sinha.exe` / `sinha`) | Release ZIPs (`sinha.dll` / `libsinha.so` / `libsinha.a`) | <https://github.com/Ishanoshada/Sinha-C-plus-plus> |

Interop is the whole point of the KATs: a token or ciphertext minted by the Rust
crate verifies with the Python, Node.js, Go, and C++ implementations, and vice versa
(modulo the [known differences](#known-differences-from-the-python-package)).
The web build targets the same wire format via WebAssembly, so it consumes and
produces identical tokens in the browser.

## Module map (mirrors the Python package)

| Python module       | Rust module       |
|----------------------|--------------------|
| `sinha.core`          | `sinha::core`       |
| `sinha.encoding`       | `sinha::encoding`   |
| `sinha.hashing`        | `sinha::hashing`    |
| `sinha.kdf`            | `sinha::kdf`        |
| `sinha.cipher`         | `sinha::cipher`     |
| `sinha.rsa`            | `sinha::rsa`        |
| `sinha.jwt`            | `sinha::jwt`        |

## Known differences from the Python package

- The CLI is a minimal re-implementation, not a full argparse clone.
- Float formatting in JSON claims may not be byte-identical to Python's
  `repr`-based float formatting in rare edge cases (integers and the usual
  `exp`/`iat`/`nbf` numeric claims are unaffected).
- `estimate_entropy`'s Unicode lowercasing uses a 1:1 character mapping
  rather than Python's full Unicode `str.lower()` (which can rarely expand
  one character into two); this only affects the heuristic password-strength
  score for unusual non-Latin input, not any cryptographic operation.
- `SinhaJWT` (the high-level issuer) supports a single signing key rather
  than the full `KeyLike` union (key ring / callback) that the low-level
  `sign`/`verify_signature`/`encode`/`decode_complete` functions support.

## Known-answer tests

The `tests/kat_core.rs` suite pins every cryptographic primitive to vectors
generated by the Python reference implementation. A failure there means the
two languages have diverged — that's a bug, not a legitimate difference.

## Documentation

```sh
cargo doc --open
```

Full API docs are generated from the doc comments on every module. The
rendered version lives at <https://docs.rs/sinha>.

## License

MIT — see [LICENSE](LICENSE). Same license as the Python package.


![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/sinha)
