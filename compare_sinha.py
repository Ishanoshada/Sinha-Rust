#!/usr/bin/env python3
"""
compare_sinha.py - quick cross-check between the Python `sinha` package and
the Rust port's `sinha.exe` CLI.

Usage:
    python compare_sinha.py [path-to-sinha.exe]

If no path is given, this looks for sinha.exe / sinha next to this script,
in .\\target\\release\\, or on PATH. The Python `sinha` package must be
importable (pip install it, or run this from a directory where it's on
sys.path).

This checks:
  1. hash / mac / fingerprint  -> must be BYTE-IDENTICAL (no randomness)
  2. genkey                    -> format sanity only (output is random)
  3. RSA (1024-bit, unsafe)    -> cross encrypt/decrypt both directions
  4. JWT                       -> cross encode/decode both directions

Symmetric password-based encrypt/decrypt is intentionally skipped here: the
real KDF cost (logn=20) is slow in pure Python, and each side's own test
suite already proves its AEAD round-trips correctly.
"""
import os
import shutil
import subprocess
import sys

PASS = 0
FAIL = 0


def find_rust_exe():
    if len(sys.argv) > 1:
        return sys.argv[1]
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        "sinha.exe", "sinha",
        os.path.join("target", "release", "sinha.exe"),
        os.path.join("target", "release", "sinha"),
        os.path.join(here, "target", "release", "sinha.exe"),
        os.path.join(here, "target", "release", "sinha"),
        os.path.join(here, "sinha.exe"),
        os.path.join(here, "sinha"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    found = shutil.which("sinha")
    if found:
        return found
    print("ERROR: could not find sinha.exe / sinha.")
    print(r"Pass its path as an argument, e.g.:")
    print(r"  python compare_sinha.py D:\github\sinha-rs\target\release\sinha.exe")
    sys.exit(1)


RUST_EXE = find_rust_exe()

try:
    import sinha
    import sinha.jwt as jwtmod
except ImportError as exc:
    print(f"ERROR: could not `import sinha` ({exc}).")
    print("Install the Python package first, e.g.:")
    print(r"  pip install -e path\to\sinha-python-package")
    sys.exit(1)


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name}  {extra}")


def run_rust(*args, timeout=60):
    try:
        result = subprocess.run(
            [RUST_EXE, *args],
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
        )
        return (result.stdout or "").strip(), (result.stderr or "").strip(), result.returncode
    except Exception as exc:  # noqa: BLE001
        return "", str(exc), -1


print(f"Using Rust binary: {RUST_EXE}")
print(f"Using Python sinha: {getattr(sinha, '__file__', '?')}  (v{getattr(sinha, '__version__', '?')})")

# --------------------------------------------------------------------------
# 1. hash / mac / fingerprint -- must match EXACTLY (no randomness involved)
# --------------------------------------------------------------------------
print("\n== hash / mac / fingerprint (must be byte-identical) ==")

test_strings = [
    "hello",
    "Sinhala: \u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf",
    "a" * 500,
    "",
]
for text in test_strings:
    py_hash = sinha.sinha_hash(text, 43, 0, True)
    out, err, rc = run_rust("hash", text)
    label = repr(text[:25]) + ("..." if len(text) > 25 else "")
    check(f"hash({label})", rc == 0 and out == py_hash, f"py={py_hash!r} rust={out!r} err={err!r}")

key, data = "test-key-123", "the quick brown fox"
py_mac = sinha.sinha_mac(key, data, 22)
out, err, rc = run_rust("mac", key, data)
check("mac(key, data)", rc == 0 and out == py_mac, f"py={py_mac!r} rust={out!r} err={err!r}")

py_fp = sinha.fingerprint("fingerprint me", 8)
out, err, rc = run_rust("hash", "fingerprint me", "8")
check("fingerprint (via hash letters=8)", rc == 0 and out == py_fp, f"py={py_fp!r} rust={out!r} err={err!r}")

# --------------------------------------------------------------------------
# 2. genkey -- format sanity check only (content is random, can't match)
# --------------------------------------------------------------------------
print("\n== genkey (format check) ==")
out, err, rc = run_rust("genkey")
ok = False
if rc == 0:
    try:
        parsed = sinha._parse_key(out)
        ok = len(parsed) == 32
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
check("rust genkey parses as a valid Sinha key", ok, f"out={out!r} err={err!r}")

# --------------------------------------------------------------------------
# 3. RSA interop (1024-bit, unsafe_small, for speed)
# --------------------------------------------------------------------------
print("\n== RSA interop (1024-bit unsafe_small, for speed) ==")

msg = "cross-language RSA test message"

py_public, py_private = sinha.generate_keypair(1024, unsafe_small=True)
py_pub_text = sinha.export_public(py_public, group=8)

out, err, rc = run_rust("rsa-encrypt", py_pub_text, msg)
ok = False
if rc == 0:
    try:
        plain = sinha.decrypt_pk(out, py_private)
        ok = plain == msg
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
check("python keypair -> rust encrypts -> python decrypts", ok, f"err={err!r}")

out, err, rc = run_rust("rsa-keygen", "1024")
rust_pub_text = rust_priv_text = None
if rc == 0 and "PRIVATE:" in out:
    before, after = out.split("PRIVATE:", 1)
    rust_pub_text = before.replace("PUBLIC:", "").strip()
    rust_priv_text = after.strip()
ok = False
if rust_pub_text:
    try:
        rust_public = sinha.import_public(rust_pub_text)
        py_ct = sinha.encrypt_pk(msg, rust_public)
        out2, err2, rc2 = run_rust("rsa-decrypt", rust_priv_text, py_ct)
        ok = rc2 == 0 and out2 == msg
        err = err2
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
check("rust keypair -> python encrypts -> rust decrypts", ok, f"err={err!r}")

# --------------------------------------------------------------------------
# 4. JWT interop
# --------------------------------------------------------------------------
print("\n== JWT interop ==")

py_key = jwtmod.SinhaKey.generate()
key_text = py_key.to_sinha_key()

out, err, rc = run_rust("jwt-encode", key_text, "user-42")
ok = False
if rc == 0:
    try:
        claims = jwtmod.decode(out, py_key)
        ok = claims.get("sub") == "user-42"
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
check("python key -> rust jwt-encode -> python decode", ok, f"token={out!r} err={err!r}")

token = jwtmod.encode({"sub": "user-99"}, py_key)
out, err, rc = run_rust("jwt-decode", key_text, token)
check("python jwt-encode -> rust jwt-decode", rc == 0 and "user-99" in out, f"out={out!r} err={err!r}")

# --------------------------------------------------------------------------
print(f"\n{'=' * 44}\n{PASS} passed, {FAIL} failed\n{'=' * 44}")
sys.exit(1 if FAIL else 0)