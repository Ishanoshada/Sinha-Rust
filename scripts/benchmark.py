#!/usr/bin/env python3
"""Benchmark the ``sinha`` CLI that ships with the ``sinha-rs`` crate.

The Python package has ``scripts/benchmark.py``; this is the Rust-port
counterpart. It drives the compiled binary as a subprocess so the numbers
include process startup -- the same thing a shell user (or the CI smoke
test) actually pays. That makes the results useful for spotting
regressions between releases, not for micro-optimising one function.

Only the standard library is used, so CI needs no extra install step.

Usage
-----
    python scripts/benchmark.py
    python scripts/benchmark.py --quick
    python scripts/benchmark.py --json benchmark_results.json > benchmark_results.md
    python scripts/benchmark.py --binary ./target/debug/sinha

Markdown goes to **stdout**; diagnostics go to **stderr**, so redirection
into a release-notes file stays clean.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

# The CLI emits UTF-8 (it encodes Sinhala letters). On Windows, subprocess
# defaults to the locale codec (cp1252), which chokes on those bytes. Force
# UTF-8 on both sides: the child pipes *and* our own stdout/stderr.
SUBPROCESS_KW = {
    "capture_output": True,
    "text": True,
    "encoding": "utf-8",
    "errors": "replace",
}

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = os.environ.get(
    "SINHA_BIN", str(REPO_ROOT / "target" / "release" / "sinha")
)

# The CLI rejects passwords below ~64 bits of estimated entropy, so the
# benchmark passphrase must be long and mixed. This one is ~200 bits by
# any sane heuristic and stable across runs, so `encrypt`/`decrypt`
# numbers stay comparable between releases. Override with
# SINHA_BENCH_PASSPHRASE if you need a different one -- it is never
# printed, so any strong value works.
PASSPHRASE = os.environ.get(
    "SINHA_BENCH_PASSPHRASE",
    "bench-Passphrase-9f4c2e7a1b8d3f6c9e2a5b8d1f4c7e0a",
)

# Iteration counts. ``encrypt``/``decrypt`` are KDF-backed (memory-hard), so
# they get far fewer samples than the cheap hash/MAC/JWT operations.
ITERATIONS = {
    "full": {
        "genkey": 20,
        "hash": 200,
        "mac": 200,
        "jwt-encode": 100,
        "jwt-decode": 100,
        "encrypt": 5,
        "decrypt": 5,
    },
    "quick": {
        "genkey": 5,
        "hash": 20,
        "mac": 20,
        "jwt-encode": 10,
        "jwt-decode": 10,
        "encrypt": 2,
        "decrypt": 2,
    },
}


@dataclass
class Result:
    name: str
    iterations: int = 0
    total_seconds: float = 0.0
    mean_ms: float = 0.0
    median_ms: float = 0.0
    min_ms: float = 0.0
    max_ms: float = 0.0
    ops_per_sec: float = 0.0
    error: str | None = None


def _force_utf8() -> None:
    """Make our own stdout/stderr UTF-8 so `> benchmark_results.md` works on
    Windows (where the console / redirected file default to cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # py3.7+
        except (AttributeError, ValueError):
            pass


def _log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _resolve_binary(raw: str) -> str | None:
    """Accept an absolute path, a repo-relative path, or a PATH lookup."""
    p = Path(raw).expanduser()
    if p.is_file():
        return str(p)
    found = shutil.which(raw)
    if found:
        return found
    for cand in (p.with_name(p.name + ".exe"), p.with_suffix(".exe")):
        if cand.is_file():
            return str(cand)
    return None


def _run(binary: str, argv: list[str]) -> str:
    proc = subprocess.run([binary, *argv], check=True, **SUBPROCESS_KW)
    return (proc.stdout or "").strip()


def _try(binary: str, *argv: str) -> str | None:
    try:
        return _run(binary, list(argv))
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip().splitlines()
        _log(f"  fixture `{' '.join(argv[:2])}` failed (exit {exc.returncode}): "
             f"{stderr[-1] if stderr else 'no stderr'}")
        return None


def _bench(name: str, binary: str, argv: list[str] | None, iters: int) -> Result:
    if argv is None:
        return Result(name=name, error="fixture unavailable")
    try:
        _run(binary, argv)  # warmup: page in the binary, prime the cache
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip().splitlines()
        return Result(
            name=name,
            error=f"exit {exc.returncode}: {stderr[-1] if stderr else 'no stderr'}",
        )
    except OSError as exc:
        return Result(name=name, error=str(exc))

    samples: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        try:
            _run(binary, argv)
        except (subprocess.CalledProcessError, OSError) as exc:
            return Result(name=name, error=str(exc)[:200])
        samples.append(time.perf_counter() - t0)

    total = sum(samples)
    ms = sorted(s * 1000 for s in samples)
    return Result(
        name=name,
        iterations=iters,
        total_seconds=round(total, 4),
        mean_ms=round(statistics.fmean(ms), 3),
        median_ms=round(statistics.median(ms), 3),
        min_ms=round(ms[0], 3),
        max_ms=round(ms[-1], 3),
        ops_per_sec=round(iters / total, 1) if total else 0.0,
    )


def _env(binary: str, mode: str) -> dict[str, str]:
    rustc = "unknown"
    try:
        rustc = subprocess.run(
            ["rustc", "--version"], check=True, **SUBPROCESS_KW
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    return {
        "binary": binary,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "rustc": rustc,
        "mode": mode,
    }


def _render_markdown(results: list[Result], env: dict[str, str]) -> str:
    lines = [
        "## Benchmarks",
        "",
        f"- binary: `{env['binary']}`",
        f"- platform: `{env['platform']}`",
        f"- rustc: `{env['rustc']}`",
        f"- mode: `{env['mode']}`",
        "",
        "Timed as subprocess CLI invocations, so per-call process-startup "
        "cost is included. Compare runs on the same runner across releases; "
        "do not read these as function-level micro-benchmarks.",
        "",
        "| Operation | Iterations | Mean (ms) | Median (ms) | Ops/sec |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        if r.error:
            err = r.error.replace("|", "\\|")
            lines.append(f"| `{r.name}` | — | — | — | _error: {err}_ |")
        else:
            lines.append(
                f"| `{r.name}` | {r.iterations} | {r.mean_ms} | "
                f"{r.median_ms} | {r.ops_per_sec} |"
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    _force_utf8()

    parser = argparse.ArgumentParser(
        description="Benchmark the sinha-rs CLI (markdown on stdout)."
    )
    parser.add_argument(
        "--binary",
        default=DEFAULT_BIN,
        help="path to the sinha binary (default: %(default)s; "
             "env SINHA_BIN overrides)",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="fewer iterations; suitable for CI smoke runs",
    )
    parser.add_argument(
        "--json",
        metavar="PATH",
        help="also write machine-readable results to PATH",
    )
    args = parser.parse_args(argv)

    binary = _resolve_binary(args.binary)
    if binary is None:
        _log(
            f"error: sinha binary not found at {args.binary!r}; "
            "build it with `cargo build --release` or pass --binary"
        )
        return 2

    mode = "quick" if args.quick else "full"
    iters = ITERATIONS[mode]
    _log(f"benchmarking {binary} ({mode} mode)")

    # Shared fixtures. Each is independent: a failure only disables the
    # benchmarks that depend on it.
    key = _try(binary, "genkey")
    ciphertext = _try(binary, "encrypt", PASSPHRASE, "hello world")
    # Sanity-check the round-trip before timing anything that depends on the
    # ciphertext, otherwise `decrypt` would benchmark an error path.
    if ciphertext is not None:
        if _try(binary, "decrypt", PASSPHRASE, ciphertext) != "hello world":
            _log("  encrypt/decrypt round-trip mismatch; disabling KDF benchmarks")
            ciphertext = None
    token = _try(binary, "jwt-encode", key, "bench-user") if key else None

    specs: list[tuple[str, list[str] | None]] = [
        ("genkey", ["genkey"]),
        ("hash", ["hash", "hello world"]),
        ("mac", ["mac", key, "hello world"] if key else None),
        ("jwt-encode", ["jwt-encode", key, "bench-user"] if key else None),
        ("jwt-decode", ["jwt-decode", key, token] if key and token else None),
        ("encrypt", ["encrypt", PASSPHRASE, "hello world"]),
        ("decrypt",
         ["decrypt", PASSPHRASE, ciphertext] if ciphertext else None),
    ]

    results: list[Result] = []
    for name, cmd in specs:
        n = iters[name]
        _log(f"  {name:<11} x{n}")
        results.append(_bench(name, binary, cmd, n))

    env = _env(binary, mode)
    sys.stdout.write(_render_markdown(results, env))

    if args.json:
        payload = {"env": env, "results": [asdict(r) for r in results]}
        Path(args.json).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        _log(f"wrote {args.json}")

    if all(r.error for r in results):
        _log("error: every benchmark failed")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())