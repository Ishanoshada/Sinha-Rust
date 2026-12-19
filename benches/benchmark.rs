//! Sinha benchmark suite (Rust-native, no Python or extra crates required).
//!
//! Prints GitHub-flavoured Markdown (used for release notes).
//!
//! Method: each operation is warmed up, the loop count is auto-scaled so a
//! timing sample lasts >= ~0.2 s, and several samples are taken. The *median*
//! is reported (robust against noisy CI machines) together with the best
//! sample. Slow operations (>0.5 s each) are run once or twice instead of
//! being repeated.
//!
//! Run with:
//!
//! ```sh
//! cargo bench --bench benchmark                              # full run
//! cargo bench --bench benchmark -- --quick                   # CI smoke run
//! cargo bench --bench benchmark -- --json benchmark_results.json
//! cargo bench --bench benchmark -- --only jwt rsa            # pick sections
//! ```

use std::env;
use std::fs;
use std::hint::black_box;
use std::process::Command;
use std::time::Instant;

use sinha::cipher;
use sinha::encoding::{correct_check, generate_key, with_check};
use sinha::hashing::{sinha_hash, RollInput, SinhaRoll};
use sinha::jwt::{
    self, BuildClaimsOptions, DecodeOptions, EncodeOptions, Json, JsonObject, KeyLike, Mode,
    SinhaJWT, SinhaJWTOptions, SinhaKey, DEFAULT_ALG,
};
use sinha::kdf::derive_key;
use sinha::rsa;

const SECTIONS: [&str; 4] = ["aead", "kdf", "rsa", "jwt"];
const MB: f64 = 1024.0 * 1024.0;

#[derive(Clone, Debug)]
struct Measurement {
    name: String,
    median_ms: f64,
    best_ms: f64,
    ops_per_sec: f64,
    loops: u64,
    samples: u64,
}

#[derive(Clone, Debug)]
struct SystemInfo {
    sinha: &'static str,
    platform: String,
    rust: String,
    cpu: String,
    mode: &'static str,
}

struct RunOptions {
    quick: bool,
    only: Vec<String>,
    json: Option<String>,
}

type Results = Vec<(String, Measurement)>;

fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

fn measure<R, F>(mut f: F, quick: bool, name: &str) -> Result<Measurement, String>
where
    F: FnMut() -> Result<R, String>,
{
    black_box(f().map_err(|e| format!("{name} warmup failed: {e}"))?);
    let started = Instant::now();
    black_box(f().map_err(|e| format!("{name} failed: {e}"))?);
    let single = started.elapsed().as_secs_f64().max(1e-9);

    let target = if quick { 0.05 } else { 0.2 };
    let (loops, samples) = if single >= 3.0 {
        (1u64, 1u64)
    } else if single >= 0.5 {
        (1u64, 2u64)
    } else {
        let loops = ((target / single).trunc() as u64).clamp(1, 200_000);
        (loops, if quick { 3u64 } else { 7u64 })
    };

    let mut per_op = Vec::with_capacity(samples as usize);
    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..loops {
            black_box(f().map_err(|e| format!("{name} failed: {e}"))?);
        }
        per_op.push(start.elapsed().as_secs_f64() / loops as f64);
    }

    let med = median(&per_op);
    let best = per_op.iter().copied().fold(f64::INFINITY, f64::min);
    Ok(Measurement {
        name: name.to_string(),
        median_ms: med * 1e3,
        best_ms: best * 1e3,
        ops_per_sec: if med > 0.0 { 1.0 / med } else { 0.0 },
        loops,
        samples,
    })
}

fn fmt_number(value: f64, digits: usize) -> String {
    if !value.is_finite() {
        return "-".to_string();
    }
    let s = format!("{:.*}", digits, value);
    let (sign, rest) = match s.strip_prefix('-') {
        Some(stripped) => ("-", stripped),
        None => ("", s.as_str()),
    };
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((int_part, frac_part)) => (int_part, Some(frac_part)),
        None => (rest, None),
    };
    let mut grouped = String::with_capacity(int_part.len() + int_part.len() / 3);
    let len = int_part.len();
    for (idx, ch) in int_part.chars().enumerate() {
        if idx > 0 && (len - idx) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    match frac_part {
        Some(frac) => format!("{sign}{grouped}.{frac}"),
        None => format!("{sign}{grouped}"),
    }
}

fn fmt_ms(ms: f64) -> String {
    if ms >= 100.0 {
        format!("{} ms", fmt_number(ms, 0))
    } else if ms >= 1.0 {
        format!("{ms:.2} ms")
    } else {
        format!("{ms:.3} ms")
    }
}

fn mbps(size: usize, ms: f64) -> String {
    if size == 0 || ms <= 0.0 {
        "-".to_string()
    } else {
        format!("{} MB/s", fmt_number(size as f64 / MB / (ms / 1000.0), 2))
    }
}

fn table(headers: &[&str], rows: &[Vec<String>]) {
    println!("| {} |", headers.join(" | "));
    let marks = vec![":---"; headers.len()];
    println!("| {} |", marks.join(" | "));
    for row in rows {
        println!("| {} |", row.join(" | "));
    }
    println!();
}

fn cpu_model() -> String {
    for key in ["PROCESSOR_IDENTIFIER", "PROCESSOR_MODEL", "RUNNER_NAME"] {
        if let Ok(value) = env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    if let Ok(data) = fs::read_to_string("/proc/cpuinfo") {
        for line in data.lines() {
            if line.starts_with("model name") {
                if let Some((_, rest)) = line.split_once(':') {
                    let value = rest.trim();
                    if !value.is_empty() {
                        return value.to_string();
                    }
                }
            }
        }
    }
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
        {
            let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !value.is_empty() {
                return value;
            }
        }
    }
    format!("virtual CPU ({})", env::consts::ARCH)
}

fn rustc_version() -> String {
    match Command::new("rustc").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if value.is_empty() {
                "unknown".to_string()
            } else {
                value
            }
        }
        _ => "unknown".to_string(),
    }
}

fn system_info(quick: bool) -> SystemInfo {
    SystemInfo {
        sinha: sinha::VERSION,
        platform: format!("{} {}", env::consts::OS, env::consts::ARCH),
        rust: rustc_version(),
        cpu: cpu_model(),
        mode: if quick { "quick" } else { "full" },
    }
}

// --------------------------------------------------------------------------
fn bench_aead(quick: bool, out: &mut Results) -> Result<(), String> {
    println!("### 1. Symmetric Crypto & Hashing (AEAD)\n");
    let key = generate_key(11);
    let mut sizes: Vec<(&str, usize)> = vec![("Empty", 0), ("1 KB", 1024), ("100 KB", 100 * 1024)];
    if !quick {
        sizes.push(("1 MB", 1024 * 1024));
    }

    let mut rows = Vec::new();
    for (label, size) in sizes {
        let data = vec![0x78u8; size]; // "x" repeated
        let ct = cipher::encrypt(&data, None, Some(key.as_str()), 8, 1, 8, false, false)
            .map_err(|e| e.to_string())?;

        let r = measure(
            || {
                cipher::encrypt(&data, None, Some(key.as_str()), 8, 1, 8, false, false)
                    .map_err(|e| e.to_string())
            },
            quick,
            "encrypt",
        )?;
        out.push((format!("aead/encrypt/{label}"), r.clone()));
        rows.push(vec![
            "`encrypt` (Key Mode)".to_string(),
            label.to_string(),
            fmt_ms(r.median_ms),
            fmt_number(r.ops_per_sec, 0),
            mbps(size, r.median_ms),
            "Sponge AEAD".to_string(),
        ]);

        let r = measure(
            || {
                cipher::decrypt(&ct, None, Some(key.as_str()), 8, 1, false)
                    .map_err(|e| e.to_string())
            },
            quick,
            "decrypt",
        )?;
        out.push((format!("aead/decrypt/{label}"), r.clone()));
        rows.push(vec![
            "`decrypt` (Key Mode)".to_string(),
            label.to_string(),
            fmt_ms(r.median_ms),
            fmt_number(r.ops_per_sec, 0),
            mbps(size, r.median_ms),
            "Sponge AEAD".to_string(),
        ]);

        let r = measure(
            || Ok::<String, String>(sinha_hash(data.as_slice(), 43, 0, true)),
            quick,
            "sinha_hash",
        )?;
        out.push((format!("aead/sinha_hash/{label}"), r.clone()));
        rows.push(vec![
            "`sinha_hash`".to_string(),
            label.to_string(),
            fmt_ms(r.median_ms),
            fmt_number(r.ops_per_sec, 0),
            mbps(size, r.median_ms),
            "Streaming sponge".to_string(),
        ]);
    }
    table(
        &[
            "Operation",
            "Data Size",
            "Median / Op",
            "Ops / Sec",
            "Throughput",
            "Notes",
        ],
        &rows,
    );
    Ok(())
}

fn bench_kdf(quick: bool, out: &mut Results) -> Result<(), String> {
    println!("### 2. KDFs, Rolling Hash & Check Codes\n");
    let mut rows = Vec::new();

    let r = measure(
        || Ok::<Vec<u8>, String>(derive_key(b"password", b"salt123456789012", 8, 1)),
        quick,
        "derive_key",
    )?;
    out.push(("kdf/derive_key".to_string(), r.clone()));
    rows.push(vec![
        "`derive_key` (ROMix)".to_string(),
        "logn=8, passes=1".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 1),
        "Memory-hard KDF".to_string(),
    ]);

    let roller = SinhaRoll::new(Some(RollInput::Text("sinha-benchmark-seed")), true);
    let r = measure(
        || Ok::<u64, String>(roller.hash(RollInput::Text("benchmark-test-string"))),
        quick,
        "hash",
    )?;
    out.push(("kdf/roll".to_string(), r.clone()));
    rows.push(vec![
        "`SinhaRoll.hash`".to_string(),
        "21-char string".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 0),
        "61-bit polynomial hash".to_string(),
    ]);

    let coded = with_check("\u{0d9a}\u{0d9b}\u{0d9c}\u{0d9d}\u{0d9e}\u{0d85}\u{0d86}")
        .map_err(|e| e.to_string())?;
    let r = measure(
        || correct_check(&coded).map_err(|e| e.to_string()),
        quick,
        "correct_check",
    )?;
    out.push(("kdf/check".to_string(), r.clone()));
    rows.push(vec![
        "`correct_check`".to_string(),
        "GF(2^6)".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 0),
        "Single-error correction".to_string(),
    ]);

    table(
        &[
            "Operation",
            "Parameters",
            "Median / Op",
            "Ops / Sec",
            "Notes",
        ],
        &rows,
    );
    println!(
        "> KDF uses `logn=8` so the benchmark stays fast; the production default is `logn=20`.\n"
    );
    Ok(())
}

fn bench_rsa(quick: bool, out: &mut Results) -> Result<(), String> {
    println!("### 3. RSA Public-Key Crypto (1024-bit, demo size)\n");
    let (public, private) = rsa::generate_keypair(1024, true).map_err(|e| e.to_string())?;
    let ct = rsa::encrypt_pk(b"Hello RSA", &public, 8).map_err(|e| e.to_string())?;
    let sig = rsa::sign("Hello RSA", &private, 8);

    let mut rows = Vec::new();

    let r = measure(
        || rsa::generate_keypair(1024, true).map_err(|e| e.to_string()),
        quick,
        "generate_keypair",
    )?;
    out.push(("rsa/generate_keypair".to_string(), r.clone()));
    rows.push(vec![
        "`generate_keypair`".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 1),
        "Random prime search (high variance)".to_string(),
    ]);

    let r = measure(
        || rsa::encrypt_pk(b"Hello RSA", &public, 8).map_err(|e| e.to_string()),
        quick,
        "encrypt_pk",
    )?;
    out.push(("rsa/encrypt_pk".to_string(), r.clone()));
    rows.push(vec![
        "`encrypt_pk` (Hybrid)".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 1),
        "OAEP + Sponge AEAD".to_string(),
    ]);

    let r = measure(
        || rsa::decrypt_pk(&ct, &private).map_err(|e| e.to_string()),
        quick,
        "decrypt_pk",
    )?;
    out.push(("rsa/decrypt_pk".to_string(), r.clone()));
    rows.push(vec![
        "`decrypt_pk` (Hybrid)".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 1),
        "OAEP + Sponge AEAD".to_string(),
    ]);

    let r = measure(
        || Ok::<String, String>(rsa::sign("Hello RSA", &private, 8)),
        quick,
        "sign",
    )?;
    out.push(("rsa/sign".to_string(), r.clone()));
    rows.push(vec![
        "`sign` (RSA-PSS)".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 1),
        "Signature generation".to_string(),
    ]);

    let r = measure(
        || {
            if !rsa::verify("Hello RSA", &sig, &public) {
                return Err("RSA signature failed to verify".to_string());
            }
            Ok(true)
        },
        quick,
        "verify",
    )?;
    out.push(("rsa/verify".to_string(), r.clone()));
    rows.push(vec![
        "`verify` (RSA-PSS)".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 1),
        "Signature verification".to_string(),
    ]);

    table(&["Operation", "Median / Op", "Ops / Sec", "Notes"], &rows);
    Ok(())
}

fn encode_options(mode: &str, encoding: &'static str) -> EncodeOptions<'static> {
    let mode = match mode {
        "encrypt" => Mode::Encrypt,
        "nested" => Mode::Nested,
        _ => Mode::Sign,
    };
    EncodeOptions {
        mode,
        encryption_key: None,
        claims_opts: BuildClaimsOptions::default(),
        headers: None,
        alg: DEFAULT_ALG,
        encoding,
    }
}

fn bench_jwt(quick: bool, out: &mut Results) -> Result<(), String> {
    println!("### 4. Sinhala-JWT\n");
    let key = SinhaKey::generate(None);
    let mut claims = JsonObject::new();
    claims.insert("sub", Json::Str("user-42".to_string()));
    claims.insert("role", Json::Str("admin".to_string()));
    let mut rows = Vec::new();

    let modes = [
        ("sign", "MAC authenticated", "MAC verified"),
        ("encrypt", "AEAD encrypted", "AEAD verified & decrypted"),
        ("nested", "Sign, then encrypt", "Decrypt, then verify"),
    ];
    for (mode, enc_note, dec_note) in modes {
        for encoding in ["sinhala", "b64"] {
            let opts = encode_options(mode, encoding);
            let tok = jwt::encode(Some(&claims), &KeyLike::Key(&key), &opts)
                .map_err(|e| e.to_string())?;

            let e = measure(
                || {
                    jwt::encode(Some(&claims), &KeyLike::Key(&key), &opts)
                        .map_err(|e| e.to_string())
                },
                quick,
                "encode",
            )?;
            let d = measure(
                || {
                    jwt::decode(&tok, &KeyLike::Key(&key), &DecodeOptions::default())
                        .map_err(|e| e.to_string())
                },
                quick,
                "decode",
            )?;
            out.push((format!("jwt/encode/{mode}/{encoding}"), e.clone()));
            out.push((format!("jwt/decode/{mode}/{encoding}"), d.clone()));
            let mut label = mode.to_string();
            if let Some(first) = label.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            let row_label = format!("{label} / {encoding}");
            rows.push(vec![
                "`jwt.encode`".to_string(),
                row_label.clone(),
                fmt_ms(e.median_ms),
                fmt_number(e.ops_per_sec, 0),
                format!("{} chars; {enc_note}", tok.chars().count()),
            ]);
            rows.push(vec![
                "`jwt.decode`".to_string(),
                row_label,
                fmt_ms(d.median_ms),
                fmt_number(d.ops_per_sec, 0),
                dec_note.to_string(),
            ]);
        }
    }

    let tok = jwt::encode(
        Some(&claims),
        &KeyLike::Key(&key),
        &encode_options("sign", "sinhala"),
    )
    .map_err(|e| e.to_string())?;
    let r = measure(
        || jwt::recode(&tok, "b64").map_err(|e| e.to_string()),
        quick,
        "recode",
    )?;
    out.push(("jwt/recode".to_string(), r.clone()));
    rows.push(vec![
        "`jwt.recode`".to_string(),
        "Sinhala \u{2192} ASCII".to_string(),
        fmt_ms(r.median_ms),
        fmt_number(r.ops_per_sec, 0),
        "No key needed".to_string(),
    ]);

    let issuer_opts = SinhaJWTOptions {
        issuer: Some("bench"),
        audience: Some("web"),
        ..Default::default()
    };
    let issuer = SinhaJWT::new(key.clone(), &issuer_opts).map_err(|e| e.to_string())?;
    let pair = issuer
        .issue_pair("user-42", None, None)
        .map_err(|e| e.to_string())?;
    let v = measure(
        || issuer.verify(&pair.access).map_err(|e| e.to_string()),
        quick,
        "verify",
    )?;
    out.push(("jwt/verify_full".to_string(), v.clone()));
    rows.push(vec![
        "`SinhaJWT.verify`".to_string(),
        "iss + aud".to_string(),
        fmt_ms(v.median_ms),
        fmt_number(v.ops_per_sec, 0),
        "Full policy check".to_string(),
    ]);

    table(
        &[
            "Operation",
            "Mode / Encoding",
            "Median / Op",
            "Ops / Sec",
            "Notes",
        ],
        &rows,
    );
    Ok(())
}

// --------------------------------------------------------------------------
fn parse_args(argv: &[String]) -> Result<(RunOptions, bool), String> {
    let mut opts = RunOptions {
        quick: false,
        only: Vec::new(),
        json: None,
    };
    let add_only = |opts: &mut RunOptions, values: &[String]| -> Result<(), String> {
        for value in values {
            if !SECTIONS.contains(&value.as_str()) {
                let choices = SECTIONS
                    .iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "argument --only: invalid choice: '{value}' (choose from {choices})"
                ));
            }
        }
        opts.only.extend(values.iter().cloned());
        Ok(())
    };

    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "--bench" {
            // Cargo passes `--bench` to benchmark executables; this harness=false
            // target already knows it is running in benchmark mode.
        } else if arg == "--quick" {
            opts.quick = true;
        } else if arg == "--json" {
            if i + 1 >= argv.len() {
                return Err("argument --json: expected one argument".to_string());
            }
            i += 1;
            opts.json = Some(argv[i].clone());
        } else if let Some(value) = arg.strip_prefix("--json=") {
            opts.json = Some(value.to_string());
        } else if arg == "--only" {
            let mut values = Vec::new();
            while i + 1 < argv.len() && !argv[i + 1].starts_with('-') {
                i += 1;
                values.push(argv[i].clone());
            }
            if values.is_empty() {
                return Err("argument --only: expected at least one argument".to_string());
            }
            add_only(&mut opts, &values)?;
        } else if let Some(value) = arg.strip_prefix("--only=") {
            add_only(&mut opts, &[value.to_string()])?;
        } else if arg == "-h" || arg == "--help" {
            return Ok((opts, true));
        } else {
            return Err(format!("unrecognized arguments: {arg}"));
        }
        i += 1;
    }
    Ok((opts, false))
}

fn wanted(opts: &RunOptions, name: &str) -> bool {
    opts.only.is_empty() || opts.only.iter().any(|s| s == name)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_number(value: f64) -> String {
    if value.is_finite() {
        format!("{value}")
    } else {
        "null".to_string()
    }
}

fn write_json(path: &str, info: &SystemInfo, results: &Results) -> Result<(), String> {
    let mut out = String::new();
    out.push_str("{\n  \"system\": {\n");
    out.push_str(&format!(
        "    \"sinha\": \"{}\",\n",
        json_escape(info.sinha)
    ));
    out.push_str(&format!(
        "    \"platform\": \"{}\",\n",
        json_escape(&info.platform)
    ));
    out.push_str(&format!("    \"rust\": \"{}\",\n", json_escape(&info.rust)));
    out.push_str(&format!("    \"cpu\": \"{}\",\n", json_escape(&info.cpu)));
    out.push_str(&format!("    \"mode\": \"{}\"\n", json_escape(info.mode)));
    out.push_str("  },\n  \"results\": {\n");
    for (idx, (key, m)) in results.iter().enumerate() {
        let comma = if idx + 1 < results.len() { "," } else { "" };
        out.push_str(&format!("    \"{}\": {{\n", json_escape(key)));
        out.push_str(&format!("      \"name\": \"{}\",\n", json_escape(&m.name)));
        out.push_str(&format!(
            "      \"median_ms\": {},\n",
            json_number(m.median_ms)
        ));
        out.push_str(&format!("      \"best_ms\": {},\n", json_number(m.best_ms)));
        out.push_str(&format!(
            "      \"ops_per_sec\": {},\n",
            json_number(m.ops_per_sec)
        ));
        out.push_str(&format!("      \"loops\": {},\n", m.loops));
        out.push_str(&format!("      \"samples\": {}\n", m.samples));
        out.push_str(&format!("    }}{comma}\n"));
    }
    out.push_str("  }\n}\n");
    fs::write(path, out).map_err(|e| format!("error writing {path}: {e}"))
}

fn run() -> i32 {
    let argv: Vec<String> = env::args().skip(1).collect();
    let (opts, help) = match parse_args(&argv) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}");
            return 2;
        }
    };
    if help {
        println!(
            "usage: benchmark [-h] [--quick] [--only {{aead,kdf,rsa,jwt}} [{{aead,kdf,rsa,jwt}} ...]] [--json FILE]"
        );
        return 0;
    }

    let info = system_info(opts.quick);
    println!("## \u{26a1} Sinha Benchmark Results\n");
    println!("- **Sinha:** {}", info.sinha);
    println!("- **Platform:** {}", info.platform);
    println!("- **Rust:** {}", info.rust);
    println!("- **Processor:** {}", info.cpu);
    println!("- **Mode:** {}\n", info.mode);

    let mut results: Results = Vec::new();
    let mut failures = 0;
    let started = Instant::now();
    let runners: [(&str, fn(bool, &mut Results) -> Result<(), String>); 4] = [
        ("aead", bench_aead),
        ("kdf", bench_kdf),
        ("rsa", bench_rsa),
        ("jwt", bench_jwt),
    ];
    for (name, runner) in runners {
        if !wanted(&opts, name) {
            continue;
        }
        if let Err(err) = runner(opts.quick, &mut results) {
            failures += 1;
            println!("> \u{26a0}\u{fe0f} Section `{name}` failed: `{err}`\n");
            eprintln!("section {name} failed: {err}");
        }
    }

    let elapsed = started.elapsed().as_secs_f64();
    println!(
        "> *Measured with `std::time::Instant` in Rust (median of several samples). Results vary by hardware. Total benchmark time: {elapsed:.0} s.*"
    );

    if let Some(path) = &opts.json {
        if let Err(err) = write_json(path, &info, &results) {
            eprintln!("error: {err}");
            return 1;
        }
    }
    if failures > 0 {
        1
    } else {
        0
    }
}

fn main() {
    std::process::exit(run());
}
