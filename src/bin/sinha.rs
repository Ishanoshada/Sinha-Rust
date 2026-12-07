//! Minimal CLI for the Sinha Rust port. Not a 1:1 flag clone of the Python
//! `sinha` CLI, but exposes the core library features from the command line.

use sinha::cipher::{decrypt_str, encrypt};
use sinha::encoding::generate_key;
use sinha::hashing::{sinha_hash, sinha_mac};
use sinha::jwt::{self, DecodeOptions, EncodeOptions, KeyLike, SinhaKey};
use sinha::kdf::MIN_LOGN;
use sinha::rsa;
use std::env;

fn usage() -> ! {
    eprintln!(
        "sinha - Sinha cryptographic toolkit (Rust port)\n\nUsage:\n  sinha genkey [group]\n  sinha hash <text> [letters]\n  sinha mac <key> <text> [letters]\n  sinha encrypt <password> <text>\n  sinha decrypt <password> <ciphertext>\n  sinha rsa-keygen [bits]\n  sinha rsa-encrypt <pubkey-letters> <text>\n  sinha rsa-decrypt <privkey-letters> <ciphertext>\n  sinha jwt-encode <key-letters> <subject>\n  sinha jwt-decode <key-letters> <token>\n"
    );
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let result: Result<(), String> = match args[1].as_str() {
        "genkey" => {
            let group = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(11);
            println!("{}", generate_key(group));
            Ok(())
        }
        "hash" => {
            let text = args.get(2).cloned().unwrap_or_else(|| usage());
            let letters = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(43);
            println!("{}", sinha_hash(text.as_str(), letters, 0, true));
            Ok(())
        }
        "mac" => {
            if args.len() < 4 {
                usage();
            }
            let letters = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(22);
            println!("{}", sinha_mac(args[2].as_str(), args[3].as_str(), letters));
            Ok(())
        }
        "encrypt" => {
            if args.len() < 4 {
                usage();
            }
            encrypt(args[3].as_bytes(), Some(&args[2]), None, MIN_LOGN, 1, 8, false, false)
                .map(|s| println!("{}", s))
                .map_err(|e| e.to_string())
        }
        "decrypt" => {
            if args.len() < 4 {
                usage();
            }
            decrypt_str(&args[3], Some(&args[2]), None, MIN_LOGN, 1, false)
                .map(|s| println!("{}", s))
                .map_err(|e| e.to_string())
        }
        "rsa-keygen" => {
            let bits: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2048);
            rsa::generate_keypair(bits, bits < 2048)
                .map(|(public, private)| {
                    println!("PUBLIC:\n{}", rsa::export_public(&public, 8));
                    println!(
                        "PRIVATE:\n{}",
                        rsa::export_private(&private, None, &rsa::ExportPrivateOptions::default()).unwrap()
                    );
                })
                .map_err(|e| e.to_string())
        }
        "rsa-encrypt" => {
            if args.len() < 4 {
                usage();
            }
            rsa::import_public(&args[2])
                .map_err(|e| e.to_string())
                .and_then(|public| rsa::encrypt_pk(args[3].as_bytes(), &public, 8).map_err(|e| e.to_string()))
                .map(|s| println!("{}", s))
        }
        "rsa-decrypt" => {
            if args.len() < 4 {
                usage();
            }
            rsa::import_private(&args[2], None, &rsa::Kdf::Auto, MIN_LOGN, 1, false)
                .map_err(|e| e.to_string())
                .and_then(|private| rsa::decrypt_pk(&args[3], &private).map_err(|e| e.to_string()))
                .map(|bytes| println!("{}", String::from_utf8_lossy(&bytes)))
        }
        "jwt-encode" => {
            if args.len() < 4 {
                usage();
            }
            SinhaKey::from_sinha_key(&args[2], None)
                .map_err(|e| e.to_string())
                .and_then(|key| {
                    let mut claims = jwt::JsonObject::new();
                    claims.insert("sub", jwt::Json::Str(args[3].clone()));
                    jwt::encode(Some(&claims), &KeyLike::Key(&key), &EncodeOptions::default()).map_err(|e| e.to_string())
                })
                .map(|token| println!("{}", token))
        }
        "jwt-decode" => {
            if args.len() < 4 {
                usage();
            }
            SinhaKey::from_sinha_key(&args[2], None)
                .map_err(|e| e.to_string())
                .and_then(|key| jwt::decode(&args[3], &KeyLike::Key(&key), &DecodeOptions::default()).map_err(|e| e.to_string()))
                .map(|claims| {
                    for (k, v) in claims.iter() {
                        println!("{}: {:?}", k, v);
                    }
                })
        }
        _ => usage(),
    };
    if let Err(e) = result {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
