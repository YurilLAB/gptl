//! gptl-authority — generate a directory authority key and sign relay directories.
//!
//! The relay directory (`relays.json`) is the root of trust: clients connect to
//! whatever relays it lists. Signing it with an authority key — and pinning the
//! authority public key on the client (`gptl-client --authority-key <HEX>`) —
//! prevents a tampered directory from substituting attacker-controlled relays.
//!
//! # Usage
//!
//! ```text
//! gptl-authority keygen --key-file <PATH>
//!     Create an ed25519 key file and print only the public key.
//!
//! gptl-authority sign --key-file <PATH> --relays <relays.json> [--out <PATH>]
//!     Sign an unsigned directory ({"relays":[...]}) and emit a signed one
//!     (to stdout, or to --out). Distribute the public key to clients.
//! ```

use gptl_transport::{
    bootstrap::{BootstrapConfig, SignedDirectory},
    storage,
};
use rand_core::{OsRng, RngCore};
use std::path::{Path, PathBuf};
use std::process::exit;
use zeroize::Zeroizing;

fn main() {
    let args = Zeroizing::new(std::env::args().collect::<Vec<_>>());
    match args.get(1).map(String::as_str) {
        Some("keygen") => match &args[2..] {
            [] => keygen(None),
            [flag, path] if flag == "--key-file" && !path.starts_with("--") => {
                keygen(Some(Path::new(path)))
            }
            _ => {
                eprintln!("usage: gptl-authority keygen --key-file <PATH>");
                exit(2);
            }
        },
        Some("sign") => sign(&args[2..]),
        _ => {
            eprintln!(
                "usage:\n  \
                 gptl-authority keygen --key-file <PATH>\n  \
                 gptl-authority sign --key-file <PATH> --relays <relays.json> [--out <PATH>]"
            );
            exit(2);
        }
    }
}

fn keygen(path: Option<&Path>) {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    if let Some(path) = path {
        storage::create_key(path, &seed).unwrap_or_else(|e| {
            eprintln!("error creating authority key {}: {e}", path.display());
            exit(1);
        });
    } else {
        // Preserve the original no-argument interface for existing scripts.
        eprintln!("warning: use --key-file <PATH> to keep the private key out of stderr");
        eprintln!(
            "authority PRIVATE key (KEEP SECRET): {}",
            hex::encode(*seed)
        );
    }
    println!("{}", hex::encode(sk.verifying_key().to_bytes()));
    eprintln!("(public key printed to stdout; pin it on clients with --authority-key)");
}

fn sign(args: &[String]) {
    let mut key_hex = None;
    let mut key_file = None;
    let mut relays_path = None;
    let mut out_path = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let Some(value) = it.next().filter(|v| !v.starts_with("--")) else {
            eprintln!("error: expected a value after each option");
            exit(2);
        };
        match flag.as_str() {
            "--key" if key_hex.is_none() => key_hex = Some(value),
            "--key-file" if key_file.is_none() => key_file = Some(Path::new(value)),
            "--relays" if relays_path.is_none() => relays_path = Some(PathBuf::from(value)),
            "--out" if out_path.is_none() => out_path = Some(PathBuf::from(value)),
            _ => {
                eprintln!("error: unknown or repeated signing option");
                exit(2);
            }
        }
    }

    let relays_path = relays_path.unwrap_or_else(|| {
        eprintln!("error: --relays <relays.json> is required");
        exit(2);
    });
    let seed = match (key_file, key_hex) {
        (Some(path), None) => {
            let key = storage::read_key(path).unwrap_or_else(|e| {
                eprintln!("error reading authority key {}: {e}", path.display());
                exit(1);
            });
            if let Some(out) = &out_path {
                if let (Ok(input), Ok(output)) = (path.canonicalize(), out.canonicalize()) {
                    if input == output {
                        eprintln!("error: output would overwrite the authority key");
                        exit(2);
                    }
                }
            }
            key
        }
        (None, Some(hex)) => {
            eprintln!("warning: use --key-file <PATH> to avoid private key arguments");
            let mut seed = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(hex.trim(), seed.as_mut()).unwrap_or_else(|_| {
                eprintln!("error: --key must be a 32-byte hex private key");
                exit(1);
            });
            seed
        }
        _ => {
            eprintln!("error: supply exactly one of --key-file or --key");
            exit(2);
        }
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);

    let cfg = BootstrapConfig::from_json_file(&relays_path).unwrap_or_else(|e| {
        eprintln!("error: load {}: {}", relays_path.display(), e);
        exit(1);
    });
    if let Err(e) = cfg.validate() {
        eprintln!("error: directory invalid: {}", e);
        exit(1);
    }

    let signed = SignedDirectory::sign(cfg.relays, &signing_key);
    let json = serde_json::to_string_pretty(&signed).expect("serialize signed directory");

    match out_path {
        Some(path) => {
            storage::replace_snapshot(&path, json.as_bytes()).unwrap_or_else(|e| {
                eprintln!("error: write {}: {}", path.display(), e);
                exit(1);
            });
            eprintln!("signed directory written to {}", path.display());
            eprintln!(
                "authority public key: {}",
                hex::encode(signing_key.verifying_key().to_bytes())
            );
        }
        None => println!("{}", json),
    }
}
