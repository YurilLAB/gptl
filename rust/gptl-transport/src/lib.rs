//! gptl-transport — Phase 1 single-hop anonymized transport.
//!
//! Implements:
//! - Fixed 512-byte cell protocol (traffic-size resistant)
//! - ntor-lite handshake (X25519 + HKDF-SHA256)
//! - ChaCha20Poly1305 per-circuit cell encryption
//! - SOCKS5 proxy front-end (RFC 1928)
//! - Relay node (CREATE/CREATED handshake + RELAY cell forwarding)
//! - Bootstrap directory (JSON relay descriptor list)

pub mod bootstrap;
pub mod cell;
pub mod circuit;
pub mod circuit_pool;
pub mod crypto;
pub mod guard;
pub mod handshake;
pub mod metrics;
pub mod observer;
pub mod path;
pub mod proxy;
pub mod relay_conn;
pub mod relay_node;
pub mod selftest;
pub mod socks5;
pub mod storage;

pub use bootstrap::{BootstrapConfig, RelayDescriptor, SignedDirectory};
pub use cell::{Cell, CellType, RelayCell, RelayCommand};
pub use circuit::{Circuit, CircuitStream};
pub use circuit_pool::{CircuitPool, CircuitPoolManager, PoolConfig};
pub use crypto::{CellCipher, CircuitCiphers, RelayCiphers};
pub use guard::{GuardConfig, GuardManager, GuardSet};
pub use handshake::{RelayStaticKey, SessionKeys};
pub use metrics::{serve_metrics, ClientMetrics, RelayMetrics};
pub use observer::{
    noop_observer, CircuitObserver, CompositeObserver, FailureKind, NoopObserver, SharedObserver,
};
pub use path::{PathConfig, PathSelector, RelayPath};
pub use proxy::{run as run_proxy, ProxyConfig};
pub use relay_conn::RelayConn;
pub use relay_node::{RelayNode, RelayOptions};
pub use socks5::ConnectRequest;

/// Top-level error type for the transport layer.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Low-level I/O failure (TCP read/write, bind, connect).
    #[error("I/O error: {0}")]
    Io(String),

    /// Protocol violation (unexpected cell type, malformed data, etc.).
    #[error("Protocol error: {0}")]
    Protocol(String),

    /// Handshake failure (key confirmation mismatch, wrong fingerprint, etc.).
    #[error("Handshake error: {0}")]
    Handshake(String),

    /// Cryptographic failure (encryption/decryption error, counter exhausted).
    #[error("Crypto error: {0}")]
    Crypto(String),

    /// SOCKS5 negotiation error.
    #[error("SOCKS5 error: {0}")]
    Socks5(String),

    /// Bootstrap directory error (missing file, invalid JSON, bad pubkey).
    #[error("Bootstrap error: {0}")]
    Bootstrap(String),

    /// The circuit has been destroyed (received DESTROY cell or connection dropped).
    #[error("Circuit closed")]
    CircuitClosed,

    /// The underlying TCP connection closed cleanly (EOF).
    #[error("Connection closed")]
    ConnectionClosed,
}

impl TransportError {
    /// Stable diagnostic category for logs and observers. The detailed
    /// error can contain an endpoint, a local path or data from a peer.
    pub fn category(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Protocol(_) => "protocol",
            Self::Handshake(_) => "handshake",
            Self::Crypto(_) => "crypto",
            Self::Socks5(_) => "socks5",
            Self::Bootstrap(_) => "bootstrap",
            Self::CircuitClosed => "circuit_closed",
            Self::ConnectionClosed => "connection_closed",
        }
    }
}

/// Convert a wire host to the bare form expected by (host, port) lookup.
/// Brackets delimit IPv6 literals only. Keep names intact for relay-side DNS.
pub(crate) fn lookup_host_name(host: &str) -> Option<&str> {
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if let Some(literal) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        literal.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(literal);
    }
    if host.contains(['[', ']']) {
        return None;
    }
    if host.contains(':') {
        host.parse::<std::net::Ipv6Addr>().ok()?;
    }
    Some(host)
}

/// Return an ASCII hostname suitable for external DNS, without its final
/// root dot. This is a disclosure policy, independent of address filtering
/// after resolution. Applications should encode international names as IDNA.
pub fn public_dns_name(host: &str) -> Option<&str> {
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253 || !name.contains('.') {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    let (_, suffix) = name.rsplit_once('.')?;
    // Do not send local, reverse-lookup or alternate namespace names to
    // a public resolver. Numeric addresses have a separate, literal path.
    if !suffix.bytes().any(|b| b.is_ascii_alphabetic())
        || [
            "localhost",
            "local",
            "localdomain",
            "internal",
            "home",
            "lan",
            "corp",
            "arpa",
            "onion",
            "i2p",
            "alt",
            "invalid",
            "test",
            "example",
        ]
        .iter()
        .any(|reserved| suffix.eq_ignore_ascii_case(reserved))
    {
        return None;
    }
    Some(name)
}

/// Use the same destination policy before opening a circuit, writing a
/// stream request and resolving a received request.
pub(crate) fn stream_host(host: &str) -> Option<&str> {
    let host = lookup_host_name(host)?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        Some(host)
    } else {
        public_dns_name(host)
    }
}

/// Conservative address scope for explicit sharing with external services or
/// inclusion in relay-only ICE candidates. This excludes protocol and transition
/// space in addition to the exit policy. Callers still need consent to share.
pub fn is_public_for_disclosure(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    let ip = ip.to_canonical();
    if relay_node::is_private_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !matches!(v4.octets(), [192, 0, 0, _] | [192, 88, 99, _]),
        IpAddr::V6(v6) => {
            let [high, next, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&high) && !(high == 0x2001 && next < 0x200) && high != 0x2002
        }
    }
}
