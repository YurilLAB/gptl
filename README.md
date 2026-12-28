# GPTL - General Purpose Transport Layer

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

A research anonymity network with defenses against modern attacks on Tor, I2P, and VPN systems.

> **Part of the Yuril suite — ypanel.** GPTL is surfaced in **ypanel**, Yuril Security's unified operator control panel (`https://yurillab.dev/ypanel`): relays, circuits, streams, and an honest capabilities scorecard that mirrors the implementation status below. See [`docs/ypanel.md`](docs/ypanel.md) for the connection model + current status.

> ### ⚠️ Implementation status (read before relying on this)
>
> GPTL is a **research implementation**. The cryptographic transport (`gptl-transport`)
> is real and works end-to-end, but several advertised defenses are implemented as
> **standalone library modules that are not yet wired into the live data path.**
> Verified by reading the code and by running a live 2-hop circuit under packet capture:
>
> **Active in the live SOCKS5 → relay data path:**
> - Authenticated ntor-style handshake + per-hop layered AEAD (1- and 2-hop) —
>   *verified: no plaintext leaks on inter-relay hops, every cell is a fixed 512 bytes*
> - Random-interval padding cells
> - Optional signed bootstrap directories. Pin the Ed25519 public key with
>   `gptl-client --authority-key <HEX>` to require verification. Without a pin,
>   the client trusts the file and logs a warning.
> - Persistent entry guards (load/save/rotate), with `gptl-client --guards <PATH>`
> - Circuit pool pre-building, with `gptl-client --pool-size <N>`
> - Relay-side exit policy — *verified live: loopback / 169.254.169.254 / RFC1918 / SMTP blocked*
> - The client and exit both reject malformed, single-label and selected local or reserved DNS names.
> - Per-IP connection cap, handshake timeout, per-stream write timeout, `max_connections` cap
>
> **Outside the live transport**
> - The whole `gptl-core::anti_surveillance` pipeline (adaptive/WTF-PAD padding,
>   traffic shaping, timing protection, circuit obfuscation, flow-correlation defense) —
>   `gptl-transport` does not depend on `gptl-core`, so `protect_outgoing` is never called
> - The whole `gptl-routing` crate (BGP/RPKI protection, Sybil defense, resource/PoW
>   protection, DNS-leak guard, WebRTC-leak guard) — `RoutingManager` is not instantiated
>   by any binary; its circuit builder returns mock paths
> - Network consensus across multiple directory authorities
> - The experimental X25519 + ML-KEM-768 exchange and ratchet in `gptl-crypto`
>
> The "10 attack categories" below describe the *design and the code that exists*, not a
> set of protections all active in the shipped data path. See **Security Considerations →
> Threat model** for the honest per-attack status.

## Overview

GPTL implements cutting-edge countermeasures against 10 major attack categories identified in academic research from 2005-2024:

1. **Traffic Confirmation Attacks** (Murdoch-Danezis, 2005)
2. **Website Fingerprinting** (Panchenko et al., 2011-2016)
3. **Circuit Fingerprinting** (Kwon et al., 2015)
4. **Guard Discovery Attacks** (Overlier-Syverson, 2006)
5. **Sniper Attacks** (Resource Exhaustion) (Jansen et al., 2014)
6. **Sybil Attacks** (Biryukov et al., 2013)
7. **BGP Hijacking Attacks** (RAPTOR) (Sun et al., 2015)
8. **Timing Attacks**
9. **DNS Leakage**
10. **WebRTC Leakage**

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    APPLICATION LAYER                        │
│  - WebRTC Guard    - DNS Guard    - Protocol Hardening      │
├─────────────────────────────────────────────────────────────┤
│                    CIRCUIT LAYER                            │
│  - Circuit Shield  - Vanguards    - Guard Armor             │
├─────────────────────────────────────────────────────────────┤
│                    ROUTING LAYER                            │
│  - BGP Guard       - AS-Aware Selection    - Multi-Path     │
├─────────────────────────────────────────────────────────────┤
│                    TRANSPORT LAYER                          │
│  - Timing Shield   - Traffic Shaping    - Adaptive Padding  │
├─────────────────────────────────────────────────────────────┤
│                    RESOURCE LAYER                           │
│  - Resource Guard  - Sybil Shield    - Rate Limiting        │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Rust 1.89 or later, with Cargo
- A C compiler. CI also installs `cmake`, `clang` and `nasm` for `aws-lc-rs`.

### Building

```bash
cd rust
cargo build --release
```

### Running a relay and a client locally

This is for trying GPTL out on one computer. Do not rely on it for anonymity: see the
implementation status above.

Run every command in `rust/`, after the release build. `target/` is not tracked by git, so
the key stays out of the repository.

1. Create a relay key and `relays.json`, the directory that tells the client which relays
   exist. The key file is created if it does not exist.

   ```bash
   ./target/release/gptl-node --key target/relay1.key --listen 127.0.0.1:9001 --nickname relay1 --print-descriptor > target/relays.json
   ```

2. Start the relay. `--allow-private` lets it connect to your own computer, which it refuses
   by default. Never use that option on a relay that others can reach.

   ```bash
   ./target/release/gptl-node --key target/relay1.key --listen 127.0.0.1:9001 --nickname relay1 --allow-private
   ```

3. In a second terminal, start the client. It is a SOCKS5 proxy on `127.0.0.1:1080`.

   ```bash
   ./target/release/gptl-client --relays target/relays.json --listen 127.0.0.1:1080
   ```

4. In a third terminal, start something to connect to, for example a web server:

   ```bash
   python3 -m http.server 8000 --bind 127.0.0.1
   ```

5. In a fourth terminal, fetch a page through the relay:

   ```bash
   curl --socks5-hostname 127.0.0.1:1080 http://127.0.0.1:8000/
   ```

The commands also work in PowerShell 7. Windows PowerShell 5.1 writes `>` as UTF-16, which
the client cannot read.

With one relay, that relay sees both who connects and where to. For two, repeat steps 1 and 2
with `relay2`, port 9002 and another output file, put both entries in one list, and start the
client with `--hops 2`:

```json
{
  "relays": [
    { "nickname": "relay1", "address": "127.0.0.1:9001", "pubkey_hex": "<from step 1>" },
    { "nickname": "relay2", "address": "127.0.0.1:9002", "pubkey_hex": "<from step 1>" }
  ]
}
```

Startup checks keep only relays that complete the handshake. The proxy, saved
guards and pool share this active list until the next restart. The directory
on disk stays unchanged. `--hops 2` requires two distinct eligible relays,
including when `--skip-selftest` is used. If no pair is possible the client
exits with an error. Pooled paths also require distinct IPv4 /24 networks
and distinct eight-character nickname prefixes. The client excludes relays
that cannot form a pair before it restores or saves guards. Leave pooling
disabled for the two-relay loopback example above.

The first relay connects to the second, so it needs `--allow-private` as well whenever the
second relay has a private address, on this computer or on a private network. Without it the
client receives a generic refusal. The relay logs a short reason without the address.
`secure-relay` has no such option and always refuses private addresses.

For `--print-descriptor`, supply a persistent `--key` and the specific
`--listen IP:PORT` that clients should use. Descriptor generation does not
open the listener. It rejects wildcard addresses and port zero instead of
inferring a network interface. The default nickname is the first 16 hex
characters of the public key. An explicit `--nickname` is published as given,
so choose a name that does not identify a person or machine.

### Signing a relay directory

For a local signing test, start with the `target/relays.json` created above.
Keep the authority key separate from the relay identity. Run key generation
once, store the public key printed on stdout, and distribute that public key
to the client over a trusted channel.

```bash
pin=$(./target/release/gptl-authority keygen --key-file target/authority.key)
./target/release/gptl-authority sign --key-file target/authority.key --relays target/relays.json --out target/signed.json
./target/release/gptl-client --relays target/signed.json --authority-key "$pin" --guards target/guards.json
```

Use a durable, private directory outside the build tree for long-lived keys.
Both commands require `--key-file`. Scripts that used bare `keygen` or
`sign --key` must switch to the commands above. The old forms exposed key
material in terminal output or process arguments. Rotate a key if it was
captured in shell history, logs or other untrusted storage.

New keys are created exclusively with owner-only file permissions on Unix.
The relay stops if it cannot persist the specified key. The client also stops
if the initial guard state cannot be saved. Later snapshots replace the
previous file atomically, and failures are logged for retry on the next tick.

### Running Tests

```bash
cd rust
cargo test
```

## CLI Usage

The `gptl` binary manages GPTL's settings and shows what is in effect. Settings are stored at
`~/.config/gptl/config.toml` (Unix) or `%APPDATA%\gptl\config.toml` (Windows).

> **The settings do not change the traffic yet.** `gptl-client` and `gptl-node` take their
> options on the command line and do not read this file. `gptl status` lists what is really
> in effect.

### Commands

```
gptl status                              # What is in effect, and what is configured
gptl config show                         # Full configuration table
gptl config show --format json           # Machine-readable JSON
gptl config set <key> <value>            # Change a setting (security changes require confirmation)
gptl config keys                         # All settable keys with accepted values
gptl config reset                        # Reset to defaults
gptl config path                         # Show config file location

gptl security level standard|enhanced|maximum   # Change security level (shows full diff + confirms)
gptl security level enhanced --label-only        # Update label only, keep individual settings
gptl security status                             # Which protection settings are on
gptl security audit                              # Check the settings for inconsistencies

gptl profile list                        # List profiles (built-ins: standard/enhanced/maximum)
gptl profile show <name>                 # Preview a profile
gptl profile apply <name>                # Apply profile (shows diff + confirmation)
gptl profile save <name>                 # Save current config as named profile
gptl profile delete <name>               # Delete a saved profile

# Skip confirmation prompts (for scripting):
gptl -y security level maximum
gptl --yes profile apply standard
```

Security-sensitive changes (turning settings off, lowering the security level) always show
a diff of what will change and ask for confirmation. Use `-y`/`--yes` to bypass in scripts.

The standalone batch shaper accepts `core.target_rate` from 10 through
1000 cells per second. Its batches need at least one cell per call and its
timer uses whole milliseconds. `gptl security audit` flags unsupported
values in existing files. To repair the setting without resetting the
others, run `gptl config set core.target_rate 100`.

## Security Levels

A security level is a preset for the settings above. **It does not protect traffic yet**: the
modules it configures are not wired into the live data path (see the implementation status).
Do not choose a level because of the risk you face.

- **Standard**: traffic padding, DNS-over-HTTPS and WebRTC leak prevention
- **Enhanced** (default): Standard, plus timing jitter, circuit obfuscation and layered guards
- **Maximum**: Enhanced, plus BGP-aware routing, multi-path splitting and more padding

## Module Structure

### `gptl-core`
Core anti-surveillance protections:

- **`anti_surveillance/traffic_shaping.rs`** - Traffic confirmation attack defense
- **`anti_surveillance/padding.rs`** - Website fingerprinting defense (WTF-PAD)
- **`anti_surveillance/timing_protection.rs`** - Timing attack defense
- **`anti_surveillance/circuit_obfuscation.rs`** - Circuit fingerprinting defense
- **`anti_surveillance/flow_correlation_defense.rs`** - DeepCorr defense

### `gptl-routing`
Secure routing and network-level protections:

- **`bgp_protection.rs`** - RAPTOR/BGP hijacking defense with RPKI validation
- **`guard_management.rs`** - Vanguard protection against guard discovery
- **`resource_protection.rs`** - Sniper attack defense with PoW
- **`dns_protection.rs`** - DNS leak prevention with DoH/DoT
- **`webrtc_protection.rs`** - WebRTC leak prevention
- **`sybil_defense.rs`** - Sybil attack detection and prevention
- **`circuit/`** - Circuit pool, health monitoring, and rotation

### `gptl-crypto`
Cryptographic primitives, based on `aws-lc-rs` (its FIPS 140-3 build is not enabled):

- **AEAD ciphers** — AES-256-GCM (primary), ChaCha20-Poly1305 (fallback)
- **Key exchange** — X25519 and an experimental X25519 + ML-KEM-768 exchange
- **Forward secrecy** — Per-message symmetric key ratchet (Double-Ratchet-inspired) with an optional sending-side DH ratchet step; not a full bidirectional Double Ratchet
- **Counter-based nonces** — `needs_rotation()` signals the caller at 2³² messages
- **Key handling** — `PrivateKey` and `SharedSecret` zeroize their buffers on drop

### `gptl-cli`
User-facing command-line interface (`gptl` binary):

- **`main.rs`** — Entry point; dispatches `config`, `security`, `profile`, and `status` subcommands
- Config stored at `~/.config/gptl/config.toml` (Unix) / `%APPDATA%\gptl\config.toml` (Windows)
- Built-in profiles: `standard`, `enhanced`, `maximum` (read-only)
- User profiles: `~/.config/gptl/profiles/<name>.toml`
- Security-sensitive changes require confirmation; use `-y`/`--yes` for scripting

### `gptl-transport`
Wire-level transport layer:

- **Cell protocol** — Fixed 512-byte cells resist traffic-size analysis
- **ntor-lite handshake** — X25519 + HKDF-SHA256 key agreement with HMAC key confirmation
- **Per-circuit encryption** — ChaCha20-Poly1305 with per-direction counter nonces (replay-resistant on the in-order stream; the receive counter only advances after a cell authenticates)
- **Multi-hop circuits** — Two-hop layered encryption via circuit extension
- **SOCKS5 proxy** — RFC 1928 client interface with IPv4, IPv6, and domain support
- **Guard persistence** — Persistent entry guards with rotation and failure tracking
- **Circuit pool** — Pre-built circuits with age/stream expiration and background refill
- **Exit policy** — Blocks connections to private/localhost addresses and SMTP ports
- **Resource limits** — Per-relay caps on concurrent circuits, streams per circuit, and circuit lifetime
- **Padding injection** — Random-interval padding cells during data transfer for traffic analysis resistance
- **Handshake comparisons** — The fingerprint and key confirmation checks use `subtle::ConstantTimeEq`

The proxy allows 10 seconds for the complete SOCKS5 negotiation, 30 seconds
for circuit acquisition and another 30 seconds for the relay to open a stream.
These deadlines end before data transfer. A partial negotiation closes on
timeout. Circuit setup errors return SOCKS5 general failure.

The client and node expose optional aggregate counters at `/metrics`.
Use `--metrics-addr 127.0.0.1:0` for an OS-assigned loopback port. Read
the selected URL from the startup log. The endpoint is unauthenticated,
so limit access to trusted collectors.

With client metrics enabled, compare `gptl_client_socks5_completed_total`,
`gptl_client_socks5_failed_total` and `gptl_client_socks5_timeouts_total`
to distinguish parsed requests, protocol or I/O errors and stalled clients.
A parsed request can still fail upstream. The client reports those timeouts
separately in `gptl_client_stream_timeouts_total`.

#### What a connection reveals

| Observer | Information available |
| --- | --- |
| SOCKS application and local client | Destination and application bytes. Keep the unauthenticated SOCKS listener on a trusted interface. |
| Entry relay | The connecting IP and timing. On a single-hop circuit it is also the exit. |
| Exit relay | Its TCP peer, destination, timing and any application data sent in the clear. Use end-to-end TLS. |
| Exit's system resolver | Names resolved through the host DNS service. The exit requests absolute names to avoid adding search suffixes. |
| Destination | The exit address and anything the application sends, including cookies and account identifiers. |

Have the application send hostnames through SOCKS5 (for example with
`curl --socks5-hostname`). Application DNS lookups and traffic outside
the proxy are outside GPTL's control. Use ASCII DNS names, including IDNA
for international labels. The client checks [name policy](rust/gptl-transport/src/lib.rs)
before requesting a circuit. The exit repeats the check before resolution
and enforces its address policy on resolved IPs. The list includes `.local`,
`.internal`, `.onion`, `.i2p`, `.arpa`, `.test` and `.invalid`. Locally meaningful
names under other suffixes can still look like public DNS names.

Routine transport logs use error categories and omit peer, route and
destination details. Startup still reports listener information and a
relay can publish its public identity. Guard files, explicit diagnostics,
application callbacks and the timing of metrics can reveal activity. Keep
these restricted, including when collecting a support bundle.

### `gptl-relay`

`secure-relay` applies network policy before the GPTL handshake. Each hop
checks its immediate TCP peer. The exit separately blocks private destinations
and SMTP ports. The anonymous protocol has no login endpoint.

#### Run a relay on loopback

From the repository root, use a private working directory for state. This
[example](rust/gptl-relay/secure-relay.example.toml) allows only the local
IPv4 peer and enables strict auditing. The descriptor contains the public key.

```bash
cd rust
cargo build --locked --release -p gptl-transport --bin gptl-node -p gptl-relay --bin secure-relay
mkdir -m 700 relay-state
./target/release/gptl-node --listen 127.0.0.1:9443 --nickname local \
  --key relay-state/relay.key --print-descriptor >relay-state/relay.json
./target/release/secure-relay --config gptl-relay/secure-relay.example.toml
```

Keep the identity file for subsequent starts. Without `server.identity_key_path`,
the relay generates an ephemeral identity. `--config` takes precedence over
`GPTL_RELAY_CONFIG`. Relative paths use the working directory. See the
[relay security guide](rust/gptl-relay/SECURITY_IMPLEMENTATION.md) for startup
checks and recovery. `GPTL_BIND_ADDRESS` overrides the configured socket address and
`GPTL_PORT` changes only its port. Without configuration the listener binds
`0.0.0.0:8443`, so set the bind address explicitly for local runs. Stop with
Ctrl-C or, on Unix, SIGTERM. The process closes active connections before exit.

- `allowed_cidrs` restricts peers when nonempty. `blocked_cidrs` takes priority.
  Use canonical network addresses. IPv4-mapped IPv6 peers share IPv4 policy
  and limits. Concurrent limits remain active if the minute limit is disabled.
- `security.threat_blocklist_path` loads a local file once at startup, with
  one IP address per line and `#` comments. No peer addresses go to an
  external lookup service. For country rules, set `geoblocking_enabled`,
  `geoip_database` to a local MaxMind Country or City file, and
  `allowed_countries` or `blocked_countries` to two-letter codes. A configured
  country check denies unknown locations. Restart to reload files.
- `security.level = "maximum"` requires the minute limit and file logging at
  `info` or `debug`. The relay refuses admission if it cannot save the
  acceptance event. Other levels warn and continue on runtime write errors.
  At any level, configured files must load and verify before the listener opens.
- Admission events record decisions before the handshake. Peer addresses
  require an explicit `audit.record_peer_ip = true`. The relay still needs
  the immediate peer address in memory for policy and limits. Connections
  dropped at the global capacity limit generate a warning without allocating
  an audit task.

#### Upgrading an existing relay

The binary now uses `audit.log_file_path` (default
`/var/log/gptl-relay/audit.log`). Check for older logs at `/var/log/gptl/audit.log`.
A new log creates a separate private `.key` file unless `audit.signing_key_path`
names a pre-provisioned key. Keep the directory writable only by the operator.
Use separate regular files with 32-byte hex keys and owner-only access on Unix.
Leave the `.lock` file in place so only one process writes each log.

**Existing logs require the original signing key.** If it is unavailable,
archive the old log and start a new one at a different path. Startup fails
on invalid history or a missing key. Retained entries (up to 10,000) can be
verified, but detecting deletion or rollback of an entire snapshot requires
independent storage. Unknown TOML fields, TLS or client certificate settings,
and syslog forwarding now cause startup errors.

**Review retention before the first new event.** The next append trims
the expired prefix of the signed log according to `audit.retention_days`
(default 365, positive when auditing is enabled). Opening a file alone
leaves it intact. Older signed entries and backups can still contain peer
IPs. Keep them private and apply your own archival and deletion policy.

#### Account access for library callers

- Use `RelayServer::from_config(&settings).await?` for the same listener, peer
  rules and audit setup as `secure-relay`. It also applies the configured
  sign-in limits, MFA requirements and session settings. MFA is required
  by default. Attach the account provider with `with_auth`. See the
  [account guide](rust/gptl-relay/SECURITY_IMPLEMENTATION.md#account-operations-in-rust)
  for the lower-level builder and policy overrides.
- Configure accounts with `MfaAuthenticator::configure_user`. Use
  `RelayServer::authenticate` for password-only accounts or
  `authenticate_with_totp` for password and TOTP. With the `webauthn` feature,
  use `begin_passkey_login` and `finish_passkey_login` with the same account,
  peer and device. Supply any required TOTP at the first step. A successful
  login activates a session only after the required audit write succeeds.
- **Account updates end existing relay sessions.** Replacing a configuration
  with identical settings also requires a new sign-in. Keep the shared
  authenticator alive. Use `remove_user` for the account and
  `ApiKeyManager::revoke_all_user_keys` for its independently issued keys.
- Use `validate_access_token` to obtain an account identity. The signed
  JWT subject is an opaque per-session value. The server keeps the account
  and device binding. Keep the tokens themselves private.
- Store the **new refresh token** after each renewal. Only one concurrent
  renewal can use a token. The defaults allow five sessions per account
  and expire a session after 30 minutes of inactivity.
- Use `RelayServer::authorize_api_key` with the required scopes. It checks
  the peer policy, rate limits, key restrictions, permissions and quota.
  Direct callers must use `ApiKeyManager::authorize_key` for address-restricted
  keys. Rotation preserves restrictions, expiry and consumed quota. New
  secrets use Argon2id. Rotate older keys to retire legacy SHA-256 hashes.
- Configured relays enforce `rate_limit.requests_per_user_per_minute` across
  access-token checks and API key grants for the same owner. The default is
  60. A failed required audit write releases user and key quota reservations.
  Peer attempts still count. Use positive lifetimes for keys and IP blocks.
- Account state, sessions and rate limits live in memory. Configure these
  library components in the embedding application. The binary does not turn
  `[auth]` or `[session]` settings into a network login requirement.

## Research Documentation

See [`research/TOR_I2P_VPN_ATTACKS_RESEARCH_REPORT.md`](research/TOR_I2P_VPN_ATTACKS_RESEARCH_REPORT.md) for comprehensive analysis of each attack category including:

- Attack mechanisms and effectiveness
- Historical context and evolution
- Academic references
- GPTL countermeasure design rationale

## Key Features

### 1. Traffic Confirmation Defense
- Constant-rate cell transmission
- Multi-path routing
- Cover traffic generation
- Congestion-independent timing

### 2. Website Fingerprinting Defense
- WTF-PAD adaptive padding
- Burst morphing
- Standardized traffic patterns
- Game-theoretic optimization

### 3. Circuit Fingerprinting Defense
- Preemptive circuit padding (PCP)
- Vanguard layered guards
- Circuit type obfuscation
- Standardized cell sequences with random payloads (indistinguishable from real data)

### 4. Guard Discovery Defense
- 3-layer guard architecture
- Predecessor attack detection
- DoS-resistant rotation
- Reputation-based selection

### 5. Sniper Attack Defense
- Proof-of-work circuit allocation
- Memory pool management
- Window-based flow control
- Circuit prioritization

### 6. Sybil Defense
- Economic stake requirements
- Reputation system
- Behavioral pattern detection
- Bandwidth verification
- Trust networks

### 7. BGP Hijacking Defense
- RPKI route validation
- AS-aware path selection (intermediate-hop diversity)
- Real-time hijack detection
- Counter-RAPTOR selection

### 8. Timing Attack Defense
- Poisson-distributed jitter
- Packet batching and reordering
- Clock skew protection
- Watermark detection

### 9. DNS settings for embedding applications

The standalone routing library requires a provider before an external
query. Use `RoutingManager::with_dns_provider`, `DnsGuard::with_provider`
or `DoTResolver::with_provider` with one `DnsProvider` (Cloudflare, Google
or Quad9). The selected provider sees the caller's address and requested
names over DoH or DoT. There is no automatic fallback to another provider.
System DNS changes are unsupported. These APIs leave the SOCKS transport
and the exit's operating system resolver unchanged.

### 10. WebRTC settings for embedding applications

The routing library supplies relay-only ICE settings with empty STUN and
TURN lists. Supply a trusted TURN service and apply the settings in your
application. Disabling WebRTC in the guard stops issuing settings and
passing candidates. Close existing connections in the application.
GPTL does not configure the browser or firewall. A missing DNS or WebRTC
test result means that no measurement was taken.

## Cryptography

The live transport uses X25519, HKDF-SHA256 and ChaCha20-Poly1305.
The table below describes the separate `gptl-crypto` library. Its
[experimental exchange](rust/gptl-crypto/src/kex.rs) combines X25519 with
the ML-KEM-768 implementation in `aws-lc-rs`. The hybrid format is specific
to GPTL and does not implement a TLS named group.

| Primitive | Algorithm | Reference or implementation |
|-----------|-----------|----------|
| Symmetric encryption | AES-256-GCM | NIST FIPS 197 |
| Symmetric fallback | ChaCha20-Poly1305 | RFC 8439 |
| Classic key exchange | X25519 | RFC 7748 |
| Experimental KEM | ML-KEM-768 | `aws-lc-rs` |
| Hybrid key exchange | X25519 + ML-KEM-768 | GPTL library format |
| Forward secrecy | Symmetric KDF ratchet (Double-Ratchet-inspired) | HKDF-SHA256 |
| Crypto library | aws-lc-rs | FIPS 140-3 build not enabled |

The caller is responsible for key rotation when `CellCipher::needs_rotation()`
returns true. Passing the agreement and error-recovery tests verifies functional
behavior. Those tests cannot establish constant-time execution.

## Configuration

The library modules can be configured from code. The GPTL programs do not do this yet.

```rust
use gptl_core::anti_surveillance::{AntiSurveillanceManager, SecurityLevel};
use gptl_routing::RoutingManager;

#[tokio::main]
async fn main() {
    // Configure security level
    let mut manager = AntiSurveillanceManager::new(Default::default());
    manager.set_security_level(SecurityLevel::Maximum).await;

    // Initialize protections
    manager.initialize().await.unwrap();

    // Process cells securely
    let protected_cells = manager.protect_outgoing(cell).await.unwrap();
}
```

## Testing

Each module includes comprehensive unit tests:

```bash
# Run the workspace tests and exercise each Criterion fixture once
cd rust
cargo test --locked --workspace
cargo test --locked --workspace --bench '*'

# Exercise optional WebAuthn and check both feature configurations
cargo test --locked --workspace --all-features
cargo test --locked --workspace --release --no-fail-fast
cargo test --locked --workspace --release --all-features --no-fail-fast
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps --document-private-items
python3 -B ci/test_audit.py
python3 -B ci/audit.py

# Run with logging
RUST_LOG=debug cargo test -- --nocapture

# Run specific module tests
cargo test -p gptl-crypto
cargo test -p gptl-core
cargo test timing_protection
cargo test sybil_defense

# Run SOCKS5 regressions and real loopback transfers from rust/
cargo test --locked -p gptl-transport --lib socks5
cargo test --locked -p gptl-transport --test data_path --test integration_e2e
cargo test --locked -p gptl-relay --test secure_relay
cargo test --locked -p gptl-relay --test credential_changes
cargo test --locked -p gptl-relay --test privacy
cargo test --locked -p gptl-relay --lib during_audit

# Linux smoke tests with log and metrics privacy, policy changes and signal restarts
cargo build --locked --workspace --bins
python3 gptl-relay/tests/cli_smoke.py target/debug

# Run all eleven release fuzz harnesses. Each has its own input budget.
# SOCKS5 caps at 5,000 sockets and peer policy at 16,384 configurations.
# Sessions cap at 32,768 steps and login limits at 65,536 steps.
# The quota model checks up to 100,000 reservations, cancellations and rotations.
# Privacy checks cap at 8,192 session cases and 300,000 hostname cases.
GPTL_FUZZ_ITERS=3000000 cargo test --locked --workspace --release fuzz -- --nocapture
# Supply the GitHub run ID as GPTL_PRIVACY_SEED to reproduce a CI run.
GPTL_PRIVACY_SEED=42 GPTL_FUZZ_ITERS=3000000 cargo test --locked --workspace --release --all-features fuzz_privacy_ -- --nocapture
```

## Security Considerations

### Dependency maintenance

The [workspace lockfile](rust/Cargo.lock) no longer includes the four crates
flagged as unmaintained in the December 2026 RustSec audit. CI runs
[`cargo audit --deny warnings`](rust/ci/audit.py) on Rust code and dependency
changes and weekly. With cargo-audit 0.23.0 an incomplete registry lookup
can return a successful exit code. CI retries that check up to twice and
fails if the registry check remains incomplete. An advisory failure stops
the job immediately.

**Applications using timestamps.** `gptl-core`, `gptl-relay` and `gptl-transport`
now use `time::OffsetDateTime` and `time::SignedDuration` in place of
[`chrono`](https://rustsec.org/advisories/RUSTSEC-2026-0543) types. Update Rust
callers that construct these values. Existing RFC 3339 guard files and change
histories remain readable. The audit serializer preserves the original UTC
fractional digits because the chain hashes the serialized JSON.

**Applications using the experimental hybrid exchange.** The library replaced
[`pqcrypto-kyber`](https://rustsec.org/advisories/RUSTSEC-2024-0381),
[`pqcrypto-traits`](https://rustsec.org/advisories/RUSTSEC-2026-0162) and
[`pqcrypto-internals`](https://rustsec.org/advisories/RUSTSEC-2026-0163).
Switch `KeyExchangeAlgorithm::HybridX25519Kyber768` to
`KeyExchangeAlgorithm::HybridX25519MlKem768`, **upgrade both peers together
and generate new hybrid keys**. Version 1 keys and ciphertexts start with
the four bytes `GPTL` followed by `0x01`. Untagged Kyber keys and ciphertexts
are incompatible. Finish outstanding exchanges using the previous release
before switching. Transport node identities and the live X25519 handshake
are unchanged.

**Relay integrations.** `ThreatFeed::query` returns `ThreatFeedError` on
lookup failure. The threat manager needs `with_external_feeds(true)` before
sharing public IPs with configured remote providers. Review the
[disclosure policy](rust/gptl-relay/SECURITY_IMPLEMENTATION.md#external-services)
and handle unavailable feeds according to your deployment requirements.
With session binding enabled, token refresh requires the original
client address and any bound fingerprint. The original session deadline
caps both tokens. Renewals now rotate the refresh token and previously
issued access tokens retain their existing deadlines. Update Rust struct
literals for `RefreshClaims::jti` and exhaustive error matches for
`RelayError::SessionLimitReached`. Audit writes report persistence errors,
and restoring a saved log requires the signing key that produced it.

**Change history CLI.** Long options are unchanged. Use `-c` for `--change-dir`,
`-C` for `--category`, `-p` for `--component`, `-s` for `--status` and `-q`
for `--search`. The rollback command uses `-i` for `--change-id` and
`firewall-verify` uses `-P` for `--protocol`.

### Current Limitations
- A single pinned directory authority is supported. Network-wide consensus
  across multiple authorities remains unimplemented.
- Performance optimizations for high-throughput scenarios are ongoing
- **No network-wide congestion control yet** (no RTT/window flow control à la Tor
  proposal 324), so throughput/congestion confirmation is not specifically mitigated
- **AS-aware path selection is partial**: Counter-RAPTOR-style resilience scoring exists,
  but live AS-path lookup is not yet wired to real BGP/RouteViews data
- **The wire transport handshake is classical X25519 (ntor-style two-DH).**
  GPTL offers no end-to-end post-quantum protection for live circuits.
- **No probe-resistant bridge transport** (no obfs4/ScrambleSuit-style authenticated,
  high-entropy obfuscation), so entry points are not designed to survive an active
  prober or a censor's passive fully-encrypted-traffic heuristics

#### Relay-server (`gptl-relay`) feature gaps to address before production
- **Sybil defense is not yet enforced end-to-end**: the reputation/stake checks exist,
  but the shield is not populated from the live relay set and stake is self-reported
  rather than proof-verified, so `verify_relay` is effectively permissive today
- **mTLS client-cert auth is a fingerprint allowlist only** — it does not verify the
  certificate chain/signature or validity dates; treat it as a pinned-cert mechanism,
  not full PKI
- **Session and credential storage is process-local.** Applications must
  restore their user configuration and registered passkeys after a restart.
  Live tests use a software-generated assertion. Test the intended origin,
  browser and authenticator before deploying a WebAuthn integration.
- **GeoIP and local threat lists are optional.** Supply and refresh your own
  datasets. An empty policy by itself offers no geographic or feed filtering.

### Threat model and modern-attack resistance (2025)

Low-latency anonymity cannot defeat a **global / end-to-end passive adversary**: an
attacker who observes both the entry and exit sides can correlate flows by timing and
volume. Modern deep-learning flow-correlation attacks — **DeepCorr** (Nasr et al., CCS
2018) and **DeepCoFFEA** (Oh et al., IEEE S&P 2022) — make this practical, and no
low-overhead padding defeats it. GPTL therefore aims to *reduce the probability that one
adversary observes both ends* (entry guards, multi-layer vanguards, path/AS diversity,
traffic splitting), **not** to defeat correlation itself.

| Modern attack | GPTL posture | Status |
|---|---|---|
| Tagging attacks on relay crypto | Per-cell AEAD (ChaCha20-Poly1305, 16-byte tag) — any tampering fails authentication; no malleable AES-CTR + short MAC | **Resisted** |
| Guard discovery (Øverlier–Syverson; PoPETs 2022) | Persistent entry guards are live. The 3-layer guard system (vanguards) is library code | **Partial (vanguards not wired)** |
| Sniper / resource-exhaustion DoS (NDSS 2014) | Bounded queues, per-circuit caps, per-IP connection cap and handshake timeout are live. Proof-of-work is library code | **Partial (proof-of-work not wired)** |
| Onion-service flooding DoS (2019–2020) | GPTL has no onion services. Proof-of-work with effort-scaled difficulty is library code | **Not wired** |
| Circuit fingerprinting (Kwon et al., USENIX 2015) | Preemptive circuit padding + cell-sequence normalization, as library code | **Not wired** |
| Website fingerprinting — DL attacks (DF, CCS 2018; Tik-Tok, PoPETs 2020) | WTF-PAD-style adaptive padding **plus** traffic splitting across paths. Note: WTF-PAD alone is broken by DF/Tik-Tok; splitting (TrafficSliver, CCS 2020) and regularization (RegulaTor, PoPETs 2022) are the credible directions. Only random-interval padding is live | **Not resisted — padding alone is not sufficient** |
| Flow correlation (DeepCorr; DeepCoFFEA) | Reduce both-ends observation via guards/diversity/splitting | **Fundamental limit — not defeated** |
| RAPTOR / BGP & AS-level adversary (USENIX 2015) | RPKI ROV (RFC 6811), Counter-RAPTOR-style resilient selection, AS-path diversity, as library code | **Not wired (and no live AS data yet)** |
| Active probing / fully-encrypted-traffic detection (USENIX 2023) | Relay is silent to non-protocol input and closes promptly; no banner to fingerprint | **Partial (no obfuscated bridge transport)** |
| Harvest-now-decrypt-later (quantum) | Experimental X25519 + ML-KEM-768 in `gptl-crypto` | **Not yet wired into the transport handshake** |

References for each attack are collected in
[`research/TOR_I2P_VPN_ATTACKS_RESEARCH_REPORT.md`](research/TOR_I2P_VPN_ATTACKS_RESEARCH_REPORT.md).

### Security Properties
- **Forward secrecy**: Session keys are ephemeral per circuit. The per-message ratchet in `gptl-crypto` is not used by the transport
- **Tamper-evident logging** (`secure-relay`): Merkle tree-backed audit log with cryptographic integrity
- **Relay exit policy**: Private addresses (127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16, etc.) and SMTP ports blocked
- **Relay resource limits**: Concurrent circuit cap, per-circuit stream cap, handshake timeout, circuit lifetime limit
- **Traffic padding**: Random-interval padding cells injected during active connections
- **Key material hygiene**: Session keys are non-cloneable and zeroized on drop

## Contributing

This project is part of the GPTL security research initiative. See individual module documentation for contribution guidelines.

## License

Licensed under either of:

- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)

at your option.

## Acknowledgments

This implementation is based on research by:

- Murdoch & Danezis (2005) - Traffic confirmation attacks
- Panchenko et al. (2011, 2016) - Website fingerprinting
- Kwon et al. (2015) - Circuit fingerprinting attacks
- Overlier & Syverson (2006) - Guard discovery
- Jansen et al. (2014) - Sniper attacks
- Sun et al. (2015) - RAPTOR attacks
- Biryukov et al. (2013) - Sybil attacks

---

*Note: This is a security research implementation. Production deployment requires additional operational hardening and network infrastructure.*
