# GPTL relay security guide

`secure-relay` accepts anonymous GPTL circuits over TCP. Account login,
session management and scoped API keys are separate Rust library operations.
A configured account never exempts a TCP peer from admission policy.

## Start with a local listener

Use the [loopback setup](../../README.md#run-a-relay-on-loopback) to build
the binaries, prepare a private state directory and create an identity. Run
these commands from `rust/` with that state directory in place.

```bash
./target/release/secure-relay --help
./target/release/secure-relay --config gptl-relay/secure-relay.example.toml
```

The [tested example](secure-relay.example.toml) listens on `127.0.0.1:9443`
and permits `127.0.0.1/32`. An unconfigured relay listens on `0.0.0.0:8443`
with an empty network policy. Always review the effective address and limits
in the startup log before distributing a descriptor.

### Configuration precedence

1. `--config PATH` selects one file. Otherwise `GPTL_RELAY_CONFIG` selects it.
   An explicit file must exist and pass validation. A misspelled option,
   unknown TOML field or unreadable configuration stops startup.
2. Without an explicit file, the first existing file wins in the order
   `./gptl-relay.toml`, `/etc/gptl-relay/config.toml`, then
   `/etc/gptl/gptl-relay.toml`. With none present, the binary uses defaults.
   Run in a trusted working directory. Relative file paths resolve there.
3. `GPTL_BIND_ADDRESS` overrides the socket address, then `GPTL_PORT` changes
   only its port. `GPTL_SECURITY_LEVEL` accepts `standard`, `enhanced` or
   `maximum`. All three apply to explicitly selected files as well.

`GPTL_MFA_REQUIRED` and `GPTL_SESSION_TTL_MINUTES` populate account settings.
They do not add a login to the wire protocol. Applications that embed the
library must configure account providers, token lifetimes and any HTTP
middleware themselves. The binary rejects TLS, client certificate and syslog
options because it cannot enforce those settings.

## What happens to a connection

| Stage | Enforcement | Relevant settings |
| --- | --- | --- |
| Accept | The listener reserves a task slot. On exhaustion it closes the socket and emits a warning. | `server.max_connections` |
| Peer policy | Check the immediate TCP peer against network, country and local threat rules. | `security` |
| Rate | Count permitted peer addresses within a one-minute window. | `rate_limit.enabled`, `rate_limit.requests_per_ip_per_minute` |
| Capacity | Reserve per-peer and node capacity before the handshake. Cancellation and shutdown return the slots. | `server.max_connections_per_ip`, `server.max_connections` |
| Audit | Record the admission decision at the configured severity. | `audit`, `security.level` |
| Transport | Run the GPTL handshake and enforce exit restrictions. Private destinations and SMTP ports stay blocked. | `server.request_timeout_secs` |

The timeout bounds the peer check and initial handshake separately. An
accepted admission event does not establish that the handshake completed.
A second hop checks the first relay's IP. The original client's address is
unavailable to that hop.

### Network policy

- Use canonical networks in `allowed_cidrs` and `blocked_cidrs`. When the
  allowlist is nonempty, a peer must match it. A matching deny rule wins.
  IPv4-mapped IPv6 addresses use the corresponding IPv4 policy and limits.
- Set `geoblocking_enabled = true`, `geoip_database` to a local MaxMind
  Country or City file, and at least one of `allowed_countries` or
  `blocked_countries` to two-letter codes. Denied codes and unknown locations
  are rejected. An unreadable database stops startup.
- `threat_blocklist_path` selects a local text file with one IP per line.
  Include at least one address. Blank lines and `#` comments are accepted.
  An invalid entry stops startup
  with the line number. The relay makes no external reputation requests.
  Restart to refresh local policy data.
- Disabling the minute rate limit leaves concurrent limits in force. The
  defaults are 10 attempts per permitted IP per minute, 16 concurrent
  connections per IP, 10,000 overall and a 15-second handshake deadline.

### Audit storage and recovery

File logging defaults to `/var/log/gptl-relay/audit.log`. Earlier builds
used `/var/log/gptl/audit.log`. Choose a private, writable directory.
Records include peer addresses. Protect the entire directory and its backups.
The relay admission events omit destinations, credentials and payloads.

| File | Handling |
| --- | --- |
| `server.identity_key_path` | Existing 32-byte hex relay identity created with `gptl-node --key`. An omitted path gives an ephemeral identity. |
| `audit.log_file_path` | JSON snapshot with chained, authenticated entries. A replacement is published atomically. |
| `audit.signing_key_path` | Separate, pre-provisioned 32-byte hex key. Without this setting a new log obtains a private `.key` sidecar. |
| `<log>.lock` | Exclusive writer lock. Leave this file in place while the service runs. The OS releases the lock on exit. |

Store private keys in regular files, with mode `0600` on Unix. Preserve the
original audit key when moving a log. If the key is lost, archive the old log
and choose a fresh path. Never substitute a new key for an existing log.
An unreadable snapshot, invalid retained history or concurrent writer
prevents startup. Verification covers retained entries up to the 10,000-entry
limit. Independent storage is needed to detect deletion or rollback of a
whole snapshot. The binary does not implement age-based archival.

`maximum` requires file auditing at `debug` or `info` and the minute rate
limit. If a required acceptance write fails, the connection closes. A retry
cannot publish that denied connection as accepted. `standard` and `enhanced`
warn and continue on runtime write errors. Events for decisions that already
took effect stay in memory for retry. At those levels, set
`audit.log_to_file = false` for memory storage or `audit.enabled = false` to disable connection
auditing. The minimum level controls which events are recorded.

## Account operations in Rust

Pass the authenticated request context from the embedding application. Derive
the peer address from the socket or a trusted frontend. Protect account secrets
at rest and keep passwords, session tokens and API credentials out of logs.

| Use case | Library operation |
| --- | --- |
| Configure an account | `MfaAuthenticator::configure_user` sets the password hash and required factors. Updating an account cancels its pending sign-ins. |
| Password only | `RelayServer::authenticate` succeeds only if no additional factors are required. |
| Password and TOTP | `RelayServer::authenticate_with_totp` checks a six-digit code with 30-second steps and one step of clock tolerance. A consumed step cannot be reused by that manager. |
| WebAuthn | Enable the `webauthn` feature and configure a relying party and registered credentials. Use `begin_passkey_login` with the password and any required TOTP, then `finish_passkey_login` with the signed assertion, same account, IP and device. |
| Session use | Use `RelayServer::validate_access_token` and `refresh_access_token` with the bound peer and device. Both recheck the current IP policy. The original session deadline caps both token lifetimes. |
| Scoped API action | `RelayServer::authorize_api_key` checks peer policy, per-IP limit, credential, permitted networks, all required scopes and per-key quota. `authenticate_api_key` alone requires no action scope. |

The builder accepts owned services or shared `Arc` handles. Keep a handle to
the session manager for revocation, the key manager for rotation and the IP
policy for live changes. Request handlers see the updates without a restart.
Use the server methods to include network policy. Calling a manager directly
only applies that manager's checks.

Account attempts use separate checks even when the anonymous minute limit
is disabled. A failed required audit write prevents session activation or
API authorization. Rate budgets and one-time factors already consumed stay
consumed. Users, sessions, challenges and limits are process-local. A signing
key alone cannot restore a lost session.

New password and API secret hashes use Argon2id. Rotate legacy API keys to
retire SHA-256 hashes. The old key is revoked when its replacement becomes
active. Rotation preserves network restrictions and the current quota and
never extends an earlier expiry. `ApiKeyManager::validate_key` rejects a
restricted key without a peer. Use `authorize_key` for direct policy checks.

The certificate helper checks pinned fingerprints. Full certificate chain
verification, certificate-based transport and browser challenge handling
belong to the embedding application. A required client certificate blocks the
password login path. CAPTCHA helpers are separate from the GPTL listener.

## Verify a change

From `rust/`, run the process tests, both relay feature configurations and
the workspace fuzz harnesses. The [workspace instructions](../../README.md#testing)
also cover the complete release, benchmark, lint and RustSec checks.

```bash
cargo test --locked -p gptl-relay --test secure_relay
cargo test --locked -p gptl-relay
cargo test --locked -p gptl-relay --all-features
GPTL_FUZZ_ITERS=3000000 cargo test --locked --workspace --release fuzz -- --nocapture
```

The process tests use loopback sockets and disposable state. WebAuthn tests
use a software key and the normal verifier. Test the intended browser,
authenticator and relying-party origin separately before deployment.

## References

- [RFC 6238](https://tools.ietf.org/html/rfc6238) - TOTP
- [WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/) - FIDO2
- [JWT RFC 7519](https://tools.ietf.org/html/rfc7519)
- [Argon2 Specification](https://github.com/P-H-C/phc-winner-argon2)
- [Tor Project](https://www.torproject.org/) - Guard discovery protection
- [OpenSSH](https://www.openssh.com/) - Authentication patterns
