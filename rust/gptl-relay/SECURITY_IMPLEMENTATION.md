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
in the startup log before distributing a descriptor. Ctrl-C and Unix SIGTERM
stop admission and close active connections, including incomplete handshakes.
Wait for exit before restarting with the same audit files.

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

TOML configuration and local threat lists must be regular UTF-8 files of
at most 1 MiB and 32 MiB respectively. Parser errors identify the location
when available and omit the rejected text. The binary rejects TLS, client
certificate and syslog options because it cannot enforce those settings.

`GPTL_MFA_REQUIRED` and `GPTL_SESSION_TTL_MINUTES` override the account
settings when loading with `load_config` or `ServerConfig::from_file_with_env`.
Applications provide the accounts and any HTTP middleware. These settings
do not add a login to the wire protocol.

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
- Runtime rules reject networks with host bits set. Use a host prefix
  (`/32` or `/128`) for an individual address. `block_ip` and `block_cidr`
  accept a positive duration measured by elapsed time or `None` for permanent.
  Adding a rule for the same address or prefix only extends the block.
  Use `unblock_ip` or `unblock_cidr` to remove that rule explicitly.
  Other matching restrictions remain in force.
- The relay rechecks local address rules after audit, before starting the
  handshake or delivering credentials. A late denial releases reserved
  capacity. Existing circuits continue until closed.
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
Protect the entire directory and its backups. Admission events record
decisions without destinations, credentials or payloads. The immediate
peer IP is used in memory for admission checks. To retain it in new
records, explicitly set `audit.record_peer_ip = true` or use
`AuditLogger::with_peer_ip_logging(true)`. The logger omits device
fingerprints from new event contexts even when IP recording is enabled.

Treat account audit data as privileged. Successful decisions can identify
the account, session or API key ID. Failed sign-ins omit the submitted
username. Caller-supplied event descriptions, labels and custom fields
are stored as provided. Keep personal data and credentials out of them.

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
whole snapshot.

Before upgrading, check `audit.retention_days` (default 365, minimum 1
with auditing enabled). The next event trims the expired prefix of the
signed history. There is no background deletion or archival. A clock
rollback can delay pruning because only consecutive expired entries at
the start can be removed while preserving the chain. Reading and verifying
the file leaves retained signed entries intact. Historical records may
contain peer IPs. Manage copies and backups separately. A standalone
`AuditLogger` only applies the count limit until `with_retention_days`
is configured.

`maximum` requires file auditing at `debug` or `info` and the minute rate
limit. If a required acceptance write fails, the connection closes. A retry
cannot publish that denied connection as accepted. `standard` and `enhanced`
warn and continue on runtime write errors. Events for decisions that already
took effect stay in memory for retry. At those levels, set
`audit.log_to_file = false` for memory storage or `audit.enabled = false`
to disable both connection and account auditing. The minimum level
controls which events are recorded.

## Account operations in Rust

Pass the authenticated request context from the embedding application. Derive
the peer address from the socket or a trusted frontend. Protect account secrets
at rest and keep passwords, session tokens and API credentials out of logs.

Use the same setup as the binary when embedding a configured relay.

```rust
use gptl_relay::{MfaAuthenticator, RelayServer, ServerConfig};
use std::sync::Arc;

async fn configured_relay(
    accounts: Arc<MfaAuthenticator>,
) -> gptl_relay::Result<RelayServer> {
    let settings = ServerConfig::from_file_with_env("gptl-relay.toml")?;
    Ok(RelayServer::from_config(&settings).await?.with_auth(accounts))
}
```

`from_config` verifies policy files and opens the configured audit storage.
Only `start` binds the listener. The default `auth.mfa_required = true`
rejects accounts without a second factor. Disabling TOTP or WebAuthn
rejects sign-in for accounts requiring that factor. Password creation,
certificate enrollment and CAPTCHA presentation belong to the application.

The lower-level `RelayServer::new(RelayConfig)` keeps its account-specific
factor policy. It permits password-only accounts and initially shares the
peer budget between connections and credentials. It does not install the
per-user request limit. The `with_rate_limiter` builder explicitly selects
a shared peer limiter even after `from_config`.

| Use case | Library operation |
| --- | --- |
| Configure an account | `MfaAuthenticator::configure_user` sets the password hash and required factors. Replacing the account invalidates its pending sign-ins and relay sessions. |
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

### Credential budgets

With `from_config`, the per-minute credential limits are independent of
anonymous connections, including when `rate_limit.enabled = false`.
`login_attempts_per_ip` covers login, renewal and API key checks.
`login_attempts_per_user` also limits password sign-ins. An assertion
matching the same relay, user, peer and device completes the attempt already
charged at the password step. The relay rechecks peer policy, backoff and
account lockout. A stale or unmatched assertion requires a new budget slot.

`rate_limit.requests_per_user_per_minute` must be positive and defaults to
60. The configured server counts successful `validate_access_token` and
`authorize_api_key` calls, including `authenticate_api_key`, together for each
owner across devices, addresses and keys. This counter belongs to one server.
Independent servers still have separate counters even if they share stores.
Login and renewal use the sign-in budgets. A rejected access request leaves
the session's idle deadline unchanged.

API requests reserve per-key and per-owner capacity before a required audit
write. Only a committed use updates key usage, last use and request counts.
Cancellation, withdrawal or a failed write releases outstanding reservations.
Elapsed time governs fixed windows. A pending request still occupies a slot
across a window boundary. A rotation carries forward only committed charges.

By default five failed sign-ins lock the account for 15 minutes. Further
failures double the interval up to one day. Peer backoff starts at two
seconds after three failures. A CAPTCHA notification cannot cancel the
backoff. A successful sign-in clears the failure counts and peer delay
while preserving the request budgets. Use `AuthRateLimiter::from_login_settings`
to apply these settings to a standalone limiter.

### Renewal and revocation

- The authenticator owns each account configuration. Replacing it, even
  with identical settings, calling `MfaAuthenticator::remove_user`, or dropping
  the last owner of the authenticator ends all linked relay sessions.
  Restoring an account never revives earlier tokens. Keep a shared handle
  and avoid reapplying unchanged account settings on every request.
- For offboarding, stop provisioning credentials for the user, remove
  the account and call `ApiKeyManager::revoke_all_user_keys` on each key
  manager. It returns the number of active keys revoked. Sessions issued
  directly by `SessionManager::create_session` are independent. Use
  `revoke_all_user_sessions` on each manager to end those sessions too.
- The defaults allow five sessions per account, a 15-minute access token,
  30 minutes of inactivity and a seven-day absolute lifetime. A pending
  sign-in reserves a slot during audit. A full account returns
  `RelayError::SessionLimitReached`. Revoke a session or wait for expiry.
- Treat both tokens as secrets. Signed JWTs are readable. The subject is
  a random session-scoped value that survives renewal. The session ID,
  token ID, issuer, audience, type and validity times remain visible.
  Separate logins get distinct subjects. Use `validate_access_token` for
  the verified account, IP and device binding. These fields are omitted
  when serializing the validated access claims. Restrict application access
  to session records, including `get_session`. An old token by itself
  cannot restore an in-memory session after restart.
- Validate access through the server. Successful validation or renewal
  resets inactivity. Failed calls never extend it. The original absolute
  deadline remains in force, including when a token is renewed.
- Serialize renewals per session and atomically replace the saved refresh
  token with the returned one. Reuse returns `InvalidSession`. An access
  token issued before renewal can still be used until it expires or the
  session ends. If the new pair is lost after rotation, sign in again.
- Renewal grants are logged at `info` and denials at `warning`. No token or
  device fingerprint is stored in these records. A grant records the
  authorization decision. Revocation or expiry before publication still
  prevents delivery. A required audit write failure leaves the old refresh
  token usable while the session remains valid.
- A required audit write failure also blocks a new sign-in or API grant.
  Sign-in attempts and one-time factors already consumed stay consumed.
  If a final check rejects an earlier grant, the relay attempts to append
  `grant_withdrawn` at warning level with the same request ID. An audit
  failure while recording a rejection preserves the original denial.
  Sessions and limits are process-local. Keep a shared manager for revocation
  by constructing it with `SessionManager::from_settings` and installing it
  with `with_session_manager`. A signing key alone cannot restore lost sessions.

New password and API secret hashes use Argon2id. Rotate legacy API keys to
retire SHA-256 hashes. The old key is revoked when its replacement becomes
active. Rotation preserves network restrictions and the current quota and
never extends an earlier expiry. `ApiKeyManager::validate_key` rejects a
restricted key without a peer. Use `authorize_key` for direct policy checks.
Use a positive key lifetime or explicitly select `without_expiration`.
If a replacement cannot be issued, rotation leaves the original key intact.
`check_rate_limit` accepts only an active key ID and a positive quota and
window. This method charges a slot and never authenticates the caller.

The certificate helper checks pinned fingerprints. Full certificate chain
verification, certificate-based transport and browser challenge handling
belong to the embedding application. A required client certificate blocks the
password login path. CAPTCHA helpers are separate from the GPTL listener.

## External services

`secure-relay` uses local policy files. Its peer checks do not send IPs
to online reputation services or call a CAPTCHA provider. The following
interfaces are for applications that explicitly use these services.

- `ThreatIntelligence::add_feed` configures a source. Enable
  `with_external_feeds(true)` to let the manager query or report public
  addresses to remote feeds. Reports can also share a category and comment.
  Direct calls to `ThreatFeed::query` and `ThreatFeed::report` are explicit
  provider operations. A restricted or failed lookup counts as unavailable.
  By default the manager permits a peer in the absence of a blocking verdict.
  Use `with_fail_closed(true)` to deny when a configured feed is unavailable.
  Temporary errors are excluded from the verdict cache.
- `CaptchaChallenge::verify` sends the response, site key and provider
  secret to hCaptcha. It omits the user's address and local challenge ID.
  Use `verify_with_ip` with a public client IP only if sharing that address
  is intended. A challenge allows one successful verification. Use
  `is_verified` to read the result until expiry. The caller controls
  challenge presentation and any browser contact with hCaptcha.
- Provider requests require HTTPS, reject redirects and bound the size
  and duration of responses. The provider can still observe the connecting
  host. Its own retention policy applies to anything sent.

## Verify a change

From `rust/`, run the process tests, both relay feature configurations and
the workspace fuzz harnesses. The [workspace instructions](../../README.md#testing)
also cover the complete release, benchmark, lint and RustSec checks.

```bash
cargo test --locked -p gptl-relay --test secure_relay
cargo test --locked -p gptl-relay --test credential_changes
cargo test --locked -p gptl-relay --test privacy
cargo test --locked -p gptl-relay --all-features --lib during_audit
cargo test --locked -p gptl-relay
cargo test --locked -p gptl-relay --all-features
cargo test --locked --workspace --release --all-features --no-fail-fast
cargo build --locked --release --workspace --bins
python3 gptl-relay/tests/cli_smoke.py target/release
GPTL_FUZZ_ITERS=3000000 cargo test --locked --workspace --release fuzz -- --nocapture
```

The process tests use loopback sockets and disposable state. They change
the offline blocklist across restarts and verify capacity, rate limits,
audit continuity and recovery. They also check debug output and admission
counts for local hostnames. A signed two-hop test transfers synthetic
data in both directions using two loopback-only development nodes. It
reads all three metrics endpoints, verifies which node opened the exit
stream and checks for fixture identifiers in both the metrics and logs.
Provider request tests use loopback fixtures
and synthetic credentials. The quota fuzzer compares simulated clock
changes, cancellation and rotation against a record of completed uses.
WebAuthn tests
use a software key and the normal verifier. Test the intended browser,
authenticator and relying-party origin separately before deployment.

## References

- [RFC 6238](https://tools.ietf.org/html/rfc6238) - TOTP
- [WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/) - FIDO2
- [JWT RFC 7519](https://tools.ietf.org/html/rfc7519)
- [Argon2 Specification](https://github.com/P-H-C/phc-winner-argon2)
- [Tor Project](https://www.torproject.org/) - Guard discovery protection
- [OpenSSH](https://www.openssh.com/) - Authentication patterns
