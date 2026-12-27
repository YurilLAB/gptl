//! Circuit path / relay selection.
//!
//! Selects an ordered sequence of relays for a circuit, applying
//! anonymity-preserving constraints (subnet diversity, nickname-prefix
//! uniqueness).

use crate::{BootstrapConfig, RelayDescriptor, TransportError};
use rand::seq::SliceRandom;
use std::collections::HashMap;
use tracing::debug;

// ── Configuration ─────────────────────────────────────────────────────────────

/// Tuning parameters for path selection.
#[derive(Debug, Clone)]
pub struct PathConfig {
    /// Desired number of hops.  Currently 1 or 2 are well-tested; 3 is
    /// architecturally supported but not yet deployed.
    pub num_hops: usize,
    /// Prevent two relays from sharing the same /24 subnet.
    pub exclude_same_subnet: bool,
    /// Prevent two relays whose nicknames share the same 8-character prefix.
    pub exclude_same_nickname_prefix: bool,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            num_hops: 2,
            exclude_same_subnet: true,
            exclude_same_nickname_prefix: true,
        }
    }
}

impl PathConfig {
    /// Keep the existing subnet and nickname constraints for prebuilt paths.
    /// Direct paths also support local networks with two relays on one host.
    pub fn for_proxy(num_hops: usize, pooled: bool) -> Self {
        Self {
            num_hops,
            exclude_same_subnet: pooled,
            exclude_same_nickname_prefix: pooled,
        }
    }

    fn subnet(&self, relay: &RelayDescriptor) -> Option<[u8; 3]> {
        if self.exclude_same_subnet {
            parse_subnet_24(&relay.address)
        } else {
            None
        }
    }

    fn nickname_group<'a>(&self, relay: &'a RelayDescriptor) -> &'a str {
        let name = relay.nickname.as_str();
        if self.exclude_same_nickname_prefix {
            if let Some((end, _)) = name.char_indices().nth(8) {
                return &name[..end];
            }
        }
        name
    }
}

// ── RelayPath ─────────────────────────────────────────────────────────────────

/// An ordered sequence of relays forming a circuit path (entry → exit).
#[derive(Debug, Clone)]
pub struct RelayPath {
    /// Ordered relay descriptors.  `hops[0]` is the entry guard,
    /// `hops[last]` is the exit relay.
    pub hops: Vec<RelayDescriptor>,
}

impl RelayPath {
    /// The entry (first) relay.
    pub fn entry(&self) -> &RelayDescriptor {
        &self.hops[0]
    }

    /// The exit (last) relay.
    pub fn exit(&self) -> &RelayDescriptor {
        &self.hops[self.hops.len() - 1]
    }

    /// Number of hops in the path.
    pub fn len(&self) -> usize {
        self.hops.len()
    }

    /// `true` if the path contains no hops.
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }
}

// ── PathSelector ─────────────────────────────────────────────────────────────

/// Selects relay paths subject to the configured diversity constraints.
pub struct PathSelector {
    config: PathConfig,
}

impl PathSelector {
    /// Create a new `PathSelector` with the given configuration.
    pub fn new(config: PathConfig) -> Self {
        Self { config }
    }

    /// Keep only relays that can participate in a complete circuit. Apply
    /// this after probing and before selecting or restoring persistent guards.
    pub fn prepare_directory(
        &self,
        mut directory: BootstrapConfig,
    ) -> Result<BootstrapConfig, TransportError> {
        directory.validate()?;
        let relays = &mut directory.relays;
        if self.config.num_hops == 2
            && relays.len() >= 2
            && (self.config.exclude_same_subnet || self.config.exclude_same_nickname_prefix)
        {
            // The validated identities, endpoints and nicknames are unique.
            // Count conflicts in linear time, including the entry itself in
            // its nickname group. Native IPv6 has no IPv4 /24 restriction.
            let mut subnets = HashMap::new();
            let mut names = HashMap::new();
            let mut both = HashMap::new();
            let groups: Vec<_> = relays
                .iter()
                .map(|relay| {
                    let subnet = self.config.subnet(relay);
                    let name = self.config.nickname_group(relay);
                    *names.entry(name).or_insert(0usize) += 1;
                    if let Some(net) = subnet {
                        *subnets.entry(net).or_insert(0usize) += 1;
                        *both.entry((net, name)).or_insert(0usize) += 1;
                    }
                    (subnet, name)
                })
                .collect();
            let eligible: Vec<_> = groups
                .into_iter()
                .map(|(subnet, name)| {
                    // Subtract the overlap so a relay matching both counts once.
                    let same_network_only =
                        subnet.map_or(0, |net| subnets[&net] - both[&(net, name)]);
                    names[name] + same_network_only < relays.len()
                })
                .collect();
            *relays = std::mem::take(relays)
                .into_iter()
                .zip(eligible)
                .filter_map(|(relay, keep)| keep.then_some(relay))
                .collect();
        }
        self.select_for_circuit(relays, None)?;
        Ok(directory)
    }

    /// A live circuit must use exactly the requested number of hops.
    /// Try other entry choices if a random entry has no eligible partner,
    /// but never replace an explicitly selected guard.
    pub fn select_for_circuit(
        &self,
        available: &[RelayDescriptor],
        guard: Option<&RelayDescriptor>,
    ) -> Result<RelayPath, TransportError> {
        let count = self.config.num_hops;
        if !(1..=2).contains(&count) || available.len() < count {
            return Err(TransportError::Bootstrap(format!(
                "cannot build {count}-hop circuit with {} eligible relay(s)",
                available.len()
            )));
        }

        if count == 1 && guard.is_none() {
            return self.select_path(available, None);
        }
        let entries = if let Some(guard) = guard {
            vec![available
                .iter()
                .find(|relay| *relay == guard)
                .ok_or_else(|| {
                    TransportError::Bootstrap("guard absent from active directory".into())
                })?]
        } else {
            let mut choices: Vec<_> = available.iter().collect();
            choices.shuffle(&mut rand::thread_rng());
            choices
        };
        for entry in entries {
            let path = self.select_path(available, Some(entry))?;
            if path.len() == count {
                return Ok(path);
            }
        }
        Err(TransportError::Bootstrap(format!(
            "cannot build {count}-hop circuit with configured relay diversity"
        )))
    }

    /// Select a best-effort path from `available`. This may be shorter
    /// than requested. Use [`Self::select_for_circuit`] for live connections.
    ///
    /// If `guard` is `Some`, it is used as the first hop unconditionally.
    /// Returns `Err` if there are not enough relays to form even a 1-hop path.
    pub fn select_path(
        &self,
        available: &[RelayDescriptor],
        guard: Option<&RelayDescriptor>,
    ) -> Result<RelayPath, TransportError> {
        if available.is_empty() && guard.is_none() {
            return Err(TransportError::Bootstrap(
                "insufficient relays for path selection".into(),
            ));
        }

        let target_hops = self.config.num_hops.max(1);
        let mut hops: Vec<RelayDescriptor> =
            Vec::with_capacity(target_hops.min(available.len().saturating_add(1)));

        // ── Hop 0: guard or random pick ───────────────────────────────────────
        if let Some(g) = guard {
            hops.push(g.clone());
        } else {
            // Pick randomly from available.
            let pick = available.choose(&mut rand::thread_rng()).ok_or_else(|| {
                TransportError::Bootstrap("insufficient relays for path selection".into())
            })?;
            hops.push(pick.clone());
        }

        // ── Subsequent hops ───────────────────────────────────────────────────
        for _ in 1..target_hops {
            // Build the candidate pool: available relays not already in the path
            // and passing diversity constraints.
            let candidates: Vec<&RelayDescriptor> = available
                .iter()
                .filter(|r| {
                    let subnet = self.config.subnet(r);
                    let name = self.config.nickname_group(r);
                    !hops.iter().any(|h| {
                        h.pubkey_hex.eq_ignore_ascii_case(&r.pubkey_hex)
                            || h.address == r.address
                            || self.config.nickname_group(h) == name
                            || (subnet.is_some() && self.config.subnet(h) == subnet)
                    })
                })
                .collect();

            if candidates.is_empty() {
                // Not enough diversity — stop here (path is shorter than desired).
                debug!(
                    "path length capped at {} hops due to insufficient diverse relays",
                    hops.len()
                );
                break;
            }

            let pick = candidates
                .choose(&mut rand::thread_rng())
                .expect("candidates is non-empty; qed");
            hops.push((*pick).clone());
        }

        if hops.is_empty() {
            return Err(TransportError::Bootstrap(
                "insufficient relays for path selection".into(),
            ));
        }

        debug!(
            "selected {}-hop path: {:?}",
            hops.len(),
            hops.iter().map(|h| &h.nickname).collect::<Vec<_>>()
        );
        Ok(RelayPath { hops })
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Parse the first three octets (the /24 subnet) from an `"ip:port"` string.
///
/// Recognizes IPv4-mapped addresses. Returns `None` for native IPv6 or invalid input.
pub fn parse_subnet_24(addr: &str) -> Option<[u8; 3]> {
    let ip = addr
        .parse::<std::net::SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| addr.parse::<std::net::IpAddr>())
        .ok()?;
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some([a, b, c])
        }
        std::net::IpAddr::V6(_) => None,
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_relay(nickname: &str, ip: &str, pubkey_suffix: u8) -> RelayDescriptor {
        RelayDescriptor {
            nickname: nickname.to_string(),
            address: format!("{}:9001", ip),
            pubkey_hex: format!("{:0>63x}{:x}", 0u8, pubkey_suffix),
        }
    }

    fn diverse_relays() -> Vec<RelayDescriptor> {
        vec![
            make_relay("alpha", "10.0.1.1", 1),
            make_relay("bravo", "10.0.2.1", 2),
            make_relay("charlie", "10.0.3.1", 3),
            make_relay("delta", "10.0.4.1", 4),
            make_relay("echo", "10.0.5.1", 5),
        ]
    }

    // ── parse_subnet_24 ───────────────────────────────────────────────────────

    #[test]
    fn test_parse_subnet_24_valid() {
        assert_eq!(parse_subnet_24("10.0.1.5:9001"), Some([10, 0, 1]));
        assert_eq!(parse_subnet_24("192.168.0.1:1234"), Some([192, 168, 0]));
    }

    #[test]
    fn test_parse_subnet_24_ipv6_returns_none() {
        assert_eq!(parse_subnet_24("[::1]:9001"), None);
        assert_eq!(parse_subnet_24("[::ffff:10.0.1.5]:9001"), Some([10, 0, 1]));
    }

    #[test]
    fn test_parse_subnet_24_no_port() {
        // Raw IP without port — still parses.
        assert_eq!(parse_subnet_24("1.2.3.4"), Some([1, 2, 3]));
    }

    // ── select_path ───────────────────────────────────────────────────────────

    #[test]
    fn test_single_hop_path() {
        let relays = diverse_relays();
        let config = PathConfig {
            num_hops: 1,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let path = selector.select_path(&relays, None).unwrap();
        assert_eq!(path.len(), 1);
    }

    #[test]
    fn test_two_hop_path_different_relays() {
        let relays = diverse_relays();
        let config = PathConfig {
            num_hops: 2,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let path = selector.select_path(&relays, None).unwrap();
        assert_eq!(path.len(), 2);
        assert_ne!(path.entry().pubkey_hex, path.exit().pubkey_hex);
    }

    #[test]
    fn test_guard_pinned_as_entry() {
        let relays = diverse_relays();
        let guard = &relays[2]; // charlie
        let config = PathConfig {
            num_hops: 2,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let path = selector.select_path(&relays, Some(guard)).unwrap();
        assert_eq!(path.entry().nickname, "charlie");
    }

    #[test]
    fn test_subnet_exclusion_enforced() {
        // Two relays on the same /24; a third on a different subnet.
        let relays = vec![
            make_relay("same1", "192.168.1.10", 10),
            make_relay("same2", "192.168.1.20", 20),
            make_relay("other", "10.0.0.1", 30),
        ];
        let config = PathConfig {
            num_hops: 2,
            exclude_same_subnet: true,
            exclude_same_nickname_prefix: false,
        };
        let selector = PathSelector::new(config);
        // Run many times to rule out lucky random picks.
        for _ in 0..30 {
            let path = selector.select_path(&relays, None).unwrap();
            if path.len() == 2 {
                assert_ne!(
                    parse_subnet_24(&path.entry().address),
                    parse_subnet_24(&path.exit().address),
                    "subnet exclusion violated"
                );
            }
        }
    }

    #[test]
    fn test_insufficient_relays_returns_error() {
        let config = PathConfig {
            num_hops: 1,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let result = selector.select_path(&[], None);
        assert!(
            result.is_err(),
            "should fail with 0 available relays and no guard"
        );
    }

    #[test]
    fn test_path_with_only_one_relay_caps_at_one_hop() {
        let relays = vec![make_relay("solo", "10.0.0.1", 1)];
        let config = PathConfig {
            num_hops: 2,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let path = selector.select_path(&relays, None).unwrap();
        // Can only build 1 hop.
        assert_eq!(path.len(), 1);
    }

    #[test]
    fn startup_eligibility_agrees_with_pinned_path_selection() {
        // Check every nonempty subset, including overlapping network/name
        // groups, Unicode prefixes, IPv4-mapped addresses and native IPv6.
        let candidates = [
            make_relay("relay001a", "10.1.1.1", 1),
            make_relay("relay001b", "[::ffff:10.1.1.2]", 2),
            make_relay("relay001c", "10.2.1.1", 3),
            make_relay("αβγδεζηθ-a", "10.1.1.3", 4),
            make_relay("αβγδεζηθ-b", "10.2.1.2", 5),
            make_relay("αβγδεζηθ-c", "[2001:db8::1]", 6),
            make_relay("other", "[2001:db8::2]", 7),
        ];
        for mask in 1..(1 << candidates.len()) {
            let relays: Vec<_> = candidates
                .iter()
                .enumerate()
                .filter(|(idx, _)| mask & (1 << idx) != 0)
                .map(|(_, relay)| relay.clone())
                .collect();
            for flags in 0..4 {
                let selector = PathSelector::new(PathConfig {
                    num_hops: 2,
                    exclude_same_subnet: flags & 1 != 0,
                    exclude_same_nickname_prefix: flags & 2 != 0,
                });
                let expected: Vec<_> = relays
                    .iter()
                    .filter(|r| selector.select_for_circuit(&relays, Some(r)).is_ok())
                    .cloned()
                    .collect();
                let result = selector.prepare_directory(BootstrapConfig {
                    relays: relays.clone(),
                });
                if expected.is_empty() {
                    assert!(result.is_err(), "mask {mask}, flags {flags}");
                } else {
                    assert_eq!(
                        result.unwrap().relays,
                        expected,
                        "mask {mask}, flags {flags}"
                    );
                }
            }
        }
    }

    #[test]
    fn live_paths_require_eligible_distinct_hops() {
        let mut relays = vec![
            make_relay("relay001a", "10.1.1.1", 1),
            make_relay("bravo", "10.1.1.2", 2),
        ];
        let pool = PathSelector::new(PathConfig::for_proxy(2, true));
        let direct = PathSelector::new(PathConfig::for_proxy(2, false));
        assert!(pool.select_for_circuit(&relays, None).is_err());
        assert_eq!(direct.select_for_circuit(&relays, None).unwrap().len(), 2);

        relays.push(make_relay("relay001b", "10.2.1.1", 3));
        // Entry 0 conflicts with both others. Entries 1 and 2 form a valid pair.
        assert!(pool.select_for_circuit(&relays, Some(&relays[0])).is_err());
        for _ in 0..20 {
            let path = pool.select_for_circuit(&relays, None).unwrap();
            assert!(!path.hops.contains(&relays[0]));
            assert_eq!(path.len(), 2);
        }
        let absent = make_relay("absent", "10.3.1.1", 4);
        assert!(direct.select_for_circuit(&relays, Some(&absent)).is_err());
        for count in [0, 3, usize::MAX] {
            let selector = PathSelector::new(PathConfig::for_proxy(count, false));
            assert!(selector.select_for_circuit(&relays, None).is_err());
        }
    }

    #[test]
    fn test_path_entry_exit_accessors() {
        let relays = diverse_relays();
        let config = PathConfig {
            num_hops: 2,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let path = selector.select_path(&relays, None).unwrap();
        // entry() and exit() must always resolve to valid descriptors.
        let _ = path.entry();
        let _ = path.exit();
    }

    // ── no duplicate relays ───────────────────────────────────────────────────

    /// Run path selection many times and verify no relay appears twice in a path.
    #[test]
    fn test_no_duplicate_relays_in_path() {
        let relays = diverse_relays(); // 5 relays on distinct subnets
        let config = PathConfig {
            num_hops: 2,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        for _ in 0..50 {
            let path = selector.select_path(&relays, None).unwrap();
            let pubkeys: Vec<&str> = path.hops.iter().map(|r| r.pubkey_hex.as_str()).collect();
            let unique: std::collections::HashSet<&str> = pubkeys.iter().cloned().collect();
            assert_eq!(
                pubkeys.len(),
                unique.len(),
                "relay appeared more than once in path: {:?}",
                path.hops.iter().map(|r| &r.nickname).collect::<Vec<_>>()
            );
        }
    }

    // ── nickname prefix exclusion ─────────────────────────────────────────────

    #[test]
    fn test_guard_only_path_when_no_available() {
        let guard = make_relay("guard", "10.0.0.1", 1);
        let config = PathConfig {
            num_hops: 1,
            ..Default::default()
        };
        let selector = PathSelector::new(config);
        let path = selector.select_path(&[], Some(&guard)).unwrap();
        assert_eq!(path.len(), 1);
        assert_eq!(path.entry().nickname, "guard");
    }

    #[test]
    fn test_parse_subnet_24_garbage_returns_none() {
        assert_eq!(parse_subnet_24("not-an-ip"), None);
        assert_eq!(parse_subnet_24(""), None);
        assert_eq!(parse_subnet_24("1.2.bad.3.4:9001"), None);
        assert_eq!(parse_subnet_24("999.999.999.999:80"), None);
    }

    /// Two relays whose nicknames share the same 8-char prefix must never both
    /// appear in a 2-hop path when `exclude_same_nickname_prefix` is enabled.
    #[test]
    fn test_nickname_prefix_exclusion_enforced() {
        // "guardxxx" and "guardyyy" share the 8-char prefix "guardxxx"/"guardyyy" (length 8)
        // Actually the prefix check is first 8 chars: "guardxxx" vs "guardyyy" — different.
        // Let's use exactly the same 8-char prefix: "relay001a" vs "relay001b" → prefix = "relay001"
        let relays = vec![
            make_relay("relay001a", "10.0.1.1", 1), // prefix "relay001"
            make_relay("relay001b", "10.0.2.1", 2), // prefix "relay001" (same!)
            make_relay("relay002a", "10.0.3.1", 3), // prefix "relay002"
            make_relay("relay003a", "10.0.4.1", 4), // prefix "relay003"
        ];
        let config = PathConfig {
            num_hops: 2,
            exclude_same_subnet: false,
            exclude_same_nickname_prefix: true,
        };
        let selector = PathSelector::new(config);

        for _ in 0..60 {
            let path = selector.select_path(&relays, None).unwrap();
            if path.len() < 2 {
                continue;
            }
            let entry_prefix: String = path.entry().nickname.chars().take(8).collect();
            let exit_prefix: String = path.exit().nickname.chars().take(8).collect();
            assert_ne!(
                entry_prefix,
                exit_prefix,
                "two relays with the same nickname prefix appeared in the same path: {} and {}",
                path.entry().nickname,
                path.exit().nickname,
            );
        }
    }
}
