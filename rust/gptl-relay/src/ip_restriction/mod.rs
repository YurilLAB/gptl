//! IP-based access control
//!
//! Supports both exact-IP and CIDR-range entries, in both blocklist
//! ("block these networks") and allowlist ("only permit these networks")
//! modes.  The previous implementation only handled exact IPs via a
//! `HashMap<IpAddr, ..>`, so you couldn't block `192.168.0.0/16` or
//! restrict access to `10.0.0.0/8` without enumerating every address.

use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use time::{OffsetDateTime, SignedDuration as Duration};
use tokio::sync::RwLock;

pub mod geolocation;
pub mod threat_intel;

pub use geolocation::GeoBlocker;
pub use threat_intel::ThreatIntelligence;

/// IP allowlist/blocklist
#[derive(Debug)]
pub struct IpAllowlist {
    /// Exact-IP blocklist (kept for backward compatibility with
    /// callers that pass a single `IpAddr`).
    blocked_ips: Arc<RwLock<HashMap<IpAddr, BlockedIpInfo>>>,
    /// CIDR-range blocklist.  Each entry covers any IP inside the prefix.
    blocked_cidrs: Arc<RwLock<Vec<BlockedCidrEntry>>>,
    /// Optional allowlist.  When non-empty, ONLY traffic whose source IP
    /// is contained in one of these prefixes is permitted.  Empty
    /// allowlist means "permit everything not explicitly blocked."
    allowed_cidrs: Arc<RwLock<Vec<IpNet>>>,
    geo_blocker: Option<GeoBlocker>,
    threat_intel: Option<ThreatIntelligence>,
}

pub(crate) fn parse_network(cidr: &str) -> crate::Result<IpNet> {
    let parsed = cidr
        .parse::<IpNet>()
        .map_err(|e| crate::RelayError::ConfigError(format!("invalid CIDR '{cidr}': {e}")))?;
    if let IpNet::V6(net) = parsed {
        if let Some(v4) = net.addr().to_ipv4_mapped() {
            let prefix = net.prefix_len().checked_sub(96).ok_or_else(|| {
                crate::RelayError::ConfigError("Ambiguous IPv4-mapped network".into())
            })?;
            return IpNet::new(v4.into(), prefix)
                .map_err(|e| crate::RelayError::ConfigError(e.to_string()));
        }
    }
    Ok(parsed)
}

impl IpAllowlist {
    /// Create new allowlist
    pub fn new() -> Self {
        Self {
            blocked_ips: Arc::new(RwLock::new(HashMap::new())),
            blocked_cidrs: Arc::new(RwLock::new(Vec::new())),
            allowed_cidrs: Arc::new(RwLock::new(Vec::new())),
            geo_blocker: None,
            threat_intel: None,
        }
    }

    /// Construct the complete static policy before accepting traffic. The
    /// optional threat list is read once and does not send peer IPs off-host.
    pub async fn from_settings(settings: &crate::config::SecurityConfig) -> crate::Result<Self> {
        settings.validate()?;
        let mut policy = Self::new();
        for cidr in &settings.allowed_cidrs {
            policy.allow_cidr(cidr).await?;
        }
        for cidr in &settings.blocked_cidrs {
            policy.block_cidr(cidr, "configured network", None).await?;
        }
        if let Some(path) = &settings.geoip_database {
            let geo = GeoBlocker::new().require_country();
            geo.load_database(path).await?;
            geo.allow_only_countries(&settings.allowed_countries)
                .await?;
            for country in &settings.blocked_countries {
                geo.block_country(country).await?;
            }
            policy = policy.with_geoblocking(geo);
        }
        if let Some(path) = &settings.threat_blocklist_path {
            let path = std::path::PathBuf::from(path);
            let intel = tokio::task::spawn_blocking(move || {
                const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;
                let data =
                    crate::config::read_policy_file(&path, "local threat feed", MAX_FEED_BYTES)?;
                ThreatIntelligence::from_blocklist(&data)
            })
            .await
            .map_err(|_| crate::RelayError::Internal("Local threat feed worker failed".into()))??;
            policy = policy.with_threat_intel(intel);
        }
        Ok(policy)
    }

    /// Add geoblocking
    pub fn with_geoblocking(mut self, geo_blocker: GeoBlocker) -> Self {
        self.geo_blocker = Some(geo_blocker);
        self
    }

    /// Add threat intelligence
    pub fn with_threat_intel(mut self, threat_intel: ThreatIntelligence) -> Self {
        self.threat_intel = Some(threat_intel);
        self
    }

    /// Check if IP is allowed.  Order of checks:
    ///   1. CIDR allowlist (if non-empty, source MUST be inside one entry)
    ///   2. Exact-IP blocklist
    ///   3. CIDR blocklist
    ///   4. Geoblocking
    ///   5. Threat intelligence
    pub async fn is_allowed(&self, ip: IpAddr) -> crate::Result<()> {
        let ip = ip.to_canonical();
        // 1. Allowlist (if any) — fail-closed.
        {
            let allow = self.allowed_cidrs.read().await;
            if !allow.is_empty() && !allow.iter().any(|net| net.contains(&ip)) {
                return Err(crate::RelayError::IpBlocked(format!(
                    "{} is not in any configured allowlist CIDR",
                    ip
                )));
            }
        }

        // 2. Exact-IP blocklist
        {
            let blocked = self.blocked_ips.read().await;
            if let Some(info) = blocked.get(&ip) {
                if info
                    .expires_at
                    .map(|e| e > OffsetDateTime::now_utc())
                    .unwrap_or(true)
                {
                    return Err(crate::RelayError::IpBlocked(info.reason.clone()));
                }
            }
        }

        // 3. CIDR blocklist
        {
            let cidrs = self.blocked_cidrs.read().await;
            for entry in cidrs.iter() {
                if entry
                    .expires_at
                    .map(|e| e <= OffsetDateTime::now_utc())
                    .unwrap_or(false)
                {
                    continue; // expired
                }
                if entry.cidr.contains(&ip) {
                    return Err(crate::RelayError::IpBlocked(format!(
                        "{} blocked by CIDR rule {} ({})",
                        ip, entry.cidr, entry.reason
                    )));
                }
            }
        }

        // 4. Geoblocking
        if let Some(ref geo) = self.geo_blocker {
            geo.check_ip(ip).await?;
        }

        // 5. Threat intelligence
        if let Some(ref intel) = self.threat_intel {
            if intel.check_ip(ip).await.is_some() {
                return Err(crate::RelayError::IpBlocked("Threat detected".to_string()));
            }
        }

        Ok(())
    }

    /// Block an exact IP.  Mainly kept for backward compatibility;
    /// prefer `block_cidr` for new code (a `/32` or `/128` accepts
    /// single hosts and uses the same code path as range blocks).
    pub async fn block_ip(
        &self,
        ip: IpAddr,
        reason: impl Into<String>,
        duration: Option<Duration>,
    ) -> crate::Result<()> {
        let blocked_at = OffsetDateTime::now_utc();
        let expires_at = duration
            .map(|ttl| crate::checked_expiration(blocked_at, ttl))
            .transpose()?;
        let ip = ip.to_canonical();
        let mut blocked = self.blocked_ips.write().await;
        blocked.insert(
            ip,
            BlockedIpInfo {
                ip,
                reason: reason.into(),
                blocked_at,
                expires_at,
            },
        );
        Ok(())
    }

    /// Block a CIDR range.  Accepts both IPv4 (e.g. `"192.168.0.0/16"`)
    /// and IPv6 (e.g. `"2001:db8::/32"`).  `duration: None` means permanent.
    pub async fn block_cidr(
        &self,
        cidr: &str,
        reason: impl Into<String>,
        duration: Option<Duration>,
    ) -> crate::Result<()> {
        let parsed = parse_network(cidr)?;
        let blocked_at = OffsetDateTime::now_utc();
        let expires_at = duration
            .map(|ttl| crate::checked_expiration(blocked_at, ttl))
            .transpose()?;
        let mut cidrs = self.blocked_cidrs.write().await;
        cidrs.push(BlockedCidrEntry {
            cidr: parsed,
            reason: reason.into(),
            blocked_at,
            expires_at,
        });
        Ok(())
    }

    /// Add a CIDR to the allowlist.  As soon as the allowlist is
    /// non-empty, only traffic from one of these CIDRs is permitted.
    pub async fn allow_cidr(&self, cidr: &str) -> crate::Result<()> {
        let parsed = parse_network(cidr)?;
        let mut allow = self.allowed_cidrs.write().await;
        allow.push(parsed);
        Ok(())
    }
}

impl Default for IpAllowlist {
    fn default() -> Self {
        Self::new()
    }
}

/// Blocked IP info
#[derive(Debug, Clone)]
pub struct BlockedIpInfo {
    /// Individual address covered by this block.
    pub ip: IpAddr,
    /// Operator-supplied reason for the block.
    pub reason: String,
    /// Time the block was added.
    pub blocked_at: OffsetDateTime,
    /// Deadline for a temporary block, or `None` for a permanent one.
    pub expires_at: Option<OffsetDateTime>,
}

/// Blocked CIDR range entry.
#[derive(Debug, Clone)]
pub struct BlockedCidrEntry {
    /// The blocked network prefix.
    pub cidr: IpNet,
    /// Operator-supplied reason; surfaced in the error message.
    pub reason: String,
    /// When the entry was added.
    pub blocked_at: OffsetDateTime,
    /// `None` for permanent, `Some(t)` for time-limited.
    pub expires_at: Option<OffsetDateTime>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn out_of_range_blocks_do_not_change_the_acl() {
        let acl = IpAllowlist::new();
        let ip = "192.0.2.1".parse().unwrap();
        assert!(matches!(
            acl.block_ip(ip, "test", Some(Duration::MAX)).await,
            Err(crate::RelayError::ConfigError(_))
        ));
        assert!(matches!(
            acl.block_cidr("192.0.2.0/24", "test", Some(Duration::MIN))
                .await,
            Err(crate::RelayError::ConfigError(_))
        ));
        assert!(acl.is_allowed(ip).await.is_ok());
        assert!(acl.blocked_ips.read().await.is_empty());
        assert!(acl.blocked_cidrs.read().await.is_empty());
    }

    #[tokio::test]
    async fn mapped_ipv4_shares_the_same_peer_policy() {
        let acl = IpAllowlist::new();
        let ip = "192.0.2.4".parse().unwrap();
        let mapped = "::ffff:192.0.2.4".parse().unwrap();
        acl.allow_cidr("192.0.2.0/24").await.unwrap();
        acl.is_allowed(mapped).await.unwrap();
        acl.block_ip(mapped, "test", None).await.unwrap();
        assert!(acl.is_allowed(ip).await.is_err());
        assert!(acl.is_allowed(mapped).await.is_err());
    }

    #[tokio::test]
    async fn fuzz_configured_peer_policy_matches_network_boundaries() {
        // Compare decisions against simple bit masks on synthetic addresses.
        // No DNS or socket operations are performed by this harness.
        let cases = std::env::var("GPTL_FUZZ_ITERS")
            .ok()
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(512)
            .clamp(33, 16_384);
        let mut state = 0x710a_c1d4_u32;
        for index in 0..cases {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let prefix = (index % 33) as u32;
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            let network = std::net::Ipv4Addr::from(state & mask);
            let denied = std::net::Ipv4Addr::from(state);
            let settings = crate::config::SecurityConfig {
                allowed_cidrs: vec![format!("{network}/{prefix}")],
                blocked_cidrs: vec![format!("{denied}/32")],
                ..Default::default()
            };
            let policy = IpAllowlist::from_settings(&settings).await.unwrap();
            for candidate in [state, state ^ 1, state ^ 0x8000_0000, state | !mask] {
                let ip = std::net::Ipv4Addr::from(candidate);
                let expected = candidate != state && (candidate & mask) == (state & mask);
                for peer in [IpAddr::V4(ip), IpAddr::V6(ip.to_ipv6_mapped())] {
                    assert_eq!(policy.is_allowed(peer).await.is_ok(), expected);
                }
            }
        }
    }

    #[tokio::test]
    async fn mapped_prefixes_match_their_ipv4_counterparts() {
        let list = IpAllowlist::new();
        list.allow_cidr("::ffff:192.0.2.0/120").await.unwrap();
        list.block_cidr("::ffff:192.0.2.1/128", "rule", None)
            .await
            .unwrap();
        assert!(list.is_allowed("192.0.2.1".parse().unwrap()).await.is_err());
        list.is_allowed("192.0.2.2".parse().unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn test_block_exact_ip_still_works() {
        let acl = IpAllowlist::new();
        let ip: IpAddr = "10.20.30.40".parse().unwrap();
        acl.block_ip(ip, "test", None).await.unwrap();
        assert!(acl.is_allowed(ip).await.is_err());
        assert!(acl.is_allowed("10.20.30.41".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn test_block_cidr_ipv4_matches_range() {
        let acl = IpAllowlist::new();
        acl.block_cidr("192.168.0.0/16", "private network", None)
            .await
            .unwrap();

        assert!(acl
            .is_allowed("192.168.1.1".parse().unwrap())
            .await
            .is_err());
        assert!(acl
            .is_allowed("192.168.255.255".parse().unwrap())
            .await
            .is_err());
        assert!(
            acl.is_allowed("192.169.0.1".parse().unwrap()).await.is_ok(),
            "neighbor /16 must NOT be in the blocked range"
        );
    }

    #[tokio::test]
    async fn test_block_cidr_ipv6_matches_range() {
        let acl = IpAllowlist::new();
        acl.block_cidr("2001:db8::/32", "doc-prefix", None)
            .await
            .unwrap();

        assert!(acl
            .is_allowed("2001:db8::1".parse().unwrap())
            .await
            .is_err());
        assert!(acl
            .is_allowed("2001:db8:beef::1".parse().unwrap())
            .await
            .is_err());
        assert!(acl.is_allowed("2001:db9::1".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn test_allowlist_non_empty_blocks_everything_else() {
        let acl = IpAllowlist::new();
        acl.allow_cidr("10.0.0.0/8").await.unwrap();

        assert!(acl.is_allowed("10.1.2.3".parse().unwrap()).await.is_ok());
        // Anything OUTSIDE the allowlist is blocked, even though the blocklist is empty.
        assert!(
            acl.is_allowed("192.168.0.1".parse().unwrap())
                .await
                .is_err(),
            "an IP not in any allowlist CIDR must be blocked"
        );
    }

    #[tokio::test]
    async fn test_allowlist_empty_means_no_restriction() {
        // Sanity: if you never add an allow_cidr, the allowlist is empty
        // and behaviour matches the old blocklist-only mode.
        let acl = IpAllowlist::new();
        assert!(acl.is_allowed("8.8.8.8".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn test_block_cidr_invalid_input_returns_config_error() {
        let acl = IpAllowlist::new();
        let result = acl.block_cidr("not a cidr", "x", None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_single_host_cidr_acts_like_exact_block() {
        let acl = IpAllowlist::new();
        acl.block_cidr("203.0.113.5/32", "honeypot", None)
            .await
            .unwrap();

        assert!(acl
            .is_allowed("203.0.113.5".parse().unwrap())
            .await
            .is_err());
        assert!(acl.is_allowed("203.0.113.6".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn test_expired_cidr_block_is_ignored() {
        let acl = IpAllowlist::new();
        acl.block_cidr("10.0.0.0/8", "temp", Some(Duration::milliseconds(-1)))
            .await
            .unwrap();
        // Already expired — should NOT block.
        assert!(acl.is_allowed("10.0.0.1".parse().unwrap()).await.is_ok());
    }
}
