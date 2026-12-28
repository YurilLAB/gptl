//! IP-based access control
//!
//! Supports both exact-IP and CIDR-range entries, in both blocklist
//! ("block these networks") and allowlist ("only permit these networks")
//! modes. Runtime updates are shared by the listener and credential checks.

use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration as Elapsed;
use time::{OffsetDateTime, SignedDuration as Duration};
use tokio::sync::{RwLock, RwLockReadGuard};
use tokio::time::Instant;

pub mod geolocation;
pub mod threat_intel;

pub use geolocation::GeoBlocker;
pub use threat_intel::ThreatIntelligence;

private_debug!(IpAllowlist, BlockedIpInfo, BlockedCidrEntry);

/// IP allowlist/blocklist
pub struct IpAllowlist {
    // One snapshot for all local checks. Remote feeds never run under this lock.
    local: RwLock<LocalPolicy>,
    geo_blocker: Option<GeoBlocker>,
    threat_intel: Option<ThreatIntelligence>,
}

#[derive(Debug, Default)]
pub(crate) struct LocalPolicy {
    blocked_ips: HashMap<IpAddr, Block<BlockedIpInfo>>,
    blocked_cidrs: BTreeMap<IpNet, Block<BlockedCidrEntry>>,
    allowed_cidrs: BTreeSet<IpNet>,
    last_cleanup: Option<Instant>,
}

// Keep UTC metadata for operators, but measure enforcement with elapsed time.
#[derive(Debug)]
struct Block<T> {
    info: T,
    deadline: Option<Instant>,
}

impl<T> Block<T> {
    fn new(
        ttl: Option<Duration>,
        info: impl FnOnce(OffsetDateTime, Option<OffsetDateTime>) -> T,
    ) -> crate::Result<Self> {
        let now = OffsetDateTime::now_utc();
        let (expires, deadline) = match ttl {
            None => (None, None),
            Some(ttl) => {
                let expires = crate::checked_expiration(now, ttl)?;
                let deadline = Elapsed::try_from(ttl)
                    .ok()
                    .and_then(|ttl| Instant::now().checked_add(ttl))
                    .ok_or_else(|| {
                        crate::RelayError::ConfigError("Invalid block lifetime".into())
                    })?;
                (Some(expires), Some(deadline))
            }
        };
        Ok(Self {
            info: info(now, expires),
            deadline,
        })
    }

    fn active(&self, now: Instant) -> bool {
        self.deadline.is_none_or(|end| end > now)
    }

    fn extends(&self, old: &Self) -> bool {
        old.deadline
            .is_some_and(|end| self.deadline.is_none_or(|new| new > end))
    }
}

impl LocalPolicy {
    fn prune(&mut self) {
        let now = Instant::now();
        if self
            .last_cleanup
            .is_none_or(|last| now.duration_since(last) >= Elapsed::from_secs(60))
        {
            self.blocked_ips.retain(|_, rule| rule.active(now));
            self.blocked_cidrs.retain(|_, rule| rule.active(now));
            self.last_cleanup = Some(now);
        }
    }

    fn check(&self, ip: IpAddr) -> crate::Result<()> {
        if !self.allowed_cidrs.is_empty() && !self.allowed_cidrs.iter().any(|net| net.contains(&ip))
        {
            return Err(crate::RelayError::IpBlocked(
                "Peer is not in any configured allowlist CIDR".into(),
            ));
        }
        let now = Instant::now();
        if let Some(block) = self.blocked_ips.get(&ip).filter(|r| r.active(now)) {
            return Err(crate::RelayError::IpBlocked(block.info.reason.clone()));
        }
        for (cidr, block) in &self.blocked_cidrs {
            if block.active(now) && cidr.contains(&ip) {
                return Err(crate::RelayError::IpBlocked(format!(
                    "Blocked by CIDR rule ({})",
                    block.info.reason
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn parse_network(cidr: &str) -> crate::Result<IpNet> {
    let parsed = cidr
        .parse::<IpNet>()
        .map_err(|_| crate::RelayError::ConfigError("Invalid CIDR rule".into()))?;
    if parsed.addr() != parsed.network() {
        return Err(crate::RelayError::ConfigError(
            "Use a canonical network address in CIDR rules".into(),
        ));
    }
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
            local: RwLock::default(),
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
        self.admit(ip).await.map(drop)
    }

    pub(crate) async fn admit(
        &self,
        ip: IpAddr,
    ) -> crate::Result<RwLockReadGuard<'_, LocalPolicy>> {
        let ip = ip.to_canonical();
        let local = self.admit_local(ip).await?;
        if self.geo_blocker.is_none() && self.threat_intel.is_none() {
            return Ok(local);
        }
        drop(local);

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

        // An operator could have changed the local rules during a lookup.
        self.admit_local(ip).await
    }

    // Retain the local decision through the short publication step. Never
    // hold this guard across a hash, remote lookup, disk write or handshake.
    pub(crate) async fn admit_local(
        &self,
        ip: IpAddr,
    ) -> crate::Result<RwLockReadGuard<'_, LocalPolicy>> {
        let policy = self.local.read().await;
        policy.check(ip.to_canonical())?;
        Ok(policy)
    }

    /// Block an exact IP. A positive duration may extend a block, never shorten
    /// it. Use `None` for a permanent block or [`Self::unblock_ip`] to remove it.
    pub async fn block_ip(
        &self,
        ip: IpAddr,
        reason: impl Into<String>,
        duration: Option<Duration>,
    ) -> crate::Result<()> {
        let ip = ip.to_canonical();
        let mut policy = self.local.write().await;
        let block = Block::new(duration, |blocked_at, expires_at| BlockedIpInfo {
            ip,
            reason: reason.into(),
            blocked_at,
            expires_at,
        })?;
        policy.prune();
        if policy
            .blocked_ips
            .get(&ip)
            .is_none_or(|old| block.extends(old))
        {
            policy.blocked_ips.insert(ip, block);
        }
        Ok(())
    }

    /// Remove only an exact address block. Overlapping network rules still apply.
    pub async fn unblock_ip(&self, ip: IpAddr) -> bool {
        self.local
            .write()
            .await
            .blocked_ips
            .remove(&ip.to_canonical())
            .is_some()
    }

    /// Block a canonical IPv4 or IPv6 network. The longest block for the
    /// same prefix wins. Use `None` for permanent or a positive duration.
    pub async fn block_cidr(
        &self,
        cidr: &str,
        reason: impl Into<String>,
        duration: Option<Duration>,
    ) -> crate::Result<()> {
        let cidr = parse_network(cidr)?;
        let mut policy = self.local.write().await;
        let block = Block::new(duration, |blocked_at, expires_at| BlockedCidrEntry {
            cidr,
            reason: reason.into(),
            blocked_at,
            expires_at,
        })?;
        policy.prune();
        if policy
            .blocked_cidrs
            .get(&cidr)
            .is_none_or(|old| block.extends(old))
        {
            policy.blocked_cidrs.insert(cidr, block);
        }
        Ok(())
    }

    /// Remove only the specified prefix. Other blocks and allow rules still apply.
    pub async fn unblock_cidr(&self, cidr: &str) -> crate::Result<bool> {
        let cidr = parse_network(cidr)?;
        Ok(self
            .local
            .write()
            .await
            .blocked_cidrs
            .remove(&cidr)
            .is_some())
    }

    /// Add a canonical network to the allowlist. A non-empty allowlist
    /// requires the peer to be in at least one listed network.
    pub async fn allow_cidr(&self, cidr: &str) -> crate::Result<()> {
        let parsed = parse_network(cidr)?;
        self.local.write().await.allowed_cidrs.insert(parsed);
        Ok(())
    }
}

impl Default for IpAllowlist {
    fn default() -> Self {
        Self::new()
    }
}

/// Blocked IP info
#[derive(Clone)]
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
#[derive(Clone)]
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
    async fn nonpositive_block_lifetimes_leave_the_original_policy_intact() {
        let acl = IpAllowlist::new();
        let ip = "192.0.2.6".parse().unwrap();
        acl.block_ip(ip, "permanent", None).await.unwrap();
        for ttl in [Duration::ZERO, Duration::milliseconds(-1)] {
            assert!(matches!(
                acl.block_ip(ip, "temporary", Some(ttl)).await,
                Err(crate::RelayError::ConfigError(_))
            ));
            assert!(matches!(
                acl.block_cidr("192.0.2.0/24", "temporary", Some(ttl)).await,
                Err(crate::RelayError::ConfigError(_))
            ));
            assert!(
                matches!(acl.is_allowed(ip).await, Err(crate::RelayError::IpBlocked(s)) if s == "permanent")
            );
            acl.is_allowed("192.0.2.7".parse().unwrap()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_bad_network_never_widens_the_allowed_range_or_echoes_input() {
        let acl = IpAllowlist::new();
        acl.allow_cidr("192.0.2.0/24").await.unwrap();
        for rule in [
            "198.51.100.9/24",
            "::ffff:198.51.100.9/120",
            "2001:db8::1/32",
            "private-input",
        ] {
            let err = acl.allow_cidr(rule).await.unwrap_err();
            assert!(matches!(err, crate::RelayError::ConfigError(_)));
            assert!(!err.to_string().contains(rule));
            assert!(acl.block_cidr(rule, "invalid", None).await.is_err());
        }
        acl.is_allowed("192.0.2.12".parse().unwrap()).await.unwrap();
        assert!(acl
            .is_allowed("198.51.100.10".parse().unwrap())
            .await
            .is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_shorter_block_cannot_replace_a_permanent_or_longer_block() {
        let acl = IpAllowlist::new();
        let permanent = "192.0.2.11".parse().unwrap();
        let other = "192.0.2.12".parse().unwrap();
        acl.block_ip(permanent, "permanent", None).await.unwrap();
        acl.block_ip(other, "long", Some(Duration::seconds(10)))
            .await
            .unwrap();
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        for ip in [permanent, other] {
            acl.block_ip(ip, "short", Some(Duration::seconds(1)))
                .await
                .unwrap();
        }
        tokio::time::advance(std::time::Duration::from_millis(8999)).await;
        assert!(
            matches!(acl.is_allowed(permanent).await, Err(crate::RelayError::IpBlocked(s)) if s == "permanent")
        );
        assert!(
            matches!(acl.is_allowed(other).await, Err(crate::RelayError::IpBlocked(s)) if s == "long")
        );
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        acl.is_allowed(other).await.unwrap();
        assert!(acl.is_allowed(permanent).await.is_err());
    }

    #[tokio::test]
    async fn removing_one_block_preserves_overlapping_rules_and_the_allowlist() {
        let acl = IpAllowlist::new();
        let ip = "192.0.2.8".parse().unwrap();
        let mapped = "::ffff:192.0.2.8".parse().unwrap();
        acl.allow_cidr("192.0.2.0/24").await.unwrap();
        acl.allow_cidr("::ffff:192.0.2.0/120").await.unwrap();
        acl.block_ip(ip, "host", None).await.unwrap();
        acl.block_cidr("192.0.2.0/24", "network", None)
            .await
            .unwrap();
        acl.block_cidr("::ffff:192.0.2.0/120", "short", Some(Duration::seconds(1)))
            .await
            .unwrap();
        assert_eq!(acl.local.read().await.blocked_cidrs.len(), 1);
        assert_eq!(acl.local.read().await.allowed_cidrs.len(), 1);
        assert!(acl.unblock_ip(mapped).await);
        assert!(!acl.unblock_ip(ip).await);
        assert!(
            matches!(acl.is_allowed(ip).await, Err(crate::RelayError::IpBlocked(s)) if s.contains("network"))
        );
        assert!(acl.unblock_cidr("::ffff:192.0.2.0/120").await.unwrap());
        assert!(!acl.unblock_cidr("192.0.2.0/24").await.unwrap());
        acl.is_allowed(mapped).await.unwrap();
        assert!(acl.is_allowed("192.0.3.8".parse().unwrap()).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_deadline_extends_a_block_and_expired_entries_are_reclaimed() {
        let acl = IpAllowlist::new();
        let ip = "192.0.2.9".parse().unwrap();
        let net = "192.0.2.0/24";
        acl.block_cidr(net, "first", Some(Duration::seconds(3)))
            .await
            .unwrap();
        acl.block_ip(ip, "host", Some(Duration::seconds(2)))
            .await
            .unwrap();
        tokio::time::advance(Elapsed::from_secs(2)).await;
        acl.block_cidr(net, "extended", Some(Duration::seconds(4)))
            .await
            .unwrap();
        tokio::time::advance(Elapsed::from_secs(3)).await;
        assert!(
            matches!(acl.is_allowed(ip).await, Err(crate::RelayError::IpBlocked(s)) if s.contains("extended"))
        );
        tokio::time::advance(Elapsed::from_secs(1)).await;
        acl.is_allowed(ip).await.unwrap();
        tokio::time::advance(Elapsed::from_secs(54)).await;
        acl.block_ip("192.0.2.10".parse().unwrap(), "permanent", None)
            .await
            .unwrap();
        let local = acl.local.read().await;
        assert!(local.blocked_cidrs.is_empty());
        assert_eq!(local.blocked_ips.len(), 1);
    }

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
        assert!(acl.local.read().await.blocked_ips.is_empty());
        assert!(acl.local.read().await.blocked_cidrs.is_empty());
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

    #[tokio::test(start_paused = true)]
    async fn test_expired_cidr_block_is_ignored() {
        let acl = IpAllowlist::new();
        acl.block_cidr("10.0.0.0/8", "temp", Some(Duration::seconds(10)))
            .await
            .unwrap();
        tokio::time::advance(std::time::Duration::from_millis(9999)).await;
        assert!(acl.is_allowed("10.0.0.1".parse().unwrap()).await.is_err());
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        assert!(acl.is_allowed("10.0.0.1".parse().unwrap()).await.is_ok());
    }
}
