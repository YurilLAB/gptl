//! Threat Intelligence Integration
//!
//! Local blocklists work offline. Managers require an explicit opt-in before
//! sharing public peer addresses with AbuseIPDB, VirusTotal or AlienVault OTX.
//! Direct calls to a provider's [`ThreatFeed::query`] or [`ThreatFeed::report`]
//! explicitly request that disclosure. Custom CSV downloads are unsupported.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration as Elapsed, Instant};
use time::{OffsetDateTime, SignedDuration as Duration};
use tokio::sync::RwLock;

const MAX_CACHED_VERDICTS: usize = 4096;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

private_debug!(
    ThreatIntelligence,
    ThreatInfo,
    ThreatReport,
    ThreatIntelConfig
);

/// Threat intelligence manager. External lookups and reports are off by default.
pub struct ThreatIntelligence {
    /// Local feed indexed at startup, independent of network lookups.
    local_blocklist: std::collections::HashSet<IpAddr>,
    /// Enabled threat feeds
    feeds: Vec<ThreatFeed>,
    /// Cached threat data
    cache: RwLock<HashMap<IpAddr, (Instant, ThreatInfo)>>,
    /// Cache TTL
    cache_ttl: Elapsed,
    external_feeds: bool,
    /// Minimum threat score to block
    min_threat_score: u8,
    /// Categories to always block
    auto_block_categories: Vec<ThreatCategory>,
    /// When true, an IP whose lookup could not be completed against a configured
    /// feed (network/parse error) is BLOCKED rather than admitted. Defaults to
    /// false (fail-open) for availability; enable for high-assurance deployments.
    fail_closed: bool,
    /// Statistics
    stats: RwLock<ThreatStats>,
}

impl ThreatIntelligence {
    /// Create a new threat intelligence manager
    pub fn new() -> Self {
        Self {
            local_blocklist: Default::default(),
            feeds: Vec::new(),
            cache: RwLock::new(HashMap::new()),
            cache_ttl: Elapsed::from_secs(3600),
            external_feeds: false,
            min_threat_score: 80,
            auto_block_categories: vec![
                ThreatCategory::Malware,
                ThreatCategory::C2,
                ThreatCategory::Botnet,
                ThreatCategory::Scanner,
            ],
            fail_closed: false,
            stats: RwLock::new(ThreatStats::default()),
        }
    }

    /// Build an offline feed from one address per line, allowing # comments.
    /// Reject malformed or empty inputs instead of installing a partial policy.
    pub fn from_blocklist(contents: &str) -> crate::Result<Self> {
        let mut intel = Self::new();
        for (index, line) in contents.lines().enumerate() {
            let value = line.split('#').next().unwrap_or_default().trim();
            if !value.is_empty() {
                let ip = value.parse::<IpAddr>().map_err(|_| {
                    crate::RelayError::ConfigError(format!(
                        "Invalid address in local threat feed at line {}",
                        index + 1
                    ))
                })?;
                intel.local_blocklist.insert(ip.to_canonical());
            }
        }
        if intel.local_blocklist.is_empty() {
            return Err(crate::RelayError::ConfigError(
                "Empty local threat feed".into(),
            ));
        }
        Ok(intel)
    }

    /// Enable fail-closed mode: block IPs whose lookup could not be completed
    /// against a configured feed (see the `fail_closed` field).
    pub fn with_fail_closed(mut self, fail_closed: bool) -> Self {
        self.fail_closed = fail_closed;
        self
    }

    /// Allow configured remote providers to receive public IPs on lookup
    /// and the category and comment on explicit reports. A disabled remote
    /// lookup counts as unavailable for the configured failure policy.
    pub fn with_external_feeds(mut self, enabled: bool) -> Self {
        self.external_feeds = enabled;
        self.cache.get_mut().clear();
        self
    }

    /// Configure cache TTL. Non-positive lifetimes disable caching.
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = Elapsed::try_from(ttl).unwrap_or_default();
        self.cache.get_mut().clear();
        self
    }

    /// Set minimum threat score to consider
    pub fn with_min_score(mut self, score: u8) -> Self {
        self.min_threat_score = score;
        self.cache.get_mut().clear();
        self
    }

    /// Add a feed without changing the manager's external disclosure policy.
    pub fn add_feed(&mut self, feed: ThreatFeed) {
        self.cache.get_mut().clear();
        self.feeds.push(feed);
    }

    /// Check if an IP is a known threat
    pub async fn check_ip(&self, ip: IpAddr) -> Option<ThreatInfo> {
        let ip = ip.to_canonical();
        let mut errors = 0;
        let verdict = if self.local_blocklist.contains(&ip) {
            Some(ThreatInfo {
                ip,
                score: 100,
                categories: Vec::new(),
                reports: Vec::new(),
                sources: vec!["local".into()],
                fetched_at: OffsetDateTime::now_utc(),
            })
        } else if let Some(cached) = self.get_cached(ip).await {
            Some(cached)
        } else {
            let mut results = Vec::with_capacity(self.feeds.len());
            for feed in &self.feeds {
                let result = if !self.external_feeds && feed.is_external() {
                    Err(ThreatFeedError::PrivacyRestricted)
                } else {
                    feed.query(ip).await
                };
                errors += u64::from(result.is_err());
                results.push((feed.name().to_string(), result));
            }
            let info = self.aggregate(ip, results);
            // An outage or privacy restriction must never become a cached
            // verdict about a peer, even when it temporarily denies access.
            if let Some(threat) = &info {
                if errors == 0 && !self.cache_ttl.is_zero() {
                    let mut cache = self.cache.write().await;
                    if cache.len() >= MAX_CACHED_VERDICTS {
                        cache.retain(|_, (at, _)| at.elapsed() < self.cache_ttl);
                    }
                    if cache.len() < MAX_CACHED_VERDICTS {
                        cache.insert(ip, (Instant::now(), threat.clone()));
                    }
                }
            }
            info
        };
        let mut stats = self.stats.write().await;
        stats.ips_checked += 1;
        stats.feed_errors += errors;
        if let Some(ref threat) = verdict {
            stats.ips_auto_blocked += 1;
            stats.threats_detected += u64::from(threat.is_malicious());
        }
        verdict
    }

    /// Get threat score for an IP (0-100)
    pub async fn get_threat_score(&self, ip: IpAddr) -> u8 {
        if let Some(info) = self.check_ip(ip).await {
            info.score
        } else {
            0
        }
    }

    /// Combine per-feed results into a block/allow decision.
    ///
    /// Each result is `Ok(Some)` (threat), `Ok(None)` (clean), or `Err(_)`
    /// (lookup could not be completed). An IP is blocked when the aggregated
    /// score crosses the threshold, when it carries any auto-block category, or
    /// — in fail-closed mode — when any configured feed could not be consulted.
    fn aggregate(
        &self,
        ip: IpAddr,
        results: Vec<(String, Result<Option<ThreatInfo>, ThreatFeedError>)>,
    ) -> Option<ThreatInfo> {
        let mut aggregated = ThreatInfo {
            ip,
            score: 0,
            categories: Vec::new(),
            reports: Vec::new(),
            sources: Vec::new(),
            fetched_at: OffsetDateTime::now_utc(),
        };
        let mut any_error = false;

        for (name, result) in results {
            match result {
                Ok(Some(info)) => {
                    aggregated.score = aggregated.score.max(info.score);
                    aggregated.categories.extend(info.categories);
                    aggregated.reports.extend(info.reports);
                    aggregated.sources.push(name);
                }
                Ok(None) => {}
                Err(_) => any_error = true,
            }
        }

        // Remove duplicate categories
        aggregated.categories.sort();
        aggregated.categories.dedup();

        // Block if the score crosses the threshold OR the IP is flagged with any
        // auto-block category (Malware/C2/Botnet/Scanner). Previously only the
        // score gate was checked and `auto_block_categories` was never read, so a
        // C2/botnet IP with a sub-threshold confidence score was admitted.
        let category_flagged = aggregated
            .categories
            .iter()
            .any(|c| self.auto_block_categories.contains(c));

        if aggregated.score >= self.min_threat_score || category_flagged {
            Some(aggregated)
        } else if self.fail_closed && any_error {
            // Could not verify against a configured feed; deny in fail-closed mode.
            aggregated.sources.push("fail-closed".to_string());
            Some(aggregated)
        } else {
            None
        }
    }

    /// Send a public IP, category and comment to configured reporting providers.
    /// The comment is transmitted verbatim. Never include personal data or secrets.
    pub async fn report_ip(
        &self,
        ip: IpAddr,
        category: ThreatCategory,
        comment: &str,
    ) -> crate::Result<()> {
        if !self.external_feeds {
            return Err(crate::RelayError::AuthorizationFailed(
                "External threat reporting is disabled".into(),
            ));
        }
        let mut reporters = self
            .feeds
            .iter()
            .filter(|f| f.supports_reporting())
            .peekable();
        if reporters.peek().is_none() {
            return Err(crate::RelayError::ConfigError(
                "No reporting provider configured".into(),
            ));
        }
        for feed in reporters {
            if let Err(err) = feed.report(ip, category, comment).await {
                self.stats.write().await.feed_errors += 1;
                return Err(err);
            }
        }

        // Update stats
        let mut stats = self.stats.write().await;
        stats.ips_reported += 1;

        Ok(())
    }

    /// Get threat statistics
    pub async fn get_stats(&self) -> ThreatStats {
        self.stats.read().await.clone()
    }

    /// Cleanup expired cache entries
    pub async fn cleanup_cache(&self) {
        let mut cache = self.cache.write().await;
        cache.retain(|_, (at, _)| at.elapsed() < self.cache_ttl);
    }

    /// Get cached threat info for an IP
    pub async fn get_cached(&self, ip: IpAddr) -> Option<ThreatInfo> {
        let ip = ip.to_canonical();
        let mut cache = self.cache.write().await;
        let (at, info) = cache.get(&ip)?;
        if at.elapsed() < self.cache_ttl {
            Some(info.clone())
        } else {
            cache.remove(&ip);
            None
        }
    }
}

impl Default for ThreatIntelligence {
    fn default() -> Self {
        Self::new()
    }
}

/// Reasons a feed could not supply a verdict. No API keys or URLs are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ThreatFeedError {
    /// Disclosure was disabled or this address is in a protected range.
    #[error("External threat lookup is not permitted")]
    PrivacyRestricted,
    /// The request failed or the service returned a non-success status.
    #[error("Threat feed unavailable")]
    Unavailable,
    /// The service returned an unreadable or incomplete verdict.
    #[error("Invalid threat feed response")]
    InvalidResponse,
    /// The selected feed type has no lookup implementation.
    #[error("Unsupported threat feed")]
    Unsupported,
}

/// Threat feed interface
#[derive(Clone)]
pub enum ThreatFeed {
    /// AbuseIPDB feed
    AbuseIpDb {
        /// API key used to authenticate AbuseIPDB requests.
        api_key: String,
    },
    /// VirusTotal feed
    VirusTotal {
        /// API key used to authenticate VirusTotal requests.
        api_key: String,
    },
    /// AlienVault OTX
    AlienVaultOtx {
        /// API key used to authenticate AlienVault OTX requests.
        api_key: String,
    },
    /// Custom CSV feed
    CustomCsv {
        /// Intended CSV source. Lookups currently report an unsupported feed.
        url: String,
        /// Requested interval between CSV downloads.
        refresh_interval: Duration,
    },
    /// Local blocklist
    LocalBlocklist {
        /// Address and verdict pairs consulted without network access.
        entries: Vec<(IpAddr, ThreatInfo)>,
    },
}

impl std::fmt::Debug for ThreatFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(self.name()).finish_non_exhaustive()
    }
}

impl ThreatFeed {
    fn is_external(&self) -> bool {
        matches!(
            self,
            Self::AbuseIpDb { .. } | Self::VirusTotal { .. } | Self::AlienVaultOtx { .. }
        )
    }

    /// Get feed name
    pub fn name(&self) -> &str {
        match self {
            ThreatFeed::AbuseIpDb { .. } => "AbuseIPDB",
            ThreatFeed::VirusTotal { .. } => "VirusTotal",
            ThreatFeed::AlienVaultOtx { .. } => "AlienVault OTX",
            ThreatFeed::CustomCsv { .. } => "Custom CSV",
            ThreatFeed::LocalBlocklist { .. } => "Local Blocklist",
        }
    }

    /// Check if feed supports reporting
    pub fn supports_reporting(&self) -> bool {
        matches!(self, ThreatFeed::AbuseIpDb { .. })
    }

    /// Directly query this provider. For a network feed this explicitly sends
    /// the public address, independent of any manager's settings.
    ///
    /// `Ok(Some)` = threat data, `Ok(None)` = clean / not listed, `Err(_)` =
    /// the lookup could not be completed (network/parse error). The caller uses
    /// the error case to decide fail-open vs fail-closed.
    pub async fn query(&self, ip: IpAddr) -> Result<Option<ThreatInfo>, ThreatFeedError> {
        let ip = ip.to_canonical();
        if self.is_external() && !may_disclose(ip) {
            return Err(ThreatFeedError::PrivacyRestricted);
        }
        match self {
            ThreatFeed::AbuseIpDb { api_key } => self.query_abuseipdb(ip, api_key).await,
            ThreatFeed::VirusTotal { api_key } => self.query_virustotal(ip, api_key).await,
            ThreatFeed::AlienVaultOtx { api_key } => self.query_alienvault(ip, api_key).await,
            ThreatFeed::CustomCsv { .. } => Err(ThreatFeedError::Unsupported),
            ThreatFeed::LocalBlocklist { entries } => Ok(entries
                .iter()
                .find(|(eip, _)| eip.to_canonical() == ip)
                .map(|(_, info)| ThreatInfo { ip, ..info.clone() })),
        }
    }

    /// Directly report a public IP, category and verbatim comment to a provider.
    pub async fn report(
        &self,
        ip: IpAddr,
        category: ThreatCategory,
        comment: &str,
    ) -> crate::Result<()> {
        match self {
            ThreatFeed::AbuseIpDb { api_key } => {
                let ip = ip.to_canonical();
                if !may_disclose(ip) {
                    return Err(crate::RelayError::AuthorizationFailed(
                        "Address is not eligible for external reporting".into(),
                    ));
                }
                self.report_abuseipdb(ip, category, comment, api_key).await
            }
            _ => Err(crate::RelayError::Internal(
                "Feed does not support reporting".to_string(),
            )),
        }
    }

    async fn query_abuseipdb(
        &self,
        ip: IpAddr,
        api_key: &str,
    ) -> Result<Option<ThreatInfo>, ThreatFeedError> {
        // AbuseIPDB API v2: https://docs.abuseipdb.com/
        let url = format!("https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90");
        let json = query_json(&url, "Key", api_key).await?;
        let data = json.get("data").ok_or(ThreatFeedError::InvalidResponse)?;

        let abuse_score = data
            .get("abuseConfidenceScore")
            .and_then(|v| v.as_u64())
            .filter(|score| *score <= 100)
            .ok_or(ThreatFeedError::InvalidResponse)? as u8;
        let is_whitelisted = data
            .get("isWhitelisted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if is_whitelisted {
            return Ok(None);
        }

        let mut categories = Vec::new();
        if let Some(reports) = data.get("reports").and_then(|r| r.as_array()) {
            for report in reports {
                if let Some(cats) = report.get("categories").and_then(|c| c.as_array()) {
                    for cat in cats {
                        if let Some(cat_id) = cat.as_u64().and_then(|n| u32::try_from(n).ok()) {
                            if let Some(threat_cat) = abuseipdb_category_to_threat(cat_id) {
                                categories.push(threat_cat);
                            }
                        }
                    }
                }
            }
        }

        categories.sort();
        categories.dedup();

        Ok(Some(ThreatInfo {
            ip,
            score: abuse_score,
            categories,
            reports: vec![],
            sources: vec!["AbuseIPDB".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        }))
    }

    async fn query_virustotal(
        &self,
        ip: IpAddr,
        api_key: &str,
    ) -> Result<Option<ThreatInfo>, ThreatFeedError> {
        // VirusTotal API v3: https://developers.virustotal.com/reference/ip-info
        let url = format!("https://www.virustotal.com/api/v3/ip_addresses/{ip}");
        let json = query_json(&url, "x-apikey", api_key).await?;
        let data = json
            .get("data")
            .and_then(|d| d.get("attributes"))
            .ok_or(ThreatFeedError::InvalidResponse)?;

        let stats = data
            .get("last_analysis_stats")
            .ok_or(ThreatFeedError::InvalidResponse)?;
        // Widen before summing or scaling the provider's u64 counters.
        let count = |field| {
            stats
                .get(field)
                .and_then(|v| v.as_u64())
                .map(u128::from)
                .ok_or(ThreatFeedError::InvalidResponse)
        };
        let malicious = count("malicious")?;
        let suspicious = count("suspicious")?;
        let total = malicious + suspicious + count("harmless")? + count("undetected")?;

        if total == 0 {
            return Ok(None);
        }

        // Calculate threat score based on detection ratio
        let score = ((malicious * 100 + suspicious * 50) / total) as u8;

        let mut categories = Vec::new();

        // Check for specific threat indicators
        if let Some(tags) = data.get("tags").and_then(|t| t.as_array()) {
            for tag in tags {
                if let Some(tag_str) = tag.as_str() {
                    match tag_str.to_lowercase().as_str() {
                        "malware" => categories.push(ThreatCategory::Malware),
                        "botnet" => categories.push(ThreatCategory::Botnet),
                        "phishing" => categories.push(ThreatCategory::Phishing),
                        "spam" => categories.push(ThreatCategory::Spam),
                        _ => {}
                    }
                }
            }
        }

        if malicious > 0 && categories.is_empty() {
            categories.push(ThreatCategory::Malware);
        }

        Ok(Some(ThreatInfo {
            ip,
            score,
            categories,
            reports: vec![],
            sources: vec!["VirusTotal".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        }))
    }

    async fn query_alienvault(
        &self,
        ip: IpAddr,
        api_key: &str,
    ) -> Result<Option<ThreatInfo>, ThreatFeedError> {
        // AlienVault OTX API: https://otx.alienvault.com/api
        let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
        let url = format!("https://otx.alienvault.com/api/v1/indicators/{family}/{ip}/general");
        let json = query_json(&url, "X-OTX-API-KEY", api_key).await?;
        let pulse_count = json
            .get("pulse_info")
            .and_then(|p| p.get("count"))
            .and_then(|c| c.as_u64())
            .ok_or(ThreatFeedError::InvalidResponse)?;

        if pulse_count == 0 {
            return Ok(None);
        }

        // Score based on number of pulses (threat intelligence reports)
        let score = (pulse_count.min(10) * 10) as u8;

        let mut categories = Vec::new();

        if let Some(pulses) = json
            .get("pulse_info")
            .and_then(|p| p.get("pulses"))
            .and_then(|p| p.as_array())
        {
            for pulse in pulses.iter().take(5) {
                if let Some(tags) = pulse.get("tags").and_then(|t| t.as_array()) {
                    for tag in tags {
                        if let Some(tag_str) = tag.as_str() {
                            match tag_str.to_lowercase().as_str() {
                                "malware" | "trojan" | "ransomware" => {
                                    categories.push(ThreatCategory::Malware);
                                }
                                "botnet" | "c2" | "c&c" => {
                                    categories.push(ThreatCategory::C2);
                                }
                                "phishing" => {
                                    categories.push(ThreatCategory::Phishing);
                                }
                                "scanner" | "scan" => {
                                    categories.push(ThreatCategory::Scanner);
                                }
                                "bruteforce" | "brute-force" => {
                                    categories.push(ThreatCategory::BruteForce);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        categories.sort();
        categories.dedup();

        Ok(Some(ThreatInfo {
            ip,
            score,
            categories,
            reports: vec![],
            sources: vec!["AlienVault OTX".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        }))
    }

    async fn report_abuseipdb(
        &self,
        ip: IpAddr,
        category: ThreatCategory,
        comment: &str,
        api_key: &str,
    ) -> crate::Result<()> {
        // AbuseIPDB Report API: https://docs.abuseipdb.com/#report-endpoint
        let unavailable = || crate::RelayError::Internal("Threat report unavailable".into());
        let client = feed_client().map_err(|_| unavailable())?;
        let request = client
            .post("https://api.abuseipdb.com/api/v2/report")
            .header("Key", api_header(api_key).map_err(|_| unavailable())?)
            .header("Accept", "application/json")
            .form(&[
                ("ip", ip.to_string()),
                (
                    "categories",
                    threat_to_abuseipdb_category(category).to_string(),
                ),
                ("comment", comment.to_string()),
            ]);
        send_feed_request(request)
            .await
            .map(|_| ())
            .map_err(|_| unavailable())
    }
}

// Reputation services should only see ordinary public unicast addresses.
// Apply a stricter rule than the exit policy for protocol/transition space.
fn may_disclose(ip: IpAddr) -> bool {
    if gptl_transport::relay_node::is_private_ip(ip) {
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

fn feed_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .timeout(Elapsed::from_secs(10))
}

fn feed_client() -> Result<reqwest::Client, ThreatFeedError> {
    feed_client_builder()
        .build()
        .map_err(|_| ThreatFeedError::Unavailable)
}

fn api_header(key: &str) -> Result<reqwest::header::HeaderValue, ThreatFeedError> {
    if key.trim().is_empty() {
        return Err(ThreatFeedError::Unavailable);
    }
    let mut header =
        reqwest::header::HeaderValue::try_from(key).map_err(|_| ThreatFeedError::Unavailable)?;
    header.set_sensitive(true);
    Ok(header)
}

async fn send_feed_request(
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Response, ThreatFeedError> {
    // reqwest errors can contain the address-bearing request URL.
    let response = request
        .send()
        .await
        .map_err(|_| ThreatFeedError::Unavailable)?;
    if !response.status().is_success() {
        return Err(ThreatFeedError::Unavailable);
    }
    Ok(response)
}

async fn query_json(
    url: &str,
    header: &'static str,
    key: &str,
) -> Result<serde_json::Value, ThreatFeedError> {
    let request = feed_client()?
        .get(url)
        .header(header, api_header(key)?)
        .header("Accept", "application/json");
    read_feed_json(send_feed_request(request).await?).await
}

async fn read_feed_json(
    mut response: reqwest::Response,
) -> Result<serde_json::Value, ThreatFeedError> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(ThreatFeedError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ThreatFeedError::InvalidResponse)?
    {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(ThreatFeedError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| ThreatFeedError::InvalidResponse)
}

/// Threat information for an IP
#[derive(Clone)]
pub struct ThreatInfo {
    /// IP address
    pub ip: IpAddr,
    /// Threat score (0-100)
    pub score: u8,
    /// Threat categories
    pub categories: Vec<ThreatCategory>,
    /// Detailed reports
    pub reports: Vec<ThreatReport>,
    /// Feed sources
    pub sources: Vec<String>,
    /// When data was fetched
    pub fetched_at: OffsetDateTime,
}

impl ThreatInfo {
    /// Check if this is a malicious IP
    pub fn is_malicious(&self) -> bool {
        self.score >= 80 || self.categories.iter().any(|c| c.is_malicious())
    }

    /// Check if this is a suspicious IP
    pub fn is_suspicious(&self) -> bool {
        self.score >= 40 || !self.categories.is_empty()
    }

    /// Get primary threat category
    pub fn primary_category(&self) -> Option<ThreatCategory> {
        self.categories.first().copied()
    }

    /// Get human-readable description
    pub fn description(&self) -> String {
        let cat_str = self
            .categories
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(", ");

        format!("Threat score: {}%, Categories: {}", self.score, cat_str)
    }
}

/// Threat category
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ThreatCategory {
    /// Malware distribution
    Malware,
    /// Command & Control server
    C2,
    /// Botnet node
    Botnet,
    /// Port scanner
    Scanner,
    /// Brute force attacker
    BruteForce,
    /// Spammer
    Spam,
    /// Phishing
    Phishing,
    /// Tor exit node
    TorExit,
    /// Proxy/VPN
    Proxy,
    /// Hosting provider
    Hosting,
    /// DDoS participant
    Ddos,
    /// Web attack
    WebAttack,
    /// SSH/FTP attack
    SshFtpAttack,
    /// SQL injection
    SqlInjection,
    /// XSS attack
    Xss,
}

impl ThreatCategory {
    /// Check if category indicates malicious activity
    pub fn is_malicious(&self) -> bool {
        matches!(
            self,
            ThreatCategory::Malware
                | ThreatCategory::C2
                | ThreatCategory::Botnet
                | ThreatCategory::Phishing
                | ThreatCategory::Ddos
        )
    }

    /// Check if category indicates suspicious but possibly legitimate activity
    pub fn is_suspicious(&self) -> bool {
        matches!(
            self,
            ThreatCategory::TorExit
                | ThreatCategory::Proxy
                | ThreatCategory::Hosting
                | ThreatCategory::Scanner
        )
    }
}

impl std::fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ThreatCategory::Malware => "Malware",
            ThreatCategory::C2 => "C2",
            ThreatCategory::Botnet => "Botnet",
            ThreatCategory::Scanner => "Scanner",
            ThreatCategory::BruteForce => "BruteForce",
            ThreatCategory::Spam => "Spam",
            ThreatCategory::Phishing => "Phishing",
            ThreatCategory::TorExit => "TorExit",
            ThreatCategory::Proxy => "Proxy",
            ThreatCategory::Hosting => "Hosting",
            ThreatCategory::Ddos => "DDoS",
            ThreatCategory::WebAttack => "WebAttack",
            ThreatCategory::SshFtpAttack => "SshFtpAttack",
            ThreatCategory::SqlInjection => "SqlInjection",
            ThreatCategory::Xss => "XSS",
        };
        write!(f, "{}", s)
    }
}

/// Individual threat report
#[derive(Clone)]
pub struct ThreatReport {
    /// Timestamp of report
    pub timestamp: OffsetDateTime,
    /// Reporter information
    pub reporter: String,
    /// Report comment
    pub comment: String,
    /// Source feed
    pub source: String,
}

/// Threat statistics
#[derive(Debug, Clone, Default)]
pub struct ThreatStats {
    /// Total IPs checked
    pub ips_checked: u64,
    /// Threats detected
    pub threats_detected: u64,
    /// IPs auto-blocked
    pub ips_auto_blocked: u64,
    /// IPs reported by us
    pub ips_reported: u64,
    /// Feed query errors
    pub feed_errors: u64,
}

/// Threat intelligence configuration
#[derive(Clone)]
pub struct ThreatIntelConfig {
    /// Enable threat intelligence
    pub enabled: bool,
    /// Cache TTL
    pub cache_ttl_seconds: u64,
    /// Minimum score to block
    pub min_block_score: u8,
    /// AbuseIPDB API key
    pub abuseipdb_api_key: Option<String>,
    /// VirusTotal API key
    pub virustotal_api_key: Option<String>,
    /// AlienVault OTX API key
    pub alienvault_api_key: Option<String>,
    /// Custom feed URLs
    pub custom_feeds: Vec<String>,
}

impl Default for ThreatIntelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_ttl_seconds: 3600,
            min_block_score: 80,
            abuseipdb_api_key: None,
            virustotal_api_key: None,
            alienvault_api_key: None,
            custom_feeds: Vec::new(),
        }
    }
}

/// Convert AbuseIPDB category ID to ThreatCategory
fn abuseipdb_category_to_threat(category_id: u32) -> Option<ThreatCategory> {
    // AbuseIPDB category IDs: https://www.abuseipdb.com/categories
    match category_id {
        3 => Some(ThreatCategory::BruteForce),    // Brute-Force
        4 => Some(ThreatCategory::WebAttack),     // Web App Attack
        5 => Some(ThreatCategory::Botnet),        // Botnet
        6 => Some(ThreatCategory::Scanner),       // Port Scan
        9 => Some(ThreatCategory::Malware),       // Malware
        10 => Some(ThreatCategory::Spam),         // Email Spam
        11 => Some(ThreatCategory::Spam),         // Blog Spam
        14 => Some(ThreatCategory::Scanner),      // Port Scan
        15 => Some(ThreatCategory::BruteForce),   // Hacking
        16 => Some(ThreatCategory::SqlInjection), // SQL Injection
        18 => Some(ThreatCategory::BruteForce),   // Brute-Force
        19 => Some(ThreatCategory::Botnet),       // Bad Web Bot
        20 => Some(ThreatCategory::WebAttack),    // Exploited Host
        21 => Some(ThreatCategory::WebAttack),    // Web App Attack
        22 => Some(ThreatCategory::SshFtpAttack), // SSH
        23 => Some(ThreatCategory::SshFtpAttack), // IoT Targeted
        _ => None,
    }
}

/// Convert ThreatCategory to AbuseIPDB category ID
fn threat_to_abuseipdb_category(category: ThreatCategory) -> u32 {
    match category {
        ThreatCategory::BruteForce => 18,
        ThreatCategory::WebAttack => 21,
        ThreatCategory::Botnet => 5,
        ThreatCategory::Scanner => 14,
        ThreatCategory::Malware => 9,
        ThreatCategory::Spam => 10,
        ThreatCategory::SqlInjection => 16,
        ThreatCategory::SshFtpAttack => 22,
        ThreatCategory::Phishing => 15,
        ThreatCategory::Ddos => 4,
        ThreatCategory::Xss => 21,
        _ => 15, // Default to "Hacking"
    }
}

#[cfg(test)]
mod privacy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_diagnostics_omit_keys_urls_and_private_addresses() {
        let config = ThreatIntelConfig {
            abuseipdb_api_key: Some("sentinel-api-key".into()),
            custom_feeds: vec!["https://sentinel.invalid/".into()],
            ..Default::default()
        };
        let feed = ThreatFeed::AbuseIpDb {
            api_key: "sentinel-api-key".into(),
        };
        let mut intel = ThreatIntelligence::from_blocklist("192.0.2.183").unwrap();
        intel.add_feed(feed.clone());
        let log = format!("{config:?} {intel:#?} {feed:?}");
        assert!(!log.contains("sentinel"));
        assert!(!log.contains("192.0.2.183"));
    }

    #[tokio::test]
    async fn reporting_requires_a_provider_and_success() {
        let intel = ThreatIntelligence::new().with_external_feeds(true);
        let ip = "192.0.2.183".parse().unwrap();
        assert!(matches!(
            intel.report_ip(ip, ThreatCategory::Spam, "sentinel").await,
            Err(crate::RelayError::ConfigError(_))
        ));
        assert_eq!(intel.get_stats().await.ips_reported, 0);
    }

    #[tokio::test]
    async fn lookup_failures_do_not_stick_or_retain_the_peer() {
        let mut intel = ThreatIntelligence::new().with_fail_closed(true);
        intel.add_feed(ThreatFeed::CustomCsv {
            url: "https://example.invalid/".into(),
            refresh_interval: Duration::hours(1),
        });
        let ip = "192.0.2.183".parse().unwrap();
        for _ in 0..2 {
            assert_eq!(intel.check_ip(ip).await.unwrap().sources, ["fail-closed"]);
            assert!(intel.get_cached(ip).await.is_none());
        }
        let stats = intel.get_stats().await;
        assert_eq!(stats.feed_errors, 2);
        assert_eq!(stats.ips_checked, 2);
    }

    #[test]
    fn test_threat_category() {
        assert!(ThreatCategory::Malware.is_malicious());
        assert!(ThreatCategory::C2.is_malicious());
        assert!(!ThreatCategory::TorExit.is_malicious());
        assert!(ThreatCategory::TorExit.is_suspicious());

        assert_eq!(ThreatCategory::Malware.to_string(), "Malware");
        assert_eq!(ThreatCategory::C2.to_string(), "C2");
    }

    #[test]
    fn test_threat_info() {
        let info = ThreatInfo {
            ip: "192.168.1.1".parse().unwrap(),
            score: 85,
            categories: vec![ThreatCategory::Botnet, ThreatCategory::C2],
            reports: vec![],
            sources: vec!["test".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        };

        assert!(info.is_malicious());
        assert!(info.is_suspicious());
        assert_eq!(info.primary_category(), Some(ThreatCategory::Botnet));
    }

    #[test]
    fn test_threat_feed_name() {
        let feed = ThreatFeed::AbuseIpDb {
            api_key: "test".to_string(),
        };
        assert_eq!(feed.name(), "AbuseIPDB");
        assert!(feed.supports_reporting());

        let feed2 = ThreatFeed::VirusTotal {
            api_key: "test".to_string(),
        };
        assert_eq!(feed2.name(), "VirusTotal");
        assert!(!feed2.supports_reporting());
    }

    #[tokio::test]
    async fn test_threat_intelligence_creation() {
        let ti = ThreatIntelligence::new();
        assert_eq!(ti.feeds.len(), 0);
    }

    #[tokio::test]
    async fn test_threat_intelligence_with_feeds() {
        let mut ti = ThreatIntelligence::new().with_min_score(70);

        ti.add_feed(ThreatFeed::LocalBlocklist { entries: vec![] });

        assert_eq!(ti.feeds.len(), 1);
    }

    #[tokio::test]
    async fn test_low_score_but_auto_block_category_is_blocked() {
        // An IP flagged as C2 with a sub-threshold score must still be blocked,
        // because C2 is an auto-block category. (Regression: only the score gate
        // was checked, so category-flagged-but-low-score IPs were admitted.)
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let info = ThreatInfo {
            ip,
            score: 30, // well below the default min_threat_score (80)
            categories: vec![ThreatCategory::C2],
            reports: vec![],
            sources: vec!["local".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        };
        let mut ti = ThreatIntelligence::new(); // default: blocks C2/Botnet/Malware/Scanner
        ti.add_feed(ThreatFeed::LocalBlocklist {
            entries: vec![(ip, info)],
        });

        assert!(
            ti.check_ip(ip).await.is_some(),
            "a C2-flagged IP must be blocked even with a low score"
        );

        // A clean IP not on any feed is not blocked.
        let clean: IpAddr = "203.0.113.8".parse().unwrap();
        assert!(ti.check_ip(clean).await.is_none());
    }

    #[tokio::test]
    async fn test_low_score_non_blocked_category_is_allowed() {
        // A low-score IP flagged only with a NON-auto-block category (e.g. a
        // hosting provider) should not be blocked on score alone.
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let info = ThreatInfo {
            ip,
            score: 10,
            categories: vec![ThreatCategory::Hosting],
            reports: vec![],
            sources: vec!["local".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        };
        let mut ti = ThreatIntelligence::new();
        ti.add_feed(ThreatFeed::LocalBlocklist {
            entries: vec![(ip, info)],
        });
        assert!(ti.check_ip(ip).await.is_none());
    }

    #[tokio::test]
    async fn test_local_blocklist() {
        let ip: IpAddr = "192.168.1.100".parse().unwrap();
        let threat_info = ThreatInfo {
            ip,
            score: 100,
            categories: vec![ThreatCategory::Malware],
            reports: vec![],
            sources: vec!["local".to_string()],
            fetched_at: OffsetDateTime::now_utc(),
        };

        let feed = ThreatFeed::LocalBlocklist {
            entries: vec![(ip, threat_info.clone())],
        };

        let result = feed.query(ip).await.unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().score, 100);
    }

    #[tokio::test]
    async fn unsupported_feeds_respect_the_configured_failure_policy() {
        let ip = "192.0.2.1".parse().unwrap();
        let feed = ThreatFeed::CustomCsv {
            url: "https://example.invalid/feed.csv".into(),
            refresh_interval: Duration::hours(1),
        };
        assert!(matches!(
            feed.query(ip).await,
            Err(ThreatFeedError::Unsupported)
        ));
        let mut manager = ThreatIntelligence::new();
        manager.add_feed(feed);
        assert!(manager.check_ip(ip).await.is_none());
        let closed = manager.with_fail_closed(true);
        let blocked = closed.check_ip(ip).await.unwrap();
        assert_eq!(blocked.sources, ["fail-closed"]);
    }

    #[tokio::test]
    async fn test_fail_closed_blocks_on_lookup_error() {
        let ip: IpAddr = "203.0.113.50".parse().unwrap();

        // Fail-open (default): an un-checkable IP (feed errored) is allowed.
        let open = ThreatIntelligence::new();
        assert!(
            open.aggregate(ip, vec![("feed".into(), Err(ThreatFeedError::Unavailable))])
                .is_none(),
            "fail-open must allow when a feed errors"
        );

        // Fail-closed: the same error blocks the IP.
        let closed = ThreatIntelligence::new().with_fail_closed(true);
        assert!(
            closed
                .aggregate(ip, vec![("feed".into(), Err(ThreatFeedError::Unavailable))])
                .is_some(),
            "fail-closed must block when a feed could not be consulted"
        );

        // Fail-closed with a clean verdict still allows.
        assert!(
            closed
                .aggregate(ip, vec![("feed".into(), Ok(None))])
                .is_none(),
            "a clean verdict is allowed even in fail-closed mode"
        );
    }

    #[tokio::test]
    async fn test_cache_functionality() {
        let ti = ThreatIntelligence::new();
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        // Initially no cache
        let cached = ti.get_cached(ip).await;
        assert!(cached.is_none());
    }

    #[tokio::test]
    async fn test_threat_stats() {
        let ti = ThreatIntelligence::new();
        let stats = ti.get_stats().await;

        assert_eq!(stats.ips_checked, 0);
        assert_eq!(stats.threats_detected, 0);
    }

    #[test]
    fn test_category_mapping() {
        // Test AbuseIPDB category mapping
        assert_eq!(
            abuseipdb_category_to_threat(3),
            Some(ThreatCategory::BruteForce)
        );
        assert_eq!(
            abuseipdb_category_to_threat(5),
            Some(ThreatCategory::Botnet)
        );
        assert_eq!(
            abuseipdb_category_to_threat(9),
            Some(ThreatCategory::Malware)
        );
        assert_eq!(abuseipdb_category_to_threat(999), None);

        // Test reverse mapping
        assert_eq!(threat_to_abuseipdb_category(ThreatCategory::BruteForce), 18);
        assert_eq!(threat_to_abuseipdb_category(ThreatCategory::Botnet), 5);
        assert_eq!(threat_to_abuseipdb_category(ThreatCategory::Malware), 9);
    }

    #[tokio::test]
    async fn test_cleanup_cache() {
        let ti = ThreatIntelligence::new();
        ti.cleanup_cache().await;
        // Should not panic
    }
}
