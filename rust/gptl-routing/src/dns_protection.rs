//! DNS Protection Module
//!
//! Implements countermeasures against DNS leakage including DoH (DNS-over-HTTPS),
//! DoT (DNS-over-TLS), and DNS query proxying.

use super::{RoutingConfig, RoutingError};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// DNS guard for preventing DNS leaks
pub struct DnsGuard {
    config: Arc<RwLock<RoutingConfig>>,
    /// DoH resolver
    provider: Option<DnsProvider>,
    /// Cache
    cache: Arc<RwLock<DnsCache>>,
    /// Firewall rules
    firewall: Arc<RwLock<DnsFirewall>>,
    /// IPv6 policy
    #[allow(dead_code)]
    ipv6_policy: Arc<RwLock<Ipv6Policy>>,
}

const MAX_DNS_BYTES: usize = u16::MAX as usize;
const MAX_CACHED_NAMES: usize = 4096;
const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Explicitly select one public resolver. Both DoH and DoT connect directly
/// to this provider, which sees the client address and the names requested.
/// GPTL never retries a query with a different provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProvider {
    Cloudflare,
    Google,
    Quad9,
}

impl DnsProvider {
    // Use a numeric bootstrap address without consulting the system resolver.
    // TLS still validates the provider's DNS name.
    fn endpoint(self, port: u16) -> (&'static str, SocketAddr) {
        let (name, octets) = match self {
            Self::Cloudflare => ("cloudflare-dns.com", [1, 1, 1, 1]),
            Self::Google => ("dns.google", [8, 8, 8, 8]),
            Self::Quad9 => ("dns.quad9.net", [9, 9, 9, 9]),
        };
        (name, SocketAddr::new(Ipv4Addr::from(octets).into(), port))
    }
}

/// DNS cache
#[derive(Clone)]
struct DnsCache {
    entries: HashMap<String, CacheEntry>,
    /// Max TTL
    max_ttl: Duration,
}

/// Cache entry
#[derive(Clone)]
struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires_at: Instant,
}

/// DNS firewall
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct DnsFirewall {
    /// Blocked DNS servers
    blocked_servers: Vec<IpAddr>,
    /// Allowed DNS servers (VPN)
    allowed_servers: Vec<IpAddr>,
    /// Interception rules
    intercept_rules: Vec<InterceptRule>,
}

/// Intercept rule
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct InterceptRule {
    pattern: String,
    action: InterceptAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum InterceptAction {
    Block,
    Redirect,
    Log,
}

/// IPv6 policy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Ipv6Policy {
    Allow,
    Block,
    Prefer,
}

impl DnsGuard {
    /// Create new DNS guard
    pub fn new(config: Arc<RwLock<RoutingConfig>>) -> Self {
        let cache = Arc::new(RwLock::new(DnsCache {
            entries: HashMap::new(),
            max_ttl: Duration::from_secs(300),
        }));

        let firewall = Arc::new(RwLock::new(DnsFirewall {
            blocked_servers: Vec::new(),
            allowed_servers: Vec::new(),
            intercept_rules: Vec::new(),
        }));

        let ipv6_policy = Arc::new(RwLock::new(Ipv6Policy::Prefer));

        Self {
            config,
            provider: None,
            cache,
            firewall,
            ipv6_policy,
        }
    }

    /// Allow external DoH queries to one provider. No provider is selected
    /// by default. A change of provider discards cached names and answers.
    pub fn with_provider(mut self, provider: DnsProvider) -> Self {
        self.provider = Some(provider);
        self.cache = Arc::new(RwLock::new(DnsCache {
            entries: HashMap::new(),
            max_ttl: Duration::from_secs(300),
        }));
        self
    }

    /// Initialize DNS protection with shutdown signal
    pub async fn initialize(&self) -> Result<(), RoutingError> {
        self.initialize_with_shutdown(None).await
    }

    /// Initialize DNS protection with optional shutdown signal
    pub async fn initialize_with_shutdown(
        &self,
        mut shutdown_signal: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<(), RoutingError> {
        // Start cache cleanup task
        let cache = Arc::downgrade(&self.cache);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let Some(cache) = cache.upgrade() else { break; };
                        let mut cache_guard = cache.write().await;
                        let now = Instant::now();
                        cache_guard.entries.retain(|_, entry| entry.expires_at > now);
                    }
                    _ = async {
                        if let Some(ref mut rx) = shutdown_signal {
                            rx.changed().await.ok()
                        } else {
                            std::future::pending().await
                        }
                    } => {
                        break;
                    }
                }
            }
        });

        Ok(())
    }

    /// Resolve a public hostname using only the selected DoH provider.
    /// An unconfigured cache miss fails without a system DNS fallback.
    pub async fn resolve_secure(&self, query: &str) -> Result<Vec<u8>, RoutingError> {
        let name = canonical_query(query)?;
        self.authorize_query(&name).await?;
        {
            let mut cache = self.cache.write().await;
            if let Some(entry) = cache.entries.get(&name) {
                if entry.expires_at > Instant::now() {
                    return Ok(serialize_response(&entry.addresses));
                }
                cache.entries.remove(&name);
            }
        }

        let provider = self.provider.ok_or(RoutingError::DnsProviderRequired)?;
        let answer = resolve_doh(provider, &name).await?;
        // Do not retain or return the result if policy changed during I/O.
        self.authorize_query(&name).await?;
        let result = serialize_response(&answer.addresses);
        self.cache.write().await.store(name, answer);
        Ok(result)
    }

    async fn authorize_query(&self, name: &str) -> Result<(), RoutingError> {
        if !self.config.read().await.dns_protection {
            return Err(RoutingError::DnsProtectionDisabled);
        }
        let action = self.firewall.read().await.check_query(name);
        match action {
            Some(InterceptAction::Block | InterceptAction::Redirect) => Err(
                RoutingError::ResourceAllocationFailed("DNS query blocked".into()),
            ),
            _ => Ok(()),
        }
    }

    /// This library does not install operating-system firewall rules.
    pub async fn configure_leak_prevention(&self) -> Result<(), RoutingError> {
        Err(RoutingError::ResourceAllocationFailed(
            "System DNS interception is unsupported".into(),
        ))
    }

    /// No platform probe is implemented. `None` does not establish privacy.
    pub async fn test_for_leak(&self) -> Option<DnsLeakResult> {
        None
    }

    /// Update IPv6 policy
    #[allow(dead_code)]
    pub(crate) async fn set_ipv6_policy(&self, policy: Ipv6Policy) {
        let mut ipv6 = self.ipv6_policy.write().await;
        *ipv6 = policy;
    }
}

impl DnsCache {
    fn store(&mut self, name: String, answer: DnsAnswer) {
        let ttl = answer.ttl.min(self.max_ttl);
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        if self.entries.len() >= MAX_CACHED_NAMES {
            self.entries.retain(|_, entry| entry.expires_at > now);
        }
        if self.entries.len() < MAX_CACHED_NAMES {
            self.entries.insert(
                name,
                CacheEntry {
                    addresses: answer.addresses,
                    expires_at: now + ttl,
                },
            );
        }
    }
}

fn canonical_query(name: &str) -> Result<String, RoutingError> {
    gptl_transport::public_dns_name(name)
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| RoutingError::ResourceAllocationFailed("DNS name not permitted".into()))
}

fn doh_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .timeout(RESOLUTION_TIMEOUT)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
}

async fn resolve_doh(provider: DnsProvider, name: &str) -> Result<DnsAnswer, RoutingError> {
    let (host, address) = provider.endpoint(443);
    let client = doh_client()
        .resolve(host, address)
        .build()
        .map_err(|_| RoutingError::ResourceAllocationFailed("DoH client unavailable".into()))?;
    let request = client.post(format!("https://{host}/dns-query"));
    send_doh(request, build_dns_query(name)?).await
}

async fn send_doh(
    request: reqwest::RequestBuilder,
    query: Vec<u8>,
) -> Result<DnsAnswer, RoutingError> {
    let unavailable = || RoutingError::ResourceAllocationFailed("DoH resolution failed".into());
    let mut response = request
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query.clone())
        .send()
        .await
        .map_err(|_| unavailable())?;
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next());
    if !response.status().is_success()
        || !content_type.is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"))
        || response
            .content_length()
            .is_some_and(|len| len > MAX_DNS_BYTES as u64)
    {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if chunk.len() > MAX_DNS_BYTES - bytes.len() {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    parse_dns_response(&bytes, &query)
}

impl DnsFirewall {
    /// Check query against rules
    fn check_query(&self, query: &str) -> Option<InterceptAction> {
        for rule in &self.intercept_rules {
            if query.contains(&rule.pattern.to_ascii_lowercase()) {
                return Some(rule.action);
            }
        }

        None
    }

    /// Block ISP DNS servers
    #[allow(dead_code)]
    pub fn block_isp_dns(&mut self, isp_servers: Vec<IpAddr>) {
        self.blocked_servers.extend(isp_servers);
    }

    /// Allow only VPN DNS
    #[allow(dead_code)]
    pub fn allow_only_vpn(&mut self, vpn_servers: Vec<IpAddr>) {
        self.allowed_servers = vpn_servers;
    }
}

/// Serialize DNS response
fn serialize_response(addresses: &[IpAddr]) -> Vec<u8> {
    // Simple serialization for caching
    let mut result = Vec::new();
    for addr in addresses {
        match addr {
            IpAddr::V4(v4) => result.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => result.extend_from_slice(&v6.octets()),
        }
    }
    result
}

/// Build DNS query in wire format (RFC 1035)
fn build_dns_query(domain: &str) -> Result<Vec<u8>, RoutingError> {
    let domain = canonical_query(domain)?;
    let mut query = Vec::new();

    // Transaction ID (random)
    let txid: u16 = rand::random();
    query.extend_from_slice(&txid.to_be_bytes());

    // Flags: standard query, recursion desired
    query.extend_from_slice(&[0x01, 0x00]);

    // Question count: 1
    query.extend_from_slice(&[0x00, 0x01]);

    // Answer, Authority, Additional counts: 0
    query.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    // QNAME: domain name in DNS format
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // Root label

    // QTYPE: A record (1)
    query.extend_from_slice(&[0x00, 0x01]);

    // QCLASS: IN (1)
    query.extend_from_slice(&[0x00, 0x01]);

    Ok(query)
}

struct DnsAnswer {
    addresses: Vec<IpAddr>,
    ttl: Duration,
}

// Return a normalized wire name and consume exactly its encoded length.
// Compression pointers must refer to a prior name. Bound both the expanded
// name and pointer traversal independently of the reply size.
fn read_name(data: &[u8], cursor: &mut usize) -> Option<Vec<u8>> {
    let mut pos = *cursor;
    let mut before = pos;
    let mut resume = None;
    let mut name = Vec::new();
    for _ in 0..=255 {
        let length = *data.get(pos)? as usize;
        pos += 1;
        if length & 0xc0 == 0xc0 {
            let next = (length & 0x3f) << 8 | *data.get(pos)? as usize;
            if next < 12 || next >= before {
                return None;
            }
            resume.get_or_insert(pos + 1);
            before = next;
            pos = next;
            continue;
        }
        if length > 63 || name.len() + length + 1 > 255 {
            return None;
        }
        name.push(length as u8);
        if length == 0 {
            *cursor = resume.unwrap_or(pos);
            return Some(name);
        }
        name.extend(
            data.get(pos..pos + length)?
                .iter()
                .map(u8::to_ascii_lowercase),
        );
        pos += length;
    }
    None
}

/// Match this single-question IN/A request. Ignore unrelated owners, glue
/// and authority records. A response may follow an in-order CNAME chain.
fn parse_dns_response(data: &[u8], query: &[u8]) -> Result<DnsAnswer, RoutingError> {
    let invalid = || RoutingError::ResourceAllocationFailed("Invalid DNS answer".into());
    if query.len() < 17 || data.len() < query.len() || data.len() > MAX_DNS_BYTES
        || data[..2] != query[..2]
        || data[2] & 0xfa != 0x80 // standard response, not truncated
        || data[3] & 0x0f != 0 // no resolver error
        || data[4..6] != [0, 1]
        || !data[12..query.len()].eq_ignore_ascii_case(&query[12..])
    {
        return Err(invalid());
    }

    let mut wanted = query[12..query.len() - 4].to_ascii_lowercase();
    let mut offset = query.len();
    let mut addresses = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..u16::from_be_bytes([data[6], data[7]]) {
        let owner = read_name(data, &mut offset).ok_or_else(invalid)?;
        let fields = data.get(offset..offset + 10).ok_or_else(invalid)?;
        offset += 10;
        let record_type = u16::from_be_bytes([fields[0], fields[1]]);
        let ttl = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
        let length = u16::from_be_bytes([fields[8], fields[9]]) as usize;
        let end = offset + length;
        let value = data.get(offset..end).ok_or_else(invalid)?;
        if fields[2..4] == [0, 1] && owner == wanted {
            match record_type {
                1 => {
                    let octets: [u8; 4] = value.try_into().map_err(|_| invalid())?;
                    addresses.push(IpAddr::V4(Ipv4Addr::from(octets)));
                    min_ttl = min_ttl.min(ttl);
                }
                5 if addresses.is_empty() => {
                    wanted = read_name(data, &mut offset).ok_or_else(invalid)?;
                    if offset != end {
                        return Err(invalid());
                    }
                    min_ttl = min_ttl.min(ttl);
                }
                _ => {}
            }
        }
        offset = end;
    }
    if addresses.is_empty() {
        return Err(RoutingError::ResourceAllocationFailed(
            "No matching DNS addresses".into(),
        ));
    }
    Ok(DnsAnswer {
        addresses,
        ttl: Duration::from_secs(min_ttl.into()),
    })
}

private_debug!(DnsLeakResult);

/// DNS leak test result
#[derive(Clone)]
pub struct DnsLeakResult {
    pub resolver_ip: IpAddr,
    pub resolver_isp: String,
    pub is_leaking: bool,
}

/// System DNS configuration manager
pub struct SystemDnsManager {
    original_servers: Vec<IpAddr>,
    vpn_servers: Vec<IpAddr>,
}

impl SystemDnsManager {
    /// Create new DNS manager
    pub fn new(vpn_servers: Vec<IpAddr>) -> Self {
        Self {
            original_servers: Vec::new(),
            vpn_servers,
        }
    }

    /// Apply VPN DNS configuration
    pub fn apply_vpn_dns(&mut self) -> Result<(), DnsConfigError> {
        // Store original servers
        self.original_servers = self.get_system_dns()?;

        // Set VPN DNS
        self.set_system_dns(&self.vpn_servers)?;

        Ok(())
    }

    /// Restore original DNS
    pub fn restore_original_dns(&self) -> Result<(), DnsConfigError> {
        self.set_system_dns(&self.original_servers)?;
        Ok(())
    }

    /// Get system DNS servers
    fn get_system_dns(&self) -> Result<Vec<IpAddr>, DnsConfigError> {
        Err(DnsConfigError::Unsupported)
    }

    /// Set system DNS servers
    fn set_system_dns(&self, _servers: &[IpAddr]) -> Result<(), DnsConfigError> {
        Err(DnsConfigError::Unsupported)
    }
}

/// DNS configuration error
#[derive(Debug, thiserror::Error)]
pub enum DnsConfigError {
    #[error("Changing system DNS is unsupported")]
    Unsupported,
    #[error("Failed to read system DNS: {0}")]
    ReadError(String),
    #[error("Failed to set system DNS: {0}")]
    WriteError(String),
    #[error("Permission denied")]
    PermissionDenied,
}

/// DNS-over-TLS resolver. Select a single provider before resolving.
#[derive(Default)]
pub struct DoTResolver {
    provider: Option<DnsProvider>,
}

impl DoTResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_provider(mut self, provider: DnsProvider) -> Self {
        self.provider = Some(provider);
        self
    }

    /// Resolve via DNS-over-TLS (RFC 7858) with one deadline for the
    /// connection, TLS handshake, request and response.
    pub async fn resolve(&self, query: &str) -> Result<Vec<IpAddr>, DnsError> {
        let provider = self.provider.ok_or_else(|| {
            DnsError::ResolutionFailed(
                "Select a DNS provider before making external queries".into(),
            )
        })?;
        let question =
            build_dns_query(query).map_err(|e| DnsError::ResolutionFailed(e.to_string()))?;
        tokio::time::timeout(RESOLUTION_TIMEOUT, Self::exchange(provider, question))
            .await
            .map_err(|_| DnsError::Timeout)?
    }

    async fn exchange(provider: DnsProvider, question: Vec<u8>) -> Result<Vec<IpAddr>, DnsError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (hostname, addr) = provider.endpoint(853);
        let server_name = rustls::pki_types::ServerName::try_from(hostname)
            .map_err(|_| DnsError::TlsError("Invalid resolver name".into()))?;
        let crypto = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .map_err(|_| DnsError::TlsError("TLS configuration failed".into()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"dot".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let failed = |_| DnsError::ResolutionFailed("DoT exchange failed".into());
        let stream = tokio::net::TcpStream::connect(addr).await.map_err(failed)?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|_| DnsError::TlsError("Resolver TLS handshake failed".into()))?;
        tls.write_u16(question.len() as u16).await.map_err(failed)?;
        tls.write_all(&question).await.map_err(failed)?;
        tls.flush().await.map_err(failed)?;
        let mut response = vec![0; tls.read_u16().await.map_err(failed)? as usize];
        tls.read_exact(&mut response).await.map_err(failed)?;
        parse_dns_response(&response, &question)
            .map(|answer| answer.addresses)
            .map_err(|_| DnsError::ResolutionFailed("Invalid DoT answer".into()))
    }
}

/// DNS error
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("Resolution failed: {0}")]
    ResolutionFailed(String),
    #[error("TLS error: {0}")]
    TlsError(String),
    #[error("Timeout")]
    Timeout,
}

/// Transparent DNS proxy detector
pub struct TransparentProxyDetector {
    /// Known proxy indicators
    #[allow(dead_code)]
    indicators: Vec<String>,
}

impl Default for TransparentProxyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl TransparentProxyDetector {
    /// Create new detector
    pub fn new() -> Self {
        Self {
            indicators: vec![
                "dns.msftncsi.com".to_string(),
                "resolver1.opendns.com".to_string(),
            ],
        }
    }

    /// Detect transparent proxy
    pub async fn detect(&self) -> Option<String> {
        // Make DNS request to unique domain
        // Check if response indicates proxy
        None
    }
}

#[cfg(test)]
mod privacy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_parse_dns_response_never_panics() {
        // parse_dns_response runs on bytes from a (potentially hostile) DoH
        // server, including DNS name-compression pointers. It must never panic
        // (out-of-bounds slice / index / infinite loop) — only Ok/Err.
        let mut state: u64 = 0x1357_9BDF_2468_ACE0;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let iters: usize = std::env::var("GPTL_FUZZ_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60_000);
        let query = build_dns_query("example.com").unwrap();
        let mut template = query.clone();
        template[2..4].copy_from_slice(&[0x81, 0x80]);
        template[7] = 1;
        for _ in 0..iters {
            let len = (next() % 600) as usize;
            let buf: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let _ = parse_dns_response(&buf, &query);
            template.truncate(query.len());
            template.extend_from_slice(&buf);
            let _ = parse_dns_response(&template, &query);
        }
        // A few structured-but-malformed cases: header claims answers but body
        // is truncated, and a self-referential compression pointer.
        assert!(parse_dns_response(&template[..query.len()], &query).is_err());
        template.truncate(query.len());
        template.extend_from_slice(&[0xc0, query.len() as u8]);
        assert!(parse_dns_response(&template, &query).is_err());
    }

    #[test]
    fn test_dns_cache() {
        let mut cache = DnsCache {
            entries: HashMap::new(),
            max_ttl: Duration::from_secs(300),
        };
        let now = Instant::now();
        let addresses = vec!["192.0.2.1".parse().unwrap()];
        cache.entries.insert(
            "example.test".into(),
            CacheEntry {
                addresses: addresses.clone(),
                expires_at: now + cache.max_ttl,
            },
        );
        let stored = &cache.entries["example.test"];
        assert_eq!(stored.addresses, addresses);
        assert_eq!(stored.expires_at - now, cache.max_ttl);
    }

    #[tokio::test]
    async fn test_dns_guard() {
        let config = Arc::new(RwLock::new(RoutingConfig::default()));
        let guard = DnsGuard::new(config);

        // Test initialization
        assert!(guard.initialize().await.is_ok());
    }

    #[test]
    fn test_dns_query_building() {
        let query = build_dns_query("example.com").unwrap();

        // Verify header
        assert!(query.len() > 12);

        // Verify flags (standard query, recursion desired)
        assert_eq!(query[2], 0x01);
        assert_eq!(query[3], 0x00);
    }

    #[test]
    fn test_dns_response_parsing() {
        // Build a minimal valid DNS response
        let response = vec![
            0x00, 0x01, // Transaction ID
            0x81, 0x80, // Flags: response, recursion available
            0x00, 0x01, // Questions: 1
            0x00, 0x01, // Answers: 1
            0x00, 0x00, // Authority: 0
            0x00, 0x00, // Additional: 0
            // Question section
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
            0x00, // Null terminator
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            // Answer section
            0xC0, 0x0C, // Name pointer to question
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL: 60 seconds
            0x00, 0x04, // RDLENGTH: 4
            0x5D, 0xB8, 0xD8, 0x22, // IP: 93.184.216.34
        ];

        let mut query = build_dns_query("example.com").unwrap();
        query[0..2].copy_from_slice(&response[0..2]);
        let answer = parse_dns_response(&response, &query).unwrap();
        assert_eq!(answer.ttl, Duration::from_secs(60));
        let addresses = answer.addresses;
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].to_string(), "93.184.216.34");
    }

    #[tokio::test]
    async fn test_dot_resolver() {
        let resolver = DoTResolver::new();

        assert!(resolver.provider.is_none());
        assert!(resolver.resolve("example.com").await.is_err());
        let resolver = resolver.with_provider(DnsProvider::Quad9);
        assert_eq!(resolver.provider, Some(DnsProvider::Quad9));
        assert!(resolver.resolve("phone.local").await.is_err());
    }

    #[test]
    fn test_dns_firewall() {
        let mut firewall = DnsFirewall {
            blocked_servers: Vec::new(),
            allowed_servers: Vec::new(),
            intercept_rules: Vec::new(),
        };

        // Test blocking ISP DNS
        firewall.block_isp_dns(vec!["8.8.8.8".parse().unwrap()]);
        assert_eq!(firewall.blocked_servers.len(), 1);

        // Test VPN-only mode
        firewall.allow_only_vpn(vec!["10.0.0.1".parse().unwrap()]);
        assert_eq!(firewall.allowed_servers.len(), 1);
    }

    #[test]
    fn test_system_dns_manager() {
        let manager = SystemDnsManager::new(vec!["10.0.0.1".parse().unwrap()]);
        assert_eq!(manager.vpn_servers.len(), 1);
    }

    #[tokio::test]
    async fn unsupported_system_controls_never_report_success() {
        let mut manager = SystemDnsManager::new(vec!["10.0.0.1".parse().unwrap()]);
        assert!(manager.apply_vpn_dns().is_err());
        assert!(manager.restore_original_dns().is_err());
        let guard = DnsGuard::new(Arc::new(RwLock::new(RoutingConfig::default())));
        assert!(guard.configure_leak_prevention().await.is_err());
    }

    #[tokio::test]
    async fn disabled_or_blocked_queries_cannot_use_prior_cache_entries() {
        let config = Arc::new(RwLock::new(RoutingConfig::default()));
        let guard = DnsGuard::new(config.clone());
        let name = "mail.example.com";
        guard.cache.write().await.entries.insert(
            name.into(),
            CacheEntry {
                addresses: vec!["192.0.2.9".parse().unwrap()],
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        config.write().await.dns_protection = false;
        assert!(matches!(
            guard.resolve_secure(name).await,
            Err(RoutingError::DnsProtectionDisabled)
        ));
        config.write().await.dns_protection = true;
        guard
            .firewall
            .write()
            .await
            .intercept_rules
            .push(InterceptRule {
                pattern: "MAIL.example.com".into(),
                action: InterceptAction::Block,
            });
        assert!(guard.resolve_secure(name).await.is_err());
        assert!(guard.resolve_secure("Mail.Example.COM.").await.is_err());
    }

    #[test]
    fn private_or_malformed_names_do_not_become_external_queries() {
        for name in [
            "desk",
            "phone.local.",
            "host.internal",
            "server.home.arpa",
            "test.onion",
            "host.I2P.",
            "127.0.0.1",
            "private..org",
            "https://private.com",
            "email@example.com",
            "host.example.com:80",
            "host.example.com/path",
        ] {
            let err = build_dns_query(name).unwrap_err();
            assert!(!err.to_string().contains(name));
        }
        // Exactly one DNS root, regardless of the caller's trailing dot.
        assert_eq!(
            build_dns_query("EXAMPLE.com.").unwrap()[12..],
            build_dns_query("example.com").unwrap()[12..]
        );
    }

    #[tokio::test]
    async fn test_plain_dns_query_blocked_by_firewall_rule() {
        let config = Arc::new(RwLock::new(RoutingConfig::default()));
        let guard = DnsGuard::new(config);

        // Add a block rule for ISP resolver (8.8.8.8-style direct queries)
        {
            let mut firewall = guard.firewall.write().await;
            firewall.intercept_rules.push(InterceptRule {
                pattern: "blocked-domain".to_string(),
                action: InterceptAction::Block,
            });
        }

        // resolve_secure checks the firewall before making network calls
        let result = guard.resolve_secure("blocked-domain.example.com").await;
        assert!(
            result.is_err(),
            "query matching a block rule must be rejected before reaching the network"
        );
    }

    #[test]
    fn test_dns_query_building_valid_structure() {
        let query = build_dns_query("www.example.org").unwrap();

        // Minimum valid length: 12 header + at least one label + terminator + QTYPE + QCLASS
        assert!(query.len() > 12 + 5, "DNS query too short");

        // Transaction ID (2 bytes): random, just verify non-zero length
        // Flags byte 2 = 0x01 (recursion desired)
        assert_eq!(query[2], 0x01, "recursion desired flag must be set");
        // Question count = 1
        assert_eq!(query[4], 0x00);
        assert_eq!(query[5], 0x01);
    }

    #[test]
    fn test_dns_query_building_very_long_label_rejected() {
        // Labels > 63 characters are invalid per RFC 1035
        let long_label = "a".repeat(64);
        let domain = format!("{}.com", long_label);
        let result = build_dns_query(&domain);
        assert!(
            result.is_err(),
            "label longer than 63 characters must be rejected"
        );
    }

    #[test]
    fn test_dns_response_parsing_malformed_too_short() {
        // Fewer than 12 bytes → invalid header
        let malformed = vec![0x00, 0x01, 0x81, 0x80, 0x00, 0x01];
        let result = parse_dns_response(&malformed, &build_dns_query("example.com").unwrap());
        assert!(
            result.is_err(),
            "DNS response shorter than 12 bytes must be rejected"
        );
    }

    #[test]
    fn test_dns_response_parsing_no_answers_returns_error() {
        // Valid header with 0 answers → parse_dns_response must return Err
        let response = vec![
            0x00, 0x01, // Transaction ID
            0x81, 0x80, // Flags: response
            0x00, 0x01, // Questions: 1
            0x00, 0x00, // Answers: 0
            0x00, 0x00, // Authority: 0
            0x00, 0x00, // Additional: 0
            // Question (minimal)
            0x00, // empty QNAME
            0x00, 0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
        ];

        let result = parse_dns_response(&response, &build_dns_query("example.com").unwrap());
        assert!(
            result.is_err(),
            "DNS response with no answer records must return Err"
        );
    }

    #[tokio::test]
    async fn test_dns_cache_prevents_duplicate_network_calls() {
        let config = Arc::new(RwLock::new(RoutingConfig::default()));
        let guard = DnsGuard::new(config);

        // Manually seed the cache with a known entry
        {
            let mut cache = guard.cache.write().await;
            cache.entries.insert(
                "cached.example.com".to_string(),
                CacheEntry {
                    addresses: vec!["93.184.216.34".parse().unwrap()],
                    expires_at: Instant::now() + Duration::from_secs(300),
                },
            );
        }

        // resolve_secure should return cached data without hitting the network
        let result = guard.resolve_secure("cached.example.com").await;
        assert!(
            result.is_ok(),
            "valid cached entry must return Ok without a network request"
        );
        let data = result.unwrap();
        // Serialized IPv4: 4 bytes for 93.184.216.34
        assert_eq!(data.len(), 4, "cached IPv4 must serialize to 4 bytes");
    }

    #[test]
    fn test_dns_firewall_block_isp_servers_accumulates() {
        let mut firewall = DnsFirewall {
            blocked_servers: Vec::new(),
            allowed_servers: Vec::new(),
            intercept_rules: Vec::new(),
        };

        let servers = vec![
            "8.8.8.8".parse().unwrap(),
            "8.8.4.4".parse().unwrap(),
            "1.1.1.1".parse().unwrap(),
        ];
        firewall.block_isp_dns(servers);
        assert_eq!(
            firewall.blocked_servers.len(),
            3,
            "all provided ISP servers must be added to blocked list"
        );
    }
}
