//! Geolocation-based IP Blocking
//!
//! Implements country-level and ASN-level filtering using MaxMind GeoIP2:
//! - Country code blocking
//! - ASN (Autonomous System Number) filtering
//! - Continent-level filtering
//! - Tor exit node detection

private_debug!(GeoBlocker, GeoLocation);

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

/// GeoIP-based blocker
pub struct GeoBlocker {
    /// Database reader.  `None` when no `.mmdb` file has been loaded —
    /// in that mode `lookup()` returns a `XX`/`Unknown` placeholder so
    /// the rest of the security pipeline still runs (the operator
    /// presumably has other guards in place).
    db: Arc<RwLock<Option<GeoIpDatabase>>>,
    deny_unknown_country: bool,
    /// Blocked country codes (ISO 3166-1 alpha-2)
    blocked_countries: Arc<RwLock<HashSet<String>>>,
    /// Allowed country codes (if not empty, only these are allowed)
    allowed_countries: Arc<RwLock<HashSet<String>>>,
    /// Blocked ASNs
    blocked_asns: Arc<RwLock<HashSet<u32>>>,
    /// Block Tor exit nodes
    block_tor: bool,
    /// Tor exit node list
    tor_exits: Arc<RwLock<HashSet<IpAddr>>>,
    /// Block VPN/proxy IPs
    block_vpns: bool,
    /// Block hosting providers
    block_hosting: bool,
}

impl GeoBlocker {
    /// Create a new GeoBlocker
    pub fn new() -> Self {
        Self {
            db: Arc::new(RwLock::new(None)),
            deny_unknown_country: false,
            blocked_countries: Arc::new(RwLock::new(HashSet::new())),
            allowed_countries: Arc::new(RwLock::new(HashSet::new())),
            blocked_asns: Arc::new(RwLock::new(HashSet::new())),
            block_tor: true,
            tor_exits: Arc::new(RwLock::new(HashSet::new())),
            block_vpns: false,
            block_hosting: false,
        }
    }

    /// Load a MaxMind GeoLite2 / GeoIP2 `.mmdb` database from disk.
    ///
    /// `path` must point at one of MaxMind's binary database files
    /// (`GeoLite2-Country.mmdb`, `GeoLite2-City.mmdb`, or
    /// `GeoLite2-ASN.mmdb`).  The reader auto-detects which schema is
    /// present and exposes the fields it can parse via [`GeoIpDatabase::lookup`].
    ///
    /// Returns `Err` if the file is missing or fails to parse so
    /// callers can choose between "no GeoIP" (skip the feature) and
    /// "abort startup" (security-required deployments).
    pub async fn load_database(&self, path: &str) -> crate::Result<()> {
        let reader = maxminddb::Reader::open_readfile(path)
            .map_err(|e| crate::RelayError::ConfigError(format!("GeoIP DB '{}': {}", path, e)))?;
        let mut db = self.db.write().await;
        *db = Some(GeoIpDatabase::with_reader(reader));
        Ok(())
    }

    /// Reject a peer if the configured database cannot provide a country code.
    pub fn require_country(mut self) -> Self {
        self.deny_unknown_country = true;
        self
    }

    pub(crate) fn country_code(code: &str) -> crate::Result<String> {
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(crate::RelayError::ConfigError(
                "Invalid country code".into(),
            ));
        }
        Ok(code.to_ascii_uppercase())
    }

    /// Block a country by code.
    pub async fn block_country(&self, country_code: &str) -> crate::Result<()> {
        let code = Self::country_code(country_code)?;
        self.blocked_countries.write().await.insert(code);
        Ok(())
    }

    /// Replace the allowed countries only after validating the entire list.
    pub async fn allow_only_countries(&self, country_codes: &[String]) -> crate::Result<()> {
        let countries = country_codes
            .iter()
            .map(|code| Self::country_code(code))
            .collect::<crate::Result<HashSet<_>>>()?;
        *self.allowed_countries.write().await = countries;
        Ok(())
    }

    /// Block an ASN
    pub async fn block_asn(&self, asn: u32) {
        let mut blocked = self.blocked_asns.write().await;
        blocked.insert(asn);
    }

    /// Enable Tor exit node blocking
    pub fn block_tor_exit_nodes(mut self) -> Self {
        self.block_tor = true;
        self
    }

    /// Enable VPN/proxy blocking
    pub fn block_vpns_and_proxies(mut self) -> Self {
        self.block_vpns = true;
        self
    }

    /// Enable hosting provider blocking
    pub fn block_hosting_providers(mut self) -> Self {
        self.block_hosting = true;
        self
    }

    /// Update Tor exit node list
    pub async fn update_tor_exit_nodes(&self, exits: Vec<IpAddr>) {
        let mut tor_exits = self.tor_exits.write().await;
        tor_exits.clear();
        tor_exits.extend(exits);
    }

    /// Check if an IP is allowed
    pub async fn check_ip(&self, ip: IpAddr) -> crate::Result<()> {
        // Check Tor exit nodes first
        if self.block_tor {
            let tor_exits = self.tor_exits.read().await;
            if tor_exits.contains(&ip) {
                return Err(crate::RelayError::IpBlocked("Tor exit node".to_string()));
            }
        }

        // Look up GeoIP data
        let location = self.lookup(ip).await?;
        if self.deny_unknown_country && location.country_code == "XX" {
            return Err(crate::RelayError::IpBlocked("Unknown country".into()));
        }

        // Check allowed countries list
        {
            let allowed = self.allowed_countries.read().await;
            if !allowed.is_empty() && !allowed.contains(&location.country_code) {
                return Err(crate::RelayError::IpBlocked(format!(
                    "Country {} not allowed",
                    location.country_code
                )));
            }
        }

        // Check blocked countries
        {
            let blocked = self.blocked_countries.read().await;
            if blocked.contains(&location.country_code) {
                return Err(crate::RelayError::IpBlocked(format!(
                    "Country {} blocked",
                    location.country_code
                )));
            }
        }

        // Check blocked ASNs
        {
            let blocked_asns = self.blocked_asns.read().await;
            if let Some(asn) = location.asn {
                if blocked_asns.contains(&asn) {
                    return Err(crate::RelayError::IpBlocked(format!("ASN {} blocked", asn)));
                }
            }
        }

        // Check VPN/proxy
        if self.block_vpns && location.is_vpn {
            return Err(crate::RelayError::IpBlocked(
                "VPN/proxy detected".to_string(),
            ));
        }

        // Check hosting provider
        if self.block_hosting && location.is_hosting {
            return Err(crate::RelayError::IpBlocked(
                "Hosting provider detected".to_string(),
            ));
        }

        Ok(())
    }

    /// Lookup geolocation for an IP
    pub async fn lookup(&self, ip: IpAddr) -> crate::Result<GeoLocation> {
        let db = self.db.read().await;

        if let Some(ref database) = *db {
            Ok(database.lookup(ip))
        } else {
            // Return unknown location if no database loaded
            Ok(GeoLocation {
                ip,
                country_code: "XX".to_string(),
                country_name: "Unknown".to_string(),
                continent_code: "XX".to_string(),
                city: None,
                region: None,
                latitude: 0.0,
                longitude: 0.0,
                asn: None,
                asn_organization: None,
                is_vpn: false,
                is_proxy: false,
                is_tor: false,
                is_hosting: false,
            })
        }
    }

    /// Get list of blocked countries
    pub async fn get_blocked_countries(&self) -> Vec<String> {
        let blocked = self.blocked_countries.read().await;
        blocked.iter().cloned().collect()
    }

    /// Get list of allowed countries (empty = all allowed)
    pub async fn get_allowed_countries(&self) -> Vec<String> {
        let allowed = self.allowed_countries.read().await;
        allowed.iter().cloned().collect()
    }
}

impl Default for GeoBlocker {
    fn default() -> Self {
        Self::new()
    }
}

/// GeoIP database — a thin wrapper around a [`maxminddb::Reader`] that
/// translates between MaxMind's schema and our `GeoLocation` struct.
///
/// One of three MaxMind database schemas is expected at runtime:
///   * `GeoLite2-Country` → fills country fields, leaves city/region blank
///   * `GeoLite2-City`    → fills country + city + lat/lon
///   * `GeoLite2-ASN`     → fills `asn` + `asn_organization`
///
/// Combining ASN data with country/city data requires loading two
/// databases; for now we only consult whichever one was passed to
/// [`GeoBlocker::load_database`].
pub struct GeoIpDatabase {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl std::fmt::Debug for GeoIpDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoIpDatabase")
            .field("metadata", self.reader.metadata())
            .finish()
    }
}

impl GeoIpDatabase {
    /// Wrap a previously-opened MaxMind reader.  Most callers go
    /// through [`GeoBlocker::load_database`] rather than building this
    /// directly.
    pub fn with_reader(reader: maxminddb::Reader<Vec<u8>>) -> Self {
        Self { reader }
    }

    /// Look up an IP in the bound MaxMind database.  Returns a
    /// `GeoLocation` filled in with whatever fields the underlying
    /// schema exposes; missing fields are left at their default
    /// (`"XX"` for country code, `None` for optional fields).
    pub fn lookup(&self, ip: IpAddr) -> GeoLocation {
        let mut loc = GeoLocation {
            ip,
            country_code: "XX".to_string(),
            country_name: "Unknown".to_string(),
            continent_code: "XX".to_string(),
            city: None,
            region: None,
            latitude: 0.0,
            longitude: 0.0,
            asn: None,
            asn_organization: None,
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_hosting: false,
        };

        let Ok(record) = self.reader.lookup(ip) else {
            return loc;
        };

        // Try the City schema first (richest data); fall back to Country, then
        // ASN.  `decode` returns `None` for an address that is not in the
        // database, and an error for a record that does not fit the schema.
        if let Ok(Some(city)) = record.decode::<maxminddb::geoip2::City>() {
            loc.set_country(city.country.iso_code, city.country.names.english);
            if let Some(code) = city.continent.code {
                loc.continent_code = code.to_string();
            }
            loc.city = city.city.names.english.map(str::to_string);
            loc.latitude = city.location.latitude.unwrap_or(loc.latitude);
            loc.longitude = city.location.longitude.unwrap_or(loc.longitude);
            loc.region = city
                .subdivisions
                .first()
                .and_then(|region| region.names.english)
                .map(str::to_string);
        } else if let Ok(Some(country)) = record.decode::<maxminddb::geoip2::Country>() {
            loc.set_country(country.country.iso_code, country.country.names.english);
        }

        // ASN database can be the same file or a separate one; only
        // overwrites if a lookup succeeds.
        if let Ok(Some(asn)) = record.decode::<maxminddb::geoip2::Asn>() {
            loc.asn = asn.autonomous_system_number;
            loc.asn_organization = asn.autonomous_system_organization.map(str::to_string);
        }

        loc
    }
}

/// Geolocation information for an IP
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct GeoLocation {
    /// Address used for this lookup.
    pub ip: IpAddr,
    /// Two-letter country code reported by the database.
    pub country_code: String,
    /// Country name reported by the database.
    pub country_name: String,
    /// Continent code associated with the address.
    pub continent_code: String,
    /// City name, if the database provides one.
    pub city: Option<String>,
    /// Region or subdivision, if available.
    pub region: Option<String>,
    /// Estimated latitude in degrees.
    pub latitude: f64,
    /// Estimated longitude in degrees.
    pub longitude: f64,
    /// Autonomous system number associated with the address.
    pub asn: Option<u32>,
    /// Organization associated with the autonomous system.
    pub asn_organization: Option<String>,
    /// Whether this address was classified as a VPN endpoint.
    pub is_vpn: bool,
    /// Whether this address was classified as a proxy.
    pub is_proxy: bool,
    /// Whether this address was classified as a Tor relay.
    pub is_tor: bool,
    /// Whether this address was classified as a hosting provider.
    pub is_hosting: bool,
}

impl GeoLocation {
    /// Fill in what a database says about the country; keep the rest.
    fn set_country(&mut self, code: Option<&str>, name: Option<&str>) {
        if let Some(code) = code {
            self.country_code = code.to_string();
        }
        if let Some(name) = name {
            self.country_name = name.to_string();
        }
    }

    /// Check if IP is from a sanctioned country (OFAC)
    pub fn is_sanctioned(&self) -> bool {
        const SANCTIONED: &[&str] = &["IR", "KP", "SY", "CU"];
        SANCTIONED.contains(&self.country_code.as_str())
    }

    /// Check if IP is from EU (GDPR applies)
    pub fn is_eu(&self) -> bool {
        const EU_COUNTRIES: &[&str] = &[
            "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
            "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "GB",
            "IS", "LI", "NO", "CH",
        ];
        EU_COUNTRIES.contains(&self.country_code.as_str())
    }

    /// Get risk level based on location
    pub fn risk_level(&self) -> GeoRiskLevel {
        if self.is_sanctioned() {
            GeoRiskLevel::Critical
        } else if self.is_tor || self.is_vpn {
            GeoRiskLevel::High
        } else if self.is_proxy || self.is_hosting {
            GeoRiskLevel::Medium
        } else {
            GeoRiskLevel::Low
        }
    }
}

/// Geolocation risk level
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GeoRiskLevel {
    /// No elevated location risk was identified.
    Low,
    /// A proxy or hosting provider was identified.
    Medium,
    /// A VPN or Tor endpoint was identified.
    High,
    /// The country matches the module's sanctions list.
    Critical,
}

impl GeoRiskLevel {
    /// Describe the classification for operator display.
    pub fn description(&self) -> &'static str {
        match self {
            GeoRiskLevel::Low => "Low risk location",
            GeoRiskLevel::Medium => "Medium risk location",
            GeoRiskLevel::High => "High risk location (anonymization detected)",
            GeoRiskLevel::Critical => "Critical risk location (sanctioned)",
        }
    }

    /// Whether the supplied policy rejects this risk level.
    pub fn should_block(&self, strictness: BlockStrictness) -> bool {
        matches!(
            (self, strictness),
            (GeoRiskLevel::Critical, _)
                | (
                    GeoRiskLevel::High,
                    BlockStrictness::High | BlockStrictness::Maximum
                )
                | (GeoRiskLevel::Medium, BlockStrictness::Maximum)
        )
    }
}

/// Blocking strictness level
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockStrictness {
    /// Reject critical risks.
    Low,
    /// Reject critical risks, with the same threshold as low strictness.
    Medium,
    /// Reject high and critical risks.
    High,
    /// Reject medium, high and critical risks.
    Maximum,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn country_policy_replacement_is_atomic_and_can_require_a_verdict() {
        let blocker = GeoBlocker::new().require_country();
        assert!(blocker
            .check_ip("192.0.2.1".parse().unwrap())
            .await
            .is_err());
        blocker.allow_only_countries(&["us".into()]).await.unwrap();
        for invalid in ["?", "12", "é", ""] {
            let rules = ["DE".into(), invalid.into()];
            assert!(blocker.allow_only_countries(&rules).await.is_err());
            assert_eq!(blocker.get_allowed_countries().await, ["US"]);
        }
    }

    #[tokio::test]
    async fn test_block_country() {
        let blocker = GeoBlocker::new();
        blocker.block_country("CN").await.unwrap();

        let blocked = blocker.get_blocked_countries().await;
        assert!(blocked.contains(&"CN".to_string()));
    }

    #[tokio::test]
    async fn test_load_database_missing_file_returns_config_error() {
        let blocker = GeoBlocker::new();
        let result = blocker
            .load_database("nonexistent_path_to_geolite.mmdb")
            .await;
        assert!(
            matches!(result, Err(crate::RelayError::ConfigError(_))),
            "missing GeoIP DB must yield ConfigError, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn test_lookup_without_database_returns_xx() {
        // Before any load_database call, lookups return the placeholder
        // "XX" country.  The rest of the security pipeline still runs.
        let blocker = GeoBlocker::new();
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let loc = blocker.lookup(ip).await.unwrap();
        assert_eq!(loc.country_code, "XX");
        assert_eq!(loc.country_name, "Unknown");
    }

    #[tokio::test]
    async fn test_check_ip_passes_when_no_database_loaded() {
        // No DB → no country info → no country block can fire.  The
        // check_ip pipeline must still return Ok so the legacy
        // "GeoBlocker added but no DB available" deployments don't
        // suddenly reject every connection.
        let blocker = GeoBlocker::new();
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(blocker.check_ip(ip).await.is_ok());
    }

    #[tokio::test]
    async fn test_lookup_reads_a_city_database() {
        let names = |name| mmdb::map(&[("names", mmdb::map(&[("en", mmdb::string(name))]))]);
        let location = mmdb::map(&[
            ("latitude", mmdb::double(52.5)),
            ("longitude", mmdb::double(13.25)),
        ]);
        let blocker = mmdb::load(mmdb::map(&[
            ("city", names("Berlin")),
            ("continent", mmdb::map(&[("code", mmdb::string("EU"))])),
            (
                "country",
                mmdb::map(&[
                    ("iso_code", mmdb::string("DE")),
                    ("names", mmdb::map(&[("en", mmdb::string("Germany"))])),
                ]),
            ),
            ("location", location),
            ("subdivisions", mmdb::array(&[names("Land Berlin")])),
        ]))
        .await;

        let loc = blocker.lookup("1.2.3.4".parse().unwrap()).await.unwrap();
        assert_eq!(loc.country_code, "DE");
        assert_eq!(loc.country_name, "Germany");
        assert_eq!(loc.continent_code, "EU");
        assert_eq!(loc.city.as_deref(), Some("Berlin"));
        assert_eq!(loc.region.as_deref(), Some("Land Berlin"));
        assert_eq!((loc.latitude, loc.longitude), (52.5, 13.25));
        assert_eq!(loc.asn, None);

        // An address outside the database.
        let loc = blocker.lookup("9.9.9.9".parse().unwrap()).await.unwrap();
        assert_eq!(loc.country_code, "XX");
        assert_eq!(loc.city, None);

        blocker.block_country("DE").await.unwrap();
        assert!(blocker.check_ip("1.2.3.4".parse().unwrap()).await.is_err());
        assert!(blocker.check_ip("9.9.9.9".parse().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn test_lookup_reads_an_asn_database() {
        let blocker = mmdb::load(mmdb::map(&[
            ("autonomous_system_number", mmdb::uint32(64500)),
            (
                "autonomous_system_organization",
                mmdb::string("Example Net"),
            ),
        ]))
        .await;

        let loc = blocker.lookup("1.2.3.4".parse().unwrap()).await.unwrap();
        assert_eq!(loc.asn, Some(64500));
        assert_eq!(loc.asn_organization.as_deref(), Some("Example Net"));
        assert_eq!(loc.country_code, "XX");
    }

    /// Writes a MaxMind database with one record, for 1.2.3.0/24.
    /// Format: <https://maxmind.github.io/MaxMind-DB/>
    mod mmdb {
        use super::GeoBlocker;

        const NODES: u32 = 24;

        pub async fn load(record: Vec<u8>) -> GeoBlocker {
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), database(record)).unwrap();
            let blocker = GeoBlocker::new();
            let path = file.path().to_str().unwrap();
            blocker.load_database(path).await.unwrap();
            blocker
        }

        fn database(record: Vec<u8>) -> Vec<u8> {
            // One node per bit of the prefix. The other branch leads nowhere.
            let prefix = u32::from_be_bytes([1, 2, 3, 0]);
            let mut out = Vec::new();
            for node in 0..NODES {
                let next = if node + 1 < NODES {
                    node + 1
                } else {
                    NODES + 16
                };
                let bit = prefix >> (31 - node) & 1;
                let branches = if bit == 0 {
                    [next, NODES]
                } else {
                    [NODES, next]
                };
                for branch in branches {
                    out.extend(&branch.to_be_bytes()[1..]);
                }
            }
            out.extend([0; 16]);
            out.extend(record);
            out.extend(b"\xab\xcd\xefMaxMind.com");
            out.extend(map(&[
                ("binary_format_major_version", uint16(2)),
                ("binary_format_minor_version", uint16(0)),
                ("build_epoch", uint64(1_700_000_000)),
                ("database_type", string("Test")),
                ("description", map(&[("en", string("Test"))])),
                ("ip_version", uint16(4)),
                ("languages", array(&[string("en")])),
                ("node_count", uint32(NODES)),
                ("record_size", uint16(24)),
            ]));
            out
        }

        fn field(kind: u8, size: usize, content: &[u8]) -> Vec<u8> {
            // Types above 7 have a byte of their own, and so do sizes from 29.
            let (short_kind, extra) = if kind > 7 {
                (0, vec![kind - 7])
            } else {
                (kind, vec![])
            };
            let (short_size, size_byte) = if size < 29 {
                (size as u8, vec![])
            } else {
                (29, vec![u8::try_from(size - 29).unwrap()])
            };
            [
                vec![short_kind << 5 | short_size],
                extra,
                size_byte,
                content.to_vec(),
            ]
            .concat()
        }

        pub fn string(value: &str) -> Vec<u8> {
            field(2, value.len(), value.as_bytes())
        }

        pub fn double(value: f64) -> Vec<u8> {
            field(3, 8, &value.to_be_bytes())
        }

        fn uint16(value: u16) -> Vec<u8> {
            field(5, 2, &value.to_be_bytes())
        }

        pub fn uint32(value: u32) -> Vec<u8> {
            field(6, 4, &value.to_be_bytes())
        }

        fn uint64(value: u64) -> Vec<u8> {
            field(9, 8, &value.to_be_bytes())
        }

        pub fn map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
            let content: Vec<u8> = entries
                .iter()
                .flat_map(|(key, value)| [string(key), value.clone()].concat())
                .collect();
            field(7, entries.len(), &content)
        }

        pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
            field(11, items.len(), &items.concat())
        }
    }

    #[test]
    fn test_geo_location_risk() {
        let mut loc = GeoLocation {
            ip: "1.2.3.4".parse().unwrap(),
            country_code: "US".to_string(),
            country_name: "United States".to_string(),
            continent_code: "NA".to_string(),
            city: None,
            region: None,
            latitude: 0.0,
            longitude: 0.0,
            asn: None,
            asn_organization: None,
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_hosting: false,
        };

        assert_eq!(loc.risk_level(), GeoRiskLevel::Low);

        loc.is_vpn = true;
        assert_eq!(loc.risk_level(), GeoRiskLevel::High);

        loc.country_code = "IR".to_string();
        assert_eq!(loc.risk_level(), GeoRiskLevel::Critical);
    }

    #[test]
    fn test_is_eu() {
        let eu_loc = GeoLocation {
            ip: "1.2.3.4".parse().unwrap(),
            country_code: "DE".to_string(),
            country_name: "Germany".to_string(),
            continent_code: "EU".to_string(),
            city: None,
            region: None,
            latitude: 0.0,
            longitude: 0.0,
            asn: None,
            asn_organization: None,
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_hosting: false,
        };

        assert!(eu_loc.is_eu());

        let us_loc = GeoLocation {
            country_code: "US".to_string(),
            ..eu_loc.clone()
        };

        assert!(!us_loc.is_eu());
    }
}
