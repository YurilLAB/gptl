//! CAPTCHA Challenge System
//!
//! Implements hCaptcha integration for bot protection:
//! - hCaptcha verification
//! - Challenge-response validation
//! - Configurable difficulty

use crate::provider_http;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;
use zeroize::Zeroizing;

private_debug!(
    CaptchaChallenge,
    CaptchaVerification,
    GeneratedCaptcha,
    CaptchaConfig
);

const MAX_CAPTCHA_RESPONSE: usize = 64 * 1024;

/// CAPTCHA challenge manager
pub struct CaptchaChallenge {
    /// hCaptcha secret key
    secret_key: Zeroizing<String>,
    /// hCaptcha site key
    site_key: String,
    /// Challenge timeout
    timeout: Duration,
    /// Active challenges
    challenges: RwLock<HashMap<String, ChallengeState>>,
    /// Verification endpoint
    verify_url: String,
}

impl CaptchaChallenge {
    /// Create a new CAPTCHA challenge manager
    pub fn new(secret_key: impl Into<String>, site_key: impl Into<String>) -> Self {
        Self {
            secret_key: Zeroizing::new(secret_key.into()),
            site_key: site_key.into(),
            timeout: Duration::from_secs(120),
            challenges: RwLock::new(HashMap::new()),
            verify_url: "https://api.hcaptcha.com/siteverify".to_string(),
        }
    }

    /// Set custom timeout
    pub fn with_timeout(mut self, seconds: i64) -> Self {
        self.timeout = Duration::from_secs(seconds.max(0) as u64);
        self
    }

    /// Select a trusted HTTPS verification endpoint. It will receive the
    /// secret, site key, response and any explicitly shared public IP.
    /// Redirects are rejected.
    pub fn with_verify_url(mut self, url: impl Into<String>) -> Self {
        self.verify_url = url.into();
        self
    }

    /// Get the site key (for client-side rendering)
    pub fn site_key(&self) -> &str {
        &self.site_key
    }

    /// Create a new challenge
    pub async fn create_challenge(&self) -> String {
        let challenge_id = uuid::Uuid::new_v4().to_string();

        let state = ChallengeState {
            created_at: Instant::now(),
            verified: false,
            verification: Arc::new(Mutex::new(())),
        };

        let mut challenges = self.challenges.write().await;
        challenges.insert(challenge_id.clone(), state);

        challenge_id
    }

    /// Verify a CAPTCHA response.
    ///
    /// Sends no client IP or local challenge ID. A challenge may be verified
    /// successfully once. Query [`Self::is_verified`] for its current status.
    pub async fn verify(
        &self,
        challenge_id: &str,
        response_token: &str,
    ) -> crate::Result<CaptchaVerification> {
        self.verify_with_ip(challenge_id, response_token, None)
            .await
    }

    /// Verify a CAPTCHA response with an optional `remoteip`.
    ///
    /// Supplying an address explicitly shares it with the provider for risk
    /// scoring. Non-public addresses are omitted. Prefer [`Self::verify`] when
    /// disclosure has not been authorized.
    pub async fn verify_with_ip(
        &self,
        challenge_id: &str,
        response_token: &str,
        remote_ip: Option<std::net::IpAddr>,
    ) -> crate::Result<CaptchaVerification> {
        // Only one verification may be in flight per challenge. The owned
        // guard drops on cancellation, and no table lock spans the request.
        let _verification = {
            let challenges = self.challenges.read().await;
            let state = challenges.get(challenge_id).ok_or_else(|| {
                crate::RelayError::AuthenticationFailed("Invalid challenge ID".into())
            })?;
            if state.verified || state.created_at.elapsed() >= self.timeout {
                return Ok(CaptchaVerification::stale());
            }
            let Ok(guard) = Arc::clone(&state.verification).try_lock_owned() else {
                return Ok(CaptchaVerification::stale());
            };
            guard
        };

        let result = self.verify_with_hcaptcha(response_token, remote_ip).await?;
        if result.success {
            let mut challenges = self.challenges.write().await;
            let Some(state) = challenges.get_mut(challenge_id) else {
                return Ok(CaptchaVerification::stale());
            };
            if state.created_at.elapsed() >= self.timeout {
                return Ok(CaptchaVerification::stale());
            }
            state.verified = true;
        }
        Ok(result)
    }

    /// Check if a challenge has been verified
    pub async fn is_verified(&self, challenge_id: &str) -> bool {
        let challenges = self.challenges.read().await;

        challenges
            .get(challenge_id)
            .is_some_and(|state| state.verified && state.created_at.elapsed() < self.timeout)
    }

    /// Invalidate a challenge
    pub async fn invalidate(&self, challenge_id: &str) {
        let mut challenges = self.challenges.write().await;
        challenges.remove(challenge_id);
    }

    /// Verify response with hCaptcha API.
    ///
    /// Per the upstream spec, the request is a POST with an
    /// x-www-form-urlencoded body containing `secret`, `sitekey`, `response`, and
    /// optionally `remoteip`.  The response is JSON conforming to
    /// [`CaptchaVerification`].  HTTP timeout 10s — production hCaptcha
    /// usually responds in well under a second.
    async fn verify_with_hcaptcha(
        &self,
        response_token: &str,
        remote_ip: Option<std::net::IpAddr>,
    ) -> crate::Result<CaptchaVerification> {
        if self.secret_key.trim().is_empty() || self.site_key.trim().is_empty() {
            return Err(crate::RelayError::ConfigError(
                "CAPTCHA keys are required".into(),
            ));
        }
        if response_token.trim().is_empty() {
            return Err(crate::RelayError::AuthenticationFailed(
                "Missing CAPTCHA response".into(),
            ));
        }

        let unavailable = || crate::RelayError::Internal("CAPTCHA provider unavailable".into());
        let builder = provider_http::client_builder();
        // These local fixtures have no TLS or real provider credentials.
        #[cfg(test)]
        let builder = if reqwest::Url::parse(&self.verify_url)
            .is_ok_and(|url| url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))
        {
            builder.https_only(false).no_proxy()
        } else {
            builder
        };
        let client = builder.build().map_err(|_| unavailable())?;
        let ip = remote_ip
            .filter(|ip| provider_http::may_disclose(*ip))
            .map(|ip| ip.to_canonical().to_string());
        let mut params = vec![
            ("secret", self.secret_key.as_str()),
            ("sitekey", self.site_key.as_str()),
            ("response", response_token),
        ];
        if let Some(ip) = ip.as_deref() {
            params.push(("remoteip", ip));
        }
        let response = client
            .post(&self.verify_url)
            .form(&params)
            .send()
            .await
            .map_err(|_| unavailable())?;
        if !response.status().is_success() {
            return Err(unavailable());
        }
        provider_http::read_json(response, MAX_CAPTCHA_RESPONSE)
            .await
            .ok_or_else(|| crate::RelayError::Internal("Invalid CAPTCHA provider response".into()))
    }

    /// Cleanup expired challenges
    pub async fn cleanup(&self) {
        let mut challenges = self.challenges.write().await;
        challenges.retain(|_, state| state.created_at.elapsed() < self.timeout);
    }

    /// Get challenge statistics
    pub async fn get_stats(&self) -> CaptchaStats {
        let challenges = self.challenges.read().await;

        let total = challenges.len() as u64;
        let verified = challenges.values().filter(|s| s.verified).count() as u64;
        let pending = total - verified;

        CaptchaStats {
            total_challenges: total,
            verified_challenges: verified,
            pending_challenges: pending,
        }
    }
}

/// Challenge state
struct ChallengeState {
    created_at: Instant,
    verified: bool,
    verification: Arc<Mutex<()>>,
}

/// CAPTCHA verification result
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct CaptchaVerification {
    /// Whether the provider accepted the submitted response.
    pub success: bool,
    /// Time the provider created the challenge, if supplied.
    #[serde(rename = "challenge_ts")]
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub challenge_ts: Option<OffsetDateTime>,
    /// Site on which the challenge was completed, if supplied.
    pub hostname: Option<String>,
    /// Provider error codes or local expiration diagnostics.
    #[serde(default, rename = "error-codes")]
    pub error_codes: Vec<String>,
}

impl CaptchaVerification {
    fn stale() -> Self {
        Self {
            success: false,
            challenge_ts: None,
            hostname: None,
            error_codes: vec!["timeout-or-duplicate".into()],
        }
    }
}

/// CAPTCHA statistics
#[derive(Debug, Clone, Default)]
pub struct CaptchaStats {
    /// Challenges currently held in memory.
    pub total_challenges: u64,
    /// Retained challenges marked as verified.
    pub verified_challenges: u64,
    /// Retained challenges awaiting verification.
    pub pending_challenges: u64,
}

/// CAPTCHA generator for fallback/text-based CAPTCHAs
#[derive(Debug)]
pub struct CaptchaGenerator {
    /// Character set for CAPTCHA
    charset: Vec<char>,
    /// Length of CAPTCHA
    length: usize,
    /// Case sensitivity
    case_sensitive: bool,
}

impl CaptchaGenerator {
    /// Create a new CAPTCHA generator
    pub fn new() -> Self {
        Self {
            charset: "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
                .chars()
                .collect(),
            length: 6,
            case_sensitive: false,
        }
    }

    /// Set CAPTCHA length
    pub fn with_length(mut self, length: usize) -> Self {
        self.length = length;
        self
    }

    /// Generate a new CAPTCHA
    pub fn generate(&self) -> GeneratedCaptcha {
        use rand::Rng;

        let mut rng = rand::thread_rng();
        let code: String = (0..self.length)
            .map(|_| self.charset[rng.gen_range(0..self.charset.len())])
            .collect();

        GeneratedCaptcha {
            id: uuid::Uuid::new_v4().to_string(),
            code,
            image_data: None, // Would be generated in production
            audio_data: None,
        }
    }

    /// Verify a CAPTCHA code
    pub fn verify(&self, expected: &str, provided: &str) -> bool {
        if self.case_sensitive {
            constant_time_eq(expected, provided)
        } else {
            constant_time_eq(&expected.to_lowercase(), &provided.to_lowercase())
        }
    }
}

impl Default for CaptchaGenerator {
    fn default() -> Self {
        Self::new()
    }
}

/// Generated CAPTCHA
#[derive(Clone)]
pub struct GeneratedCaptcha {
    /// Opaque identifier for this challenge.
    pub id: String,
    /// Expected answer. Keep this value on the server.
    pub code: String,
    /// Optional image representation for the client.
    pub image_data: Option<Vec<u8>>,
    /// Optional audio representation for the client.
    pub audio_data: Option<Vec<u8>>,
}

/// Constant-time string comparison
fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut result = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        result |= x ^ y;
    }

    result == 0
}

/// CAPTCHA configuration
#[derive(Clone)]
pub struct CaptchaConfig {
    /// Enable CAPTCHA
    pub enabled: bool,
    /// Provider (hcaptcha, recaptcha, custom)
    pub provider: CaptchaProvider,
    /// Site key
    pub site_key: String,
    /// Secret key
    pub secret_key: String,
    /// Show CAPTCHA after N failures
    pub show_after_failures: u32,
    /// Always show CAPTCHA
    pub always_show: bool,
}

impl Default for CaptchaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: CaptchaProvider::HCaptcha,
            site_key: String::new(),
            secret_key: String::new(),
            show_after_failures: 3,
            always_show: false,
        }
    }
}

/// CAPTCHA provider
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptchaProvider {
    /// hCaptcha verification service.
    HCaptcha,
    /// Google reCAPTCHA provider selection.
    ReCaptcha,
    /// Cloudflare Turnstile provider selection.
    Turnstile,
    /// Application-defined challenge provider.
    Custom,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn test_captcha_challenge_creation() {
        let captcha = CaptchaChallenge::new("secret", "site_key");
        let challenge_id = captcha.create_challenge().await;

        assert!(!challenge_id.is_empty());
        assert!(!captcha.is_verified(&challenge_id).await);
    }

    #[tokio::test]
    async fn test_captcha_verification() {
        let url = spawn_mock_hcaptcha(
            "secret=secret&sitekey=site_key&response=test_token",
            r#"{"success":true,"error-codes":[]}"#,
        )
        .await;
        let captcha = CaptchaChallenge::new("secret", "site_key").with_verify_url(url);
        let challenge_id = captcha.create_challenge().await;
        assert!(
            captcha
                .verify(&challenge_id, "test_token")
                .await
                .unwrap()
                .success
        );
        assert!(captcha.is_verified(&challenge_id).await);
        let duplicate = captcha
            .verify(&challenge_id, "different_token")
            .await
            .unwrap();
        assert!(!duplicate.success);
        assert_eq!(duplicate.error_codes, ["timeout-or-duplicate"]);
    }

    #[tokio::test]
    async fn captcha_diagnostics_do_not_reveal_secrets_or_responses() {
        let config = CaptchaConfig {
            secret_key: "sentinel_secret".into(),
            ..Default::default()
        };
        let url = spawn_mock_hcaptcha(
            "secret=sentinel_secret&sitekey=site_key&response=sentinel_response",
            r#"{"success":true,"hostname":"sentinel.invalid","error-codes":[]}"#,
        )
        .await;
        let captcha = CaptchaChallenge::new(&config.secret_key, "site_key").with_verify_url(url);
        let id = captcha.create_challenge().await;
        let result = captcha.verify(&id, "sentinel_response").await.unwrap();
        let mut generated = CaptchaGenerator::new().generate();
        generated.code = "sentinel-code".into();
        let full = format!("{config:?} {captcha:#?} {result:?} {generated:?}");
        assert!(!full.contains("sentinel"));
        assert!(!full.contains(&id));
    }

    // Consume the complete form, even when headers and body arrive separately.
    async fn receive_form(listener: &TcpListener) -> (TcpStream, String) {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("POST "));
        let mut length = None;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut form = vec![0u8; length.unwrap()];
        reader.read_exact(&mut form).await.unwrap();
        (reader.into_inner(), String::from_utf8(form).unwrap())
    }

    async fn reply(mut stream: TcpStream, json: &str) {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    }

    async fn spawn_mock_hcaptcha(expected: &'static str, json: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, body) = receive_form(&listener).await;
            assert_eq!(body, expected);
            reply(stream, json).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn non_public_addresses_and_challenge_ids_stay_local() {
        let url = spawn_mock_hcaptcha(
            "secret=secret&sitekey=site_key&response=test_token",
            r#"{"success":true}"#,
        )
        .await;
        let captcha = CaptchaChallenge::new("secret", "site_key").with_verify_url(url);
        let id = captcha.create_challenge().await;
        let ip = "::ffff:192.168.1.5".parse().unwrap();
        assert!(
            captcha
                .verify_with_ip(&id, "test_token", Some(ip))
                .await
                .unwrap()
                .success
        );
    }

    #[tokio::test]
    async fn completion_cannot_override_invalidation_or_timeout() {
        for expire in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let captcha = CaptchaChallenge::new("secret", "site_key")
                .with_verify_url(format!("http://{}", listener.local_addr().unwrap()));
            let id = captcha.create_challenge().await;
            let server = async {
                let (stream, _) = receive_form(&listener).await;
                assert!(!captcha.verify(&id, "other").await.unwrap().success);
                if expire {
                    captcha
                        .challenges
                        .write()
                        .await
                        .get_mut(&id)
                        .unwrap()
                        .created_at -= captcha.timeout;
                } else {
                    captcha.invalidate(&id).await;
                }
                reply(stream, r#"{"success":true}"#).await;
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(captcha.verify(&id, "test_token"), server)
            })
            .await
            .unwrap();
            assert!(!result.unwrap().success);
            assert!(!captcha.is_verified(&id).await);
        }
    }

    #[tokio::test]
    async fn cancelled_call_releases_challenge_and_provider_errors_omit_input() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/sentinel-endpoint",
            listener.local_addr().unwrap()
        );
        let captcha = CaptchaChallenge::new("sentinel-secret", "site_key").with_verify_url(url);
        let id = captcha.create_challenge().await;
        tokio::select! {
            _ = receive_form(&listener) => (),
            _ = captcha.verify(&id, "cancelled") => panic!("unexpected verification"),
        }
        let retry = captcha.verify(&id, "sentinel-response");
        let server = async {
            let (stream, _) = receive_form(&listener).await;
            reply(stream, r#"{"success":"sentinel-value"}"#).await;
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(retry, server)
        })
        .await
        .unwrap();
        let err = result.unwrap_err();
        assert!(!format!("{err} {err:?}").contains("sentinel"));
        assert!(!captcha.is_verified(&id).await);
    }

    #[tokio::test]
    async fn test_verify_with_hcaptcha_success_path() {
        let url = spawn_mock_hcaptcha(
            "secret=test_secret&sitekey=site_key&response=test_token",
            r#"{"success":true,"hostname":"example.com","error-codes":[]}"#,
        )
        .await;
        let captcha = CaptchaChallenge::new("test_secret", "site_key").with_verify_url(url);
        let challenge_id = captcha.create_challenge().await;

        let result = captcha
            .verify(&challenge_id, "test_token")
            .await
            .expect("HTTP verify must succeed");
        assert!(result.success, "mock returned success:true");
        assert_eq!(result.hostname.as_deref(), Some("example.com"));
        assert!(result.error_codes.is_empty());

        // Subsequent is_verified call now returns true.
        assert!(captcha.is_verified(&challenge_id).await);
    }

    #[tokio::test]
    async fn test_verify_with_hcaptcha_failure_path_returns_error_codes() {
        let url = spawn_mock_hcaptcha(
            "secret=secret&sitekey=site_key&response=bad_token",
            r#"{"success":false,"error-codes":["invalid-input-response","missing-input-secret"]}"#,
        )
        .await;
        let captcha = CaptchaChallenge::new("secret", "site_key").with_verify_url(url);
        let challenge_id = captcha.create_challenge().await;

        let result = captcha
            .verify(&challenge_id, "bad_token")
            .await
            .expect("HTTP must succeed; the API returned a structured failure");
        assert!(!result.success);
        assert_eq!(result.error_codes.len(), 2);
        assert!(result
            .error_codes
            .iter()
            .any(|c| c == "invalid-input-response"));
        assert!(!captcha.is_verified(&challenge_id).await);
    }

    #[tokio::test]
    async fn test_verify_with_ip_includes_remoteip_in_post_body() {
        let url = spawn_mock_hcaptcha(
            "secret=secret&sitekey=site_key&response=any_token&remoteip=1.1.1.1",
            r#"{"success":true,"error-codes":[]}"#,
        )
        .await;
        let captcha = CaptchaChallenge::new("secret", "site_key").with_verify_url(url);
        let challenge_id = captcha.create_challenge().await;
        let ip: std::net::IpAddr = "::ffff:1.1.1.1".parse().unwrap();

        let result = captcha
            .verify_with_ip(&challenge_id, "any_token", Some(ip))
            .await
            .expect("HTTP verify must succeed");
        assert!(result.success);
    }

    #[tokio::test(start_paused = true)]
    async fn test_captcha_timeout() {
        let captcha = CaptchaChallenge::new("secret", "site_key")
            .with_timeout(1)
            .with_verify_url("http://127.0.0.1:0");

        let challenge_id = captcha.create_challenge().await;

        // Wait for timeout
        tokio::time::advance(Duration::from_secs(1)).await;

        assert!(!captcha.is_verified(&challenge_id).await);
        assert!(
            !captcha
                .verify(&challenge_id, "unused")
                .await
                .unwrap()
                .success
        );
    }

    #[tokio::test]
    async fn test_captcha_invalidation() {
        let captcha = CaptchaChallenge::new("secret", "site_key");
        let challenge_id = captcha.create_challenge().await;

        captcha.invalidate(&challenge_id).await;

        assert!(!captcha.is_verified(&challenge_id).await);
    }

    #[tokio::test(start_paused = true)]
    async fn test_captcha_cleanup() {
        let captcha = CaptchaChallenge::new("secret", "site_key").with_timeout(1);

        // Create multiple challenges
        for _ in 0..5 {
            captcha.create_challenge().await;
        }

        // Wait for expiration
        tokio::time::advance(Duration::from_secs(1)).await;

        // Cleanup
        captcha.cleanup().await;

        let stats = captcha.get_stats().await;
        assert_eq!(stats.total_challenges, 0);
    }

    #[tokio::test]
    async fn test_captcha_stats() {
        let captcha = CaptchaChallenge::new("secret", "site_key");

        let stats = captcha.get_stats().await;
        assert_eq!(stats.total_challenges, 0);

        captcha.create_challenge().await;

        let stats = captcha.get_stats().await;
        assert_eq!(stats.total_challenges, 1);
    }

    #[test]
    fn test_captcha_generator() {
        let generator = CaptchaGenerator::new().with_length(6);
        let captcha = generator.generate();

        assert_eq!(captcha.code.len(), 6);
        assert!(!captcha.id.is_empty());

        // Verify correct code
        assert!(generator.verify(&captcha.code, &captcha.code));

        // Verify incorrect code
        assert!(!generator.verify(&captcha.code, "wrongcode"));
    }

    #[test]
    fn test_case_insensitive_verification() {
        let generator = CaptchaGenerator::new();

        assert!(generator.verify("ABC123", "abc123"));
        assert!(generator.verify("abc123", "ABC123"));
    }

    #[test]
    fn test_case_sensitive_verification() {
        let generator = CaptchaGenerator::new();
        // Default is case-insensitive, so this should pass
        assert!(generator.verify("ABC", "abc"));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("hello", "hello"));
        assert!(!constant_time_eq("hello", "world"));
        assert!(!constant_time_eq("hello", "hello!"));
    }

    #[test]
    fn test_captcha_config() {
        let config = CaptchaConfig::default();
        assert!(config.enabled);
        assert_eq!(config.show_after_failures, 3);
    }

    #[test]
    fn test_captcha_provider() {
        let provider = CaptchaProvider::HCaptcha;
        assert_eq!(provider, CaptchaProvider::HCaptcha);
    }
}
