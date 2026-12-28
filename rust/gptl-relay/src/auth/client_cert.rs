//! Client certificate authentication
private_debug!(ClientCertVerifier, ClientCertificate);

use std::collections::HashMap;

use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::RwLock;

/// Client certificate verifier
pub struct ClientCertVerifier {
    allowed_certs: Arc<RwLock<HashMap<String, AllowedCert>>>,
}

impl ClientCertVerifier {
    /// Create new verifier
    pub fn new() -> Self {
        Self {
            allowed_certs: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Verify certificate
    pub async fn verify_certificate(
        &self,
        certificate: &ClientCertificate,
    ) -> crate::Result<String> {
        let fingerprint = self.calculate_fingerprint(certificate);
        let certs = self.allowed_certs.read().await;

        let allowed = certs.get(&fingerprint).ok_or_else(|| {
            crate::RelayError::AuthenticationFailed("Certificate not authorized".to_string())
        })?;

        if allowed.revoked {
            return Err(crate::RelayError::AuthenticationFailed(
                "Certificate revoked".to_string(),
            ));
        }

        Ok(allowed.user_id.clone())
    }

    /// Allow certificate for user
    pub async fn allow_certificate(
        &self,
        user_id: &str,
        cert_fingerprint: &str,
    ) -> crate::Result<()> {
        let mut certs = self.allowed_certs.write().await;
        certs.insert(
            cert_fingerprint.to_string(),
            AllowedCert {
                user_id: user_id.to_string(),
                revoked: false,
            },
        );
        Ok(())
    }

    /// Calculate fingerprint
    fn calculate_fingerprint(&self, certificate: &ClientCertificate) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&certificate.raw_der);
        hex::encode(hasher.finalize())
    }
}

impl Default for ClientCertVerifier {
    fn default() -> Self {
        Self::new()
    }
}

/// Client certificate
#[derive(Clone)]
pub struct ClientCertificate {
    /// Original DER bytes used to calculate the certificate fingerprint.
    pub raw_der: Vec<u8>,
    /// Distinguished name of the certificate holder.
    pub subject: String,
    /// Distinguished name of the issuing authority.
    pub issuer: String,
    /// Serial number assigned by the issuer.
    pub serial_number: String,
    /// Beginning of the certificate's stated validity interval.
    pub not_before: OffsetDateTime,
    /// End of the certificate's stated validity interval.
    pub not_after: OffsetDateTime,
    /// Additional identities listed by the certificate.
    pub subject_alternative_names: Vec<String>,
    /// Encoded subject public key.
    pub public_key: Vec<u8>,
    /// Issuer's signature bytes.
    pub signature: Vec<u8>,
}

/// Allowed certificate
#[derive(Debug, Clone)]
struct AllowedCert {
    user_id: String,
    revoked: bool,
}
