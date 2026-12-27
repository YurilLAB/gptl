//! Key Exchange implementations
//!
//! Provides X25519 and an experimental hybrid X25519 + ML-KEM-768 exchange.
//! The hybrid API uses the ML-KEM implementation from `aws-lc-rs`.
//!
//! # Hybrid KEM usage
//!
//! The hybrid key exchange uses KEM semantics (not symmetric DH):
//! - **Initiator**: calls `encapsulate(recipient_pk)` → sends `EncapsulationResult::ciphertext`
//! - **Responder**: calls `decapsulate(own_private, ciphertext)` → same shared secret
//!
//! The serialized key and ciphertext formats are described in [`HybridKeyExchange`].

use crate::{KeyExchangeError, PrivateKey, PublicKey, SharedSecret};
use aws_lc_rs::{
    hkdf,
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
};
use rand_core::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Key exchange trait
pub trait KeyExchange: Send + Sync {
    /// Generate ephemeral keypair
    fn generate_keypair(&self) -> Result<(PublicKey, PrivateKey), KeyExchangeError>;

    /// Compute shared secret
    fn compute_shared(
        &self,
        private: &PrivateKey,
        public: &PublicKey,
    ) -> Result<SharedSecret, KeyExchangeError>;
}

/// X25519 key exchange implementation
///
/// Classical elliptic curve Diffie-Hellman on Curve25519.
pub struct X25519KeyExchange;

impl X25519KeyExchange {
    /// Create new X25519 key exchange
    pub fn new() -> Self {
        Self
    }
}

impl Default for X25519KeyExchange {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyExchange for X25519KeyExchange {
    fn generate_keypair(&self) -> Result<(PublicKey, PrivateKey), KeyExchangeError> {
        // Generate random bytes for the secret key
        let mut secret_bytes = [0u8; 32];
        use rand_core::RngCore;
        OsRng.fill_bytes(&mut secret_bytes);

        let secret = StaticSecret::from(secret_bytes);
        let public = X25519PublicKey::from(&secret);

        Ok((
            PublicKey(public.as_bytes().to_vec()),
            PrivateKey(Zeroizing::new(secret.to_bytes().to_vec())),
        ))
    }

    fn compute_shared(
        &self,
        private: &PrivateKey,
        public: &PublicKey,
    ) -> Result<SharedSecret, KeyExchangeError> {
        if private.0.len() != 32 {
            return Err(KeyExchangeError::InvalidPrivateKey(format!(
                "Expected 32 bytes, got {}",
                private.0.len()
            )));
        }

        if public.0.len() != 32 {
            return Err(KeyExchangeError::InvalidPublicKey(format!(
                "Expected 32 bytes, got {}",
                public.0.len()
            )));
        }

        let secret_bytes: [u8; 32] = private.0[..]
            .try_into()
            .map_err(|_| KeyExchangeError::InvalidPrivateKey("Invalid length".to_string()))?;
        let secret = StaticSecret::from(secret_bytes);

        let public_bytes: [u8; 32] = public.0[..]
            .try_into()
            .map_err(|_| KeyExchangeError::InvalidPublicKey("Invalid length".to_string()))?;
        let public_key = X25519PublicKey::from(public_bytes);

        let shared = secret.diffie_hellman(&public_key);

        // Reject non-contributory key exchange: a low-order/zero peer public key
        // drives the X25519 output to all zeros, giving the peer a predictable
        // shared secret. was_contributory() is false in exactly that case.
        if !shared.was_contributory() {
            return Err(KeyExchangeError::InvalidPublicKey(
                "non-contributory X25519 public key (low-order point)".to_string(),
            ));
        }

        Ok(SharedSecret(Zeroizing::new(shared.as_bytes().to_vec())))
    }
}

// The two KEMs have equal raw field lengths. Reject untagged legacy values
// before invoking either provider, even if their lengths otherwise look valid.
const HYBRID_V1: &[u8] = b"GPTL\x01";
const X25519_LEN: usize = 32;
const ML_KEM_PUBLIC_LEN: usize = 1184;
const ML_KEM_PRIVATE_LEN: usize = 2400;
const ML_KEM_CIPHERTEXT_LEN: usize = 1088;

/// Experimental X25519 + ML-KEM-768 key exchange for the standalone library.
///
/// Each public key, private key and ciphertext begins with the four ASCII bytes
/// `GPTL` and version byte `1`, followed by the 32-byte X25519 component and
/// the corresponding raw ML-KEM-768 component. The old untagged Kyber format
/// is incompatible. Generate fresh pairs and update both peers together.
///
/// This is a GPTL-specific format. The transport handshake is independent.
pub struct HybridKeyExchange {
    x25519: X25519KeyExchange,
}

impl HybridKeyExchange {
    /// Create new hybrid key exchange
    pub fn new() -> Self {
        Self {
            x25519: X25519KeyExchange::new(),
        }
    }
}

impl Default for HybridKeyExchange {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a KEM encapsulation operation
///
/// The `ciphertext` must be sent to the decapsulating party.
/// The `shared_secret` is used by the encapsulating (initiator) party.
pub struct EncapsulationResult {
    /// Versioned ciphertext containing the ephemeral X25519 key and ML-KEM ciphertext.
    pub ciphertext: Vec<u8>,
    /// Shared secret — matches what `decapsulate` returns for the same ciphertext
    pub shared_secret: SharedSecret,
}

impl HybridKeyExchange {
    fn split_components(bytes: &[u8], kem_size: usize) -> Option<(&[u8], &[u8])> {
        let payload = bytes.strip_prefix(HYBRID_V1)?;
        if payload.len() != X25519_LEN + kem_size {
            return None;
        }
        Some(payload.split_at(X25519_LEN))
    }

    /// Encapsulate to a recipient's versioned public key.
    pub fn encapsulate(
        &self,
        recipient_public: &PublicKey,
    ) -> Result<EncapsulationResult, KeyExchangeError> {
        let (x_public, kem_public) = Self::split_components(&recipient_public.0, ML_KEM_PUBLIC_LEN)
            .ok_or_else(|| {
                KeyExchangeError::InvalidPublicKey("expected a GPTL v1 hybrid public key".into())
            })?;
        let recipient = EncapsulationKey::new(&ML_KEM_768, kem_public)
            .map_err(|_| KeyExchangeError::InvalidPublicKey("invalid ML-KEM-768 key".into()))?;
        let (ephemeral_pub, ephemeral_priv) = self.x25519.generate_keypair()?;
        let dh = self
            .x25519
            .compute_shared(&ephemeral_priv, &PublicKey(x_public.to_vec()))?;
        let (kem_ciphertext, kem_shared) = recipient.encapsulate().map_err(|_| {
            KeyExchangeError::SharedSecretFailed("ML-KEM-768 encapsulation failed".into())
        })?;
        let shared_secret = Self::combine_shared_secrets(&dh.0, kem_shared.as_ref())?;
        let ciphertext = [HYBRID_V1, &ephemeral_pub.0, kem_ciphertext.as_ref()].concat();
        Ok(EncapsulationResult {
            ciphertext,
            shared_secret,
        })
    }

    /// Decapsulate a versioned ciphertext with the recipient's private key.
    pub fn decapsulate(
        &self,
        own_private: &PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SharedSecret, KeyExchangeError> {
        let (x_public, kem_ciphertext) = Self::split_components(ciphertext, ML_KEM_CIPHERTEXT_LEN)
            .ok_or_else(|| {
                KeyExchangeError::InvalidPublicKey("expected a GPTL v1 hybrid ciphertext".into())
            })?;
        let invalid_private =
            || KeyExchangeError::InvalidPrivateKey("expected a GPTL v1 hybrid private key".into());
        let (x_private, kem_private) = Self::split_components(&own_private.0, ML_KEM_PRIVATE_LEN)
            .ok_or_else(invalid_private)?;
        let recipient = DecapsulationKey::new(&ML_KEM_768, kem_private)
            .map_err(|_| KeyExchangeError::InvalidPrivateKey("invalid ML-KEM-768 key".into()))?;
        let dh = self.x25519.compute_shared(
            &PrivateKey(Zeroizing::new(x_private.to_vec())),
            &PublicKey(x_public.to_vec()),
        )?;
        let kem_shared = recipient
            .decapsulate(Ciphertext::from(kem_ciphertext))
            .map_err(|_| {
                KeyExchangeError::SharedSecretFailed("ML-KEM-768 decapsulation failed".into())
            })?;
        Self::combine_shared_secrets(&dh.0, kem_shared.as_ref())
    }

    /// Combine X25519 and ML-KEM-768 shared secrets using HKDF-SHA256.
    ///
    /// The input key material concatenates the two shared secrets.
    fn combine_shared_secrets(
        x25519: &[u8],
        ml_kem: &[u8],
    ) -> Result<SharedSecret, KeyExchangeError> {
        let ikm = Zeroizing::new([x25519, ml_kem].concat());

        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
        let prk = salt.extract(&ikm);
        let mut output = Zeroizing::new(vec![0u8; 32]);
        prk.expand(&[b"hybrid-shared-secret"], hkdf::HKDF_SHA256)
            .map_err(|_| KeyExchangeError::SharedSecretFailed("HKDF expand failed".to_string()))?
            .fill(&mut output)
            .map_err(|_| KeyExchangeError::SharedSecretFailed("HKDF fill failed".to_string()))?;

        Ok(SharedSecret(output))
    }
}

impl KeyExchange for HybridKeyExchange {
    fn generate_keypair(&self) -> Result<(PublicKey, PrivateKey), KeyExchangeError> {
        let (x_public, x_private) = self.x25519.generate_keypair()?;
        let generation_failed =
            |_| KeyExchangeError::KeyGenerationFailed("ML-KEM-768 key generation failed".into());
        let recipient = DecapsulationKey::generate(&ML_KEM_768).map_err(generation_failed)?;
        let kem_public = recipient
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(generation_failed)?;
        let kem_private = recipient.key_bytes().map_err(generation_failed)?;
        Ok((
            PublicKey([HYBRID_V1, &x_public.0, kem_public.as_ref()].concat()),
            PrivateKey(Zeroizing::new(
                [HYBRID_V1, &x_private.0, kem_private.as_ref()].concat(),
            )),
        ))
    }

    /// Not meaningful for hybrid KEM — use `encapsulate`/`decapsulate` instead.
    ///
    /// This method is present only to satisfy the trait. It returns an error
    /// because a KEM requires asymmetric initiator/responder roles that cannot
    /// be expressed through the symmetric `compute_shared` interface.
    fn compute_shared(
        &self,
        _private: &PrivateKey,
        _public: &PublicKey,
    ) -> Result<SharedSecret, KeyExchangeError> {
        Err(KeyExchangeError::SharedSecretFailed(
            "Hybrid KEM requires separate encapsulate/decapsulate calls. \
             Use HybridKeyExchange::encapsulate (initiator) and \
             HybridKeyExchange::decapsulate (responder)."
                .to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_key_exchange() {
        let kex = X25519KeyExchange::new();

        // Alice generates keypair
        let (alice_public, alice_private) = kex.generate_keypair().unwrap();

        // Bob generates keypair
        let (bob_public, bob_private) = kex.generate_keypair().unwrap();

        // Alice computes shared secret
        let alice_shared = kex.compute_shared(&alice_private, &bob_public).unwrap();

        // Bob computes shared secret
        let bob_shared = kex.compute_shared(&bob_private, &alice_public).unwrap();

        // Shared secrets should match
        assert_eq!(alice_shared.0.as_slice(), bob_shared.0.as_slice());
    }

    /// The key agreement example of RFC 7748, section 6.1.
    #[test]
    fn test_x25519_matches_rfc7748() {
        let key = |hex: &str| hex::decode(hex).unwrap();
        let alice = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        let alice_public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        let bob = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
        let bob_public = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        let shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

        let kex = X25519KeyExchange::new();
        for (private, public) in [(alice, bob_public), (bob, alice_public)] {
            let private = PrivateKey(Zeroizing::new(key(private)));
            let secret = kex.compute_shared(&private, &PublicKey(key(public)));
            assert_eq!(secret.unwrap().0.as_slice(), key(shared));
        }
    }

    #[test]
    fn test_hybrid_key_exchange_encap_decap() {
        let kex = HybridKeyExchange::new();

        // Bob generates a long-term keypair (recipient)
        let (bob_public, bob_private) = kex.generate_keypair().unwrap();

        // Verify key sizes
        assert_eq!(bob_public.0.len(), 5 + 32 + 1184); // X25519 + ML-KEM-768 pk
        assert_eq!(bob_private.0.len(), 5 + 32 + 2400); // X25519 + ML-KEM-768 sk

        // Alice (initiator) encapsulates to Bob's public key
        let encap = kex.encapsulate(&bob_public).unwrap();

        // Header (5) + ephemeral X25519 pk (32) + ML-KEM-768 ct (1088)
        assert_eq!(encap.ciphertext.len(), 5 + 32 + 1088);

        // Bob (responder) decapsulates
        let bob_shared = kex.decapsulate(&bob_private, &encap.ciphertext).unwrap();

        // Both shared secrets must match
        assert_eq!(encap.shared_secret.0.as_slice(), bob_shared.0.as_slice());

        // Shared secret should be 32 bytes (HKDF-SHA256 output)
        assert_eq!(bob_shared.0.len(), 32);

        // Shared secret must not be all zeros
        assert!(bob_shared.0.iter().any(|&b| b != 0));
    }

    #[test]
    fn hybrid_rejects_legacy_and_unknown_formats_for_all_three_inputs() {
        let kex = HybridKeyExchange::new();
        let (public, private) = kex.generate_keypair().unwrap();
        let encapsulated = kex.encapsulate(&public).unwrap();
        for bytes in [&public.0[..], &private.0[..], &encapsulated.ciphertext[..]] {
            assert_eq!(&bytes[..4], b"GPTL");
            assert_eq!(bytes[4], 1);
        }
        for invalid_header in [b"".as_slice(), b"GPTL\x02", b"XXXX\x01"] {
            let replace_header =
                |bytes: &[u8]| [invalid_header, &bytes[HYBRID_V1.len()..]].concat();
            let bad_public = PublicKey(replace_header(&public.0));
            let bad_private = PrivateKey(Zeroizing::new(replace_header(&private.0)));
            let bad_ciphertext = replace_header(&encapsulated.ciphertext);
            assert!(matches!(
                kex.encapsulate(&bad_public),
                Err(KeyExchangeError::InvalidPublicKey(_))
            ));
            assert!(matches!(
                kex.decapsulate(&bad_private, &encapsulated.ciphertext),
                Err(KeyExchangeError::InvalidPrivateKey(_))
            ));
            assert!(kex.decapsulate(&private, &bad_ciphertext).is_err());
        }
        let recovered = kex.decapsulate(&private, &encapsulated.ciphertext).unwrap();
        assert!(encapsulated.shared_secret.0.as_slice() == recovered.0.as_slice());
    }

    #[test]
    fn test_hybrid_keypair_uniqueness() {
        let kex = HybridKeyExchange::new();
        let (pub1, _) = kex.generate_keypair().unwrap();
        let (pub2, _) = kex.generate_keypair().unwrap();
        assert_ne!(pub1.0, pub2.0);
    }

    #[test]
    fn test_hybrid_different_encapsulations_produce_different_secrets() {
        let kex = HybridKeyExchange::new();
        let (bob_public, _bob_private) = kex.generate_keypair().unwrap();

        // Two separate encapsulations to the same key should produce different secrets
        let encap1 = kex.encapsulate(&bob_public).unwrap();
        let encap2 = kex.encapsulate(&bob_public).unwrap();

        assert_ne!(
            encap1.shared_secret.0.as_slice(),
            encap2.shared_secret.0.as_slice()
        );
        assert_ne!(encap1.ciphertext, encap2.ciphertext);
    }

    #[test]
    fn test_hybrid_wrong_private_key_produces_different_secret() {
        let kex = HybridKeyExchange::new();
        let (bob_public, _bob_private) = kex.generate_keypair().unwrap();
        let (_other_public, other_private) = kex.generate_keypair().unwrap();

        let encap = kex.encapsulate(&bob_public).unwrap();

        // Decapsulating with wrong private key should produce a different (incorrect) secret
        let wrong_shared = kex.decapsulate(&other_private, &encap.ciphertext).unwrap();
        assert_ne!(encap.shared_secret.0.as_slice(), wrong_shared.0.as_slice());
    }

    #[test]
    fn test_x25519_keypair_uniqueness() {
        let kex = X25519KeyExchange::new();

        let (pub1, _) = kex.generate_keypair().unwrap();
        let (pub2, _) = kex.generate_keypair().unwrap();

        // Public keys should be different
        assert_ne!(pub1.0, pub2.0);
    }

    #[test]
    fn test_x25519_shared_secret_consistency() {
        let kex = X25519KeyExchange::new();

        let (_alice_pub, alice_priv) = kex.generate_keypair().unwrap();
        let (bob_pub, _bob_priv) = kex.generate_keypair().unwrap();

        // Compute shared secret multiple times
        let shared1 = kex.compute_shared(&alice_priv, &bob_pub).unwrap();
        let shared2 = kex.compute_shared(&alice_priv, &bob_pub).unwrap();

        // Should be deterministic
        assert_eq!(shared1.0.as_slice(), shared2.0.as_slice());
    }

    #[test]
    fn test_x25519_invalid_public_key() {
        let kex = X25519KeyExchange::new();
        let (_pub, priv_key) = kex.generate_keypair().unwrap();

        // An all-zero public key is a low-order point: the DH output is all
        // zeros (non-contributory), which must be rejected rather than producing
        // a predictable shared secret.
        let invalid_pub = PublicKey(vec![0u8; 32]);
        let result = kex.compute_shared(&priv_key, &invalid_pub);
        assert!(
            result.is_err(),
            "all-zero (low-order) public key must be rejected"
        );

        // A wrong-length public key is also rejected.
        assert!(kex
            .compute_shared(&priv_key, &PublicKey(vec![0u8; 31]))
            .is_err());
    }

    #[test]
    fn test_key_sizes() {
        let kex_x25519 = X25519KeyExchange::new();
        let (pub_key, priv_key) = kex_x25519.generate_keypair().unwrap();

        assert_eq!(pub_key.0.len(), 32);
        assert_eq!(priv_key.0.len(), 32);

        let kex_hybrid = HybridKeyExchange::new();
        let (pub_hybrid, priv_hybrid) = kex_hybrid.generate_keypair().unwrap();

        // Header (5) + X25519 (32) + ML-KEM-768 public key (1184)
        assert_eq!(pub_hybrid.0.len(), 5 + 32 + 1184);
        // Header (5) + X25519 (32) + ML-KEM-768 secret key (2400)
        assert_eq!(priv_hybrid.0.len(), 5 + 32 + 2400);
    }

    #[test]
    fn test_shared_secret_not_all_zeros() {
        let kex = X25519KeyExchange::new();
        let (_alice_pub, alice_priv) = kex.generate_keypair().unwrap();
        let (bob_pub, _) = kex.generate_keypair().unwrap();

        let shared = kex.compute_shared(&alice_priv, &bob_pub).unwrap();

        // Shared secret should not be all zeros
        assert!(shared.0.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_public_key_serialization() {
        let kex = X25519KeyExchange::new();
        let (pub_key, _) = kex.generate_keypair().unwrap();

        // Serialize and deserialize
        let bytes = pub_key.0.clone();
        let restored = PublicKey(bytes);

        assert_eq!(pub_key.0, restored.0);
    }

    #[test]
    fn test_x25519_empty_private_key_rejected() {
        let kex = X25519KeyExchange::new();
        let (bob_pub, _) = kex.generate_keypair().unwrap();

        let empty_priv = PrivateKey(zeroize::Zeroizing::new(vec![]));
        let result = kex.compute_shared(&empty_priv, &bob_pub);
        assert!(result.is_err(), "empty private key should be rejected");
    }

    #[test]
    fn test_x25519_wrong_length_private_key_rejected() {
        let kex = X25519KeyExchange::new();
        let (bob_pub, _) = kex.generate_keypair().unwrap();

        // 16 bytes instead of 32
        let short_priv = PrivateKey(zeroize::Zeroizing::new(vec![0xAA; 16]));
        let result = kex.compute_shared(&short_priv, &bob_pub);
        assert!(
            result.is_err(),
            "wrong-length private key should be rejected"
        );
    }

    #[test]
    fn test_x25519_wrong_length_public_key_rejected() {
        let kex = X25519KeyExchange::new();
        let (_, alice_priv) = kex.generate_keypair().unwrap();

        // 16 bytes instead of 32
        let short_pub = PublicKey(vec![0xBB; 16]);
        let result = kex.compute_shared(&alice_priv, &short_pub);
        assert!(
            result.is_err(),
            "wrong-length public key should be rejected"
        );
    }

    #[test]
    fn test_x25519_key_reuse_produces_same_secret() {
        // Key reuse with the same pair must always give same result (deterministic)
        let kex = X25519KeyExchange::new();
        let (alice_pub, alice_priv) = kex.generate_keypair().unwrap();
        let (bob_pub, bob_priv) = kex.generate_keypair().unwrap();

        let s1 = kex.compute_shared(&alice_priv, &bob_pub).unwrap();
        let s2 = kex.compute_shared(&alice_priv, &bob_pub).unwrap();
        let s3 = kex.compute_shared(&bob_priv, &alice_pub).unwrap();

        assert_eq!(
            s1.0.as_slice(),
            s2.0.as_slice(),
            "repeated calls with same keys must match"
        );
        assert_eq!(
            s1.0.as_slice(),
            s3.0.as_slice(),
            "symmetric shared secret must match"
        );
    }

    #[test]
    fn test_x25519_different_keypairs_produce_different_secrets() {
        let kex = X25519KeyExchange::new();
        let (alice_pub, _) = kex.generate_keypair().unwrap();
        let (_, priv1) = kex.generate_keypair().unwrap();
        let (_, priv2) = kex.generate_keypair().unwrap();

        let s1 = kex.compute_shared(&priv1, &alice_pub).unwrap();
        let s2 = kex.compute_shared(&priv2, &alice_pub).unwrap();

        assert_ne!(
            s1.0.as_slice(),
            s2.0.as_slice(),
            "different private keys with same public key must produce different secrets"
        );
    }

    #[test]
    fn test_x25519_all_zero_shared_secret_is_suspicious() {
        // A legitimate X25519 exchange should not produce an all-zero shared secret.
        // This is a sanity check: if both endpoints are real random keys the probability is negligible.
        let kex = X25519KeyExchange::new();
        let (_alice_pub, alice_priv) = kex.generate_keypair().unwrap();
        let (bob_pub, _) = kex.generate_keypair().unwrap();

        let shared = kex.compute_shared(&alice_priv, &bob_pub).unwrap();
        assert!(
            shared.0.iter().any(|&b| b != 0),
            "shared secret from random keypairs must not be all-zero"
        );
    }

    #[test]
    fn test_hybrid_empty_ciphertext_rejected() {
        let kex = HybridKeyExchange::new();
        let (_, bob_private) = kex.generate_keypair().unwrap();

        let result = kex.decapsulate(&bob_private, &[]);
        assert!(result.is_err(), "empty ciphertext must be rejected");
    }

    #[test]
    fn test_hybrid_wrong_length_ciphertext_rejected() {
        let kex = HybridKeyExchange::new();
        let (_, bob_private) = kex.generate_keypair().unwrap();

        // Only 32 bytes, needs 5 + 32 + 1088 = 1125
        let short_ct = vec![0u8; 32];
        let result = kex.decapsulate(&bob_private, &short_ct);
        assert!(result.is_err(), "short ciphertext must be rejected");
    }

    #[test]
    fn test_hybrid_compute_shared_returns_error() {
        // compute_shared is not meaningful for hybrid KEM; must return Err
        let kex = HybridKeyExchange::new();
        let (pub_key, priv_key) = kex.generate_keypair().unwrap();
        let result = kex.compute_shared(&priv_key, &pub_key);
        assert!(
            result.is_err(),
            "HybridKeyExchange::compute_shared must return Err (use encapsulate/decapsulate)"
        );
    }

    #[test]
    fn test_hybrid_shared_secret_not_all_zeros() {
        let kex = HybridKeyExchange::new();
        let (bob_public, bob_private) = kex.generate_keypair().unwrap();

        let encap = kex.encapsulate(&bob_public).unwrap();
        let bob_shared = kex.decapsulate(&bob_private, &encap.ciphertext).unwrap();

        assert!(
            bob_shared.0.iter().any(|&b| b != 0),
            "hybrid shared secret must not be all-zero"
        );
    }

    #[test]
    fn test_hybrid_unique_secrets_across_keypairs() {
        let kex = HybridKeyExchange::new();
        let (pub1, priv1) = kex.generate_keypair().unwrap();
        let (pub2, priv2) = kex.generate_keypair().unwrap();

        // Alice encapsulates to Bob
        let encap1 = kex.encapsulate(&pub2).unwrap();
        // Bob decapsulates
        let secret1 = kex.decapsulate(&priv2, &encap1.ciphertext).unwrap();

        // Charlie encapsulates to Dave
        let encap2 = kex.encapsulate(&pub1).unwrap();
        let secret2 = kex.decapsulate(&priv1, &encap2.ciphertext).unwrap();

        assert_ne!(
            secret1.0.as_slice(),
            secret2.0.as_slice(),
            "secrets from different keypair exchanges must differ"
        );
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_x25519_shared_secret_symmetric(_seed1 in any::<u64>(), _seed2 in any::<u64>()) {
            let kex = X25519KeyExchange::new();

            // Generate two keypairs
            let (alice_pub, alice_priv) = kex.generate_keypair().unwrap();
            let (bob_pub, bob_priv) = kex.generate_keypair().unwrap();

            // Compute shared secrets both ways
            let alice_shared = kex.compute_shared(&alice_priv, &bob_pub).unwrap();
            let bob_shared = kex.compute_shared(&bob_priv, &alice_pub).unwrap();

            // Must be equal
            prop_assert_eq!(alice_shared.0.as_slice(), bob_shared.0.as_slice());
        }

        #[test]
        fn prop_keypair_uniqueness(_iterations in 0..100usize) {
            let kex = X25519KeyExchange::new();
            let mut public_keys = std::collections::HashSet::new();

            for _ in 0..10 {
                let (pub_key, _) = kex.generate_keypair().unwrap();
                public_keys.insert(pub_key.0.clone());
            }

            // All public keys should be unique
            prop_assert_eq!(public_keys.len(), 10);
        }

        #[test]
        fn prop_shared_secret_length(_seed in any::<u64>()) {
            let kex = X25519KeyExchange::new();
            let (_alice_pub, alice_priv) = kex.generate_keypair().unwrap();
            let (bob_pub, _) = kex.generate_keypair().unwrap();

            let shared = kex.compute_shared(&alice_priv, &bob_pub).unwrap();

            // Shared secret should always be 32 bytes
            prop_assert_eq!(shared.0.len(), 32);
        }
    }
}
