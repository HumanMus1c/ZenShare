//! ECDH P-256 key exchange and AES-256-CTR credential encryption for MTA.

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit as _, StreamCipher as _};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::rand_core::OsRng;
use p256::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use p256::{PublicKey, SecretKey};
use thiserror::Error;

use crate::constants::AES_IV;

/// Errors during ECDH key agreement or AES-CTR encryption/decryption.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64 payload: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid peer X.509 EC public key: {0}")]
    InvalidPublicKey(#[from] p256::pkcs8::spki::Error),
    #[error("invalid AES-256 key length")]
    InvalidKeyLength,
    #[error("decrypted payload is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

/// Ephemeral per-session ECDH P-256 keypair matching `BleSecurity.kt`.
pub struct BleSecurity {
    secret: SecretKey,
    public: PublicKey,
}

impl Default for BleSecurity {
    fn default() -> Self {
        Self::new()
    }
}

impl BleSecurity {
    #[must_use]
    pub fn new() -> Self {
        let secret = SecretKey::random(&mut OsRng);
        let public = secret.public_key();
        Self { secret, public }
    }

    /// Base64-encoded X.509 SubjectPublicKeyInfo DER public key (`EC` P-256).
    #[must_use]
    pub fn encoded_public_key(&self) -> String {
        let der = self
            .public
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .unwrap_or_default();
        BASE64.encode(der)
    }

    /// Generate an ephemeral ECDH keypair whose raw shared secret with `peer_public_key_b64`
    /// has a non-zero leading byte, matching Java `KeyAgreement.generateSecret("TlsPremasterSecret")`
    /// (which preserves a full 32-byte AES-256 key when leading byte != 0).
    pub fn new_compatible_with_peer(
        peer_public_key_b64: &str,
    ) -> Result<(Self, SessionCipher), CryptoError> {
        let der = BASE64.decode(peer_public_key_b64.trim())?;
        let peer_pub = PublicKey::from_public_key_der(&der)?;
        for _ in 0..8 {
            let candidate = Self::new();
            let shared = diffie_hellman(candidate.secret.to_nonzero_scalar(), peer_pub.as_affine());
            let raw_bytes = shared.raw_secret_bytes();
            let key: [u8; 32] = raw_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            if key[0] != 0 {
                return Ok((candidate, SessionCipher { key }));
            }
        }
        let fallback = Self::new();
        let cipher = fallback.derive_session_cipher(peer_public_key_b64)?;
        Ok((fallback, cipher))
    }

    /// Derive an AES-256-CTR [`SessionCipher`] from the peer's Base64 SPKI public key.
    pub fn derive_session_cipher(
        &self,
        peer_public_key_b64: &str,
    ) -> Result<SessionCipher, CryptoError> {
        let der = BASE64.decode(peer_public_key_b64.trim())?;
        let peer_pub = PublicKey::from_public_key_der(&der)?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer_pub.as_affine());
        let raw_bytes = shared.raw_secret_bytes();
        let key: [u8; 32] = raw_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(SessionCipher { key })
    }
}

/// AES-256-CTR cipher with MTA's fixed IV (`b"0102030405060708"`).
#[derive(Clone)]
pub struct SessionCipher {
    key: [u8; 32],
}

impl SessionCipher {
    /// Encrypt UTF-8 plaintext and encode the ciphertext as Base64.
    #[must_use]
    pub fn encrypt(&self, plaintext: &str) -> String {
        let mut buf = plaintext.as_bytes().to_vec();
        let mut cipher = Ctr128BE::<Aes256>::new(&self.key.into(), &AES_IV.into());
        cipher.apply_keystream(&mut buf);
        BASE64.encode(buf)
    }

    /// Decode Base64 ciphertext and decrypt into a UTF-8 string.
    pub fn decrypt(&self, encoded_b64: &str) -> Result<String, CryptoError> {
        let mut buf = BASE64.decode(encoded_b64.trim())?;
        let mut cipher = Ctr128BE::<Aes256>::new(&self.key.into(), &AES_IV.into());
        cipher.apply_keystream(&mut buf);
        Ok(String::from_utf8(buf)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_and_aes_ctr_roundtrip_between_peers() {
        let alice = BleSecurity::new();
        let bob = BleSecurity::new();

        let alice_pub = alice.encoded_public_key();
        let bob_pub = bob.encoded_public_key();

        // Standard P-256 SubjectPublicKeyInfo DER is 91 bytes (matching Java KeyPairGenerator).
        assert_eq!(BASE64.decode(&alice_pub).expect("b64").len(), 91);

        let alice_cipher = alice.derive_session_cipher(&bob_pub).expect("alice derive");
        let bob_cipher = bob.derive_session_cipher(&alice_pub).expect("bob derive");

        let ssid_enc = alice_cipher.encrypt("DIRECT-ABCD1234");
        let psk_enc = alice_cipher.encrypt("Passw0rd");
        let mac_enc = alice_cipher.encrypt("9e:12:21:a1:1f:6d");

        assert_eq!(
            bob_cipher.decrypt(&ssid_enc).expect("dec ssid"),
            "DIRECT-ABCD1234"
        );
        assert_eq!(bob_cipher.decrypt(&psk_enc).expect("dec psk"), "Passw0rd");
        assert_eq!(
            bob_cipher.decrypt(&mac_enc).expect("dec mac"),
            "9e:12:21:a1:1f:6d"
        );
    }

    #[test]
    fn compatible_keypair_has_nonzero_leading_secret_and_roundtrips() {
        let bob = BleSecurity::new();
        let bob_pub = bob.encoded_public_key();
        let (alice, alice_cipher) =
            BleSecurity::new_compatible_with_peer(&bob_pub).expect("compatible keypair");
        assert_ne!(alice_cipher.key[0], 0);
        let bob_cipher = bob
            .derive_session_cipher(&alice.encoded_public_key())
            .expect("bob derive");

        let enc = alice_cipher.encrypt("DIRECT-AB-123456");
        assert_eq!(bob_cipher.decrypt(&enc).expect("dec"), "DIRECT-AB-123456");
    }
}
