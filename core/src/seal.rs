//! Sealed boxes (X25519 + XSalsa20-Poly1305, compatible with libsodium's `crypto_box_seal`).
//!
//! The master password can be sealed to a public key at any time without the matching secret key.
//! That is what lets a password change update the recovery data without asking for the recovery
//! key, and lets the app arm Windows Hello after each unlock without showing a prompt.

use crypto_box::{aead::OsRng, PublicKey, SecretKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub struct Keypair(SecretKey);

impl Keypair {
    /// Derive a key pair from secret bytes. `purpose` keeps keys for different uses apart.
    pub fn derive(purpose: &str, secret: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update((purpose.len() as u64).to_le_bytes());
        h.update(purpose.as_bytes());
        h.update(secret);
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
        Keypair(SecretKey::from_bytes(*bytes))
    }

    pub fn public(&self) -> [u8; 32] {
        self.0.public_key().to_bytes()
    }

    pub fn open(&self, sealed: &[u8]) -> Option<Zeroizing<String>> {
        let plain = Zeroizing::new(self.0.unseal(sealed).ok()?);
        String::from_utf8(plain.to_vec()).ok().map(Zeroizing::new)
    }
}

pub fn seal_to(public: &[u8; 32], secret: &str) -> Vec<u8> {
    PublicKey::from_bytes(*public)
        .seal(&mut OsRng, secret.as_bytes())
        .expect("sealing a short message cannot fail")
}

/// HMAC-SHA256: only someone with the secret can make this for a message. The secret itself can't be told
/// from it, as long as it is random. `purpose` keeps codes for different uses apart.
pub fn code(purpose: &str, secret: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("any length will do");
    mac.update(&(purpose.len() as u64).to_le_bytes());
    mac.update(purpose.as_bytes());
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    use crypto_box::aead::rand_core::RngCore;
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        // Made with Python's hmac module
        let known = "d44995fa842f9d59a79e2081c78df464b54c388c8c5676f0a322019769a944bb";
        let made = code("test", b"secret", b"message");
        assert_eq!(made.iter().map(|b| format!("{b:02x}")).collect::<String>(), known);
        assert_ne!(code("test", b"Secret", b"message"), made);
        assert_ne!(code("testm", b"secret", b"essage"), made);
    }

    #[test]
    fn seals_and_opens() {
        let k = Keypair::derive("test", b"secret");
        let sealed = seal_to(&k.public(), "pässword");
        assert_eq!(k.open(&sealed).unwrap().as_str(), "pässword");
        assert!(Keypair::derive("other", b"secret").open(&sealed).is_none());
        assert!(Keypair::derive("test", b"Secret").open(&sealed).is_none());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.open(&bad).is_none());
    }
}
