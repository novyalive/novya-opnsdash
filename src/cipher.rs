//! Secrets at rest: AES-256-GCM with the master key.
//!
//! Format: base64(12-byte nonce || ciphertext with tag). The "context" (for example
//! `totp:user:3`) is the associated data: a secret copied to another row or another field
//! does not decrypt.

use crate::key::MasterKey;
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};

const NONCE: usize = 12;

#[derive(Clone)]
pub struct Encryptor {
    aes: Aes256Gcm,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DecryptError;

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "secret cannot be decrypted: the master key is not the one used to encrypt it, or the data was altered",
        )
    }
}

impl std::error::Error for DecryptError {}

impl Encryptor {
    pub fn new(key: &MasterKey) -> Self {
        Self {
            aes: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key.bytes())),
        }
    }

    pub fn cipher(&self, context: &str, plain: &[u8]) -> String {
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).expect("system random generator not available");
        let encrypted = self
            .aes
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: context.as_bytes(),
                },
            )
            .expect("AES-GCM encryption");
        let mut all = nonce.to_vec();
        all.extend_from_slice(&encrypted);
        STANDARD.encode(all)
    }

    pub fn decrypt(&self, context: &str, text: &str) -> Result<Vec<u8>, DecryptError> {
        let all = STANDARD.decode(text).map_err(|_| DecryptError)?;
        if all.len() < NONCE + 16 {
            return Err(DecryptError);
        }
        let (nonce, encrypted) = all.split_at(NONCE);
        let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| DecryptError)?;
        self.aes
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: encrypted,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| DecryptError)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn encrypts_and_decrypts() {
        let c = Encryptor::new(&MasterKey::generate());
        let t = c.cipher("totp:user:1", b"secret");
        assert_eq!(c.decrypt("totp:user:1", &t).unwrap(), b"secret");
    }

    #[test]
    fn every_encryption_uses_a_new_nonce() {
        let c = Encryptor::new(&MasterKey::generate());
        assert_ne!(c.cipher("x", b"equal"), c.cipher("x", b"equal"));
    }

    #[test]
    fn a_different_context_does_not_decrypt() {
        let c = Encryptor::new(&MasterKey::generate());
        let t = c.cipher("totp:user:1", b"secret");
        assert_eq!(c.decrypt("totp:user:2", &t), Err(DecryptError));
    }

    #[test]
    fn a_different_key_does_not_decrypt() {
        let t = Encryptor::new(&MasterKey::generate()).cipher("x", b"secret");
        assert_eq!(
            Encryptor::new(&MasterKey::generate()).decrypt("x", &t),
            Err(DecryptError)
        );
    }

    #[test]
    fn altered_data_does_not_decrypt() {
        let c = Encryptor::new(&MasterKey::generate());
        let mut b = STANDARD.decode(c.cipher("x", b"secret")).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        assert_eq!(c.decrypt("x", &STANDARD.encode(b)), Err(DecryptError));
        assert_eq!(c.decrypt("x", "short"), Err(DecryptError));
    }
}
