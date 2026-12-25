//! Master key: 32 random bytes, written in base64.
//!
//! It comes from a file (Docker secret) or an environment variable, never from the database.
//! Without a key the service does not start.

use base64::{Engine, engine::general_purpose::STANDARD};
use std::fmt;

pub const LENGTH: usize = 32;

#[derive(Clone)]
pub struct MasterKey([u8; LENGTH]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(…)")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    NotBase64,
    WrongLength(usize),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBase64 => write!(f, "the master key is not base64"),
            Self::WrongLength(n) => {
                write!(f, "the master key must be {LENGTH} bytes, this one has {n}")
            }
        }
    }
}

impl std::error::Error for KeyError {}

impl MasterKey {
    /// Reads the key from base64 text; surrounding spaces and newlines are ignored.
    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        let bytes = STANDARD
            .decode(text.trim())
            .map_err(|_| KeyError::NotBase64)?;
        let arr: [u8; LENGTH] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::WrongLength(bytes.len()))?;
        Ok(Self(arr))
    }

    /// Generates a new key with the random generator of the operating system.
    pub fn generate() -> Self {
        let mut b = [0u8; LENGTH];
        getrandom::fill(&mut b).expect("system random generator not available");
        Self(b)
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    pub fn bytes(&self) -> &[u8; LENGTH] {
        &self.0
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn base64_round_trip() {
        let k = MasterKey::generate();
        let read = MasterKey::from_base64(&format!("  {}\n", k.to_base64())).unwrap();
        assert_eq!(k.bytes(), read.bytes());
    }

    #[test]
    fn two_generated_keys_differ() {
        assert_ne!(MasterKey::generate().bytes(), MasterKey::generate().bytes());
    }

    #[test]
    fn refuses_text_that_is_not_base64() {
        assert_eq!(
            MasterKey::from_base64("not base64!").unwrap_err(),
            KeyError::NotBase64
        );
    }

    #[test]
    fn refuses_a_wrong_length() {
        let short = STANDARD.encode([0u8; 16]);
        assert_eq!(
            MasterKey::from_base64(&short).unwrap_err(),
            KeyError::WrongLength(16)
        );
    }

    #[test]
    fn debug_does_not_show_the_key() {
        let k = MasterKey::generate();
        assert!(!format!("{k:?}").contains(&k.to_base64()));
    }
}
