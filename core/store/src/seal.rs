//! Encryption of the stored credentials (AES-256-GCM).
//!
//! The key comes from outside the database, so a copy of the database alone does not give
//! them away. Each value is bound to its table and name: moved to another row, it does not
//! decrypt.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngExt as _;

const NONCE_LEN: usize = 12;

/// Why a key, or a value, cannot be used. Never says anything about their contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    #[error("the file has no key")]
    NoKey,
    #[error("line {0} is not a key: 32 random bytes in base64")]
    BadKey(usize),
    #[error("cannot encrypt")]
    Encrypt,
    #[error("does not decrypt with this key")]
    Decrypt,
}

/// The keys of the stored credentials: the first encrypts, and all of them decrypt.
#[derive(Clone)]
pub struct SecretsKey(Vec<Aes256Gcm>);

impl std::fmt::Debug for SecretsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretsKey(<redacted>)")
    }
}

impl SecretsKey {
    /// Reads one key per line (32 bytes in base64). Lines after the first are earlier keys,
    /// kept while the values are encrypted again.
    pub fn parse(text: &str) -> Result<Self, SealError> {
        let mut keys = Vec::new();
        for (i, line) in (1..).zip(text.lines()) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let key = STANDARD
                .decode(line)
                .ok()
                .and_then(|bytes| Aes256Gcm::new_from_slice(&bytes).ok())
                .ok_or(SealError::BadKey(i))?;
            keys.push(key);
        }
        if keys.is_empty() {
            return Err(SealError::NoKey);
        }
        Ok(Self(keys))
    }

    /// Encrypts `value` for the row `name` of `table`.
    pub(crate) fn seal(&self, table: &str, name: &str, value: &str) -> Result<String, SealError> {
        let key = self.0.first().ok_or(SealError::NoKey)?;
        let nonce: [u8; NONCE_LEN] = rand::rng().random();
        let payload = Payload {
            msg: value.as_bytes(),
            aad: &context(table, name),
        };
        let mut out = nonce.to_vec();
        out.extend(
            key.encrypt(&Nonce::from(nonce), payload)
                .map_err(|_| SealError::Encrypt)?,
        );
        Ok(STANDARD.encode(out))
    }

    /// Decrypts a value of the row `name` of `table`, and says whether an earlier key did.
    pub(crate) fn open(
        &self,
        table: &str,
        name: &str,
        sealed: &str,
    ) -> Result<(String, bool), SealError> {
        let bytes = STANDARD.decode(sealed).map_err(|_| SealError::Decrypt)?;
        let (nonce, msg) = bytes
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(SealError::Decrypt)?;
        let aad = context(table, name);
        for (i, key) in self.0.iter().enumerate() {
            let payload = Payload { msg, aad: &aad };
            if let Ok(plain) = key.decrypt(&Nonce::from(*nonce), payload) {
                let value = String::from_utf8(plain).map_err(|_| SealError::Decrypt)?;
                return Ok((value, i > 0));
            }
        }
        Err(SealError::Decrypt)
    }
}

/// What a value is bound to. Table names have no NUL, so this is unambiguous.
fn context(table: &str, name: &str) -> Vec<u8> {
    format!("deploymatic:v1\0{table}\0{name}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    #[test]
    fn a_value_only_opens_with_its_key_in_its_row() {
        let key = SecretsKey::parse(&text(1)).expect("key");
        let sealed = key.seal("t", "a", "hunter2").expect("seal");
        assert!(!sealed.contains("hunter2"));
        assert_eq!(key.open("t", "a", &sealed), Ok(("hunter2".into(), false)));
        // A nonce per value.
        assert_ne!(key.seal("t", "a", "hunter2").expect("seal"), sealed);

        let failed = Err(SealError::Decrypt);
        assert_eq!(key.open("t", "b", &sealed), failed);
        assert_eq!(key.open("u", "a", &sealed), failed);
        let other = SecretsKey::parse(&text(2)).expect("key");
        assert_eq!(other.open("t", "a", &sealed), failed);
        let mut bytes = STANDARD.decode(&sealed).expect("base64");
        *bytes.last_mut().expect("byte") ^= 1;
        assert_eq!(key.open("t", "a", &STANDARD.encode(bytes)), failed);
        for bad in ["", "AAAA", "not base64"] {
            assert_eq!(key.open("t", "a", bad), failed, "{bad:?}");
        }
    }

    #[test]
    fn earlier_keys_only_decrypt() {
        let old = SecretsKey::parse(&text(1)).expect("key");
        let both = SecretsKey::parse(&format!("{}\n\n{}\n", text(2), text(1))).expect("keys");
        let sealed = old.seal("t", "a", "x").expect("seal");
        assert_eq!(both.open("t", "a", &sealed), Ok(("x".into(), true)));
        let sealed = both.seal("t", "a", "x").expect("seal");
        assert_eq!(both.open("t", "a", &sealed), Ok(("x".into(), false)));
        assert!(old.open("t", "a", &sealed).is_err());
    }

    #[test]
    fn malformed_keys_are_refused_without_repeating_them() {
        assert_eq!(SecretsKey::parse(" \n").err(), Some(SealError::NoKey));
        let short = STANDARD.encode([1; 16]);
        for bad in [short.as_str(), "password"] {
            let error = SecretsKey::parse(&format!("{}\n{bad}", text(1))).expect_err("bad");
            assert_eq!(error, SealError::BadKey(2));
            assert!(!error.to_string().contains(bad));
        }
        let key = SecretsKey::parse(&text(1)).expect("key");
        assert_eq!(format!("{key:?}"), "SecretsKey(<redacted>)");
    }
}
