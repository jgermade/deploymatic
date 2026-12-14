//! First-boot setup token.
//!
//! While no `owner` exists, the admin panel runs in setup mode. Starting setup
//! requires a one-time token generated in a terminal on the host
//! (`deploymatic setup-token <config.yaml>`), so only someone with shell access to
//! the server (or `docker exec` / `kubectl exec` into it) can claim the instance.
//!
//! Only the SHA-256 of the token is stored, with its expiry, in `admin_settings`
//! under [`SETUP_TOKEN_SETTING`]. Generating a new token replaces the previous one,
//! and completing setup removes it.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deploymatic_store::{SETUP_TOKEN_SETTING, Store, StoreError};
use rand::RngExt as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// How long a generated setup token stays valid.
pub const SETUP_TOKEN_TTL_SECS: u64 = 3600;

/// Why a setup token could not be generated.
#[derive(Debug, thiserror::Error)]
pub enum SetupTokenError {
    #[error("initial setup is already complete: an owner account exists")]
    OwnerExists,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Generates a new setup token valid for [`SETUP_TOKEN_TTL_SECS`], replacing any
/// previous one, and returns it. Refused once an owner exists.
pub fn issue_setup_token(store: &Store, now: u64) -> Result<String, SetupTokenError> {
    if store.has_owner()? {
        return Err(SetupTokenError::OwnerExists);
    }
    let mut buf = [0u8; 24];
    rand::rng().fill(&mut buf[..]);
    let token = URL_SAFE_NO_PAD.encode(buf);
    let expires_at = now.saturating_add(SETUP_TOKEN_TTL_SECS);
    store.set_admin_setting(
        SETUP_TOKEN_SETTING,
        &format!("{}:{expires_at}", hash_token(&token)),
        crate::db_time(now),
    )?;
    Ok(token)
}

/// Whether `candidate` is the current, unexpired setup token.
pub(crate) fn verify_setup_token(
    store: &Store,
    candidate: &str,
    now: u64,
) -> Result<bool, StoreError> {
    let candidate = candidate.trim();
    if candidate.is_empty() {
        return Ok(false);
    }
    let Some(stored) = store.get_admin_setting(SETUP_TOKEN_SETTING)? else {
        return Ok(false);
    };
    let Some((hash, expires_at)) = stored.split_once(':') else {
        return Ok(false);
    };
    let Ok(expires_at) = expires_at.parse::<u64>() else {
        return Ok(false);
    };
    if now >= expires_at {
        return Ok(false);
    }
    Ok(hash_token(candidate)
        .as_bytes()
        .ct_eq(hash.as_bytes())
        .into())
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_token_verifies_until_it_expires() {
        let store = Store::open_in_memory().expect("store");
        let token = issue_setup_token(&store, 1_000).expect("issue");
        assert!(verify_setup_token(&store, &token, 1_000).expect("verify"));
        assert!(verify_setup_token(&store, &format!(" {token}\n"), 1_001).expect("verify"));
        assert!(!verify_setup_token(&store, &token, 1_000 + SETUP_TOKEN_TTL_SECS).expect("verify"));
    }

    #[test]
    fn wrong_empty_or_missing_tokens_are_rejected() {
        let store = Store::open_in_memory().expect("store");
        assert!(!verify_setup_token(&store, "anything", 1).expect("verify"));
        let token = issue_setup_token(&store, 1).expect("issue");
        assert!(!verify_setup_token(&store, "", 1).expect("verify"));
        assert!(!verify_setup_token(&store, "wrong", 1).expect("verify"));
        assert!(verify_setup_token(&store, &token, 1).expect("verify"));
    }

    #[test]
    fn a_new_token_replaces_the_previous_one() {
        let store = Store::open_in_memory().expect("store");
        let first = issue_setup_token(&store, 1).expect("issue");
        let second = issue_setup_token(&store, 2).expect("issue");
        assert_ne!(first, second);
        assert!(!verify_setup_token(&store, &first, 3).expect("verify"));
        assert!(verify_setup_token(&store, &second, 3).expect("verify"));
    }

    #[test]
    fn no_token_once_an_owner_exists() {
        let store = Store::open_in_memory().expect("store");
        let token = issue_setup_token(&store, 1).expect("issue");
        store
            .complete_initial_setup("owner@example.com", "{}", 2)
            .expect("setup");
        assert!(matches!(
            issue_setup_token(&store, 3),
            Err(SetupTokenError::OwnerExists)
        ));
        assert!(!verify_setup_token(&store, &token, 3).expect("verify"));
    }

    #[test]
    fn malformed_stored_values_are_rejected() {
        let store = Store::open_in_memory().expect("store");
        for value in ["", "nocolon", "abc:notanumber"] {
            store
                .set_admin_setting(SETUP_TOKEN_SETTING, value, 1)
                .expect("set");
            assert!(!verify_setup_token(&store, "abc", 0).expect("verify"));
        }
    }
}
