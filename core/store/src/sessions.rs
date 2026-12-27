//! Admin sessions and WebAuthn user handles: what passgate keeps for the panel's sign-in.
//!
//! Tokens are stored as the SHA-256 of the cookie, never the cookie itself.

use rusqlite::{OptionalExtension, Row, TransactionBehavior, params};

use crate::{AdminUser, Store, StoreError, admin_user_row, with_role};

/// An admin session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSession {
    /// Public identifier; changes when the session is rotated.
    pub id: String,
    /// SHA-256 (hex) of the session cookie.
    pub token_hash: String,
    pub user_id: i64,
    pub csrf_token: String,
    pub created_at: i64,
    /// When the current cookie stops working: `ends_at`, or earlier in a session bound to a
    /// device, whose browser renews it.
    pub expires_at: i64,
    /// When the session ends, whatever happens.
    pub ends_at: i64,
    pub device: Option<SessionDevice>,
}

/// The device key a session is bound to (Device Bound Session Credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDevice {
    pub dbsc_id: String,
    /// Canonical JWK of the public key.
    pub key: Vec<u8>,
    pub alg: String,
}

/// A session's next cookie.
#[derive(Debug, Clone, Copy)]
pub struct NextToken<'a> {
    pub token_hash: &'a str,
    pub expires_at: i64,
    /// Until when the current cookie also works, for requests already under way.
    pub previous_until: i64,
}

const SESSION: &str = "SELECT id, token_hash, user_id, csrf_token, created_at, expires_at, \
                       ends_at, dbsc_id, dbsc_key, dbsc_alg FROM admin_sessions";

fn session(row: &Row<'_>) -> rusqlite::Result<AdminSession> {
    let dbsc: (Option<String>, Option<Vec<u8>>, Option<String>) =
        (row.get(7)?, row.get(8)?, row.get(9)?);
    Ok(AdminSession {
        id: row.get(0)?,
        token_hash: row.get(1)?,
        user_id: row.get(2)?,
        csrf_token: row.get(3)?,
        created_at: row.get(4)?,
        expires_at: row.get(5)?,
        ends_at: row.get(6)?,
        device: match dbsc {
            (Some(dbsc_id), Some(key), Some(alg)) => Some(SessionDevice { dbsc_id, key, alg }),
            _ => None,
        },
    })
}

impl Store {
    /// Inserts a new admin session and purges those that ended.
    pub fn create_admin_session(&self, s: &AdminSession) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM admin_sessions WHERE ends_at <= ?1",
            params![s.created_at],
        )?;
        tx.execute(
            "INSERT INTO admin_sessions \
             (id, token_hash, user_id, csrf_token, created_at, expires_at, ends_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                s.id,
                s.token_hash,
                s.user_id,
                s.csrf_token,
                s.created_at,
                s.expires_at,
                s.ends_at
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn one_admin_session(
        &self,
        condition: &str,
        value: &str,
    ) -> Result<Option<AdminSession>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                &format!("{SESSION} WHERE {condition}"),
                params![value],
                session,
            )
            .optional()?)
    }

    /// The session whose current cookie hashes to `token_hash`, expired or not.
    pub fn get_admin_session(&self, token_hash: &str) -> Result<Option<AdminSession>, StoreError> {
        self.one_admin_session("token_hash = ?1", token_hash)
    }

    /// The session whose previous cookie hashes to `token_hash`, while that still works.
    pub fn admin_session_by_previous_token(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<AdminSession>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                &format!("{SESSION} WHERE prev_token_hash = ?1 AND prev_token_expires_at > ?2"),
                params![token_hash, now],
                session,
            )
            .optional()?)
    }

    pub fn admin_session_by_id(&self, id: &str) -> Result<Option<AdminSession>, StoreError> {
        self.one_admin_session("id = ?1", id)
    }

    pub fn admin_session_by_dbsc_id(
        &self,
        dbsc_id: &str,
    ) -> Result<Option<AdminSession>, StoreError> {
        self.one_admin_session("dbsc_id = ?1", dbsc_id)
    }

    /// The sessions of a user that have not ended, newest first.
    pub fn admin_sessions_of(
        &self,
        user_id: i64,
        now: i64,
    ) -> Result<Vec<AdminSession>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{SESSION} WHERE user_id = ?1 AND ends_at > ?2 ORDER BY created_at DESC"
        ))?;
        let rows = stmt.query_map(params![user_id, now], session)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Binds a session to a device key and gives it its next cookie. `false` if the session
    /// is gone or already bound.
    pub fn bind_admin_session(
        &self,
        id: &str,
        device: &SessionDevice,
        next: NextToken<'_>,
    ) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_sessions SET prev_token_hash = token_hash, prev_token_expires_at = ?2, \
             token_hash = ?3, expires_at = ?4, dbsc_id = ?5, dbsc_key = ?6, dbsc_alg = ?7 \
             WHERE id = ?1 AND dbsc_id IS NULL",
            params![
                id,
                next.previous_until,
                next.token_hash,
                next.expires_at,
                device.dbsc_id,
                device.key,
                device.alg
            ],
        )?;
        Ok(changed == 1)
    }

    /// Gives a session bound to a device its next cookie.
    pub fn renew_admin_session(&self, id: &str, next: NextToken<'_>) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_sessions SET prev_token_hash = token_hash, prev_token_expires_at = ?2, \
             token_hash = ?3, expires_at = ?4 WHERE id = ?1 AND dbsc_id IS NOT NULL",
            params![id, next.previous_until, next.token_hash, next.expires_at],
        )?;
        Ok(changed == 1)
    }

    /// Changes a session's ID, cookie and CSRF token; the ones before stop working at once.
    pub fn rotate_admin_session(
        &self,
        old_id: &str,
        new_id: &str,
        token_hash: &str,
        csrf_token: &str,
        expires_at: i64,
    ) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_sessions SET id = ?2, token_hash = ?3, csrf_token = ?4, \
             expires_at = ?5, prev_token_hash = NULL, prev_token_expires_at = 0 WHERE id = ?1",
            params![old_id, new_id, token_hash, csrf_token, expires_at],
        )?;
        Ok(changed == 1)
    }

    pub fn delete_admin_session(&self, id: &str) -> Result<(), StoreError> {
        self.conn()
            .execute("DELETE FROM admin_sessions WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn delete_admin_sessions_of(&self, user_id: i64) -> Result<usize, StoreError> {
        Ok(self.conn().execute(
            "DELETE FROM admin_sessions WHERE user_id = ?1",
            params![user_id],
        )?)
    }

    pub fn purge_admin_sessions(&self, now: i64) -> Result<usize, StoreError> {
        Ok(self.conn().execute(
            "DELETE FROM admin_sessions WHERE ends_at <= ?1",
            params![now],
        )?)
    }

    // --- Users as passgate sees them ---------------------------------------

    pub fn get_admin_user_by_id(&self, id: i64) -> Result<Option<AdminUser>, StoreError> {
        self.conn()
            .query_row(
                "SELECT email, role, created_at, created_by, id FROM admin_users WHERE id = ?1",
                params![id],
                admin_user_row,
            )
            .optional()?
            .map(with_role)
            .transpose()
    }

    /// The WebAuthn user handle of a user: theirs, or the one their first passkey was
    /// registered with (passkeys from before handles were kept with the user).
    pub fn webauthn_handle(&self, user_id: i64) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT COALESCE(webauthn_handle, (SELECT p.user_uuid FROM admin_passkeys p \
                 WHERE p.email = admin_users.email ORDER BY p.id LIMIT 1)) \
                 FROM admin_users WHERE id = ?1",
                params![user_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Gives a user their WebAuthn user handle, if they have none yet.
    pub fn set_webauthn_handle(&self, user_id: i64, handle: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "UPDATE admin_users SET webauthn_handle = ?2 WHERE id = ?1 AND webauthn_handle IS NULL",
            params![user_id, handle],
        )?;
        Ok(())
    }

    /// The user a WebAuthn user handle belongs to, by any of their passkeys too.
    pub fn user_id_by_webauthn_handle(&self, handle: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id FROM admin_users WHERE webauthn_handle = ?1 \
                 UNION ALL \
                 SELECT u.id FROM admin_passkeys p JOIN admin_users u ON u.email = p.email \
                 WHERE p.user_uuid = ?1 LIMIT 1",
                params![handle],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Notes the device a passkey was just used from.
    pub fn set_admin_passkey_used_from(
        &self,
        credential_id: &str,
        device: &str,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "UPDATE admin_passkeys SET last_used_device = ?2 WHERE credential_id = ?1",
            params![credential_id, device],
        )?;
        Ok(())
    }
}
