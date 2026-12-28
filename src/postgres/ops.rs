//! Schema-agnostic PostgreSQL 19 session operations.
//!
//! Designed for applications with custom account schemas (such as multi-tenant
//! or role-scoped apps) that still want Makami's hashed session storage,
//! dual-cookie revocation, and `__Host-` replacement semantics.

use std::fmt;
use std::time::Duration;

use http::HeaderMap;
use sqlx::PgConnection;
use thiserror::Error;
use uuid::Uuid;

use crate::cookie::{CookieError, SessionCookie};
use crate::token::{hash_token, new_token};

/// Errors returned by low-level PostgreSQL session operations.
#[derive(Debug, Error)]
pub enum OpsError {
    /// Table or column name failed strict ASCII SQL identifier validation.
    #[error("invalid SQL identifier `{0}`")]
    InvalidIdentifier(String),
    /// Database error from SQLx.
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    /// Cookie header serialization error.
    #[error(transparent)]
    Cookie(#[from] CookieError),
}

/// Validated SQL table and column descriptor for a hashed session table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTable {
    table: &'static str,
    token_hash_col: &'static str,
    subject_col: &'static str,
    expires_at_col: &'static str,
}

impl SessionTable {
    /// Default `/app` sessions table shipped by [`crate::postgres::store`].
    pub const APP: Self = Self {
        table: "sessions",
        token_hash_col: "token_hash",
        subject_col: "account_id",
        expires_at_col: "expires_at",
    };

    /// Default `/admin` sessions table shipped by [`crate::postgres::store`].
    pub const ADMIN: Self = Self {
        table: "admin_sessions",
        token_hash_col: "token_hash",
        subject_col: "admin_user_id",
        expires_at_col: "expires_at",
    };

    /// Construct a descriptor for a custom session table, validating every SQL identifier.
    pub fn new(
        table: &'static str,
        token_hash_col: &'static str,
        subject_col: &'static str,
        expires_at_col: &'static str,
    ) -> Result<Self, OpsError> {
        for ident in [table, token_hash_col, subject_col, expires_at_col] {
            validate_identifier(ident)?;
        }
        Ok(Self {
            table,
            token_hash_col,
            subject_col,
            expires_at_col,
        })
    }

    /// Table name.
    #[must_use]
    pub const fn table(&self) -> &'static str {
        self.table
    }
}

fn validate_identifier(ident: &str) -> Result<(), OpsError> {
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        return Err(OpsError::InvalidIdentifier(ident.to_owned()));
    };
    let valid_first = first.is_ascii_lowercase() || first == b'_';
    let valid_rest = bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid_first || !valid_rest {
        return Err(OpsError::InvalidIdentifier(ident.to_owned()));
    }
    Ok(())
}

/// Newly created session token and its persisted SHA-256 digest.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedSession {
    /// Raw 64-char hex token to place into `Set-Cookie`.
    pub token: String,
    /// SHA-256 digest stored in PostgreSQL.
    pub token_hash: [u8; 32],
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
            .field("token", &"[REDACTED]")
            .field("token_hash", &self.token_hash)
            .finish()
    }
}

/// Insert a fresh hashed session for `subject_id` expiring after `ttl`.
pub async fn insert_session(
    conn: &mut PgConnection,
    table: &SessionTable,
    subject_id: Uuid,
    ttl: Duration,
) -> Result<IssuedSession, OpsError> {
    let token = new_token();
    let token_hash = hash_token(&token);
    let sql = format!(
        "INSERT INTO {} ({}, {}, {}) VALUES ($1, $2, now() + make_interval(secs => $3))",
        table.table, table.token_hash_col, table.subject_col, table.expires_at_col
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(token_hash.as_slice())
        .bind(subject_id)
        .bind(ttl.as_secs_f64())
        .execute(conn)
        .await?;
    Ok(IssuedSession { token, token_hash })
}

/// Delete all session rows matching any digest in `hashes`.
pub async fn revoke_session_hashes(
    conn: &mut PgConnection,
    table: &SessionTable,
    hashes: &[[u8; 32]],
) -> Result<u64, OpsError> {
    if hashes.is_empty() {
        return Ok(0);
    }
    let raw: Vec<Vec<u8>> = hashes.iter().map(|h| h.to_vec()).collect();
    let sql = format!(
        "DELETE FROM {} WHERE {} = ANY($1)",
        table.table, table.token_hash_col
    );
    let result = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(raw)
        .execute(conn)
        .await?;
    Ok(result.rows_affected())
}

/// Delete every session belonging to `subject_id`.
pub async fn revoke_all_for_subject(
    conn: &mut PgConnection,
    table: &SessionTable,
    subject_id: Uuid,
) -> Result<u64, OpsError> {
    let sql = format!(
        "DELETE FROM {} WHERE {} = $1",
        table.table, table.subject_col
    );
    let result = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(subject_id)
        .execute(conn)
        .await?;
    Ok(result.rows_affected())
}

/// Delete expired rows from `table` opportunistically (no cron required).
pub async fn purge_expired_sessions(
    conn: &mut PgConnection,
    table: &SessionTable,
) -> Result<u64, OpsError> {
    let sql = format!(
        "DELETE FROM {} WHERE {} <= now()",
        table.table, table.expires_at_col
    );
    let result = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(conn).await?;
    Ok(result.rows_affected())
}

/// Revoke any sessions carried in `incoming_headers` for `cookie`, insert a new
/// hashed session for `subject_id`, and return `Set-Cookie` headers replacing the old cookie.
pub async fn replace_session_in(
    conn: &mut PgConnection,
    table: &SessionTable,
    incoming_headers: &HeaderMap,
    cookie: &SessionCookie,
    subject_id: Uuid,
    ttl: Duration,
) -> Result<HeaderMap, OpsError> {
    let existing = cookie.extract_all_hashes(incoming_headers);
    revoke_session_hashes(conn, table, &existing).await?;
    let issued = insert_session(conn, table, subject_id, ttl).await?;
    Ok(cookie.replace_headers(incoming_headers, &issued.token, ttl)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_custom_session_table_identifiers() {
        assert!(
            SessionTable::new("user_sessions", "token_hash", "account_id", "expires_at").is_ok()
        );
        assert!(
            SessionTable::new(
                "sessions; DROP TABLE users",
                "token_hash",
                "account_id",
                "expires_at"
            )
            .is_err()
        );
        assert!(SessionTable::new("1invalid", "token_hash", "account_id", "expires_at").is_err());
        assert!(SessionTable::new("UpperCase", "token_hash", "account_id", "expires_at").is_err());
    }
}
