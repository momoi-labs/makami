//! Restricted `/app` (magic-link allowlist) and `/admin` (staff password) PostgreSQL 19 store kit.

use std::fmt;
use std::time::Duration;

use chrono::{DateTime, Utc};
use http::HeaderMap;
use sqlx::PgPool;
use sqlx::migrate::Migrator;
use thiserror::Error;
use uuid::Uuid;

use crate::cookie::{CookieError, CookiePromotions, SessionCookie};
use crate::postgres::ops::{
    OpsError, SessionTable, purge_expired_sessions, replace_session_in, revoke_all_for_subject,
    revoke_session_hashes,
};
use crate::token::{hash_token, is_valid_token, new_token};

#[cfg(feature = "password")]
use crate::password::{
    DUMMY_HASH, PasswordError, PasswordLimiter, PasswordPolicy, PasswordPool, RateLimited,
    generate_temp_password, normalize_username,
};
#[cfg(feature = "password")]
use std::net::IpAddr;
#[cfg(feature = "password")]
use std::sync::Arc;

/// Raw PostgreSQL 19 DDL for the `/app` + `/admin` store kit.
///
/// Embed this into your application's numbered migrations if you manage a
/// single `_sqlx_migrations` table, or run [`migrator`] directly for standalone
/// schemas and tests.
pub const SCHEMA_SQL: &str = include_str!("../../migrations/0001_makami_auth.sql");

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Embedded SQLx [`Migrator`] for `migrations/0001_makami_auth.sql`.
#[must_use]
pub fn migrator() -> &'static Migrator {
    &MIGRATOR
}

/// Maximum accepted character length for an `/app` account display name.
pub const MAX_ACCOUNT_NAME_LEN: usize = 80;

/// Errors returned by [`AppStore`] and [`AdminStore`].
#[derive(Debug, Error)]
pub enum StoreError {
    /// Email failed normalization or validation.
    #[error("invalid email address")]
    InvalidEmail,
    /// Username failed normalization or validation.
    #[error("invalid username")]
    InvalidUsername,
    /// Display name is empty or exceeds [`MAX_ACCOUNT_NAME_LEN`].
    #[error("invalid display name")]
    InvalidName,
    /// Unique record (email or username) already exists.
    #[error("record already exists")]
    Conflict,
    /// Referenced account or admin user does not exist (or is disabled).
    #[error("record not found")]
    NotFound,
    /// Password policy rejected a newly chosen password.
    #[cfg(feature = "password")]
    #[error(transparent)]
    Password(#[from] PasswordError),
    /// Password login hit [`PasswordLimiter`] backoff or single-flight limit.
    #[cfg(feature = "password")]
    #[error(transparent)]
    RateLimited(#[from] RateLimited),
    /// Low-level session operation failed.
    #[error(transparent)]
    Ops(#[from] OpsError),
    /// Cookie header serialization failed.
    #[error(transparent)]
    Cookie(#[from] CookieError),
    /// Database error from SQLx.
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

/// Authenticated `/app` account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// UUIDv7 account identifier.
    pub id: Uuid,
    /// Normalized lowercase email.
    pub email: String,
    /// Optional user-provided display name.
    pub name: Option<String>,
    /// Whether this account is currently allowed to sign in.
    pub allowed: bool,
}

/// Summary row returned when staff list `/app` accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    /// UUIDv7 account identifier.
    pub id: Uuid,
    /// Normalized lowercase email.
    pub email: String,
    /// Optional user-provided display name.
    pub name: Option<String>,
    /// Whether this account is currently allowed to sign in.
    pub allowed: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Staff username that added this account, if any.
    pub created_by: Option<String>,
}

/// Result of requesting a one-time `/app` magic login link.
#[derive(Clone, PartialEq, Eq)]
pub enum CreateLinkOutcome {
    /// A fresh one-time link was created and is ready to dispatch via email.
    Created {
        /// Owning account ID.
        account_id: Uuid,
        /// Normalized recipient email.
        email: String,
        /// Raw 64-char hex token to embed in the magic link URL.
        token: String,
        /// Expiry timestamp recorded in PostgreSQL.
        expires_at: DateTime<Utc>,
    },
    /// Email is not present on the allowlist.
    Unknown,
    /// Account exists on the allowlist but is currently blocked (`allowed = false`).
    Blocked,
    /// Another link was issued for this account within the cooldown window.
    Cooldown,
}

impl fmt::Debug for CreateLinkOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created {
                account_id,
                email,
                token: _,
                expires_at,
            } => f
                .debug_struct("Created")
                .field("account_id", account_id)
                .field("email", email)
                .field("token", &"[REDACTED]")
                .field("expires_at", expires_at)
                .finish(),
            Self::Unknown => f.write_str("Unknown"),
            Self::Blocked => f.write_str("Blocked"),
            Self::Cooldown => f.write_str("Cooldown"),
        }
    }
}

/// Non-destructive preview metadata for an unspent, unexpired login link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPreview {
    /// Owning account ID.
    pub account_id: Uuid,
    /// Account email.
    pub email: String,
    /// Optional display name.
    pub name: Option<String>,
    /// Link expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

/// PostgreSQL 19 store for `/app` magic-link allowlist accounts and sessions.
#[derive(Clone)]
pub struct AppStore {
    pool: PgPool,
}

impl AppStore {
    /// Construct an [`AppStore`] backed by `pool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Underlying connection pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Add a new allowed email to the `/app` allowlist.
    pub async fn add_account(
        &self,
        raw_email: &str,
        created_by: Option<Uuid>,
    ) -> Result<Account, StoreError> {
        let email = normalize_email_internal(raw_email)?;
        let row: Option<(Uuid, String, Option<String>, bool)> = sqlx::query_as(
            "INSERT INTO accounts (email, created_by) VALUES ($1, $2) \
             ON CONFLICT (email) DO NOTHING \
             RETURNING id, email, name, allowed",
        )
        .bind(&email)
        .bind(created_by)
        .fetch_optional(&self.pool)
        .await?;
        let (id, email, name, allowed) = row.ok_or(StoreError::Conflict)?;
        Ok(Account {
            id,
            email,
            name,
            allowed,
        })
    }

    /// List all `/app` allowlist accounts newest first.
    pub async fn list_accounts(&self) -> Result<Vec<AccountSummary>, StoreError> {
        type Row = (
            Uuid,
            String,
            Option<String>,
            bool,
            DateTime<Utc>,
            Option<String>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT a.id, a.email, a.name, a.allowed, a.created_at, u.username \
                 FROM accounts a \
                 LEFT JOIN admin_users u ON u.id = a.created_by \
                 ORDER BY a.created_at DESC, a.id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, email, name, allowed, created_at, created_by)| AccountSummary {
                    id,
                    email,
                    name,
                    allowed,
                    created_at,
                    created_by,
                },
            )
            .collect())
    }

    /// Allow or block an `/app` account.
    ///
    /// Blocking (`allowed = false`) immediately revokes all active sessions and
    /// invalidates unspent login links for the account inside the same transaction.
    pub async fn set_account_allowed(
        &self,
        account_id: Uuid,
        allowed: bool,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query("UPDATE accounts SET allowed = $1 WHERE id = $2")
            .bind(allowed)
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        if updated.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        if !allowed {
            revoke_all_for_subject(&mut tx, &SessionTable::APP, account_id).await?;
            sqlx::query(
                "UPDATE login_links SET spent_at = clock_timestamp() \
                 WHERE account_id = $1 AND spent_at IS NULL",
            )
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Update an account's display name (collapsing consecutive whitespace).
    pub async fn set_account_name(
        &self,
        account_id: Uuid,
        raw_name: &str,
    ) -> Result<Account, StoreError> {
        let cleaned: String = raw_name.split_whitespace().collect::<Vec<_>>().join(" ");
        let char_len = cleaned.chars().count();
        if char_len == 0 || char_len > MAX_ACCOUNT_NAME_LEN {
            return Err(StoreError::InvalidName);
        }
        let row: Option<(Uuid, String, Option<String>, bool)> = sqlx::query_as(
            "UPDATE accounts SET name = $1 WHERE id = $2 \
             RETURNING id, email, name, allowed",
        )
        .bind(&cleaned)
        .bind(account_id)
        .fetch_optional(&self.pool)
        .await?;
        let (id, email, name, allowed) = row.ok_or(StoreError::NotFound)?;
        Ok(Account {
            id,
            email,
            name,
            allowed,
        })
    }

    /// Issue a one-time login link for an allowed account while enforcing `cooldown`.
    ///
    /// Opportunistically prunes expired rows from `login_links`.
    pub async fn create_login_link(
        &self,
        raw_email: &str,
        ttl: Duration,
        cooldown: Duration,
    ) -> Result<CreateLinkOutcome, StoreError> {
        let email = normalize_email_internal(raw_email)?;
        let mut tx = self.pool.begin().await?;
        let account: Option<(Uuid, bool)> =
            sqlx::query_as("SELECT id, allowed FROM accounts WHERE email = $1 FOR NO KEY UPDATE")
                .bind(&email)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((account_id, allowed)) = account else {
            return Ok(CreateLinkOutcome::Unknown);
        };
        if !allowed {
            return Ok(CreateLinkOutcome::Blocked);
        }
        if !cooldown.is_zero() {
            let recent: Option<i32> = sqlx::query_scalar(
                "SELECT 1 FROM login_links \
                 WHERE account_id = $1 AND created_at > clock_timestamp() - make_interval(secs => $2) \
                 LIMIT 1",
            )
            .bind(account_id)
            .bind(cooldown.as_secs_f64())
            .fetch_optional(&mut *tx)
            .await?;
            if recent.is_some() {
                return Ok(CreateLinkOutcome::Cooldown);
            }
        }
        sqlx::query("DELETE FROM login_links WHERE expires_at <= clock_timestamp()")
            .execute(&mut *tx)
            .await?;
        let token = new_token();
        let token_hash = hash_token(&token);
        let expires_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO login_links (account_id, token_hash, expires_at, created_at) \
             VALUES ($1, $2, clock_timestamp() + make_interval(secs => $3), clock_timestamp()) \
             RETURNING expires_at",
        )
        .bind(account_id)
        .bind(token_hash.as_slice())
        .bind(ttl.as_secs_f64())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(CreateLinkOutcome::Created {
            account_id,
            email,
            token,
            expires_at,
        })
    }

    /// Inspect an unspent login link without spending it (safe against email scanners).
    pub async fn preview_login_link(&self, token: &str) -> Result<Option<LinkPreview>, StoreError> {
        if !is_valid_token(token) {
            return Ok(None);
        }
        let token_hash = hash_token(token);
        let row: Option<(Uuid, String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
            "SELECT a.id, a.email, a.name, l.expires_at \
             FROM login_links l \
             JOIN accounts a ON a.id = l.account_id \
             WHERE l.token_hash = $1 AND l.spent_at IS NULL \
               AND l.expires_at > clock_timestamp() AND a.allowed",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.map(|(account_id, email, name, expires_at)| LinkPreview {
                account_id,
                email,
                name,
                expires_at,
            }),
        )
    }

    /// Atomically redeem a one-time login link using `clock_timestamp()` and issue
    /// a fresh `/app` session cookie.
    pub async fn redeem_login_link(
        &self,
        token: &str,
        incoming_headers: &HeaderMap,
        cookie: &SessionCookie,
        session_ttl: Duration,
    ) -> Result<Option<(Account, HeaderMap)>, StoreError> {
        if !is_valid_token(token) {
            return Ok(None);
        }
        let token_hash = hash_token(token);
        let mut tx = self.pool.begin().await?;
        let link_account: Option<Uuid> =
            sqlx::query_scalar("SELECT account_id FROM login_links WHERE token_hash = $1")
                .bind(token_hash.as_slice())
                .fetch_optional(&mut *tx)
                .await?;
        let Some(account_id) = link_account else {
            return Ok(None);
        };
        let account_row: Option<(Uuid, String, Option<String>, bool)> = sqlx::query_as(
            "SELECT id, email, name, allowed FROM accounts \
             WHERE id = $1 AND allowed FOR SHARE",
        )
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((id, email, name, allowed)) = account_row else {
            return Ok(None);
        };
        let locked_link: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM login_links \
             WHERE token_hash = $1 AND account_id = $2 \
             FOR UPDATE",
        )
        .bind(token_hash.as_slice())
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(link_id) = locked_link else {
            return Ok(None);
        };
        let spent: Option<Uuid> = sqlx::query_scalar(
            "UPDATE login_links SET spent_at = clock_timestamp() \
             WHERE id = $1 AND spent_at IS NULL AND expires_at > clock_timestamp() \
             RETURNING id",
        )
        .bind(link_id)
        .fetch_optional(&mut *tx)
        .await?;
        if spent.is_none() {
            return Ok(None);
        }
        purge_expired_sessions(&mut tx, &SessionTable::APP).await?;
        let cookies = replace_session_in(
            &mut tx,
            &SessionTable::APP,
            incoming_headers,
            cookie,
            id,
            session_ttl,
        )
        .await?;
        tx.commit().await?;
        Ok(Some((
            Account {
                id,
                email,
                name,
                allowed,
            },
            cookies,
        )))
    }

    /// Resolve an active `/app` account from incoming `Cookie` headers and queue
    /// `__Host-` promotion when applicable.
    pub async fn authenticate_session(
        &self,
        headers: &HeaderMap,
        cookie: &SessionCookie,
        promotions: Option<&CookiePromotions>,
    ) -> Result<Option<Account>, StoreError> {
        let Some(extracted) = cookie.extract(headers) else {
            return Ok(None);
        };
        let token_hash = hash_token(&extracted.token);
        type Row = (Uuid, String, Option<String>, bool, DateTime<Utc>);
        let row: Option<Row> = sqlx::query_as(
            "SELECT a.id, a.email, a.name, a.allowed, s.expires_at \
             FROM sessions s \
             JOIN accounts a ON a.id = s.account_id \
             WHERE s.token_hash = $1 AND s.expires_at > now() AND a.allowed",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some((id, email, name, allowed, expires_at)) = row else {
            return Ok(None);
        };
        if !extracted.from_host_cookie
            && let Some(promotions) = promotions
            && let Ok(remaining) = (expires_at - Utc::now()).to_std()
        {
            promotions.record(cookie, extracted.token, remaining);
        }
        Ok(Some(Account {
            id,
            email,
            name,
            allowed,
        }))
    }

    /// Revoke all `/app` sessions present in `headers` and return clearing `Set-Cookie` headers.
    pub async fn logout(
        &self,
        headers: &HeaderMap,
        cookie: &SessionCookie,
    ) -> Result<HeaderMap, StoreError> {
        let hashes = cookie.extract_all_hashes(headers);
        if !hashes.is_empty() {
            let mut conn = self.pool.acquire().await?;
            revoke_session_hashes(&mut conn, &SessionTable::APP, &hashes).await?;
        }
        Ok(cookie.clear_headers()?)
    }
}

/// Authenticated `/admin` staff user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUser {
    /// UUIDv7 staff identifier.
    pub id: Uuid,
    /// Normalized lowercase username.
    pub username: String,
    /// `true` while the staff user still holds their one-time temporary password.
    pub must_change_password: bool,
}

/// Summary row returned when listing `/admin` staff users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUserSummary {
    /// UUIDv7 staff identifier.
    pub id: Uuid,
    /// Normalized lowercase username.
    pub username: String,
    /// Whether the user has not yet replaced their temporary password.
    pub password_temporary: bool,
    /// When the staff user was disabled, if applicable.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Newly created `/admin` staff account with its one-time temporary password.
#[cfg(feature = "password")]
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedAdmin {
    /// UUIDv7 staff identifier.
    pub id: Uuid,
    /// Normalized lowercase username.
    pub username: String,
    /// One-time 16-character URL-safe temporary password (returned once).
    pub temporary_password: String,
}

#[cfg(feature = "password")]
impl fmt::Debug for CreatedAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedAdmin")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("temporary_password", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of an `/admin` staff password login attempt.
#[cfg(feature = "password")]
pub enum AdminLoginOutcome {
    /// Credentials verified and revalidated under row lock; session cookies issued.
    Authenticated {
        /// Authenticated staff user.
        user: AdminUser,
        /// `Set-Cookie` headers for the new session.
        cookies: HeaderMap,
    },
    /// Unknown username, wrong password, or account changed/disabled concurrently.
    InvalidCredentials,
}

#[cfg(feature = "password")]
impl fmt::Debug for AdminLoginOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authenticated { user, cookies: _ } => f
                .debug_struct("Authenticated")
                .field("user", user)
                .field("cookies", &"[REDACTED]")
                .finish(),
            Self::InvalidCredentials => f.write_str("InvalidCredentials"),
        }
    }
}

/// Which existing `admin_sessions` to keep when rotating a staff password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRetention {
    /// Revoke every session except the one matching this SHA-256 token hash.
    KeepOnly([u8; 32]),
    /// Revoke every existing session for the staff user.
    RevokeAll,
}

/// PostgreSQL 19 store for `/admin` staff users and sessions.
#[derive(Clone)]
pub struct AdminStore {
    pool: PgPool,
}

impl AdminStore {
    /// Construct an [`AdminStore`] backed by `pool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Underlying connection pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// List all staff accounts ordered by username.
    pub async fn list_admin_users(&self) -> Result<Vec<AdminUserSummary>, StoreError> {
        type Row = (Uuid, String, bool, Option<DateTime<Utc>>, DateTime<Utc>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, username, password_temporary, disabled_at, created_at \
             FROM admin_users ORDER BY username",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, username, password_temporary, disabled_at, created_at)| AdminUserSummary {
                    id,
                    username,
                    password_temporary,
                    disabled_at,
                    created_at,
                },
            )
            .collect())
    }

    /// Disable a staff user and immediately revoke all of their `admin_sessions`.
    pub async fn disable_admin_user(&self, admin_id: Uuid) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE admin_users SET disabled_at = COALESCE(disabled_at, now()) WHERE id = $1",
        )
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        revoke_all_for_subject(&mut tx, &SessionTable::ADMIN, admin_id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Resolve an active `/admin` staff user from incoming `Cookie` headers and
    /// queue `__Host-` promotion when applicable.
    pub async fn authenticate_session(
        &self,
        headers: &HeaderMap,
        cookie: &SessionCookie,
        promotions: Option<&CookiePromotions>,
    ) -> Result<Option<AdminUser>, StoreError> {
        let Some(extracted) = cookie.extract(headers) else {
            return Ok(None);
        };
        let token_hash = hash_token(&extracted.token);
        let row: Option<(Uuid, String, bool, DateTime<Utc>)> = sqlx::query_as(
            "SELECT u.id, u.username, u.password_temporary, s.expires_at \
             FROM admin_sessions s \
             JOIN admin_users u ON u.id = s.admin_user_id \
             WHERE s.token_hash = $1 AND s.expires_at > now() AND u.disabled_at IS NULL",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some((id, username, must_change_password, expires_at)) = row else {
            return Ok(None);
        };
        if !extracted.from_host_cookie
            && let Some(promotions) = promotions
            && let Ok(remaining) = (expires_at - Utc::now()).to_std()
        {
            promotions.record(cookie, extracted.token, remaining);
        }
        Ok(Some(AdminUser {
            id,
            username,
            must_change_password,
        }))
    }

    /// Revoke all `/admin` sessions present in `headers` and return clearing `Set-Cookie` headers.
    pub async fn logout(
        &self,
        headers: &HeaderMap,
        cookie: &SessionCookie,
    ) -> Result<HeaderMap, StoreError> {
        let hashes = cookie.extract_all_hashes(headers);
        if !hashes.is_empty() {
            let mut conn = self.pool.acquire().await?;
            revoke_session_hashes(&mut conn, &SessionTable::ADMIN, &hashes).await?;
        }
        Ok(cookie.clear_headers()?)
    }

    /// Create a staff user with a generated one-time temporary password (`password_temporary = true`).
    #[cfg(feature = "password")]
    pub async fn create_admin_user(
        &self,
        pw_pool: &PasswordPool,
        raw_username: &str,
    ) -> Result<CreatedAdmin, StoreError> {
        let username = normalize_username(raw_username).map_err(|_| StoreError::InvalidUsername)?;
        let temporary_password = generate_temp_password();
        let hash = pw_pool.hash(temporary_password.clone()).await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO admin_users (username, password_hash, password_temporary) \
             VALUES ($1, $2, true) \
             ON CONFLICT (username) DO NOTHING \
             RETURNING id",
        )
        .bind(&username)
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await?;
        let id = id.ok_or(StoreError::Conflict)?;
        Ok(CreatedAdmin {
            id,
            username,
            temporary_password,
        })
    }

    /// Idempotently seed a staff user with a permanent password (`password_temporary = false`).
    ///
    /// Returns `Ok(Some(id))` if inserted, or `Ok(None)` if `username` already exists.
    #[cfg(feature = "password")]
    pub async fn seed_admin_user(
        &self,
        pw_pool: &PasswordPool,
        raw_username: &str,
        password: &str,
        policy: PasswordPolicy,
    ) -> Result<Option<Uuid>, StoreError> {
        let username = normalize_username(raw_username).map_err(|_| StoreError::InvalidUsername)?;
        policy.validate(password)?;
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM admin_users WHERE username = $1")
                .bind(&username)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_some() {
            return Ok(None);
        }
        let hash = pw_pool.hash(password.to_owned()).await?;
        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO admin_users (username, password_hash, password_temporary) \
             VALUES ($1, $2, false) \
             ON CONFLICT (username) DO NOTHING \
             RETURNING id",
        )
        .bind(&username)
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(inserted)
    }

    /// Verify a staff login with bounded Argon2id + [`PasswordLimiter`], then revalidate
    /// `(id, username, password_hash, disabled_at IS NULL)` under `FOR NO KEY UPDATE` before
    /// consuming any temporary password and issuing a session.
    #[cfg(feature = "password")]
    #[allow(clippy::too_many_arguments)]
    pub async fn login(
        &self,
        pw_pool: &PasswordPool,
        limiter: Arc<PasswordLimiter>,
        raw_username: &str,
        password: String,
        client_ip: Option<IpAddr>,
        incoming_headers: &HeaderMap,
        cookie: &SessionCookie,
        session_ttl: Duration,
    ) -> Result<AdminLoginOutcome, StoreError> {
        let username = raw_username.trim().to_ascii_lowercase();
        let row: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, password_hash FROM admin_users \
             WHERE username = $1 AND disabled_at IS NULL",
        )
        .bind(&username)
        .fetch_optional(&self.pool)
        .await?;
        let stored = row.as_ref().map(|(_, hash)| hash.clone());
        let valid = pw_pool
            .verify_limited(
                limiter,
                username.clone(),
                client_ip,
                password,
                stored.clone(),
            )
            .await
            .map_err(|err| match err {
                PasswordError::RateLimited(rl) => StoreError::RateLimited(rl),
                other => StoreError::Password(other),
            })?;
        let (Some((id, stored_hash)), true) = (row, valid) else {
            return Ok(AdminLoginOutcome::InvalidCredentials);
        };

        let mut tx = self.pool.begin().await?;
        let revalidated: Option<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT id, username, password_temporary FROM admin_users \
             WHERE id = $1 AND username = $2 AND password_hash = $3 AND disabled_at IS NULL \
             FOR NO KEY UPDATE",
        )
        .bind(id)
        .bind(&username)
        .bind(&stored_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((id, username, must_change_password)) = revalidated else {
            return Ok(AdminLoginOutcome::InvalidCredentials);
        };
        if must_change_password {
            sqlx::query(
                "UPDATE admin_users SET password_hash = $1 \
                 WHERE id = $2 AND password_hash = $3 AND password_temporary = true",
            )
            .bind(DUMMY_HASH)
            .bind(id)
            .bind(&stored_hash)
            .execute(&mut *tx)
            .await?;
        }

        purge_expired_sessions(&mut tx, &SessionTable::ADMIN).await?;
        let cookies = replace_session_in(
            &mut tx,
            &SessionTable::ADMIN,
            incoming_headers,
            cookie,
            id,
            session_ttl,
        )
        .await?;
        tx.commit().await?;
        Ok(AdminLoginOutcome::Authenticated {
            user: AdminUser {
                id,
                username,
                must_change_password,
            },
            cookies,
        })
    }

    /// Replace a staff user's password (clearing `password_temporary`) and apply `retention`.
    #[cfg(feature = "password")]
    pub async fn set_password(
        &self,
        pw_pool: &PasswordPool,
        admin_id: Uuid,
        new_password: String,
        policy: PasswordPolicy,
        retention: SessionRetention,
    ) -> Result<(), StoreError> {
        policy.validate(&new_password)?;
        let hash = pw_pool.hash(new_password).await?;
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE admin_users SET password_hash = $1, password_temporary = false \
             WHERE id = $2 AND disabled_at IS NULL",
        )
        .bind(&hash)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        match retention {
            SessionRetention::KeepOnly(keep_hash) => {
                sqlx::query(
                    "DELETE FROM admin_sessions \
                     WHERE admin_user_id = $1 AND token_hash <> $2",
                )
                .bind(admin_id)
                .bind(keep_hash.as_slice())
                .execute(&mut *tx)
                .await?;
            }
            SessionRetention::RevokeAll => {
                revoke_all_for_subject(&mut tx, &SessionTable::ADMIN, admin_id).await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }
}

fn normalize_email_internal(raw: &str) -> Result<String, StoreError> {
    let email = raw.trim().to_lowercase();
    if email.is_empty() || email.len() > 254 || email.chars().any(char::is_whitespace) {
        return Err(StoreError::InvalidEmail);
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(StoreError::InvalidEmail);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(StoreError::InvalidEmail);
    }
    Ok(email)
}
