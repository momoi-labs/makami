//! PostgreSQL 19 authentication primitives and restricted `/app` + `/admin` store kit.
//!
//! - [`ops`]: schema-agnostic session insertion, revocation, replacement, and
//!   expiry cleanup for applications with custom schemas.
//! - [`store`]: turnkey [`store::AppStore`] (magic-link allowlist) and
//!   [`store::AdminStore`] (staff password + temporary password forced change)
//!   backed by `migrations/0001_makami_auth.sql`.

pub mod ops;
pub mod store;

pub use ops::{
    IssuedSession, OpsError, SessionTable, insert_session, purge_expired_sessions,
    replace_session_in, revoke_all_for_subject, revoke_session_hashes,
};
pub use store::{
    Account, AccountSummary, AdminStore, AdminUser, AdminUserSummary, AppStore, CreateLinkOutcome,
    LinkPreview, SCHEMA_SQL, SessionRetention, StoreError, migrator,
};

#[cfg(feature = "password")]
pub use store::{AdminLoginOutcome, CreatedAdmin};
