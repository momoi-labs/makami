//! Authentication and HTTP security primitives for Rust web services.
//!
//! `makami` is organized around opt-in Cargo features so minimal consumers pay
//! only for what they use:
//!
//! - `token` (default): CSPRNG 32-byte hex tokens and SHA-256 hashing.
//! - `cookie` (default): multi-cookie [`cookie::SessionCookie`] and `__Host-` promotion.
//! - `password`: Argon2id [`password::PasswordPool`], backoff limiter, and policy helpers.
//! - `axum`: trusted proxy IP resolution, configurable route/mail limits, and protection middleware.
//! - `mail`: Resend, SMTP, Stdout, and in-memory test mailers with fail-fast HTTPS validation.
//! - `postgres`: PostgreSQL 19 session primitives and restricted `/app` + `/admin` store kit.

#[cfg(feature = "axum")]
pub mod axum;
#[cfg(feature = "cookie")]
pub mod cookie;
#[cfg(feature = "mail")]
pub mod mail;
#[cfg(feature = "password")]
pub mod password;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "token")]
pub mod token;
