//! Bounded Argon2id password hashing, backoff rate limiting, and policy helpers.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// Minimum recommended password length for staff and user-chosen passwords.
pub const DEFAULT_MIN_PASSWORD_LEN: usize = 12;

/// Upper bound on accepted password byte length to prevent Argon2id DoS.
pub const DEFAULT_MAX_PASSWORD_BYTES: usize = 1024;

/// Number of random bytes encoded into generated one-time temporary passwords (16 base64url chars).
pub const TEMP_PASSWORD_BYTES: usize = 12;

/// Valid Argon2id (`m=19456,t=2,p=1`) PHC string verified when an account is absent
/// or has no password so missing accounts match the timing of wrong passwords.
pub const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$bWFrYW1pLWR1bW15LXNsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Rate-limit rejection carrying the remaining wait duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("rate limited; retry after {}s", self.retry_after_secs())]
pub struct RateLimited {
    /// Duration until the caller may retry.
    pub retry_after: Duration,
}

impl RateLimited {
    /// Ceiling-rounded `Retry-After` header value in whole seconds.
    #[must_use]
    pub const fn retry_after_secs(&self) -> u64 {
        self.retry_after.as_secs()
            + if self.retry_after.subsec_nanos() != 0 {
                1
            } else {
                0
            }
    }
}

/// Errors produced by password hashing, verification, or policy validation.
#[derive(Debug, Error)]
pub enum PasswordError {
    /// All [`PasswordPool`] permits are currently occupied.
    #[error("password verification slots are busy")]
    Busy {
        /// Suggested `Retry-After` duration.
        retry_after: Duration,
    },
    /// Rejected by [`PasswordLimiter`] backoff or single-flight guard.
    #[error(transparent)]
    RateLimited(#[from] RateLimited),
    /// Password has fewer characters than required by [`PasswordPolicy`].
    #[error("password must be at least {min_len} characters")]
    TooShort {
        /// Minimum required character count.
        min_len: usize,
    },
    /// Password exceeds the configured maximum byte length.
    #[error("password must be at most {max_bytes} bytes")]
    TooLong {
        /// Maximum allowed byte length.
        max_bytes: usize,
    },
    /// Argon2id salt encoding or hashing failed.
    #[error("password hashing failed: {0}")]
    Hash(String),
    /// Blocking worker task panicked or was cancelled.
    #[error("password worker failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
}

/// Errors produced by username or email normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ValidationError {
    /// Username must be 2..=40 ASCII lowercase letters, digits, `.`, `_`, or `-`.
    #[error("invalid username")]
    InvalidUsername,
    /// Email failed basic syntax and length checks.
    #[error("invalid email")]
    InvalidEmail,
}

/// Password length policy for user-chosen passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Minimum character count (defaults to [`DEFAULT_MIN_PASSWORD_LEN`]).
    pub min_len: usize,
    /// Maximum byte length (defaults to [`DEFAULT_MAX_PASSWORD_BYTES`]).
    pub max_bytes: usize,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_len: DEFAULT_MIN_PASSWORD_LEN,
            max_bytes: DEFAULT_MAX_PASSWORD_BYTES,
        }
    }
}

impl PasswordPolicy {
    /// Validate a newly chosen password against this policy.
    pub fn validate(&self, password: &str) -> Result<(), PasswordError> {
        if password.len() > self.max_bytes {
            return Err(PasswordError::TooLong {
                max_bytes: self.max_bytes,
            });
        }
        if password.chars().count() < self.min_len {
            return Err(PasswordError::TooShort {
                min_len: self.min_len,
            });
        }
        Ok(())
    }
}

/// Generate a 16-character URL-safe temporary password (96 bits of entropy).
#[must_use]
pub fn generate_temp_password() -> String {
    let mut bytes = [0u8; TEMP_PASSWORD_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Trim, lowercase, and validate a staff username (`^[a-z0-9._-]{2,40}$`).
pub fn normalize_username(raw: &str) -> Result<String, ValidationError> {
    let username = raw.trim().to_ascii_lowercase();
    let valid = (2..=40).contains(&username.len())
        && username.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if valid {
        Ok(username)
    } else {
        Err(ValidationError::InvalidUsername)
    }
}

/// Trim, lowercase, and validate an email address.
pub fn normalize_email(raw: &str) -> Result<String, ValidationError> {
    let email = raw.trim().to_lowercase();
    if email.is_empty() || email.len() > 254 || email.chars().any(char::is_whitespace) {
        return Err(ValidationError::InvalidEmail);
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(ValidationError::InvalidEmail);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(ValidationError::InvalidEmail);
    }
    Ok(email)
}

/// Synchronously hash `password` with Argon2id default parameters and a fresh 16-byte salt.
pub fn hash_password_sync(password: &str) -> Result<String, PasswordError> {
    if password.len() > DEFAULT_MAX_PASSWORD_BYTES {
        return Err(PasswordError::TooLong {
            max_bytes: DEFAULT_MAX_PASSWORD_BYTES,
        });
    }
    let mut salt_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| PasswordError::Hash(format!("cannot encode salt: {e}")))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| PasswordError::Hash(format!("cannot hash password: {e}")))
}

/// Synchronously verify `password` against an Argon2id PHC string.
#[must_use]
pub fn verify_password_sync(password: &str, hash: &str) -> bool {
    if password.len() > DEFAULT_MAX_PASSWORD_BYTES {
        return false;
    }
    PasswordHash::new(hash).is_ok_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
}

/// Bounded executor that runs Argon2id work on Tokio's blocking pool without
/// allowing unbounded CPU or memory exhaustion.
#[derive(Clone)]
pub struct PasswordPool {
    slots: Arc<Semaphore>,
}

impl PasswordPool {
    /// Create a pool allowing at most `concurrency` simultaneous Argon2id operations.
    #[must_use]
    pub fn new(concurrency: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(concurrency.max(1))),
        }
    }

    /// Acquire a permit immediately or fail with [`PasswordError::Busy`], then run `work`
    /// on `tokio::task::spawn_blocking`.
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PasswordError> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| PasswordError::Busy {
                retry_after: Duration::from_secs(1),
            })?;
        Ok(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await?)
    }

    /// Hash `password` asynchronously inside the bounded blocking pool.
    pub async fn hash(&self, password: String) -> Result<String, PasswordError> {
        self.run(move || hash_password_sync(&password)).await?
    }

    /// Verify `password` against `hash`, or against [`DUMMY_HASH`] when `hash` is `None`.
    pub async fn verify(
        &self,
        password: String,
        hash: Option<String>,
    ) -> Result<bool, PasswordError> {
        self.run(move || {
            let candidate = hash.as_deref().unwrap_or(DUMMY_HASH);
            let matched = verify_password_sync(&password, candidate);
            hash.is_some() && matched
        })
        .await
    }

    /// Verify `password` inside this pool while enforcing [`PasswordLimiter`] backoff
    /// and single-flight protection.
    pub async fn verify_limited(
        &self,
        limiter: Arc<PasswordLimiter>,
        account_key: String,
        ip: Option<IpAddr>,
        password: String,
        hash: Option<String>,
    ) -> Result<bool, PasswordError> {
        self.run(move || {
            let valid = limiter.verify_password(&account_key, ip, || {
                let candidate = hash.as_deref().unwrap_or(DUMMY_HASH);
                verify_password_sync(&password, candidate)
            })?;
            Ok(hash.is_some() && valid)
        })
        .await?
    }
}

#[derive(Hash, PartialEq, Eq)]
enum PasswordBucket {
    Pair(IpAddr, [u8; 32]),
    Account([u8; 32]),
}

const PASSWORD_WINDOW: Duration = Duration::from_secs(900);
const MAX_PAIR_FAILURES: usize = 5;

#[derive(Default)]
struct PasswordWindows {
    events: HashMap<PasswordBucket, Vec<Instant>>,
    verifying: HashSet<(Option<IpAddr>, [u8; 32])>,
    last_sweep: Option<Instant>,
}

impl PasswordWindows {
    fn recent(&mut self, key: PasswordBucket, now: Instant) -> &mut Vec<Instant> {
        if self
            .last_sweep
            .is_none_or(|last| now.duration_since(last).as_secs() >= 60)
        {
            self.events.retain(|_, times| {
                times
                    .last()
                    .is_some_and(|t| now.duration_since(*t) < PASSWORD_WINDOW)
            });
            self.last_sweep = Some(now);
        }
        let times = self.events.entry(key).or_default();
        times.retain(|t| now.duration_since(*t) < PASSWORD_WINDOW);
        times
    }

    fn start(&mut self, ip: Option<IpAddr>, account: [u8; 32]) -> Result<(), RateLimited> {
        let now = Instant::now();
        let key = ip.map_or(PasswordBucket::Account(account), |ip| {
            PasswordBucket::Pair(ip, account)
        });
        let times = self.recent(key, now);
        if ip.is_some() && times.len() >= MAX_PAIR_FAILURES {
            return Err(RateLimited {
                retry_after: PASSWORD_WINDOW - now.duration_since(times[0]),
            });
        }
        if let Some(last) = times.last() {
            let backoff = Duration::from_secs(1 << (times.len() - 1).min(3));
            let elapsed = now.duration_since(*last);
            if elapsed < backoff {
                return Err(RateLimited {
                    retry_after: backoff - elapsed,
                });
            }
        }
        if !self.verifying.insert((ip, account)) {
            return Err(RateLimited {
                retry_after: Duration::from_secs(1),
            });
        }
        Ok(())
    }

    fn end(&mut self, ip: Option<IpAddr>, account: [u8; 32]) {
        self.verifying.remove(&(ip, account));
    }

    fn record_failure(&mut self, ip: Option<IpAddr>, account: [u8; 32]) {
        let now = Instant::now();
        if let Some(ip) = ip {
            self.recent(PasswordBucket::Pair(ip, account), now)
                .push(now);
        }
        let failures = self.recent(PasswordBucket::Account(account), now);
        if failures.len() == MAX_PAIR_FAILURES {
            failures.remove(0);
        }
        failures.push(now);
        if failures.len() >= MAX_PAIR_FAILURES {
            tracing::warn!(
                account_hash = %hex::encode(account),
                ?ip,
                "repeated password failures"
            );
        }
    }
}

struct VerificationGuard<'a> {
    limiter: &'a PasswordLimiter,
    ip: Option<IpAddr>,
    account: [u8; 32],
}

impl Drop for VerificationGuard<'_> {
    fn drop(&mut self) {
        self.limiter.windows().end(self.ip, self.account);
    }
}

/// In-memory password verification rate limiter with single-flight locking,
/// exponential backoff (`1s -> 2s -> 4s -> 8s`), and 5 failures / 15 min per `(ip, account)`.
#[derive(Default)]
pub struct PasswordLimiter(Mutex<PasswordWindows>);

impl PasswordLimiter {
    fn windows(&self) -> std::sync::MutexGuard<'_, PasswordWindows> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `verify` under single-flight and exponential-backoff protection.
    ///
    /// Releases the single-flight slot automatically even if `verify` panics.
    pub fn verify_password(
        &self,
        account_key: &str,
        ip: Option<IpAddr>,
        verify: impl FnOnce() -> bool,
    ) -> Result<bool, RateLimited> {
        let account: [u8; 32] = Sha256::digest(account_key.as_bytes()).into();
        self.windows().start(ip, account)?;
        let _guard = VerificationGuard {
            limiter: self,
            ip,
            account,
        };
        let valid = verify();
        if !valid {
            self.windows().record_failure(ip, account);
        }
        Ok(valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn dummy_hash_executes_real_argon2id_verification() {
        let parsed = PasswordHash::new(DUMMY_HASH).expect("valid PHC dummy hash");
        let err = Argon2::default()
            .verify_password(b"some-password", &parsed)
            .unwrap_err();
        assert!(matches!(err, argon2::password_hash::Error::Password));
        assert!(!verify_password_sync("some-password", DUMMY_HASH));
    }

    #[tokio::test]
    async fn password_pool_hashes_verifies_and_enforces_concurrency() {
        let pool = PasswordPool::new(1);
        let hash = pool.hash("correct-horse-battery".into()).await.unwrap();
        assert!(
            pool.verify("correct-horse-battery".into(), Some(hash.clone()))
                .await
                .unwrap()
        );
        assert!(
            !pool
                .verify("wrong-password".into(), Some(hash))
                .await
                .unwrap()
        );
        assert!(!pool.verify("anything".into(), None).await.unwrap());

        let held = pool.slots.clone().acquire_owned().await.unwrap();
        let busy = pool.run(|| ()).await;
        assert!(matches!(busy, Err(PasswordError::Busy { .. })));
        drop(held);
    }

    #[test]
    fn policy_temp_password_and_normalizers() {
        let policy = PasswordPolicy::default();
        assert!(matches!(
            policy.validate("short"),
            Err(PasswordError::TooShort { min_len: 12 })
        ));
        assert!(policy.validate("twelve-chars").is_ok());

        let temp = generate_temp_password();
        assert_eq!(temp.len(), 16);
        assert!(policy.validate(&temp).is_ok());

        assert_eq!(
            normalize_username("  Alice.Admin_1 ").unwrap(),
            "alice.admin_1"
        );
        assert!(normalize_username("a").is_err());
        assert!(normalize_username("bad user").is_err());

        assert_eq!(
            normalize_email("  User@Example.COM ").unwrap(),
            "user@example.com"
        );
        assert!(normalize_email("no-at-sign").is_err());
        assert!(normalize_email("a@b").is_err());
        assert!(normalize_email("a@.example.com").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn pair_backoff_does_not_lock_other_networks() {
        let limiter = PasswordLimiter::default();
        let email = "user@example.test";
        let client = Some(ip("1.1.1.1"));
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);

        for secs in [0, 1, 3, 7, 15] {
            tokio::time::advance(at(secs) - Instant::now()).await;
            assert!(!limiter.verify_password(email, client, || false).unwrap());
            assert!(limiter.verify_password(email, client, || true).is_err());
        }
        tokio::time::advance(at(899) - Instant::now()).await;
        assert!(limiter.verify_password(email, client, || true).is_err());
        assert!(
            limiter
                .verify_password(email, Some(ip("8.8.8.8")), || true)
                .unwrap()
        );
        assert!(limiter.verify_password(email, None, || true).unwrap());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(limiter.verify_password(email, client, || true).unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn missing_ip_backoff_is_per_account_and_caps_at_eight_seconds() {
        let limiter = PasswordLimiter::default();
        let email = "user@example.test";
        for delay in [1u64, 2, 4, 8, 8, 8] {
            assert!(!limiter.verify_password(email, None, || false).unwrap());
            let err = limiter
                .verify_password(email, None, || unreachable!())
                .unwrap_err();
            assert_eq!(err.retry_after_secs(), delay);
            assert!(
                limiter
                    .verify_password("other@example.test", None, || true)
                    .unwrap()
            );
            assert!(
                limiter
                    .verify_password(email, Some(ip("8.8.8.8")), || true)
                    .unwrap()
            );
            tokio::time::advance(Duration::from_secs(delay)).await;
        }
        assert!(limiter.verify_password(email, None, || true).unwrap());
    }

    #[test]
    fn verification_slot_is_released_on_panic() {
        let limiter = PasswordLimiter::default();
        for client in [None, Some(ip("8.8.8.8"))] {
            let email = "user@example.test";
            let result = std::panic::catch_unwind(|| {
                limiter.verify_password(email, client, || panic!("verification failed"))
            });
            assert!(result.is_err());
            assert!(limiter.verify_password(email, client, || true).unwrap());
        }
    }
}
