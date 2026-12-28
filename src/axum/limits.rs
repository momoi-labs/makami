//! Configurable route rate limits and RAII per-email mail quota reservations.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use axum::Json;
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::Instant;

/// Rate-limit rejection carrying the retry wait duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("rate limited; retry after {}s", self.retry_after_secs())]
pub struct LimitExceeded {
    /// Time until the caller may retry.
    pub retry_after: Duration,
}

impl LimitExceeded {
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

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

impl IntoResponse for LimitExceeded {
    fn into_response(self) -> Response {
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorBody {
                error: "rate_limited",
            }),
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, self.retry_after_secs().into());
        response
    }
}

/// Rolling-window rate-limit rule matched against an Axum `MatchedPath` and HTTP method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRule {
    /// HTTP method to match.
    pub method: Method,
    /// Axum route template string (from `MatchedPath::as_str()`), e.g. `"/api/auth/link/{token}"`.
    pub path: String,
    /// Maximum requests allowed per client IP within `window`.
    pub limit: usize,
    /// Rolling window duration.
    pub window: Duration,
}

impl RouteRule {
    /// Create a route rate-limit rule.
    #[must_use]
    pub fn new(method: Method, path: impl Into<String>, limit: usize, window: Duration) -> Self {
        Self {
            method,
            path: path.into(),
            limit,
            window,
        }
    }
}

#[derive(Default)]
struct RouteWindows {
    events: HashMap<(usize, IpAddr), Vec<Instant>>,
    last_sweep: Option<Instant>,
}

/// In-memory per-IP route rate limiter configured exclusively with caller-supplied rules.
#[derive(Default)]
pub struct RouteLimits {
    rules: Vec<RouteRule>,
    windows: Mutex<RouteWindows>,
}

impl RouteLimits {
    /// Create a limiter enforcing `rules`.
    #[must_use]
    pub fn new(rules: Vec<RouteRule>) -> Self {
        Self {
            rules,
            windows: Mutex::default(),
        }
    }

    /// Create a limiter with no active route rules.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Check and record a request for `(path, method, ip)`.
    pub fn check(&self, path: &str, method: &Method, ip: IpAddr) -> Result<(), LimitExceeded> {
        let matching: Vec<usize> = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(idx, rule)| (rule.path == path && rule.method == *method).then_some(idx))
            .collect();
        if matching.is_empty() {
            return Ok(());
        }

        let now = Instant::now();
        let mut state = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .last_sweep
            .is_none_or(|last| now.duration_since(last).as_secs() >= 60)
        {
            let rules = &self.rules;
            state.events.retain(|(idx, _), times| {
                times
                    .last()
                    .is_some_and(|t| now.duration_since(*t) < rules[*idx].window)
            });
            state.last_sweep = Some(now);
        }

        for &idx in &matching {
            let rule = &self.rules[idx];
            let recent = state.events.entry((idx, ip)).or_default();
            recent.retain(|t| now.duration_since(*t) < rule.window);
            if recent.len() >= rule.limit {
                let retry_after = recent.first().map_or(rule.window, |oldest| {
                    rule.window.saturating_sub(now.duration_since(*oldest))
                });
                return Err(LimitExceeded { retry_after });
            }
        }

        for idx in matching {
            state.events.entry((idx, ip)).or_default().push(now);
        }
        Ok(())
    }
}

#[derive(Default)]
struct MailWindows {
    events: HashMap<[u8; 32], Vec<Instant>>,
    last_sweep: Option<Instant>,
}

/// Per-email rolling-window and cooldown limiter with RAII slot reservations.
pub struct MailLimiter {
    max_per_window: usize,
    window: Duration,
    cooldown: Duration,
    windows: Mutex<MailWindows>,
}

impl Default for MailLimiter {
    fn default() -> Self {
        Self::new(3, Duration::from_secs(900), Duration::from_secs(60))
    }
}

/// RAII reservation on [`MailLimiter`].
///
/// Call [`MailSlot::commit`] once the link or email write succeeds; dropping an
/// uncommitted slot automatically refunds the quota.
pub struct MailSlot<'a> {
    limiter: &'a MailLimiter,
    key: [u8; 32],
    time: Instant,
    committed: bool,
}

impl MailSlot<'_> {
    /// Keep this mail reservation after the enclosing transaction or dispatch succeeds.
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for MailSlot<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut state = self
                .limiter
                .windows
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(times) = state.events.get_mut(&self.key) {
                times.retain(|t| *t != self.time);
            }
        }
    }
}

impl MailLimiter {
    /// Create a mail limiter allowing `max_per_window` emails per `window`
    /// with at least `cooldown` between consecutive sends to the same email.
    #[must_use]
    pub fn new(max_per_window: usize, window: Duration, cooldown: Duration) -> Self {
        Self {
            max_per_window,
            window,
            cooldown,
            windows: Mutex::default(),
        }
    }

    /// Reserve a send slot for `email` (hashed with SHA-256).
    ///
    /// Returns `None` if `email` is currently within its cooldown or window cap.
    pub fn reserve(&self, email: &str) -> Option<MailSlot<'_>> {
        let key: [u8; 32] = Sha256::digest(email.as_bytes()).into();
        let now = Instant::now();
        let retention = self.window.max(self.cooldown);
        let mut state = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .last_sweep
            .is_none_or(|last| now.duration_since(last).as_secs() >= 60)
        {
            state.events.retain(|_, times| {
                times
                    .last()
                    .is_some_and(|t| now.duration_since(*t) < retention)
            });
            state.last_sweep = Some(now);
        }
        let times = state.events.entry(key).or_default();
        times.retain(|t| now.duration_since(*t) < retention);
        let in_window = times
            .iter()
            .filter(|t| now.duration_since(**t) < self.window)
            .count();
        if in_window >= self.max_per_window
            || times
                .last()
                .is_some_and(|t| now.duration_since(*t) < self.cooldown)
        {
            return None;
        }
        times.push(now);
        Some(MailSlot {
            limiter: self,
            key,
            time: now,
            committed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn mail_limiter_enforces_cooldown_window_and_uncommitted_refund() {
        let limiter = MailLimiter::default();
        let email = "person@example.test";

        let uncommitted = limiter.reserve(email).unwrap();
        assert!(limiter.reserve(email).is_none());
        drop(uncommitted);

        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        for (secs, allowed) in [
            (0, true),
            (59, false),
            (60, true),
            (120, true),
            (180, false),
            (900, true),
        ] {
            tokio::time::advance(at(secs) - Instant::now()).await;
            let slot = limiter.reserve(email);
            assert_eq!(slot.is_some(), allowed, "at {secs}s");
            if let Some(slot) = slot {
                slot.commit();
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn route_limits_match_only_configured_rules() {
        let limits = RouteLimits::new(vec![RouteRule::new(
            Method::POST,
            "/api/auth/login",
            2,
            Duration::from_secs(60),
        )]);
        let client = ip("1.1.1.1");

        assert!(
            limits
                .check("/api/auth/login", &Method::POST, client)
                .is_ok()
        );
        assert!(
            limits
                .check("/api/auth/login", &Method::POST, client)
                .is_ok()
        );
        let err = limits
            .check("/api/auth/login", &Method::POST, client)
            .unwrap_err();
        assert_eq!(err.retry_after_secs(), 60);

        assert!(
            limits
                .check("/api/auth/login", &Method::GET, client)
                .is_ok()
        );
        assert!(limits.check("/api/other", &Method::POST, client).is_ok());

        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(
            limits
                .check("/api/auth/login", &Method::POST, client)
                .is_ok()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn zero_limit_rule_denies_without_panicking_and_long_cooldown_is_preserved() {
        let deny = RouteLimits::new(vec![RouteRule::new(
            Method::POST,
            "/api/blocked",
            0,
            Duration::from_secs(30),
        )]);
        let err = deny
            .check("/api/blocked", &Method::POST, ip("1.1.1.1"))
            .unwrap_err();
        assert_eq!(err.retry_after_secs(), 30);

        let mail = MailLimiter::new(5, Duration::from_secs(10), Duration::from_secs(120));
        let slot = mail.reserve("person@example.test").unwrap();
        slot.commit();
        tokio::time::advance(Duration::from_secs(65)).await;
        assert!(mail.reserve("person@example.test").is_none());
        tokio::time::advance(Duration::from_secs(55)).await;
        assert!(mail.reserve("person@example.test").is_some());
    }
}
