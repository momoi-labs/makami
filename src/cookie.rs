//! Multi-cookie session management with `__Host-` prefix promotion.

use std::borrow::Cow;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::header::{self, InvalidHeaderValue};
use http::{HeaderMap, HeaderValue};
use thiserror::Error;

use crate::token::hash_token;

/// Errors returned while constructing or serializing session cookies.
#[derive(Debug, Error)]
pub enum CookieError {
    /// Cookie base name is empty, contains invalid token characters, or already has a reserved prefix.
    #[error("invalid cookie base name: {0}")]
    InvalidName(String),
    /// Cookie path is empty, lacks a leading `/`, or contains invalid characters.
    #[error("invalid cookie path: {0}")]
    InvalidPath(String),
    /// RFC 6265bis requires `Path=/` whenever `__Host-` prefix promotion is enabled.
    #[error("__Host- prefix requires Path=/")]
    HostPrefixRequiresRootPath,
    /// Resulting `Set-Cookie` header contained invalid HTTP header bytes.
    #[error("invalid Set-Cookie header value: {0}")]
    InvalidHeaderValue(#[from] InvalidHeaderValue),
}

/// `SameSite` attribute for session cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameSite {
    /// `SameSite=Lax` (default).
    #[default]
    Lax,
    /// `SameSite=Strict`.
    Strict,
}

impl SameSite {
    /// Wire representation of the attribute value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

/// Session token extracted from incoming `Cookie` headers.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtractedCookie {
    /// Raw session token value.
    pub token: String,
    /// `true` if the token came from the `__Host-<name>` cookie rather than the legacy `<name>` cookie.
    pub from_host_cookie: bool,
}

impl fmt::Debug for ExtractedCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedCookie")
            .field("token", &"[REDACTED]")
            .field("from_host_cookie", &self.from_host_cookie)
            .finish()
    }
}

/// Configuration for one independent session cookie and its `__Host-` variant.
///
/// Applications serving multiple independent areas (for example `/app` and
/// `/admin` on `Path=/`) instantiate one `SessionCookie` per area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookie {
    base_name: Cow<'static, str>,
    host_name: String,
    secure: bool,
    host_prefix: bool,
    same_site: SameSite,
    path: Cow<'static, str>,
}

impl SessionCookie {
    /// Create a session cookie for `base_name` with `Path=/` and `SameSite=Lax`.
    ///
    /// Pass the plain cookie name without `__Host-` (for example `"app_session"`).
    /// When both `secure` and `host_prefix` are `true`, outgoing cookies use
    /// `__Host-<base_name>` and legacy `<base_name>` cookies are eligible for
    /// promotion.
    pub fn new(
        base_name: impl Into<Cow<'static, str>>,
        secure: bool,
        host_prefix: bool,
    ) -> Result<Self, CookieError> {
        let base_name = base_name.into();
        validate_cookie_name(&base_name)?;
        let host_name = format!("__Host-{base_name}");
        Ok(Self {
            base_name,
            host_name,
            secure,
            host_prefix,
            same_site: SameSite::Lax,
            path: Cow::Borrowed("/"),
        })
    }

    /// Override the `SameSite` attribute (defaults to [`SameSite::Lax`]).
    #[must_use]
    pub const fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Override the `Path` attribute (defaults to `"/"`).
    ///
    /// Fails with [`CookieError::HostPrefixRequiresRootPath`] if `host_prefix`
    /// is enabled and `path` is not `"/"`.
    pub fn with_path(mut self, path: impl Into<Cow<'static, str>>) -> Result<Self, CookieError> {
        let path = path.into();
        validate_cookie_path(&path)?;
        if self.host_prefix && path != "/" {
            return Err(CookieError::HostPrefixRequiresRootPath);
        }
        self.path = path;
        Ok(self)
    }

    /// Base cookie name without `__Host-`.
    #[must_use]
    pub fn base_name(&self) -> &str {
        &self.base_name
    }

    /// Derived `__Host-<base_name>` cookie name.
    #[must_use]
    pub fn host_name(&self) -> &str {
        &self.host_name
    }

    /// Name used for newly issued cookies under the current `secure` and `host_prefix` flags.
    #[must_use]
    pub fn active_name(&self) -> &str {
        if self.use_host_prefix() {
            &self.host_name
        } else {
            &self.base_name
        }
    }

    /// Alternate variant name (`<base_name>` when host prefix is active, otherwise `__Host-<base_name>`).
    #[must_use]
    pub fn inactive_name(&self) -> &str {
        if self.use_host_prefix() {
            &self.base_name
        } else {
            &self.host_name
        }
    }

    /// Whether the `Secure` attribute is set on issued cookies.
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        self.secure
    }

    /// Whether `__Host-` prefix cookies are actively issued and promoted.
    #[must_use]
    pub const fn use_host_prefix(&self) -> bool {
        self.secure && self.host_prefix
    }

    /// Configured `SameSite` attribute.
    #[must_use]
    pub const fn same_site(&self) -> SameSite {
        self.same_site
    }

    /// Configured `Path` attribute.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Extract the active session token, preferring `__Host-<name>` over `<name>`.
    #[must_use]
    pub fn extract(&self, headers: &HeaderMap) -> Option<ExtractedCookie> {
        if let Some(token) = cookie_value(headers, &self.host_name).filter(|v| !v.is_empty()) {
            return Some(ExtractedCookie {
                token: token.to_owned(),
                from_host_cookie: true,
            });
        }
        cookie_value(headers, &self.base_name)
            .filter(|v| !v.is_empty())
            .map(|token| ExtractedCookie {
                token: token.to_owned(),
                from_host_cookie: false,
            })
    }

    /// Extract only the raw session token string.
    #[must_use]
    pub fn extract_token(&self, headers: &HeaderMap) -> Option<String> {
        self.extract(headers).map(|c| c.token)
    }

    /// Collect all non-empty token values present under either `__Host-<name>` or `<name>`,
    /// including duplicate same-name cookies from different paths or domains.
    #[must_use]
    pub fn extract_all_tokens(&self, headers: &HeaderMap) -> Vec<String> {
        let mut tokens = Vec::new();
        for key in [self.host_name.as_str(), self.base_name.as_ref()] {
            for value in cookie_values(headers, key).filter(|v| !v.is_empty()) {
                if !tokens.iter().any(|existing| existing == value) {
                    tokens.push(value.to_owned());
                }
            }
        }
        tokens
    }

    /// Hash every token present under `__Host-<name>` or `<name>` for complete revocation.
    #[must_use]
    pub fn extract_all_hashes(&self, headers: &HeaderMap) -> Vec<[u8; 32]> {
        self.extract_all_tokens(headers)
            .iter()
            .map(|token| hash_token(token))
            .collect()
    }

    /// Format a `Set-Cookie` header issuing `token` for `max_age`.
    pub fn set_header(&self, token: &str, max_age: Duration) -> Result<HeaderValue, CookieError> {
        format_cookie_header(
            self.active_name(),
            token,
            max_age.as_secs(),
            self.secure,
            self.same_site,
            &self.path,
        )
    }

    /// Build `Set-Cookie` headers clearing both `<base_name>` and `__Host-<base_name>`.
    pub fn clear_headers(&self) -> Result<HeaderMap, CookieError> {
        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            format_cookie_header(
                &self.base_name,
                "",
                0,
                self.secure,
                self.same_site,
                &self.path,
            )?,
        );
        headers.append(
            header::SET_COOKIE,
            format_cookie_header(&self.host_name, "", 0, true, self.same_site, "/")?,
        );
        Ok(headers)
    }

    /// Build `Set-Cookie` headers replacing any existing session with `new_token`.
    ///
    /// If the incoming request carried the inactive cookie variant, an expiry
    /// `Set-Cookie` header is also appended for that variant.
    pub fn replace_headers(
        &self,
        incoming: &HeaderMap,
        new_token: &str,
        max_age: Duration,
    ) -> Result<HeaderMap, CookieError> {
        let mut out = HeaderMap::new();
        out.append(header::SET_COOKIE, self.set_header(new_token, max_age)?);
        let inactive = self.inactive_name();
        if cookie_value(incoming, inactive).is_some() {
            let clear_path = if inactive == self.host_name {
                "/"
            } else {
                &self.path
            };
            out.append(
                header::SET_COOKIE,
                format_cookie_header(inactive, "", 0, true, self.same_site, clear_path)?,
            );
        }
        Ok(out)
    }

    fn legacy_clear_header_for_promotion(&self) -> Result<HeaderValue, CookieError> {
        format_cookie_header(&self.base_name, "", 0, true, self.same_site, &self.path)
    }
}

/// Extract the first value for cookie `name` across all `Cookie` request headers.
#[must_use]
pub fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    cookie_values(headers, name).next()
}

fn cookie_values<'a, 'b>(
    headers: &'a HeaderMap,
    name: &'b str,
) -> impl Iterator<Item = &'a str> + use<'a, 'b> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(move |(k, _)| *k == name)
        .map(|(_, value)| value.trim())
}

struct PendingPromotion {
    cookie: SessionCookie,
    token: String,
    remaining: Duration,
}

/// Per-request registry queuing legacy `<name>` cookies for `__Host-<name>` promotion.
///
/// Safe for applications with multiple independent session cookies: promoting
/// one cookie skips only if the response already emitted a `Set-Cookie` header
/// targeting that cookie's base or `__Host-` name.
#[derive(Clone, Default)]
pub struct CookiePromotions(Arc<Mutex<Vec<PendingPromotion>>>);

impl CookiePromotions {
    /// Queue a legacy session cookie for promotion to `__Host-<name>` on the response.
    ///
    /// Ignored unless `cookie.use_host_prefix()` is `true` and `remaining` is non-zero.
    pub fn record(&self, cookie: &SessionCookie, token: String, remaining: Duration) {
        if !cookie.use_host_prefix() || remaining.is_zero() {
            return;
        }
        let mut pending = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if pending
            .iter()
            .any(|item| item.cookie.base_name() == cookie.base_name())
        {
            return;
        }
        pending.push(PendingPromotion {
            cookie: cookie.clone(),
            token,
            remaining,
        });
    }

    /// Append promotion `Set-Cookie` headers for every queued cookie not already
    /// explicitly set or cleared by the response.
    ///
    /// Returns `true` if at least one promotion `Set-Cookie` header was appended.
    pub fn apply(&self, headers: &mut HeaderMap) -> bool {
        let pending = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if pending.is_empty() {
            return false;
        }
        let existing_names: Vec<String> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|raw| raw.split_once('=').map(|(name, _)| name.trim().to_owned()))
            .collect();

        let mut promoted = false;
        for item in pending.iter() {
            let already_handled = existing_names
                .iter()
                .any(|name| name == item.cookie.base_name() || name == item.cookie.host_name());
            if already_handled {
                continue;
            }
            if let Ok(host) = item.cookie.set_header(&item.token, item.remaining)
                && let Ok(legacy) = item.cookie.legacy_clear_header_for_promotion()
            {
                headers.append(header::SET_COOKIE, host);
                headers.append(header::SET_COOKIE, legacy);
                promoted = true;
            }
        }
        promoted
    }
}

fn format_cookie_header(
    name: &str,
    value: &str,
    max_age_secs: u64,
    secure: bool,
    same_site: SameSite,
    path: &str,
) -> Result<HeaderValue, CookieError> {
    let secure_attr = if secure { "; Secure" } else { "" };
    Ok(HeaderValue::from_str(&format!(
        "{name}={value}; HttpOnly; SameSite={}; Path={path}; Max-Age={max_age_secs}{secure_attr}",
        same_site.as_str()
    ))?)
}

fn validate_cookie_name(name: &str) -> Result<(), CookieError> {
    if name.is_empty() {
        return Err(CookieError::InvalidName(name.to_owned()));
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("__host-") || lower.starts_with("__secure-") {
        return Err(CookieError::InvalidName(name.to_owned()));
    }
    let valid = name.bytes().all(|b| {
        (0x21..=0x7E).contains(&b)
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            )
    });
    if !valid {
        return Err(CookieError::InvalidName(name.to_owned()));
    }
    Ok(())
}

fn validate_cookie_path(path: &str) -> Result<(), CookieError> {
    if !path.starts_with('/')
        || path
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b == b';' || b == b'\r' || b == b'\n')
    {
        return Err(CookieError::InvalidPath(path.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cookie_names_and_host_path_invariant() {
        assert!(SessionCookie::new("", true, true).is_err());
        assert!(SessionCookie::new("__Host-app", true, true).is_err());
        assert!(SessionCookie::new("__Secure-app", true, false).is_err());
        assert!(SessionCookie::new("bad name", true, true).is_err());
        assert!(SessionCookie::new("bad;name", true, true).is_err());

        let host = SessionCookie::new("app_session", true, true).unwrap();
        assert_eq!(host.active_name(), "__Host-app_session");
        assert!(host.clone().with_path("/admin").is_err());

        let scoped = SessionCookie::new("app_session", true, false)
            .unwrap()
            .with_path("/app")
            .unwrap();
        assert_eq!(scoped.path(), "/app");
    }

    #[test]
    fn supports_multiple_independent_cookies_and_host_preference() {
        let app = SessionCookie::new("app_session", true, true).unwrap();
        let admin = SessionCookie::new("admin_session", true, true).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static(
                "app_session=legacy_app; __Host-app_session=host_app; admin_session=legacy_admin",
            ),
        );

        let extracted_app = app.extract(&headers).unwrap();
        assert_eq!(extracted_app.token, "host_app");
        assert!(extracted_app.from_host_cookie);
        assert_eq!(app.extract_all_hashes(&headers).len(), 2);

        let extracted_admin = admin.extract(&headers).unwrap();
        assert_eq!(extracted_admin.token, "legacy_admin");
        assert!(!extracted_admin.from_host_cookie);
        assert_eq!(admin.extract_all_hashes(&headers).len(), 1);
    }

    #[test]
    fn clear_and_replace_headers_handle_legacy_and_host_variants() {
        let cookie = SessionCookie::new("app_session", true, true).unwrap();
        let cleared = cookie.clear_headers().unwrap();
        let values: Vec<_> = cleared
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values.len(), 2);
        assert!(
            values[0]
                .starts_with("app_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure")
        );
        assert!(
            values[1].starts_with(
                "__Host-app_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure"
            )
        );

        let mut incoming = HeaderMap::new();
        incoming.insert(header::COOKIE, HeaderValue::from_static("app_session=old"));
        let replaced = cookie
            .replace_headers(&incoming, "new_tok", Duration::from_secs(3600))
            .unwrap();
        let values: Vec<_> = replaced
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values.len(), 2);
        assert!(values[0].starts_with("__Host-app_session=new_tok;"));
        assert!(values[1].starts_with("app_session=;"));
    }

    #[test]
    fn multi_cookie_promotion_skips_only_cookies_already_set_by_handler() {
        let app = SessionCookie::new("app_session", true, true).unwrap();
        let admin = SessionCookie::new("admin_session", true, true).unwrap();
        let promotions = CookiePromotions::default();
        promotions.record(&app, "app_tok".into(), Duration::from_secs(600));
        promotions.record(&admin, "admin_tok".into(), Duration::from_secs(300));

        let mut response_headers = HeaderMap::new();
        response_headers.append(
            header::SET_COOKIE,
            app.set_header("fresh_app", Duration::from_secs(1200))
                .unwrap(),
        );
        promotions.apply(&mut response_headers);

        let values: Vec<_> = response_headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values.len(), 3);
        assert!(values[0].starts_with("__Host-app_session=fresh_app;"));
        assert!(values[1].starts_with("__Host-admin_session=admin_tok;"));
        assert!(values[2].starts_with("admin_session=;"));
    }

    #[test]
    fn extracts_duplicate_same_name_cookies_and_redacts_debug() {
        let app = SessionCookie::new("app_session", true, true).unwrap();
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("app_session=first; app_session=second"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("app_session=second; __Host-app_session=host_secret"),
        );
        let tokens = app.extract_all_tokens(&headers);
        assert_eq!(tokens, vec!["host_secret", "first", "second"]);
        assert_eq!(app.extract_all_hashes(&headers).len(), 3);

        let extracted = app.extract(&headers).unwrap();
        let debug = format!("{extracted:?}");
        assert!(!debug.contains("host_secret"));
        assert!(debug.contains("[REDACTED]"));
    }
}
