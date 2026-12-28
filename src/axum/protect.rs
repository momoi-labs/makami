//! Axum protection middleware: CSRF checks, client IP extraction, route limits,
//! security headers, and multi-cookie `__Host-` promotion.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Json;
use axum::extract::{ConnectInfo, MatchedPath, OriginalUri, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tower::{Layer, Service};

use crate::axum::limits::RouteLimits;
use crate::axum::proxy::{ClientIp, TrustedProxies, resolve_client_ip, single_header};
use crate::cookie::CookiePromotions;

/// Content-Security-Policy header configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspPolicy {
    /// Policy header value.
    pub header_value: HeaderValue,
    /// When `true`, emits `Content-Security-Policy`; otherwise `Content-Security-Policy-Report-Only`.
    pub enforce: bool,
}

impl CspPolicy {
    /// Enforce `header_value` via `Content-Security-Policy`.
    #[must_use]
    pub const fn enforced(header_value: HeaderValue) -> Self {
        Self {
            header_value,
            enforce: true,
        }
    }

    /// Emit `header_value` via `Content-Security-Policy-Report-Only`.
    #[must_use]
    pub const fn report_only(header_value: HeaderValue) -> Self {
        Self {
            header_value,
            enforce: false,
        }
    }
}

/// Explicit security configuration for [`ProtectLayer`] and [`protect_middleware`].
///
/// Universal defense-in-depth headers (`X-Content-Type-Options: nosniff`,
/// `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and
/// `Cache-Control: private, no-store` on API prefixes) are always applied.
/// HSTS, CSP, route rate limits, and allowed CSRF origins are strictly opt-in.
#[derive(Clone)]
pub struct ProtectConfig {
    /// URI path prefixes treated as API endpoints (CSRF, rate limits, `no-store`, cookie promotion).
    pub api_prefixes: Vec<String>,
    /// Exact allowed `Origin` header values (without trailing slash) for mutating API requests
    /// when `Sec-Fetch-Site` is absent.
    pub allowed_origins: Vec<String>,
    /// Reverse proxies authorized to supply `X-Real-IP`.
    pub trusted_proxies: TrustedProxies,
    /// Whether the application is served over HTTPS (controls HSTS, secure IP filtering, and cookie promotion).
    pub secure: bool,
    /// Optional `Strict-Transport-Security` value, emitted only when `secure` is `true`.
    pub hsts: Option<HeaderValue>,
    /// Optional Content-Security-Policy configuration, applied only when the handler did not set CSP.
    pub csp: Option<CspPolicy>,
    /// Configurable route rate-limit rules.
    pub route_limits: Arc<RouteLimits>,
    /// Whether to attach [`CookiePromotions`] on secure API requests and apply promotions on responses.
    pub enable_cookie_promotion: bool,
}

impl ProtectConfig {
    /// Create a minimal configuration targeting `/api/` with explicit origins and proxies.
    #[must_use]
    pub fn new(
        allowed_origins: impl IntoIterator<Item = impl Into<String>>,
        trusted_proxies: TrustedProxies,
        secure: bool,
    ) -> Self {
        Self {
            api_prefixes: vec!["/api/".to_owned()],
            allowed_origins: allowed_origins
                .into_iter()
                .map(|origin| origin.into().trim_end_matches('/').to_owned())
                .collect(),
            trusted_proxies,
            secure,
            hsts: None,
            csp: None,
            route_limits: Arc::new(RouteLimits::empty()),
            enable_cookie_promotion: false,
        }
    }

    /// Replace the API path prefixes (default: `["/api/"]`).
    #[must_use]
    pub fn with_api_prefixes(
        mut self,
        prefixes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.api_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }

    /// Set the `Strict-Transport-Security` header value (emitted only when `secure == true`).
    #[must_use]
    pub fn with_hsts(mut self, hsts: HeaderValue) -> Self {
        self.hsts = Some(hsts);
        self
    }

    /// Set the Content-Security-Policy header configuration.
    #[must_use]
    pub fn with_csp(mut self, csp: CspPolicy) -> Self {
        self.csp = Some(csp);
        self
    }

    /// Attach configured route rate-limit rules.
    #[must_use]
    pub fn with_route_limits(mut self, limits: Arc<RouteLimits>) -> Self {
        self.route_limits = limits;
        self
    }

    /// Enable or disable automatic `__Host-` cookie promotion on secure API requests.
    #[must_use]
    pub const fn with_cookie_promotion(mut self, enabled: bool) -> Self {
        self.enable_cookie_promotion = enabled;
        self
    }

    fn is_api_path(&self, path: &str) -> bool {
        self.api_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix))
    }
}

/// Evaluate whether a request satisfies same-origin CSRF protection.
///
/// Safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) are always allowed.
/// Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) require a single
/// `Sec-Fetch-Site: same-origin` header when `Sec-Fetch-Site` is present, or a
/// single `Origin` header matching one of `allowed_origins`.
#[must_use]
pub fn csrf_allowed(method: &Method, headers: &HeaderMap, allowed_origins: &[String]) -> bool {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return true;
    }
    if headers.contains_key("sec-fetch-site") {
        single_header(headers, "sec-fetch-site") == Some("same-origin")
    } else {
        single_header(headers, "origin")
            .is_some_and(|origin| allowed_origins.iter().any(|allowed| allowed == origin))
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

fn forbidden_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorBody { error: "forbidden" }),
    )
        .into_response()
}

fn apply_response_headers(
    config: &ProtectConfig,
    is_api: bool,
    promotions: Option<&CookiePromotions>,
    response: &mut Response,
) {
    let headers = response.headers_mut();
    if is_api {
        let promoted = promotions.is_some_and(|p| p.apply(headers));
        if promoted {
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
        } else {
            headers
                .entry(header::CACHE_CONTROL)
                .or_insert(HeaderValue::from_static("private, no-store"));
        }
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if config.secure
        && let Some(hsts) = &config.hsts
    {
        headers.insert(header::STRICT_TRANSPORT_SECURITY, hsts.clone());
    }
    if let Some(csp) = &config.csp
        && !headers.contains_key(header::CONTENT_SECURITY_POLICY)
        && !headers.contains_key(header::CONTENT_SECURITY_POLICY_REPORT_ONLY)
    {
        let key = if csp.enforce {
            header::CONTENT_SECURITY_POLICY
        } else {
            header::CONTENT_SECURITY_POLICY_REPORT_ONLY
        };
        headers.insert(key, csp.header_value.clone());
    }
}

fn precheck_request(
    config: &ProtectConfig,
    req: &mut Request,
) -> Result<(bool, Option<CookiePromotions>), Response> {
    let request_path = req
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| req.uri().path(), |orig| orig.0.path());
    let is_api = config.is_api_path(request_path);
    let promotions =
        (is_api && config.secure && config.enable_cookie_promotion).then(CookiePromotions::default);
    if !is_api {
        return Ok((false, None));
    }
    if !csrf_allowed(req.method(), req.headers(), &config.allowed_origins) {
        return Err(forbidden_response());
    }
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or(request_path, MatchedPath::as_str);
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|info| {
            resolve_client_ip(
                info.0.ip(),
                req.headers(),
                &config.trusted_proxies,
                config.secure,
            )
        });
    if let Some(ip) = ip
        && let Err(limit_err) = config.route_limits.check(matched_path, req.method(), ip)
    {
        return Err(limit_err.into_response());
    }
    req.extensions_mut().insert(ClientIp(ip));
    if let Some(promotions) = &promotions {
        req.extensions_mut().insert(promotions.clone());
    }
    Ok((true, promotions))
}

/// Axum middleware function applying CSRF, IP resolution, route limits,
/// security headers, and `__Host-` cookie promotion.
///
/// Mount via `Router::route_layer` when parameterized [`MatchedPath`] route
/// rate-limit rules (such as `/api/auth/link/{token}`) are configured.
pub async fn protect_middleware(
    State(config): State<Arc<ProtectConfig>>,
    mut req: Request,
    next: Next,
) -> Response {
    match precheck_request(&config, &mut req) {
        Ok((is_api, promotions)) => {
            let mut response = next.run(req).await;
            apply_response_headers(&config, is_api, promotions.as_ref(), &mut response);
            response
        }
        Err(mut response) => {
            apply_response_headers(&config, true, None, &mut response);
            response
        }
    }
}

/// Tower [`Layer`] wrapping [`ProtectConfig`] for ergonomic use with `Router::route_layer` or `Router::layer`.
#[derive(Clone)]
pub struct ProtectLayer {
    config: Arc<ProtectConfig>,
}

impl ProtectLayer {
    /// Create a layer from `config`.
    #[must_use]
    pub fn new(config: ProtectConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    /// Create a layer from a shared [`Arc<ProtectConfig>`].
    #[must_use]
    pub const fn from_arc(config: Arc<ProtectConfig>) -> Self {
        Self { config }
    }
}

impl<S> Layer<S> for ProtectLayer {
    type Service = ProtectService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ProtectService {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

/// Tower [`Service`] produced by [`ProtectLayer`].
#[derive(Clone)]
pub struct ProtectService<S> {
    inner: S,
    config: Arc<ProtectConfig>,
}

impl<S> Service<Request> for ProtectService<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request) -> Self::Future {
        let config = Arc::clone(&self.config);
        match precheck_request(&config, &mut req) {
            Ok((is_api, promotions)) => {
                let future = self.inner.call(req);
                Box::pin(async move {
                    let mut response = future.await?;
                    apply_response_headers(&config, is_api, promotions.as_ref(), &mut response);
                    Ok(response)
                })
            }
            Err(mut response) => {
                apply_response_headers(&config, true, None, &mut response);
                Box::pin(async move { Ok(response) })
            }
        }
    }
}
