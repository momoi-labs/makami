use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use makami::axum::{
    ClientIp, CspPolicy, ProtectConfig, ProtectLayer, RouteLimits, RouteRule, TrustedProxies,
};
use makami::cookie::{CookiePromotions, SessionCookie};
use tower::ServiceExt;

fn test_router(config: ProtectConfig) -> Router {
    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();
    let admin_cookie = SessionCookie::new("admin_session", true, true).unwrap();

    Router::new()
        .route("/public", get(|| async { "ok" }))
        .route(
            "/api/whoami",
            get(
                move |Extension(ClientIp(ip)): Extension<ClientIp>| async move {
                    ip.map_or_else(|| "none".to_owned(), |addr| addr.to_string())
                },
            ),
        )
        .route(
            "/api/promote",
            get(
                move |Extension(promotions): Extension<CookiePromotions>| async move {
                    promotions.record(&app_cookie, "app_tok".into(), Duration::from_secs(600));
                    promotions.record(&admin_cookie, "admin_tok".into(), Duration::from_secs(300));
                    "promoted"
                },
            ),
        )
        .route(
            "/api/auth/link/{token}",
            post(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/api/custom-cache",
            get(|| async { ([(header::CACHE_CONTROL, "public, max-age=60")], "cached") }),
        )
        .route_layer(ProtectLayer::new(config))
}

fn req_with_peer(method: Method, uri: &str, peer: &str) -> Request<Body> {
    let addr: SocketAddr = format!("{peer}:12345").parse().unwrap();
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    req
}

#[tokio::test]
async fn enforces_csrf_on_mutating_api_requests() {
    let config = ProtectConfig::new(["https://example.test"], TrustedProxies::default(), true);
    let app = test_router(config);

    let missing_headers = req_with_peer(Method::POST, "/api/auth/link/abc", "8.8.8.8");
    let res = app.clone().oneshot(missing_headers).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(res.headers()[header::REFERRER_POLICY], "no-referrer");

    let mut cross_site = req_with_peer(Method::POST, "/api/auth/link/abc", "8.8.8.8");
    cross_site
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    cross_site.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://example.test"),
    );
    let res = app.clone().oneshot(cross_site).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let mut same_origin = req_with_peer(Method::POST, "/api/auth/link/abc", "8.8.8.8");
    same_origin
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    let res = app.clone().oneshot(same_origin).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let mut origin_only = req_with_peer(Method::POST, "/api/auth/link/abc", "8.8.8.8");
    origin_only.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://example.test"),
    );
    let res = app.oneshot(origin_only).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn applies_parameterized_route_limits_and_ipv6_masking() {
    let limits = Arc::new(RouteLimits::new(vec![RouteRule::new(
        Method::POST,
        "/api/auth/link/{token}",
        1,
        Duration::from_secs(60),
    )]));
    let config = ProtectConfig::new(["https://example.test"], TrustedProxies::default(), true)
        .with_route_limits(limits);
    let app = test_router(config);

    let mut first = req_with_peer(
        Method::POST,
        "/api/auth/link/token-one",
        "[2001:4860:1:2::1]",
    );
    first
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    let res = app.clone().oneshot(first).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let mut second_same_slash64 = req_with_peer(
        Method::POST,
        "/api/auth/link/token-two",
        "[2001:4860:1:2::ffff]",
    );
    second_same_slash64
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    let res = app.oneshot(second_same_slash64).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn sets_security_headers_and_promotes_multiple_cookies() {
    let trusted = TrustedProxies::parse("10.0.0.1", None).unwrap();
    let config = ProtectConfig::new(["https://example.test"], trusted, true)
        .with_hsts(HeaderValue::from_static("max-age=31536000"))
        .with_csp(CspPolicy::enforced(HeaderValue::from_static(
            "default-src 'self'",
        )))
        .with_cookie_promotion(true);
    let app = test_router(config);

    let mut whoami = req_with_peer(Method::GET, "/api/whoami", "10.0.0.1");
    whoami
        .headers_mut()
        .insert("x-real-ip", HeaderValue::from_static("8.8.8.8"));
    let res = app.clone().oneshot(whoami).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(
        res.headers()[header::STRICT_TRANSPORT_SECURITY],
        "max-age=31536000"
    );
    assert_eq!(
        res.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'self'"
    );
    let body = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(body.as_ref(), b"8.8.8.8");

    let custom_cache = req_with_peer(Method::GET, "/api/custom-cache", "8.8.8.8");
    let res = app.clone().oneshot(custom_cache).await.unwrap();
    assert_eq!(res.headers()[header::CACHE_CONTROL], "public, max-age=60");

    let promote = req_with_peer(Method::GET, "/api/promote", "8.8.8.8");
    let res = app.clone().oneshot(promote).await.unwrap();
    let cookies: Vec<_> = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies.len(), 4);
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("__Host-app_session=app_tok;"))
    );
    assert!(cookies.iter().any(|c| c.starts_with("app_session=;")));
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("__Host-admin_session=admin_tok;"))
    );
    assert!(cookies.iter().any(|c| c.starts_with("admin_session=;")));

    let public = req_with_peer(Method::GET, "/public", "8.8.8.8");
    let res = app.oneshot(public).await.unwrap();
    assert!(!res.headers().contains_key(header::CACHE_CONTROL));
    assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
}

#[tokio::test]
async fn nested_api_router_enforces_csrf_limits_and_overrides_public_cache_on_promotion() {
    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();
    let limits = Arc::new(RouteLimits::new(vec![RouteRule::new(
        Method::POST,
        "/api/auth/link/{token}",
        1,
        Duration::from_secs(60),
    )]));
    let config = ProtectConfig::new(["https://example.test"], TrustedProxies::default(), true)
        .with_route_limits(limits)
        .with_cookie_promotion(true);

    let api = Router::new()
        .route(
            "/auth/link/{token}",
            post(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/public-with-promotion",
            get(
                move |Extension(promotions): Extension<CookiePromotions>| async move {
                    promotions.record(&app_cookie, "secret_tok".into(), Duration::from_secs(600));
                    ([(header::CACHE_CONTROL, "public, max-age=300")], "ok")
                },
            ),
        )
        .route_layer(ProtectLayer::new(config));

    let app = Router::new().nest("/api", api);

    let missing_csrf = req_with_peer(Method::POST, "/api/auth/link/abc", "8.8.8.8");
    let res = app.clone().oneshot(missing_csrf).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let mut first = req_with_peer(Method::POST, "/api/auth/link/abc", "8.8.8.8");
    first
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    let res = app.clone().oneshot(first).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let mut second = req_with_peer(Method::POST, "/api/auth/link/def", "8.8.8.8");
    second
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    let res = app.clone().oneshot(second).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);

    let promoted = req_with_peer(Method::GET, "/api/public-with-promotion", "8.8.8.8");
    let res = app.oneshot(promoted).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(res.headers().get_all(header::SET_COOKIE).iter().count(), 2);
}
