# makami

Authentication and HTTP security primitives for Rust web services.

`makami` is a single crate (`edition = "2024"`, MSRV `1.98`, `#![forbid(unsafe_code)]`)
with opt-in Cargo features and explicit security configuration (no silent defaults).

## Cargo Features

| Feature | Default | What it enables |
| --- | --- | --- |
| `token` | Yes | 32-byte CSPRNG hex tokens (`new_token`), SHA-256 hashing (`hash_token`), and shape checks (`is_valid_token`). |
| `cookie` | Yes | Multi-cookie `SessionCookie` with `__Host-` prefix promotion (`CookiePromotions`), `clear_headers`, `replace_headers`, and dual-variant hash extraction. |
| `password` | No | Bounded Argon2id `PasswordPool` (`Semaphore` + `spawn_blocking` + `DUMMY_HASH`), single-flight/backoff `PasswordLimiter`, temporary password generation, password policy (`>= 12` chars), and username/email normalization. |
| `axum` | No | `TrustedProxies` + `resolve_client_ip` (RFC-reserved & Cloudflare filtering, IPv6 `/64` masking), configurable `RouteLimits`, RAII `MailLimiter`/`MailSlot`, and `ProtectLayer` / `protect_middleware` (CSRF, security headers, cookie promotion). |
| `mail` | No | `Mailer` supporting Resend, SMTP (`lettre` + `rustls`/`aws-lc-rs`), stdout, and an in-memory test sink, with fail-fast HTTPS validation (`validate(https, allow_stdout)`). |
| `postgres` | No | PostgreSQL 19 schema-agnostic session helpers (`postgres::ops`) plus the restricted `/app` + `/admin` store kit (`postgres::store`) using native `uuidv7()`, `clock_timestamp()` atomic link redemption, `FOR NO KEY UPDATE` password revalidation, and immediate revocation on block/disable. |

## Quick Examples

### Independent `/app` and `/admin` session cookies

```rust
use makami::cookie::SessionCookie;

let secure = true;
let host_prefix = true;
let app_cookie = SessionCookie::new("app_session", secure, host_prefix)?;
let admin_cookie = SessionCookie::new("admin_session", secure, host_prefix)?;

assert_eq!(app_cookie.active_name(), "__Host-app_session");
assert_eq!(admin_cookie.active_name(), "__Host-admin_session");
# Ok::<(), makami::cookie::CookieError>(())
```

### Axum protection middleware with explicit route limits

`ProtectLayer` extracts peer addresses from Axum's `ConnectInfo<SocketAddr>`. Serve the router
with `into_make_service_with_connect_info::<SocketAddr>()`; when `ConnectInfo` is omitted,
`ClientIp` resolves to `None` and per-IP route limits are skipped.

```rust,ignore
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use axum::http::{HeaderValue, Method};
use makami::axum::{
    CspPolicy, ProtectConfig, ProtectLayer, RouteLimits, RouteRule, TrustedProxies,
};

let limits = Arc::new(RouteLimits::new(vec![
    RouteRule::new(Method::POST, "/api/auth/link", 100, Duration::from_secs(300)),
    RouteRule::new(Method::POST, "/api/auth/link/{token}", 150, Duration::from_secs(60)),
    RouteRule::new(Method::POST, "/api/admin/login", 20, Duration::from_secs(900)),
]));

let config = ProtectConfig::new(["https://example.com"], TrustedProxies::parse("10.0.0.1", None)?, true)
    .with_hsts(HeaderValue::from_static("max-age=31536000"))
    .with_csp(CspPolicy::enforced(HeaderValue::from_static("default-src 'self'")))
    .with_route_limits(limits)
    .with_cookie_promotion(true);

let router = router.route_layer(ProtectLayer::new(config));
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
axum::serve(
    listener,
    router.into_make_service_with_connect_info::<SocketAddr>(),
)
.await?;
```

### PostgreSQL 19 store kit

`migrations/0001_makami_auth.sql` is exposed both as `makami::postgres::SCHEMA_SQL`
(to copy into an application's own numbered migrations without `_sqlx_migrations`
version collisions) and via `makami::postgres::migrator()`.

## Local Development

```bash
mise run db              # start PostgreSQL 19 on 127.0.0.1:55442
mise run lint-migrations # lint SQL migrations with Squawk
mise run check           # fmt, squawk, feature-matrix clippy, rustdoc, and all tests
```

## Releasing

Publishing to crates.io is automated via [`.github/workflows/release.yml`](.github/workflows/release.yml)
using crates.io Trusted Publishing (OIDC via `rust-lang/crates-io-auth-action@v1`):

1. Bump `version` in `Cargo.toml`, update `Cargo.lock` (`cargo check`), and merge to `main`.
2. `release.yml` runs the full CI workflow (`ci.yml`), verifies whether `makami` `<version>` is
   already on crates.io, publishes with `cargo publish --locked` if missing, and creates the
   matching `v<version>` tag and GitHub Release.
3. Non-release pushes to `main` are no-ops once the current version and release already exist.

### One-time crates.io bootstrap

crates.io Trusted Publishing cannot create a brand-new crate. Before the first automated publish:

1. Publish `0.1.0` once manually from a maintainer machine:
   ```bash
   cargo publish --locked
   ```
2. Open `https://crates.io/crates/makami/settings` and add a **GitHub** Trusted Publisher:
   - **Repository owner:** `momoi-labs`
   - **Repository name:** `makami`
   - **Workflow filename:** `release.yml`
   - **Environment:** *(leave empty)*
3. Trigger the `Release` workflow manually (`workflow_dispatch`) to backfill the `v0.1.0` tag and
   GitHub Release. Until step 1 is complete, pushes to `main` remain green and print these
   instructions.

## License

Licensed under the [MIT License](LICENSE).
