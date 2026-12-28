# Makami Domain Glossary

Core terms used consistently across code, tests, docs, and ADRs in `momoi-labs/makami`.

- **Token**: A 32-byte random secret encoded as 64 lowercase hex characters. Raw tokens are sent to the user (in a cookie or magic link URL) and never stored in the database; only their 32-byte SHA-256 `token_hash` is persisted.
- **Session cookie (`SessionCookie`)**: A named cookie configuration owning both its base name (`<name>`) and its hardened `__Host-<name>` variant. A single binary may instantiate multiple independent session cookies (for example, one for `/app` and one for `/admin`).
- **Cookie promotion (`CookiePromotions`)**: Upgrading an authenticated request that arrived with a legacy `<name>` cookie over HTTPS to `__Host-<name>` while clearing the legacy cookie, without clobbering explicit `Set-Cookie` headers for the same cookie.
- **Password pool (`PasswordPool`)**: A bounded `Semaphore` + `spawn_blocking` executor for Argon2id hashing and verification so concurrent password logins cannot exhaust CPU or memory.
- **Password limiter (`PasswordLimiter`)**: An in-memory single-flight + exponential-backoff rate limiter keyed by `(Option<IpAddr>, account_hash)` that prevents parallel brute-force verification and avoids cross-network account lockouts when client IPs are absent.
- **Trusted proxies (`TrustedProxies`)**: Explicit CIDR/IP allowlist of reverse proxies authorized to supply a single `X-Real-IP` header. In secure mode, proxy, RFC-reserved, Cloudflare edge, and non-global IPv6 addresses are rejected as client IPs, and IPv6 addresses are masked to `/64`.
- **Mail slot (`MailSlot`)**: An RAII reservation on `MailLimiter` that consumes a per-email quota only when explicitly committed; dropping it (for example on a rolled-back transaction) releases the reservation.
- **App store (`AppStore`)**: PostgreSQL 19 store kit for `/app` magic-link allowlist accounts (`accounts`, `login_links`, `sessions`), with atomic `clock_timestamp()` link redemption and immediate session revocation when an account is blocked.
- **Admin store (`AdminStore`)**: PostgreSQL 19 store kit for `/admin` staff accounts (`admin_users`, `admin_sessions`), with one-time temporary passwords, forced password changes (`>= 12` chars), `FOR NO KEY UPDATE` transactional password revalidation, and immediate session revocation on disable.
