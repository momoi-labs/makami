---
status: accepted
date: 2026-12-27
supersedes: []
superseded_by: null
tags: [architecture, security, configuration]
---

# Explicit security configuration with no silent defaults

Route rate-limit rules, Content-Security-Policy headers, HSTS values, trusted proxy networks, allowed CSRF origins, mail sender addresses, and stdout-mail-over-HTTPS exemptions must be explicitly configured by the consumer rather than silently defaulted.

> **Append-only:** never edit an accepted ADR. To change a decision, write a
> new ADR and link it to the old one via `supersedes` / `superseded_by`.

## Considered options

- **Shipping hardcoded route paths, a product-specific CSP, and a default sender address.** Rejected: breaks reusability across applications, leaks origin-app assumptions into a public crate, and violates Principle #4 (no silent defaults).
- **Silently trusting loopback proxies or allowing stdout mail over HTTPS.** Rejected: masks reverse-proxy misconfigurations and silently drops production login emails.
- **Explicit configuration builders with conservative opt-in helpers and fail-fast validation.** Chosen.

## Consequences

- `RouteLimits` starts empty until the application registers its own `RouteRule`s.
- `ProtectConfig` always sets universal defense-in-depth headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `Cache-Control: private, no-store` on API prefixes), while `Strict-Transport-Security` and `Content-Security-Policy` are emitted only when explicitly provided.
- `Mailer::from_config` requires an explicit `from` address, and `Mailer::validate(https, allow_stdout)` fails startup if `Stdout` transport is selected over HTTPS without explicit opt-in.
