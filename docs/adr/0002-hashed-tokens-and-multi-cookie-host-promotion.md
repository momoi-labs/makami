---
status: accepted
date: 2026-12-27
supersedes: []
superseded_by: null
tags: [architecture, security, cookies]
---

# Hashed tokens and multi-cookie __Host- promotion

All session and login-link tokens are 32-byte random secrets persisted exclusively as SHA-256 `bytea` digests, and `SessionCookie` is an instantiated handle rather than a global constant so one server binary can manage independent cookies (such as `/app` and `/admin`) with safe `__Host-` promotion.

> **Append-only:** never edit an accepted ADR. To change a decision, write a
> new ADR and link it to the old one via `supersedes` / `superseded_by`.

## Considered options

- **Process-global cookie name constants.** Rejected: breaks applications that host both `/app` and `/admin` in one binary with independent `Path=/` session cookies.
- **Storing raw session IDs in the database.** Rejected: a read-only database backup or SQL leak would immediately expose working session credentials.
- **Single-slot response cookie promotion that aborts on any `Set-Cookie` header.** Rejected: setting one session cookie in a dual-cookie app would prevent promoting another cookie on the same response.
- **Instantiated `SessionCookie` with SHA-256 `token_hash` storage and per-cookie `CookiePromotions`.** Chosen.

## Consequences

- `SessionCookie` validates cookie names at construction and requires `Path=/` whenever `__Host-` prefix promotion is enabled (per RFC 6265bis).
- Revocation and session replacement inspect both `__Host-<name>` and `<name>` headers so legacy cookies cannot survive logout or rotation.
- `CookiePromotions::apply` checks existing `Set-Cookie` headers by cookie name before promoting, leaving unrelated cookies unaffected.
