---
status: accepted
date: 2026-12-27
supersedes: []
superseded_by: null
tags: [architecture, packaging]
---

# Single crate with opt-in Cargo features

`makami` ships as a single Cargo crate with `token` and `cookie` enabled by default and `password`, `axum`, `mail`, and `postgres` gated behind opt-in features. This avoids workspace version churn while keeping minimal consumers free of async runtimes, TLS stacks, HTTP frameworks, and database drivers.

> **Append-only:** never edit an accepted ADR. To change a decision, write a
> new ADR and link it to the old one via `supersedes` / `superseded_by`.

## Considered options

- **Multi-crate workspace (`makami-core`, `makami-axum`, `makami-postgres`, `makami-mail`).** Rejected: forces coordinated releases across tightly coupled security primitives (such as `SessionCookie` with `ProtectLayer` and `postgres::ops`) for little benefit at `v0.1.0`.
- **Enabling all features by default.** Rejected: violates Principle #4 (no silent defaults) by forcing `sqlx`, `axum`, `argon2`, `reqwest`, and `lettre` onto callers that only need tokens or cookies.
- **Single crate with additive opt-in features.** Chosen.

## Consequences

- Default features (`token`, `cookie`) depend only on `rand`, `sha2`, `hex`, `http`, and `thiserror`.
- Cross-feature APIs (such as `AdminStore` password flows requiring both `postgres` and `password`) are gated explicitly with `#[cfg(all(...))]`.
- CI compiles and tests `--no-default-features`, default features, each feature individually, `postgres,password`, and `--all-features`.
