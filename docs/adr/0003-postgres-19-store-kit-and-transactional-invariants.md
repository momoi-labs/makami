---
status: accepted
date: 2026-12-27
supersedes: []
superseded_by: null
tags: [architecture, data, security, postgres]
---

# PostgreSQL 19 store kit and transactional invariants

The `postgres` feature targets PostgreSQL 19 and provides both schema-agnostic primitives (`postgres::ops`) for custom-schema consumers and a restricted `/app` + `/admin` store kit (`postgres::store`) using native `uuidv7()`, `clock_timestamp()` atomic link redemption, `FOR NO KEY UPDATE` password revalidation with one-time temporary password consumption, and immediate revocation on account block or disable.

> **Append-only:** never edit an accepted ADR. To change a decision, write a
> new ADR and link it to the old one via `supersedes` / `superseded_by`.

## Considered options

- **Only shipping the opinionated `/app` + `/admin` store.** Rejected: custom-schema consumers (such as multi-tenant or organization-scoped applications) still need reusable hashed session replacement, revocation, and transactional helpers.
- **Using `now()` for one-time link expiry checks inside transactions.** Rejected: PostgreSQL `now()` returns the transaction start time, whereas `clock_timestamp()` reflects real wall-clock time if a transaction waited on locks.
- **Verifying passwords inside an open database transaction.** Rejected: holding a Postgres connection open across Argon2id work exhausts the pool; instead, Argon2id runs outside the transaction and the session-issuing transaction revalidates `(id, username, password_hash, disabled_at IS NULL)` with `FOR NO KEY UPDATE` (atomically consuming temporary passwords) to close the TOCTOU window.
- **Layered `postgres::ops` + `postgres::store` backed by a Squawk-linted PostgreSQL 19 migration.** Chosen.

## Consequences

- `migrations/0001_makami_auth.sql` is exposed both as `SCHEMA_SQL` (for consumers embedding tables into their own numbered migrations without `_sqlx_migrations` version collisions) and via `migrator()` (for standalone usage and Makami's own tests).
- Blocking an `/app` account deletes all active `sessions` and marks unspent `login_links` spent in the same transaction; disabling an `/admin` user deletes all `admin_sessions` in the same transaction.
- Expired sessions and login links are pruned opportunistically during writes rather than requiring a background cron job.
