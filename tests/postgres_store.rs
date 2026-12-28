use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderValue, header};
use makami::cookie::{CookiePromotions, SessionCookie};
use makami::password::{PasswordLimiter, PasswordPolicy, PasswordPool};
use makami::postgres::{
    AdminLoginOutcome, AdminStore, AppStore, CreateLinkOutcome, SessionRetention, StoreError,
    migrator,
};
use makami::token::hash_token;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct IsolatedDb {
    admin_pool: PgPool,
    pool: PgPool,
    schema: String,
}

impl IsolatedDb {
    async fn setup() -> Self {
        let url = std::env::var("MAKAMI_TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://makami:makami@127.0.0.1:55442/makami".to_owned());
        let schema = format!("makami_test_{}", Uuid::new_v4().simple());
        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .expect("connect to PostgreSQL 19 (run `mise run db`)");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin_pool)
            .await
            .expect("create isolated test schema");

        let schema_for_conn = schema.clone();
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .after_connect(move |conn, _meta| {
                let schema = schema_for_conn.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}")))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("connect isolated schema pool");
        migrator().run(&pool).await.expect("run makami migrations");
        Self {
            admin_pool,
            pool,
            schema,
        }
    }

    async fn teardown(self) {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.schema
        )))
        .execute(&self.admin_pool)
        .await
        .expect("drop isolated test schema");
        self.admin_pool.close().await;
    }
}

fn cookie_header_from_set_cookie(set_cookies: &HeaderMap) -> HeaderMap {
    let joined = set_cookies
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .filter(|pair| !pair.ends_with('='))
        .collect::<Vec<_>>()
        .join("; ");
    let mut headers = HeaderMap::new();
    if !joined.is_empty() {
        headers.insert(header::COOKIE, HeaderValue::from_str(&joined).unwrap());
    }
    headers
}

#[tokio::test]
async fn app_magic_link_flow_uuidv7_atomic_redemption_and_instant_block_revocation() {
    let db = IsolatedDb::setup().await;
    let app_store = AppStore::new(db.pool.clone());
    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();

    let email = "person@example.test";
    let account = app_store.add_account(email, None).await.unwrap();
    assert_eq!(account.id.get_version_num(), 7);
    assert!(matches!(
        app_store.add_account(email, None).await,
        Err(StoreError::Conflict)
    ));

    let (c1, c2) = tokio::join!(
        app_store.create_login_link(email, Duration::from_secs(900), Duration::from_secs(60)),
        app_store.create_login_link(email, Duration::from_secs(900), Duration::from_secs(60)),
    );
    let outcomes = [c1.unwrap(), c2.unwrap()];
    let mut created_token = None;
    let mut cooldown_count = 0;
    for outcome in outcomes {
        match outcome {
            CreateLinkOutcome::Created { token, .. } => {
                let debug = format!(
                    "{:?}",
                    CreateLinkOutcome::Created {
                        account_id: account.id,
                        email: email.to_owned(),
                        token: token.clone(),
                        expires_at: chrono::Utc::now(),
                    }
                );
                assert!(!debug.contains(&token));
                assert!(debug.contains("[REDACTED]"));
                assert!(created_token.replace(token).is_none());
            }
            CreateLinkOutcome::Cooldown => cooldown_count += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(
        cooldown_count, 1,
        "concurrent link creation must serialize cooldown"
    );
    let token = created_token.expect("exactly one link must be created");

    let preview = app_store.preview_login_link(&token).await.unwrap().unwrap();
    assert_eq!(preview.account_id, account.id);

    let empty_headers = HeaderMap::new();
    let (r1, r2) = tokio::join!(
        app_store.redeem_login_link(
            &token,
            &empty_headers,
            &app_cookie,
            Duration::from_secs(3600)
        ),
        app_store.redeem_login_link(
            &token,
            &empty_headers,
            &app_cookie,
            Duration::from_secs(3600)
        ),
    );
    let results = [r1.unwrap(), r2.unwrap()];
    let winners: Vec<_> = results.into_iter().flatten().collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent redemption must succeed"
    );
    let (redeemed_account, set_cookies) = &winners[0];
    assert_eq!(redeemed_account.id, account.id);

    let auth_headers = cookie_header_from_set_cookie(set_cookies);
    let authed = app_store
        .authenticate_session(&auth_headers, &app_cookie, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(authed.id, account.id);

    let updated = app_store
        .set_account_name(account.id, "  Ada   Lovelace ")
        .await
        .unwrap();
    assert_eq!(updated.name.as_deref(), Some("Ada Lovelace"));

    app_store
        .set_account_allowed(account.id, false)
        .await
        .unwrap();
    assert!(
        app_store
            .authenticate_session(&auth_headers, &app_cookie, None)
            .await
            .unwrap()
            .is_none(),
        "blocked account sessions must be revoked immediately"
    );
    assert_eq!(
        app_store
            .create_login_link(email, Duration::from_secs(900), Duration::ZERO)
            .await
            .unwrap(),
        CreateLinkOutcome::Blocked
    );

    db.teardown().await;
}

#[tokio::test]
async fn login_link_held_under_lock_across_expiry_cannot_be_redeemed() {
    let db = IsolatedDb::setup().await;
    let app_store = AppStore::new(db.pool.clone());
    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();

    let email = "expiry@example.test";
    app_store.add_account(email, None).await.unwrap();
    let CreateLinkOutcome::Created { token, .. } = app_store
        .create_login_link(email, Duration::from_millis(250), Duration::ZERO)
        .await
        .unwrap()
    else {
        panic!("expected created link");
    };

    let mut locker_tx = db.pool.begin().await.unwrap();
    let token_hash = hash_token(&token);
    let locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM login_links WHERE token_hash = $1 FOR UPDATE")
            .bind(token_hash.as_slice())
            .fetch_optional(&mut *locker_tx)
            .await
            .unwrap();
    assert!(locked.is_some());

    let store_clone = app_store.clone();
    let token_clone = token.clone();
    let redeem_task = tokio::spawn(async move {
        store_clone
            .redeem_login_link(
                &token_clone,
                &HeaderMap::new(),
                &app_cookie,
                Duration::from_secs(3600),
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(400)).await;
    locker_tx.rollback().await.unwrap();

    let outcome = redeem_task.await.unwrap().unwrap();
    assert!(
        outcome.is_none(),
        "link that expired while waiting on row lock must not be redeemed"
    );

    db.teardown().await;
}

#[tokio::test]
async fn admin_temp_password_is_one_time_enforces_change_and_isolates_cookies() {
    let db = IsolatedDb::setup().await;
    let app_store = AppStore::new(db.pool.clone());
    let admin_store = AdminStore::new(db.pool.clone());
    let pw_pool = PasswordPool::new(2);
    let limiter = Arc::new(PasswordLimiter::default());

    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();
    let admin_cookie = SessionCookie::new("admin_session", true, true).unwrap();

    let username = "staff_one";
    let created = admin_store
        .create_admin_user(&pw_pool, username)
        .await
        .unwrap();
    assert_eq!(created.id.get_version_num(), 7);
    assert_eq!(created.temporary_password.len(), 16);
    let created_debug = format!("{created:?}");
    assert!(!created_debug.contains(&created.temporary_password));
    assert!(created_debug.contains("[REDACTED]"));

    let empty = HeaderMap::new();
    let (l1, l2) = tokio::join!(
        admin_store.login(
            &pw_pool,
            Arc::new(PasswordLimiter::default()),
            username,
            created.temporary_password.clone(),
            None,
            &empty,
            &admin_cookie,
            Duration::from_secs(12 * 3600),
        ),
        admin_store.login(
            &pw_pool,
            Arc::new(PasswordLimiter::default()),
            username,
            created.temporary_password.clone(),
            None,
            &empty,
            &admin_cookie,
            Duration::from_secs(12 * 3600),
        ),
    );
    let logins = [l1.unwrap(), l2.unwrap()];
    let mut authed = None;
    let mut rejected = 0;
    for outcome in logins {
        let debug = format!("{outcome:?}");
        assert!(!debug.contains("Set-Cookie"));
        match outcome {
            AdminLoginOutcome::Authenticated { user, cookies } => {
                assert!(debug.contains("[REDACTED]"));
                assert!(authed.replace((user, cookies)).is_none());
            }
            AdminLoginOutcome::InvalidCredentials => rejected += 1,
        }
    }
    assert_eq!(rejected, 1, "temporary password must be consumed once");
    let (user, cookies) = authed.expect("one temporary login must succeed");
    assert!(user.must_change_password);

    let replay = admin_store
        .login(
            &pw_pool,
            Arc::clone(&limiter),
            username,
            created.temporary_password.clone(),
            None,
            &empty,
            &admin_cookie,
            Duration::from_secs(12 * 3600),
        )
        .await
        .unwrap();
    assert!(
        matches!(replay, AdminLoginOutcome::InvalidCredentials),
        "consumed temporary password must not be reusable"
    );

    let admin_headers = cookie_header_from_set_cookie(&cookies);
    assert!(
        app_store
            .authenticate_session(&admin_headers, &app_cookie, None)
            .await
            .unwrap()
            .is_none(),
        "admin cookie must not authenticate /app"
    );
    let raw_admin_token = admin_cookie.extract_token(&admin_headers).unwrap();

    let mut legacy_headers = HeaderMap::new();
    legacy_headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("admin_session={raw_admin_token}")).unwrap(),
    );
    let promotions = CookiePromotions::default();
    let promoted_user = admin_store
        .authenticate_session(&legacy_headers, &admin_cookie, Some(&promotions))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(promoted_user.id, created.id);
    let mut response_headers = HeaderMap::new();
    assert!(promotions.apply(&mut response_headers));
    assert_eq!(
        response_headers.get_all(header::SET_COOKIE).iter().count(),
        2
    );

    assert!(
        admin_store
            .set_password(
                &pw_pool,
                created.id,
                "too-short".into(),
                PasswordPolicy::default(),
                SessionRetention::RevokeAll,
            )
            .await
            .is_err()
    );

    admin_store
        .set_password(
            &pw_pool,
            created.id,
            "new-strong-staff-password".into(),
            PasswordPolicy::default(),
            SessionRetention::KeepOnly(hash_token(&raw_admin_token)),
        )
        .await
        .unwrap();

    let refreshed = admin_store
        .authenticate_session(&admin_headers, &admin_cookie, None)
        .await
        .unwrap()
        .unwrap();
    assert!(!refreshed.must_change_password);

    admin_store.disable_admin_user(created.id).await.unwrap();
    assert!(
        admin_store
            .authenticate_session(&admin_headers, &admin_cookie, None)
            .await
            .unwrap()
            .is_none(),
        "disabled admin sessions must be revoked immediately"
    );

    db.teardown().await;
}
