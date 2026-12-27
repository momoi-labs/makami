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

async fn test_pool() -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://makami:makami@127.0.0.1:55442/makami".to_owned());
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("connect to PostgreSQL 19 (run `mise run db`)");
    migrator().run(&pool).await.expect("run makami migrations");
    pool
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
    let pool = test_pool().await;
    let app_store = AppStore::new(pool.clone());
    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();

    let suffix = Uuid::new_v4().simple();
    let email = format!("person-{suffix}@example.test");
    let account = app_store.add_account(&email, None).await.unwrap();
    assert_eq!(account.id.get_version_num(), 7);
    assert!(matches!(
        app_store.add_account(&email, None).await,
        Err(StoreError::Conflict)
    ));

    let CreateLinkOutcome::Created { token, .. } = app_store
        .create_login_link(&email, Duration::from_secs(900), Duration::from_secs(60))
        .await
        .unwrap()
    else {
        panic!("expected link creation");
    };
    assert_eq!(
        app_store
            .create_login_link(&email, Duration::from_secs(900), Duration::from_secs(60))
            .await
            .unwrap(),
        CreateLinkOutcome::Cooldown
    );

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
            .create_login_link(&email, Duration::from_secs(900), Duration::ZERO)
            .await
            .unwrap(),
        CreateLinkOutcome::Blocked
    );
}

#[tokio::test]
async fn admin_temp_password_forced_change_dual_cookie_isolation_and_promotion() {
    let pool = test_pool().await;
    let app_store = AppStore::new(pool.clone());
    let admin_store = AdminStore::new(pool.clone());
    let pw_pool = PasswordPool::new(2);
    let limiter = Arc::new(PasswordLimiter::default());

    let app_cookie = SessionCookie::new("app_session", true, true).unwrap();
    let admin_cookie = SessionCookie::new("admin_session", true, true).unwrap();

    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let username = format!("staff_{suffix}");
    let created = admin_store
        .create_admin_user(&pw_pool, &username)
        .await
        .unwrap();
    assert_eq!(created.id.get_version_num(), 7);
    assert_eq!(created.temporary_password.len(), 16);

    let AdminLoginOutcome::Authenticated { user, cookies } = admin_store
        .login(
            &pw_pool,
            Arc::clone(&limiter),
            &username,
            created.temporary_password.clone(),
            None,
            &HeaderMap::new(),
            &admin_cookie,
            Duration::from_secs(12 * 3600),
        )
        .await
        .unwrap()
    else {
        panic!("expected admin authentication");
    };
    assert!(user.must_change_password);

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
    promotions.apply(&mut response_headers);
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
                SessionRetention::KeepAll,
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
}
