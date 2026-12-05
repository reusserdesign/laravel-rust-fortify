mod common;

use laravel::testing::prelude::*;
use laravel_fortify::events::{
    RecoveryCodeReplaced, TwoFactorAuthenticationChallenged, TwoFactorAuthenticationConfirmed,
    TwoFactorAuthenticationDisabled, TwoFactorAuthenticationEnabled, TwoFactorAuthenticationFailed,
};
use laravel_fortify::{Fortify, Totp, TwoFactorOptions};

use common::User;

/// A session whose password was just confirmed.
fn confirmed() -> serde_json::Value {
    json!({ "auth": { "password_confirmed_at": laravel::now().timestamp().as_second() } })
}

/// Gives `user` confirmed two-factor authentication, and returns their secret.
async fn with_two_factor(user: &User) -> laravel::Result<String> {
    let fortify = common::fortify();
    fortify.enable_two_factor_authentication(user, false).await?;
    let user = common::fresh(user).await?;
    let secret = fortify.two_factor_secret(&user)?.expect("the user has a secret");
    fortify
        .confirm_two_factor_authentication(&user, &Totp::current_code(&secret)?)
        .await?;

    Ok(secret)
}

#[laravel::test(app = common::create)]
async fn managing_two_factor_authentication_needs_a_confirmed_password(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .await
        .assert_redirect_to("/user/confirm-password");

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(423);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_enable_and_confirm_two_factor_authentication(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user().await?;

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_redirect()
        .assert_session_has("status", "two-factor-authentication-enabled");
    assert_eq!(events.dispatched::<TwoFactorAuthenticationEnabled<User>>().len(), 1);

    let user = common::fresh(&user).await?;
    let fortify = common::fortify();
    assert!(user.two_factor_secret.is_some());
    assert!(
        !fortify.has_enabled_two_factor_authentication(&user),
        "it waits for confirmation"
    );

    let secret = app
        .get("/user/two-factor-secret-key")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_ok()
        .json()["secretKey"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(fortify.two_factor_secret(&user)?.as_deref(), Some(secret.as_str()));

    let qr = app
        .get("/user/two-factor-qr-code")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_ok()
        .json();
    assert!(qr["svg"].as_str().unwrap().starts_with("<svg"));
    assert!(
        qr["url"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Acme:taylor%40laravel.com?secret=")
    );

    let codes = app
        .get("/user/two-factor-recovery-codes")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_ok()
        .json();
    assert_eq!(codes.as_array().unwrap().len(), 8);

    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed())
        .form([("code", "000000")])
        .await
        .assert_invalid_in("confirmTwoFactorAuthentication", &["code"]);

    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed())
        .form([("code", Totp::current_code(&secret)?.as_str())])
        .await
        .assert_redirect()
        .assert_session_has("status", "two-factor-authentication-confirmed");
    assert_eq!(events.dispatched::<TwoFactorAuthenticationConfirmed<User>>().len(), 1);

    let user = common::fresh(&user).await?;
    assert!(fortify.has_enabled_two_factor_authentication(&user));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn enabling_again_keeps_the_secret_unless_forced(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    let secret = with_two_factor(&user).await?;
    let user = common::fresh(&user).await?;
    let fortify = common::fortify();

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed())
        .header("accept", "application/json")
        .await
        .assert_ok();
    assert_eq!(
        fortify.two_factor_secret(&common::fresh(&user).await?)?,
        Some(secret.clone())
    );

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed())
        .json(json!({ "force": true }))
        .await
        .assert_ok();
    let user = common::fresh(&user).await?;
    assert_ne!(fortify.two_factor_secret(&user)?, Some(secret));
    assert!(
        !fortify.has_enabled_two_factor_authentication(&user),
        "a new secret needs confirming"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_with_two_factor_authentication_are_challenged_at_login(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user().await?;
    let secret = with_two_factor(&user).await?;

    let login = app
        .post("/login")
        .form([
            ("email", "taylor@laravel.com"),
            ("password", common::PASSWORD),
            ("remember", "on"),
        ])
        .await;
    login
        .assert_redirect_to("/two-factor-challenge")
        .assert_guest()
        .assert_session_has("login.id", user.id)
        .assert_session_has("login.remember", true);
    assert_eq!(events.dispatched::<TwoFactorAuthenticationChallenged<User>>().len(), 1);

    app.get("/two-factor-challenge")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see("two-factor challenge page");

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", "000000")])
        .await
        .assert_invalid(&["code"])
        .assert_guest();
    assert_eq!(events.dispatched::<TwoFactorAuthenticationFailed<User>>().len(), 1);

    // Confirming two-factor authentication spent the current code...
    app.travel(30.seconds());
    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", Totp::current_code(&secret)?.as_str())])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user)
        .assert_session_missing("login.id");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn json_logins_report_the_two_factor_challenge(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    with_two_factor(&user).await?;

    app.post("/login")
        .json(json!({ "email": "taylor@laravel.com", "password": common::PASSWORD }))
        .await
        .assert_ok()
        .assert_json(json!({ "two_factor": true }))
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_works_once(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    let secret = with_two_factor(&user).await?;
    let code = Totp::current_code(&secret)?;
    // Confirming used the current code, so the challenge needs the next one...
    app.travel(30.seconds());
    let code_after = Totp::current_code(&secret)?;
    assert_ne!(code, code_after);

    for expected in [true, false] {
        let login = app
            .post("/login")
            .form([("email", "taylor@laravel.com"), ("password", common::PASSWORD)])
            .await;
        let response = app
            .post("/two-factor-challenge")
            .with_cookies_from(&login)
            .form([("code", code_after.as_str())])
            .await;
        if expected {
            response.assert_redirect_to("/dashboard");
        } else {
            response.assert_invalid(&["code"]);
        }
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn recovery_codes_log_users_in_once(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user().await?;
    with_two_factor(&user).await?;
    let fortify = common::fortify();
    let codes = fortify.recovery_codes(&common::fresh(&user).await?)?.unwrap();

    let login = app
        .post("/login")
        .form([("email", "taylor@laravel.com"), ("password", common::PASSWORD)])
        .await;
    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("recovery_code", "not-a-code")])
        .await
        .assert_invalid_messages(&[("recovery_code", "The provided two factor recovery code was invalid.")]);

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("recovery_code", codes[3].as_str())])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);

    let remaining = fortify.recovery_codes(&common::fresh(&user).await?)?.unwrap();
    assert_eq!(remaining.len(), 8);
    assert!(!remaining.contains(&codes[3]));
    assert_eq!(remaining[0], codes[0]);
    assert_eq!(events.dispatched::<RecoveryCodeReplaced<User>>()[0].code, codes[3]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_sends_visitors_without_a_login_to_log_in(app: Application) {
    app.get("/two-factor-challenge").await.assert_redirect_to("/login");

    app.post("/two-factor-challenge")
        .form([("code", "123456")])
        .await
        .assert_invalid(&["code"]);
}

#[laravel::test(app = common::create)]
async fn users_can_regenerate_recovery_codes_and_disable_two_factor_authentication(
    app: Application,
) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user().await?;
    with_two_factor(&user).await?;
    let user = common::fresh(&user).await?;
    let fortify = common::fortify();
    let codes = fortify.recovery_codes(&user)?.unwrap();

    app.post("/user/two-factor-recovery-codes")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_session_has("status", "recovery-codes-generated");
    let regenerated = fortify.recovery_codes(&common::fresh(&user).await?)?.unwrap();
    assert!(codes.iter().all(|code| !regenerated.contains(code)));

    app.delete("/user/two-factor-authentication")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_session_has("status", "two-factor-authentication-disabled");
    assert_eq!(events.dispatched::<TwoFactorAuthenticationDisabled<User>>().len(), 1);

    let user = common::fresh(&user).await?;
    assert_eq!(user.two_factor_secret, None);
    assert_eq!(user.two_factor_recovery_codes, None);
    assert_eq!(user.two_factor_confirmed_at, None);

    app.get("/user/two-factor-secret-key")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_not_found();
    app.get("/user/two-factor-qr-code")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_json(json!([]));

    Ok(())
}

fn without_confirmation() -> Fortify<User> {
    common::fortify().two_factor_authentication(TwoFactorOptions::new().confirm(false).confirm_password(false))
}

fn create_without_confirmation() -> Application {
    common::configure_with(without_confirmation).create()
}

#[laravel::test(app = create_without_confirmation)]
async fn without_confirmation_two_factor_authentication_applies_at_once(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .await
        .assert_session_has("status", "two-factor-authentication-enabled");

    app.post("/login")
        .form([("email", "taylor@laravel.com"), ("password", common::PASSWORD)])
        .await
        .assert_redirect_to("/two-factor-challenge");

    let user = common::fresh(&user).await?;
    assert!(user.two_factor_secret.is_some());
    assert_eq!(user.two_factor_confirmed_at, None);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn challenge_attempts_are_limited_per_login_whatever_the_ip(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    with_two_factor(&user).await?;

    let login = app
        .post("/login")
        .form([("email", "taylor@laravel.com"), ("password", common::PASSWORD)])
        .await;
    for ip in 1..=5u8 {
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .with_ip([203, 0, 113, ip])
            .json(json!({ "code": "000000" }))
            .await
            .assert_unprocessable();
    }

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .with_ip([203, 0, 113, 99])
        .json(json!({ "code": "000000" }))
        .await
        .assert_too_many_requests();

    Ok(())
}

fn create_with_settings_page() -> Application {
    common::configure()
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get(
                    "/settings/two-factor",
                    async |laravel::auth::Authenticated(user): laravel::auth::Authenticated<User>,
                           request: laravel::http::Request|
                           -> laravel::Result<&'static str> {
                        common::fortify()
                            .ensure_two_factor_state_is_valid(&request, &user)
                            .await?;
                        Ok("settings")
                    },
                );
            });
        })
        .create()
}

#[laravel::test(app = create_with_settings_page)]
async fn unconfirmed_two_factor_authentication_is_turned_off_when_the_user_leaves(
    app: Application,
) -> laravel::Result<()> {
    let user = common::user().await?;

    // The settings page while two-factor authentication is off...
    let first = app.get("/settings/two-factor").acting_as(&user).await;
    first.assert_ok().assert_session_present("two_factor_empty_at");

    // The user turns it on, and the page shows the QR code to confirm...
    common::fortify().enable_two_factor_authentication(&user, false).await?;
    let user = common::fresh(&user).await?;
    let second = app
        .get("/settings/two-factor")
        .acting_as(&user)
        .with_cookies_from(&first)
        .await;
    second.assert_ok().assert_session_present("two_factor_confirming_at");
    assert!(common::fresh(&user).await?.two_factor_secret.is_some());

    // They come back later without having confirmed it...
    app.travel(5.seconds());
    app.get("/settings/two-factor")
        .acting_as(&user)
        .with_cookies_from(&second)
        .await
        .assert_ok()
        .assert_session_missing("two_factor_confirming_at");
    assert_eq!(common::fresh(&user).await?.two_factor_secret, None);

    Ok(())
}
