mod common;

use laravel::testing::prelude::*;
use laravel_fortify::laravel_passkeys::Passkey;
use laravel_fortify::{Feature, Fortify};

use common::User;
use common::authenticator::Authenticator;

/// A session whose password was just confirmed.
fn confirmed() -> serde_json::Value {
    json!({ "auth": { "password_confirmed_at": laravel::now().timestamp().as_second() } })
}

async fn register(app: &Application, user: &User, authenticator: &mut Authenticator) {
    let options = app
        .get("/user/passkeys/options")
        .acting_as(user)
        .with_session(confirmed())
        .await;
    let credential = authenticator.register(&options.assert_ok().json()["options"]);

    app.post("/user/passkeys")
        .acting_as(user)
        .with_cookies_from(&options)
        .json(json!({ "name": "My MacBook", "credential": credential }))
        .await
        .assert_ok()
        .assert_json(json!({ "status": "passkey-registered", "name": "My MacBook" }));
}

#[laravel::test(app = common::create)]
async fn managing_passkeys_needs_a_confirmed_password(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.get("/user/passkeys/options")
        .acting_as(&user)
        .await
        .assert_redirect_to("/user/confirm-password");
    app.get("/passkeys/confirm/options").acting_as(&user).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_add_a_passkey_and_log_in_with_it(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    let mut authenticator = Authenticator::new();
    register(&app, &user, &mut authenticator).await;

    let passkey = Passkey::first_where(Passkey::user_id.eq(user.id))
        .await?
        .expect("the passkey exists");
    assert_eq!(passkey.authenticator(), Some("Apple Passwords"));

    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok()
        .assert_json(json!({ "redirect": "http://localhost/dashboard" }))
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_confirms_the_password(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    let mut authenticator = Authenticator::new();
    register(&app, &user, &mut authenticator).await;

    let options = app.get("/passkeys/confirm/options").acting_as(&user).await;
    let credential = authenticator.sign(&options.json()["options"]);
    let confirmed = app
        .post("/passkeys/confirm")
        .acting_as(&user)
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await;
    confirmed
        .assert_ok()
        .assert_session_present("auth.password_confirmed_at");

    // Fortify's password confirmation now lets the user manage two-factor authentication...
    app.get("/user/two-factor-qr-code")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_delete_their_passkeys(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    register(&app, &user, &mut Authenticator::new()).await;
    let passkey = Passkey::first_where(Passkey::user_id.eq(user.id)).await?.unwrap();

    app.delete(format!("/user/passkeys/{}", passkey.id))
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_redirect()
        .assert_session_has("status", "passkey-deleted");
    assert!(Passkey::first_where(Passkey::user_id.eq(user.id)).await?.is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn password_managers_find_the_passkey_pages(app: Application) {
    app.get("/.well-known/passkey-endpoints")
        .await
        .assert_ok()
        .assert_json(json!({ "enroll": "/settings/passkeys/new", "manage": "/settings/passkeys" }));
}

#[laravel::test(app = common::create)]
async fn pages_can_check_for_passkeys() {
    let fortify = common::fortify();

    assert!(fortify.enabled(Feature::Passkeys));
    assert!(fortify.has_security_features());
    assert!(!Fortify::<User>::new().has_security_features());
}
