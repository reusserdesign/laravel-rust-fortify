mod common;

use laravel::auth::{MustVerifyEmail, ResetPasswordEmail, VerificationEmail};
use laravel::mail;
use laravel::testing::prelude::*;
use laravel_fortify::events::{PasswordReset, PasswordUpdatedViaController, Registered, Verified};

use common::User;

#[laravel::test(app = common::create)]
async fn users_can_register(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = laravel::event::fake();

    app.get("/register").await.assert_ok().assert_see("register page");

    app.post("/register")
        .form([
            ("name", "Abigail"),
            ("email", "Abigail@Laravel.com"),
            ("password", "secret-password"),
            ("password_confirmation", "secret-password"),
        ])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated();

    let user = User::first_where(User::email.eq("abigail@laravel.com"))
        .await?
        .expect("the user exists");
    assert_eq!(user.name, "Abigail");
    assert_eq!(events.dispatched::<Registered<User>>().len(), 1);
    assert_eq!(
        mail.queued::<VerificationEmail>().len(),
        1,
        "new users get a verification link"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn registrations_are_validated_by_the_action(app: Application) {
    app.post("/register")
        .from("/register")
        .form([
            ("name", "Abigail"),
            ("email", "not-an-email"),
            ("password", "secret-password"),
        ])
        .await
        .assert_redirect_back_with_errors(&["email", "password"])
        .assert_guest();

    app.post("/register")
        .json(json!({ "name": "Abigail", "email": "abigail@laravel.com", "password": "secret-password", "password_confirmation": "secret-password" }))
        .await
        .assert_created();
}

#[laravel::test(app = common::create)]
async fn users_can_reset_their_password(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = laravel::event::fake();
    let user = common::user().await?;

    app.get("/forgot-password")
        .await
        .assert_ok()
        .assert_see("forgot password page");

    app.post("/forgot-password")
        .from("/forgot-password")
        .form([("email", "Taylor@Laravel.com")])
        .await
        .assert_redirect_to("/forgot-password")
        .assert_session_has("status", "We have emailed your password reset link.");

    let emails = mail.queued::<ResetPasswordEmail>();
    assert_eq!(emails.len(), 1);
    let email = emails[0].mailable();
    assert!(
        email.url.contains("/reset-password/"),
        "the link opens Fortify's reset page: {}",
        email.url
    );

    app.get(&email.url).await.assert_ok().assert_see(&format!(
        "reset password page: Some({:?}) Some(\"taylor@laravel.com\")",
        email.token
    ));

    app.post("/reset-password")
        .form([
            ("token", email.token.as_str()),
            ("email", "taylor@laravel.com"),
            ("password", "new-password"),
            ("password_confirmation", "new-password"),
        ])
        .await
        .assert_redirect_to("/login")
        .assert_session_has("status", "Your password has been reset.");
    assert_eq!(events.dispatched::<PasswordReset<User>>().len(), 1);

    app.post("/login")
        .form([("email", "taylor@laravel.com"), ("password", "new-password")])
        .await
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn reset_link_requests_dont_say_whether_an_account_exists(app: Application) {
    let mail = mail::fake();

    app.post("/forgot-password")
        .json(json!({ "email": "nobody@laravel.com" }))
        .await
        .assert_ok()
        .assert_json(json!({ "message": "We have emailed your password reset link." }));

    assert!(mail.queued::<ResetPasswordEmail>().is_empty());
}

#[laravel::test(app = common::create)]
async fn invalid_reset_tokens_are_refused(app: Application) -> laravel::Result<()> {
    common::user().await?;

    app.post("/reset-password")
        .json(json!({
            "token": "wrong",
            "email": "taylor@laravel.com",
            "password": "new-password",
            "password_confirmation": "new-password",
        }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_verify_their_email(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = laravel::event::fake();
    let user = laravel::model::create!(User {
        name: "Abigail",
        email: "abigail@laravel.com",
        password: common::PASSWORD,
    })
    .await?;

    app.get("/email/verify")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("verify email page");

    app.post("/email/verification-notification")
        .acting_as(&user)
        .await
        .assert_redirect()
        .assert_session_has("status", "verification-link-sent");

    let link = mail.queued::<VerificationEmail>()[0].mailable().url.clone();
    app.get(&link)
        .acting_as(&user)
        .await
        .assert_redirect_to("/dashboard?verified=1");

    let user = common::fresh(&user).await?;
    assert!(user.has_verified_email());
    assert_eq!(events.dispatched::<Verified<User>>().len(), 1);

    app.get("/email/verify")
        .acting_as(&user)
        .await
        .assert_redirect_to("/dashboard");
    app.post("/email/verification-notification")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_update_their_profile_information(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.put("/user/profile-information")
        .acting_as(&user)
        .form([("name", "Taylor Otwell"), ("email", "Otwell@Laravel.com")])
        .await
        .assert_redirect()
        .assert_session_has("status", "profile-information-updated");

    let user = common::fresh(&user).await?;
    assert_eq!(user.name, "Taylor Otwell");
    assert_eq!(user.email, "otwell@laravel.com");

    app.put("/user/profile-information")
        .acting_as(&user)
        .form([("name", ""), ("email", "otwell@laravel.com")])
        .await
        .assert_invalid_in("updateProfileInformation", &["name"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_update_their_password(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user().await?;

    app.put("/user/password")
        .acting_as(&user)
        .form([
            ("current_password", "wrong"),
            ("password", "new-password"),
            ("password_confirmation", "new-password"),
        ])
        .await
        .assert_invalid_in("updatePassword", &["current_password"]);

    app.put("/user/password")
        .acting_as(&user)
        .form([
            ("current_password", common::PASSWORD),
            ("password", "new-password"),
            ("password_confirmation", "new-password"),
        ])
        .await
        .assert_redirect()
        .assert_session_has("status", "password-updated");
    assert_eq!(events.dispatched::<PasswordUpdatedViaController<User>>().len(), 1);

    app.post("/login")
        .form([("email", "taylor@laravel.com"), ("password", "new-password")])
        .await
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_confirm_their_password(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.get("/user/confirm-password")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("confirm password page");

    app.get("/user/confirmed-password-status")
        .acting_as(&user)
        .await
        .assert_json(json!({ "confirmed": false }));

    app.post("/user/confirm-password")
        .acting_as(&user)
        .form([("password", "wrong")])
        .await
        .assert_invalid(&["password"]);

    let confirmed = app
        .post("/user/confirm-password")
        .acting_as(&user)
        .with_session(json!({ "url": { "intended": "http://localhost/user/two-factor-qr-code" } }))
        .form([("password", common::PASSWORD)])
        .await;
    confirmed
        .assert_redirect_to("/user/two-factor-qr-code")
        .assert_session_present("auth.password_confirmed_at");

    app.get("/user/confirmed-password-status")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_json(json!({ "confirmed": true }))
        .assert_header_present("x-retry-after");

    app.travel(16.minutes());
    app.get("/user/confirmed-password-status")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_json(json!({ "confirmed": false }));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_password_confirmation_redirects_back_to_the_page_asked_for(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    let asked = app.get("/user/two-factor-qr-code").acting_as(&user).await;
    asked
        .assert_redirect_to("/user/confirm-password")
        .assert_session_has("url.intended", "http://localhost/user/two-factor-qr-code");

    let confirmed = app
        .post("/user/confirm-password")
        .acting_as(&user)
        .with_cookies_from(&asked)
        .form([("password", common::PASSWORD)])
        .await;
    confirmed.assert_redirect_to("/user/two-factor-qr-code");

    app.get("/user/two-factor-qr-code")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_ok()
        .assert_json(json!([]));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn changing_the_password_invalidates_reset_links(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let user = common::user().await?;

    app.post("/forgot-password")
        .form([("email", "taylor@laravel.com")])
        .await;
    let token = mail.queued::<ResetPasswordEmail>()[0].mailable().token.clone();

    app.put("/user/password")
        .acting_as(&user)
        .form([
            ("current_password", common::PASSWORD),
            ("password", "new-password"),
            ("password_confirmation", "new-password"),
        ])
        .await
        .assert_session_has("status", "password-updated");

    app.post("/reset-password")
        .json(json!({
            "token": token,
            "email": "taylor@laravel.com",
            "password": "another-password",
            "password_confirmation": "another-password",
        }))
        .await
        .assert_invalid(&["email"]);

    Ok(())
}
