mod common;

use laravel::testing::prelude::*;
use laravel_fortify::events::{Failed, Lockout};

#[laravel::test(app = common::create)]
async fn the_login_page_is_served_to_guests(app: Application) -> laravel::Result<()> {
    app.get("/login").await.assert_ok().assert_see("login page");

    let user = common::user().await?;
    app.get("/login").acting_as(&user).await.assert_redirect();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_log_in(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.post("/login")
        .form([("email", "Taylor@Laravel.com"), ("password", common::PASSWORD)])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn json_logins_report_no_two_factor_challenge(app: Application) -> laravel::Result<()> {
    common::user().await?;

    app.post("/login")
        .json(json!({ "email": "taylor@laravel.com", "password": common::PASSWORD }))
        .await
        .assert_ok()
        .assert_json(json!({ "two_factor": false }));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn wrong_passwords_are_refused(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    common::user().await?;

    app.post("/login")
        .from("/login")
        .form([("email", "taylor@laravel.com"), ("password", "wrong")])
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_invalid_messages(&[("email", "These credentials do not match our records.")])
        .assert_guest();

    assert_eq!(events.dispatched::<Failed>().len(), 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn logins_need_a_username_and_password(app: Application) {
    app.post("/login")
        .json(json!({}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email", "password"]);
}

#[laravel::test(app = common::create)]
async fn repeated_failures_lock_the_username_out(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    common::user().await?;

    for _ in 0..5 {
        app.post("/login")
            .json(json!({ "email": "taylor@laravel.com", "password": "wrong" }))
            .await
            .assert_unprocessable();
    }

    app.post("/login")
        .json(json!({ "email": "taylor@laravel.com", "password": common::PASSWORD }))
        .await
        .assert_too_many_requests()
        .assert_header_present("retry-after")
        .assert_invalid_messages(&[("email", "Too many login attempts.")]);

    assert_eq!(events.dispatched::<Lockout>().len(), 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn lockouts_cover_an_ipv6_network(app: Application) -> laravel::Result<()> {
    common::user().await?;
    let ip = |address: &str| address.parse::<std::net::IpAddr>().unwrap();

    // Each attempt comes from a different address in one /64, as a client rotating addresses would.
    for host in 1..=5 {
        app.post("/login")
            .with_ip(ip(&format!("2001:db8:1:2::{host}")))
            .json(json!({ "email": "taylor@laravel.com", "password": "wrong" }))
            .await
            .assert_unprocessable();
    }

    app.post("/login")
        .with_ip(ip("2001:db8:1:2::99"))
        .json(json!({ "email": "taylor@laravel.com", "password": common::PASSWORD }))
        .await
        .assert_too_many_requests();
    app.post("/login")
        .with_ip(ip("2001:db8:1:3::1"))
        .json(json!({ "email": "taylor@laravel.com", "password": common::PASSWORD }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_log_out(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.post("/logout")
        .acting_as(&user)
        .await
        .assert_redirect_to("/")
        .assert_guest();

    app.post("/logout")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn guests_go_to_the_login_page(app: Application) {
    app.get("/user/confirm-password").await.assert_redirect_to("/login");
}

fn with_a_custom_step() -> laravel_fortify::Fortify<common::User> {
    use laravel_fortify::{Credentials, LoginStep};

    common::fortify().authenticate_through(|_request| {
        vec![
            LoginStep::EnsureLoginIsNotThrottled,
            LoginStep::CanonicalizeUsername,
            LoginStep::RedirectIfTwoFactorAuthenticatable,
            LoginStep::custom(|_request, credentials: &mut Credentials<common::User>| {
                Box::pin(async move {
                    if credentials.user.as_ref().is_some_and(|user| user.name == "Suspended") {
                        laravel::validation::invalid!(email => "This account has been suspended.");
                    }
                    Ok(None)
                })
            }),
            LoginStep::AttemptToAuthenticate,
            LoginStep::PrepareAuthenticatedSession,
        ]
    })
}

fn create_with_a_custom_step() -> Application {
    common::configure_with(with_a_custom_step).create()
}

#[laravel::test(app = create_with_a_custom_step)]
async fn logins_go_through_the_applications_pipeline(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;
    laravel::model::create!(common::User {
        name: "Suspended",
        email: "suspended@laravel.com",
        password: common::PASSWORD,
    })
    .await?;

    app.post("/login")
        .form([("email", "suspended@laravel.com"), ("password", common::PASSWORD)])
        .await
        .assert_invalid_messages(&[("email", "This account has been suspended.")])
        .assert_guest();

    app.post("/login")
        .form([("email", "taylor@laravel.com"), ("password", common::PASSWORD)])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);

    Ok(())
}
