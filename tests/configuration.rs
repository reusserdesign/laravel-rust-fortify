mod common;

use laravel::auth::Authenticatable;
use laravel::hash::PasswordHash;
use laravel::http::{IntoResponse, Redirect};
use laravel::model::model;
use laravel::testing::prelude::*;
use laravel_fortify::{Action, Feature, Fortify, Redirects, TwoFactorOptions, Views};

use common::User;

fn custom() -> Fortify<User> {
    common::fortify()
        .prefix("/auth")
        .path("login", "/sign-in")
        .redirects(Redirects::new().logout("/goodbye").register("/welcome"))
        .respond(Action::Login, |_request| {
            Ok(Redirect::to("/custom-home").into_response())
        })
}

fn create_custom() -> Application {
    common::configure_with(custom).create()
}

#[laravel::test(app = create_custom)]
async fn routes_follow_the_prefix_and_paths(app: Application) -> laravel::Result<()> {
    let user = common::user().await?;

    app.get("/login").await.assert_not_found();
    app.get("/auth/sign-in").await.assert_ok().assert_see("login page");
    app.get("/dashboard").await.assert_redirect_to("/auth/sign-in");

    app.post("/auth/sign-in")
        .form([("email", "taylor@laravel.com"), ("password", common::PASSWORD)])
        .await
        .assert_redirect_to("/custom-home")
        .assert_authenticated_as(&user);

    app.post("/auth/logout")
        .acting_as(&user)
        .await
        .assert_redirect_to("/goodbye");

    app.post("/auth/register")
        .form([
            ("name", "Abigail"),
            ("email", "abigail@laravel.com"),
            ("password", "secret-password"),
            ("password_confirmation", "secret-password"),
        ])
        .await
        .assert_redirect_to("/welcome");

    Ok(())
}

fn spa() -> Fortify<User> {
    Fortify::new()
        .registration(common::CreateNewUser)
        .email_verification()
        .two_factor_authentication(TwoFactorOptions::new())
}

fn create_spa() -> Application {
    common::configure_with(spa).create()
}

#[laravel::test(app = create_spa)]
async fn without_views_only_the_actions_are_served(app: Application) -> laravel::Result<()> {
    common::user().await?;

    // Only the actions' POST routes exist...
    app.get("/login").await.assert_status(405);
    app.get("/register").await.assert_status(405);
    app.get("/forgot-password").await.assert_not_found();
    app.get("/email/verify").await.assert_not_found();
    app.get("/dashboard").await.assert_unauthorized();

    app.post("/login")
        .json(json!({ "email": "taylor@laravel.com", "password": common::PASSWORD }))
        .await
        .assert_ok();

    Ok(())
}

fn ignored() -> Fortify<User> {
    common::fortify().ignore_routes()
}

fn create_ignored() -> Application {
    common::configure_with(ignored)
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.prefix("/accounts").group(|route| ignored().routes(route));
            });
        })
        .create()
}

#[laravel::test(app = create_ignored)]
async fn applications_can_register_the_routes_themselves(app: Application) {
    app.get("/login").await.assert_not_found();
    app.get("/accounts/login").await.assert_ok().assert_see("login page");
}

fn inertia() -> Fortify<User> {
    common::fortify().views(Views::inertia_pages("auth/"))
}

struct HandleInertiaRequests;

impl laravel::inertia::Middleware for HandleInertiaRequests {}

fn create_inertia() -> Application {
    common::configure_with(inertia)
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(HandleInertiaRequests));
            });
        })
        .create()
}

#[laravel::test(app = create_inertia)]
async fn inertia_pages_get_the_page_data(app: Application) {
    app.get("/login")
        .header("x-inertia", "true")
        .await
        .assert_inertia()
        .component("auth/login");

    app.get("/reset-password/secret-token?email=taylor%40laravel.com")
        .header("x-inertia", "true")
        .await
        .assert_inertia()
        .component("auth/reset-password")
        .equals("token", "secret-token")
        .equals("email", "taylor@laravel.com");
}

#[laravel::test(app = common::create)]
async fn pages_can_check_which_features_are_on() {
    let fortify = common::fortify();

    assert!(fortify.enabled(Feature::TwoFactorAuthentication));
    assert!(fortify.confirms_two_factor_authentication());
    assert!(fortify.has_profile_features());
    assert!(!Fortify::<User>::new().has_profile_features());
}

/// A user without the two-factor columns.
#[model(table = "users")]
#[derive(Authenticatable)]
pub struct Member {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<laravel::auth::RememberToken>,
}

#[laravel::test]
async fn two_factor_authentication_needs_its_columns() {
    let error = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DB_CONNECTION", "sqlite"), ("DATABASE_URL", "sqlite::memory:")])
        .with_providers(|providers| {
            providers.add(Fortify::<Member>::new().two_factor_authentication(TwoFactorOptions::new()));
        })
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(
        error.contains("needs a `two_factor_secret` column on `Member`"),
        "{error}"
    );
    assert!(error.contains("`two_factor_confirmed_at`"), "{error}");
}
