#![allow(dead_code)]

pub mod authenticator;

use laravel::auth::{Authenticatable, Authenticate, MustVerifyEmail, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::http::Request;
use laravel::mail::Address;
use laravel::model::{self, create, model, update};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_fortify::{
    CreatesNewUsers, Fortify, PasskeyOptions, TwoFactorOptions, UpdatesUserProfileInformation, Views,
};

laravel::db::migrations!(pub fn migrations = "tests/migrations");

#[model]
#[derive(Authenticatable, MustVerifyEmail)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    #[serde(skip)]
    pub two_factor_secret: Option<String>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<String>,
    pub two_factor_confirmed_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl From<&User> for Address {
    fn from(user: &User) -> Self {
        Address::new(&user.email).with_name(&user.name)
    }
}

#[laravel::input]
#[validate(anyone)]
pub struct Registration {
    #[validate(required, max_length(255))]
    name: String,
    #[transform(lowercase)]
    #[validate(required, email, max_length(255), unique(User::email))]
    email: String,
    #[validate(required, password, confirmed)]
    password: Password,
}

pub struct CreateNewUser;

impl CreatesNewUsers<User> for CreateNewUser {
    type Input = Registration;

    async fn create(&self, input: Registration) -> laravel::Result<User> {
        create!(User {
            name: &input.name,
            email: &input.email,
            password: &input.password,
        })
        .await
    }
}

#[laravel::input]
#[validate(authenticated, form = "updateProfileInformation")]
pub struct ProfileInformation {
    #[validate(required, max_length(255))]
    name: String,
    #[transform(lowercase)]
    #[validate(required, email, max_length(255))]
    email: String,
}

pub struct UpdateUserProfileInformation;

impl UpdatesUserProfileInformation<User> for UpdateUserProfileInformation {
    type Input = ProfileInformation;

    async fn update(&self, mut user: User, input: ProfileInformation) -> laravel::Result<()> {
        update!(user {
            name: &input.name,
            email: &input.email
        })
        .await
    }
}

/// Fortify with every feature, and pages that name themselves.
pub fn fortify() -> Fortify<User> {
    Fortify::new()
        .home("/dashboard")
        .views(views())
        .registration(CreateNewUser)
        .reset_passwords()
        .email_verification()
        .update_profile_information(UpdateUserProfileInformation)
        .update_passwords()
        .two_factor_authentication(TwoFactorOptions::new())
        .passkeys(PasskeyOptions::new())
        .passkey_endpoints(Some("/settings/passkeys/new"), Some("/settings/passkeys"))
}

pub fn views() -> Views {
    Views::new()
        .login(async |_request: Request| "login page")
        .register(|_request: Request| async { "register page" })
        .forgot_password(|_request: Request| async { "forgot password page" })
        .reset_password(|request: Request| async move {
            let page = laravel_fortify::PageData::of(&request);
            format!("reset password page: {:?} {:?}", page.token, page.email)
        })
        .verify_email(|_request: Request| async { "verify email page" })
        .confirm_password(|_request: Request| async { "confirm password page" })
        .two_factor_challenge(|_request: Request| async { "two-factor challenge page" })
}

pub fn configure_with(fortify: impl Fn() -> Fortify<User> + Send + Sync + 'static) -> ApplicationBuilder {
    let provider = fortify();
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "http://localhost"),
            ("APP_NAME", "Acme"),
            ("BCRYPT_ROUNDS", "4"),
            ("CACHE_STORE", "memory"),
            ("SESSION_DRIVER", "memory"),
            ("QUEUE_CONNECTION", "sync"),
            ("MAIL_MAILER", "log"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_migrations(migrations())
        .with_auth(move |auth, _| {
            auth.session::<model::Users<User>>();
            fortify().pages(auth);
        })
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/dashboard", async || "dashboard").middleware(Authenticate);
            });
        })
        .refresh_database()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(fortify)
}

pub fn create() -> Application {
    configure().create()
}

pub const PASSWORD: &str = "password";

pub async fn user() -> laravel::Result<User> {
    create!(User {
        name: "Taylor",
        email: "taylor@laravel.com",
        password: PASSWORD,
        email_verified_at: Some(laravel::now().timestamp()),
    })
    .await
}

/// Finds `user` again, with what the requests stored.
pub async fn fresh(user: &User) -> laravel::Result<User> {
    User::find_or_fail(user.id).await
}
