# Fortify for Laravel for Rust

A frontend-agnostic authentication backend for [Laravel for Rust](https://github.com/laravel/rust-framework), after [Laravel Fortify](https://github.com/laravel/fortify). It registers the routes and handlers for logging in, registration, password resets, email verification, profile and password updates, password confirmation, and two-factor authentication. Your application provides the pages.

It builds on the framework's own authentication: the session guard logs users in, `Passwords` sends reset links, and `EmailVerification` verifies email addresses. See [Compared with laravel/fortify](#compared-with-laravelfortify).

## Install

```toml
[dependencies]
laravel-rust-fortify = { version = "0.3", features = ["inertia", "passkeys"] }
```

The crate imports as `laravel_fortify`. The `inertia` feature adds `Views::inertia_pages`, and `passkeys` adds passkeys through [laravel-passkeys](https://github.com/reusserdesign/laravel-rust-passkeys-server). It needs `laravel-rust` 0.4 with the `database` feature and Rust 1.99.

To start from Fortify's actions and configuration, run `laravel fortify:install`, as `php artisan fortify:install` does. It writes `src/actions/fortify.rs` and `src/fortify.rs`, and prints the lines to add to `src/app.rs`.

## Set up

Build Fortify in a function, so `src/app.rs` can register it and mark its pages:

```rust
// src/fortify.rs
use laravel_fortify::{Fortify, TwoFactorOptions, Views};

use crate::actions::{CreateNewUser, UpdateUserProfileInformation};
use crate::models::User;

pub fn fortify() -> Fortify<User> {
    Fortify::new()
        .home("/dashboard")
        .views(Views::inertia_pages("auth/"))
        .registration(CreateNewUser)
        .reset_passwords()
        .email_verification()
        .update_profile_information(UpdateUserProfileInformation)
        .update_passwords()
        .two_factor_authentication(TwoFactorOptions::new())
}
```

```rust
// src/app.rs
Application::configure()
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
        fortify::fortify().pages(auth);
    })
    .with_providers(|providers| {
        providers.add(fortify::fortify());
    })
```

Packages can't register guards, so the application keeps its session guard. `pages` marks the login, reset password, and email verification pages that Fortify serves, so `Authenticate` sends guests to Fortify's login page and reset links open Fortify's reset page. Mark your own `#[laravel::auth::page(home)]`.

Login, logout, and password confirmation are always on. Each other feature is a builder method:

| Method | Routes |
| --- | --- |
| `registration(action)` | `GET`, `POST /register` |
| `reset_passwords()` | `GET`, `POST /forgot-password`, `GET /reset-password/{token}`, `POST /reset-password` |
| `email_verification()` | `GET /email/verify`, `GET /email/verify/{id}/{hash}`, `POST /email/verification-notification` |
| `update_profile_information(action)` | `PUT /user/profile-information` |
| `update_passwords()` | `PUT /user/password` |
| `two_factor_authentication(options)` | `GET`, `POST /two-factor-challenge`, and the `/user/two-factor-*` routes |
| `passkeys(options)` | `/passkeys/login`, `/passkeys/confirm`, `/user/passkeys`, and their `options` routes |

`reset_passwords` and `email_verification` send mail to `mail::to(&user)`, so they need `impl From<&User> for Address`. `email_verification` also needs `User` to derive `MustVerifyEmail`. A feature that `User` can't support doesn't compile.

### The user

`User` is a model that derives `Authenticatable`, as new applications define it. For two-factor authentication, add three fields:

```rust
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
```

The provider registers a migration that adds the columns to `users` when two-factor authentication is on. `ignore_migrations()` skips it. The application doesn't start when a column is missing.

### Actions

Registration and profile updates depend on your model, so you write them, as `fortify:install` publishes them to `app/Actions/Fortify`. Each action names the form it validates. Fortify validates the form before the action runs:

```rust
// src/actions.rs
use laravel::hash::Password;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel_fortify::{CreatesNewUsers, UpdatesUserProfileInformation};

use crate::models::User;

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
        create!(User { name: &input.name, email: &input.email, password: &input.password }).await
    }
}

#[laravel::input]
#[validate(authenticated, form = "updateProfileInformation")]
pub struct ProfileInformation {
    #[validate(required, max_length(255))]
    name: String,
    #[transform(lowercase)]
    #[validate(required, email, max_length(255), unique(User::email, ignore = user))]
    email: String,
}

pub struct UpdateUserProfileInformation;

impl UpdatesUserProfileInformation<User> for UpdateUserProfileInformation {
    type Input = ProfileInformation;

    async fn update(&self, mut user: User, input: ProfileInformation) -> laravel::Result<()> {
        update!(user { name: &input.name, email: &input.email }).await
    }
}
```

Password updates and resets need no action. They validate the new password with the `password` rule, so your application's `PasswordRule` applies, and they check the current password with `current_password`. Their errors go to the `updatePassword` form, as in Fortify's error bag.

## Views

Fortify serves the `GET` route of each page you set. `Views::inertia_pages("auth/")` renders the Inertia pages `auth/login`, `auth/register`, `auth/forgot-password`, `auth/reset-password`, `auth/verify-email`, `auth/confirm-password`, and `auth/two-factor-challenge`. `Views::view_prefix("auth.")` renders templates of the same names. Both pass `PageData` (the reset `token` and `email`, and the flashed `status`).

To render a page yourself, set it to an async closure that takes the `Request`:

```rust
use laravel::inertia::{self, props};
use laravel_fortify::{PageData, Views};

Views::new()
    .login(async |_request: Request| inertia::render("Auth/Login", props! { "canResetPassword" => true }))
    .reset_password(async |request: Request| {
        let page = PageData::of(&request);
        inertia::render("Auth/ResetPassword", props! { "token" => page.token, "email" => page.email })
    })
```

Leave the views out for a single-page application that renders its own pages. Fortify then serves only the routes that act, and answers JSON requests with JSON.

## Responses and redirects

Every action answers JSON when the request asks for it, and otherwise redirects, flashing a `status` such as `two-factor-authentication-enabled`. Logins and registrations go to the page the user wanted, or else `home`. To send each kind of action somewhere else, pass `Redirects`:

```rust
Fortify::new()
    .home("/dashboard")
    .redirects(Redirects::new().logout("/goodbye").register("/welcome"))
```

To replace a response, as binding `LoginResponse` does, use `respond`:

```rust
use laravel_fortify::Action;

Fortify::new().respond(Action::Register, |_request| Ok(Redirect::to("/onboarding").into_response()))
```

## Two-factor authentication

`TwoFactorOptions::new()` asks users to confirm two-factor authentication with a code before it applies, and to confirm their password before they manage it, as new Fortify applications do. Turn either off with `confirm(false)` and `confirm_password(false)`.

A user with two-factor authentication logs in with their password, then goes to `/two-factor-challenge` (or gets `{"two_factor": true}`) and enters a code from their authenticator app or a recovery code. A code works once. A recovery code works once, and a new one replaces it.

The secret and recovery codes are encrypted with `APP_KEY`. `Fortify` has the methods your pages need: `has_enabled_two_factor_authentication`, `two_factor_qr_code_svg`, `two_factor_qr_code_url`, `two_factor_secret`, and `recovery_codes`. `two_factor_provider` replaces the TOTP provider, and `generate_recovery_codes_using` replaces the recovery codes.

To turn off two-factor authentication that a user enabled but never confirmed, call `ensure_two_factor_state_is_valid(&request, &user)` from the handler of your two-factor settings page, as `InteractsWithTwoFactorState` does.

## Passkeys

With the `passkeys` feature, `passkeys(PasskeyOptions::new())` serves the routes the [`@laravel/passkeys`](https://github.com/laravel/passkeys) client calls: logging in with a passkey, confirming the password with one, and adding and deleting them. `User` may be keyed by an integer, a UUID, or a ULID, as laravel-passkeys keeps `user_id` as text for users keyed by text. Adding and deleting passkeys needs a confirmed password, unless `confirm_password(false)` is set.

The routes follow Fortify's paths and prefix, take 10 requests a minute (`passkey_limit`), and send users to the login redirect. `PASSKEYS_RELYING_PARTY_ID`, `PASSKEYS_ALLOWED_ORIGINS`, `PASSKEYS_USER_HANDLE_SECRET`, and `PASSKEYS_TIMEOUT` configure the relying party, defaulting to `APP_URL` and `APP_KEY`. A passkey that confirms the password also satisfies `require_password()`.

`passkey_endpoints(Some("/settings/passkeys/new"), Some("/settings/passkeys"))` serves `/.well-known/passkey-endpoints`, so password managers can link users to their passkey pages. `laravel_fortify::laravel_passkeys` re-exports the package, for the `Passkey` model and its events.

## Protecting routes with a password

`require_password()` is Laravel's `password.confirm` middleware. It sends users who haven't confirmed their password for 15 minutes (`password_timeout`) to confirm it, then back:

```rust
route
    .middleware((Authenticate, fortify::fortify().require_password()))
    .group(|route| {
        route.delete("/account", account::destroy);
    });
```

## Customizing

| Method | |
| --- | --- |
| `prefix("/auth")`, `domain("accounts.example.com")` | Where the routes are served |
| `path("login", "/sign-in")` | A route's path, by Fortify's route name |
| `ignore_routes()` | Register the routes yourself with `fortify.routes(route)` |
| `login_limit(..)`, `two_factor_limit(..)`, `verification_limit(..)` | Rate limits: 5, 5, and 6 a minute |
| `keep_username_case()` | Don't lowercase usernames |
| `authenticate_using(..)` | Check credentials yourself, as `Fortify::authenticateUsing` does |
| `authenticate_through(..)` | Replace the login pipeline, as `Fortify::authenticateThrough` does |
| `confirm_passwords_using(..)` | Check confirmed passwords yourself |

The login pipeline's steps are `LoginStep`s: `EnsureLoginIsNotThrottled`, `CanonicalizeUsername`, `RedirectIfTwoFactorAuthenticatable`, `AttemptToAuthenticate`, `PrepareAuthenticatedSession`, and your own with `LoginStep::custom`. A custom step can read and change the `Credentials`, including the user once a step has checked the password, and returning a response ends the login:

```rust
use laravel_fortify::{Credentials, LoginStep};

Fortify::new().authenticate_through(|_request| {
    vec![
        LoginStep::EnsureLoginIsNotThrottled,
        LoginStep::CanonicalizeUsername,
        LoginStep::RedirectIfTwoFactorAuthenticatable,
        LoginStep::custom(|_request, credentials: &mut Credentials<User>| Box::pin(async move {
            if credentials.user.as_ref().is_some_and(|user| user.suspended_at.is_some()) {
                laravel::validation::invalid!(email => "This account has been suspended.");
            }
            Ok(None)
        })),
        LoginStep::AttemptToAuthenticate,
        LoginStep::PrepareAuthenticatedSession,
    ]
})
```

The handlers are public and generic over the user, so `route!(laravel_fortify::handlers::login::<User>)` finds a route's URL.

## Events

Fortify dispatches `Registered`, `Verified`, `PasswordReset`, `PasswordUpdatedViaController`, `Failed`, `Lockout`, `TwoFactorAuthenticationChallenged`, `TwoFactorAuthenticationEnabled`, `TwoFactorAuthenticationConfirmed`, `TwoFactorAuthenticationDisabled`, `TwoFactorAuthenticationFailed`, `ValidTwoFactorAuthenticationCodeProvided`, `RecoveryCodesGenerated`, and `RecoveryCodeReplaced`, from `laravel_fortify::events`. Listen with your user type:

```rust
events.listen(async |event: Event<Registered<User>>| {
    tracing::info!(user = event.user.id, "registered");
});
```

## Testing

`Totp::current_code(&secret)` returns the code an authenticator app shows now, by the application's clock:

```rust
let fortify = fortify::fortify();
fortify.enable_two_factor_authentication(&user, false).await?;
let user = User::find_or_fail(user.id).await?;
let secret = fortify.two_factor_secret(&user)?.unwrap();
fortify.confirm_two_factor_authentication(&user, &Totp::current_code(&secret)?).await?;

// Confirming spent the current code, so wait for the next one...
app.travel(30.seconds());

let login = app.post("/login").form([("email", user.email.as_str()), ("password", "password")]).await;
login.assert_redirect_to("/two-factor-challenge");

app.post("/two-factor-challenge")
    .with_cookies_from(&login)
    .form([("code", Totp::current_code(&secret)?.as_str())])
    .await
    .assert_authenticated_as(&user);
```

Run the package's own tests with:

```shell
cargo test --all-features
```

## Compared with laravel/fortify

The same:

- The routes, their paths, the `paths` overrides, `prefix`, `domain`, and the `views` switch.
- The features and options, including two-factor confirmation, password confirmation, and passkeys with the well-known endpoints.
- The login pipeline and its steps, replaceable with `authenticate_through`.
- `fortify:install`, writing the actions and configuration to start from.
- JSON and redirect responses, the flashed statuses, the error bags, the session keys (`login.id`, `auth.password_confirmed_at`), and the events.
- TOTP codes and `otpauth://` URLs that authenticator apps accept, an SVG QR code, and 8 recovery codes.

Different:

- Fortify is a builder you register as a provider, not a config file and `FortifyServiceProvider` callbacks.
- Actions are traits with a typed, validated `Input`, not classes that call `Validator::make`. Password updates and resets need no action.
- Views are closures, and `Views::inertia_pages` renders Inertia pages.
- Custom responses take an `Action`, not a bound response contract. Pipeline steps are `LoginStep`s, not classes.
- A route's URL comes from its handler, not its name.
- Two-factor secrets are encrypted with Laravel for Rust's encrypter, so they can't be shared with a PHP application's database.
- Passkeys come from [laravel-passkeys](https://github.com/reusserdesign/laravel-rust-passkeys-server), the port of laravel/passkeys, behind the `passkeys` feature.
- `fortify:install` writes Rust files, and the profile action it writes can't send a verification email itself: users ask for a link at `/email/verification-notification`.
- Changing the password deletes a pending reset token, as Fortify does, through the framework's cache key for it.

## License

MIT. See [LICENSE](LICENSE).
