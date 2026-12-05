//! A frontend-agnostic authentication backend for [Laravel for Rust](https://github.com/laravel/rust-framework),
//! after [Laravel Fortify](https://github.com/laravel/fortify).
//!
//! [`Fortify`] registers the routes and handlers that logging in, registration, password resets,
//! email verification, profile and password updates, password confirmation, and two-factor
//! authentication need, while your application provides the pages:
//!
//! ```ignore
//! // src/fortify.rs
//! use laravel_fortify::{Fortify, TwoFactorOptions, Views};
//!
//! pub fn fortify() -> Fortify<User> {
//!     Fortify::new()
//!         .home("/dashboard")
//!         .views(Views::inertia_pages("auth/"))
//!         .registration(CreateNewUser)
//!         .reset_passwords()
//!         .email_verification()
//!         .update_profile_information(UpdateUserProfileInformation)
//!         .update_passwords()
//!         .two_factor_authentication(TwoFactorOptions::new())
//! }
//!
//! // src/app.rs
//! Application::configure()
//!     .with_auth(|auth, _| {
//!         auth.session::<model::Users<User>>();
//!         fortify::fortify().pages(auth);
//!     })
//!     .with_providers(|providers| {
//!         providers.add(fortify::fortify());
//!     })
//! ```
//!
//! Fortify builds on the framework's own authentication: the session guard logs users in,
//! [`Passwords`](laravel::auth::Passwords) sends reset links, and
//! [`EmailVerification`](laravel::auth::EmailVerification) verifies email addresses.

mod actions;
mod console;
pub mod events;
mod features;
mod fortify;
pub mod handlers;
mod middleware;
#[cfg(feature = "passkeys")]
mod passkeys;
mod pipeline;
mod qr;
mod responses;
mod routes;
mod totp;
mod two_factor;
mod user;
mod views;

pub use actions::{CreatesNewUsers, UpdatesUserProfileInformation};
pub use console::Install;
pub use features::{Feature, PasskeyOptions, TwoFactorOptions};
pub use fortify::{Action, Fortify, Redirects};
pub use middleware::RequirePassword;
pub use pipeline::{Credentials, LoginStep};
pub use qr::qr_code_svg;
pub use totp::{Totp, TwoFactorProvider};
pub use user::FortifyUser;
pub use views::{PageData, Views};

#[cfg(feature = "passkeys")]
pub use laravel_passkeys;

/// A boxed future that is `Send`, as custom providers and callbacks return.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
