//! The Fortify builder, which is also the package's service provider.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use laravel::auth::{AuthConfig, MustVerifyEmail};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::hash::Password;
use laravel::http::{Request, Response};
use laravel::mail::Address;
use laravel::rate_limit::Limit;
use laravel::routing::Router;

use crate::actions::{self, CreateUser, CreatesNewUsers, UpdateProfile, UpdatesUserProfileInformation};
use crate::features::{Feature, PasskeyOptions, TwoFactorOptions};
use crate::routes::{self, Installers};
use crate::totp::{Totp, TwoFactorProvider};
use crate::user::{self, FortifyUser};
use crate::views::Views;
use crate::{BoxFuture, LoginStep, RequirePassword};

laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");

pub(crate) type AuthenticateUsing<U> =
    Arc<dyn for<'a> Fn(&'a Request, &'a str, &'a Password) -> BoxFuture<'a, laravel::Result<Option<U>>> + Send + Sync>;

pub(crate) type ConfirmPasswordsUsing<U> =
    Arc<dyn for<'a> Fn(&'a U, &'a Password) -> BoxFuture<'a, laravel::Result<bool>> + Send + Sync>;

pub(crate) type AuthenticateThrough<U> = Arc<dyn Fn(&Request) -> Vec<LoginStep<U>> + Send + Sync>;

/// Answers a successful action instead of Fortify's response. See [`Fortify::respond`].
pub(crate) type Responder = Arc<dyn Fn(&Request) -> laravel::Result<Response> + Send + Sync>;

/// The successful actions whose responses an application may replace with [`Fortify::respond`],
/// as it binds Fortify's response contracts, such as `LoginResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// A login without a two-factor challenge. Fortify sends `{"two_factor": false}`, or redirects
    /// to the page the user wanted, or else the login redirect.
    Login,
    /// A passed two-factor challenge. Fortify sends `204`, or redirects as [`Login`](Self::Login)
    /// does.
    TwoFactorLogin,
    /// A logout. Fortify sends `204`, or redirects to the logout redirect.
    Logout,
    /// A registration. Fortify sends `201`, or redirects to the registration redirect.
    Register,
    /// A password reset. Fortify sends a message, or redirects to the login page with the message
    /// as the status.
    PasswordReset,
    /// A request for a password reset link. Fortify sends a message, or redirects back with the
    /// message as the status.
    PasswordResetLinkSent,
    /// A password update. Fortify sends `200`, or redirects back with the status
    /// `password-updated`.
    PasswordUpdated,
    /// A profile update. Fortify sends `200`, or redirects back with the status
    /// `profile-information-updated`.
    ProfileInformationUpdated,
    /// A verified email. Fortify sends `204`, or redirects to the page the user wanted, or else
    /// the email verification redirect with `?verified=1`.
    EmailVerified,
    /// A new verification link. Fortify sends `202`, or redirects back with the status
    /// `verification-link-sent`.
    VerificationLinkSent,
    /// A confirmed password. Fortify sends `201`, or redirects to the page the user wanted, or
    /// else the password confirmation redirect.
    PasswordConfirmed,
    /// Two-factor authentication turned on. Fortify sends `200`, or redirects back with the
    /// status `two-factor-authentication-enabled`.
    TwoFactorEnabled,
    /// Two-factor authentication confirmed. Fortify sends `200`, or redirects back with the status
    /// `two-factor-authentication-confirmed`.
    TwoFactorConfirmed,
    /// Two-factor authentication turned off. Fortify sends `200`, or redirects back with the
    /// status `two-factor-authentication-disabled`.
    TwoFactorDisabled,
    /// New recovery codes. Fortify sends `200`, or redirects back with the status
    /// `recovery-codes-generated`.
    RecoveryCodesGenerated,
}

/// Where users go after each kind of action, as Fortify's `redirects` config sets it. Each one
/// that isn't set goes to [`Fortify::home`].
#[derive(Debug, Clone, Default)]
pub struct Redirects {
    pub(crate) login: Option<String>,
    pub(crate) logout: Option<String>,
    pub(crate) register: Option<String>,
    pub(crate) password_reset: Option<String>,
    pub(crate) email_verification: Option<String>,
    pub(crate) password_confirmation: Option<String>,
}

impl Redirects {
    /// No redirects of their own: every action goes home.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Where users go after logging in, unless they were on their way to another page.
    #[must_use]
    pub fn login(mut self, path: impl Into<String>) -> Self {
        self.login = Some(path.into());
        self
    }

    /// Where users go after logging out. `/` by default.
    #[must_use]
    pub fn logout(mut self, path: impl Into<String>) -> Self {
        self.logout = Some(path.into());
        self
    }

    /// Where users go after registering.
    #[must_use]
    pub fn register(mut self, path: impl Into<String>) -> Self {
        self.register = Some(path.into());
        self
    }

    /// Where users go after resetting their password. The login page by default, when Fortify
    /// serves it.
    #[must_use]
    pub fn password_reset(mut self, path: impl Into<String>) -> Self {
        self.password_reset = Some(path.into());
        self
    }

    /// Where users go after verifying their email address, unless they were on their way to
    /// another page.
    #[must_use]
    pub fn email_verification(mut self, path: impl Into<String>) -> Self {
        self.email_verification = Some(path.into());
        self
    }

    /// Where users go after confirming their password, unless they were on their way to another
    /// page.
    #[must_use]
    pub fn password_confirmation(mut self, path: impl Into<String>) -> Self {
        self.password_confirmation = Some(path.into());
        self
    }
}

/// Fortify for users of type `U`: the routes and handlers for logging in, registering, resetting
/// passwords, verifying email addresses, updating profiles and passwords, confirming passwords,
/// and two-factor authentication. Your application provides the pages.
///
/// `Fortify` is the package's service provider. Build it in a function, so `src/app.rs` can
/// register it and mark its pages:
///
/// ```ignore
/// // src/fortify.rs
/// use laravel_fortify::{Fortify, Views};
///
/// pub fn fortify() -> Fortify<User> {
///     Fortify::new()
///         .home("/dashboard")
///         .views(Views::inertia_pages("auth/"))
///         .registration(CreateNewUser)
///         .reset_passwords()
///         .email_verification()
///         .update_profile_information(UpdateUserProfileInformation)
///         .update_passwords()
///         .two_factor_authentication(TwoFactorOptions::new())
/// }
///
/// // src/app.rs
/// Application::configure()
///     .with_auth(|auth, _| {
///         auth.session::<model::Users<User>>();
///         fortify::fortify().pages(auth);
///     })
///     .with_providers(|providers| {
///         providers.add(fortify::fortify());
///     })
/// ```
pub struct Fortify<U: FortifyUser> {
    pub(crate) features: HashSet<Feature>,
    pub(crate) two_factor: TwoFactorOptions,
    pub(crate) views: Views,
    pub(crate) responses: HashMap<Action, Responder>,
    pub(crate) redirects: Redirects,
    pub(crate) home: String,
    pub(crate) prefix: Option<String>,
    pub(crate) domain: Option<String>,
    pub(crate) paths: HashMap<&'static str, String>,
    pub(crate) registers_routes: bool,
    pub(crate) registers_migrations: bool,
    pub(crate) lowercase_usernames: bool,
    pub(crate) email_field: String,
    pub(crate) login_limit: Option<Limit>,
    pub(crate) two_factor_limit: Option<Limit>,
    pub(crate) verification_limit: Limit,
    pub(crate) password_timeout: Duration,
    pub(crate) provider: Arc<dyn TwoFactorProvider>,
    pub(crate) recovery_code: Arc<dyn Fn() -> String + Send + Sync>,
    pub(crate) create_user: Option<CreateUser<U>>,
    pub(crate) update_profile: Option<UpdateProfile<U>>,
    pub(crate) authenticate_using: Option<AuthenticateUsing<U>>,
    pub(crate) confirm_passwords_using: Option<ConfirmPasswordsUsing<U>>,
    pub(crate) installers: Installers<U>,
    pub(crate) authenticate_through: Option<AuthenticateThrough<U>>,
    pub(crate) passkey_options: PasskeyOptions,
    pub(crate) passkey_limit: Option<Limit>,
    pub(crate) passkey_endpoints: (Option<String>, Option<String>),
}

impl<U: FortifyUser> Clone for Fortify<U> {
    fn clone(&self) -> Self {
        Self {
            features: self.features.clone(),
            two_factor: self.two_factor,
            views: self.views.clone(),
            responses: self.responses.clone(),
            redirects: self.redirects.clone(),
            home: self.home.clone(),
            prefix: self.prefix.clone(),
            domain: self.domain.clone(),
            paths: self.paths.clone(),
            registers_routes: self.registers_routes,
            registers_migrations: self.registers_migrations,
            lowercase_usernames: self.lowercase_usernames,
            email_field: self.email_field.clone(),
            login_limit: self.login_limit,
            two_factor_limit: self.two_factor_limit,
            verification_limit: self.verification_limit,
            password_timeout: self.password_timeout,
            provider: Arc::clone(&self.provider),
            recovery_code: Arc::clone(&self.recovery_code),
            create_user: self.create_user.clone(),
            update_profile: self.update_profile.clone(),
            authenticate_using: self.authenticate_using.clone(),
            confirm_passwords_using: self.confirm_passwords_using.clone(),
            installers: self.installers,
            authenticate_through: self.authenticate_through.clone(),
            passkey_options: self.passkey_options,
            passkey_limit: self.passkey_limit,
            passkey_endpoints: self.passkey_endpoints.clone(),
        }
    }
}

impl<U: FortifyUser> fmt::Debug for Fortify<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut features: Vec<_> = self.features.iter().map(|feature| feature.name()).collect();
        features.sort_unstable();
        f.debug_struct("Fortify")
            .field("user", &std::any::type_name::<U>())
            .field("features", &features)
            .field("views", &self.views)
            .field("home", &self.home)
            .field("prefix", &self.prefix)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl<U: FortifyUser> Default for Fortify<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: FortifyUser> Fortify<U> {
    /// Fortify with login, logout, and password confirmation, which are always on, and no
    /// optional features.
    #[must_use]
    pub fn new() -> Self {
        Self {
            features: HashSet::new(),
            two_factor: TwoFactorOptions::default(),
            views: Views::default(),
            responses: HashMap::new(),
            redirects: Redirects::default(),
            home: "/home".to_owned(),
            prefix: None,
            domain: None,
            paths: HashMap::new(),
            registers_routes: true,
            registers_migrations: true,
            lowercase_usernames: true,
            email_field: "email".to_owned(),
            login_limit: Some(Limit::per_minute(5)),
            two_factor_limit: Some(Limit::per_minute(5)),
            verification_limit: Limit::per_minute(6),
            password_timeout: Duration::from_secs(15 * 60),
            provider: Arc::new(Totp::default()),
            recovery_code: Arc::new(|| format!("{}-{}", laravel::str::random(10), laravel::str::random(10))),
            create_user: None,
            update_profile: None,
            authenticate_using: None,
            confirm_passwords_using: None,
            installers: Installers::default(),
            authenticate_through: None,
            passkey_options: PasskeyOptions::default(),
            passkey_limit: Some(Limit::per_minute(10)),
            passkey_endpoints: (None, None),
        }
    }

    /// Serve registration, creating users with `action`.
    #[must_use]
    pub fn registration<A: CreatesNewUsers<U>>(mut self, action: A) -> Self {
        self.features.insert(Feature::Registration);
        self.create_user = Some(actions::create_user(action));
        self
    }

    /// Serve the route that updates the user's profile information, saving it with `action`.
    #[must_use]
    pub fn update_profile_information<A: UpdatesUserProfileInformation<U>>(mut self, action: A) -> Self {
        self.features.insert(Feature::UpdateProfileInformation);
        self.update_profile = Some(actions::update_profile(action));
        self
    }

    /// Serve the route that changes the user's password. It asks for the current password, and
    /// validates the new one with the `password` rule, so the application's
    /// [`PasswordRule`](laravel::validation::PasswordRule) applies.
    #[must_use]
    pub fn update_passwords(mut self) -> Self {
        self.features.insert(Feature::UpdatePasswords);
        self
    }

    /// Serve the routes that manage two-factor authentication, and challenge users who have it on
    /// when they log in.
    #[must_use]
    pub fn two_factor_authentication(mut self, options: TwoFactorOptions) -> Self {
        self.features.insert(Feature::TwoFactorAuthentication);
        self.two_factor = options;
        self
    }

    /// Render Fortify's pages with `views`.
    #[must_use]
    pub fn views(mut self, views: Views) -> Self {
        self.views = views;
        self
    }

    /// Where users go after logging in, registering, and the other actions that [`Redirects`]
    /// leaves unset, as Fortify's `home` config sets it. `/home` by default.
    #[must_use]
    pub fn home(mut self, path: impl Into<String>) -> Self {
        self.home = path.into();
        self
    }

    /// Where users go after each kind of action.
    #[must_use]
    pub fn redirects(mut self, redirects: Redirects) -> Self {
        self.redirects = redirects;
        self
    }

    /// Answer `action` with `respond` instead of Fortify's response, as binding one of Fortify's
    /// response contracts does:
    ///
    /// ```ignore
    /// use laravel::prelude::*;
    /// use laravel_fortify::Action;
    ///
    /// Fortify::new().respond(Action::Register, |_request| Ok(Redirect::to("/welcome").into_response()))
    /// ```
    #[must_use]
    pub fn respond(
        mut self,
        action: Action,
        respond: impl Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    ) -> Self {
        self.responses.insert(action, Arc::new(respond));
        self
    }

    /// Put every route's path under `prefix`, such as `/auth`.
    #[must_use]
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Serve the routes on one host only, such as `accounts.example.com`.
    #[must_use]
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Serve the routes that Fortify names `name` at `path` instead of their default, as
    /// Fortify's `paths` config does. A name that a `GET` and a `POST` route share, such as
    /// `login`, moves both:
    ///
    /// ```ignore
    /// Fortify::new().path("login", "/sign-in").path("two-factor.login", "/sign-in/code")
    /// ```
    ///
    /// The names are `login`, `logout`, `register`, `password.request`, `password.reset`,
    /// `password.email`, `password.update`, `password.confirm`, `password.confirmation`,
    /// `verification.notice`, `verification.verify`, `verification.send`,
    /// `user-profile-information.update`, `user-password.update`, `two-factor.login`,
    /// `two-factor.enable`, `two-factor.confirm`, `two-factor.disable`, `two-factor.qr-code`,
    /// `two-factor.secret-key`, and `two-factor.recovery-codes`.
    #[must_use]
    pub fn path(mut self, name: &'static str, path: impl Into<String>) -> Self {
        self.paths.insert(name, path.into());
        self
    }

    /// Don't register the routes, so the application can register them itself with
    /// [`routes`](Self::routes), as `Fortify::ignoreRoutes` does.
    #[must_use]
    pub fn ignore_routes(mut self) -> Self {
        self.registers_routes = false;
        self
    }

    /// Don't register the migration that adds the two-factor columns to the `users` table, such
    /// as when the application's own migrations add them.
    #[must_use]
    pub fn ignore_migrations(mut self) -> Self {
        self.registers_migrations = false;
        self
    }

    /// Keep the case of usernames, rather than lowercasing them before Fortify uses them.
    #[must_use]
    pub fn keep_username_case(mut self) -> Self {
        self.lowercase_usernames = false;
        self
    }

    /// The field of the forgot password form that holds the email address. `email` by default.
    #[must_use]
    pub fn email_field(mut self, field: impl Into<String>) -> Self {
        self.email_field = field.into();
        self
    }

    /// How many failed logins a username may have from one IP address before it's locked out, or
    /// `None` for no limit. 5 a minute by default.
    #[must_use]
    pub fn login_limit(mut self, limit: Option<Limit>) -> Self {
        self.login_limit = limit;
        self
    }

    /// How many two-factor challenge attempts one login may make, or `None` for no limit. 5 a
    /// minute by default.
    #[must_use]
    pub fn two_factor_limit(mut self, limit: Option<Limit>) -> Self {
        self.two_factor_limit = limit;
        self
    }

    /// How many verification emails and links a user may request. 6 a minute by default.
    #[must_use]
    pub fn verification_limit(mut self, limit: Limit) -> Self {
        self.verification_limit = limit;
        self
    }

    /// How many requests each passkey route takes from one client, or `None` for no limit. 10 a
    /// minute by default, as Fortify's `passkeys` limiter allows.
    #[must_use]
    pub fn passkey_limit(mut self, limit: Option<Limit>) -> Self {
        self.passkey_limit = limit;
        self
    }

    /// Serve `/.well-known/passkey-endpoints`, which tells password managers where users add
    /// (`enroll`) and manage (`manage`) their passkeys, as Fortify's `passkeys.well_known` config
    /// does. Served only when one is set.
    #[must_use]
    pub fn passkey_endpoints(mut self, enroll: Option<&str>, manage: Option<&str>) -> Self {
        self.passkey_endpoints = (enroll.map(str::to_owned), manage.map(str::to_owned));
        self
    }

    /// How long a confirmed password stays confirmed, as Laravel's `auth.password_timeout` sets
    /// it. 15 minutes by default.
    #[must_use]
    pub fn password_timeout(mut self, timeout: Duration) -> Self {
        self.password_timeout = timeout;
        self
    }

    /// Generate and check two-factor codes with `provider` instead of [`Totp`].
    #[must_use]
    pub fn two_factor_provider(mut self, provider: impl TwoFactorProvider) -> Self {
        self.provider = Arc::new(provider);
        self
    }

    /// Generate recovery codes with `generate`, as `RecoveryCode::generateUsing` does.
    #[must_use]
    pub fn generate_recovery_codes_using(mut self, generate: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.recovery_code = Arc::new(generate);
        self
    }

    /// Check a login's username and password with `authenticate` instead of the session guard's
    /// user provider, as `Fortify::authenticateUsing` does. Return `None` when they don't match.
    #[must_use]
    pub fn authenticate_using<F>(mut self, authenticate: F) -> Self
    where
        F: for<'a> Fn(&'a Request, &'a str, &'a Password) -> BoxFuture<'a, laravel::Result<Option<U>>>
            + Send
            + Sync
            + 'static,
    {
        self.authenticate_using = Some(Arc::new(authenticate));
        self
    }

    /// Run logins through `pipeline`'s steps instead of the default ones, as
    /// `Fortify::authenticateThrough` does. Start from
    /// [`default_login_pipeline`](Self::default_login_pipeline) to add a step:
    ///
    /// ```ignore
    /// use laravel_fortify::{Credentials, LoginStep};
    ///
    /// Fortify::new().authenticate_through(|_request| {
    ///     vec![
    ///         LoginStep::EnsureLoginIsNotThrottled,
    ///         LoginStep::CanonicalizeUsername,
    ///         LoginStep::RedirectIfTwoFactorAuthenticatable,
    ///         LoginStep::custom(|_request, credentials: &mut Credentials<User>| Box::pin(async move {
    ///             // Refuse suspended accounts...
    ///             Ok(None)
    ///         })),
    ///         LoginStep::AttemptToAuthenticate,
    ///         LoginStep::PrepareAuthenticatedSession,
    ///     ]
    /// })
    /// ```
    #[must_use]
    pub fn authenticate_through(
        mut self,
        pipeline: impl Fn(&Request) -> Vec<LoginStep<U>> + Send + Sync + 'static,
    ) -> Self {
        self.authenticate_through = Some(Arc::new(pipeline));
        self
    }

    /// Check the password a user confirms with `confirm` instead of their stored password, as
    /// `Fortify::confirmPasswordsUsing` does.
    #[must_use]
    pub fn confirm_passwords_using<F>(mut self, confirm: F) -> Self
    where
        F: for<'a> Fn(&'a U, &'a Password) -> BoxFuture<'a, laravel::Result<bool>> + Send + Sync + 'static,
    {
        self.confirm_passwords_using = Some(Arc::new(confirm));
        self
    }

    /// Whether `feature` is on. Pages use it to show the forms of enabled features only.
    #[must_use]
    pub fn enabled(&self, feature: Feature) -> bool {
        self.features.contains(&feature)
    }

    /// Whether users confirm two-factor authentication with a code before it applies.
    #[must_use]
    pub fn confirms_two_factor_authentication(&self) -> bool {
        self.enabled(Feature::TwoFactorAuthentication) && self.two_factor.confirm
    }

    /// Whether any feature that manages the user's profile is on.
    #[must_use]
    pub fn has_profile_features(&self) -> bool {
        [
            Feature::UpdateProfileInformation,
            Feature::UpdatePasswords,
            Feature::TwoFactorAuthentication,
            Feature::Passkeys,
        ]
        .into_iter()
        .any(|feature| self.enabled(feature))
    }

    /// Whether any feature that secures the account is on: password updates, two-factor
    /// authentication, or passkeys.
    #[must_use]
    pub fn has_security_features(&self) -> bool {
        [
            Feature::UpdatePasswords,
            Feature::TwoFactorAuthentication,
            Feature::Passkeys,
        ]
        .into_iter()
        .any(|feature| self.enabled(feature))
    }

    /// The middleware that sends users who haven't confirmed their password lately to confirm
    /// it, as Laravel's `password.confirm` middleware does. Put it after `Authenticate`:
    ///
    /// ```ignore
    /// route
    ///     .middleware((Authenticate, fortify::fortify().require_password()))
    ///     .group(|route| {
    ///         route.delete("/account", account::destroy);
    ///     });
    /// ```
    #[must_use]
    pub fn require_password(&self) -> RequirePassword<U> {
        RequirePassword::new(self.password_timeout, self.views.confirm_password.is_some())
    }

    /// Marks Fortify's pages for Laravel's authentication: the login page, where `Authenticate`
    /// sends guests; the reset password page, which reset links open; and the email verification
    /// pages. Call it in `with_auth`, after registering the session guard.
    ///
    /// Only the pages Fortify serves are marked, so mark the others on your own handlers, such
    /// as `#[laravel::auth::page(home)]`.
    pub fn pages(&self, auth: &mut AuthConfig) {
        routes::mark_pages(self, auth);
    }

    /// Registers Fortify's routes on `route`. The provider calls it on the `web` group, unless
    /// [`ignore_routes`](Self::ignore_routes) is set, in which case call it yourself, such as
    /// inside a group of your own:
    ///
    /// ```ignore
    /// let fortify = fortify::fortify();
    /// route.middleware(IdentifyTenant).group(|route| fortify.routes(route));
    /// ```
    pub fn routes(&self, route: &mut Router) {
        routes::register(self, route);
    }

    /// The problems with the user type and the configuration, which stop the application from
    /// starting.
    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.enabled(Feature::TwoFactorAuthentication) {
            problems.extend(user::missing_columns::<U>(
                &[user::SECRET, user::RECOVERY_CODES],
                "two-factor authentication",
            ));
            if self.two_factor.confirm {
                problems.extend(user::missing_columns::<U>(
                    &[user::CONFIRMED_AT],
                    "confirming two-factor authentication",
                ));
            }
        }

        problems
    }

    pub(crate) fn path_for(&self, name: &str, default: &str) -> String {
        self.paths.get(name).cloned().unwrap_or_else(|| default.to_owned())
    }
}

impl<U> Fortify<U>
where
    U: FortifyUser,
    for<'a> &'a U: Into<Address>,
{
    /// Serve the routes that email password reset links and reset passwords. Reset links open the
    /// reset password page, which Fortify serves when [`Views`] has one. Otherwise, mark your own
    /// `#[laravel::auth::page(reset_password)]`.
    ///
    /// Reset emails go to `mail::to(&user)`, so `&User` must convert into an
    /// [`Address`](laravel::mail::Address).
    #[must_use]
    pub fn reset_passwords(mut self) -> Self {
        self.features.insert(Feature::ResetPasswords);
        self.installers.send_reset_link = Some(routes::send_reset_link::<U>);
        self
    }
}

impl<U> Fortify<U>
where
    U: FortifyUser + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    /// Serve the email verification routes, and email new users a verification link when they
    /// register. `User` must derive `MustVerifyEmail`.
    #[must_use]
    pub fn email_verification(mut self) -> Self {
        self.features.insert(Feature::EmailVerification);
        self.installers.verification = Some(routes::verification::<U>());
        self
    }
}

impl<U: FortifyUser> ServiceProvider for Fortify<U> {
    fn config(&self, config: &mut laravel::config::Config, env: &laravel::config::Env) {
        #[cfg(feature = "passkeys")]
        if let Some(passkeys) = self.installers.passkeys {
            (passkeys.config)(config, env);
        }
        let _ = (config, env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.clone());
        app.commands().add::<crate::Install>();

        #[cfg(feature = "passkeys")]
        if let Some(passkeys) = self.installers.passkeys {
            (passkeys.register)(self, app);
        }
        if self.enabled(Feature::Passkeys) && (self.passkey_endpoints.0.is_some() || self.passkey_endpoints.1.is_some())
        {
            let mut endpoints = serde_json::Map::new();
            for (key, value) in [
                ("enroll", &self.passkey_endpoints.0),
                ("manage", &self.passkey_endpoints.1),
            ] {
                if let Some(value) = value.as_ref().filter(|value| !value.is_empty()) {
                    endpoints.insert(key.to_owned(), serde_json::Value::String(value.clone()));
                }
            }
            let path = self.path_for("passkey.well-known", "/.well-known/passkey-endpoints");
            app.routing().routes(move |route| {
                let endpoints = endpoints.clone();
                route.get(&path, move || {
                    let endpoints = endpoints.clone();
                    async move { laravel::http::Json(serde_json::Value::Object(endpoints)) }
                });
            });
        }

        if self.registers_migrations && self.enabled(Feature::TwoFactorAuthentication) {
            app.migrations().add(migrations());
        }

        if self.registers_routes {
            let fortify = self.clone();
            app.routing().web(move |route| fortify.routes(route));
        }
    }

    async fn boot(&self, _app: &Container) -> laravel::Result<()> {
        #[cfg(feature = "passkeys")]
        if self.enabled(Feature::Passkeys) {
            laravel::config()
                .section::<laravel_passkeys::PasskeysConfig>()
                .relying_party()?;
        }
        let problems = self.problems();
        if problems.is_empty() {
            return Ok(());
        }

        Err(laravel::abort_with(
            500,
            format!("Fortify can't start: {}.", problems.join("; ")),
        ))
    }
}
