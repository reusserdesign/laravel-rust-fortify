//! Fortify's routes, and the pages it marks for Laravel's authentication.

use laravel::auth::{__PageKind, AuthConfig, Authenticate, MustVerifyEmail, RedirectIfAuthenticated};
use laravel::http::middleware::Throttle;
use laravel::mail::Address;
use laravel::routing::{Route, Router};

use crate::Fortify;
use crate::features::Feature;
use crate::handlers;
use crate::user::FortifyUser;

const LOCATION: &str = "laravel_fortify::Fortify::pages";

/// Registers a route at a path, and returns it for middleware.
type Install = for<'a> fn(&'a mut Router, &str) -> &'a mut Route;

/// Registers the routes of the features whose handlers need more of `U` than [`FortifyUser`],
/// such as a mail address. The builder methods that turn those features on, where the compiler
/// knows `U` has it, fill them in.
pub(crate) struct Installers<U: FortifyUser> {
    pub(crate) send_reset_link: Option<Install>,
    pub(crate) verification: Option<Verification<U>>,
    #[cfg(feature = "passkeys")]
    pub(crate) passkeys: Option<crate::passkeys::Installer<U>>,
}

impl<U: FortifyUser> Clone for Installers<U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<U: FortifyUser> Copy for Installers<U> {}

impl<U: FortifyUser> Default for Installers<U> {
    fn default() -> Self {
        Self {
            send_reset_link: None,
            verification: None,
            #[cfg(feature = "passkeys")]
            passkeys: None,
        }
    }
}

/// The email verification routes, and the registration route that sends new users a link.
pub(crate) struct Verification<U: FortifyUser> {
    routes: fn(&Fortify<U>, &mut Router),
    register: Install,
    mark: fn(&Fortify<U>, &mut AuthConfig),
}

impl<U: FortifyUser> Clone for Verification<U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<U: FortifyUser> Copy for Verification<U> {}

pub(crate) fn send_reset_link<'r, U>(route: &'r mut Router, path: &str) -> &'r mut Route
where
    U: FortifyUser,
    for<'a> &'a U: Into<Address>,
{
    route.post(path, handlers::send_password_reset_link::<U>)
}

pub(crate) fn verification<U>() -> Verification<U>
where
    U: FortifyUser + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    Verification {
        routes: verification_routes::<U>,
        register: |route, path| route.post(path, handlers::register_and_send_verification_link::<U>),
        mark: |fortify, auth| {
            if fortify.views.verify_email.is_some() {
                auth.__page(
                    __PageKind::VerificationNotice,
                    handlers::verification_notice::<U>,
                    LOCATION,
                );
            }
            auth.__page(__PageKind::VerifyEmail, handlers::verify_email::<U>, LOCATION);
        },
    }
}

fn verification_routes<U>(fortify: &Fortify<U>, route: &mut Router)
where
    U: FortifyUser + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    if fortify.views.verify_email.is_some() {
        route
            .get(
                &fortify.path_for("verification.notice", "/email/verify"),
                handlers::verification_notice::<U>,
            )
            .middleware(Authenticate);
    }
    route
        .get(
            &fortify.path_for("verification.verify", "/email/verify/{id}/{hash}"),
            handlers::verify_email::<U>,
        )
        .middleware((
            Authenticate,
            Throttle::new(fortify.verification_limit).bucket("fortify-verification-verify"),
        ));
    route
        .post(
            &fortify.path_for("verification.send", "/email/verification-notification"),
            handlers::send_email_verification_link::<U>,
        )
        .middleware((
            Authenticate,
            Throttle::new(fortify.verification_limit).bucket("fortify-verification-send"),
        ));
}

/// Marks the pages Fortify serves, as [`Fortify::pages`] describes.
pub(crate) fn mark_pages<U: FortifyUser>(fortify: &Fortify<U>, auth: &mut AuthConfig) {
    if fortify.views.login.is_some() {
        auth.__page(__PageKind::Login, handlers::show_login::<U>, LOCATION);
    }
    if fortify.enabled(Feature::ResetPasswords) && fortify.views.reset_password.is_some() {
        auth.__page(__PageKind::ResetPassword, handlers::show_reset_password::<U>, LOCATION);
    }
    if let Some(verification) = fortify.installers.verification {
        (verification.mark)(fortify, auth);
    }
}

/// Registers Fortify's routes, as [`Fortify::routes`] describes.
pub(crate) fn register<U: FortifyUser>(fortify: &Fortify<U>, route: &mut Router) {
    match (&fortify.domain, &fortify.prefix) {
        (Some(domain), Some(prefix)) => route
            .domain(domain)
            .prefix(prefix)
            .group(|route| routes(fortify, route)),
        (Some(domain), None) => route.domain(domain).group(|route| routes(fortify, route)),
        (None, Some(prefix)) => route.prefix(prefix).group(|route| routes(fortify, route)),
        (None, None) => routes(fortify, route),
    }
}

fn routes<U: FortifyUser>(fortify: &Fortify<U>, route: &mut Router) {
    let views = &fortify.views;
    let path = |name: &str, default: &str| fortify.path_for(name, default);

    // Authentication...
    if views.login.is_some() {
        route
            .get(&path("login", "/login"), handlers::show_login::<U>)
            .middleware(RedirectIfAuthenticated);
    }
    route
        .post(&path("login", "/login"), handlers::login::<U>)
        .middleware(RedirectIfAuthenticated);
    route
        .post(&path("logout", "/logout"), handlers::logout::<U>)
        .middleware(Authenticate);

    // Password reset...
    if fortify.enabled(Feature::ResetPasswords) {
        if views.forgot_password.is_some() {
            route
                .get(
                    &path("password.request", "/forgot-password"),
                    handlers::show_forgot_password::<U>,
                )
                .middleware(RedirectIfAuthenticated);
        }
        if views.reset_password.is_some() {
            route
                .get(
                    &path("password.reset", "/reset-password/{token}"),
                    handlers::show_reset_password::<U>,
                )
                .middleware(RedirectIfAuthenticated);
        }
        if let Some(send_reset_link) = fortify.installers.send_reset_link {
            send_reset_link(route, &path("password.email", "/forgot-password")).middleware(RedirectIfAuthenticated);
        }
        route
            .post(
                &path("password.update", "/reset-password"),
                handlers::reset_password::<U>,
            )
            .middleware(RedirectIfAuthenticated);
    }

    // Registration...
    if fortify.enabled(Feature::Registration) {
        if views.register.is_some() {
            route
                .get(&path("register", "/register"), handlers::show_register::<U>)
                .middleware(RedirectIfAuthenticated);
        }
        let register = path("register", "/register");
        match fortify.installers.verification {
            Some(verification) => (verification.register)(route, &register),
            None => route.post(&register, handlers::register::<U>),
        }
        .middleware(RedirectIfAuthenticated);
    }

    // Email verification...
    if let Some(verification) = fortify.installers.verification {
        (verification.routes)(fortify, route);
    }

    // Profile information...
    if fortify.enabled(Feature::UpdateProfileInformation) {
        route
            .put(
                &path("user-profile-information.update", "/user/profile-information"),
                handlers::update_profile_information::<U>,
            )
            .middleware(Authenticate);
    }

    // Passwords...
    if fortify.enabled(Feature::UpdatePasswords) {
        route
            .put(
                &path("user-password.update", "/user/password"),
                handlers::update_password::<U>,
            )
            .middleware(Authenticate);
    }

    // Password confirmation...
    if views.confirm_password.is_some() {
        route
            .get(
                &path("password.confirm", "/user/confirm-password"),
                handlers::show_confirm_password::<U>,
            )
            .middleware(Authenticate);
    }
    route
        .get(
            &path("password.confirmation", "/user/confirmed-password-status"),
            handlers::confirmed_password_status::<U>,
        )
        .middleware(Authenticate);
    route
        .post(
            &path("password.confirm", "/user/confirm-password"),
            handlers::confirm_password::<U>,
        )
        .middleware(Authenticate);

    // Two-factor authentication...
    if fortify.enabled(Feature::TwoFactorAuthentication) {
        if views.two_factor_challenge.is_some() {
            route
                .get(
                    &path("two-factor.login", "/two-factor-challenge"),
                    handlers::show_two_factor_challenge::<U>,
                )
                .middleware(RedirectIfAuthenticated);
        }
        route
            .post(
                &path("two-factor.login", "/two-factor-challenge"),
                handlers::two_factor_login::<U>,
            )
            .middleware(RedirectIfAuthenticated);

        let manage = |route: &mut Route| {
            route.middleware(Authenticate);
            if fortify.two_factor.confirm_password {
                route.middleware(fortify.require_password());
            }
        };
        manage(route.post(
            &path("two-factor.enable", "/user/two-factor-authentication"),
            handlers::enable_two_factor_authentication::<U>,
        ));
        manage(route.post(
            &path("two-factor.confirm", "/user/confirmed-two-factor-authentication"),
            handlers::confirm_two_factor_authentication::<U>,
        ));
        manage(route.delete(
            &path("two-factor.disable", "/user/two-factor-authentication"),
            handlers::disable_two_factor_authentication::<U>,
        ));
        manage(route.get(
            &path("two-factor.qr-code", "/user/two-factor-qr-code"),
            handlers::two_factor_qr_code::<U>,
        ));
        manage(route.get(
            &path("two-factor.secret-key", "/user/two-factor-secret-key"),
            handlers::two_factor_secret_key::<U>,
        ));
        manage(route.get(
            &path("two-factor.recovery-codes", "/user/two-factor-recovery-codes"),
            handlers::recovery_codes::<U>,
        ));
        manage(route.post(
            &path("two-factor.recovery-codes", "/user/two-factor-recovery-codes"),
            handlers::regenerate_recovery_codes::<U>,
        ));
    }

    // Passkeys...
    #[cfg(feature = "passkeys")]
    if let Some(passkeys) = fortify.installers.passkeys {
        (passkeys.routes)(fortify, route);
    }
}
