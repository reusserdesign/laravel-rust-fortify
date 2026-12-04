//! Fortify's responses to successful actions: JSON for clients that want it, and redirects for
//! browsers.

use laravel::http::{IntoResponse, Redirect, Request, Response, StatusCode};

use crate::Fortify;
use crate::fortify::Action;
use crate::user::FortifyUser;

/// The session key of the page a guest tried to visit before logging in, which Laravel's
/// `Authenticate` middleware and `RequirePassword` store.
pub(crate) const INTENDED: &str = "url.intended";

pub(crate) const STATUS_PASSWORD_UPDATED: &str = "password-updated";
pub(crate) const STATUS_PROFILE_INFORMATION_UPDATED: &str = "profile-information-updated";
pub(crate) const STATUS_RECOVERY_CODES_GENERATED: &str = "recovery-codes-generated";
pub(crate) const STATUS_TWO_FACTOR_CONFIRMED: &str = "two-factor-authentication-confirmed";
pub(crate) const STATUS_TWO_FACTOR_DISABLED: &str = "two-factor-authentication-disabled";
pub(crate) const STATUS_TWO_FACTOR_ENABLED: &str = "two-factor-authentication-enabled";
pub(crate) const STATUS_VERIFICATION_LINK_SENT: &str = "verification-link-sent";

pub(crate) const PASSWORD_RESET: &str = "Your password has been reset.";
pub(crate) const RESET_LINK_SENT: &str = "We have emailed your password reset link.";

impl<U: FortifyUser> Fortify<U> {
    /// The application's response to `action`, or else `fortify`'s.
    pub(crate) fn respond_to(
        &self,
        action: Action,
        request: &Request,
        fortify: impl FnOnce() -> laravel::Result<Response>,
    ) -> laravel::Result<Response> {
        match self.responses.get(&action) {
            Some(respond) => respond(request),
            None => fortify(),
        }
    }

    /// Answers `action` with an empty `status` for JSON, or a redirect back that flashes
    /// `flash` as the status.
    pub(crate) fn status_response(
        &self,
        action: Action,
        request: &Request,
        status: StatusCode,
        flash: &'static str,
    ) -> laravel::Result<Response> {
        self.respond_to(action, request, || {
            if request.wants_json() {
                return Ok(status.into_response());
            }

            Ok(Redirect::back().with("status", flash).into_response())
        })
    }

    pub(crate) fn login_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::Login, request, || {
            if request.wants_json() {
                return Ok(laravel::http::Json(serde_json::json!({ "two_factor": false })).into_response());
            }

            Ok(intended(request, self.redirect(self.redirects.login.as_deref())))
        })
    }

    pub(crate) fn two_factor_login_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::TwoFactorLogin, request, || {
            if request.wants_json() {
                return Ok(StatusCode::NO_CONTENT.into_response());
            }

            Ok(intended(request, self.redirect(self.redirects.login.as_deref())))
        })
    }

    pub(crate) fn logout_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::Logout, request, || {
            if request.wants_json() {
                return Ok(StatusCode::NO_CONTENT.into_response());
            }

            Ok(Redirect::to(self.redirects.logout.as_deref().unwrap_or("/")).into_response())
        })
    }

    pub(crate) fn register_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::Register, request, || {
            if request.wants_json() {
                return Ok(StatusCode::CREATED.into_response());
            }

            Ok(intended(request, self.redirect(self.redirects.register.as_deref())))
        })
    }

    pub(crate) fn password_reset_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::PasswordReset, request, || {
            if request.wants_json() {
                return Ok(message(PASSWORD_RESET));
            }

            let login = match self.views.login {
                Some(_) => Some(laravel::url::route(crate::handlers::show_login::<U>, ())?),
                None => None,
            };
            let to = self
                .redirects
                .password_reset
                .clone()
                .or(login)
                .unwrap_or_else(|| self.home.clone());

            Ok(Redirect::to(to).with("status", PASSWORD_RESET).into_response())
        })
    }

    pub(crate) fn reset_link_sent_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::PasswordResetLinkSent, request, || {
            if request.wants_json() {
                return Ok(message(RESET_LINK_SENT));
            }

            Ok(Redirect::back().with("status", RESET_LINK_SENT).into_response())
        })
    }

    pub(crate) fn email_verified_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::EmailVerified, request, || {
            if request.wants_json() {
                return Ok(StatusCode::NO_CONTENT.into_response());
            }

            let to = self.redirect(self.redirects.email_verification.as_deref());
            let separator = if to.contains('?') { '&' } else { '?' };

            Ok(intended(request, format!("{to}{separator}verified=1")))
        })
    }

    pub(crate) fn password_confirmed_response(&self, request: &Request) -> laravel::Result<Response> {
        self.respond_to(Action::PasswordConfirmed, request, || {
            if request.wants_json() {
                return Ok(StatusCode::CREATED.into_response());
            }

            Ok(intended(
                request,
                self.redirect(self.redirects.password_confirmation.as_deref()),
            ))
        })
    }

    /// Where a redirect goes: the configured place, or else home.
    pub(crate) fn redirect(&self, configured: Option<&str>) -> String {
        configured.unwrap_or(&self.home).to_owned()
    }
}

/// Redirects to the page the user wanted before they had to log in or confirm their password, or
/// else to `fallback`.
pub(crate) fn intended(request: &Request, fallback: String) -> Response {
    let to = request
        .session()
        .ok()
        .and_then(|session| session.pull::<String>(INTENDED))
        .unwrap_or(fallback);

    Redirect::to(to).into_response()
}

fn message(message: &str) -> Response {
    laravel::http::Json(serde_json::json!({ "message": message })).into_response()
}
