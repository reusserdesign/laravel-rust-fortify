//! The login pipeline: the steps a login goes through, as Fortify's `authenticateThrough` lists
//! them.

use std::fmt;
use std::sync::Arc;

use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::rate_limit;
use laravel::validation::InvalidInput;
use serde_json::json;

use crate::events::{Failed, Lockout, TwoFactorAuthenticationChallenged};
use crate::user::FortifyUser;
use crate::{BoxFuture, Feature, Fortify};

/// The session keys of a login that waits for its two-factor challenge, as Fortify names them.
pub(crate) const LOGIN_ID: &str = "login.id";
pub(crate) const LOGIN_REMEMBER: &str = "login.remember";

const FAILED: &str = "These credentials do not match our records.";

/// A login going through the pipeline: what the form sent, and the user once a step has checked
/// the credentials. Steps may change it, such as to normalize the username.
#[derive(Debug)]
pub struct Credentials<U> {
    /// The username, from the user type's login field, such as `email`.
    pub username: String,
    /// The password.
    pub password: Password,
    /// Whether the user asked to stay logged in.
    pub remember: bool,
    /// The user the credentials belong to, once a step has checked them.
    pub user: Option<U>,
}

type Custom<U> = Arc<
    dyn for<'a> Fn(&'a Request, &'a mut Credentials<U>) -> BoxFuture<'a, laravel::Result<Option<Response>>>
        + Send
        + Sync,
>;

/// A step of the login pipeline. [`Fortify::authenticate_through`] lists them.
pub enum LoginStep<U> {
    /// Refuses a username that failed too many logins from the IP address, and dispatches
    /// [`Lockout`].
    EnsureLoginIsNotThrottled,
    /// Lowercases the username.
    CanonicalizeUsername,
    /// Checks the credentials and, for a user with two-factor authentication, remembers them in
    /// the session and sends them to the two-factor challenge instead of logging them in.
    RedirectIfTwoFactorAuthenticatable,
    /// Logs the user in, checking the credentials unless an earlier step did.
    AttemptToAuthenticate,
    /// Clears the username's failed logins.
    PrepareAuthenticatedSession,
    /// A step of your own. Returning a response ends the login with it.
    Custom(Custom<U>),
}

impl<U> fmt::Debug for LoginStep<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EnsureLoginIsNotThrottled => "EnsureLoginIsNotThrottled",
            Self::CanonicalizeUsername => "CanonicalizeUsername",
            Self::RedirectIfTwoFactorAuthenticatable => "RedirectIfTwoFactorAuthenticatable",
            Self::AttemptToAuthenticate => "AttemptToAuthenticate",
            Self::PrepareAuthenticatedSession => "PrepareAuthenticatedSession",
            Self::Custom(_) => "Custom",
        })
    }
}

impl<U> LoginStep<U> {
    /// A step of your own, such as one that refuses suspended accounts after the credentials are
    /// checked:
    ///
    /// ```ignore
    /// LoginStep::custom(|_request, credentials: &mut Credentials<User>| Box::pin(async move {
    ///     if credentials.user.as_ref().is_some_and(|user| user.suspended_at.is_some()) {
    ///         laravel::validation::invalid!(email => "This account has been suspended.");
    ///     }
    ///     Ok(None)
    /// }))
    /// ```
    pub fn custom<F>(step: F) -> Self
    where
        F: for<'a> Fn(&'a Request, &'a mut Credentials<U>) -> BoxFuture<'a, laravel::Result<Option<Response>>>
            + Send
            + Sync
            + 'static,
    {
        Self::Custom(Arc::new(step))
    }
}

impl<U: FortifyUser> Fortify<U> {
    /// The steps of a login by default, as Fortify's `loginPipeline` lists them.
    #[must_use]
    pub fn default_login_pipeline(&self) -> Vec<LoginStep<U>> {
        let mut steps = Vec::new();
        if self.login_limit.is_some() {
            steps.push(LoginStep::EnsureLoginIsNotThrottled);
        }
        if self.lowercase_usernames {
            steps.push(LoginStep::CanonicalizeUsername);
        }
        if self.enabled(Feature::TwoFactorAuthentication) {
            steps.push(LoginStep::RedirectIfTwoFactorAuthenticatable);
        }
        steps.push(LoginStep::AttemptToAuthenticate);
        steps.push(LoginStep::PrepareAuthenticatedSession);
        steps
    }

    /// Runs a login through the pipeline, and returns the response a step ended it with, or else
    /// the login response.
    pub(crate) async fn run_login(
        &self,
        auth: &Auth<U>,
        request: &Request,
        mut credentials: Credentials<U>,
    ) -> laravel::Result<Response> {
        let steps = match &self.authenticate_through {
            Some(pipeline) => pipeline(request),
            None => self.default_login_pipeline(),
        };

        for step in &steps {
            if let Some(response) = self.step(step, auth, request, &mut credentials).await? {
                return Ok(response);
            }
        }

        self.login_response(request)
    }

    async fn step(
        &self,
        step: &LoginStep<U>,
        auth: &Auth<U>,
        request: &Request,
        credentials: &mut Credentials<U>,
    ) -> laravel::Result<Option<Response>> {
        match step {
            LoginStep::EnsureLoginIsNotThrottled => {
                let Some(limit) = self.login_limit else {
                    return Ok(None);
                };
                if let Err(too_many) = rate_limit::check(&throttle_key(request, credentials), limit).await? {
                    laravel::event::dispatch(Lockout {
                        username: credentials.username.clone(),
                        ip: request.ip(),
                    })
                    .await?;
                    return lockout(request, U::LOGIN_FIELD, &too_many).map(Some);
                }
                Ok(None)
            }
            LoginStep::CanonicalizeUsername => {
                credentials.username = credentials.username.to_lowercase();
                Ok(None)
            }
            LoginStep::RedirectIfTwoFactorAuthenticatable => {
                let user = self.validate_credentials(auth, request, credentials).await?;
                if !self.has_enabled_two_factor_authentication(&user) {
                    credentials.user = Some(user);
                    return Ok(None);
                }

                let session = request.session()?;
                session.put(LOGIN_ID, serde_json::to_value(user.auth_id())?);
                session.put(LOGIN_REMEMBER, credentials.remember);
                laravel::event::dispatch(TwoFactorAuthenticationChallenged { user }).await?;

                if request.wants_json() || self.views.two_factor_challenge.is_none() {
                    return Ok(Some(Json(json!({ "two_factor": true })).into_response()));
                }
                let challenge = laravel::url::route(crate::handlers::show_two_factor_challenge::<U>, ())?;
                Ok(Some(Redirect::to(challenge).into_response()))
            }
            LoginStep::AttemptToAuthenticate => {
                let user = match credentials.user.take() {
                    Some(user) => user,
                    None => self.validate_credentials(auth, request, credentials).await?,
                };
                auth.login(&user).remember(credentials.remember).await?;
                credentials.user = Some(user);
                Ok(None)
            }
            LoginStep::PrepareAuthenticatedSession => {
                rate_limit::clear(&throttle_key(request, credentials)).await?;
                Ok(None)
            }
            LoginStep::Custom(step) => step(request, credentials).await,
        }
    }

    /// The user the credentials belong to, or a validation error. A failure counts against the
    /// login limit and dispatches [`Failed`].
    async fn validate_credentials(
        &self,
        auth: &Auth<U>,
        request: &Request,
        credentials: &Credentials<U>,
    ) -> laravel::Result<U> {
        let user = match &self.authenticate_using {
            Some(authenticate) => authenticate(request, &credentials.username, &credentials.password).await?,
            None => auth.validate(&credentials.username, &credentials.password).await?,
        };
        if let Some(user) = user {
            return Ok(user);
        }

        laravel::event::dispatch(Failed {
            username: credentials.username.clone(),
        })
        .await?;
        if let Some(limit) = self.login_limit {
            rate_limit::hit(&throttle_key(request, credentials), limit).await?;
        }

        Err(invalid(U::LOGIN_FIELD, FAILED))
    }
}

/// The key that counts a username's failed logins from one IPv4 address or IPv6 `/64` network.
fn throttle_key<U>(request: &Request, credentials: &Credentials<U>) -> String {
    format!(
        "fortify.login|{}|{}",
        credentials.username.to_lowercase(),
        request.ip_network()
    )
}

pub(crate) fn invalid(field: impl Into<String>, message: impl Into<String>) -> laravel::Error {
    let mut errors = InvalidInput::new();
    errors.add(field, message);
    errors.into()
}

/// Refuses a throttled login with the wait on the username field: a `429` for JSON, or a redirect
/// back with the error.
fn lockout(request: &Request, field: &str, too_many: &rate_limit::TooManyAttempts) -> laravel::Result<Response> {
    let seconds = too_many.retry_after().as_secs().max(1);
    let message = format!("Too many login attempts. Please try again in {seconds} seconds.");
    if !request.wants_json() {
        return Err(invalid(field, message));
    }

    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "message": message, "errors": { field: [message] } })),
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(laravel::http::header::RETRY_AFTER, seconds.into());
    headers.insert("x-ratelimit-limit", too_many.limit().into());
    headers.insert("x-ratelimit-remaining", 0.into());
    let reset = u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default();
    headers.insert("x-ratelimit-reset", reset.saturating_add(seconds).into());

    Ok(response)
}
