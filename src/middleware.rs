//! Middleware that asks users to confirm their password.

use std::fmt;
use std::marker::PhantomData;
use std::time::Duration;

use laravel::http::{IntoResponse, Json, Middleware, Next, Redirect, Request, Response, StatusCode};
use serde_json::json;

use crate::handlers::{self, PASSWORD_CONFIRMED_AT};
use crate::responses::INTENDED;
use crate::user::FortifyUser;

/// Sends users who haven't confirmed their password within the timeout to confirm it, as
/// Laravel's `password.confirm` middleware does. A request that wants JSON gets a `423` instead.
/// Once they confirm it, the confirm password handler sends them back.
///
/// Get one from [`Fortify::require_password`](crate::Fortify::require_password), and put it after
/// `Authenticate`.
pub struct RequirePassword<U> {
    timeout: Duration,
    redirects: bool,
    user: PhantomData<fn() -> U>,
}

impl<U> RequirePassword<U> {
    pub(crate) const fn new(timeout: Duration, redirects: bool) -> Self {
        Self {
            timeout,
            redirects,
            user: PhantomData,
        }
    }
}

impl<U> Clone for RequirePassword<U> {
    fn clone(&self) -> Self {
        Self::new(self.timeout, self.redirects)
    }
}

impl<U> fmt::Debug for RequirePassword<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequirePassword")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl<U: FortifyUser> Middleware for RequirePassword<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let session = request.session()?;
        let last = session.get::<i64>(PASSWORD_CONFIRMED_AT).unwrap_or(0);
        let timeout = i64::try_from(self.timeout.as_secs()).unwrap_or(i64::MAX);
        if laravel::now().timestamp().as_second() - last < timeout {
            return Ok(next.run(request).await);
        }

        if request.wants_json() || !self.redirects {
            return Ok((
                StatusCode::LOCKED,
                Json(json!({ "message": "Password confirmation required." })),
            )
                .into_response());
        }

        if request.method() == laravel::http::Method::GET {
            session.put(INTENDED, request.full_url());
        }
        let confirm = laravel::url::route(handlers::show_confirm_password::<U>, ())?;

        Ok(Redirect::to(confirm).into_response())
    }
}
