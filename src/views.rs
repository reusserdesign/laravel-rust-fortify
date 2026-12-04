//! The pages Fortify serves: the login form, the registration form, and the others.

use std::sync::Arc;

use laravel::http::{IntoResponse, Request, Response};
use serde::Serialize;

use crate::BoxFuture;

/// Renders one of Fortify's pages. Any async function or closure that takes the [`Request`] and
/// returns something that converts into a response is a view.
pub(crate) type View = Arc<dyn Fn(Request) -> BoxFuture<'static, laravel::Result<Response>> + Send + Sync>;

/// The pages Fortify serves, as Fortify's `Fortify::loginView` and the other view callbacks
/// register them. Fortify serves the `GET` route of each page that is set, and marks the login,
/// reset password, and verification notice pages for Laravel's authentication. Leave them all
/// unset for a single-page application that renders its own pages.
///
/// ```ignore
/// use laravel::inertia::{self, props};
/// use laravel_fortify::{PageData, Views};
///
/// Views::new()
///     .login(async |_request| inertia::render("auth/login", props! {}))
///     .reset_password(async |request| {
///         let page = PageData::of(&request);
///         inertia::render("auth/reset-password", props! { "token" => page.token, "email" => page.email })
///     })
/// ```
#[derive(Clone, Default)]
pub struct Views {
    pub(crate) login: Option<View>,
    pub(crate) register: Option<View>,
    pub(crate) forgot_password: Option<View>,
    pub(crate) reset_password: Option<View>,
    pub(crate) verify_email: Option<View>,
    pub(crate) confirm_password: Option<View>,
    pub(crate) two_factor_challenge: Option<View>,
}

impl std::fmt::Debug for Views {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Views")
            .field("login", &self.login.is_some())
            .field("register", &self.register.is_some())
            .field("forgot_password", &self.forgot_password.is_some())
            .field("reset_password", &self.reset_password.is_some())
            .field("verify_email", &self.verify_email.is_some())
            .field("confirm_password", &self.confirm_password.is_some())
            .field("two_factor_challenge", &self.two_factor_challenge.is_some())
            .finish()
    }
}

macro_rules! setter {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[must_use]
        pub fn $name<F, Fut, R>(mut self, view: F) -> Self
        where
            F: Fn(Request) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = R> + Send + 'static,
            R: IntoResponse + 'static,
        {
            self.$name = Some(view_of(view));
            self
        }
    };
}

impl Views {
    /// No pages, for a single-page application that renders its own.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    setter!(
        /// The login form, at `/login`.
        login
    );
    setter!(
        /// The registration form, at `/register`.
        register
    );
    setter!(
        /// The form that asks for a password reset link, at `/forgot-password`.
        forgot_password
    );
    setter!(
        /// The form that sets a new password, at `/reset-password/{token}`. Reset links open it,
        /// with the email address in the query string. [`PageData::of`] reads both.
        reset_password
    );
    setter!(
        /// The page that asks the user to verify their email address, at `/email/verify`. Users
        /// who have verified it go on to the page they wanted instead.
        verify_email
    );
    setter!(
        /// The form that confirms the user's password, at `/user/confirm-password`.
        confirm_password
    );
    setter!(
        /// The form that asks for a two-factor code or a recovery code, at
        /// `/two-factor-challenge`. Visitors without a login waiting for the challenge go to the
        /// login page instead.
        two_factor_challenge
    );

    /// Views that render templates whose names start with `prefix`, as `Fortify::viewPrefix`
    /// does: `view_prefix("auth.")` renders `auth.login`, `auth.register`,
    /// `auth.forgot-password`, `auth.reset-password`, `auth.verify-email`,
    /// `auth.confirm-password`, and `auth.two-factor-challenge`, with [`PageData`] as their data.
    #[must_use]
    pub fn view_prefix(prefix: &str) -> Self {
        Self::pages(prefix, |name| {
            view_of(move |request: Request| {
                let name = name.clone();
                async move { laravel::view::view(name, PageData::of(&request)) }
            })
        })
    }

    /// Views that render Inertia pages whose names start with `prefix`: `inertia_pages("auth/")`
    /// renders `auth/login`, `auth/register`, `auth/forgot-password`, `auth/reset-password`,
    /// `auth/verify-email`, `auth/confirm-password`, and `auth/two-factor-challenge`, with
    /// [`PageData`]'s fields that are set as props.
    #[cfg(feature = "inertia")]
    #[must_use]
    pub fn inertia_pages(prefix: &str) -> Self {
        Self::pages(prefix, |component| {
            view_of(move |request: Request| {
                let component = component.clone();
                async move { laravel::inertia::render(component, PageData::of(&request).props()) }
            })
        })
    }

    fn pages(prefix: &str, page: impl Fn(String) -> View) -> Self {
        Self {
            login: Some(page(format!("{prefix}login"))),
            register: Some(page(format!("{prefix}register"))),
            forgot_password: Some(page(format!("{prefix}forgot-password"))),
            reset_password: Some(page(format!("{prefix}reset-password"))),
            verify_email: Some(page(format!("{prefix}verify-email"))),
            confirm_password: Some(page(format!("{prefix}confirm-password"))),
            two_factor_challenge: Some(page(format!("{prefix}two-factor-challenge"))),
        }
    }
}

fn view_of<F, Fut, R>(view: F) -> View
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    Arc::new(move |request| {
        let response = view(request);
        Box::pin(async move { Ok(response.await.into_response()) })
    })
}

/// What Fortify's pages show besides their forms: the reset link's token and email address, and
/// the status that the previous request flashed, such as `verification-link-sent`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PageData {
    /// The reset token of the reset password page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The email address of the reset password page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The status the previous request flashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

impl PageData {
    /// The page data of `request`.
    #[must_use]
    pub fn of(request: &Request) -> Self {
        let email = request.uri().query().and_then(|query| {
            query.split('&').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == "email").then(|| decode(value))
            })
        });

        Self {
            token: request.route("token").map(str::to_owned),
            email: email.filter(|email| !email.is_empty()),
            status: request
                .session()
                .ok()
                .and_then(|session| session.get::<String>("status")),
        }
    }

    #[cfg(feature = "inertia")]
    fn props(self) -> serde_json::Map<String, serde_json::Value> {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::Object(props)) => props,
            _ => serde_json::Map::new(),
        }
    }
}

/// Decodes a query string value: `+` is a space, and `%XX` is a byte.
fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' if index + 2 < bytes.len() => match (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2])) {
                (Some(high), Some(low)) => {
                    decoded.push(high << 4 | low);
                    index += 2;
                }
                _ => decoded.push(b'%'),
            },
            byte => decoded.push(byte),
        }
        index += 1;
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok())
}
