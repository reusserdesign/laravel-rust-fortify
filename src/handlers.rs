//! The handlers of Fortify's routes, one per controller action of Fortify's.
//!
//! They're generic over the user type, so `route!(laravel_fortify::handlers::login::<User>)`
//! finds a route's URL.

use laravel::auth::{Auth, Authenticated, EmailVerification, MustVerifyEmail, Passwords};
use laravel::container::Inject;
use laravel::hash::Password;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::mail::Address;
use laravel::rate_limit;
use laravel::validation::{InvalidInput, Validate, ValidatesRequest};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::Fortify;
use crate::events::{
    Failed, Lockout, PasswordReset, PasswordUpdatedViaController, Registered, TwoFactorAuthenticationChallenged,
    TwoFactorAuthenticationFailed, ValidTwoFactorAuthenticationCodeProvided, Verified,
};
use crate::fortify::Action;
use crate::responses::{self, intended};
use crate::two_factor::{INVALID_CODE, INVALID_RECOVERY_CODE};
use crate::user::FortifyUser;
use crate::views::View;

/// The session keys of a login that waits for its two-factor challenge, as Fortify names them.
const LOGIN_ID: &str = "login.id";
const LOGIN_REMEMBER: &str = "login.remember";
/// The session key of when the user last confirmed their password, as Laravel names it.
pub(crate) const PASSWORD_CONFIRMED_AT: &str = "auth.password_confirmed_at";

const FAILED: &str = "These credentials do not match our records.";

async fn render(view: Option<&View>, request: Request) -> laravel::Result<Response> {
    match view {
        Some(view) => view(request).await,
        None => Err(laravel::abort_with(404, "Not Found")),
    }
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> laravel::Error {
    let mut errors = InvalidInput::new();
    errors.add(field, message);
    errors.into()
}

/// The request's input as a map of fields.
fn input(request: &Request) -> laravel::Result<Map<String, Value>> {
    request.parse::<Map<String, Value>>()
}

/// A text field of `input`, trimmed, or `None` when it's missing or blank.
fn text(input: &Map<String, Value>, field: &str) -> Option<String> {
    match input.get(field)? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// A checkbox or boolean field of `input`, as Laravel's `$request->boolean()` reads it.
fn boolean(input: &Map<String, Value>, field: &str) -> bool {
    match input.get(field) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_i64() == Some(1),
        Some(Value::String(text)) => matches!(text.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
        _ => false,
    }
}

/// The password field of a form. A `Password` keeps the plain text out of logs and old input.
#[derive(Deserialize, Validate)]
struct PasswordField {
    #[serde(default)]
    password: Option<Password>,
}

fn password(request: &Request) -> laravel::Result<Option<Password>> {
    Ok(request.parse::<PasswordField>()?.password)
}

// Authentication...

/// `GET /login`: the login page.
pub async fn show_login<U: FortifyUser>(fortify: Inject<Fortify<U>>, request: Request) -> laravel::Result<Response> {
    render(fortify.views.login.as_ref(), request).await
}

/// `POST /login`: checks the credentials, then logs the user in or sends them to the two-factor
/// challenge, as Fortify's login pipeline does. Failed logins count against the login limit.
pub async fn login<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Response> {
    let field = U::LOGIN_FIELD;
    let input = input(&request)?;
    let username = text(&input, field);
    let password = password(&request)?;
    let (Some(mut username), Some(password)) = (username, password) else {
        let mut errors = InvalidInput::new();
        if text(&input, field).is_none() {
            errors.add(field, format!("The {} field is required.", field.replace('_', " ")));
        }
        if request.parse::<PasswordField>()?.password.is_none() {
            errors.add("password", "The password field is required.");
        }
        return Err(errors.into());
    };
    let remember = boolean(&input, "remember");

    // Ensure the login isn't throttled...
    let key = format!("fortify.login|{}|{}", username.to_lowercase(), request.ip());
    if let Some(limit) = fortify.login_limit
        && let Err(too_many) = rate_limit::check(&key, limit).await?
    {
        laravel::event::dispatch(Lockout {
            username: username.clone(),
            ip: request.ip(),
        })
        .await?;
        return lockout(&request, field, &too_many);
    }

    if fortify.lowercase_usernames {
        username = username.to_lowercase();
    }

    // Check the credentials...
    let user = match &fortify.authenticate_using {
        Some(authenticate) => authenticate(&request, &username, &password).await?,
        None => auth.validate(&username, &password).await?,
    };
    let Some(user) = user else {
        laravel::event::dispatch(Failed { username }).await?;
        if let Some(limit) = fortify.login_limit {
            rate_limit::hit(&key, limit).await?;
        }
        return Err(invalid(field, FAILED));
    };

    // Challenge users with two-factor authentication...
    if fortify.has_enabled_two_factor_authentication(&user) {
        let session = request.session()?;
        session.put(LOGIN_ID, serde_json::to_value(user.auth_id())?);
        session.put(LOGIN_REMEMBER, remember);
        laravel::event::dispatch(TwoFactorAuthenticationChallenged { user }).await?;

        if request.wants_json() || fortify.views.two_factor_challenge.is_none() {
            return Ok(Json(json!({ "two_factor": true })).into_response());
        }
        let challenge = laravel::url::route(show_two_factor_challenge::<U>, ())?;
        return Ok(Redirect::to(challenge).into_response());
    }

    // Log the user in...
    auth.login(&user).remember(remember).await?;
    rate_limit::clear(&key).await?;

    fortify.login_response(&request)
}

/// Refuses a throttled login with the wait on the username field: a `429` for JSON, or a
/// redirect back with the error.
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
    response.headers_mut().extend(too_many.headers());

    Ok(response)
}

/// `POST /logout`: logs the user out of the session and every remembered device.
pub async fn logout<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Response> {
    auth.logout().await?;

    fortify.logout_response(&request)
}

// Password reset...

/// `GET /forgot-password`: the page that asks for a password reset link.
pub async fn show_forgot_password<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    request: Request,
) -> laravel::Result<Response> {
    render(fortify.views.forgot_password.as_ref(), request).await
}

/// `GET /reset-password/{token}`: the page that sets a new password. Reset links open it.
pub async fn show_reset_password<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    request: Request,
) -> laravel::Result<Response> {
    render(fortify.views.reset_password.as_ref(), request).await
}

/// `POST /forgot-password`: emails a reset link to the address, if it belongs to a user. The
/// response doesn't say whether it does.
pub async fn send_password_reset_link<U>(
    fortify: Inject<Fortify<U>>,
    passwords: Passwords<U>,
    request: Request,
) -> laravel::Result<Response>
where
    U: FortifyUser,
    for<'a> &'a U: Into<Address>,
{
    let email = email(&fortify, &request)?;

    passwords.send_reset_link(&email).await?;

    fortify.reset_link_sent_response(&request)
}

/// The email address in the field Fortify reads it from, lowercased unless usernames keep their
/// case.
fn email<U: FortifyUser>(fortify: &Fortify<U>, request: &Request) -> laravel::Result<String> {
    let field = fortify.email_field.as_str();
    let label = field.replace('_', " ");
    let Some(email) = text(&input(request)?, field) else {
        return Err(invalid(field, format!("The {label} field is required.")));
    };
    if !email.contains('@') {
        return Err(invalid(
            field,
            format!("The {label} field must be a valid email address."),
        ));
    }

    Ok(if fortify.lowercase_usernames {
        email.to_lowercase()
    } else {
        email
    })
}

/// The new password form, besides the email address.
#[derive(Deserialize, Validate)]
#[validate(anyone)]
struct ResetPasswordForm {
    #[validate(required)]
    token: String,
    #[validate(required, password, confirmed)]
    password: Password,
}

/// `POST /reset-password`: sets a new password with a reset link's token. Every device the user
/// was logged in on is logged out.
pub async fn reset_password<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    passwords: Passwords<U>,
    request: Request,
) -> laravel::Result<Response> {
    let email = email(&fortify, &request)?;
    let form: ResetPasswordForm = request.validate().await?;

    let user = passwords.reset(&email, &form.token, &form.password).await?;
    laravel::event::dispatch(PasswordReset { user }).await?;

    fortify.password_reset_response(&request)
}

// Registration...

/// `GET /register`: the registration page.
pub async fn show_register<U: FortifyUser>(fortify: Inject<Fortify<U>>, request: Request) -> laravel::Result<Response> {
    render(fortify.views.register.as_ref(), request).await
}

/// `POST /register`: creates the user with the application's `CreatesNewUsers` action, and logs
/// them in.
pub async fn register<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Response> {
    create_and_log_in(&fortify, &auth, &request).await?;

    fortify.register_response(&request)
}

/// `POST /register` with email verification: registers the user as [`register`] does, and
/// emails them a verification link.
pub async fn register_and_send_verification_link<U>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    verification: EmailVerification<U>,
    request: Request,
) -> laravel::Result<Response>
where
    U: FortifyUser + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    let user = create_and_log_in(&fortify, &auth, &request).await?;
    verification.send_link(&user).await?;

    fortify.register_response(&request)
}

async fn create_and_log_in<U: FortifyUser>(
    fortify: &Fortify<U>,
    auth: &Auth<U>,
    request: &Request,
) -> laravel::Result<U> {
    let Some(create) = &fortify.create_user else {
        return Err(laravel::abort_with(
            500,
            "Fortify registers users with an action: pass one to `registration`.",
        ));
    };
    let user = create(request).await?;
    laravel::event::dispatch(Registered { user: user.clone() }).await?;

    let remember = input(request).is_ok_and(|input| boolean(&input, "remember"));
    auth.login(&user).remember(remember).await?;

    Ok(user)
}

// Email verification...

/// `GET /email/verify`: the page that asks the user to verify their email address, or, for users
/// who have, a redirect to the page they wanted.
pub async fn verification_notice<U>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response>
where
    U: FortifyUser + MustVerifyEmail,
{
    if user.has_verified_email() {
        return Ok(intended(
            &request,
            fortify.redirect(fortify.redirects.email_verification.as_deref()),
        ));
    }

    render(fortify.views.verify_email.as_ref(), request).await
}

/// `GET /email/verify/{id}/{hash}`: verifies the email address with a signed link.
pub async fn verify_email<U>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    verification: EmailVerification<U>,
    request: Request,
) -> laravel::Result<Response>
where
    U: FortifyUser + MustVerifyEmail,
{
    let was_verified = user.has_verified_email();
    let user = verification.verify().await?;
    if !was_verified {
        laravel::event::dispatch(Verified { user }).await?;
    }

    fortify.email_verified_response(&request)
}

/// `POST /email/verification-notification`: emails the user a new verification link.
pub async fn send_email_verification_link<U>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    verification: EmailVerification<U>,
    request: Request,
) -> laravel::Result<Response>
where
    U: FortifyUser + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    if user.has_verified_email() {
        if request.wants_json() {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        return Ok(intended(
            &request,
            fortify.redirect(fortify.redirects.email_verification.as_deref()),
        ));
    }

    verification.send_link(&user).await?;

    fortify.status_response(
        Action::VerificationLinkSent,
        &request,
        StatusCode::ACCEPTED,
        responses::STATUS_VERIFICATION_LINK_SENT,
    )
}

// Profile information and passwords...

/// `PUT /user/profile-information`: saves the profile with the application's
/// `UpdatesUserProfileInformation` action.
pub async fn update_profile_information<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let Some(update) = &fortify.update_profile else {
        return Err(laravel::abort_with(
            500,
            "Fortify updates profiles with an action: pass one to `update_profile_information`.",
        ));
    };
    update(&request, user).await?;

    fortify.status_response(
        Action::ProfileInformationUpdated,
        &request,
        StatusCode::OK,
        responses::STATUS_PROFILE_INFORMATION_UPDATED,
    )
}

/// The password update form, as Fortify's `UpdateUserPassword` action validates it.
#[derive(Deserialize, Validate)]
#[validate(form = "updatePassword")]
struct UpdatePasswordForm {
    #[validate(required, current_password)]
    #[allow(dead_code)]
    current_password: Password,
    #[validate(required, password, confirmed)]
    password: Password,
}

impl ValidatesRequest for UpdatePasswordForm {
    async fn authorize(request: &Request) -> laravel::Result<bool> {
        request.authenticated().await
    }
}

/// `PUT /user/password`: changes the password after checking the current one. The user's other
/// devices are logged out, and this one stays logged in.
pub async fn update_password<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let form: UpdatePasswordForm = request.validate().await?;
    auth.update_password(&form.password).await?;
    // A reset link sent before the change no longer resets the password, as Fortify deletes the
    // broker's token. The key is the one `Passwords` keeps the token under...
    let id = serde_json::to_value(user.auth_id())?;
    let id = id.as_str().map_or_else(|| id.to_string(), str::to_owned);
    laravel::cache::forget(&format!("password_reset:web:{id}")).await?;
    laravel::event::dispatch(PasswordUpdatedViaController { user }).await?;

    fortify.status_response(
        Action::PasswordUpdated,
        &request,
        StatusCode::OK,
        responses::STATUS_PASSWORD_UPDATED,
    )
}

// Password confirmation...

/// `GET /user/confirm-password`: the page that confirms the user's password.
pub async fn show_confirm_password<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    request: Request,
) -> laravel::Result<Response> {
    render(fortify.views.confirm_password.as_ref(), request).await
}

/// `GET /user/confirmed-password-status`: whether the user confirmed their password within the
/// timeout, or the `seconds` the query string asks for.
pub async fn confirmed_password_status<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    request: Request,
) -> laravel::Result<Response> {
    let last = request.session()?.get::<i64>(PASSWORD_CONFIRMED_AT).unwrap_or(0);
    let elapsed = laravel::now().timestamp().as_second() - last;
    let timeout = query_seconds(&request)
        .unwrap_or_else(|| i64::try_from(fortify.password_timeout.as_secs()).unwrap_or(i64::MAX));
    let confirmed = elapsed < timeout;

    let mut response = Json(json!({ "confirmed": confirmed })).into_response();
    if confirmed && let Ok(value) = laravel::http::HeaderValue::from_str(&elapsed.to_string()) {
        response.headers_mut().insert("x-retry-after", value);
    }

    Ok(response)
}

fn query_seconds(request: &Request) -> Option<i64> {
    request.uri().query()?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "seconds").then(|| value.parse().ok()).flatten()
    })
}

/// `POST /user/confirm-password`: confirms the user's password, so routes behind
/// [`RequirePassword`](crate::RequirePassword) let them through for a while.
pub async fn confirm_password<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let confirmed = match password(&request)? {
        None => false,
        Some(password) => match &fortify.confirm_passwords_using {
            Some(confirm) => confirm(&user, &password).await?,
            None => auth.check_password(&password).await?,
        },
    };
    if !confirmed {
        return Err(invalid("password", "The provided password was incorrect."));
    }

    request
        .session()?
        .put(PASSWORD_CONFIRMED_AT, laravel::now().timestamp().as_second());

    fortify.password_confirmed_response(&request)
}

// Two-factor authentication...

/// The user whose login waits for its two-factor challenge.
async fn challenged_user<U: FortifyUser>(request: &Request) -> laravel::Result<Option<U>> {
    let Some(id) = request.session()?.get::<U::Key>(LOGIN_ID) else {
        return Ok(None);
    };

    laravel::model::__query::<U>().find(id).await
}

/// `GET /two-factor-challenge`: the page that asks for a two-factor code, or, for visitors
/// without a waiting login, a redirect to the login page.
pub async fn show_two_factor_challenge<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    request: Request,
) -> laravel::Result<Response> {
    if challenged_user::<U>(&request).await?.is_none() {
        let login = match fortify.views.login {
            Some(_) => laravel::url::route(show_login::<U>, ())?,
            None => "/".to_owned(),
        };
        return Ok(Redirect::to(login).into_response());
    }

    render(fortify.views.two_factor_challenge.as_ref(), request).await
}

/// `POST /two-factor-challenge`: logs in the waiting user with a code from their authenticator
/// app, or one of their recovery codes, which a new one then replaces.
pub async fn two_factor_login<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Response> {
    let input = input(&request)?;
    let code = text(&input, "code").unwrap_or_default();
    let recovery = text(&input, "recovery_code").unwrap_or_default();
    let failed = || {
        if recovery.is_empty() {
            invalid("code", INVALID_CODE)
        } else {
            invalid("recovery_code", INVALID_RECOVERY_CODE)
        }
    };

    let session = request.session()?;
    if let Some(limit) = fortify.two_factor_limit {
        // Keyed by the waiting user alone, as Fortify's limiter is, so more IP addresses don't buy
        // more guesses...
        let id = session
            .get::<Value>(LOGIN_ID)
            .map(|id| id.to_string())
            .unwrap_or_default();
        rate_limit::attempt(&format!("fortify.two-factor|{id}"), limit).await??;
    }

    let Some(user) = challenged_user::<U>(&request).await? else {
        return Err(failed());
    };

    if let Some(valid) = fortify.valid_recovery_code(&user, &recovery)? {
        session.forget(LOGIN_ID);
        fortify.replace_recovery_code(&user, &valid).await?;
    } else if fortify.valid_code(&user, &code).await? {
        session.forget(LOGIN_ID);
    } else {
        laravel::event::dispatch(TwoFactorAuthenticationFailed { user }).await?;
        return Err(failed());
    }

    laravel::event::dispatch(ValidTwoFactorAuthenticationCodeProvided { user: user.clone() }).await?;
    let remember = session.pull::<bool>(LOGIN_REMEMBER).unwrap_or(false);
    auth.login(&user).remember(remember).await?;

    fortify.two_factor_login_response(&request)
}

/// `POST /user/two-factor-authentication`: gives the user a two-factor secret and recovery codes.
/// `force` replaces a secret they have.
pub async fn enable_two_factor_authentication<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let force = boolean(&input(&request)?, "force");
    fortify.enable_two_factor_authentication(&user, force).await?;

    fortify.status_response(
        Action::TwoFactorEnabled,
        &request,
        StatusCode::OK,
        responses::STATUS_TWO_FACTOR_ENABLED,
    )
}

/// `POST /user/confirmed-two-factor-authentication`: confirms two-factor authentication with a
/// code from the user's app.
pub async fn confirm_two_factor_authentication<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let code = text(&input(&request)?, "code").unwrap_or_default();
    fortify.confirm_two_factor_authentication(&user, &code).await?;

    fortify.status_response(
        Action::TwoFactorConfirmed,
        &request,
        StatusCode::OK,
        responses::STATUS_TWO_FACTOR_CONFIRMED,
    )
}

/// `DELETE /user/two-factor-authentication`: turns two-factor authentication off.
pub async fn disable_two_factor_authentication<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    fortify.disable_two_factor_authentication(&user).await?;

    fortify.status_response(
        Action::TwoFactorDisabled,
        &request,
        StatusCode::OK,
        responses::STATUS_TWO_FACTOR_DISABLED,
    )
}

/// `GET /user/two-factor-qr-code`: the QR code of the user's secret, as `svg` and `url`, or `[]`
/// when they have none.
pub async fn two_factor_qr_code<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
) -> laravel::Result<Json<Value>> {
    let Some(url) = fortify.two_factor_qr_code_url(&user)? else {
        return Ok(Json(json!([])));
    };

    Ok(Json(json!({ "svg": crate::qr_code_svg(&url)?, "url": url })))
}

/// `GET /user/two-factor-secret-key`: the user's secret, as `secretKey`, or a `404` when they
/// have none.
pub async fn two_factor_secret_key<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
) -> laravel::Result<Json<Value>> {
    let Some(secret) = fortify.two_factor_secret(&user)? else {
        return Err(laravel::abort_with(
            404,
            "Two factor authentication has not been enabled.",
        ));
    };

    Ok(Json(json!({ "secretKey": secret })))
}

/// `GET /user/two-factor-recovery-codes`: the user's recovery codes, or `[]`.
pub async fn recovery_codes<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
) -> laravel::Result<Json<Value>> {
    if fortify.two_factor_secret(&user)?.is_none() {
        return Ok(Json(json!([])));
    }

    Ok(Json(json!(fortify.recovery_codes(&user)?.unwrap_or_default())))
}

/// `POST /user/two-factor-recovery-codes`: replaces the user's recovery codes.
pub async fn regenerate_recovery_codes<U: FortifyUser>(
    fortify: Inject<Fortify<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    fortify.generate_new_recovery_codes(&user).await?;

    fortify.status_response(
        Action::RecoveryCodesGenerated,
        &request,
        StatusCode::OK,
        responses::STATUS_RECOVERY_CODES_GENERATED,
    )
}
