//! The events Fortify dispatches, generic over your user type.
//!
//! Listen for them in `src/app.rs` with your user type:
//!
//! ```ignore
//! use laravel::event::Event;
//! use laravel_fortify::events::Registered;
//!
//! Application::configure().with_events(|events, _| {
//!     events.listen(async |event: Event<Registered<User>>| {
//!         tracing::info!(user = event.user.id, "registered");
//!     });
//! })
//! ```

/// A user registered.
#[derive(Debug, Clone)]
pub struct Registered<U> {
    /// The new user.
    pub user: U,
}

/// A user verified their email address.
#[derive(Debug, Clone)]
pub struct Verified<U> {
    /// The user, verified.
    pub user: U,
}

/// A user reset their password with a reset link.
#[derive(Debug, Clone)]
pub struct PasswordReset<U> {
    /// The user, with their new password.
    pub user: U,
}

/// A user changed their password on the password update route.
#[derive(Debug, Clone)]
pub struct PasswordUpdatedViaController<U> {
    /// The user, before the change.
    pub user: U,
}

/// A login's credentials didn't match.
#[derive(Debug, Clone)]
pub struct Failed {
    /// The username the login sent, such as an email address.
    pub username: String,
}

/// A login was refused because its username failed too many times from its IP address.
#[derive(Debug, Clone)]
pub struct Lockout {
    /// The username the login sent.
    pub username: String,
    /// The IP address the login came from.
    pub ip: std::net::IpAddr,
}

/// A user with two-factor authentication logged in with their password, and must now enter a
/// code.
#[derive(Debug, Clone)]
pub struct TwoFactorAuthenticationChallenged<U> {
    /// The user, not yet logged in.
    pub user: U,
}

/// A user turned on two-factor authentication.
#[derive(Debug, Clone)]
pub struct TwoFactorAuthenticationEnabled<U> {
    /// The user, before the change.
    pub user: U,
}

/// A user confirmed two-factor authentication with a code from their app.
#[derive(Debug, Clone)]
pub struct TwoFactorAuthenticationConfirmed<U> {
    /// The user, before the change.
    pub user: U,
}

/// A user turned off two-factor authentication.
#[derive(Debug, Clone)]
pub struct TwoFactorAuthenticationDisabled<U> {
    /// The user, before the change.
    pub user: U,
}

/// A two-factor challenge got a wrong code.
#[derive(Debug, Clone)]
pub struct TwoFactorAuthenticationFailed<U> {
    /// The user whose login waits for the challenge.
    pub user: U,
}

/// A two-factor challenge got a valid code or recovery code.
#[derive(Debug, Clone)]
pub struct ValidTwoFactorAuthenticationCodeProvided<U> {
    /// The user, about to be logged in.
    pub user: U,
}

/// A user got new recovery codes.
#[derive(Debug, Clone)]
pub struct RecoveryCodesGenerated<U> {
    /// The user, before the change.
    pub user: U,
}

/// A user logged in with a recovery code, which a new code replaced.
#[derive(Debug, Clone)]
pub struct RecoveryCodeReplaced<U> {
    /// The user, before the change.
    pub user: U,
    /// The recovery code the user used.
    pub code: String,
}
