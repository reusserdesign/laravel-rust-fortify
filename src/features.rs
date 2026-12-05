//! The optional parts of Fortify that an application turns on.

/// An optional part of Fortify. Pages use [`Fortify::enabled`](crate::Fortify::enabled) to show
/// the forms of enabled features only.
///
/// Turn features on with the [`Fortify`](crate::Fortify) builder's methods of the same names, such
/// as `registration` and `two_factor_authentication`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feature {
    /// The registration routes.
    Registration,
    /// The routes that send password reset links and reset passwords.
    ResetPasswords,
    /// The email verification routes.
    EmailVerification,
    /// The route that updates the user's profile information.
    UpdateProfileInformation,
    /// The route that changes the user's password.
    UpdatePasswords,
    /// The routes that manage two-factor authentication, and the two-factor challenge at login.
    TwoFactorAuthentication,
    /// The routes that log in with passkeys, confirm passwords with them, and manage them.
    Passkeys,
}

impl Feature {
    /// The feature's name, as Fortify's `Features` names it, such as `two-factor-authentication`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::ResetPasswords => "reset-passwords",
            Self::EmailVerification => "email-verification",
            Self::UpdateProfileInformation => "update-profile-information",
            Self::UpdatePasswords => "update-passwords",
            Self::TwoFactorAuthentication => "two-factor-authentication",
            Self::Passkeys => "passkeys",
        }
    }
}

impl std::fmt::Display for Feature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// How two-factor authentication works, for
/// [`Fortify::two_factor_authentication`](crate::Fortify::two_factor_authentication).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwoFactorOptions {
    /// Users confirm two-factor authentication with a code from their app before it applies to
    /// their logins. On by default, as in new Fortify applications.
    pub confirm: bool,
    /// Users confirm their password before they manage two-factor authentication. On by default.
    pub confirm_password: bool,
    /// The length of new secrets, in base32 characters. Fortify's default is 16.
    pub secret_length: usize,
}

impl Default for TwoFactorOptions {
    fn default() -> Self {
        Self {
            confirm: true,
            confirm_password: true,
            secret_length: 16,
        }
    }
}

impl TwoFactorOptions {
    /// The default options: confirm with a code, confirm the password, and 16-character secrets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether users confirm two-factor authentication with a code before it applies.
    #[must_use]
    pub const fn confirm(mut self, confirm: bool) -> Self {
        self.confirm = confirm;
        self
    }

    /// Whether users confirm their password before they manage two-factor authentication.
    #[must_use]
    pub const fn confirm_password(mut self, confirm_password: bool) -> Self {
        self.confirm_password = confirm_password;
        self
    }

    /// The length of new secrets, in base32 characters.
    #[must_use]
    pub const fn secret_length(mut self, secret_length: usize) -> Self {
        self.secret_length = secret_length;
        self
    }
}

/// How passkeys work, for [`Fortify::passkeys`](crate::Fortify::passkeys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyOptions {
    /// Users confirm their password before they add or delete passkeys. On by default, as in new
    /// Fortify applications.
    pub confirm_password: bool,
}

impl Default for PasskeyOptions {
    fn default() -> Self {
        Self { confirm_password: true }
    }
}

impl PasskeyOptions {
    /// The default options: confirm the password before managing passkeys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether users confirm their password before they add or delete passkeys.
    #[must_use]
    pub const fn confirm_password(mut self, confirm_password: bool) -> Self {
        self.confirm_password = confirm_password;
        self
    }
}
