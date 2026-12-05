//! A user's two-factor state: their secret, recovery codes, and confirmation.

use laravel::db::Values;
use laravel::time::Timestamp;
use laravel::validation::InvalidInput;
use subtle::ConstantTimeEq;

use crate::Fortify;
use crate::events::{
    RecoveryCodeReplaced, RecoveryCodesGenerated, TwoFactorAuthenticationConfirmed, TwoFactorAuthenticationDisabled,
    TwoFactorAuthenticationEnabled,
};
use crate::features::Feature;
use crate::user::{self, CONFIRMED_AT, FortifyUser, RECOVERY_CODES, SECRET};

pub(crate) const INVALID_CODE: &str = "The provided two factor authentication code was invalid.";
pub(crate) const INVALID_RECOVERY_CODE: &str = "The provided two factor recovery code was invalid.";
const RECOVERY_CODE_COUNT: usize = 8;

impl<U: FortifyUser> Fortify<U> {
    /// Whether `user` has two-factor authentication on: they have a secret, and they confirmed it
    /// when Fortify [confirms](crate::TwoFactorOptions::confirm) two-factor authentication.
    #[must_use]
    pub fn has_enabled_two_factor_authentication(&self, user: &U) -> bool {
        if !self.enabled(Feature::TwoFactorAuthentication) || !user::is_set(user, SECRET) {
            return false;
        }

        !self.two_factor.confirm || user::is_set(user, CONFIRMED_AT)
    }

    /// `user`'s decrypted two-factor secret, or `None` when they have none.
    ///
    /// # Errors
    ///
    /// Fails when the secret can't be decrypted, such as after the `APP_KEY` changed.
    pub fn two_factor_secret(&self, user: &U) -> laravel::Result<Option<String>> {
        user::text(user, SECRET)
            .map(|encrypted| laravel::crypt::decrypt_string(&encrypted))
            .transpose()
    }

    /// `user`'s decrypted recovery codes, or `None` when they have none.
    ///
    /// # Errors
    ///
    /// Fails when the codes can't be decrypted.
    pub fn recovery_codes(&self, user: &U) -> laravel::Result<Option<Vec<String>>> {
        let Some(encrypted) = user::text(user, RECOVERY_CODES) else {
            return Ok(None);
        };
        let codes = laravel::crypt::decrypt_string(&encrypted)?;

        Ok(Some(serde_json::from_str(&codes)?))
    }

    /// The `otpauth://` URL that `user`'s authenticator app scans, labeled with the application's
    /// name and the user's username, or `None` when they have no secret.
    ///
    /// # Errors
    ///
    /// Fails when the secret can't be decrypted.
    pub fn two_factor_qr_code_url(&self, user: &U) -> laravel::Result<Option<String>> {
        let Some(secret) = self.two_factor_secret(user)? else {
            return Ok(None);
        };

        Ok(Some(self.provider.qr_code_url(
            &laravel::config().app.name,
            &user::username(user),
            &secret,
        )))
    }

    /// An SVG of [`two_factor_qr_code_url`](Self::two_factor_qr_code_url)'s QR code, or `None`
    /// when `user` has no secret.
    ///
    /// # Errors
    ///
    /// Fails when the secret can't be decrypted.
    pub fn two_factor_qr_code_svg(&self, user: &U) -> laravel::Result<Option<String>> {
        self.two_factor_qr_code_url(user)?
            .map(|url| crate::qr_code_svg(&url))
            .transpose()
    }

    /// Gives `user` a new two-factor secret and recovery codes, unless they have a secret already
    /// and `force` is `false`. Dispatches [`TwoFactorAuthenticationEnabled`].
    ///
    /// # Errors
    ///
    /// Fails when the secret can't be generated or stored.
    pub async fn enable_two_factor_authentication(&self, user: &U, force: bool) -> laravel::Result<()> {
        if user::is_set(user, SECRET) && !force {
            return Ok(());
        }

        let secret = self.provider.generate_secret_key(self.two_factor.secret_length)?;
        let mut values = Values::new()
            .set(SECRET, laravel::crypt::encrypt_string(&secret)?)
            .set(RECOVERY_CODES, self.encrypted_recovery_codes()?);
        if self.two_factor.confirm && user::is_set(user, CONFIRMED_AT) {
            values = values.set(CONFIRMED_AT, Option::<Timestamp>::None);
        }
        user::update(user, values).await?;

        laravel::event::dispatch(TwoFactorAuthenticationEnabled { user: user.clone() }).await
    }

    /// Confirms `user`'s two-factor secret with a `code` from their authenticator app. A wrong code
    /// fails validation on the `code` field, in the `confirmTwoFactorAuthentication` form.
    /// Dispatches [`TwoFactorAuthenticationConfirmed`].
    ///
    /// # Errors
    ///
    /// Fails with a validation error for a wrong code, or when the confirmation can't be stored.
    pub async fn confirm_two_factor_authentication(&self, user: &U, code: &str) -> laravel::Result<()> {
        let valid = match self.two_factor_secret(user)? {
            Some(secret) if !code.is_empty() => self.provider.verify(&secret, code).await?,
            _ => false,
        };
        if !valid {
            let mut errors = InvalidInput::new();
            errors.add("code", INVALID_CODE);
            return Err(errors.for_form("confirmTwoFactorAuthentication").into());
        }

        user::update(user, Values::new().set(CONFIRMED_AT, laravel::now().timestamp())).await?;

        laravel::event::dispatch(TwoFactorAuthenticationConfirmed { user: user.clone() }).await
    }

    /// Removes `user`'s two-factor secret, recovery codes, and confirmation. Dispatches
    /// [`TwoFactorAuthenticationDisabled`] when they had any.
    ///
    /// # Errors
    ///
    /// Fails when the change can't be stored.
    pub async fn disable_two_factor_authentication(&self, user: &U) -> laravel::Result<()> {
        let confirmed = user::is_set(user, CONFIRMED_AT);
        if !user::is_set(user, SECRET) && !user::is_set(user, RECOVERY_CODES) && !confirmed {
            return Ok(());
        }

        let mut values = Values::new()
            .set(SECRET, Option::<String>::None)
            .set(RECOVERY_CODES, Option::<String>::None);
        if self.two_factor.confirm || confirmed {
            values = values.set(CONFIRMED_AT, Option::<Timestamp>::None);
        }
        user::update(user, values).await?;

        laravel::event::dispatch(TwoFactorAuthenticationDisabled { user: user.clone() }).await
    }

    /// Replaces `user`'s recovery codes. Dispatches [`RecoveryCodesGenerated`].
    ///
    /// # Errors
    ///
    /// Fails when the codes can't be stored.
    pub async fn generate_new_recovery_codes(&self, user: &U) -> laravel::Result<()> {
        user::update(
            user,
            Values::new().set(RECOVERY_CODES, self.encrypted_recovery_codes()?),
        )
        .await?;

        laravel::event::dispatch(RecoveryCodesGenerated { user: user.clone() }).await
    }

    /// Turns off two-factor authentication that `user` enabled but never confirmed, once they leave
    /// the page without confirming it, as `InteractsWithTwoFactorState::ensureStateIsValid` does.
    /// Call it from the handler of the page where users manage two-factor authentication, with
    /// the logged-in user. It does nothing unless Fortify confirms two-factor authentication.
    ///
    /// # Errors
    ///
    /// Fails when the session is missing, or the change can't be stored.
    pub async fn ensure_two_factor_state_is_valid(
        &self,
        request: &laravel::http::Request,
        user: &U,
    ) -> laravel::Result<()> {
        if !self.confirms_two_factor_authentication() {
            return Ok(());
        }
        let session = request.session()?;
        let now = laravel::now().timestamp().as_second();

        if !self.has_enabled_two_factor_authentication(user) {
            session.put("two_factor_empty_at", now);
        }
        let confirmed = user::is_set(user, CONFIRMED_AT);
        let just_began = user::is_set(user, SECRET)
            && !confirmed
            && session.has("two_factor_empty_at")
            && session.get::<i64>("two_factor_confirming_at").is_none();
        if just_began {
            session.put("two_factor_confirming_at", now);
        }

        let never_finished = session.old::<serde_json::Value>("code").is_none()
            && !confirmed
            && session.get::<i64>("two_factor_confirming_at").unwrap_or(0) != now;
        if never_finished {
            self.disable_two_factor_authentication(user).await?;
            session.put("two_factor_empty_at", now);
            session.forget("two_factor_confirming_at");
        }

        Ok(())
    }

    /// The recovery code of `user`'s that matches `code`, compared in constant time, or `None`.
    pub(crate) fn valid_recovery_code(&self, user: &U, code: &str) -> laravel::Result<Option<String>> {
        if code.is_empty() {
            return Ok(None);
        }

        Ok(self
            .recovery_codes(user)?
            .unwrap_or_default()
            .into_iter()
            .find(|candidate| bool::from(candidate.as_bytes().ct_eq(code.as_bytes()))))
    }

    /// Whether `code` is valid for `user`'s secret now.
    pub(crate) async fn valid_code(&self, user: &U, code: &str) -> laravel::Result<bool> {
        if code.is_empty() {
            return Ok(false);
        }
        match self.two_factor_secret(user)? {
            Some(secret) => self.provider.verify(&secret, code).await,
            None => Ok(false),
        }
    }

    /// Swaps the recovery code `user` just used for a new one. Dispatches
    /// [`RecoveryCodeReplaced`].
    pub(crate) async fn replace_recovery_code(&self, user: &U, code: &str) -> laravel::Result<()> {
        let codes: Vec<String> = self
            .recovery_codes(user)?
            .unwrap_or_default()
            .into_iter()
            .map(|candidate| {
                if candidate == code {
                    (self.recovery_code)()
                } else {
                    candidate
                }
            })
            .collect();
        let encrypted = laravel::crypt::encrypt_string(&serde_json::to_string(&codes)?)?;
        user::update(user, Values::new().set(RECOVERY_CODES, encrypted)).await?;

        laravel::event::dispatch(RecoveryCodeReplaced {
            user: user.clone(),
            code: code.to_owned(),
        })
        .await
    }

    fn encrypted_recovery_codes(&self) -> laravel::Result<String> {
        let codes: Vec<String> = (0..RECOVERY_CODE_COUNT).map(|_| (self.recovery_code)()).collect();

        laravel::crypt::encrypt_string(&serde_json::to_string(&codes)?)
    }
}
