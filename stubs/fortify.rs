//! Fortify's configuration: the features the application serves, and its pages.

use laravel_fortify::{Fortify, TwoFactorOptions, Views};

use crate::actions::fortify::{CreateNewUser, UpdateUserProfileInformation};
use crate::models::User;

pub fn fortify() -> Fortify<User> {
    Fortify::new()
        .home("/dashboard")
        .views(Views::view_prefix("auth."))
        .registration(CreateNewUser)
        .reset_passwords()
        // .email_verification()
        .update_profile_information(UpdateUserProfileInformation)
        .update_passwords()
        .two_factor_authentication(TwoFactorOptions::new())
    // .passkeys(laravel_fortify::PasskeyOptions::new())
}
