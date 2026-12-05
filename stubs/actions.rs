//! The actions Fortify runs for registration and profile updates.

use laravel::hash::Password;
use laravel::model::{create, update};
use laravel_fortify::{CreatesNewUsers, UpdatesUserProfileInformation};

use crate::models::User;

/// The registration form.
#[laravel::input]
#[validate(anyone)]
pub struct Registration {
    #[validate(required, max_length(255))]
    name: String,
    #[transform(lowercase)]
    #[validate(required, email, max_length(255), unique(User::email))]
    email: String,
    #[validate(required, password, confirmed)]
    password: Password,
}

/// Validates and creates a newly registered user.
pub struct CreateNewUser;

impl CreatesNewUsers<User> for CreateNewUser {
    type Input = Registration;

    async fn create(&self, input: Registration) -> laravel::Result<User> {
        create!(User {
            name: &input.name,
            email: &input.email,
            password: &input.password,
        })
        .await
    }
}

/// The profile information form.
#[laravel::input]
#[validate(authenticated, form = "updateProfileInformation")]
pub struct ProfileInformation {
    #[validate(required, max_length(255))]
    name: String,
    #[transform(lowercase)]
    #[validate(required, email, max_length(255), unique(User::email, ignore = user))]
    email: String,
}

/// Validates and updates the user's profile information.
pub struct UpdateUserProfileInformation;

impl UpdatesUserProfileInformation<User> for UpdateUserProfileInformation {
    type Input = ProfileInformation;

    async fn update(&self, mut user: User, input: ProfileInformation) -> laravel::Result<()> {
        // A new email address needs verifying again...
        if input.email != user.email {
            return update!(user {
                name: &input.name,
                email: &input.email,
                email_verified_at: None,
            })
            .await;
        }

        update!(user {
            name: &input.name,
            email: &input.email,
        })
        .await
    }
}
