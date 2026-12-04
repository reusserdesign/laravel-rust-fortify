//! The actions an application writes for its own user model, as Fortify's `fortify:install`
//! publishes them to `app/Actions/Fortify`.

use std::future::Future;
use std::sync::Arc;

use laravel::http::Request;
use laravel::validation::ValidatesRequest;
use serde::de::DeserializeOwned;

use crate::BoxFuture;

/// Validates a registration and creates the user, as Fortify's `CreateNewUser` action does.
///
/// `Input` is the registration form. Fortify validates it before `create` runs, so a failed
/// rule sends the user back to the form with the errors, or gives a JSON client a `422`:
///
/// ```ignore
/// use laravel::hash::Password;
/// use laravel::model::create;
/// use laravel::prelude::*;
/// use laravel_fortify::CreatesNewUsers;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// pub struct Registration {
///     #[validate(required, max_length(255))]
///     name: String,
///     #[transform(lowercase)]
///     #[validate(required, email, max_length(255), unique(User::email))]
///     email: String,
///     #[validate(required, password, confirmed)]
///     password: Password,
/// }
///
/// pub struct CreateNewUser;
///
/// impl CreatesNewUsers<User> for CreateNewUser {
///     type Input = Registration;
///
///     async fn create(&self, input: Registration) -> laravel::Result<User> {
///         create!(User { name: &input.name, email: &input.email, password: &input.password }).await
///     }
/// }
/// ```
pub trait CreatesNewUsers<U>: Send + Sync + 'static {
    /// The registration form.
    type Input: DeserializeOwned + ValidatesRequest + Send + 'static;

    /// Creates the user from the validated form.
    fn create(&self, input: Self::Input) -> impl Future<Output = laravel::Result<U>> + Send;
}

/// Validates and saves the user's profile information, as Fortify's
/// `UpdateUserProfileInformation` action does.
///
/// Name the form `updateProfileInformation` to keep its errors apart on a page with other forms,
/// as Fortify's error bag does:
///
/// ```ignore
/// use laravel::model::update;
/// use laravel::prelude::*;
/// use laravel_fortify::UpdatesUserProfileInformation;
///
/// #[laravel::input]
/// #[validate(authenticated, form = "updateProfileInformation")]
/// pub struct ProfileInformation {
///     #[validate(required, max_length(255))]
///     name: String,
///     #[transform(lowercase)]
///     #[validate(required, email, max_length(255), unique(User::email, ignore = user))]
///     email: String,
/// }
///
/// pub struct UpdateUserProfileInformation;
///
/// impl UpdatesUserProfileInformation<User> for UpdateUserProfileInformation {
///     type Input = ProfileInformation;
///
///     async fn update(&self, mut user: User, input: ProfileInformation) -> laravel::Result<()> {
///         update!(user { name: &input.name, email: &input.email }).await
///     }
/// }
/// ```
pub trait UpdatesUserProfileInformation<U>: Send + Sync + 'static {
    /// The profile form.
    type Input: DeserializeOwned + ValidatesRequest + Send + 'static;

    /// Saves the validated form for `user`.
    fn update(&self, user: U, input: Self::Input) -> impl Future<Output = laravel::Result<()>> + Send;
}

pub(crate) type CreateUser<U> = Arc<dyn for<'a> Fn(&'a Request) -> BoxFuture<'a, laravel::Result<U>> + Send + Sync>;

pub(crate) type UpdateProfile<U> =
    Arc<dyn for<'a> Fn(&'a Request, U) -> BoxFuture<'a, laravel::Result<()>> + Send + Sync>;

pub(crate) fn create_user<U: 'static, A: CreatesNewUsers<U>>(action: A) -> CreateUser<U> {
    let action = Arc::new(action);
    Arc::new(move |request| {
        let action = Arc::clone(&action);
        Box::pin(async move {
            let input = request.validate::<A::Input>().await?;
            action.create(input).await
        })
    })
}

pub(crate) fn update_profile<U: Send + 'static, A: UpdatesUserProfileInformation<U>>(action: A) -> UpdateProfile<U> {
    let action = Arc::new(action);
    Arc::new(move |request, user| {
        let action = Arc::clone(&action);
        Box::pin(async move {
            let input = request.validate::<A::Input>().await?;
            action.update(user, input).await
        })
    })
}
