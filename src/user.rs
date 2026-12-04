//! What Fortify needs of the user type, and the user's two-factor columns.

use laravel::auth::Authenticatable;
use laravel::db::{Value, Values};
use laravel::model::Model;

/// The columns of the two-factor state, as Fortify's migration names them.
pub(crate) const SECRET: &str = "two_factor_secret";
pub(crate) const RECOVERY_CODES: &str = "two_factor_recovery_codes";
pub(crate) const CONFIRMED_AT: &str = "two_factor_confirmed_at";

/// A user that Fortify logs in: a [model](laravel::model) that derives `Authenticatable`, whose
/// ID is its key. The application's `User` model is one.
///
/// For two-factor authentication, the model also needs the columns that Fortify's migration adds,
/// as fields:
///
/// ```ignore
/// #[model]
/// #[derive(Authenticatable)]
/// pub struct User {
///     // ...
///     #[serde(skip)]
///     pub two_factor_secret: Option<String>,
///     #[serde(skip)]
///     pub two_factor_recovery_codes: Option<String>,
///     pub two_factor_confirmed_at: Option<Timestamp>,
/// }
/// ```
pub trait FortifyUser: Authenticatable<Id = <Self as Model>::Key> + Model {}

impl<U> FortifyUser for U where U: Authenticatable<Id = <U as Model>::Key> + Model {}

/// The columns of `U` that `features` need and `U` lacks, as messages.
pub(crate) fn missing_columns<U: Model>(columns: &[&str], why: &str) -> Vec<String> {
    columns
        .iter()
        .filter(|name| !U::META.columns.iter().any(|column| column.name == **name))
        .map(|name| {
            format!(
                "{why} needs a `{name}` column on `{}`: run Fortify's migration and add the field to the model",
                U::META.name
            )
        })
        .collect()
}

/// The value of `user`'s column `name`, or `None` when the model has no such column.
fn column<'a, U: Model>(user: &'a U, name: &str) -> Option<Value<'a>> {
    U::META
        .columns
        .iter()
        .find(|column| column.name == name)
        .map(|column| (column.value)(user))
}

/// The text in `user`'s column `name`, or `None` when it's `NULL`, empty, or not text.
pub(crate) fn text<U: Model>(user: &U, name: &str) -> Option<String> {
    match column(user, name)? {
        Value::Text(Some(text)) if !text.is_empty() => Some(text.into_owned()),
        _ => None,
    }
}

/// Whether `user`'s column `name` holds a value that isn't `NULL`.
pub(crate) fn is_set<U: Model>(user: &U, name: &str) -> bool {
    column(user, name).is_some_and(|value| !is_null(&value))
}

fn is_null(value: &Value<'_>) -> bool {
    matches!(
        value,
        Value::Boolean(None)
            | Value::SmallInteger(None)
            | Value::Integer(None)
            | Value::BigInteger(None)
            | Value::UnsignedInteger(None)
            | Value::Real(None)
            | Value::Double(None)
            | Value::Text(None)
            | Value::Binary(None)
            | Value::Date(None)
            | Value::Time(None)
            | Value::DateTime(None)
            | Value::Timestamp(None)
            | Value::Decimal(None)
            | Value::Json(None)
            | Value::Uuid(None)
            | Value::Ulid(None)
            | Value::Vector(None)
    )
}

/// The user's username, such as their email address, which labels their secret in authenticator
/// apps.
pub(crate) fn username<U: Authenticatable + Model>(user: &U) -> String {
    U::META
        .columns
        .iter()
        .find(|column| column.field == U::LOGIN_FIELD)
        .and_then(|column| text(user, column.name))
        .unwrap_or_default()
}

/// Writes `values` to `user`'s row, on the model's connection, also setting `updated_at`.
pub(crate) async fn update<U: Model>(user: &U, values: Values) -> laravel::Result<()> {
    laravel::model::__update_values(user, values).await?;

    Ok(())
}
