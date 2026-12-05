//! Passkeys, through laravel-passkeys, as Fortify's `Features::passkeys()` uses laravel/passkeys.

use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;
use laravel::routing::{Route, Router};
use laravel_passkeys::{PasskeyUser, Passkeys, PasskeysConfig, handlers};

use crate::Fortify;
use crate::features::{Feature, PasskeyOptions};
use crate::user::FortifyUser;

/// Registers the passkey routes and the package, with the handlers that need `U` to be a
/// [`PasskeyUser`]. [`Fortify::passkeys`] fills it in, where the compiler knows `U` is one.
pub(crate) struct Installer<U: FortifyUser> {
    pub(crate) routes: fn(&Fortify<U>, &mut Router),
    pub(crate) register: fn(&Fortify<U>, &mut Registrar),
    pub(crate) config: fn(&mut Config, &Env),
}

impl<U: FortifyUser> Clone for Installer<U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<U: FortifyUser> Copy for Installer<U> {}

impl<U> Fortify<U>
where
    U: FortifyUser + PasskeyUser,
{
    /// Serve the passkey routes: logging in with a passkey, confirming the password with one, and
    /// adding and deleting them, at the paths the
    /// [`@laravel/passkeys`](https://github.com/laravel/passkeys) client calls. The
    /// `PASSKEYS_*` environment variables configure the relying party, as
    /// [`PasskeysConfig`] describes.
    #[must_use]
    pub fn passkeys(mut self, options: PasskeyOptions) -> Self {
        self.features.insert(Feature::Passkeys);
        self.passkey_options = options;
        self.installers.passkeys = Some(Installer {
            routes: routes::<U>,
            register: register::<U>,
            config: |config, env| {
                config.set(PasskeysConfig::from_env(env));
            },
        });
        self
    }
}

/// laravel-passkeys' provider, without its routes, which Fortify serves at its own paths.
fn package<U: FortifyUser + PasskeyUser>(fortify: &Fortify<U>) -> Passkeys<U> {
    let package = Passkeys::new()
        .ignore_routes()
        .throttle(None)
        .redirect(fortify.redirect(fortify.redirects.login.as_deref()));

    if fortify.registers_migrations {
        package
    } else {
        package.ignore_migrations()
    }
}

fn register<U: FortifyUser + PasskeyUser>(fortify: &Fortify<U>, app: &mut Registrar) {
    package(fortify).register(app);
}

fn routes<U: FortifyUser + PasskeyUser>(fortify: &Fortify<U>, route: &mut Router) {
    let path = |name: &str, default: &str| fortify.path_for(name, default);
    let throttled = |route: &mut Route| {
        if let Some(limit) = fortify.passkey_limit {
            route.middleware(Throttle::new(limit));
        }
    };
    let manage = |route: &mut Route| {
        route.middleware(Authenticate);
        if fortify.passkey_options.confirm_password {
            route.middleware(fortify.require_password());
        }
    };

    throttled(
        route
            .get(
                &path("passkey.login-options", "/passkeys/login/options"),
                handlers::login_options::<U>,
            )
            .middleware(RedirectIfAuthenticated),
    );
    throttled(
        route
            .post(&path("passkey.login", "/passkeys/login"), handlers::login::<U>)
            .middleware(RedirectIfAuthenticated),
    );
    throttled(
        route
            .get(
                &path("passkey.confirm-options", "/passkeys/confirm/options"),
                handlers::confirmation_options::<U>,
            )
            .middleware(Authenticate),
    );
    throttled(
        route
            .post(&path("passkey.confirm", "/passkeys/confirm"), handlers::confirm::<U>)
            .middleware(Authenticate),
    );

    let options = route.get(
        &path("passkey.registration-options", "/user/passkeys/options"),
        handlers::registration_options::<U>,
    );
    manage(options);
    throttled(options);
    let store = route.post(&path("passkey.store", "/user/passkeys"), handlers::store::<U>);
    manage(store);
    throttled(store);
    manage(route.delete(
        &path("passkey.destroy", "/user/passkeys/{passkey}"),
        handlers::destroy::<U>,
    ));
}
