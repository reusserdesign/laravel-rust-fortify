mod common;

/// The stubs `fortify:install` writes, compiled against the test application's `User`.
mod models {
    pub use crate::common::User;
}

#[path = "../stubs/actions.rs"]
pub mod fortify_actions;

mod actions {
    pub use super::fortify_actions as fortify;
}

#[path = "../stubs/fortify.rs"]
mod fortify;

use laravel::testing::prelude::*;

fn create_installed() -> Application {
    // The test `User` derives `MustVerifyEmail`, which the stub leaves off...
    common::configure_with(|| fortify::fortify().email_verification()).create()
}

#[laravel::test(app = create_installed)]
async fn the_installed_files_register_users(app: Application) {
    app.post("/register")
        .form([
            ("name", "Abigail"),
            ("email", "Abigail@Laravel.com"),
            ("password", "secret-password"),
            ("password_confirmation", "secret-password"),
        ])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated();
}

#[laravel::test]
async fn the_install_command_writes_the_files() {
    let base = std::env::temp_dir().join(format!("fortify-install-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let app = Application::configure()
        .for_testing(&base)
        .with_envs([("DB_CONNECTION", "sqlite"), ("DATABASE_URL", "sqlite::memory:")])
        .with_providers(|providers| {
            providers.add(laravel_fortify::Fortify::<common::User>::new());
        })
        .create();

    app.command("fortify:install")
        .await
        .assert_successful()
        .assert_error_output_contains("Wrote src/actions/fortify.rs.");
    assert_eq!(
        std::fs::read_to_string(base.join("src/fortify.rs")).unwrap(),
        include_str!("../stubs/fortify.rs")
    );

    app.command("fortify:install")
        .await
        .assert_successful()
        .assert_error_output_contains("already exists");

    std::fs::remove_dir_all(&base).unwrap();
}
