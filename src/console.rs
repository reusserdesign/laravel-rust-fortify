//! The `fortify:install` command, which writes the files an application starts from, as
//! `php artisan fortify:install` publishes Fortify's stubs.

use std::path::Path;

use laravel::console::{Console, clap};

const ACTIONS: &str = include_str!("../stubs/actions.rs");
const FORTIFY: &str = include_str!("../stubs/fortify.rs");

const NEXT_STEPS: &str = "\
Declare the modules in src/lib.rs:

    pub mod actions;
    pub mod fortify;

with `pub mod fortify;` in src/actions/mod.rs, then register Fortify in src/app.rs:

    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
        crate::fortify::fortify().pages(auth);
    })
    .with_providers(|providers| {
        providers.add(crate::fortify::fortify());
    })

For two-factor authentication, add `two_factor_secret`, `two_factor_recovery_codes`, and
`two_factor_confirmed_at` to the User model, then run `laravel migrate`.";

/// Write Fortify's actions and configuration into the application.
#[derive(clap::Parser)]
#[command(name = "fortify:install")]
pub struct Install {
    /// Overwrite files that already exist.
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl Install {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let base = laravel::config().app.base_path.clone();

        for (path, contents) in [("src/actions/fortify.rs", ACTIONS), ("src/fortify.rs", FORTIFY)] {
            write(console, &base.join(path), path, contents, self.force)?;
        }
        console.note("Next steps", NEXT_STEPS);

        Ok(())
    }
}

fn write(console: &mut Console, path: &Path, name: &str, contents: &str, force: bool) -> laravel::Result<()> {
    if path.exists() && !force {
        console.warn(format!("{name} already exists. Use --force to overwrite it."));
        return Ok(());
    }
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)?;
    }
    std::fs::write(path, contents)?;
    console.success(format!("Wrote {name}."));

    Ok(())
}
