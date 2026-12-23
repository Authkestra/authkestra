mod auth_mod;
mod config;
mod main_rs;
mod manifest;
mod routes;
mod store;

use crate::config::{Capability, Framework, ProjectConfig};
use std::path::Path;

pub use auth_mod::render_auth_mod_rs;
pub use config::render_config_rs;
pub use main_rs::render_main_rs;
pub use manifest::{render_cargo_toml, render_env_example, render_readme};
pub use routes::render_routes_rs;
pub use store::render_store_rs;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedFile {
    pub path: String,
    pub content: String,
}

pub(crate) fn engine_alias(cfg: &ProjectConfig) -> &'static str {
    match (cfg.effective_has_sessions(), cfg.effective_has_tokens()) {
        (true, true) => "AkEngine",
        (true, false) => "AkWebAppEngine",
        (false, true) => "AkApiEngine",
        (false, false) => "AkWebAppEngine",
    }
}

pub(crate) fn needs_cookie_layer(cfg: &ProjectConfig) -> bool {
    cfg.framework == Framework::Axum
        && (cfg.effective_has_sessions() || cfg.has_oauth_provider() || cfg.has_cap(Capability::Op))
}

pub(crate) fn needs_sql_session_store(cfg: &ProjectConfig) -> bool {
    cfg.store.is_sql() && cfg.effective_has_sessions()
}

pub(crate) fn needs_sql_migrations(cfg: &ProjectConfig) -> bool {
    cfg.store.is_sql()
        && (cfg.effective_has_sessions()
            || cfg.has_sql_credential_method()
            || cfg.has_cap(Capability::Op))
}

pub(crate) fn toml_string(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

/// Renders the modular `src/auth/` files (`mod.rs`, `config.rs`, `store.rs`, and `routes.rs`
/// when an HTTP framework is selected).
pub fn render_auth_files(cfg: &ProjectConfig) -> Vec<GeneratedFile> {
    let mut files = vec![
        GeneratedFile {
            path: "src/auth/mod.rs".to_string(),
            content: render_auth_mod_rs(cfg),
        },
        GeneratedFile {
            path: "src/auth/config.rs".to_string(),
            content: render_config_rs(cfg),
        },
        GeneratedFile {
            path: "src/auth/store.rs".to_string(),
            content: render_store_rs(cfg),
        },
    ];
    if cfg.framework != Framework::None {
        files.push(GeneratedFile {
            path: "src/auth/routes.rs".to_string(),
            content: render_routes_rs(cfg),
        });
    }
    files
}

/// Renders the files written by `ak init` (`src/auth/` modules plus `.env.example`).
pub fn render_init_files(cfg: &ProjectConfig) -> Vec<GeneratedFile> {
    let mut files = render_auth_files(cfg);
    files.push(GeneratedFile {
        path: ".env.example".to_string(),
        content: render_env_example(cfg),
    });
    files
}

/// Renders a full standalone Cargo project for `ak new` and `ak init --cargo-init`.
pub fn render_new_files(
    project_name: &str,
    cfg: &ProjectConfig,
    authkestra_path: Option<&Path>,
) -> Vec<GeneratedFile> {
    let mut files = vec![
        GeneratedFile {
            path: "Cargo.toml".to_string(),
            content: render_cargo_toml(project_name, cfg, authkestra_path),
        },
        GeneratedFile {
            path: "src/main.rs".to_string(),
            content: render_main_rs(cfg),
        },
    ];
    files.extend(render_auth_files(cfg));
    files.push(GeneratedFile {
        path: ".env.example".to_string(),
        content: render_env_example(cfg),
    });
    files.push(GeneratedFile {
        path: "README.md".to_string(),
        content: render_readme(project_name, cfg),
    });
    files
}
