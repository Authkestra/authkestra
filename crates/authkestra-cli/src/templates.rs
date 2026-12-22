use crate::config::{AuthMethod, Capability, Framework, ProjectConfig, StoreBackend};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedFile {
    pub path: String,
    pub content: String,
}

fn engine_alias(cfg: &ProjectConfig) -> &'static str {
    match (cfg.mode.has_sessions(), cfg.mode.has_tokens()) {
        (true, true) => "AkEngine",
        (true, false) => "AkWebAppEngine",
        (false, true) => "AkApiEngine",
        (false, false) => "AkWebAppEngine",
    }
}

fn needs_cookie_layer(cfg: &ProjectConfig) -> bool {
    cfg.framework == Framework::Axum
        && (cfg.mode.has_sessions() || cfg.has_oauth_provider() || cfg.has_cap(Capability::Op))
}

fn needs_sql_session_store(cfg: &ProjectConfig) -> bool {
    cfg.store.is_sql() && cfg.mode.has_sessions()
}

pub fn render_init_files(cfg: &ProjectConfig) -> Vec<GeneratedFile> {
    vec![
        GeneratedFile {
            path: "src/auth.rs".to_string(),
            content: render_auth_rs(cfg),
        },
        GeneratedFile {
            path: ".env.example".to_string(),
            content: render_env_example(cfg),
        },
    ]
}

pub fn render_new_files(
    project_name: &str,
    cfg: &ProjectConfig,
    authkestra_path: Option<&Path>,
) -> Vec<GeneratedFile> {
    vec![
        GeneratedFile {
            path: "Cargo.toml".to_string(),
            content: render_cargo_toml(project_name, cfg, authkestra_path),
        },
        GeneratedFile {
            path: "src/main.rs".to_string(),
            content: render_main_rs(cfg),
        },
        GeneratedFile {
            path: "src/auth.rs".to_string(),
            content: render_auth_rs(cfg),
        },
        GeneratedFile {
            path: ".env.example".to_string(),
            content: render_env_example(cfg),
        },
        GeneratedFile {
            path: "README.md".to_string(),
            content: render_readme(project_name, cfg),
        },
    ]
}

fn toml_string(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

pub fn render_cargo_toml(
    project_name: &str,
    cfg: &ProjectConfig,
    authkestra_path: Option<&Path>,
) -> String {
    let features = cfg
        .cargo_features()
        .into_iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = String::new();
    out.push_str("[package]\n");
    out.push_str(&format!("name = {}\n", toml_string(project_name)));
    out.push_str("version = \"0.1.0\"\n");
    out.push_str("edition = \"2021\"\n\n");
    out.push_str("[dependencies]\n");

    match authkestra_path {
        Some(path) => {
            let encoded = toml_string(&path.display().to_string());
            out.push_str(&format!(
                "authkestra = {{ path = {encoded}, features = [{features}] }}\n"
            ));
        }
        None => {
            out.push_str(&format!(
                "authkestra = {{ version = \"0.16\", features = [{features}] }}\n"
            ));
        }
    }

    if cfg.has_cap(Capability::Op) {
        if let Some(driver) = cfg.store.sqlx_driver() {
            match authkestra_path {
                Some(path) => {
                    let sqlx_path = path.parent().unwrap_or(path).join("authkestra-store-sqlx");
                    let encoded = toml_string(&sqlx_path.display().to_string());
                    out.push_str(&format!(
                        "authkestra-store-sqlx = {{ path = {encoded}, features = [\"{driver}\"] }}\n"
                    ));
                }
                None => {
                    out.push_str(&format!(
                        "authkestra-store-sqlx = {{ version = \"0.16\", features = [\"{driver}\"] }}\n"
                    ));
                }
            }
        }
    }

    match cfg.framework {
        Framework::Axum => {
            out.push_str("axum = \"0.8\"\n");
            out.push_str("tokio = { version = \"1\", features = [\"full\"] }\n");
            if needs_cookie_layer(cfg) {
                out.push_str("tower-cookies = \"0.11\"\n");
            }
        }
        Framework::Actix => {
            out.push_str("actix-web = \"4\"\n");
        }
        Framework::None => {
            out.push_str("tokio = { version = \"1\", features = [\"full\"] }\n");
        }
    }

    if let Some(driver) = cfg.store.sqlx_driver() {
        out.push_str(&format!(
            "sqlx = {{ version = \"0.8\", features = [\"runtime-tokio\", \"{driver}\", \"chrono\", \"json\"] }}\n"
        ));
        if needs_sql_session_store(cfg) {
            out.push_str("async-trait = \"0.1\"\n");
            out.push_str("chrono = { version = \"0.4\", features = [\"serde\"] }\n");
        }
    }

    if cfg.has_auth(AuthMethod::Webauthn) {
        out.push_str("webauthn-rs = \"0.5\"\n");
        out.push_str("url = \"2.5\"\n");
    }

    out.push_str("serde_json = \"1\"\n");
    out.push_str("tracing = \"0.1\"\n");
    out.push_str("tracing-subscriber = { version = \"0.3\", features = [\"env-filter\"] }\n");
    out.push_str("dotenvy = \"0.15\"\n");
    out
}

pub fn render_auth_rs(cfg: &ProjectConfig) -> String {
    let alias = engine_alias(cfg);
    let mut out = String::new();
    out.push_str("//! Authkestra setup generated by `ak`.\n\n");
    let needs_arc = cfg.mode.has_sessions()
        || cfg.has_auth(AuthMethod::Webauthn)
        || cfg.has_cap(Capability::Mcp)
        || cfg.has_cap(Capability::Ssf)
        || (cfg.has_cap(Capability::Op) && cfg.store.is_sql());
    if needs_arc {
        out.push_str("use std::sync::Arc;\n");
    }
    out.push_str("use authkestra::Authkestra;\n");

    let mut core_imports = vec![alias];
    if cfg.has_oauth_provider() {
        core_imports.push("OAuth2Flow");
    }
    if cfg.mode.has_sessions() {
        core_imports.push("SessionConfig");
        core_imports.push("SessionStore");
    }
    if cfg.has_cap(Capability::Mcp) {
        core_imports.push("auth::ReproofRequirement");
    }
    out.push_str(&format!(
        "use authkestra::core::{{{}}};\n",
        core_imports.join(", ")
    ));

    if cfg.has_auth(AuthMethod::Github) {
        out.push_str("use authkestra::providers::github::GithubProvider;\n");
    }
    if cfg.has_auth(AuthMethod::Google) {
        out.push_str("use authkestra::providers::google::GoogleProvider;\n");
    }
    if cfg.has_auth(AuthMethod::Discord) {
        out.push_str("use authkestra::providers::discord::DiscordProvider;\n");
    }
    if cfg.has_auth(AuthMethod::Oidc) {
        out.push_str("use authkestra::oidc::OidcProvider;\n");
    }
    if cfg.has_auth(AuthMethod::Totp) {
        out.push_str("use authkestra::totp::TotpAuthMethod;\n");
    }

    match cfg.store {
        StoreBackend::Memory => {
            if cfg.mode.has_sessions() || cfg.has_cap(Capability::Mcp) {
                out.push_str("use authkestra::store::memory::MemoryStore;\n");
            }
            if cfg.has_credential_method() {
                out.push_str("use authkestra::store::MemoryCredentialStore;\n");
            }
        }
        StoreBackend::Redis => {
            out.push_str("use authkestra::store::redis::RedisStore;\n");
            if cfg.has_cap(Capability::Mcp) {
                out.push_str("use authkestra::store::memory::MemoryStore;\n");
            }
            if cfg.has_credential_method() {
                out.push_str("use authkestra::core::auth::CredentialStore;\n");
            }
        }
        StoreBackend::Postgres | StoreBackend::Sqlite | StoreBackend::Mysql => {
            if cfg.has_cap(Capability::Mcp) {
                out.push_str("use authkestra::store::memory::MemoryStore;\n");
            }
            if cfg.has_sql_credential_method() {
                out.push_str("use authkestra::store::sql::SqlxCredentialStore;\n");
            }
        }
    }

    if cfg.has_cap(Capability::Mcp) {
        out.push_str(
            "use authkestra::mcp::{McpRouter, McpSecurityTier, ToolCallResult, ToolContext, ToolDefinition};\n",
        );
    }

    if cfg.has_cap(Capability::Policy) {
        out.push_str("use authkestra::policy::{MemoryResourceLoader, PolicyEngine};\n");
    }

    if cfg.has_cap(Capability::Op) {
        out.push_str("use authkestra::op::config::OpConfig;\n");
    }

    if cfg.has_cap(Capability::Ssf) {
        out.push_str("use authkestra::ssf::{LoggingHandler, PushReceiver, SetVerifier};\n");
    }

    match cfg.framework {
        Framework::Axum => {
            let mut axum_imports = vec!["AxumState"];
            if cfg.mode.has_sessions() {
                axum_imports.push("AuthSession");
                axum_imports.push("AxumExt");
            } else if cfg.mode.has_tokens() {
                axum_imports.push("AuthToken");
                axum_imports.push("AxumStatelessExt");
            }
            axum_imports.push("AxumError");
            if cfg.has_cap(Capability::Mcp) {
                axum_imports.push("mcp_axum_router");
            }
            out.push_str(&format!(
                "use authkestra::axum::{{{}}};\n",
                axum_imports.join(", ")
            ));
            out.push_str(
                "use axum::{http::StatusCode, response::IntoResponse, routing::get, Json, Router};\n",
            );
            if needs_cookie_layer(cfg) {
                out.push_str("use tower_cookies::CookieManagerLayer;\n");
            }
        }
        Framework::Actix => {
            let mut actix_imports = vec!["ActixState"];
            if cfg.mode.has_sessions() {
                actix_imports.push("AuthSession");
            } else if cfg.mode.has_tokens() {
                actix_imports.push("AuthToken");
            }
            out.push_str(&format!(
                "use authkestra::actix::{{{}}};\n",
                actix_imports.join(", ")
            ));
            out.push_str("use actix_web::{get, HttpResponse, Responder};\n");
        }
        Framework::None => {}
    }

    out.push('\n');

    // Emit AppState for framework targets
    if cfg.framework != Framework::None {
        let derive = match cfg.framework {
            Framework::Axum => "AxumState",
            Framework::Actix => "ActixState",
            Framework::None => unreachable!(),
        };
        let anchor = match cfg.framework {
            Framework::Axum => "::authkestra::axum",
            Framework::Actix => "::authkestra::actix",
            Framework::None => unreachable!(),
        };
        out.push_str(&format!("#[derive(Clone, {derive})]\n"));
        out.push_str(&format!("#[authkestra(crate = {anchor})]\n"));
        out.push_str("pub struct AppState {\n");
        out.push_str("    #[authkestra(engine)]\n");
        out.push_str(&format!("    pub auth: {alias},\n"));
        if cfg.has_cap(Capability::Mcp) {
            out.push_str("    #[authkestra(store)]\n");
            out.push_str("    pub mcp: Arc<McpRouter>,\n");
        }
        if cfg.has_cap(Capability::Op) && cfg.store.is_sql() {
            out.push_str("    #[authkestra(store)]\n");
            out.push_str("    pub op_store: Arc<dyn authkestra::op::CloneableOpStore>,\n");
            out.push_str("    #[authkestra(store)]\n");
            out.push_str("    pub op_config: OpConfig,\n");
        }
        out.push_str("}\n\n");
    }

    // Emit optional SQL session store implementing SessionStore
    if needs_sql_session_store(cfg) {
        out.push_str(&render_sql_session_store(cfg.store));
        out.push('\n');
    }

    // Emit optional Redis credential store stub only if needed
    if cfg.store == StoreBackend::Redis && cfg.has_sql_credential_method() {
        out.push_str(
            "/// Replace with your persistent CredentialStore implementation (e.g. Postgres/SQLite).\n\
#[derive(Clone, Default)]\n\
struct PlaceholderCredentialStore;\n\
\n\
#[authkestra::core::async_trait]\n\
impl CredentialStore for PlaceholderCredentialStore {\n\
    async fn get_credentials(&self, _user_id: &str, _cred_type: &str) -> Result<Vec<serde_json::Value>, authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
    async fn save_credential(&self, _user_id: &str, _cred_type: &str, _data: serde_json::Value) -> Result<(), authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
    async fn update_credential(&self, _credential_id: &str, _data: serde_json::Value) -> Result<(), authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
    async fn delete_credential(&self, _user_id: &str, _cred_type: &str, _credential_id: &str) -> Result<bool, authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
    async fn delete_credentials(&self, _user_id: &str, _cred_type: &str) -> Result<u64, authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
}\n\n",
        );
    }

    // Emit build_engine helper
    out.push_str(&format!(
        "pub async fn build_engine() -> Result<{alias}, Box<dyn std::error::Error>> {{\n"
    ));

    // Store initialization
    match cfg.store {
        StoreBackend::Memory => {
            if cfg.mode.has_sessions() {
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(MemoryStore::default());\n",
                );
            }
            if cfg.has_sql_credential_method() {
                out.push_str("    let cred_store = MemoryCredentialStore::default();\n");
            }
        }
        StoreBackend::Redis => {
            out.push_str(
                "    let redis_url = std::env::var(\"REDIS_URL\").unwrap_or_else(|_| \"redis://127.0.0.1:6379\".into());\n",
            );
            if cfg.mode.has_sessions() {
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(RedisStore::new(&redis_url, \"authkestra\".into())?);\n",
                );
            } else {
                out.push_str("    let _redis_url = redis_url;\n");
            }
            if cfg.has_sql_credential_method() {
                out.push_str("    let cred_store = PlaceholderCredentialStore;\n");
            }
        }
        StoreBackend::Postgres => {
            out.push_str(
                "    let db_url = std::env::var(\"DATABASE_URL\").expect(\"DATABASE_URL must be set\");\n",
            );
            out.push_str(
                "    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(5).connect(&db_url).await?;\n",
            );
            if cfg.mode.has_sessions() {
                out.push_str("    let sql_sessions = SqlxSessionStore::new(pool.clone());\n");
                out.push_str("    sql_sessions.migrate().await?;\n");
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(sql_sessions);\n",
                );
            }
            if cfg.has_sql_credential_method() {
                out.push_str("    let cred_store = SqlxCredentialStore::<sqlx::Postgres>::new(pool.clone());\n");
                out.push_str("    cred_store.migrate().await?;\n");
            }
        }
        StoreBackend::Sqlite => {
            out.push_str(
                "    let db_url = std::env::var(\"DATABASE_URL\").unwrap_or_else(|_| \"sqlite://./authkestra.db?mode=rwc\".into());\n",
            );
            out.push_str(
                "    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(5).connect(&db_url).await?;\n",
            );
            if cfg.mode.has_sessions() {
                out.push_str("    let sql_sessions = SqlxSessionStore::new(pool.clone());\n");
                out.push_str("    sql_sessions.migrate().await?;\n");
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(sql_sessions);\n",
                );
            }
            if cfg.has_sql_credential_method() {
                out.push_str("    let cred_store = SqlxCredentialStore::<sqlx::Sqlite>::new(pool.clone());\n");
                out.push_str("    cred_store.migrate().await?;\n");
            }
        }
        StoreBackend::Mysql => {
            out.push_str(
                "    let db_url = std::env::var(\"DATABASE_URL\").expect(\"DATABASE_URL must be set\");\n",
            );
            out.push_str(
                "    let pool = sqlx::mysql::MySqlPoolOptions::new().max_connections(5).connect(&db_url).await?;\n",
            );
            if cfg.mode.has_sessions() {
                out.push_str("    let sql_sessions = SqlxSessionStore::new(pool.clone());\n");
                out.push_str("    sql_sessions.migrate().await?;\n");
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(sql_sessions);\n",
                );
            }
            if cfg.has_sql_credential_method() {
                out.push_str(
                    "    let cred_store = SqlxCredentialStore::<sqlx::MySql>::new(pool.clone());\n",
                );
                out.push_str("    cred_store.migrate().await?;\n");
            }
        }
    }

    if cfg.has_auth(AuthMethod::Webauthn) {
        out.push_str(
            "    let rp_id = std::env::var(\"WEBAUTHN_RP_ID\").unwrap_or_else(|_| \"localhost\".into());\n",
        );
        out.push_str(
            "    let rp_origin = url::Url::parse(&std::env::var(\"WEBAUTHN_ORIGIN\").unwrap_or_else(|_| \"http://localhost:3000\".into()))?;\n",
        );
        out.push_str(
            "    let webauthn = Arc::new(webauthn_rs::prelude::WebauthnBuilder::new(&rp_id, &rp_origin)?.rp_name(\"Authkestra App\").build()?);\n",
        );
    }

    out.push_str("    let builder = Authkestra::builder()");

    if cfg.has_auth(AuthMethod::Github) {
        out.push_str(
            "\n        .provider(OAuth2Flow::new(GithubProvider::new(\n\
             \x20           std::env::var(\"AUTHKESTRA_GITHUB_CLIENT_ID\").expect(\"AUTHKESTRA_GITHUB_CLIENT_ID must be set\"),\n\
             \x20           std::env::var(\"AUTHKESTRA_GITHUB_CLIENT_SECRET\").expect(\"AUTHKESTRA_GITHUB_CLIENT_SECRET must be set\"),\n\
             \x20           std::env::var(\"AUTHKESTRA_GITHUB_REDIRECT_URI\").unwrap_or_else(|_| \"http://localhost:3000/auth/callback/github\".into()),\n\
             \x20       )))",
        );
    }

    if cfg.has_auth(AuthMethod::Google) {
        out.push_str(
            "\n        .provider(OAuth2Flow::new(GoogleProvider::new(\n\
             \x20           std::env::var(\"AUTHKESTRA_GOOGLE_CLIENT_ID\").expect(\"AUTHKESTRA_GOOGLE_CLIENT_ID must be set\"),\n\
             \x20           std::env::var(\"AUTHKESTRA_GOOGLE_CLIENT_SECRET\").expect(\"AUTHKESTRA_GOOGLE_CLIENT_SECRET must be set\"),\n\
             \x20           std::env::var(\"AUTHKESTRA_GOOGLE_REDIRECT_URI\").unwrap_or_else(|_| \"http://localhost:3000/auth/callback/google\".into()),\n\
             \x20       )))",
        );
    }

    if cfg.has_auth(AuthMethod::Discord) {
        out.push_str(
            "\n        .provider(OAuth2Flow::new(DiscordProvider::new(\n\
             \x20           std::env::var(\"AUTHKESTRA_DISCORD_CLIENT_ID\").expect(\"AUTHKESTRA_DISCORD_CLIENT_ID must be set\"),\n\
             \x20           std::env::var(\"AUTHKESTRA_DISCORD_CLIENT_SECRET\").expect(\"AUTHKESTRA_DISCORD_CLIENT_SECRET must be set\"),\n\
             \x20           std::env::var(\"AUTHKESTRA_DISCORD_REDIRECT_URI\").unwrap_or_else(|_| \"http://localhost:3000/auth/callback/discord\".into()),\n\
             \x20       )))",
        );
    }

    if cfg.has_auth(AuthMethod::Oidc) {
        out.push_str(
            "\n        .provider(OAuth2Flow::new(OidcProvider::discover(\n\
             \x20           std::env::var(\"OIDC_CLIENT_ID\").expect(\"OIDC_CLIENT_ID must be set\"),\n\
             \x20           std::env::var(\"OIDC_CLIENT_SECRET\").expect(\"OIDC_CLIENT_SECRET must be set\"),\n\
             \x20           std::env::var(\"OIDC_REDIRECT_URI\").unwrap_or_else(|_| \"http://localhost:3000/auth/callback/oidc\".into()),\n\
             \x20           &std::env::var(\"OIDC_ISSUER_URL\").expect(\"OIDC_ISSUER_URL must be set\"),\n\
             \x20           std::time::Duration::from_secs(3600),\n\
             \x20       ).await?))",
        );
    }

    if cfg.has_auth(AuthMethod::Webauthn) {
        out.push_str("\n        .with_webauthn(webauthn, cred_store.clone())");
    }

    if cfg.has_auth(AuthMethod::Totp) {
        out.push_str("\n        .with_mfa_method(TotpAuthMethod::new(cred_store.clone()))");
    }

    out.push_str(";\n");

    if cfg.mode.has_sessions() {
        out.push_str(
            "    let secure_cookies = std::env::var(\"AUTHKESTRA_SECURE_COOKIES\").map(|v| v != \"false\").unwrap_or(true);\n",
        );
        out.push_str(
            "    let builder = builder.session_store(session_store).session_config(SessionConfig {\n\
             \x20       secure: secure_cookies,\n\
             \x20       ..Default::default()\n\
             \x20   });\n",
        );
    }

    if cfg.mode.has_tokens() {
        out.push_str(
            "    let token_secret = std::env::var(\"AUTHKESTRA_TOKEN_SECRET\")\n\
             \x20       .expect(\"AUTHKESTRA_TOKEN_SECRET must be set (>= 32 bytes)\");\n\
             \x20   if token_secret.trim().is_empty() || token_secret == \"replace-with-at-least-32-random-bytes\" {\n\
             \x20       return Err(\"AUTHKESTRA_TOKEN_SECRET must be replaced with a real secret (>= 32 random bytes)\".into());\n\
             \x20   }\n",
        );
        out.push_str("    let builder = builder.jwt_secret(token_secret.as_bytes())?;\n");
    }

    out.push_str("    Ok(builder.build())\n}\n");

    // Optional MCP router builder
    if cfg.has_cap(Capability::Mcp) {
        out.push_str(
            "\npub fn build_mcp_router() -> Arc<McpRouter> {\n\
             \x20   let pending_store = Arc::new(MemoryStore::new());\n\
             \x20   let execution_store = Arc::new(MemoryStore::new());\n\
             \x20   let ping = ToolDefinition::new(\n\
             \x20       \"ping\",\n\
             \x20       serde_json::json!({ \"type\": \"object\", \"properties\": {} }),\n\
             \x20       McpSecurityTier::Public,\n\
             \x20       |_args, _ctx: ToolContext| async move { Ok(ToolCallResult::text(\"pong\")) },\n\
             \x20   );\n\
             \x20   // Example fail-closed HumanApproved tool: requires middleware on /mcp and /mcp/approve\n\
             \x20   // that populates verified caller Identity/AuthSession and fresh step-up approver evidence\n\
             \x20   // into request extensions before this tool can start or complete.\n\
             \x20   let sensitive = ToolDefinition::new(\n\
             \x20       \"execute_action\",\n\
             \x20       serde_json::json!({ \"type\": \"object\", \"properties\": { \"target\": { \"type\": \"string\" } }, \"required\": [\"target\"] }),\n\
             \x20       McpSecurityTier::human_approved(vec![\"actions:write\"], ReproofRequirement::new(300).require_step_up(true), 300),\n\
             \x20       |args, _ctx: ToolContext| async move {\n\
             \x20           let target = args[\"target\"].as_str().unwrap_or(\"unknown\");\n\
             \x20           Ok(ToolCallResult::text(format!(\"Executed action for {target}\")))\n\
             \x20       },\n\
             \x20   );\n\
             \x20   Arc::new(McpRouter::builder(pending_store, execution_store).tool(ping).tool(sensitive).build())\n\
             }\n",
        );
    }

    // Optional Cedar policy helper
    if cfg.has_cap(Capability::Policy) {
        out.push_str(
            "\npub fn build_policy_engine() -> Result<PolicyEngine, Box<dyn std::error::Error>> {\n\
             \x20   let engine = PolicyEngine::builder()\n\
             \x20       .policies(r#\"permit(principal, action == Action::\"read\", resource);\"#)\n\
             \x20       .loader(MemoryResourceLoader::new())\n\
             \x20       .build()?;\n\
             \x20   Ok(engine)\n\
             }\n",
        );
    }

    // Optional SSF receiver note helper
    if cfg.has_cap(Capability::Ssf) {
        out.push_str(
            "\npub fn build_ssf_receiver(verifier: Arc<SetVerifier>) -> Arc<PushReceiver> {\n\
             \x20   Arc::new(PushReceiver::new(verifier).with_handler(Arc::new(LoggingHandler)))\n\
             }\n",
        );
    }

    // Optional OP store and config helpers
    if cfg.has_cap(Capability::Op) {
        if cfg.store.is_sql() {
            let (db_env, pool_expr, db_marker) = match cfg.store {
                StoreBackend::Postgres => (
                    "    let db_url = std::env::var(\"DATABASE_URL\").expect(\"DATABASE_URL must be set\");\n",
                    "    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(5).connect(&db_url).await?;\n",
                    "sqlx::Postgres",
                ),
                StoreBackend::Sqlite => (
                    "    let db_url = std::env::var(\"DATABASE_URL\").unwrap_or_else(|_| \"sqlite://./authkestra.db?mode=rwc\".into());\n",
                    "    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(5).connect(&db_url).await?;\n",
                    "sqlx::Sqlite",
                ),
                StoreBackend::Mysql => (
                    "    let db_url = std::env::var(\"DATABASE_URL\").expect(\"DATABASE_URL must be set\");\n",
                    "    let pool = sqlx::mysql::MySqlPoolOptions::new().max_connections(5).connect(&db_url).await?;\n",
                    "sqlx::MySql",
                ),
                StoreBackend::Memory | StoreBackend::Redis => unreachable!(),
            };
            out.push_str("\npub async fn build_op_store() -> Result<Arc<dyn authkestra::op::CloneableOpStore>, Box<dyn std::error::Error>> {\n");
            out.push_str(db_env);
            out.push_str(pool_expr);
            out.push_str(&format!(
                "    let op_store = authkestra_store_sqlx::SqlxOpStore::<{db_marker}>::new(pool);\n\
                 \x20   // Auto-migrates OP tables on startup for local development (requires DDL privileges);\n\
                 \x20   // in production, run migrations as a separate provisioning step if your app role is DML-only.\n\
                 \x20   op_store.migrate().await?;\n\
                 \x20   Ok(Arc::new(op_store))\n\
                 }}\n"
            ));
        }
        out.push_str(
            "\npub fn build_op_config() -> OpConfig {\n\
             \x20   let issuer = std::env::var(\"AUTHKESTRA_OP_ISSUER\").unwrap_or_else(|_| \"http://localhost:3000\".into());\n\
             \x20   OpConfig {\n\
             \x20       issuer,\n\
             \x20       scopes_supported: vec![\"openid\".into(), \"profile\".into(), \"email\".into()],\n\
             \x20       response_types_supported: vec![\"code\".into()],\n\
             \x20       grant_types_supported: vec![\"authorization_code\".into(), \"refresh_token\".into()],\n\
             \x20       id_token_signing_alg: \"RS256\".into(),\n\
             \x20       authorization_code_ttl_secs: 60,\n\
             \x20       access_token_ttl_secs: 3600,\n\
             \x20       device_code_ttl_secs: 300,\n\
             \x20       token_exchange_enabled: false,\n\
             \x20   }\n\
             }\n",
        );
    }

    // Framework-specific router and protected handler
    match cfg.framework {
        Framework::Axum => {
            out.push_str("\npub fn build_router(state: AppState) -> Router {\n");
            let auth_router = if cfg.mode.has_sessions() {
                "state.auth.axum_router()"
            } else {
                "state.auth.axum_router_stateless()"
            };
            out.push_str(&format!(
                "    let app = Router::new()\n        .route(\"/api/me\", get(me))\n        .merge({auth_router})"
            ));
            if cfg.has_cap(Capability::Mcp) {
                out.push_str(
                    "\n        // `ping` is Public. `execute_action` is a fail-closed HumanApproved example:\n\
                     \x20       // attach auth/step-up middleware populating Identity/AuthSession extensions\n\
                     \x20       // before calling protected MCP tools or /mcp/approve.\n\
                     \x20       .merge(mcp_axum_router::<AppState>(\"/mcp\"))",
                );
            }
            if cfg.has_cap(Capability::Ssf) {
                out.push_str(
                    "\n        // Mount SSF push receiver once you supply a SetVerifier:\n        // .merge(ssf_axum_router::<AppState>(ssf_receiver))",
                );
            }
            if needs_cookie_layer(cfg) {
                out.push_str("\n        .layer(CookieManagerLayer::new())");
            }
            out.push_str("\n        .with_state(state);\n    app\n}\n\n");

            if cfg.mode.has_sessions() {
                out.push_str(
                    "async fn me(session: Result<AuthSession, AxumError>) -> impl IntoResponse {\n\
                     \x20   match session {\n\
                     \x20       Ok(AuthSession(s)) => (StatusCode::OK, Json(serde_json::json!({ \"user\": s.identity.external_id }))),\n\
                     \x20       Err(_) => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ \"error\": \"unauthorized\" }))),\n\
                     \x20   }\n\
                     }\n",
                );
            } else {
                out.push_str(
                    "async fn me(auth: Result<AuthToken, AxumError>) -> impl IntoResponse {\n\
                     \x20   match auth {\n\
                     \x20       Ok(AuthToken(claims)) => (StatusCode::OK, Json(serde_json::json!({ \"sub\": claims.sub }))),\n\
                     \x20       Err(_) => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ \"error\": \"unauthorized\" }))),\n\
                     \x20   }\n\
                     }\n",
                );
            }
        }
        Framework::Actix => {
            if cfg.mode.has_sessions() {
                out.push_str(
                    "\n#[get(\"/api/me\")]\n\
                     pub async fn me(session: Option<AuthSession>) -> impl Responder {\n\
                     \x20   match session {\n\
                     \x20       Some(AuthSession(s)) => HttpResponse::Ok().json(serde_json::json!({ \"user\": s.identity.external_id })),\n\
                     \x20       None => HttpResponse::Unauthorized().json(serde_json::json!({ \"error\": \"unauthorized\" })),\n\
                     \x20   }\n\
                     }\n",
                );
            } else {
                out.push_str(
                    "\n#[get(\"/api/me\")]\n\
                     pub async fn me(auth: Option<AuthToken>) -> impl Responder {\n\
                     \x20   match auth {\n\
                     \x20       Some(AuthToken(claims)) => HttpResponse::Ok().json(serde_json::json!({ \"sub\": claims.sub })),\n\
                     \x20       None => HttpResponse::Unauthorized().json(serde_json::json!({ \"error\": \"unauthorized\" })),\n\
                     \x20   }\n\
                     }\n",
                );
            }
        }
        Framework::None => {}
    }

    out
}

fn render_sql_session_store(store: StoreBackend) -> String {
    let (pool_ty, create_sql, load_sql, save_sql, del_sql, del_expired_sql) = match store {
        StoreBackend::Postgres => (
            "sqlx::PgPool",
            "CREATE TABLE IF NOT EXISTS ak_sessions (id TEXT PRIMARY KEY, payload TEXT NOT NULL, expires_at BIGINT NOT NULL)",
            "SELECT payload FROM ak_sessions WHERE id = $1",
            "INSERT INTO ak_sessions (id, payload, expires_at) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload, expires_at = EXCLUDED.expires_at",
            "DELETE FROM ak_sessions WHERE id = $1",
            "DELETE FROM ak_sessions WHERE id = $1 AND expires_at <= $2",
        ),
        StoreBackend::Sqlite => (
            "sqlx::SqlitePool",
            "CREATE TABLE IF NOT EXISTS ak_sessions (id TEXT PRIMARY KEY, payload TEXT NOT NULL, expires_at INTEGER NOT NULL)",
            "SELECT payload FROM ak_sessions WHERE id = ?",
            "INSERT INTO ak_sessions (id, payload, expires_at) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET payload = excluded.payload, expires_at = excluded.expires_at",
            "DELETE FROM ak_sessions WHERE id = ?",
            "DELETE FROM ak_sessions WHERE id = ? AND expires_at <= ?",
        ),
        StoreBackend::Mysql => (
            "sqlx::MySqlPool",
            "CREATE TABLE IF NOT EXISTS ak_sessions (id VARCHAR(255) PRIMARY KEY, payload TEXT NOT NULL, expires_at BIGINT NOT NULL)",
            "SELECT payload FROM ak_sessions WHERE id = ?",
            "INSERT INTO ak_sessions (id, payload, expires_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE payload = VALUES(payload), expires_at = VALUES(expires_at)",
            "DELETE FROM ak_sessions WHERE id = ?",
            "DELETE FROM ak_sessions WHERE id = ? AND expires_at <= ?",
        ),
        StoreBackend::Memory | StoreBackend::Redis => unreachable!(),
    };

    format!(
        "#[derive(Clone)]\n\
         pub struct SqlxSessionStore {{\n\
         \x20   pool: {pool_ty},\n\
         }}\n\
         \n\
         impl SqlxSessionStore {{\n\
         \x20   pub fn new(pool: {pool_ty}) -> Self {{\n\
         \x20       Self {{ pool }}\n\
         \x20   }}\n\
         \n\
         \x20   pub async fn migrate(&self) -> Result<(), sqlx::Error> {{\n\
         \x20       sqlx::query(\"{create_sql}\").execute(&self.pool).await?;\n\
         \x20       Ok(())\n\
         \x20   }}\n\
         }}\n\
         \n\
         #[async_trait::async_trait]\n\
         impl SessionStore for SqlxSessionStore {{\n\
         \x20   async fn load_session(&self, id: &str) -> Result<Option<authkestra::core::Session>, authkestra::core::AuthError> {{\n\
         \x20       let row: Option<(String,)> = sqlx::query_as(\"{load_sql}\")\n\
         \x20           .bind(id)\n\
         \x20           .fetch_optional(&self.pool)\n\
         \x20           .await\n\
         \x20           .map_err(|e| authkestra::core::AuthError::Session(e.to_string()))?;\n\
         \x20       let Some((payload,)) = row else {{ return Ok(None); }};\n\
         \x20       let session: authkestra::core::Session = serde_json::from_str(&payload)\n\
         \x20           .map_err(|e| authkestra::core::AuthError::Session(e.to_string()))?;\n\
         \x20       if session.expires_at <= chrono::Utc::now() {{\n\
         \x20           let _ = sqlx::query(\"{del_expired_sql}\")\n\
         \x20               .bind(id)\n\
         \x20               .bind(chrono::Utc::now().timestamp())\n\
         \x20               .execute(&self.pool)\n\
         \x20               .await;\n\
         \x20           return Ok(None);\n\
         \x20       }}\n\
         \x20       Ok(Some(session))\n\
         \x20   }}\n\
         \n\
         \x20   async fn save_session(&self, session: &authkestra::core::Session) -> Result<(), authkestra::core::AuthError> {{\n\
         \x20       let payload = serde_json::to_string(session)\n\
         \x20           .map_err(|e| authkestra::core::AuthError::Session(e.to_string()))?;\n\
         \x20       sqlx::query(\"{save_sql}\")\n\
         \x20           .bind(&session.id)\n\
         \x20           .bind(payload)\n\
         \x20           .bind(session.expires_at.timestamp())\n\
         \x20           .execute(&self.pool)\n\
         \x20           .await\n\
         \x20           .map_err(|e| authkestra::core::AuthError::Session(e.to_string()))?;\n\
         \x20       Ok(())\n\
         \x20   }}\n\
         \n\
         \x20   async fn delete_session(&self, id: &str) -> Result<(), authkestra::core::AuthError> {{\n\
         \x20       sqlx::query(\"{del_sql}\")\n\
         \x20           .bind(id)\n\
         \x20           .execute(&self.pool)\n\
         \x20           .await\n\
         \x20           .map_err(|e| authkestra::core::AuthError::Session(e.to_string()))?;\n\
         \x20       Ok(())\n\
         \x20   }}\n\
         }}\n"
    )
}

pub fn render_main_rs(cfg: &ProjectConfig) -> String {
    let mut out = String::new();
    out.push_str("mod auth;\n\n");

    match cfg.framework {
        Framework::Axum => {
            out.push_str(
                "#[tokio::main]\nasync fn main() -> Result<(), Box<dyn std::error::Error>> {\n",
            );
            out.push_str("    dotenvy::dotenv().ok();\n");
            out.push_str("    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| \"info,authkestra=debug\".into())).init();\n\n");
            out.push_str("    let engine = auth::build_engine().await?;\n");
            let mut state_fields = vec!["auth: engine"];
            if cfg.has_cap(Capability::Mcp) {
                out.push_str("    let mcp = auth::build_mcp_router();\n");
                state_fields.push("mcp");
            }
            if cfg.has_cap(Capability::Op) && cfg.store.is_sql() {
                out.push_str("    let op_store = auth::build_op_store().await?;\n");
                out.push_str("    let op_config = auth::build_op_config();\n");
                state_fields.push("op_store");
                state_fields.push("op_config");
            }
            out.push_str(&format!(
                "    let state = auth::AppState {{ {} }};\n",
                state_fields.join(", ")
            ));
            out.push_str("    let app = auth::build_router(state);\n");
            out.push_str(
                "    let host = std::env::var(\"HOST\").unwrap_or_else(|_| \"127.0.0.1\".into());\n",
            );
            out.push_str(
                "    let port: u16 = std::env::var(\"PORT\").ok().and_then(|p| p.parse().ok()).unwrap_or(3000);\n",
            );
            out.push_str(
                "    let listener = tokio::net::TcpListener::bind((host.as_str(), port)).await?;\n",
            );
            out.push_str(
                "    tracing::info!(%host, %port, \"listening on http://{host}:{port}\");\n",
            );
            out.push_str("    axum::serve(listener, app).await?;\n");
            out.push_str("    Ok(())\n}\n");
        }
        Framework::Actix => {
            let scope_call = if cfg.mode.has_sessions() {
                "actix_scope()"
            } else {
                "actix_scope_stateless()"
            };
            out.push_str("use actix_web::{web, App, HttpServer};\n");
            if cfg.mode.has_sessions() {
                out.push_str("use authkestra::actix::ActixExt;\n");
            } else {
                out.push_str("use authkestra::actix::ActixStatelessExt;\n");
            }
            if cfg.has_cap(Capability::Mcp) {
                out.push_str("use authkestra::actix::mcp_actix_scope;\n");
            }
            out.push_str("\n#[actix_web::main]\nasync fn main() -> std::io::Result<()> {\n");
            out.push_str("    dotenvy::dotenv().ok();\n");
            out.push_str("    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| \"info,authkestra=debug\".into())).init();\n\n");
            out.push_str("    let engine = auth::build_engine().await.expect(\"failed to build authkestra engine\");\n");
            let mut state_fields = vec!["auth: engine"];
            if cfg.has_cap(Capability::Mcp) {
                out.push_str("    let mcp = auth::build_mcp_router();\n");
                state_fields.push("mcp");
            }
            if cfg.has_cap(Capability::Op) && cfg.store.is_sql() {
                out.push_str("    let op_store = auth::build_op_store().await.expect(\"failed to build authkestra op store\");\n");
                out.push_str("    let op_config = auth::build_op_config();\n");
                state_fields.push("op_store");
                state_fields.push("op_config");
            }
            out.push_str(&format!(
                "    let state = auth::AppState {{ {} }};\n",
                state_fields.join(", ")
            ));
            out.push_str(
                "    let host = std::env::var(\"HOST\").unwrap_or_else(|_| \"127.0.0.1\".into());\n",
            );
            out.push_str(
                "    let port: u16 = std::env::var(\"PORT\").ok().and_then(|p| p.parse().ok()).unwrap_or(3000);\n",
            );
            out.push_str(
                "    tracing::info!(%host, %port, \"listening on http://{host}:{port}\");\n",
            );
            out.push_str("    HttpServer::new(move || {\n");
            out.push_str("        let app_state = state.clone();\n");
            out.push_str("        let cfg_state = app_state.clone();\n");
            out.push_str("        App::new()\n");
            out.push_str("            .app_data(web::Data::new(app_state.clone()))\n");
            out.push_str(
                "            .configure(move |cfg| cfg_state.configure_authkestra(cfg))\n",
            );
            out.push_str("            .service(auth::me)\n");
            out.push_str(&format!(
                "            .service(app_state.auth.{scope_call})\n"
            ));
            if cfg.has_cap(Capability::Mcp) {
                out.push_str(
                    "            // `ping` is Public. `execute_action` is a fail-closed HumanApproved example:\n\
                     \x20           // attach auth/step-up middleware populating Identity/AuthSession extensions\n\
                     \x20           // before calling protected MCP tools or /mcp/approve.\n\
                     \x20           .service(mcp_actix_scope(\"/mcp\"))\n",
                );
            }
            out.push_str("    })\n    .bind((host.as_str(), port))?\n    .run()\n    .await\n}\n");
        }
        Framework::None => {
            out.push_str(
                "#[tokio::main]\nasync fn main() -> Result<(), Box<dyn std::error::Error>> {\n",
            );
            out.push_str("    dotenvy::dotenv().ok();\n");
            out.push_str("    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| \"info,authkestra=debug\".into())).init();\n\n");
            out.push_str("    let _engine = auth::build_engine().await?;\n");
            if cfg.has_cap(Capability::Policy) {
                out.push_str("    let _policy = auth::build_policy_engine()?;\n");
            }
            if cfg.has_cap(Capability::Mcp) {
                out.push_str("    let _mcp = auth::build_mcp_router();\n");
            }
            if cfg.has_cap(Capability::Op) {
                if cfg.store.is_sql() {
                    out.push_str("    let _op_store = auth::build_op_store().await?;\n");
                }
                out.push_str("    let _op_config = auth::build_op_config();\n");
            }
            out.push_str("    tracing::info!(\"Authkestra engine initialized\");\n");
            out.push_str("    Ok(())\n}\n");
        }
    }

    out
}

pub fn render_env_example(cfg: &ProjectConfig) -> String {
    let mut out = String::from(
        "# Generated by `ak` — copy to .env (if it does not exist yet) and fill in real values.\n",
    );
    if cfg.mode.has_sessions() {
        out.push_str("# AUTHKESTRA_SECURE_COOKIES=false is for local loopback HTTP dev only; set true behind HTTPS.\n");
    }
    for (k, v) in cfg.env_vars() {
        out.push_str(&format!("{k}={v}\n"));
    }
    out
}

pub fn render_readme(project_name: &str, cfg: &ProjectConfig) -> String {
    format!(
        "# {project_name}\n\n\
         Scaffolded with `ak`:\n\n\
         ```sh\n{}\n```\n\n\
         ## Next steps\n\n\
         1. If `.env` does not exist yet, copy `.env.example` to `.env` (otherwise merge new keys into your existing `.env`) and replace all placeholder secrets/credentials.\n\
         2. Run `cargo run`.\n\n\
         ## Cargo dependencies\n\n\
         ```sh\n{}\n```\n",
        cfg.ak_new_command(project_name),
        cfg.cargo_add_command()
    )
}
