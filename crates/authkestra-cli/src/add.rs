use crate::config::{AuthMethod, Capability, Framework, StoreBackend};
use clap::ValueEnum;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum AddTarget {
    Github,
    Google,
    Discord,
    Oidc,
    Webauthn,
    Totp,
    MagicLink,
    Otp,
    RecoveryCodes,
    Mcp,
    Policy,
    Op,
    Ssf,
    Devsig,
    Captcha,
    Redis,
    Postgres,
    Sqlite,
    Mysql,
}

impl AddTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            AddTarget::Github => "github",
            AddTarget::Google => "google",
            AddTarget::Discord => "discord",
            AddTarget::Oidc => "oidc",
            AddTarget::Webauthn => "webauthn",
            AddTarget::Totp => "totp",
            AddTarget::MagicLink => "magic-link",
            AddTarget::Otp => "otp",
            AddTarget::RecoveryCodes => "recovery-codes",
            AddTarget::Mcp => "mcp",
            AddTarget::Policy => "policy",
            AddTarget::Op => "op",
            AddTarget::Ssf => "ssf",
            AddTarget::Devsig => "devsig",
            AddTarget::Captcha => "captcha",
            AddTarget::Redis => "redis",
            AddTarget::Postgres => "postgres",
            AddTarget::Sqlite => "sqlite",
            AddTarget::Mysql => "mysql",
        }
    }

    pub fn cargo_feature(self) -> &'static str {
        match self {
            AddTarget::Github => AuthMethod::Github.cargo_feature(),
            AddTarget::Google => AuthMethod::Google.cargo_feature(),
            AddTarget::Discord => AuthMethod::Discord.cargo_feature(),
            AddTarget::Oidc => AuthMethod::Oidc.cargo_feature(),
            AddTarget::Webauthn => AuthMethod::Webauthn.cargo_feature(),
            AddTarget::Totp => AuthMethod::Totp.cargo_feature(),
            AddTarget::MagicLink => AuthMethod::MagicLink.cargo_feature(),
            AddTarget::Otp => AuthMethod::Otp.cargo_feature(),
            AddTarget::RecoveryCodes => AuthMethod::RecoveryCodes.cargo_feature(),
            AddTarget::Mcp => Capability::Mcp.cargo_feature(),
            AddTarget::Policy => Capability::Policy.cargo_feature(),
            AddTarget::Op => Capability::Op.cargo_feature(),
            AddTarget::Ssf => Capability::Ssf.cargo_feature(),
            AddTarget::Devsig => Capability::Devsig.cargo_feature(),
            AddTarget::Captcha => Capability::Captcha.cargo_feature(),
            AddTarget::Redis => StoreBackend::Redis.cargo_feature(),
            AddTarget::Postgres => StoreBackend::Postgres.cargo_feature(),
            AddTarget::Sqlite => StoreBackend::Sqlite.cargo_feature(),
            AddTarget::Mysql => StoreBackend::Mysql.cargo_feature(),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AddTarget::Github => "GitHub OAuth2",
            AddTarget::Google => "Google OAuth2",
            AddTarget::Discord => "Discord OAuth2",
            AddTarget::Oidc => "OIDC discovery client",
            AddTarget::Webauthn => "Passkeys (WebAuthn)",
            AddTarget::Totp => "TOTP authenticator apps",
            AddTarget::MagicLink => "Magic links",
            AddTarget::Otp => "Email/SMS OTP codes",
            AddTarget::RecoveryCodes => "Recovery codes",
            AddTarget::Mcp => "MCP tool guard (authkestra-mcp)",
            AddTarget::Policy => "Cedar policy engine (authkestra-policy)",
            AddTarget::Op => "OpenID Provider (authkestra-op)",
            AddTarget::Ssf => "SSF / CAEP receiver (authkestra-ssf)",
            AddTarget::Devsig => "Device signatures (authkestra-devsig)",
            AddTarget::Captcha => "Bot protection (captcha)",
            AddTarget::Redis => "Redis store",
            AddTarget::Postgres => "PostgreSQL store (sqlx)",
            AddTarget::Sqlite => "SQLite store (sqlx)",
            AddTarget::Mysql => "MySQL store (sqlx)",
        }
    }

    pub fn from_name(input: &str) -> Option<Self> {
        let norm = input.trim().to_ascii_lowercase();
        let all = [
            AddTarget::Github,
            AddTarget::Google,
            AddTarget::Discord,
            AddTarget::Oidc,
            AddTarget::Webauthn,
            AddTarget::Totp,
            AddTarget::MagicLink,
            AddTarget::Otp,
            AddTarget::RecoveryCodes,
            AddTarget::Mcp,
            AddTarget::Policy,
            AddTarget::Op,
            AddTarget::Ssf,
            AddTarget::Devsig,
            AddTarget::Captcha,
            AddTarget::Redis,
            AddTarget::Postgres,
            AddTarget::Sqlite,
            AddTarget::Mysql,
        ];
        all.into_iter().find(|t| t.as_str() == norm)
    }

    fn sqlx_driver(self) -> Option<&'static str> {
        match self {
            AddTarget::Postgres => Some("postgres"),
            AddTarget::Sqlite => Some("sqlite"),
            AddTarget::Mysql => Some("mysql"),
            _ => None,
        }
    }
}

impl fmt::Display for AddTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn dep_table_detects(table: &toml::Table) -> (bool, bool) {
    let mut has_actix = false;
    let mut has_axum = false;

    for (key, value) in table {
        let dep_table = value.as_table();
        let pkg = dep_table
            .and_then(|t| t.get("package"))
            .and_then(|v| v.as_str())
            .unwrap_or(key.as_str());

        match pkg {
            "actix-web" | "authkestra-actix" => has_actix = true,
            "axum" | "authkestra-axum" => has_axum = true,
            "authkestra" => {
                if let Some(features) = dep_table
                    .and_then(|t| t.get("features"))
                    .and_then(|v| v.as_array())
                {
                    for feat in features.iter().filter_map(|v| v.as_str()) {
                        if feat == "actix" {
                            has_actix = true;
                        } else if feat == "axum" {
                            has_axum = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    (has_actix, has_axum)
}

pub fn detect_framework(dir: &Path) -> Framework {
    let cargo_path = dir.join("Cargo.toml");
    let Ok(contents) = fs::read_to_string(cargo_path) else {
        return Framework::Axum;
    };
    let Ok(table) = toml::from_str::<toml::Table>(&contents) else {
        return Framework::None;
    };

    let mut has_actix = false;
    let mut has_axum = false;

    let mut check = |t: &toml::Table| {
        let (a, x) = dep_table_detects(t);
        has_actix |= a;
        has_axum |= x;
    };

    for section in ["dependencies", "dev-dependencies"] {
        if let Some(deps) = table.get(section).and_then(|v| v.as_table()) {
            check(deps);
        }
    }
    if let Some(ws_deps) = table
        .get("workspace")
        .and_then(|v| v.as_table())
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        check(ws_deps);
    }
    if let Some(targets) = table.get("target").and_then(|v| v.as_table()) {
        for target_cfg in targets.values().filter_map(|v| v.as_table()) {
            for section in ["dependencies", "dev-dependencies"] {
                if let Some(deps) = target_cfg.get(section).and_then(|v| v.as_table()) {
                    check(deps);
                }
            }
        }
    }

    if has_actix {
        Framework::Actix
    } else if has_axum {
        Framework::Axum
    } else {
        Framework::None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddPlan {
    pub features: Vec<&'static str>,
    pub cargo_add: String,
    pub env_vars: Vec<(&'static str, &'static str)>,
    pub snippet: String,
}

pub fn build_add_plan(items: &[AddTarget], framework: Framework) -> AddPlan {
    let mut features = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |feat: &'static str| {
        if seen.insert(feat) {
            features.push(feat);
        }
    };

    match framework {
        Framework::Axum => push("axum"),
        Framework::Actix => {
            push("actix");
            push("macros");
        }
        Framework::None => push("engine"),
    }

    let mut sql_drivers = Vec::new();
    for item in items {
        if let Some(driver) = item.sqlx_driver() {
            if !sql_drivers.contains(&driver) {
                sql_drivers.push(driver);
            }
        }
    }

    let has_sql = !sql_drivers.is_empty();
    let has_mcp = items.contains(&AddTarget::Mcp);
    let has_op = items.contains(&AddTarget::Op);
    let has_policy = items.contains(&AddTarget::Policy);
    let has_ssf = items.contains(&AddTarget::Ssf);

    for item in items {
        push(item.cargo_feature());
    }

    if has_mcp {
        push("memory");
    }

    if has_policy {
        push("resource");
    }

    let mut cargo_add = format!("cargo add authkestra --features {}", features.join(","));
    if has_sql {
        let drivers = sql_drivers.join(",");
        cargo_add.push_str(&format!(
            "\ncargo add sqlx --features runtime-tokio,{drivers}"
        ));
        if has_op {
            cargo_add.push_str(&format!(
                "\ncargo add authkestra-store-sqlx --features {drivers}"
            ));
        }
    }
    if has_ssf {
        cargo_add.push_str("\ncargo add jsonwebtoken --features rust_crypto");
    }

    let mut env_vars = Vec::new();
    for item in items {
        match item {
            AddTarget::Github => {
                env_vars.push(("AUTHKESTRA_GITHUB_CLIENT_ID", "your-github-client-id"));
                env_vars.push((
                    "AUTHKESTRA_GITHUB_CLIENT_SECRET",
                    "your-github-client-secret",
                ));
                env_vars.push((
                    "AUTHKESTRA_GITHUB_REDIRECT_URI",
                    "http://localhost:3000/auth/callback/github",
                ));
            }
            AddTarget::Google => {
                env_vars.push(("AUTHKESTRA_GOOGLE_CLIENT_ID", "your-google-client-id"));
                env_vars.push((
                    "AUTHKESTRA_GOOGLE_CLIENT_SECRET",
                    "your-google-client-secret",
                ));
                env_vars.push((
                    "AUTHKESTRA_GOOGLE_REDIRECT_URI",
                    "http://localhost:3000/auth/callback/google",
                ));
            }
            AddTarget::Discord => {
                env_vars.push(("AUTHKESTRA_DISCORD_CLIENT_ID", "your-discord-client-id"));
                env_vars.push((
                    "AUTHKESTRA_DISCORD_CLIENT_SECRET",
                    "your-discord-client-secret",
                ));
                env_vars.push((
                    "AUTHKESTRA_DISCORD_REDIRECT_URI",
                    "http://localhost:3000/auth/callback/discord",
                ));
            }
            AddTarget::Oidc => {
                env_vars.push(("OIDC_ISSUER_URL", "https://accounts.example.com"));
                env_vars.push(("OIDC_CLIENT_ID", "your-oidc-client-id"));
                env_vars.push(("OIDC_CLIENT_SECRET", "your-oidc-client-secret"));
            }
            AddTarget::Webauthn => {
                env_vars.push(("WEBAUTHN_RP_ID", "localhost"));
                env_vars.push(("WEBAUTHN_ORIGIN", "http://localhost:3000"));
            }
            AddTarget::Op => {
                env_vars.push(("AUTHKESTRA_OP_ISSUER", "http://localhost:3000"));
                env_vars.push(("AUTHKESTRA_OP_SIGNING_KEY_PATH", "./op-signing-key.pem"));
                env_vars.push(("AUTHKESTRA_OP_SIGNING_KID", "op-key-1"));
            }
            AddTarget::Ssf => {
                env_vars.push(("SSF_ISSUER", "https://idp.example.com/"));
                env_vars.push(("SSF_AUDIENCE", "http://localhost:3000/ssf/events"));
                env_vars.push(("SSF_ALGORITHM", "HS256"));
                env_vars.push(("SSF_VERIFICATION_KEY", "replace-with-ssf-verification-key"));
            }
            AddTarget::Redis => {
                env_vars.push(("REDIS_URL", "redis://127.0.0.1:6379"));
            }
            AddTarget::Postgres => {
                env_vars.push((
                    "DATABASE_URL",
                    "postgres://postgres:postgres@localhost:5432/app",
                ));
            }
            AddTarget::Sqlite => {
                env_vars.push(("DATABASE_URL", "sqlite://./authkestra.db?mode=rwc"));
            }
            AddTarget::Mysql => {
                env_vars.push(("DATABASE_URL", "mysql://root:root@localhost:3306/app"));
            }
            _ => {}
        }
    }

    let mut imports = Vec::new();
    let mut seen_imports = BTreeSet::new();
    let mut push_import = |line: &str| {
        let s = line.to_string();
        if seen_imports.insert(s.clone()) {
            imports.push(s);
        }
    };
    let mut store_lines = Vec::new();
    let mut body_lines = Vec::new();

    for item in items {
        match item {
            AddTarget::Github => {
                push_import("use authkestra::core::OAuth2Flow;");
                push_import("use authkestra::providers::github::GithubProvider;");
                body_lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(GithubProvider::new(client_id, client_secret, redirect_uri)));".to_string(),
                );
            }
            AddTarget::Google => {
                push_import("use authkestra::core::OAuth2Flow;");
                push_import("use authkestra::providers::google::GoogleProvider;");
                body_lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(GoogleProvider::new(client_id, client_secret, redirect_uri)));".to_string(),
                );
            }
            AddTarget::Discord => {
                push_import("use authkestra::core::OAuth2Flow;");
                push_import("use authkestra::providers::discord::DiscordProvider;");
                body_lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(DiscordProvider::new(client_id, client_secret, redirect_uri)));".to_string(),
                );
            }
            AddTarget::Oidc => {
                push_import("use authkestra::core::OAuth2Flow;");
                push_import("use authkestra::oidc::OidcProvider;");
                body_lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(OidcProvider::discover(id, secret, uri, issuer, ttl).await?));".to_string(),
                );
            }
            AddTarget::Webauthn => {
                push_import("use authkestra::webauthn::WebAuthnAuthMethod;");
                body_lines.push(
                    "let builder = builder.with_webauthn(webauthn, cred_store.clone());"
                        .to_string(),
                );
            }
            AddTarget::Totp => {
                push_import("use authkestra::totp::TotpAuthMethod;");
                body_lines.push("let builder = builder.with_mfa_method(TotpAuthMethod::new(cred_store.clone()));".to_string());
            }
            AddTarget::MagicLink => {
                push_import("use authkestra::core::auth::MagicLinkAuthMethod;");
            }
            AddTarget::Otp => {
                push_import("use authkestra::core::auth::OtpAuthMethod;");
            }
            AddTarget::RecoveryCodes => {
                push_import("use authkestra::core::auth::RecoveryCodeAuthMethod;");
            }
            AddTarget::Mcp => {
                push_import("use authkestra::core::auth::ReproofRequirement;");
                push_import("use authkestra::mcp::{McpRouter, McpSecurityTier, ToolDefinition};");
                match framework {
                    Framework::Axum => {
                        push_import("use std::sync::Arc;");
                        push_import("use authkestra::axum::mcp_axum_router;");
                        body_lines.push(
                            "// Add to AppState: #[authkestra(store)] pub mcp: Arc<McpRouter>,"
                                .to_string(),
                        );
                        body_lines.push(
                            "let mcp = Arc::new(McpRouter::builder(pending_store, execution_store).build());"
                                .to_string(),
                        );
                        body_lines.push(
                            "let app = app.merge(mcp_axum_router::<AppState>(\"/mcp\"));"
                                .to_string(),
                        );
                    }
                    Framework::Actix => {
                        push_import("use std::sync::Arc;");
                        push_import("use authkestra::actix::mcp_actix_scope;");
                        body_lines.push(
                            "// Add to AppState: #[authkestra(store)] pub mcp: Arc<McpRouter>,"
                                .to_string(),
                        );
                        body_lines.push(
                            "let mcp = Arc::new(McpRouter::builder(pending_store, execution_store).build());"
                                .to_string(),
                        );
                        body_lines.push("app.service(mcp_actix_scope(\"/mcp\"));".to_string());
                    }
                    Framework::None => {
                        body_lines.push(
                            "let mcp = McpRouter::builder(pending_store, execution_store).build();"
                                .to_string(),
                        );
                    }
                }
            }
            AddTarget::Policy => {
                push_import("use authkestra::policy::{MemoryResourceLoader, PolicyEngine};");
                body_lines.push("let policy = PolicyEngine::builder().policies(cedar_src).loader(MemoryResourceLoader::new()).build()?;".to_string());
            }
            AddTarget::Op => {
                push_import("use authkestra::op::config::OpConfig;");
                if has_sql {
                    push_import("use std::sync::Arc;");
                    body_lines.push(
                        "let op_store = authkestra_store_sqlx::SqlxOpStore::new(pool.clone());"
                            .to_string(),
                    );
                    body_lines.push("op_store.migrate().await?;".to_string());
                    body_lines.push("let op_store = Arc::new(op_store);".to_string());
                }
            }
            AddTarget::Ssf => {
                push_import("use authkestra::ssf::{LoggingHandler, PushReceiver, SetVerifier};");
                match framework {
                    Framework::Axum => push_import("use authkestra::axum::ssf_axum_router;"),
                    Framework::Actix => push_import("use authkestra::actix::ssf_actix_scope;"),
                    Framework::None => {}
                }
            }
            AddTarget::Devsig => {
                push_import("use authkestra::devsig::DeviceIdentity;");
            }
            AddTarget::Captcha => {
                push_import("use authkestra::core::CaptchaVerifier;");
            }
            AddTarget::Redis => {
                push_import("use std::sync::Arc;");
                push_import("use authkestra::store::redis::RedisStore;");
                store_lines.push("let session_store = Arc::new(RedisStore::new(&redis_url, \"authkestra\".into())?);".to_string());
            }
            AddTarget::Postgres => {
                push_import("use authkestra::store::sql::SqlxCredentialStore;");
                store_lines.push(
                    "let pool = sqlx::postgres::PgPoolOptions::new().connect(&db_url).await?;"
                        .to_string(),
                );
            }
            AddTarget::Sqlite => {
                push_import("use authkestra::store::sql::SqlxCredentialStore;");
                store_lines.push(
                    "let pool = sqlx::sqlite::SqlitePoolOptions::new().connect(&db_url).await?;"
                        .to_string(),
                );
            }
            AddTarget::Mysql => {
                push_import("use authkestra::store::sql::SqlxCredentialStore;");
                store_lines.push(
                    "let pool = sqlx::mysql::MySqlPoolOptions::new().connect(&db_url).await?;"
                        .to_string(),
                );
            }
        }
    }

    let mut lines = Vec::new();
    lines.push("// Add to src/auth/ (config.rs, store.rs, mod.rs, routes.rs):".to_string());
    lines.extend(imports);
    lines.extend(store_lines);
    lines.extend(body_lines);

    AddPlan {
        features,
        cargo_add,
        env_vars,
        snippet: lines.join("\n"),
    }
}
