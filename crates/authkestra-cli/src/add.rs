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

pub fn detect_framework(dir: &Path) -> Framework {
    let cargo_path = dir.join("Cargo.toml");
    let Ok(contents) = fs::read_to_string(cargo_path) else {
        return Framework::Axum;
    };
    if contents.contains("actix-web") || contents.contains("\"actix\"") {
        Framework::Actix
    } else if contents.contains("axum") || contents.contains("\"axum\"") {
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

    let has_sql = items.iter().any(|t| t.sqlx_driver().is_some());
    let has_mcp = items.contains(&AddTarget::Mcp);
    let has_op = items.contains(&AddTarget::Op);

    for item in items {
        push(item.cargo_feature());
    }

    if has_mcp {
        push("memory");
    }

    let mut cargo_add = format!("cargo add authkestra --features {}", features.join(","));
    if has_op && has_sql {
        if let Some(driver) = items.iter().find_map(|t| t.sqlx_driver()) {
            cargo_add.push_str(&format!(
                "\ncargo add authkestra-store-sqlx --features {driver}"
            ));
        }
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

    let mut lines = Vec::new();
    lines.push("// Add to src/auth.rs:".to_string());

    for item in items {
        match item {
            AddTarget::Github => {
                lines.push("use authkestra::core::OAuth2Flow;".to_string());
                lines.push("use authkestra::providers::github::GithubProvider;".to_string());
                lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(GithubProvider::new(client_id, client_secret, redirect_uri)));".to_string(),
                );
            }
            AddTarget::Google => {
                lines.push("use authkestra::core::OAuth2Flow;".to_string());
                lines.push("use authkestra::providers::google::GoogleProvider;".to_string());
                lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(GoogleProvider::new(client_id, client_secret, redirect_uri)));".to_string(),
                );
            }
            AddTarget::Discord => {
                lines.push("use authkestra::core::OAuth2Flow;".to_string());
                lines.push("use authkestra::providers::discord::DiscordProvider;".to_string());
                lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(DiscordProvider::new(client_id, client_secret, redirect_uri)));".to_string(),
                );
            }
            AddTarget::Oidc => {
                lines.push("use authkestra::core::OAuth2Flow;".to_string());
                lines.push("use authkestra::oidc::OidcProvider;".to_string());
                lines.push(
                    "let builder = builder.provider(OAuth2Flow::new(OidcProvider::discover(id, secret, uri, issuer, ttl).await?));".to_string(),
                );
            }
            AddTarget::Webauthn => {
                lines.push("use authkestra::webauthn::WebAuthnAuthMethod;".to_string());
                lines.push(
                    "let builder = builder.with_webauthn(webauthn, cred_store.clone());"
                        .to_string(),
                );
            }
            AddTarget::Totp => {
                lines.push("use authkestra::totp::TotpAuthMethod;".to_string());
                lines.push("let builder = builder.with_mfa_method(TotpAuthMethod::new(cred_store.clone()));".to_string());
            }
            AddTarget::MagicLink => {
                lines.push("use authkestra::core::auth::MagicLinkAuthMethod;".to_string());
            }
            AddTarget::Otp => {
                lines.push("use authkestra::core::auth::OtpAuthMethod;".to_string());
            }
            AddTarget::RecoveryCodes => {
                lines.push("use authkestra::core::auth::RecoveryCodeAuthMethod;".to_string());
            }
            AddTarget::Mcp => {
                lines.push("use authkestra::core::auth::ReproofRequirement;".to_string());
                lines.push(
                    "use authkestra::mcp::{McpRouter, McpSecurityTier, ToolDefinition};"
                        .to_string(),
                );
                match framework {
                    Framework::Axum => {
                        lines.push("use authkestra::axum::mcp_axum_router;".to_string());
                        lines.push(
                            "let app = app.merge(mcp_axum_router::<AppState>(\"/mcp\"));"
                                .to_string(),
                        );
                    }
                    Framework::Actix => {
                        lines.push("use authkestra::actix::mcp_actix_scope;".to_string());
                        lines.push("app.service(mcp_actix_scope(\"/mcp\"));".to_string());
                    }
                    Framework::None => {
                        lines.push(
                            "let mcp = McpRouter::builder(pending_store, execution_store).build();"
                                .to_string(),
                        );
                    }
                }
            }
            AddTarget::Policy => {
                lines.push(
                    "use authkestra::policy::{MemoryResourceLoader, PolicyEngine};".to_string(),
                );
                lines.push("let policy = PolicyEngine::builder().policies(cedar_src).loader(MemoryResourceLoader::new()).build()?;".to_string());
            }
            AddTarget::Op => {
                lines.push("use authkestra::op::config::OpConfig;".to_string());
                if has_sql {
                    lines.push("let op_store = Arc::new(authkestra_store_sqlx::SqlxOpStore::new(pool.clone()));".to_string());
                }
            }
            AddTarget::Ssf => {
                lines.push(
                    "use authkestra::ssf::{LoggingHandler, PushReceiver, SetVerifier};".to_string(),
                );
                match framework {
                    Framework::Axum => {
                        lines.push("use authkestra::axum::ssf_axum_router;".to_string())
                    }
                    Framework::Actix => {
                        lines.push("use authkestra::actix::ssf_actix_scope;".to_string())
                    }
                    Framework::None => {}
                }
            }
            AddTarget::Devsig => {
                lines.push("use authkestra::devsig::DeviceIdentity;".to_string());
            }
            AddTarget::Captcha => {
                lines.push("use authkestra::core::CaptchaVerifier;".to_string());
            }
            AddTarget::Redis => {
                lines.push("use authkestra::store::redis::RedisStore;".to_string());
                lines.push("let session_store = Arc::new(RedisStore::new(&redis_url, \"authkestra\".into())?);".to_string());
            }
            AddTarget::Postgres => {
                lines.push("use authkestra::store::sql::SqlxCredentialStore;".to_string());
                lines.push(
                    "let pool = sqlx::postgres::PgPoolOptions::new().connect(&db_url).await?;"
                        .to_string(),
                );
            }
            AddTarget::Sqlite => {
                lines.push("use authkestra::store::sql::SqlxCredentialStore;".to_string());
                lines.push(
                    "let pool = sqlx::sqlite::SqlitePoolOptions::new().connect(&db_url).await?;"
                        .to_string(),
                );
            }
            AddTarget::Mysql => {
                lines.push("use authkestra::store::sql::SqlxCredentialStore;".to_string());
                lines.push(
                    "let pool = sqlx::mysql::MySqlPoolOptions::new().connect(&db_url).await?;"
                        .to_string(),
                );
            }
        }
    }

    AddPlan {
        features,
        cargo_add,
        env_vars,
        snippet: lines.join("\n"),
    }
}
