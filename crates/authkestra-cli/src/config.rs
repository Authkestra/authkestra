use clap::ValueEnum;
use std::collections::BTreeSet;
use std::fmt;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Framework {
    Axum,
    Actix,
    None,
}

impl Framework {
    pub fn as_str(self) -> &'static str {
        match self {
            Framework::Axum => "axum",
            Framework::Actix => "actix",
            Framework::None => "none",
        }
    }
}

impl fmt::Display for Framework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum AuthMode {
    Sessions,
    Stateless,
    Both,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Sessions => "sessions",
            AuthMode::Stateless => "stateless",
            AuthMode::Both => "both",
        }
    }

    pub fn has_sessions(self) -> bool {
        matches!(self, AuthMode::Sessions | AuthMode::Both)
    }

    pub fn has_tokens(self) -> bool {
        matches!(self, AuthMode::Stateless | AuthMode::Both)
    }
}

impl fmt::Display for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum StoreBackend {
    Memory,
    Redis,
    Postgres,
    Sqlite,
    Mysql,
}

impl StoreBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            StoreBackend::Memory => "memory",
            StoreBackend::Redis => "redis",
            StoreBackend::Postgres => "postgres",
            StoreBackend::Sqlite => "sqlite",
            StoreBackend::Mysql => "mysql",
        }
    }

    pub fn cargo_feature(self) -> &'static str {
        match self {
            StoreBackend::Memory => "memory",
            StoreBackend::Redis => "redis",
            StoreBackend::Postgres => "sql-postgres",
            StoreBackend::Sqlite => "sql-sqlite",
            StoreBackend::Mysql => "sql-mysql",
        }
    }

    pub fn sqlx_driver(self) -> Option<&'static str> {
        match self {
            StoreBackend::Postgres => Some("postgres"),
            StoreBackend::Sqlite => Some("sqlite"),
            StoreBackend::Mysql => Some("mysql"),
            StoreBackend::Memory | StoreBackend::Redis => None,
        }
    }

    pub fn is_sql(self) -> bool {
        self.sqlx_driver().is_some()
    }
}

impl fmt::Display for StoreBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum AuthMethod {
    Github,
    Google,
    Discord,
    Oidc,
    Webauthn,
    Totp,
    MagicLink,
    Otp,
    RecoveryCodes,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Github => "github",
            AuthMethod::Google => "google",
            AuthMethod::Discord => "discord",
            AuthMethod::Oidc => "oidc",
            AuthMethod::Webauthn => "webauthn",
            AuthMethod::Totp => "totp",
            AuthMethod::MagicLink => "magic-link",
            AuthMethod::Otp => "otp",
            AuthMethod::RecoveryCodes => "recovery-codes",
        }
    }

    pub fn cargo_feature(self) -> &'static str {
        self.as_str()
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Capability {
    Mcp,
    Policy,
    Op,
    Ssf,
    Devsig,
    Captcha,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Mcp => "mcp",
            Capability::Policy => "policy",
            Capability::Op => "op",
            Capability::Ssf => "ssf",
            Capability::Devsig => "devsig",
            Capability::Captcha => "captcha",
        }
    }

    pub fn cargo_feature(self) -> &'static str {
        self.as_str()
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectConfig {
    pub framework: Framework,
    pub mode: AuthMode,
    pub store: StoreBackend,
    pub auth_methods: Vec<AuthMethod>,
    pub capabilities: Vec<Capability>,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            framework: Framework::Axum,
            mode: AuthMode::Sessions,
            store: StoreBackend::Memory,
            auth_methods: vec![AuthMethod::Github],
            capabilities: Vec::new(),
        }
    }
}

impl ProjectConfig {
    pub fn has_auth(&self, method: AuthMethod) -> bool {
        self.auth_methods.contains(&method)
    }

    pub fn has_cap(&self, cap: Capability) -> bool {
        self.capabilities.contains(&cap)
    }

    pub fn has_oauth_provider(&self) -> bool {
        self.auth_methods.iter().any(|m| {
            matches!(
                m,
                AuthMethod::Github | AuthMethod::Google | AuthMethod::Discord | AuthMethod::Oidc
            )
        })
    }

    pub fn has_credential_method(&self) -> bool {
        self.has_auth(AuthMethod::Webauthn)
            || self.has_auth(AuthMethod::Totp)
            || self.has_auth(AuthMethod::RecoveryCodes)
    }

    pub fn has_sql_credential_method(&self) -> bool {
        self.has_auth(AuthMethod::Webauthn) || self.has_auth(AuthMethod::Totp)
    }

    /// Whether the generated engine needs a session store (explicitly requested
    /// via `--mode`, or implied by capabilities such as OP whose adapter routes
    /// require `AkEngine`).
    pub fn effective_has_sessions(&self) -> bool {
        self.mode.has_sessions() || self.has_cap(Capability::Op)
    }

    /// Whether the generated engine needs a token manager (explicitly requested
    /// via `--mode`, or implied by capabilities such as OP whose adapter routes
    /// require `AkEngine`).
    pub fn effective_has_tokens(&self) -> bool {
        self.mode.has_tokens() || self.has_cap(Capability::Op)
    }

    /// Whether the generated config requires an HMAC `AUTHKESTRA_TOKEN_SECRET`.
    /// OP scaffolds sign tokens asymmetrically with RS256 instead so `/jwks.json`
    /// publishes a matching public key.
    pub fn needs_hmac_token_secret(&self) -> bool {
        self.effective_has_tokens() && !self.has_cap(Capability::Op)
    }

    pub fn cargo_features(&self) -> Vec<&'static str> {
        let mut features = Vec::new();
        let mut seen = BTreeSet::new();
        let mut push = |feat: &'static str| {
            if seen.insert(feat) {
                features.push(feat);
            }
        };

        match self.framework {
            Framework::Axum => push("axum"),
            Framework::Actix => {
                push("actix");
                push("macros");
            }
            Framework::None => push("engine"),
        }

        push(self.store.cargo_feature());

        // MCP router uses an ephemeral KvStore for pending step-up challenges and
        // execution tokens. Add `memory` alongside non-Memory stores when MCP is
        // enabled so `build_mcp_router()` works out of the box.
        if self.has_cap(Capability::Mcp) && self.store != StoreBackend::Memory {
            push("memory");
        }

        // `PolicyGuard` and `AuthPolicyGuard` live under `authkestra::resource`
        // and the adapter `policy` feature, so enable `resource` whenever Policy
        // is selected.
        if self.has_cap(Capability::Policy) {
            push("resource");
        }

        // Recovery codes and OP with Memory store also benefit from explicit `memory`,
        // already handled when store == Memory.
        for method in &self.auth_methods {
            push(method.cargo_feature());
        }

        for cap in &self.capabilities {
            push(cap.cargo_feature());
        }

        features
    }

    pub fn cargo_add_command(&self) -> String {
        let mut cmd = format!(
            "cargo add authkestra --features {}",
            self.cargo_features().join(",")
        );
        if let Some(driver) = self.store.sqlx_driver() {
            tracing::debug!(driver, "Adding SQL scaffold dependency hints");
            cmd.push_str(&format!(
                "\ncargo add sqlx@0.8 --features runtime-tokio,{driver},time,json"
            ));
            if self.effective_has_sessions() {
                tracing::debug!(driver, "Adding SQL session dependency hints");
                cmd.push_str("\ncargo add async-trait@0.1\ncargo add time@0.3");
            }
            if self.has_cap(Capability::Op) {
                cmd.push_str(&format!(
                    "\ncargo add authkestra-store-sqlx --features {driver}"
                ));
            }
        }
        if self.has_cap(Capability::Ssf) {
            cmd.push_str("\ncargo add jsonwebtoken --features rust_crypto");
        }
        cmd
    }

    fn cli_flags(&self) -> String {
        let mut parts = vec![
            format!("--framework {}", self.framework),
            format!("--mode {}", self.mode),
            format!("--store {}", self.store),
        ];

        if self.auth_methods.is_empty() {
            parts.push("--no-auth".to_string());
        } else {
            let auth = self
                .auth_methods
                .iter()
                .map(|m| m.as_str())
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("--auth {auth}"));
        }

        if !self.capabilities.is_empty() {
            let caps = self
                .capabilities
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("--cap {caps}"));
        }

        parts.join(" ")
    }

    pub fn ak_init_command(&self) -> String {
        format!("ak init {}", self.cli_flags())
    }

    pub fn ak_new_command(&self, name: &str) -> String {
        format!("ak new {name} {}", self.cli_flags())
    }

    pub fn env_vars(&self) -> Vec<(&'static str, &'static str)> {
        let mut vars = Vec::new();

        if self.framework != Framework::None {
            vars.push(("HOST", "127.0.0.1"));
            vars.push(("PORT", "3000"));
        }

        if self.needs_hmac_token_secret() {
            vars.push((
                "AUTHKESTRA_TOKEN_SECRET",
                "replace-with-at-least-32-random-bytes",
            ));
        }

        if self.effective_has_sessions() {
            vars.push(("AUTHKESTRA_SECURE_COOKIES", "false"));
        }

        match self.store {
            StoreBackend::Redis => {
                vars.push(("REDIS_URL", "redis://127.0.0.1:6379"));
            }
            StoreBackend::Postgres => {
                vars.push((
                    "DATABASE_URL",
                    "postgres://postgres:postgres@localhost:5432/app",
                ));
                vars.push(("DB_MAX_CONNECTIONS", "5"));
                vars.push(("DB_ACQUIRE_TIMEOUT_SECS", "10"));
                vars.push(("AUTHKESTRA_AUTO_MIGRATE", "true"));
            }
            StoreBackend::Sqlite => {
                vars.push(("DATABASE_URL", "sqlite://./authkestra.db?mode=rwc"));
                vars.push(("DB_MAX_CONNECTIONS", "5"));
                vars.push(("DB_ACQUIRE_TIMEOUT_SECS", "10"));
                vars.push(("AUTHKESTRA_AUTO_MIGRATE", "true"));
            }
            StoreBackend::Mysql => {
                vars.push(("DATABASE_URL", "mysql://root:root@localhost:3306/app"));
                vars.push(("DB_MAX_CONNECTIONS", "5"));
                vars.push(("DB_ACQUIRE_TIMEOUT_SECS", "10"));
                vars.push(("AUTHKESTRA_AUTO_MIGRATE", "true"));
            }
            StoreBackend::Memory => {}
        }

        if self.has_auth(AuthMethod::Github) {
            vars.push(("AUTHKESTRA_GITHUB_CLIENT_ID", "your-github-client-id"));
            vars.push((
                "AUTHKESTRA_GITHUB_CLIENT_SECRET",
                "your-github-client-secret",
            ));
            vars.push((
                "AUTHKESTRA_GITHUB_REDIRECT_URI",
                "http://localhost:3000/auth/callback/github",
            ));
        }

        if self.has_auth(AuthMethod::Google) {
            vars.push(("AUTHKESTRA_GOOGLE_CLIENT_ID", "your-google-client-id"));
            vars.push((
                "AUTHKESTRA_GOOGLE_CLIENT_SECRET",
                "your-google-client-secret",
            ));
            vars.push((
                "AUTHKESTRA_GOOGLE_REDIRECT_URI",
                "http://localhost:3000/auth/callback/google",
            ));
        }

        if self.has_auth(AuthMethod::Discord) {
            vars.push(("AUTHKESTRA_DISCORD_CLIENT_ID", "your-discord-client-id"));
            vars.push((
                "AUTHKESTRA_DISCORD_CLIENT_SECRET",
                "your-discord-client-secret",
            ));
            vars.push((
                "AUTHKESTRA_DISCORD_REDIRECT_URI",
                "http://localhost:3000/auth/callback/discord",
            ));
        }

        if self.has_auth(AuthMethod::Oidc) {
            vars.push(("OIDC_ISSUER_URL", "https://accounts.example.com"));
            vars.push(("OIDC_CLIENT_ID", "your-oidc-client-id"));
            vars.push(("OIDC_CLIENT_SECRET", "your-oidc-client-secret"));
            vars.push((
                "OIDC_REDIRECT_URI",
                "http://localhost:3000/auth/callback/oidc",
            ));
        }

        if self.has_auth(AuthMethod::Webauthn) {
            vars.push(("WEBAUTHN_RP_ID", "localhost"));
            vars.push(("WEBAUTHN_ORIGIN", "http://localhost:3000"));
        }

        if self.has_cap(Capability::Op) {
            vars.push(("AUTHKESTRA_OP_ISSUER", "http://localhost:3000"));
            vars.push(("AUTHKESTRA_OP_SIGNING_KEY_PATH", "./op-signing-key.pem"));
            vars.push(("AUTHKESTRA_OP_SIGNING_KID", "op-key-1"));
        }

        if self.has_cap(Capability::Ssf) {
            vars.push(("SSF_ISSUER", "https://idp.example.com/"));
            vars.push(("SSF_AUDIENCE", "http://localhost:3000/ssf/events"));
            vars.push(("SSF_ALGORITHM", "HS256"));
            vars.push(("SSF_VERIFICATION_KEY", "replace-with-ssf-verification-key"));
        }

        vars
    }
}
