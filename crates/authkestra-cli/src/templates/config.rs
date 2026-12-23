use crate::config::{AuthMethod, Capability, Framework, ProjectConfig, StoreBackend};

/// Renders `src/auth/config.rs` containing `AppConfig::from_env()` and `ConfigError`.
pub fn render_config_rs(cfg: &ProjectConfig) -> String {
    let has_http = cfg.framework != Framework::None;
    let has_sessions = cfg.effective_has_sessions();
    let has_hmac_secret = cfg.needs_hmac_token_secret();
    let is_sql = cfg.store.is_sql();
    let is_sqlite = cfg.store == StoreBackend::Sqlite;
    let is_redis = cfg.store == StoreBackend::Redis;
    let has_github = cfg.has_auth(AuthMethod::Github);
    let has_google = cfg.has_auth(AuthMethod::Google);
    let has_discord = cfg.has_auth(AuthMethod::Discord);
    let has_oidc = cfg.has_auth(AuthMethod::Oidc);
    let has_webauthn = cfg.has_auth(AuthMethod::Webauthn);
    let has_op = cfg.has_cap(Capability::Op);
    let has_ssf = cfg.has_cap(Capability::Ssf);

    let needs_required_var = has_hmac_secret
        || (is_sql && !is_sqlite)
        || has_github
        || has_google
        || has_discord
        || has_oidc
        || has_ssf;
    let needs_optional_var = has_http
        || is_redis
        || is_sqlite
        || has_github
        || has_google
        || has_discord
        || has_oidc
        || has_webauthn
        || has_op
        || has_ssf;
    let needs_parse_var = has_http || is_sql;
    let needs_parse_bool_var = has_sessions || is_sql;

    let mut out = String::new();
    out.push_str("//! Typed startup configuration loaded from environment variables.\n\n");
    out.push_str("use std::fmt;\n\n");

    out.push_str(
        "#[derive(Debug)]\n\
         pub struct ConfigError {\n\
         \x20   pub errors: Vec<String>,\n\
         }\n\n\
         impl fmt::Display for ConfigError {\n\
         \x20   fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n\
         \x20       writeln!(f, \"invalid configuration:\")?;\n\
         \x20       for err in &self.errors {\n\
         \x20           writeln!(f, \"  - {err}\")?;\n\
         \x20       }\n\
         \x20       Ok(())\n\
         \x20   }\n\
         }\n\n\
         impl std::error::Error for ConfigError {}\n\n",
    );

    out.push_str("#[derive(Clone, Debug)]\npub struct AppConfig {\n");
    if has_http {
        out.push_str("    pub host: String,\n");
        out.push_str("    pub port: u16,\n");
    }
    if has_sessions {
        out.push_str("    pub secure_cookies: bool,\n");
    }
    if has_hmac_secret {
        out.push_str("    pub token_secret: String,\n");
    }
    if is_redis {
        out.push_str("    pub redis_url: String,\n");
    }
    if is_sql {
        out.push_str("    pub database_url: String,\n");
        out.push_str("    pub db_max_connections: u32,\n");
        out.push_str("    pub db_acquire_timeout_secs: u64,\n");
        out.push_str("    pub auto_migrate: bool,\n");
    }
    if has_github {
        out.push_str("    pub github_client_id: String,\n");
        out.push_str("    pub github_client_secret: String,\n");
        out.push_str("    pub github_redirect_uri: String,\n");
    }
    if has_google {
        out.push_str("    pub google_client_id: String,\n");
        out.push_str("    pub google_client_secret: String,\n");
        out.push_str("    pub google_redirect_uri: String,\n");
    }
    if has_discord {
        out.push_str("    pub discord_client_id: String,\n");
        out.push_str("    pub discord_client_secret: String,\n");
        out.push_str("    pub discord_redirect_uri: String,\n");
    }
    if has_oidc {
        out.push_str("    pub oidc_issuer_url: String,\n");
        out.push_str("    pub oidc_client_id: String,\n");
        out.push_str("    pub oidc_client_secret: String,\n");
        out.push_str("    pub oidc_redirect_uri: String,\n");
    }
    if has_webauthn {
        out.push_str("    pub webauthn_rp_id: String,\n");
        out.push_str("    pub webauthn_origin: url::Url,\n");
    }
    if has_op {
        out.push_str("    pub op_issuer: String,\n");
        out.push_str("    pub op_signing_key_pem: Vec<u8>,\n");
        out.push_str("    pub op_signing_kid: String,\n");
    }
    if has_ssf {
        out.push_str("    pub ssf_issuer: String,\n");
        out.push_str("    pub ssf_audience: String,\n");
        out.push_str("    pub ssf_algorithm: String,\n");
        out.push_str("    pub ssf_verification_key: String,\n");
    }
    out.push_str("}\n\n");

    let has_any_env = has_http
        || has_sessions
        || has_hmac_secret
        || is_redis
        || is_sql
        || has_github
        || has_google
        || has_discord
        || has_oidc
        || has_webauthn
        || has_op
        || has_ssf;

    out.push_str("impl AppConfig {\n");
    out.push_str(
        "    /// Loads and validates runtime configuration from environment variables,\n\
         \x20   /// returning all missing or invalid entries in [`ConfigError`].\n\
         \x20   pub fn from_env() -> Result<Self, ConfigError> {\n",
    );
    if has_any_env {
        out.push_str("        let mut errors = Vec::new();\n\n");
    } else {
        out.push_str("        let errors: Vec<String> = Vec::new();\n\n");
    }

    if has_http {
        out.push_str("        let host = optional_var(\"HOST\", \"127.0.0.1\");\n");
        out.push_str("        let port = parse_var::<u16>(\"PORT\", 3000, &mut errors);\n");
    }
    if has_sessions {
        out.push_str(
            "        let secure_cookies = parse_bool_var(\"AUTHKESTRA_SECURE_COOKIES\", true, &mut errors);\n",
        );
    }
    if has_hmac_secret {
        out.push_str(
            "        let token_secret = required_var(\"AUTHKESTRA_TOKEN_SECRET\", &mut errors);\n\
             \x20       if !token_secret.is_empty()\n\
             \x20           && (token_secret == \"replace-with-at-least-32-random-bytes\"\n\
             \x20               || token_secret.len() < 32)\n\
             \x20       {\n\
             \x20           errors.push(\n\
             \x20               \"AUTHKESTRA_TOKEN_SECRET must be replaced with a real secret (>= 32 bytes)\".to_string(),\n\
             \x20           );\n\
             \x20       }\n",
        );
    }
    if is_redis {
        out.push_str(
            "        let redis_url = optional_var(\"REDIS_URL\", \"redis://127.0.0.1:6379\");\n",
        );
    }
    if is_sql {
        if is_sqlite {
            out.push_str(
                "        let database_url = optional_var(\"DATABASE_URL\", \"sqlite://./authkestra.db?mode=rwc\");\n",
            );
        } else {
            out.push_str(
                "        let database_url = required_var(\"DATABASE_URL\", &mut errors);\n",
            );
        }
        out.push_str(
            "        let db_max_connections = parse_var::<u32>(\"DB_MAX_CONNECTIONS\", 5, &mut errors);\n\
             \x20       if db_max_connections == 0 {\n\
             \x20           errors.push(\"DB_MAX_CONNECTIONS must be at least 1\".to_string());\n\
             \x20       }\n\
             \x20       let db_acquire_timeout_secs = parse_var::<u64>(\"DB_ACQUIRE_TIMEOUT_SECS\", 10, &mut errors);\n\
             \x20       if db_acquire_timeout_secs == 0 {\n\
             \x20           errors.push(\"DB_ACQUIRE_TIMEOUT_SECS must be at least 1\".to_string());\n\
             \x20       }\n\
             \x20       let auto_migrate = parse_bool_var(\"AUTHKESTRA_AUTO_MIGRATE\", true, &mut errors);\n",
        );
    }
    if has_github {
        out.push_str(
            "        let github_client_id = required_var(\"AUTHKESTRA_GITHUB_CLIENT_ID\", &mut errors);\n\
             \x20       let github_client_secret = required_var(\"AUTHKESTRA_GITHUB_CLIENT_SECRET\", &mut errors);\n\
             \x20       let github_redirect_uri = optional_var(\"AUTHKESTRA_GITHUB_REDIRECT_URI\", \"http://localhost:3000/auth/callback/github\");\n",
        );
    }
    if has_google {
        out.push_str(
            "        let google_client_id = required_var(\"AUTHKESTRA_GOOGLE_CLIENT_ID\", &mut errors);\n\
             \x20       let google_client_secret = required_var(\"AUTHKESTRA_GOOGLE_CLIENT_SECRET\", &mut errors);\n\
             \x20       let google_redirect_uri = optional_var(\"AUTHKESTRA_GOOGLE_REDIRECT_URI\", \"http://localhost:3000/auth/callback/google\");\n",
        );
    }
    if has_discord {
        out.push_str(
            "        let discord_client_id = required_var(\"AUTHKESTRA_DISCORD_CLIENT_ID\", &mut errors);\n\
             \x20       let discord_client_secret = required_var(\"AUTHKESTRA_DISCORD_CLIENT_SECRET\", &mut errors);\n\
             \x20       let discord_redirect_uri = optional_var(\"AUTHKESTRA_DISCORD_REDIRECT_URI\", \"http://localhost:3000/auth/callback/discord\");\n",
        );
    }
    if has_oidc {
        out.push_str(
            "        let oidc_issuer_url = required_var(\"OIDC_ISSUER_URL\", &mut errors);\n\
             \x20       let oidc_client_id = required_var(\"OIDC_CLIENT_ID\", &mut errors);\n\
             \x20       let oidc_client_secret = required_var(\"OIDC_CLIENT_SECRET\", &mut errors);\n\
             \x20       let oidc_redirect_uri = optional_var(\"OIDC_REDIRECT_URI\", \"http://localhost:3000/auth/callback/oidc\");\n",
        );
    }
    if has_webauthn {
        out.push_str(
            "        let webauthn_rp_id = optional_var(\"WEBAUTHN_RP_ID\", \"localhost\");\n\
             \x20       let webauthn_origin_raw = optional_var(\"WEBAUTHN_ORIGIN\", \"http://localhost:3000\");\n\
             \x20       let webauthn_origin = match url::Url::parse(&webauthn_origin_raw) {\n\
             \x20           Ok(origin) => Some(origin),\n\
             \x20           Err(err) => {\n\
             \x20               errors.push(format!(\"WEBAUTHN_ORIGIN is not a valid URL: {err}\"));\n\
             \x20               None\n\
             \x20           }\n\
             \x20       };\n",
        );
    }
    if has_op {
        out.push_str(
            "        let op_issuer = optional_var(\"AUTHKESTRA_OP_ISSUER\", \"http://localhost:3000\");\n\
             \x20       let op_signing_kid = optional_var(\"AUTHKESTRA_OP_SIGNING_KID\", \"op-key-1\");\n\
             \x20       let (op_signing_key_source, op_signing_key_pem) = match (\n\
             \x20           std::env::var(\"AUTHKESTRA_OP_SIGNING_KEY_PEM\").ok().filter(|v| !v.trim().is_empty()),\n\
             \x20           std::env::var(\"AUTHKESTRA_OP_SIGNING_KEY_PATH\").ok().filter(|v| !v.trim().is_empty()),\n\
             \x20       ) {\n\
             \x20           (Some(inline_pem), _) => {\n\
             \x20               tracing::debug!(\"loading OP signing key from AUTHKESTRA_OP_SIGNING_KEY_PEM\");\n\
             \x20               (\"AUTHKESTRA_OP_SIGNING_KEY_PEM\", inline_pem.replace(\"\\\\n\", \"\\n\").into_bytes())\n\
             \x20           }\n\
             \x20           (None, Some(path)) => match std::fs::read(&path) {\n\
             \x20               Ok(bytes) if !bytes.is_empty() => {\n\
             \x20                   tracing::debug!(path = %path, \"loaded OP signing key from AUTHKESTRA_OP_SIGNING_KEY_PATH\");\n\
             \x20                   (\"AUTHKESTRA_OP_SIGNING_KEY_PATH\", bytes)\n\
             \x20               }\n\
             \x20               Ok(_) => {\n\
             \x20                   tracing::warn!(path = %path, \"OP signing key file is empty\");\n\
             \x20                   errors.push(format!(\"AUTHKESTRA_OP_SIGNING_KEY_PATH '{path}' is empty\"));\n\
             \x20                   (\"AUTHKESTRA_OP_SIGNING_KEY_PATH\", Vec::new())\n\
             \x20               }\n\
             \x20               Err(err) => {\n\
             \x20                   tracing::warn!(path = %path, error = %err, \"failed to read OP signing key file\");\n\
             \x20                   errors.push(format!(\"failed to read AUTHKESTRA_OP_SIGNING_KEY_PATH '{path}': {err}\"));\n\
             \x20                   (\"AUTHKESTRA_OP_SIGNING_KEY_PATH\", Vec::new())\n\
             \x20               }\n\
             \x20           },\n\
             \x20           (None, None) => {\n\
             \x20               tracing::warn!(\"missing OP signing key configuration\");\n\
             \x20               errors.push(\"either AUTHKESTRA_OP_SIGNING_KEY_PEM or AUTHKESTRA_OP_SIGNING_KEY_PATH is required for RS256 OP signing\".to_string());\n\
             \x20               (\"AUTHKESTRA_OP_SIGNING_KEY_PEM\", Vec::new())\n\
             \x20           }\n\
             \x20       };\n\
             \x20       if !op_signing_key_pem.is_empty() {\n\
             \x20           if let Err(err) = authkestra::core::TokenManager::new_asymmetric(\n\
             \x20               &op_signing_key_pem,\n\
             \x20               Some(op_issuer.clone()),\n\
             \x20               Some(op_signing_kid.clone()),\n\
             \x20           ) {\n\
             \x20               tracing::warn!(\n\
             \x20                   source = op_signing_key_source,\n\
             \x20                   error = %err,\n\
             \x20                   \"invalid OP signing key PEM\"\n\
             \x20               );\n\
             \x20               errors.push(format!(\n\
             \x20                   \"{op_signing_key_source} is not a valid RS256 private key PEM: {err}\"\n\
             \x20               ));\n\
             \x20           }\n\
             \x20       }\n",
        );
    }
    if has_ssf {
        out.push_str(
            "        let ssf_issuer = required_var(\"SSF_ISSUER\", &mut errors);\n\
             \x20       let ssf_audience = optional_var(\"SSF_AUDIENCE\", \"http://localhost:3000/ssf/events\");\n\
             \x20       let ssf_algorithm = optional_var(\"SSF_ALGORITHM\", \"HS256\");\n\
             \x20       if !matches!(ssf_algorithm.as_str(), \"HS256\" | \"RS256\" | \"ES256\" | \"EdDSA\") {\n\
             \x20           errors.push(format!(\"SSF_ALGORITHM must be one of HS256, RS256, ES256, EdDSA (got '{ssf_algorithm}')\"));\n\
             \x20       }\n\
             \x20       let ssf_verification_key = required_var(\"SSF_VERIFICATION_KEY\", &mut errors);\n\
             \x20       if ssf_verification_key == \"replace-with-ssf-verification-key\" {\n\
             \x20           errors.push(\"SSF_VERIFICATION_KEY must be replaced with a real verification key\".to_string());\n\
             \x20       }\n",
        );
    }

    out.push_str(
        "\n        if !errors.is_empty() {\n\
         \x20           return Err(ConfigError { errors });\n\
         \x20       }\n\n",
    );

    out.push_str("        Ok(Self {\n");
    if has_http {
        out.push_str("            host,\n");
        out.push_str("            port,\n");
    }
    if has_sessions {
        out.push_str("            secure_cookies,\n");
    }
    if has_hmac_secret {
        out.push_str("            token_secret,\n");
    }
    if is_redis {
        out.push_str("            redis_url,\n");
    }
    if is_sql {
        out.push_str("            database_url,\n");
        out.push_str("            db_max_connections,\n");
        out.push_str("            db_acquire_timeout_secs,\n");
        out.push_str("            auto_migrate,\n");
    }
    if has_github {
        out.push_str("            github_client_id,\n");
        out.push_str("            github_client_secret,\n");
        out.push_str("            github_redirect_uri,\n");
    }
    if has_google {
        out.push_str("            google_client_id,\n");
        out.push_str("            google_client_secret,\n");
        out.push_str("            google_redirect_uri,\n");
    }
    if has_discord {
        out.push_str("            discord_client_id,\n");
        out.push_str("            discord_client_secret,\n");
        out.push_str("            discord_redirect_uri,\n");
    }
    if has_oidc {
        out.push_str("            oidc_issuer_url,\n");
        out.push_str("            oidc_client_id,\n");
        out.push_str("            oidc_client_secret,\n");
        out.push_str("            oidc_redirect_uri,\n");
    }
    if has_webauthn {
        out.push_str("            webauthn_rp_id,\n");
        out.push_str(
            "            webauthn_origin: webauthn_origin.ok_or_else(|| ConfigError {\n\
             \x20               errors: vec![\"WEBAUTHN_ORIGIN is not a valid URL\".to_string()],\n\
             \x20           })?,\n",
        );
    }
    if has_op {
        out.push_str("            op_issuer,\n");
        out.push_str("            op_signing_key_pem,\n");
        out.push_str("            op_signing_kid,\n");
    }
    if has_ssf {
        out.push_str("            ssf_issuer,\n");
        out.push_str("            ssf_audience,\n");
        out.push_str("            ssf_algorithm,\n");
        out.push_str("            ssf_verification_key,\n");
    }
    out.push_str("        })\n    }\n}\n");

    if needs_required_var {
        out.push_str(
            "\nfn required_var(name: &str, errors: &mut Vec<String>) -> String {\n\
             \x20   match std::env::var(name) {\n\
             \x20       Ok(val) if !val.trim().is_empty() => val,\n\
             \x20       Ok(_) => {\n\
             \x20           errors.push(format!(\"{name} must not be empty\"));\n\
             \x20           String::new()\n\
             \x20       }\n\
             \x20       Err(_) => {\n\
             \x20           errors.push(format!(\"{name} is required\"));\n\
             \x20           String::new()\n\
             \x20       }\n\
             \x20   }\n\
             }\n",
        );
    }

    if needs_optional_var {
        out.push_str(
            "\nfn optional_var(name: &str, default: &str) -> String {\n\
             \x20   std::env::var(name)\n\
             \x20       .ok()\n\
             \x20       .filter(|v| !v.trim().is_empty())\n\
             \x20       .unwrap_or_else(|| default.to_string())\n\
             }\n",
        );
    }

    if needs_parse_var {
        out.push_str(
            "\nfn parse_var<T>(name: &str, default: T, errors: &mut Vec<String>) -> T\n\
             where\n\
             \x20   T: std::str::FromStr,\n\
             \x20   T::Err: fmt::Display,\n\
             {\n\
             \x20   match std::env::var(name) {\n\
             \x20       Ok(val) if !val.trim().is_empty() => match val.parse::<T>() {\n\
             \x20           Ok(parsed) => parsed,\n\
             \x20           Err(err) => {\n\
             \x20               errors.push(format!(\"{name} has invalid value '{val}': {err}\"));\n\
             \x20               default\n\
             \x20           }\n\
             \x20       },\n\
             \x20       _ => default,\n\
             \x20   }\n\
             }\n",
        );
    }

    if needs_parse_bool_var {
        out.push_str(
            "\nfn parse_bool_var(name: &str, default: bool, errors: &mut Vec<String>) -> bool {\n\
             \x20   match std::env::var(name) {\n\
             \x20       Ok(val) if !val.trim().is_empty() => match val.to_ascii_lowercase().as_str() {\n\
             \x20           \"true\" | \"1\" | \"yes\" => true,\n\
             \x20           \"false\" | \"0\" | \"no\" => false,\n\
             \x20           _ => {\n\
             \x20               errors.push(format!(\"{name} must be a boolean (true/false), got '{val}'\"));\n\
             \x20               default\n\
             \x20           }\n\
             \x20       },\n\
             \x20       _ => default,\n\
             \x20   }\n\
             }\n",
        );
    }

    out
}
