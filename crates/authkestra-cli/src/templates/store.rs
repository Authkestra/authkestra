use super::{needs_sql_migrations, needs_sql_session_store};
use crate::config::{Capability, ProjectConfig, StoreBackend};

/// Renders `src/auth/store.rs` containing storage backends, shared SQL pool setup, and migrations.
pub fn render_store_rs(cfg: &ProjectConfig) -> String {
    let has_sessions = cfg.effective_has_sessions();
    let has_creds = cfg.has_sql_credential_method();
    let has_op = cfg.has_cap(Capability::Op);
    let is_sql = cfg.store.is_sql();

    let mut out = String::new();
    out.push_str("//! Storage backend initialization and optional SQL migrations.\n\n");

    let needs_arc = has_sessions || has_op;
    if needs_arc {
        out.push_str("use std::sync::Arc;\n");
    }
    if is_sql {
        out.push_str("use std::time::Duration;\n");
    }
    out.push_str("use super::config::AppConfig;\n");
    if has_sessions {
        out.push_str("use authkestra::core::SessionStore;\n");
    }

    match cfg.store {
        StoreBackend::Memory => {
            if has_sessions || has_op {
                out.push_str("use authkestra::store::memory::MemoryStore;\n");
            }
            if has_creds {
                out.push_str("use authkestra::store::MemoryCredentialStore;\n");
            }
        }
        StoreBackend::Redis => {
            if has_sessions || has_op {
                out.push_str("use authkestra::store::redis::RedisStore;\n");
            }
            if has_creds {
                out.push_str("use authkestra::core::auth::CredentialStore;\n");
            }
        }
        StoreBackend::Postgres | StoreBackend::Sqlite | StoreBackend::Mysql => {
            if has_creds {
                out.push_str("use authkestra::store::sql::SqlxCredentialStore;\n");
            }
        }
    }

    if has_op && !is_sql {
        out.push_str("use authkestra::op::store::CompositeOpStore;\n");
    }

    out.push('\n');

    if is_sql {
        let (pool_ty, pool_opts, db_marker) = sql_types(cfg.store);
        out.push_str(&format!("pub type DbPool = {pool_ty};\n\n"));

        if cfg.store == StoreBackend::Sqlite {
            out.push_str(
                "/// Returns `true` if `url` targets an ephemeral in-memory SQLite database\n\
                 /// (`:memory:` or a URI query parameter `mode=memory`).\n\
                 pub fn is_sqlite_in_memory(url: &str) -> bool {\n\
                 \x20   url.contains(\":memory:\")\n\
                 \x20       || url\n\
                 \x20           .split_once('?')\n\
                 \x20           .map(|(_, q)| q.split('&').any(|pair| pair.eq_ignore_ascii_case(\"mode=memory\")))\n\
                 \x20           .unwrap_or(false)\n\
                 }\n\n\
                 /// Opens a single shared SQL connection pool configured from environment variables.\n\
                 pub async fn connect_pool(cfg: &AppConfig) -> Result<DbPool, Box<dyn std::error::Error>> {\n\
                 \x20   let is_memory = is_sqlite_in_memory(&cfg.database_url);\n\
                 \x20   let mut max_connections = cfg.db_max_connections;\n\
                 \x20   if is_memory && max_connections > 1 {\n\
                 \x20       tracing::warn!(\n\
                 \x20           \"SQLite :memory: requires a single pooled connection; clamping max_connections to 1\"\n\
                 \x20       );\n\
                 \x20       max_connections = 1;\n\
                 \x20   }\n\
                 \x20   let mut opts = sqlx::sqlite::SqlitePoolOptions::new()\n\
                 \x20       .max_connections(max_connections)\n\
                 \x20       .acquire_timeout(Duration::from_secs(cfg.db_acquire_timeout_secs));\n\
                 \x20   if is_memory {\n\
                 \x20       // Keep the single in-memory connection alive for the process lifetime so\n\
                 \x20       // sqlx does not discard the database on idle timeout, max lifetime, or acquire cancellation.\n\
                 \x20       opts = opts\n\
                 \x20           .min_connections(1)\n\
                 \x20           .idle_timeout(None)\n\
                 \x20           .max_lifetime(None)\n\
                 \x20           .test_before_acquire(false);\n\
                 \x20   }\n\
                 \x20   let pool = opts.connect(&cfg.database_url).await?;\n\
                 \x20   tracing::info!(\n\
                 \x20       max_connections,\n\
                 \x20       acquire_timeout_secs = cfg.db_acquire_timeout_secs,\n\
                 \x20       \"connected SQL connection pool\"\n\
                 \x20   );\n\
                 \x20   Ok(pool)\n\
                 }\n\n",
            );
        } else {
            out.push_str(&format!(
                "/// Opens a single shared SQL connection pool configured from environment variables.\n\
                 pub async fn connect_pool(cfg: &AppConfig) -> Result<DbPool, Box<dyn std::error::Error>> {{\n\
                 \x20   let max_connections = cfg.db_max_connections;\n\
                 \x20   let pool = {pool_opts}::new()\n\
                 \x20       .max_connections(max_connections)\n\
                 \x20       .acquire_timeout(Duration::from_secs(cfg.db_acquire_timeout_secs))\n\
                 \x20       .connect(&cfg.database_url)\n\
                 \x20       .await?;\n\
                 \x20   tracing::info!(\n\
                 \x20       max_connections,\n\
                 \x20       acquire_timeout_secs = cfg.db_acquire_timeout_secs,\n\
                 \x20       \"connected SQL connection pool\"\n\
                 \x20   );\n\
                 \x20   Ok(pool)\n\
                 }}\n\n"
            ));
        }

        // migrate_database
        out.push_str(
            "/// Runs schema migrations (requires DDL privileges).\n\
             /// Disable startup auto-migration with `AUTHKESTRA_AUTO_MIGRATE=false` and invoke\n\
             /// this via `--migrate` when the runtime database role is DML-only.\n\
             pub async fn migrate_database(pool: &DbPool) -> Result<(), Box<dyn std::error::Error>> {\n",
        );
        if needs_sql_migrations(cfg) {
            out.push_str("    tracing::info!(\"running database migrations\");\n");
            if needs_sql_session_store(cfg) {
                out.push_str("    SqlxSessionStore::new(pool.clone()).migrate().await?;\n");
            }
            if has_creds {
                out.push_str(&format!(
                    "    SqlxCredentialStore::<{db_marker}>::new(pool.clone()).migrate().await?;\n"
                ));
            }
            if has_op {
                out.push_str(&format!(
                    "    authkestra_store_sqlx::SqlxOpStore::<{db_marker}>::new(pool.clone()).migrate().await?;\n"
                ));
            }
        } else {
            out.push_str(
                "    let _ = pool;\n\
                 \x20   tracing::debug!(\"no Authkestra SQL tables require migration for this configuration\");\n",
            );
        }
        out.push_str("    Ok(())\n}\n\n");
    }

    if needs_sql_session_store(cfg) {
        out.push_str(&render_sql_session_store(cfg.store));
        out.push('\n');
    }

    if cfg.store == StoreBackend::Redis && has_creds {
        out.push_str(
            "/// Replace with your persistent CredentialStore implementation (e.g. Postgres/SQLite).\n\
             #[derive(Clone, Default)]\n\
             pub struct PlaceholderCredentialStore;\n\n\
             #[async_trait::async_trait]\n\
             impl CredentialStore for PlaceholderCredentialStore {\n\
             \x20   async fn get_credentials(&self, _user_id: &str, _cred_type: &str) -> Result<Vec<serde_json::Value>, authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
             \x20   async fn save_credential(&self, _user_id: &str, _cred_type: &str, _data: serde_json::Value) -> Result<(), authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
             \x20   async fn update_credential(&self, _credential_id: &str, _data: serde_json::Value) -> Result<(), authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
             \x20   async fn delete_credential(&self, _user_id: &str, _cred_type: &str, _credential_id: &str) -> Result<bool, authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
             \x20   async fn delete_credentials(&self, _user_id: &str, _cred_type: &str) -> Result<u64, authkestra::core::AuthError> { Err(authkestra::core::AuthError::Unsupported) }\n\
             }\n\n",
        );
    }

    // AuthStores struct
    out.push_str("pub struct AuthStores {\n");
    if is_sql {
        out.push_str("    #[allow(dead_code)]\n    pub pool: DbPool,\n");
    }
    if has_sessions {
        out.push_str("    pub session_store: Arc<dyn SessionStore>,\n");
    }
    if has_creds {
        let cred_ty = match cfg.store {
            StoreBackend::Memory => "MemoryCredentialStore".to_string(),
            StoreBackend::Redis => "PlaceholderCredentialStore".to_string(),
            StoreBackend::Postgres | StoreBackend::Sqlite | StoreBackend::Mysql => {
                let (_, _, db_marker) = sql_types(cfg.store);
                format!("SqlxCredentialStore<{db_marker}>")
            }
        };
        out.push_str(&format!("    pub cred_store: {cred_ty},\n"));
    }
    if has_op {
        out.push_str("    pub op_store: Arc<dyn authkestra::op::CloneableOpStore>,\n");
    }
    out.push_str("}\n\n");

    let cfg_param = if cfg.store == StoreBackend::Memory {
        "_cfg"
    } else {
        "cfg"
    };
    out.push_str(&format!(
        "pub async fn build_stores({cfg_param}: &AppConfig) -> Result<AuthStores, Box<dyn std::error::Error>> {{\n"
    ));

    match cfg.store {
        StoreBackend::Memory => {
            if has_sessions {
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(MemoryStore::default());\n",
                );
            }
            if has_creds {
                out.push_str("    let cred_store = MemoryCredentialStore::default();\n");
            }
            if has_op {
                out.push_str(
                    "    let op_store: Arc<dyn authkestra::op::CloneableOpStore> = Arc::new(\n\
                     \x20       CompositeOpStore::new(\n\
                     \x20           MemoryStore::new(),\n\
                     \x20           MemoryStore::new(),\n\
                     \x20           MemoryStore::new(),\n\
                     \x20           MemoryStore::new(),\n\
                     \x20       ),\n\
                     \x20   );\n",
                );
            }
        }
        StoreBackend::Redis => {
            if has_sessions {
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(RedisStore::new(&cfg.redis_url, \"authkestra\".into())?);\n",
                );
            } else if !has_op {
                out.push_str("    let _ = &cfg.redis_url;\n");
            }
            if has_creds {
                out.push_str("    let cred_store = PlaceholderCredentialStore;\n");
            }
            if has_op {
                out.push_str(
                    "    let op_store: Arc<dyn authkestra::op::CloneableOpStore> = Arc::new(\n\
                     \x20       CompositeOpStore::new(\n\
                     \x20           RedisStore::new(&cfg.redis_url, \"op_clients\".into())?,\n\
                     \x20           RedisStore::new(&cfg.redis_url, \"op_codes\".into())?,\n\
                     \x20           RedisStore::new(&cfg.redis_url, \"op_refresh\".into())?,\n\
                     \x20           RedisStore::new(&cfg.redis_url, \"op_device\".into())?,\n\
                     \x20       ),\n\
                     \x20   );\n",
                );
            }
        }
        StoreBackend::Postgres | StoreBackend::Sqlite | StoreBackend::Mysql => {
            let (_, _, db_marker) = sql_types(cfg.store);
            if cfg.store == StoreBackend::Sqlite && needs_sql_migrations(cfg) {
                out.push_str(
                    "    if !cfg.auto_migrate && is_sqlite_in_memory(&cfg.database_url) {\n\
                     \x20       tracing::error!(\"AUTHKESTRA_AUTO_MIGRATE=false cannot be used with an in-memory SQLite database\");\n\
                     \x20       return Err(\"AUTHKESTRA_AUTO_MIGRATE=false cannot be used with an ephemeral SQLite :memory: database; use a file-backed DATABASE_URL or enable auto-migrations\".into());\n\
                     \x20   }\n",
                );
            }
            out.push_str(
                "    let pool = connect_pool(cfg).await?;\n\
                 \x20   if cfg.auto_migrate {\n\
                 \x20       migrate_database(&pool).await?;\n\
                 \x20   } else {\n\
                 \x20       tracing::info!(\"AUTHKESTRA_AUTO_MIGRATE=false; skipping startup DDL migrations\");\n\
                 \x20   }\n",
            );
            if has_sessions {
                out.push_str(
                    "    let session_store: Arc<dyn SessionStore> = Arc::new(SqlxSessionStore::new(pool.clone()));\n",
                );
            }
            if has_creds {
                out.push_str(&format!(
                    "    let cred_store = SqlxCredentialStore::<{db_marker}>::new(pool.clone());\n"
                ));
            }
            if has_op {
                out.push_str(&format!(
                    "    let op_store: Arc<dyn authkestra::op::CloneableOpStore> = Arc::new(\n\
                     \x20       authkestra_store_sqlx::SqlxOpStore::<{db_marker}>::new(pool.clone()),\n\
                     \x20   );\n"
                ));
            }
        }
    }

    let mut fields = Vec::new();
    if is_sql {
        fields.push("pool");
    }
    if has_sessions {
        fields.push("session_store");
    }
    if has_creds {
        fields.push("cred_store");
    }
    if has_op {
        fields.push("op_store");
    }
    out.push_str(&format!(
        "    Ok(AuthStores {{ {} }})\n}}\n",
        fields.join(", ")
    ));
    out
}

fn sql_types(store: StoreBackend) -> (&'static str, &'static str, &'static str) {
    match store {
        StoreBackend::Postgres => (
            "sqlx::PgPool",
            "sqlx::postgres::PgPoolOptions",
            "sqlx::Postgres",
        ),
        StoreBackend::Sqlite => (
            "sqlx::SqlitePool",
            "sqlx::sqlite::SqlitePoolOptions",
            "sqlx::Sqlite",
        ),
        StoreBackend::Mysql => (
            "sqlx::MySqlPool",
            "sqlx::mysql::MySqlPoolOptions",
            "sqlx::MySql",
        ),
        StoreBackend::Memory | StoreBackend::Redis => unreachable!(),
    }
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
         \x20       if session.expires_at <= time::OffsetDateTime::now_utc() {{\n\
         \x20           let _ = sqlx::query(\"{del_expired_sql}\")\n\
         \x20               .bind(id)\n\
         \x20               .bind(time::OffsetDateTime::now_utc().unix_timestamp())\n\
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
         \x20           .bind(session.expires_at.unix_timestamp())\n\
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
