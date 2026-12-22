//! SQL-backed [`ReplayStore`] implementation for `authkestra-devsig`.
//!
//! Stores short-lived `jti` replay markers in a single `authkestra_devsig_replay`
//! table across PostgreSQL, SQLite, and MySQL using Unix epoch milliseconds
//! (`BIGINT`) for `expires_at`.

#[cfg(any(feature = "postgres", feature = "sqlite", feature = "mysql"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(any(feature = "postgres", feature = "sqlite", feature = "mysql"))]
use async_trait::async_trait;
#[cfg(any(feature = "postgres", feature = "sqlite", feature = "mysql"))]
use authkestra_devsig::{ReplayError, ReplayStore};

/// SQL-backed [`ReplayStore`] for `authkestra-devsig`, powered by [`sqlx`].
///
/// Shares `jti` replay state across multiple verifier instances and across
/// process restarts using PostgreSQL, SQLite, or MySQL.
#[derive(Debug)]
#[non_exhaustive]
pub struct SqlxReplayStore<DB: sqlx::Database> {
    pool: sqlx::Pool<DB>,
}

// Manual `Clone` instead of `#[derive(Clone)]` so `DB: Clone` is not required;
// `sqlx::Pool<DB>` is a reference-counted pool handle.
impl<DB: sqlx::Database> Clone for SqlxReplayStore<DB> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
        }
    }
}

impl<DB: sqlx::Database> SqlxReplayStore<DB> {
    /// Creates a new `SqlxReplayStore` backed by the given `sqlx` pool.
    pub fn new(pool: sqlx::Pool<DB>) -> Self {
        Self { pool }
    }

    /// Returns a reference to the underlying `sqlx` connection pool.
    pub fn pool(&self) -> &sqlx::Pool<DB> {
        &self.pool
    }
}

#[cfg(any(feature = "postgres", feature = "sqlite", feature = "mysql"))]
fn now_epoch_millis() -> Result<i64, ReplayError> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| {
        tracing::error!(error = %e, "system clock is before UNIX_EPOCH");
        ReplayError::Unavailable(format!("system clock error: {e}"))
    })?;
    i64::try_from(elapsed.as_millis()).map_err(|e| {
        tracing::error!(error = %e, "system clock epoch millis overflow i64");
        ReplayError::Unavailable(format!("system clock overflow: {e}"))
    })
}

#[cfg(any(feature = "postgres", feature = "sqlite", feature = "mysql"))]
fn compute_expires_at_ms(now_ms: i64, ttl: Duration) -> i64 {
    if ttl.is_zero() {
        tracing::debug!(
            behavior = "zero_ttl",
            expires_at_ms = now_ms,
            "normalized zero replay TTL"
        );
        return now_ms;
    }
    let raw_ms = ttl.as_millis();
    let (ttl_ms, clamped) = match i64::try_from(raw_ms) {
        Ok(0) => (1, true),
        Ok(ms) => (ms, false),
        Err(_) => (i64::MAX, true),
    };
    let expires_at_ms = now_ms.saturating_add(ttl_ms);
    let saturated = expires_at_ms == i64::MAX && now_ms > i64::MAX - ttl_ms;
    let behavior = if clamped || saturated {
        "clamped"
    } else {
        "exact"
    };
    tracing::debug!(
        behavior,
        ttl_ms,
        expires_at_ms,
        clamped,
        saturated,
        "normalized replay TTL"
    );
    expires_at_ms
}

#[cfg(any(feature = "mysql", test))]
fn jti_digest(jti: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(jti.as_bytes());
    hasher.finalize().into()
}

#[cfg(feature = "postgres")]
impl SqlxReplayStore<sqlx::Postgres> {
    /// Creates the `authkestra_devsig_replay` table and `expires_at` index if
    /// they do not already exist.
    ///
    /// Deliberately avoids `sqlx::migrate!` so it never collides with a host
    /// application's `_sqlx_migrations` table on the same pool.
    pub async fn migrate(&self) -> Result<(), ReplayError> {
        use sqlx::Executor;
        tracing::debug!("running SqlxReplayStore migration for postgres");
        self.pool
            .execute(
                r#"
                CREATE TABLE IF NOT EXISTS authkestra_devsig_replay (
                    jti TEXT PRIMARY KEY,
                    expires_at BIGINT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_authkestra_devsig_replay_expires_at
                    ON authkestra_devsig_replay (expires_at);
                "#,
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SqlxReplayStore postgres migration failed");
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
        Ok(())
    }

    /// Deletes expired `jti` rows and returns the number of rows removed.
    pub async fn cleanup_expired(&self) -> Result<u64, ReplayError> {
        let now_ms = now_epoch_millis()?;
        let res = sqlx::query("DELETE FROM authkestra_devsig_replay WHERE expires_at <= $1")
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SqlxReplayStore postgres cleanup_expired failed");
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
        let deleted = res.rows_affected();
        tracing::debug!(
            deleted,
            "cleaned up expired devsig replay markers (postgres)"
        );
        Ok(deleted)
    }
}

#[cfg(feature = "postgres")]
#[async_trait]
impl ReplayStore for SqlxReplayStore<sqlx::Postgres> {
    async fn put_if_absent(&self, jti: &str, ttl: Duration) -> Result<bool, ReplayError> {
        let now_ms = now_epoch_millis()?;
        let expires_at_ms = compute_expires_at_ms(now_ms, ttl);
        let res = sqlx::query(
            "INSERT INTO authkestra_devsig_replay (jti, expires_at) VALUES ($1, $2) \
             ON CONFLICT (jti) DO UPDATE SET expires_at = $2 \
             WHERE authkestra_devsig_replay.expires_at <= $3",
        )
        .bind(jti)
        .bind(expires_at_ms)
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e,
                "SqlxReplayStore postgres put_if_absent failed; failing closed"
            );
            ReplayError::Unavailable(format!("db error: {e}"))
        })?;

        let claimed = res.rows_affected() > 0;
        if claimed {
            tracing::debug!(jti = %jti, "devsig replay marker claimed");
        } else {
            tracing::warn!(jti = %jti, "devsig replay detected; jti already claimed");
        }
        Ok(claimed)
    }
}

#[cfg(feature = "sqlite")]
impl SqlxReplayStore<sqlx::Sqlite> {
    /// Creates the `authkestra_devsig_replay` table and `expires_at` index if
    /// they do not already exist.
    ///
    /// Deliberately avoids `sqlx::migrate!` so it never collides with a host
    /// application's `_sqlx_migrations` table on the same pool.
    pub async fn migrate(&self) -> Result<(), ReplayError> {
        use sqlx::Executor;
        tracing::debug!("running SqlxReplayStore migration for sqlite");
        self.pool
            .execute(
                r#"
                CREATE TABLE IF NOT EXISTS authkestra_devsig_replay (
                    jti TEXT PRIMARY KEY,
                    expires_at BIGINT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_authkestra_devsig_replay_expires_at
                    ON authkestra_devsig_replay (expires_at);
                "#,
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SqlxReplayStore sqlite migration failed");
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
        Ok(())
    }

    /// Deletes expired `jti` rows and returns the number of rows removed.
    pub async fn cleanup_expired(&self) -> Result<u64, ReplayError> {
        let now_ms = now_epoch_millis()?;
        let res = sqlx::query("DELETE FROM authkestra_devsig_replay WHERE expires_at <= ?1")
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SqlxReplayStore sqlite cleanup_expired failed");
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
        let deleted = res.rows_affected();
        tracing::debug!(deleted, "cleaned up expired devsig replay markers (sqlite)");
        Ok(deleted)
    }
}

#[cfg(feature = "sqlite")]
#[async_trait]
impl ReplayStore for SqlxReplayStore<sqlx::Sqlite> {
    async fn put_if_absent(&self, jti: &str, ttl: Duration) -> Result<bool, ReplayError> {
        let now_ms = now_epoch_millis()?;
        let expires_at_ms = compute_expires_at_ms(now_ms, ttl);
        let res = sqlx::query(
            "INSERT INTO authkestra_devsig_replay (jti, expires_at) VALUES (?1, ?2) \
             ON CONFLICT (jti) DO UPDATE SET expires_at = ?2 \
             WHERE authkestra_devsig_replay.expires_at <= ?3",
        )
        .bind(jti)
        .bind(expires_at_ms)
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e,
                "SqlxReplayStore sqlite put_if_absent failed; failing closed"
            );
            ReplayError::Unavailable(format!("db error: {e}"))
        })?;

        let claimed = res.rows_affected() > 0;
        if claimed {
            tracing::debug!(jti = %jti, "devsig replay marker claimed");
        } else {
            tracing::warn!(jti = %jti, "devsig replay detected; jti already claimed");
        }
        Ok(claimed)
    }
}

#[cfg(feature = "mysql")]
fn mysql_error_number(e: &sqlx::Error) -> Option<u16> {
    e.as_database_error()
        .and_then(|db| db.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>())
        .map(|db| db.number())
}

#[cfg(feature = "mysql")]
impl SqlxReplayStore<sqlx::MySql> {
    /// Creates the `authkestra_devsig_replay` table and `expires_at` index if
    /// they do not already exist.
    ///
    /// Deliberately avoids `sqlx::migrate!` and guards `CREATE INDEX` via
    /// `information_schema.statistics` because MySQL does not support
    /// `CREATE INDEX IF NOT EXISTS`.
    pub async fn migrate(&self) -> Result<(), ReplayError> {
        use sqlx::Executor;
        tracing::debug!("running SqlxReplayStore migration for mysql");
        self.pool
            .execute(
                r#"
                CREATE TABLE IF NOT EXISTS authkestra_devsig_replay (
                    jti BINARY(32) PRIMARY KEY,
                    expires_at BIGINT NOT NULL
                );
                "#,
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SqlxReplayStore mysql table migration failed");
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;

        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.statistics \
             WHERE table_schema = DATABASE() \
               AND table_name = 'authkestra_devsig_replay' \
               AND index_name = 'idx_authkestra_devsig_replay_expires_at'",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "SqlxReplayStore mysql index check failed");
            ReplayError::Unavailable(format!("db error: {e}"))
        })?;

        if exists == 0 {
            tracing::info!("creating authkestra_devsig_replay expires_at index");
            if let Err(e) = sqlx::query(
                "CREATE INDEX idx_authkestra_devsig_replay_expires_at \
                 ON authkestra_devsig_replay (expires_at)",
            )
            .execute(&self.pool)
            .await
            {
                // ER_DUP_KEYNAME (1061): another replica won the index-creation race.
                if mysql_error_number(&e) != Some(1061) {
                    tracing::error!(error = %e, "SqlxReplayStore mysql index migration failed");
                    return Err(ReplayError::Unavailable(format!("db error: {e}")));
                }
                tracing::debug!(
                    "authkestra_devsig_replay index created concurrently by another process; treating as done"
                );
            }
        } else {
            tracing::debug!("authkestra_devsig_replay expires_at index already present");
        }

        Ok(())
    }

    /// Deletes expired `jti` rows and returns the number of rows removed.
    pub async fn cleanup_expired(&self) -> Result<u64, ReplayError> {
        let now_ms = now_epoch_millis()?;
        let res = sqlx::query("DELETE FROM authkestra_devsig_replay WHERE expires_at <= ?")
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SqlxReplayStore mysql cleanup_expired failed");
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
        let deleted = res.rows_affected();
        tracing::debug!(deleted, "cleaned up expired devsig replay markers (mysql)");
        Ok(deleted)
    }
}

#[cfg(feature = "mysql")]
#[async_trait]
impl ReplayStore for SqlxReplayStore<sqlx::MySql> {
    async fn put_if_absent(&self, jti: &str, ttl: Duration) -> Result<bool, ReplayError> {
        let now_ms = now_epoch_millis()?;
        let expires_at_ms = compute_expires_at_ms(now_ms, ttl);
        // Hash `jti` into a fixed 32-byte digest so MySQL `BINARY(32)` preserves
        // exact byte equality (case sensitivity) and supports arbitrary `jti` lengths.
        let jti_key = jti_digest(jti);

        match sqlx::query("INSERT INTO authkestra_devsig_replay (jti, expires_at) VALUES (?, ?)")
            .bind(&jti_key[..])
            .bind(expires_at_ms)
            .execute(&self.pool)
            .await
        {
            Ok(_) => {
                tracing::debug!(jti = %jti, "devsig replay marker claimed");
                return Ok(true);
            }
            // ER_DUP_ENTRY (1062): `jti` is already present; check whether it has expired.
            Err(e) if mysql_error_number(&e) == Some(1062) => {}
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "SqlxReplayStore mysql insert failed; failing closed"
                );
                return Err(ReplayError::Unavailable(format!("db error: {e}")));
            }
        }

        let reclaimed = if ttl.is_zero() {
            // For a zero TTL, `expires_at_ms == now_ms`, so an UPDATE within the
            // same millisecond could leave `expires_at` unchanged and report
            // `rows_affected() == 0` under MySQL. Deleting the expired row avoids
            // that ambiguity while keeping the zero-TTL entry non-blocking.
            let deleted = sqlx::query(
                "DELETE FROM authkestra_devsig_replay WHERE jti = ? AND expires_at <= ?",
            )
            .bind(&jti_key[..])
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(
                    error = %e,
                    "SqlxReplayStore mysql zero-ttl reclaim failed; failing closed"
                );
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
            deleted.rows_affected() > 0
        } else {
            let updated = sqlx::query(
                "UPDATE authkestra_devsig_replay SET expires_at = ? \
                 WHERE jti = ? AND expires_at <= ?",
            )
            .bind(expires_at_ms)
            .bind(&jti_key[..])
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                tracing::error!(
                    error = %e,
                    "SqlxReplayStore mysql reclaim failed; failing closed"
                );
                ReplayError::Unavailable(format!("db error: {e}"))
            })?;
            updated.rows_affected() > 0
        };

        if reclaimed {
            tracing::debug!(jti = %jti, "expired devsig replay marker reclaimed");
            return Ok(true);
        }

        // Another process (such as `cleanup_expired`) may have deleted the expired
        // row between our initial `INSERT` and the reclaim statement above. Retry
        // the atomic insert once; a live marker still triggers `ER_DUP_ENTRY`.
        match sqlx::query("INSERT INTO authkestra_devsig_replay (jti, expires_at) VALUES (?, ?)")
            .bind(&jti_key[..])
            .bind(expires_at_ms)
            .execute(&self.pool)
            .await
        {
            Ok(_) => {
                tracing::debug!(
                    jti = %jti,
                    "devsig replay marker claimed on retry after concurrent cleanup"
                );
                Ok(true)
            }
            Err(e) if mysql_error_number(&e) == Some(1062) => {
                tracing::warn!(jti = %jti, "devsig replay detected; jti already claimed");
                Ok(false)
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "SqlxReplayStore mysql retry insert failed; failing closed"
                );
                Err(ReplayError::Unavailable(format!("db error: {e}")))
            }
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::time::{Duration, UNIX_EPOCH};

    async fn setup_store() -> SqlxReplayStore<sqlx::Sqlite> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let store = SqlxReplayStore::new(pool);
        store.migrate().await.unwrap();
        store
    }

    #[tokio::test]
    async fn test_sqlite_replay_migrate_is_idempotent_and_exposes_pool() {
        let store = setup_store().await;
        store.migrate().await.unwrap();
        let cloned = store.clone();
        assert!(!cloned.pool().is_closed());
    }

    #[tokio::test]
    async fn test_sqlite_replay_fresh_insert_and_immediate_replay() {
        let store = setup_store().await;
        let ttl = Duration::from_secs(60);

        assert!(store.put_if_absent("jti-1", ttl).await.unwrap());
        assert!(!store.put_if_absent("jti-1", ttl).await.unwrap());
        assert!(store.put_if_absent("jti-2", ttl).await.unwrap());
    }

    #[tokio::test]
    async fn test_sqlite_replay_expired_jti_is_reclaimable() {
        let store = setup_store().await;

        assert!(store
            .put_if_absent("jti-short", Duration::from_millis(40))
            .await
            .unwrap());
        assert!(!store
            .put_if_absent("jti-short", Duration::from_secs(60))
            .await
            .unwrap());

        tokio::time::sleep(Duration::from_millis(75)).await;

        assert!(store
            .put_if_absent("jti-short", Duration::from_secs(60))
            .await
            .unwrap());
        assert!(!store
            .put_if_absent("jti-short", Duration::from_secs(60))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_sqlite_replay_zero_ttl_is_immediately_reclaimable() {
        let store = setup_store().await;
        assert!(store
            .put_if_absent("jti-zero", Duration::ZERO)
            .await
            .unwrap());
        assert!(store
            .put_if_absent("jti-zero", Duration::from_secs(60))
            .await
            .unwrap());
        assert!(!store
            .put_if_absent("jti-zero", Duration::from_secs(60))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_sqlite_replay_cleanup_expired() {
        let store = setup_store().await;

        assert!(store
            .put_if_absent("jti-exp-1", Duration::from_millis(30))
            .await
            .unwrap());
        assert!(store
            .put_if_absent("jti-exp-2", Duration::from_millis(30))
            .await
            .unwrap());
        assert!(store
            .put_if_absent("jti-fresh", Duration::from_secs(60))
            .await
            .unwrap());

        tokio::time::sleep(Duration::from_millis(60)).await;

        let deleted = store.cleanup_expired().await.unwrap();
        assert_eq!(deleted, 2);

        // Fresh entry remains protected against replay.
        assert!(!store
            .put_if_absent("jti-fresh", Duration::from_secs(60))
            .await
            .unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_sqlite_replay_claim_is_atomic_under_concurrency() {
        let store = setup_store().await;
        let ttl = Duration::from_secs(60);

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let store = store.clone();
            set.spawn(async move { store.put_if_absent("jti-race", ttl).await.unwrap() });
        }

        let mut winners = 0;
        while let Some(res) = set.join_next().await {
            if res.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);
    }

    #[tokio::test]
    async fn test_sqlite_replay_fails_closed_when_unmigrated_or_closed() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let unmigrated = SqlxReplayStore::new(pool);

        let err = unmigrated
            .put_if_absent("jti-missing-table", Duration::from_secs(60))
            .await
            .expect_err("missing table must fail closed");
        assert!(matches!(err, ReplayError::Unavailable(_)));

        let err = unmigrated
            .cleanup_expired()
            .await
            .expect_err("cleanup on missing table must fail closed");
        assert!(matches!(err, ReplayError::Unavailable(_)));

        let store = setup_store().await;
        store.pool().close().await;

        let err = store
            .put_if_absent("jti-closed", Duration::from_secs(60))
            .await
            .expect_err("closed pool must fail closed");
        assert!(matches!(err, ReplayError::Unavailable(_)));
    }

    #[tokio::test]
    async fn test_sqlite_replay_end_to_end_with_devsig_verify_at() {
        use authkestra_devsig::{
            verify_at, IssuerJwks, SignedRequest, VerifierConfig, VerifyError,
        };

        let store = setup_store().await;
        let jwks = IssuerJwks::new();
        let jwk = serde_json::from_value(serde_json::json!({
            "alg": "ES256",
            "crv": "P-256",
            "kid": "issuer-es256-2027",
            "kty": "EC",
            "x": "GTy14jjk6_JDDTRq3Txw_9ExJaB9tGNj7-UDtpOdPek",
            "y": "AtRsa7R9brK-ndVr-1Tb9TKs0-FBVKcRGFT-kTgAEdo"
        }))
        .unwrap();
        jwks.insert("https://issuer.example", "issuer-es256-2027", jwk)
            .await;

        let config = VerifierConfig::profile_v1(["https://issuer.example"], "https://api.example");

        // Conformance vector `accept-get` from authkestra-devsig.
        let attestation = "eyJhbGciOiJFUzI1NiIsImtpZCI6Imlzc3Vlci1lczI1Ni0yMDI3IiwidHlwIjoid2ViYW5rLWF0dGVzdCtqd3MifQ.eyJhdHQiOnsic3RhdHVzIjoiYWN0aXZlIn0sImNuZiI6eyJqa3QiOiJrRGZObk14Z2ZBSURVR1Q1Umc4cG9GUF9jbEU0bEVPS3pKS3JiYjFlbDlRIn0sImRpZCI6ImRldi04ODIxYmMwNCIsImV4cCI6MTc5ODg0NDQwMCwiaWF0IjoxNzk4NzU4MDAwLCJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoidXNlci03ZjNhOWMxMiJ9.OAnLUKsQktppMDZiQGMRE636yODtqE5jeZxsjMe2cwuFjbwmhj3zTimc5HFdsGTz8jGSyNWNVO4TIO_uKhjStw";
        let signature = "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImF2aDBON1gxX1NIS1VVTUJ1TVBOX3ZNblBxbzNpQjRuMF9HWng2Z2R4am8iLCJ5IjoiVlJ1Sy04MHMzd2g3bnlyY0NSb0pOclFXcFVoR0FLdG9OSzJvRWtZck4wMCJ9fQ.eyJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlIiwiZXhwIjoxNzk4NzYxNzEwLCJpYXQiOjE3OTg3NjE1OTAsImp0aSI6Imp0aS1hY2NlcHQtZ2V0IiwibXRoIjoiR0VUIiwicHRoIjoiL2FjY291bnRzIn0.zIwohhwg0dsG9KjXEkpbAlTixTlxamBgxKngOWaLwtkUZo-UKEsOapwi3UBhze5zKEAgFSRXh1m7NkKGdWE_Hw";

        let request = SignedRequest {
            signature: Some(signature),
            attestation: Some(attestation),
            method: "GET",
            path: "/accounts",
            query: None,
            body: None,
        };
        let now = UNIX_EPOCH + Duration::from_secs(1_798_761_600);

        let identity = verify_at(&request, &config, &jwks, &store, now)
            .await
            .expect("first presentation must succeed");
        assert_eq!(identity.subject, "user-7f3a9c12");
        assert_eq!(identity.device, "dev-8821bc04");

        let replay = verify_at(&request, &config, &jwks, &store, now)
            .await
            .expect_err("second presentation must be rejected as replay");
        assert_eq!(replay, VerifyError::ReplayDetected);

        // Failing closed on pool closure must also surface as ReplayDetected.
        store.pool().close().await;
        let unavailable = verify_at(&request, &config, &jwks, &store, now)
            .await
            .expect_err("unavailable replay store must fail closed");
        assert_eq!(unavailable, VerifyError::ReplayDetected);
    }

    #[test]
    fn test_jti_digest_is_fixed_length_and_case_sensitive() {
        let long_jti = "x".repeat(512);
        let d_long = jti_digest(&long_jti);
        assert_eq!(d_long.len(), 32);
        assert_ne!(jti_digest("ABC"), jti_digest("abc"));
        assert_eq!(jti_digest("same-jti"), jti_digest("same-jti"));
    }

    #[test]
    fn test_compute_expires_at_ms_normalizes_zero_sub_ms_and_overflow() {
        assert_eq!(compute_expires_at_ms(1_000, Duration::ZERO), 1_000);
        assert_eq!(
            compute_expires_at_ms(1_000, Duration::from_micros(500)),
            1_001
        );
        assert_eq!(
            compute_expires_at_ms(1_000, Duration::from_secs(u64::MAX)),
            i64::MAX
        );
    }
}

#[cfg(all(test, feature = "postgres"))]
mod postgres_tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use testcontainers::{runners::AsyncRunner, ContainerAsync, ImageExt};
    use testcontainers_modules::postgres::Postgres;

    async fn setup_store() -> (SqlxReplayStore<sqlx::Postgres>, ContainerAsync<Postgres>) {
        let container = Postgres::default()
            .with_env_var("POSTGRES_PASSWORD", "postgres")
            .with_env_var("POSTGRES_USER", "postgres")
            .with_env_var("POSTGRES_DB", "postgres")
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");

        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .unwrap();
        let store = SqlxReplayStore::new(pool);
        store.migrate().await.unwrap();
        (store, container)
    }

    #[tokio::test]
    async fn test_postgres_replay_store_lifecycle_concurrency_and_fail_closed() {
        let (store, _container) = setup_store().await;

        // Idempotent migration.
        store.migrate().await.unwrap();

        // Fresh insert and immediate replay rejection.
        let ttl = Duration::from_secs(60);
        assert!(store.put_if_absent("pg-jti-1", ttl).await.unwrap());
        assert!(!store.put_if_absent("pg-jti-1", ttl).await.unwrap());

        // Short TTL expiry and reclamation.
        assert!(store
            .put_if_absent("pg-jti-short", Duration::from_millis(40))
            .await
            .unwrap());
        assert!(!store.put_if_absent("pg-jti-short", ttl).await.unwrap());
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(store.put_if_absent("pg-jti-short", ttl).await.unwrap());

        // cleanup_expired removes only expired rows.
        assert!(store
            .put_if_absent("pg-jti-exp", Duration::from_millis(30))
            .await
            .unwrap());
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(store.cleanup_expired().await.unwrap(), 1);
        assert!(!store.put_if_absent("pg-jti-1", ttl).await.unwrap());

        // Concurrency: exactly one winner.
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let store = store.clone();
            set.spawn(async move { store.put_if_absent("pg-jti-race", ttl).await.unwrap() });
        }
        let mut winners = 0;
        while let Some(res) = set.join_next().await {
            if res.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);

        // Fail closed when pool is closed.
        store.pool().close().await;
        let err = store
            .put_if_absent("pg-jti-closed", ttl)
            .await
            .expect_err("closed pool must fail closed");
        assert!(matches!(err, ReplayError::Unavailable(_)));
    }
}

#[cfg(all(test, feature = "mysql"))]
mod mysql_tests {
    use super::*;
    use sqlx::mysql::MySqlPoolOptions;
    use testcontainers::{runners::AsyncRunner, ContainerAsync, ImageExt};
    use testcontainers_modules::mysql::Mysql;

    async fn setup_store() -> (SqlxReplayStore<sqlx::MySql>, ContainerAsync<Mysql>) {
        let container = Mysql::default()
            .with_env_var("MYSQL_ROOT_PASSWORD", "mysql")
            .with_env_var("MYSQL_DATABASE", "test")
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(3306).await.unwrap();
        let url = format!("mysql://root:mysql@127.0.0.1:{port}/test");

        let mut pool = None;
        for _ in 0..30 {
            if let Ok(p) = MySqlPoolOptions::new()
                .max_connections(8)
                .connect(&url)
                .await
            {
                pool = Some(p);
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let pool = pool.expect("failed to connect to mysql container");
        let store = SqlxReplayStore::new(pool);
        store.migrate().await.unwrap();
        (store, container)
    }

    #[tokio::test]
    async fn test_mysql_replay_store_lifecycle_concurrency_and_fail_closed() {
        let (store, _container) = setup_store().await;

        // Idempotent migration (index check via information_schema).
        store.migrate().await.unwrap();

        // Fresh insert and immediate replay rejection.
        let ttl = Duration::from_secs(60);
        assert!(store.put_if_absent("my-jti-1", ttl).await.unwrap());
        assert!(!store.put_if_absent("my-jti-1", ttl).await.unwrap());

        // Arbitrary length (>255 chars) and case sensitivity.
        let long_jti = "m".repeat(300);
        assert!(store.put_if_absent(&long_jti, ttl).await.unwrap());
        assert!(!store.put_if_absent(&long_jti, ttl).await.unwrap());
        assert!(store.put_if_absent("MyCaseJti", ttl).await.unwrap());
        assert!(store.put_if_absent("mycasejti", ttl).await.unwrap());

        // Short TTL expiry and reclamation.
        assert!(store
            .put_if_absent("my-jti-short", Duration::from_millis(40))
            .await
            .unwrap());
        assert!(!store.put_if_absent("my-jti-short", ttl).await.unwrap());
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(store.put_if_absent("my-jti-short", ttl).await.unwrap());

        // Zero TTL is immediately reclaimable even within the same millisecond.
        assert!(store
            .put_if_absent("my-jti-zero", Duration::ZERO)
            .await
            .unwrap());
        assert!(store
            .put_if_absent("my-jti-zero", Duration::ZERO)
            .await
            .unwrap());
        assert!(store.put_if_absent("my-jti-zero", ttl).await.unwrap());
        assert!(!store.put_if_absent("my-jti-zero", ttl).await.unwrap());

        // cleanup_expired removes only expired rows.
        assert!(store
            .put_if_absent("my-jti-exp", Duration::from_millis(30))
            .await
            .unwrap());
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(store.cleanup_expired().await.unwrap(), 1);
        assert!(!store.put_if_absent("my-jti-1", ttl).await.unwrap());

        // Concurrency: exactly one winner.
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let store = store.clone();
            set.spawn(async move { store.put_if_absent("my-jti-race", ttl).await.unwrap() });
        }
        let mut winners = 0;
        while let Some(res) = set.join_next().await {
            if res.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);

        // Fail closed when pool is closed.
        store.pool().close().await;
        let err = store
            .put_if_absent("my-jti-closed", ttl)
            .await
            .expect_err("closed pool must fail closed");
        assert!(matches!(err, ReplayError::Unavailable(_)));
    }
}
