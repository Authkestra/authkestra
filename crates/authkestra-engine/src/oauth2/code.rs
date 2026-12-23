use crate::auth::state::Identity;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// An authorization code issued at `/authorize`, pending exchange at
/// `/token`.
///
/// Codes are single-use (`used`) and short-lived (`expires_at`) — see
/// RFC-003 §7. `AuthorizationCodeStore::consume_code` is responsible for
/// enforcing single-use atomically; this struct is deliberately a plain
/// data holder with no enforcement logic of its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuthorizationCode {
    /// The opaque code value handed to the client.
    pub code: String,
    /// The client this code was issued to.
    pub client_id: String,
    /// The exact redirect_uri presented at `/authorize`; `/token` must
    /// receive the same value. For a loopback IP redirect this is the URI
    /// *with* the ephemeral port the client actually bound, not the portless
    /// registered form it was matched against (RFC 8252 §7.3,
    /// authkestra#291), which is what keeps `/token`'s exact comparison
    /// (RFC 6749 §4.1.3) both correct and unchanged.
    pub redirect_uri: String,
    /// Space-delimited scopes granted.
    pub scope: String,
    /// PKCE code_challenge, if the client used PKCE.
    pub code_challenge: Option<String>,
    /// PKCE code_challenge_method (`plain` or `S256`).
    pub code_challenge_method: Option<String>,
    /// OIDC nonce, if provided in the authorization request.
    pub nonce: Option<String>,
    /// The authenticated identity this code represents.
    pub identity: Identity,
    /// When this code expires. Recommend issuing with a short lifetime
    /// (≤60s per RFC-003 §7).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Whether this code has already been exchanged. Storage
    /// implementations must treat consuming an already-used code as an
    /// error, not a silent no-op.
    pub used: bool,
}

impl AuthorizationCode {
    /// Creates a new authorization code.
    ///
    /// `#[non_exhaustive]` blocks struct-literal construction from outside
    /// this crate, but `AuthorizationCodeStore` implementations must be able
    /// to reconstruct a code from their own storage — this is the seam that
    /// makes that possible (authkestra#268). `used` is a required parameter
    /// rather than a default: this crate's own storage backends deliberately
    /// fail *closed* on it (treating a code as already-used if its stored
    /// value can't be read, e.g. `authkestra-store-sqlx`'s
    /// `row.try_get("used").unwrap_or(true)`), and a constructor that
    /// silently defaulted to `false` would make it easy for a downstream
    /// implementation to reconstruct an already-spent code as fresh by
    /// forgetting to set it. `code_challenge`, `code_challenge_method` and
    /// `nonce` start `None` and, since every field here is `pub`, can be set
    /// directly on the returned value.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        code: String,
        client_id: String,
        redirect_uri: String,
        scope: String,
        identity: Identity,
        expires_at: OffsetDateTime,
        used: bool,
    ) -> Self {
        Self {
            code,
            client_id,
            redirect_uri,
            scope,
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            identity,
            expires_at,
            used,
        }
    }

    /// Returns true if this code is expired as of `now`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_expiring_in(seconds: i64) -> AuthorizationCode {
        AuthorizationCode::new(
            "code1".into(),
            "client1".into(),
            "http://cb".into(),
            "openid".into(),
            Identity {
                provider_id: "local".into(),
                external_id: "user1".into(),
                email: Some("user1@example.com".to_string()),
                username: None,
                attributes: Default::default(),
            },
            OffsetDateTime::now_utc() + time::Duration::seconds(seconds),
            false,
        )
    }

    // Store/consume/single-use behavior is exercised generically by
    // authkestra-store-testsuite's run_authorization_code_store_tests
    // against every backend (including this exact MemoryStore blanket
    // impl) — `is_expired` is a plain method on the domain type itself and
    // has no other coverage.
    #[test]
    fn is_expired_reports_true_only_once_expires_at_has_passed() {
        let code = code_expiring_in(60);
        assert!(!code.is_expired(OffsetDateTime::now_utc()));
        assert!(code.is_expired(OffsetDateTime::now_utc() + time::Duration::seconds(120)));
    }
}
