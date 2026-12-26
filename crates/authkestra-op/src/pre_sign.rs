//! Pre-signing claim enrichment for the authorization-code grant.
//!
//! A deployment registers one [`PreSignClaimsProvider`] on the [`Op`](crate::Op).
//! After the authorization code has been fully validated (client, redirect URI,
//! PKCE, scopes) and before any token is signed, the provider is asked for
//! additional claims for the access token and the ID token. The OP validates
//! the proposal and fails closed: a provider error, a claim that collides with
//! a protocol claim, or an ID-token claim when no ID token will be issued all
//! abort issuance with a generic `server_error`.
//!
//! The provider is an enrichment hook, **not a policy gate**: the device-code,
//! token-exchange and refresh grants never call it, so refusing here does not
//! stop a user obtaining tokens another way, and a resource server must treat
//! an absent provider claim as "not granted". Because the code is already
//! consumed and signing can still fail afterwards, providers should be
//! idempotent and free of side effects, and should answer quickly. Error text
//! is written to the log, so it must not contain secrets or personal data.
//!
//! Only the `authorization_code` grant consults the provider. Tokens minted by
//! the refresh-token grant do not re-run it, so claims produced here are not
//! carried across a refresh; [`PreSignGrant`] is `#[non_exhaustive]` so other
//! grants can be added without a breaking change.

use async_trait::async_trait;
use authkestra_engine::auth::state::Identity;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// The grant a [`PreSignContext`] was built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PreSignGrant {
    /// The `authorization_code` grant.
    AuthorizationCode,
}

/// Read-only view of the validated request handed to a provider.
#[derive(Debug)]
#[non_exhaustive]
pub struct PreSignContext<'a> {
    grant: PreSignGrant,
    identity: &'a Identity,
    client_id: &'a str,
    scope: &'a str,
    audiences: Vec<String>,
}

impl<'a> PreSignContext<'a> {
    pub(crate) fn new(
        grant: PreSignGrant,
        identity: &'a Identity,
        client_id: &'a str,
        scope: &'a str,
        audiences: Vec<String>,
    ) -> Self {
        Self {
            grant,
            identity,
            client_id,
            scope,
            audiences,
        }
    }

    /// The grant being served.
    pub fn grant(&self) -> PreSignGrant {
        self.grant
    }
    /// The identity, already reduced to what the granted scopes allow.
    pub fn identity(&self) -> &Identity {
        self.identity
    }
    /// The provider that authenticated the subject.
    pub fn provider_id(&self) -> &str {
        &self.identity.provider_id
    }
    /// The subject's identifier within that provider.
    pub fn subject(&self) -> &str {
        &self.identity.external_id
    }
    /// The authenticated client's id.
    pub fn client_id(&self) -> &str {
        self.client_id
    }
    /// The granted scopes.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope.split_whitespace()
    }
    /// Whether `scope` was granted.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes().any(|s| s == scope)
    }
    /// The audiences the access token will carry (the client id when the
    /// client has no resource audiences configured).
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }
}

/// Extra claims a provider proposes.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct PreSignClaims {
    /// Claims for the access token.
    pub access: HashMap<String, serde_json::Value>,
    /// Claims for the ID token. Only valid when `openid` was granted.
    pub id: HashMap<String, serde_json::Value>,
}

impl PreSignClaims {
    /// No extra claims.
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds an access-token claim.
    pub fn with_access_claim(mut self, name: impl Into<String>, value: serde_json::Value) -> Self {
        self.access.insert(name.into(), value);
        self
    }
    /// Adds an ID-token claim.
    pub fn with_id_claim(mut self, name: impl Into<String>, value: serde_json::Value) -> Self {
        self.id.insert(name.into(), value);
        self
    }
}

/// Why a provider could not supply claims.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PreSignClaimsError {
    /// The provider failed (backend unavailable, policy refusal, ...).
    #[error("pre-sign claims provider failed")]
    Provider(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl PreSignClaimsError {
    /// Wraps a provider failure.
    pub fn provider(err: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Provider(err.into())
    }
}

/// Supplies extra claims just before tokens are signed.
#[async_trait]
pub trait PreSignClaimsProvider: Send + Sync {
    /// Returns the claims to add. Must not rely on being called for refresh.
    async fn pre_sign_claims(
        &self,
        ctx: &PreSignContext<'_>,
    ) -> Result<PreSignClaims, PreSignClaimsError>;
}

/// Server-set carrier on `TokenRequest`; never deserialized from a client.
#[derive(Clone)]
pub(crate) struct PreSignHandle(pub(crate) Arc<dyn PreSignClaimsProvider>);

impl fmt::Debug for PreSignHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreSignHandle(..)")
    }
}

/// Claim names a provider may never set: JOSE/JWT registered claims, claims
/// the OP or its attestation/DPoP/SD-JWT machinery computes, and the OIDC
/// Core §5.1 standard claims, which are gated by scope and so must only come
/// from the sanitized identity. Matched case-insensitively.
pub(crate) const PROTECTED: &[&str] = &[
    // JWT / JOSE registered and OP-computed
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "scope",
    "client_id",
    "nonce",
    "cnf",
    "identity",
    "azp",
    "auth_time",
    "acr",
    "amr",
    "at_hash",
    "c_hash",
    "s_hash",
    "sid",
    "act",
    "may_act",
    "typ",
    "token_type",
    "sub_jwk",
    // Attestation (`attestation_extra_claims`) and SD-JWT machinery
    "did",
    "principal_type",
    "att",
    "_sd",
    "_sd_alg",
    "vct",
    "status",
    // Other claims with protocol meaning that a consumer may act on
    "_claim_names",
    "_claim_sources",
    "authorization_details",
    "txn",
    "sub_id",
    "events",
    "ver",
    "scp",
    // OIDC Core §5.1 standard claims
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
];

fn is_protected(name: &str) -> bool {
    name.is_empty() || PROTECTED.iter().any(|p| p.eq_ignore_ascii_case(name))
}

/// Merges `proposed` into `target`; returns the offending names on collision.
pub(crate) fn merge(
    target: &mut HashMap<String, serde_json::Value>,
    proposed: HashMap<String, serde_json::Value>,
) -> Result<(), Vec<String>> {
    let mut bad: Vec<String> = proposed
        .keys()
        .filter(|k| is_protected(k) || target.contains_key(*k))
        .cloned()
        .collect();
    if !bad.is_empty() {
        bad.sort();
        return Err(bad);
    }
    target.extend(proposed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every claim name the OP itself emits into a token must be protected;
    /// extend this list when a new engine-owned claim is introduced.
    #[test]
    fn engine_emitted_claims_are_protected() {
        for name in [
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nbf",
            "jti",
            "scope",
            "client_id",
            "nonce",
            "cnf",
            "amr",
            "acr",
            "auth_time",
            "did",
            "principal_type",
            "att",
            "email",
            "email_verified",
        ] {
            assert!(is_protected(name), "{name} must be protected");
        }
    }

    #[test]
    fn matching_is_case_insensitive_and_rejects_empty_names() {
        assert!(is_protected("ISS"));
        assert!(is_protected("Email"));
        assert!(is_protected(""));
        assert!(!is_protected("membership"));
    }

    #[test]
    fn duplicates_and_protected_names_are_reported_sorted() {
        let mut target = HashMap::from([("a".to_string(), serde_json::json!(1))]);
        let proposed = HashMap::from([
            ("a".to_string(), serde_json::json!(2)),
            ("iss".to_string(), serde_json::json!("x")),
            ("ok".to_string(), serde_json::json!(true)),
        ]);
        assert_eq!(
            merge(&mut target, proposed),
            Err(vec!["a".to_string(), "iss".to_string()])
        );
        assert_eq!(target.len(), 1, "nothing merged on failure");
    }
}
