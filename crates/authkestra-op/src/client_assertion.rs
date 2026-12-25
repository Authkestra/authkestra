//! Asymmetric client authentication — `private_key_jwt` (RFC 7523 §2.2,
//! OIDC Core §9).
//!
//! A confidential client that is a *backend service* often cannot use a
//! shared `client_secret` at all. Signing anything with a shared secret means
//! HMAC, and a deployment that bans symmetric algorithms outright — because
//! verifying an HMAC requires holding the same secret, which defeats the
//! point of asking the client to prove anything — has nowhere to put one.
//! The alternatives are worse: `client_credentials` or token exchange add a
//! network round trip per request, which a hot path cannot absorb.
//! `private_key_jwt` is the standard answer: the client owns an asymmetric
//! keypair, the OP stores only the **public** half, and the client
//! authenticates by signing a short-lived JWT assertion.
//!
//! **Inline `jwks`, no `jwks_uri`.** OIDC permits either. `jwks_uri` would
//! make the OP an HTTP client — outbound fetch, cache, refresh task, and a
//! new failure mode where client authentication depends on a third party
//! being reachable, plus an attacker-influenced URL to fetch (SSRF). This
//! crate today has no HTTP client dependency at all, and the simpler option
//! is fully sufficient for the machine-to-machine case this exists to serve.
//! An inline JWK Set can hold several keys, so rotation is still just
//! "publish both, then drop the old one".
//!
//! Everything here exists to make exactly one thing impossible: accepting an
//! assertion that the client's registered *public* key did not sign. Hence
//! the algorithm is derived from the key rather than from the
//! attacker-controlled header (see `assertion_algorithms`), symmetric
//! algorithms are refused before the key is even loaded, and a `jti` may be
//! spent only once ([`ClientAssertionStore`]).

use crate::attestation::parse_public_jwk;
use crate::client::ClientRegistration;
use crate::error::OpError;
use async_trait::async_trait;
/// Records that a client assertion's `jti` has been spent.
///
/// `record_jti` **must** be atomic — a `get`-then-`set` implemented as two
/// separate storage calls is a TOCTOU race, and the race is precisely the
/// replay this trait exists to prevent: two concurrent presentations of the
/// same captured assertion would both observe "not yet seen". Same
/// requirement, and the same reasoning, as
/// `AuthorizationCodeStore::consume_code`.
pub use authkestra_engine::store::traits::{ClientAssertionStore, NoClientAssertionStore};
use base64::Engine;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

/// The only `client_assertion_type` this OP accepts (RFC 7523 §2.2).
///
/// Re-exported from `authkestra_engine::client_assertion` rather than
/// defined here: that crate mints `private_key_jwt` assertions for the
/// *client* side (`ClientCredentialsFlow::new_private_key_jwt`, added for
/// issue #222), this module verifies them for the *OP* side, and
/// `authkestra-op` already depends on `authkestra-engine` — so a single
/// definition, re-exported, is what keeps the assertion-type URN this OP
/// accepts and the one a client mints from ever drifting apart.
pub use authkestra_engine::client_assertion::CLIENT_ASSERTION_TYPE_JWT_BEARER;

/// Upper bound on how far in the future a client assertion's `exp` may sit.
///
/// RFC 7523 §3 requires `exp` to be present and unexpired but sets no ceiling,
/// and an assertion is a bearer credential for its whole lifetime. Two things
/// follow: a decade-long assertion is a permanent password in JWT clothing,
/// and — because replay tracking has to remember every `jti` until it expires
/// — it is also an unbounded write into the replay store. A constant rather
/// than an `OpConfig` field on purpose: `OpConfig`'s fields are all public and
/// it is constructed with struct literals throughout this workspace, so
/// growing it is a breaking change that this feature does not need to make.
///
/// Same re-export rationale as [`CLIENT_ASSERTION_TYPE_JWT_BEARER`] above:
/// defined once in `authkestra_engine::client_assertion`, so the client-side
/// minting logic and this OP's verification can never disagree on the
/// ceiling.
pub use authkestra_engine::client_assertion::MAX_CLIENT_ASSERTION_LIFETIME_SECS;

/// What a caller learns from a successfully verified client assertion.
///
/// Only the replay-relevant parts: identity was already checked against the
/// `client_id` during verification, so there is nothing else worth handing
/// back.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VerifiedClientAssertion {
    /// The assertion's `jti`, to be spent exactly once.
    pub jti: String,
    /// The assertion's `exp`. Replay tracking need only remember `jti` until
    /// this instant — after it, the assertion is refused on `exp` anyway.
    pub expires_at: OffsetDateTime,
}

/// Single-process, in-memory replay tracking.
///
/// Atomic **within one process** — the map is behind a single `Mutex`, so the
/// check and the insert cannot interleave. Across processes it is not shared,
/// so a multi-node deployment gets one accepted replay per node; such a
/// deployment must supply a store backed by something shared (Redis `SET NX`,
/// a SQL unique index) instead. Same trade-off, and the same intended use, as
/// `authkestra_engine::store::memory::MemoryStore`: correct for single-node
/// and for tests, not a production cluster answer.
///
/// The map sits behind an `Arc` (not just the `Mutex`) so this type is both
/// `Clone` — required to satisfy `CloneableOpStore` — and *shares* its state
/// across clones rather than forking it. See `CloneableOpStore`'s doc
/// comment: a `Clone` impl that deep-copies instead of sharing state would
/// compile here but silently break replay protection (each handler's
/// per-request clone would only ever see its own copy).
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct MemoryClientAssertionStore {
    seen: Arc<Mutex<HashMap<String, OffsetDateTime>>>,
}

impl MemoryClientAssertionStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl authkestra_engine::store::traits::ClientAssertionStore for MemoryClientAssertionStore {
    async fn record_jti(
        &mut self,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, authkestra_engine::store::StoreError> {
        let now = OffsetDateTime::now_utc();
        if expires_at <= now {
            return Ok(false);
        }
        let mut seen = self.seen.lock().map_err(|_| {
            // A poisoned mutex means a previous holder panicked mid-update, so
            // the map's contents can no longer be trusted to be complete —
            // and an incomplete replay set is indistinguishable from no
            // replay protection. Refuse rather than guess.
            tracing::error!("client assertion replay map is poisoned; refusing the assertion");
            authkestra_engine::store::StoreError::Internal("poisoned".into())
        })?;

        // Expired entries can never cause a rejection again (the assertion
        // itself would fail `exp`), so drop them here rather than growing the
        // map forever or running a sweeper task for it.
        seen.retain(|_, exp| *exp > now);

        if seen.contains_key(jti) {
            return Ok(false);
        }
        seen.insert(jti.to_string(), expires_at);
        Ok(true)
    }
}

/// The signature algorithms a given registered public key may legitimately
/// have produced.
///
/// Derived from the **key**, never from the assertion's header — the same
/// "`alg` comes from configuration, never from the token" rule
/// `attestation::verify_challenge_signature` follows. An attacker who could
/// choose the algorithm could choose `HS256` and have the OP verify an HMAC
/// keyed by the *public* key bytes, which are public: the classic JWT
/// algorithm-confusion attack. Because the returned set never contains an
/// `HS*` variant, that attack has nowhere to land even if the header peek
/// below were removed.
///
/// A set rather than the single algorithm
/// `attestation::expected_algorithm` returns, because an RSA key carries no
/// hint of which RSASSA variant its owner signs with, and refusing all but
/// `RS256` would reject conformant clients for no security gain — every
/// member of the returned set still requires the same private key.
fn assertion_algorithms(jwk: &Jwk) -> Result<Vec<Algorithm>, OpError> {
    match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(params) => match params.curve {
            EllipticCurve::P256 => Ok(vec![Algorithm::ES256]),
            EllipticCurve::P384 => Ok(vec![Algorithm::ES384]),
            EllipticCurve::P521 => Err(OpError::BadJwk(
                "P-521 has no corresponding jsonwebtoken::Algorithm".to_string(),
            )),
            EllipticCurve::Ed25519 => Err(OpError::BadJwk(
                "Ed25519 must be represented as an OctetKeyPair, not an EllipticCurve key"
                    .to_string(),
            )),
            _ => Err(OpError::BadJwk("Unsupported elliptic curve".to_string())),
        },
        AlgorithmParameters::RSA(_) => Ok(vec![
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
        ]),
        AlgorithmParameters::OctetKeyPair(_) => Ok(vec![Algorithm::EdDSA]),
        AlgorithmParameters::OctetKey(_) => {
            unreachable!("symmetric keys are rejected by parse_public_jwk before this is reached")
        }
        _ => Err(OpError::BadJwk(
            "Unsupported algorithm parameter".to_string(),
        )),
    }
}

/// The protected header fields this module reads before handing a compact JWS
/// to `jsonwebtoken`'s typed API.
#[derive(Debug, Deserialize)]
struct AssertionHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Decodes the protected header of a compact JWS without verifying anything.
///
/// Peeking the raw `alg` as a *string* is deliberate:
/// `jsonwebtoken::Algorithm`'s deserializer hard-fails on `"none"` or an
/// unrecognised value, which would collapse the specific "you offered a
/// disallowed algorithm" case into an opaque parse failure. Same technique,
/// same reason, as `attestation::verify_challenge_signature`.
fn peek_header(compact_jws: &str) -> Result<AssertionHeader, OpError> {
    let header_b64 = compact_jws
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(OpError::InvalidClientAssertion)?;

    let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| OpError::InvalidClientAssertion)?;

    serde_json::from_slice(&header_bytes).map_err(|_| OpError::InvalidClientAssertion)
}

/// The claims RFC 7523 §3 requires an authentication assertion to carry.
///
/// `aud` is deliberately absent: it may be a string or an array, and
/// `jsonwebtoken`'s `Validation` already handles both shapes correctly.
/// Everything listed here is non-`Option`, so a missing claim fails
/// deserialization — presence checking and parsing in one step, rather than
/// relying on `required_spec_claims` for claims it documents as ignored
/// (it only honours `exp`, `nbf`, `aud`, `iss`, `sub`).
#[derive(Debug, Deserialize)]
struct ClientAssertionClaims {
    iss: String,
    sub: String,
    jti: String,
    exp: i64,
}

/// Reads the `sub` of a compact JWS **without verifying its signature**,
/// purely to look up which client to verify against.
///
/// Safe only because of what happens next: the looked-up client's registered
/// key must then verify the signature, and `iss`/`sub` are re-checked against
/// that client's `client_id` (see [`verify_client_assertion`]). An attacker
/// naming someone else's `client_id` here only selects the key their
/// assertion will fail against. Needed because RFC 7521 §4.2 makes the
/// `client_id` parameter optional when a `client_assertion` is present.
pub fn peek_client_assertion_subject(compact_jws: &str) -> Option<String> {
    let payload_b64 = compact_jws.split('.').nth(1)?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
    payload
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Selects the registered key that should verify this assertion.
///
/// With a `kid` in the header, only the key carrying that exact `kid` is
/// considered — no "try them all" fallback, so a client with several
/// registered keys cannot have a signature attributed to a key it did not
/// use. Without a `kid`, the set must hold exactly one key; anything else is
/// ambiguous, and resolving ambiguity by trial is how a revoked-but-still-
/// listed key ends up authenticating someone.
fn select_key(jwks: &Value, kid: Option<&str>) -> Result<Jwk, OpError> {
    let keys = jwks.get("keys").and_then(Value::as_array).ok_or_else(|| {
        OpError::BadJwk("client jwks must be an object with a `keys` array".into())
    })?;

    let raw = match kid {
        Some(kid) => keys
            .iter()
            .find(|k| k.get("kid").and_then(Value::as_str) == Some(kid))
            .ok_or_else(|| {
                tracing::warn!(kid = %kid, "client assertion names a kid that is not registered");
                OpError::InvalidClientAssertion
            })?,
        None => {
            if keys.len() != 1 {
                tracing::warn!(
                    key_count = keys.len(),
                    "client assertion carries no kid and the client's jwks does not hold exactly \
                     one key; refusing to guess which key signed it"
                );
                return Err(OpError::InvalidClientAssertion);
            }
            &keys[0]
        }
    };

    // Re-validated from scratch at every use, never trusted because it was
    // accepted at registration time — this is what catches a JWK Set carrying
    // a private component or a symmetric key.
    parse_public_jwk(raw)
}

/// Verifies a `private_key_jwt` client assertion against `client`, per RFC
/// 7523 §3.
///
/// On success the caller still owes one step: spending the returned `jti`
/// through a [`ClientAssertionStore`]. Replay tracking is left out of this
/// function so that it stays pure — every claim and signature rule below is
/// unit-testable without a store, and the store's own failure modes cannot be
/// mistaken for a verification failure.
///
/// `expected_audiences` should hold the OP's token endpoint URL and its
/// issuer identifier. RFC 7523 §3 names the token endpoint; OIDC Core §9 says
/// the OP's Issuer identifier is also acceptable, and real clients emit both.
pub fn verify_client_assertion(
    assertion: &str,
    client: &ClientRegistration,
    expected_audiences: &[String],
) -> Result<VerifiedClientAssertion, OpError> {
    let header = peek_header(assertion)?;

    // First gate, before a key is even loaded: an assertion is only ever
    // verified against a *public* key, so a symmetric algorithm — or `none` —
    // can never be legitimate here, whatever the client registered.
    if header.alg.eq_ignore_ascii_case("none")
        || matches!(header.alg.as_str(), "HS256" | "HS384" | "HS512")
    {
        tracing::warn!(
            client_id = %client.client_id,
            alg = %header.alg,
            "client assertion offers a symmetric or `none` algorithm; refusing"
        );
        return Err(OpError::BadAlg(header.alg));
    }

    let jwks = client.jwks.as_ref().ok_or_else(|| {
        tracing::warn!(
            client_id = %client.client_id,
            "client presented a client_assertion but has no registered jwks"
        );
        OpError::InvalidClientAssertion
    })?;

    let jwk = select_key(jwks, header.kid.as_deref())?;

    // Strict EdDSA gate, ahead of `jsonwebtoken`'s non-strict backend
    // (authkestra#256). A no-op for non-OKP keys. Lower reachability than the
    // enrolment path — this key was registered by an administrator rather than
    // supplied in the request — but it is the same defect, and "registered by
    // an administrator" is not "provably not low-order".
    if let Err(rejection) = crate::strict_jws::ensure_strict_eddsa_signature(assertion, &jwk) {
        return Err(match rejection {
            // A bad KEY is not a bad assertion: a low-order registered key is an
            // operator-facing defect in the client's JWKS, not a client that
            // signed badly.
            crate::strict_jws::StrictEdDsaRejection::Key(msg) => {
                tracing::warn!(
                    client_id = %client.client_id,
                    error = %msg,
                    "registered jwk refused before verification"
                );
                OpError::BadJwk(msg)
            }
            crate::strict_jws::StrictEdDsaRejection::Signature(msg) => {
                tracing::warn!(
                    client_id = %client.client_id,
                    error = %msg,
                    "client assertion failed strict EdDSA verification"
                );
                OpError::InvalidClientAssertion
            }
        });
    }

    let algorithms = assertion_algorithms(&jwk)?;
    let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|e| {
        tracing::warn!(client_id = %client.client_id, error = %e, "registered jwk is unusable");
        OpError::BadJwk(e.to_string())
    })?;

    let mut validation = Validation::new(algorithms[0]);
    validation.algorithms = algorithms;
    validation.validate_exp = true;
    // `nbf` is optional in RFC 7523 §3, but an assertion that carries one and
    // is not yet valid must not be accepted early.
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["exp", "aud"]);
    validation.set_audience(expected_audiences);
    // `leeway` stays at jsonwebtoken's 60s default: an assertion is minted
    // seconds before it is presented, and the clocks of the client and the OP
    // are not the same clock.

    let data = jsonwebtoken::decode::<ClientAssertionClaims>(assertion, &decoding_key, &validation)
        .map_err(|e| {
            tracing::warn!(
                client_id = %client.client_id,
                error = %e,
                "client assertion failed signature or claim validation"
            );
            OpError::InvalidClientAssertion
        })?;

    // RFC 7523 §3 points 1-2: the assertion must be self-issued for the
    // client it authenticates. Checked against the registration we actually
    // loaded, which is what makes the unverified `sub` peek used for client
    // lookup harmless.
    if data.claims.iss != client.client_id || data.claims.sub != client.client_id {
        tracing::warn!(
            client_id = %client.client_id,
            iss = %data.claims.iss,
            sub = %data.claims.sub,
            "client assertion iss/sub do not both equal the client_id"
        );
        return Err(OpError::InvalidClientAssertion);
    }

    let expires_at = match OffsetDateTime::from_unix_timestamp(data.claims.exp) {
        Ok(t) => t,
        Err(_) => {
            tracing::warn!(client_id = %client.client_id, exp = data.claims.exp, "client assertion exp is not a representable timestamp");
            return Err(OpError::InvalidClientAssertion);
        }
    };

    if expires_at
        > OffsetDateTime::now_utc() + time::Duration::seconds(MAX_CLIENT_ASSERTION_LIFETIME_SECS)
    {
        tracing::warn!(
            client_id = %client.client_id,
            "client assertion exp is further out than MAX_CLIENT_ASSERTION_LIFETIME_SECS"
        );
        return Err(OpError::InvalidClientAssertion);
    }

    tracing::debug!(
        client_id = %client.client_id,
        "client assertion signature and claims verified; jti still to be spent"
    );

    Ok(VerifiedClientAssertion {
        jti: data.claims.jti,
        expires_at,
    })
}

#[cfg(test)]
#[allow(deprecated)] // `require_pkce` (authkestra#273) — these fixtures don't exercise it
pub(crate) mod tests {
    use super::*;
    use crate::client::{GrantType, TokenEndpointAuthMethod};
    use jsonwebtoken::{EncodingKey, Header};
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::{JwkEcKey, PublicKey};
    use p256::pkcs8::EncodePrivateKey;
    use rand_core::OsRng;

    pub(crate) struct TestKey {
        pub(crate) pkcs8_der: Vec<u8>,
        pub(crate) public_jwk: Value,
    }

    pub(crate) fn generate_test_key(kid: Option<&str>) -> TestKey {
        let signing_key = SigningKey::random(&mut OsRng);
        let public_key: PublicKey<p256::NistP256> = signing_key.verifying_key().into();
        let mut public_jwk = serde_json::to_value(JwkEcKey::from(&public_key)).unwrap();
        if let Some(kid) = kid {
            public_jwk["kid"] = Value::String(kid.to_string());
        }
        TestKey {
            pkcs8_der: signing_key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            public_jwk,
        }
    }

    pub(crate) fn jwks_of(keys: &[&TestKey]) -> Value {
        serde_json::json!({ "keys": keys.iter().map(|k| k.public_jwk.clone()).collect::<Vec<_>>() })
    }

    pub(crate) fn test_client(jwks: Option<Value>) -> ClientRegistration {
        ClientRegistration {
            client_id: "svc-1".to_string(),
            client_secret_hash: None,
            redirect_uris: vec![],
            grant_types: vec![GrantType::ClientCredentials],
            scopes: vec![],
            require_pkce: false,
            allowed_audiences: vec![],
            token_endpoint_auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            jwks,
        }
    }

    fn audiences() -> Vec<String> {
        vec![
            "https://auth.example.com/token".to_string(),
            "https://auth.example.com".to_string(),
        ]
    }

    /// Mints an assertion, letting each test bend exactly one thing.
    pub(crate) fn sign_assertion(
        key: &TestKey,
        kid: Option<&str>,
        claims: Value,
        alg: Algorithm,
    ) -> String {
        let mut header = Header::new(alg);
        header.kid = kid.map(str::to_string);
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ec_der(&key.pkcs8_der)).unwrap()
    }

    pub(crate) fn good_claims() -> Value {
        serde_json::json!({
            "iss": "svc-1",
            "sub": "svc-1",
            "aud": "https://auth.example.com/token",
            "jti": "jti-1",
            "exp": (OffsetDateTime::now_utc() + time::Duration::seconds(60)).unix_timestamp(),
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
        })
    }

    // ---------------------------------------------------------------------
    // authkestra#256, `private_key_jwt` half.
    //
    // Lower reachability than enrolment: there is no dynamic-registration
    // endpoint, so a low-order key has to have been registered by an
    // administrator. Defence in depth — but "an administrator pasted it in"
    // is not evidence that a key is not low-order.
    // ---------------------------------------------------------------------

    /// The Ed25519 identity point: the canonical *universal* low-order vector.
    const IDENTITY_POINT: [u8; 32] = {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    };

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn okp_jwks(crv: &str, x: &[u8]) -> Value {
        serde_json::json!({ "keys": [{ "kty": "OKP", "crv": crv, "x": b64(x) }] })
    }

    /// `(R = identity, S = 0)` over arbitrary claims: under non-strict
    /// verification this verifies against the identity key for any message.
    fn forged_eddsa_assertion(claims: &Value) -> String {
        let header = b64(br#"{"alg":"EdDSA"}"#);
        let payload = b64(claims.to_string().as_bytes());
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&IDENTITY_POINT);
        format!("{header}.{payload}.{}", b64(&sig))
    }

    #[test]
    fn rejects_a_client_assertion_under_a_low_order_ed25519_key() {
        for crv in ["Ed25519", "P-256"] {
            let client = test_client(Some(okp_jwks(crv, &IDENTITY_POINT)));
            let assertion = forged_eddsa_assertion(&good_claims());

            let outcome = verify_client_assertion(&assertion, &client, &audiences());

            assert!(
                outcome.is_err(),
                "VULNERABLE: a client authenticated with a low-order Ed25519 key \
                 (crv={crv}) that nobody holds a private key for: {outcome:?}"
            );
            // A bad KEY is not a bad assertion.
            assert!(
                matches!(outcome, Err(OpError::BadJwk(_))),
                "expected BadJwk for crv={crv}, got {outcome:?}"
            );
        }
    }

    /// Directly exercises the **second** gate in `verify_client_assertion`, the
    /// one `rejects_a_client_assertion_under_a_low_order_ed25519_key` above
    /// cannot reach.
    ///
    /// Raised in review of #265, and measured: deleting the whole
    /// `ensure_strict_eddsa_signature` block from `verify_client_assertion`
    /// left the suite at `153 passed; 0 failed`. Every existing test routes
    /// through `select_key` -> `parse_public_jwk`, which refuses these keys at
    /// ingest, so the strict gate never ran and nothing pinned it.
    ///
    /// This is the same vacuity trap the author identified and fixed for the
    /// enrolment test (`challenge_signature_verification_itself_refuses_low_order_keys`);
    /// it simply was not re-applied here. Built with `serde_json::from_value`
    /// rather than `parse_public_jwk` for exactly that reason: ingest is
    /// bypassed on purpose so the gate under test is the one that runs.
    #[test]
    fn strict_gate_itself_refuses_low_order_keys_for_client_assertions() {
        for crv in ["Ed25519", "P-256", "P-384", "P-521"] {
            let jwk: Jwk = serde_json::from_value(
                serde_json::json!({"kty":"OKP","crv":crv,"x": b64(&IDENTITY_POINT)}),
            )
            .expect("test jwk must parse");

            let assertion = forged_eddsa_assertion(&good_claims());
            let outcome = crate::strict_jws::ensure_strict_eddsa_signature(&assertion, &jwk);

            assert!(
                outcome.is_err(),
                "VULNERABLE: the strict gate accepted the universal low-order forgery \
                 for crv={crv}: {outcome:?}"
            );
            // A bad KEY, not a bad signature -- the classification convention
            // shared with authkestra-devsig.
            assert!(
                matches!(
                    outcome,
                    Err(crate::strict_jws::StrictEdDsaRejection::Key(_))
                ),
                "expected a Key rejection for crv={crv}, got {outcome:?}"
            );
        }
    }

    /// Positive control: a genuine registered Ed25519 client key must still
    /// authenticate. `private_key_jwt` with EdDSA is a supported, conformant
    /// configuration and this fix must not break it.
    #[test]
    fn still_accepts_an_assertion_under_a_genuine_ed25519_key() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
        let client = test_client(Some(okp_jwks(
            "Ed25519",
            signing.verifying_key().as_bytes(),
        )));

        let header = b64(br#"{"alg":"EdDSA"}"#);
        let payload = b64(good_claims().to_string().as_bytes());
        let signing_input = format!("{header}.{payload}");
        let sig = ed25519_dalek::Signer::sign(&signing, signing_input.as_bytes());
        let assertion = format!("{signing_input}.{}", b64(&sig.to_bytes()));

        let verified = verify_client_assertion(&assertion, &client, &audiences())
            .expect("a genuine Ed25519 client assertion must still authenticate");
        assert_eq!(verified.jti, "jti-1");
    }

    #[test]
    fn accepts_a_well_formed_assertion() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let assertion = sign_assertion(&key, None, good_claims(), Algorithm::ES256);

        let verified = verify_client_assertion(&assertion, &client, &audiences()).unwrap();
        assert_eq!(verified.jti, "jti-1");
    }

    #[test]
    fn accepts_the_issuer_as_audience() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims["aud"] = Value::String("https://auth.example.com".to_string());
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(verify_client_assertion(&assertion, &client, &audiences()).is_ok());
    }

    #[test]
    fn rejects_an_assertion_signed_by_an_unregistered_key() {
        let registered = generate_test_key(None);
        let attacker = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&registered])));
        let assertion = sign_assertion(&attacker, None, good_claims(), Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    /// The algorithm-confusion attack: an attacker who knows the client's
    /// public key (it is public) HMACs the assertion with those very bytes
    /// and offers `alg: HS256`.
    #[test]
    fn rejects_a_symmetric_algorithm() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));

        let public_key_bytes = serde_json::to_vec(&key.public_jwk).unwrap();
        let forged = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &good_claims(),
            &EncodingKey::from_secret(&public_key_bytes).expect("non-empty HMAC secret"),
        )
        .unwrap();

        assert!(
            matches!(
                verify_client_assertion(&forged, &client, &audiences()),
                Err(OpError::BadAlg(_))
            ),
            "an HS* assertion must never be verified against a public key"
        );
    }

    #[test]
    fn rejects_alg_none() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        // Hand-built: no encoder will emit `alg: none` for us.
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&good_claims()).unwrap());
        let unsigned = format!("{header}.{payload}.");

        assert!(matches!(
            verify_client_assertion(&unsigned, &client, &audiences()),
            Err(OpError::BadAlg(_))
        ));
    }

    #[test]
    fn rejects_a_wrong_audience() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims["aud"] = Value::String("https://someone-else.example.com/token".to_string());
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(
            matches!(
                verify_client_assertion(&assertion, &client, &audiences()),
                Err(OpError::InvalidClientAssertion)
            ),
            "an assertion minted for another OP must not authenticate here"
        );
    }

    #[test]
    fn rejects_a_missing_audience() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims.as_object_mut().unwrap().remove("aud");
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn rejects_an_expired_assertion() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        // Beyond jsonwebtoken's 60s default leeway.
        claims["exp"] = Value::from(
            (OffsetDateTime::now_utc() - time::Duration::seconds(600)).unix_timestamp(),
        );
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn rejects_a_missing_exp() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims.as_object_mut().unwrap().remove("exp");
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn rejects_an_assertion_that_never_meaningfully_expires() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims["exp"] =
            Value::from((OffsetDateTime::now_utc() + time::Duration::days(3650)).unix_timestamp());
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(
            matches!(
                verify_client_assertion(&assertion, &client, &audiences()),
                Err(OpError::InvalidClientAssertion)
            ),
            "a decade-long assertion is a permanent bearer credential and an unbounded \
             write into the replay store"
        );
    }

    #[test]
    fn rejects_a_missing_jti() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims.as_object_mut().unwrap().remove("jti");
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(
            matches!(
                verify_client_assertion(&assertion, &client, &audiences()),
                Err(OpError::InvalidClientAssertion)
            ),
            "without a jti there is nothing to spend, so replay protection would be a no-op"
        );
    }

    #[test]
    fn rejects_an_assertion_issued_for_another_client() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims["sub"] = Value::String("some-other-client".to_string());
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn rejects_iss_and_sub_disagreeing() {
        let key = generate_test_key(None);
        let client = test_client(Some(jwks_of(&[&key])));
        let mut claims = good_claims();
        claims["iss"] = Value::String("some-other-client".to_string());
        let assertion = sign_assertion(&key, None, claims, Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn rejects_a_client_with_no_registered_jwks() {
        let key = generate_test_key(None);
        let client = test_client(None);
        let assertion = sign_assertion(&key, None, good_claims(), Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn rejects_a_jwks_carrying_a_private_component() {
        let key = generate_test_key(None);
        let mut leaked = key.public_jwk.clone();
        leaked["d"] = Value::String("smuggled-private-scalar".to_string());
        let client = test_client(Some(serde_json::json!({ "keys": [leaked] })));
        let assertion = sign_assertion(&key, None, good_claims(), Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::BadJwk(_))
        ));
    }

    #[test]
    fn selects_the_named_key_when_several_are_registered() {
        let key_a = generate_test_key(Some("a"));
        let key_b = generate_test_key(Some("b"));
        let client = test_client(Some(jwks_of(&[&key_a, &key_b])));

        let assertion = sign_assertion(&key_b, Some("b"), good_claims(), Algorithm::ES256);
        assert!(verify_client_assertion(&assertion, &client, &audiences()).is_ok());

        // Signed by A but claiming to be B: the named key must be the one
        // used, with no fallback that tries the others.
        let mismatched = sign_assertion(&key_a, Some("b"), good_claims(), Algorithm::ES256);
        assert!(matches!(
            verify_client_assertion(&mismatched, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[test]
    fn refuses_to_guess_between_several_keys_without_a_kid() {
        let key_a = generate_test_key(Some("a"));
        let key_b = generate_test_key(Some("b"));
        let client = test_client(Some(jwks_of(&[&key_a, &key_b])));
        let assertion = sign_assertion(&key_a, None, good_claims(), Algorithm::ES256);

        assert!(matches!(
            verify_client_assertion(&assertion, &client, &audiences()),
            Err(OpError::InvalidClientAssertion)
        ));
    }

    #[tokio::test]
    async fn memory_store_spends_a_jti_exactly_once() {
        let mut store = MemoryClientAssertionStore::new();
        let exp = OffsetDateTime::now_utc() + time::Duration::seconds(60);

        assert!(store.record_jti("jti-1", exp).await.unwrap());
        assert!(!store.record_jti("jti-1", exp).await.unwrap());
        assert!(store.record_jti("jti-2", exp).await.unwrap());
    }

    #[tokio::test]
    async fn no_store_refuses_rather_than_permitting_replay() {
        let mut store = authkestra_engine::store::traits::NoClientAssertionStore::default();
        let exp = OffsetDateTime::now_utc() + time::Duration::seconds(60);
        // No store configured is a hard error, not `Ok(false)` — same
        // shape as `NoDpopReplayStore`, and distinguishable from a real
        // replay by anything downstream that inspects the error rather
        // than just the bool (`authenticate_client` in `handlers/token.rs`
        // currently collapses both to the same `invalid_client` response,
        // but the distinction is preserved for anyone who wants it).
        store
            .record_jti("jti-1", exp)
            .await
            .expect_err("no store configured must fail closed, not silently succeed");
    }

    #[test]
    fn peeks_the_subject_without_verifying() {
        let key = generate_test_key(None);
        let assertion = sign_assertion(&key, None, good_claims(), Algorithm::ES256);
        assert_eq!(
            peek_client_assertion_subject(&assertion).as_deref(),
            Some("svc-1")
        );
        assert_eq!(peek_client_assertion_subject("not-a-jwt"), None);
    }
}
