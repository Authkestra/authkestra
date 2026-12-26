//! # Engine OP
//!
//! `authkestra-op` implements the OpenID Provider (OP) side of OIDC: issuing
//! tokens and running the authorization code grant, as opposed to
//! `authkestra-oidc`, which consumes an *external* OP as a relying party.
//!
//! This crate is intentionally handler-logic-only — it has no dependency on
//! any web framework. `authkestra-axum` and `authkestra-actix` (behind an
//! `op` feature flag) wrap these types into framework-native routes.
//!
//! ## Status
//! This crate implements the foundational authorization and attestation flows.

#![warn(missing_docs)]

/// Errors returned by OP operations.
pub mod error;
pub use error::OpError;

/// Registered OAuth2/OIDC client applications.
pub mod client;
pub use client::{ClientRegistration, ClientStore, GrantType, TokenEndpointAuthMethod};

/// Derives the `acr`/`amr` ID token claims (OIDC Core §2) from the
/// auth-method bookkeeping `authkestra_engine::Engine::authenticate` stamps
/// onto an `Identity`. See the module docs for the AMR value set and ACR
/// scheme this crate uses.
pub mod amr_acr;
pub use amr_acr::{amr_acr_extra_claims, ACR_MFA, ACR_SINGLE_FACTOR, AMR_MFA_MARKER, AMR_PASSWORD};

/// Asymmetric client authentication (`private_key_jwt`, RFC 7523 §2.2):
/// assertion verification and the replay tracking it depends on.
pub mod client_assertion;
pub use client_assertion::{
    MemoryClientAssertionStore, NoClientAssertionStore, CLIENT_ASSERTION_TYPE_JWT_BEARER,
};

/// Authorization codes issued during the `/authorize` step and consumed at
/// `/token`.
pub mod code;
pub use code::{AuthorizationCode, AuthorizationCodeStore};

/// DPoP (RFC 9449) proof replay tracking for the `/token` endpoint. Proof
/// verification itself lives in `authkestra_engine::token::dpop`, since it's
/// needed by both this crate (issuance) and `authkestra-resource`
/// (verification); this module is only the OP-side "was this jti already
/// spent" guard.
pub mod dpop;
pub use dpop::{DpopJtiRecord, DpopReplayStore, NoDpopReplayStore, DPOP_PROOF_MAX_AGE_SECS};

/// Device/service attestation issuance: the enrolment/re-issuance ceremony
/// and `cnf.jkt`-bound attestation minting for the device-bound-signature
/// authentication method. See `handlers::enrolment` for the request/
/// response handlers built on top of these types.
pub mod attestation;
pub use attestation::{
    AttestationConfig, AttestationStatusProvider, EnrolmentChallenge, EnrolmentChallengeStore,
    PrincipalType, SecondFactorProof, SecondFactorVerifier,
};

/// Strict Ed25519 gating in front of `jsonwebtoken`'s non-strict EdDSA
/// backend (authkestra#256). Deliberately `pub(crate)`: it is an internal
/// hardening detail of `attestation` and `client_assertion`, not an API this
/// crate wants to be held to — the day `jsonwebtoken` verifies strictly on
/// its own, this module should be deletable without a breaking release.
pub(crate) mod strict_jws;

/// Device Authorization Grant related types.
pub mod device;

/// HTTP handlers for OP endpoints (discovery, jwks, authorize, token).
pub mod handlers;

/// Refresh tokens and rotation logic.
pub mod refresh;

/// Unified OpStore trait.
pub mod store;
pub use store::{CloneableOpStore, OpStore};

#[cfg(feature = "redis")]
/// Redis-backed implementations.
pub mod redis_store;

/// Provider-level configuration (issuer URL, supported scopes/response
/// types).
pub mod config;
pub use config::OpConfig;

/// Pre-signing claim enrichment for the authorization-code grant.
pub mod pre_sign;
pub use pre_sign::{
    PreSignClaims, PreSignClaimsError, PreSignClaimsProvider, PreSignContext, PreSignGrant,
};

// `handlers` contains the implementation of the OP endpoints.
/// Unified OpBuilder pattern
pub mod builder;
pub use builder::{Op, OpBuilder};
