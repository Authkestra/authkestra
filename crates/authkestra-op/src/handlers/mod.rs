/// Discovery endpoint handler (`/.well-known/openid-configuration`).
pub mod discovery;
pub use discovery::OidcDiscovery;

/// JWKS endpoint handler (`/jwks.json`).
pub mod jwks;
pub use jwks::JwksResponse;

/// Authorization endpoint handler (`/authorize`).
pub mod authorize;
pub use authorize::{handle_authorize, AuthorizeOutcome, AuthorizeRequest};

/// Device Authorization endpoint handler (`/device_authorization`).
pub mod device_authorization;
pub use device_authorization::{
    handle_device_authorization, DeviceAuthorizationRequest, DeviceAuthorizationResponse,
};

/// Token endpoint handler (`/token`).
pub mod token;
pub use token::{
    handle_token, handle_token_with_pre_sign_claims, merge_dpop_cnf, TokenErrorResponse,
    TokenRequest, TokenResponse,
};

/// UserInfo endpoint handler (`/userinfo`).
pub mod userinfo;
pub use userinfo::{handle_userinfo, UserInfoErrorResponse, UserInfoRequest, UserInfoResponse};

/// Device Verification endpoint handler (`/device/verify`).
pub mod device_verify;
pub use device_verify::{handle_device_verify, DeviceVerifyRequest, DeviceVerifyResponse};

/// Device/service enrolment and attestation (re-)issuance endpoints.
pub mod enrolment;
pub use enrolment::{
    handle_complete_challenge, handle_enrol_start, handle_reissue_start, AttestationResponse,
    ChallengeResponse, CompleteChallengeRequest, EnrolStartRequest, ReissueStartRequest,
};
