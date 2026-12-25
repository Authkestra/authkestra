//! The pre-sign claims provider through the axum token handler: a provider
//! layered onto the router enriches the authorization-code access token, and
//! without one the token is issued exactly as before.

use authkestra_axum::op::axum_token_handler;
use authkestra_axum::AxumError;
use axum::body::Body;
use axum::extract::FromRef;
use axum::http::{header, Request, StatusCode};
use axum::routing::post;
use axum::{Extension, Router};
use std::sync::Arc;
use tower::ServiceExt;

use authkestra_engine::auth::state::Identity;
use authkestra_engine::oauth2::client::{ClientRegistration, GrantType};
use authkestra_engine::oauth2::code::AuthorizationCode;
use authkestra_engine::oauth2::device::DeviceCodeSession;
use authkestra_engine::oauth2::refresh::RefreshToken;
use authkestra_engine::store::memory::MemoryStore;
use authkestra_engine::store::KvStore;
use authkestra_engine::TokenManager;
use authkestra_op::store::CompositeOpStore;
use authkestra_op::{
    CloneableOpStore, OpConfig, PreSignClaims, PreSignClaimsError, PreSignClaimsProvider,
    PreSignContext,
};

const ISSUER: &str = "https://auth.example.com";
const CLIENT_ID: &str = "presign-client";
const REDIRECT: &str = "https://client.example.test/callback";
const SECRET: &[u8] = b"super_secret_key_that_is_long_enough_for_hmac";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct Claims;

#[async_trait::async_trait]
impl PreSignClaimsProvider for Claims {
    async fn pre_sign_claims(
        &self,
        _ctx: &PreSignContext<'_>,
    ) -> Result<PreSignClaims, PreSignClaimsError> {
        Ok(PreSignClaims::new().with_access_claim("membership", serde_json::json!("gold")))
    }
}

async fn state() -> (Arc<dyn CloneableOpStore>, Arc<TokenManager>, OpConfig) {
    let clients = MemoryStore::<ClientRegistration>::new();
    #[allow(deprecated)] // require_pkce (authkestra#273)
    clients
        .set(
            CLIENT_ID,
            ClientRegistration {
                client_id: CLIENT_ID.to_string(),
                client_secret_hash: None,
                redirect_uris: vec![REDIRECT.to_string()],
                grant_types: vec![GrantType::AuthorizationCode],
                scopes: vec!["profile".to_string()],
                require_pkce: true,
                allowed_audiences: vec![],
                token_endpoint_auth_method: None,
                jwks: None,
            },
            std::time::Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let codes = MemoryStore::<AuthorizationCode>::new();
    let mut code = AuthorizationCode::new(
        "the-code".to_string(),
        CLIENT_ID.to_string(),
        REDIRECT.to_string(),
        "profile".to_string(),
        Identity {
            provider_id: "fixture".to_string(),
            external_id: "user-1".to_string(),
            email: None,
            username: None,
            attributes: std::collections::HashMap::new(),
        },
        time::OffsetDateTime::now_utc() + time::Duration::seconds(60),
        false,
    );
    code.code_challenge = Some(CHALLENGE.to_string());
    code.code_challenge_method = Some("S256".to_string());
    codes
        .set("the-code", code, std::time::Duration::from_secs(60))
        .await
        .unwrap();
    let store = CompositeOpStore::new(
        clients,
        codes,
        MemoryStore::<RefreshToken>::new(),
        MemoryStore::<DeviceCodeSession>::new(),
    );
    (
        Arc::new(store),
        Arc::new(TokenManager::new(SECRET, None).expect("valid HMAC secret")),
        OpConfig {
            issuer: ISSUER.to_string(),
            scopes_supported: vec!["profile".to_string()],
            response_types_supported: vec!["code".to_string()],
            grant_types_supported: vec!["authorization_code".to_string()],
            id_token_signing_alg: "RS256".to_string(),
            authorization_code_ttl_secs: 60,
            access_token_ttl_secs: 3600,
            device_code_ttl_secs: 600,
            token_exchange_enabled: false,
        },
    )
}

fn form() -> String {
    format!(
        "grant_type=authorization_code&code=the-code&client_id={CLIENT_ID}\
         &redirect_uri={REDIRECT}&code_verifier={VERIFIER}"
    )
}

fn access_claims(token: &str) -> serde_json::Value {
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    v.validate_aud = false;
    jsonwebtoken::decode::<serde_json::Value>(
        token,
        &jsonwebtoken::DecodingKey::from_secret(SECRET).expect("key"),
        &v,
    )
    .expect("signature verifies")
    .claims
}

#[derive(Clone)]
struct AppState {
    op_store: Arc<dyn CloneableOpStore>,
    tokens: Arc<TokenManager>,
    config: OpConfig,
}

impl FromRef<AppState> for Result<Arc<dyn CloneableOpStore>, AxumError> {
    fn from_ref(state: &AppState) -> Self {
        Ok(state.op_store.clone())
    }
}

impl FromRef<AppState> for Result<Arc<TokenManager>, AxumError> {
    fn from_ref(state: &AppState) -> Self {
        Ok(state.tokens.clone())
    }
}

impl FromRef<AppState> for OpConfig {
    fn from_ref(state: &AppState) -> Self {
        state.config.clone()
    }
}

async fn app(provider: Option<Arc<dyn PreSignClaimsProvider>>) -> Router {
    let (op_store, tokens, config) = state().await;
    let router = Router::new()
        .route("/token", post(axum_token_handler::<AppState>))
        .with_state(AppState {
            op_store,
            tokens,
            config,
        });
    match provider {
        Some(p) => router.layer(Extension(p)),
        None => router,
    }
}

async fn exchange(app: Router) -> serde_json::Value {
    let resp = app
        .oneshot(
            Request::post("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn a_layered_provider_enriches_the_access_token() {
    let body = exchange(app(Some(Arc::new(Claims))).await).await;
    let claims = access_claims(body["access_token"].as_str().unwrap());
    assert_eq!(claims["membership"], "gold");
    assert_eq!(claims["sub"], "user-1");
}

#[tokio::test]
async fn without_a_provider_the_token_is_unchanged() {
    let body = exchange(app(None).await).await;
    let claims = access_claims(body["access_token"].as_str().unwrap());
    assert!(claims.get("membership").is_none());
}
