use authkestra_engine::{
    auth::state::Identity,
    store::{memory::MemoryStore, KvStore},
    token::TokenManager,
};
use authkestra_op::{
    handlers::{
        handle_authorize, handle_token, AuthorizeOutcome, AuthorizeRequest, TokenErrorResponse,
        TokenRequest, TokenResponse,
    },
    store::CompositeOpStore,
    ClientRegistration, GrantType, OpConfig, OpStore,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};
use std::{collections::HashMap, process::Command, time::Duration};
use url::Url;

const ISSUER: &str = "https://issuer.example.test";
const CLIENT: &str = "claims-demo";
const OTHER: &str = "other-demo";
const REDIRECT: &str = "https://client.example.test/callback";
const STATE: &str = "synthetic-state";
const NONCE: &str = "synthetic-nonce";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Application-owned synthetic authenticated user.
struct AuthenticatedUser {
    subject: String,
}

fn synthetic_login() -> AuthenticatedUser {
    AuthenticatedUser {
        subject: "synthetic-user".into(),
    }
}

fn identity(user: AuthenticatedUser) -> Identity {
    Identity {
        provider_id: "claims-fixture".into(),
        external_id: user.subject,
        email: None,
        username: None,
        attributes: HashMap::new(),
    }
}

struct Fixture {
    config: OpConfig,
    store: Box<dyn OpStore>,
    tokens: TokenManager,
}

impl Fixture {
    async fn new_with_hook(
        issuer: &str,
        redirect: &str,
        hook: Option<authkestra_op::store::PreSignHook>,
    ) -> Self {
        let clients = MemoryStore::<ClientRegistration>::new();
        for client_id in [CLIENT, OTHER] {
            #[allow(deprecated)]
            let registration = ClientRegistration {
                client_id: client_id.into(),
                client_secret_hash: None,
                redirect_uris: vec![redirect.into()],
                grant_types: vec![GrantType::AuthorizationCode],
                scopes: vec!["openid".into(), "profile".into()],
                require_pkce: true,
                allowed_audiences: vec![],
                token_endpoint_auth_method: None,
                jwks: None,
            };
            assert!(
                clients
                    .set(client_id, registration, Duration::from_secs(3600))
                    .await
                    .is_ok(),
                "register synthetic client"
            );
        }
        let store = CompositeOpStore::new(
            clients,
            MemoryStore::<authkestra_op::code::AuthorizationCode>::new(),
            MemoryStore::<authkestra_op::refresh::RefreshToken>::new(),
            MemoryStore::<authkestra_op::device::DeviceCodeSession>::new(),
        );
        let store = match hook {
            Some(hook) => store.with_pre_sign_hook(hook),
            None => store,
        };
        let config = OpConfig {
            issuer: issuer.into(),
            scopes_supported: vec!["openid".into(), "profile".into(), "admin".into()],
            response_types_supported: vec!["code".into()],
            grant_types_supported: vec!["authorization_code".into()],
            id_token_signing_alg: "RS256".into(),
            authorization_code_ttl_secs: 60,
            access_token_ttl_secs: 300,
            device_code_ttl_secs: 600,
            token_exchange_enabled: false,
        };
        // Ephemeral test key, never written to disk or printed.
        let key = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("OpenSSL available");
        assert!(key.status.success(), "generate fixture signing key");
        let tokens = TokenManager::new_asymmetric(
            &key.stdout,
            Some(issuer.into()),
            Some("ephemeral-test-key".into()),
        )
        .expect("construct token manager");
        Self {
            config,
            store: Box::new(store),
            tokens,
        }
    }

    async fn authorize(&mut self, req: AuthorizeRequest) -> AuthorizeOutcome {
        handle_authorize(
            req,
            identity(synthetic_login()),
            &self.config,
            self.store.as_mut(),
        )
        .await
    }

    async fn code(&mut self) -> String {
        let outcome = self.authorize(request()).await;
        let AuthorizeOutcome::Redirect(location) = outcome else {
            panic!("expected successful redirect");
        };
        let url = Url::parse(&location).expect("valid redirect location");
        assert_eq!(url.origin(), Url::parse(REDIRECT).unwrap().origin());
        assert_eq!(url.path(), "/callback");
        let parameters: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(parameters.get("state").map(String::as_str), Some(STATE));
        assert!(
            !parameters.contains_key("error"),
            "unexpected authorization error"
        );
        parameters.get("code").expect("authorization code").clone()
    }

    async fn exchange(
        &mut self,
        code: &str,
        client: &str,
        redirect: &str,
        verifier: Option<&str>,
    ) -> Result<TokenResponse, TokenErrorResponse> {
        let mut req = TokenRequest::new("authorization_code".into());
        req.code = Some(code.into());
        req.client_id = Some(client.into());
        req.redirect_uri = Some(redirect.into());
        req.code_verifier = verifier.map(str::to_owned);
        handle_token(req, None, &self.config, self.store.as_mut(), &self.tokens).await
    }
}

fn request() -> AuthorizeRequest {
    serde_json::from_value(json!({
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": "openid profile",
        "state": STATE,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "nonce": NONCE
    }))
    .expect("synthetic authorization request")
}

fn rejected(result: Result<TokenResponse, TokenErrorResponse>) {
    match result {
        Err(err) => assert_eq!(err.error, "invalid_grant"),
        Ok(_) => panic!("invalid grant unexpectedly issued tokens"),
    }
}

fn verify_claims(tokens: &TokenManager, token: &str) -> Value {
    let jwk = tokens.public_jwk().expect("public key");
    let key = DecodingKey::from_rsa_components(
        jwk.n.as_deref().expect("public modulus"),
        jwk.e.as_deref().expect("public exponent"),
    )
    .expect("key");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    decode::<Value>(token, &key, &validation)
        .expect("public-key verification")
        .claims
}

#[tokio::test]
async fn presign_hook_runs_only_after_validation_and_keeps_token_kinds_separate() {
    use authkestra_op::store::{PreSignClaims, PreSignHook};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let hook: PreSignHook = Arc::new(move |subject, client, scope| {
        let count = count.clone();
        Box::pin(async move {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            assert_eq!(subject, "synthetic-user");
            assert_eq!(client, CLIENT);
            assert_eq!(scope, "openid profile");
            Ok(PreSignClaims {
                access: HashMap::from([("membership".into(), json!("gold"))]),
                id: HashMap::from([("display_tier".into(), json!("gold"))]),
            })
        })
    });
    let mut f = Fixture::new_with_hook(ISSUER, REDIRECT, Some(hook)).await;
    let wrong = f.code().await;
    rejected(
        f.exchange(&wrong, CLIENT, REDIRECT, Some("incorrect-verifier"))
            .await,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let code = f.code().await;
    let response = f
        .exchange(&code, CLIENT, REDIRECT, Some(VERIFIER))
        .await
        .expect("valid exchange");
    let access = verify_claims(&f.tokens, &response.access_token);
    let id = verify_claims(&f.tokens, response.id_token.as_ref().unwrap());
    assert_eq!(access["membership"], "gold");
    assert!(access.get("display_tier").is_none());
    assert_eq!(id["display_tier"], "gold");
    assert!(id.get("membership").is_none());
    assert_eq!(id["nonce"], NONCE);
    assert_eq!(access["sub"], "synthetic-user");
    assert_eq!(access["client_id"], CLIENT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn presign_hook_errors_and_reserved_claim_collisions_fail_closed() {
    use authkestra_op::store::{PreSignClaims, PreSignHook};
    use std::sync::Arc;
    for reserved in [
        None,
        Some("iss"),
        Some("cnf"),
        Some("nonce"),
        Some("amr"),
        Some("client_id"),
    ] {
        let hook: PreSignHook = Arc::new(move |_, _, _| {
            Box::pin(async move {
                let Some(name) = reserved else {
                    return Err(authkestra_op::store::PreSignClaimsError);
                };
                Ok(PreSignClaims {
                    access: HashMap::from([("membership".into(), json!("gold"))]),
                    id: HashMap::from([(name.into(), json!("forbidden"))]),
                })
            })
        });
        let mut f = Fixture::new_with_hook(ISSUER, REDIRECT, Some(hook)).await;
        let code = f.code().await;
        let result = f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await;
        assert_eq!(
            result.expect_err("must not return tokens").error,
            "server_error"
        );
        rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
    }
}
