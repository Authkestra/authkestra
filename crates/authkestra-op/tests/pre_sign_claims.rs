use async_trait::async_trait;
use authkestra_engine::{
    auth::state::Identity,
    store::{memory::MemoryStore, KvStore},
    token::TokenManager,
};
use authkestra_op::{
    handlers::{
        handle_authorize, handle_token, handle_token_with_pre_sign_claims, AuthorizeOutcome,
        AuthorizeRequest, TokenErrorResponse, TokenRequest, TokenResponse,
    },
    store::CompositeOpStore,
    ClientRegistration, GrantType, OpConfig, OpStore, PreSignClaims, PreSignClaimsError,
    PreSignClaimsProvider, PreSignContext, PreSignGrant,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::Write,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use url::Url;

const ISSUER: &str = "https://issuer.example.test";
const CLIENT: &str = "claims-demo";
const REDIRECT: &str = "https://client.example.test/callback";
const STATE: &str = "synthetic-state";
const NONCE: &str = "synthetic-nonce";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
// Synthetic HS256 secret: tokens are verified independently of the OP with
// jsonwebtoken; no key material is generated or shelled out for.
const SECRET: &[u8] = b"synthetic-pre-sign-test-secret-32b";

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

/// A provider whose behaviour each test supplies as a closure.
struct FnProvider<F>(F);

#[async_trait]
impl<F> PreSignClaimsProvider for FnProvider<F>
where
    F: Fn(&PreSignContext<'_>) -> Result<PreSignClaims, PreSignClaimsError> + Send + Sync,
{
    async fn pre_sign_claims(
        &self,
        ctx: &PreSignContext<'_>,
    ) -> Result<PreSignClaims, PreSignClaimsError> {
        tokio::task::yield_now().await;
        (self.0)(ctx)
    }
}

fn provider<F>(f: F) -> Arc<dyn PreSignClaimsProvider>
where
    F: Fn(&PreSignContext<'_>) -> Result<PreSignClaims, PreSignClaimsError> + Send + Sync + 'static,
{
    Arc::new(FnProvider(f))
}

struct Fixture {
    config: OpConfig,
    store: Box<dyn OpStore>,
    tokens: TokenManager,
    provider: Option<Arc<dyn PreSignClaimsProvider>>,
    scope: &'static str,
}

impl Fixture {
    async fn new(provider: Option<Arc<dyn PreSignClaimsProvider>>) -> Self {
        Self::with_scope(provider, "openid profile").await
    }

    async fn with_scope(
        provider: Option<Arc<dyn PreSignClaimsProvider>>,
        scope: &'static str,
    ) -> Self {
        let clients = MemoryStore::<ClientRegistration>::new();
        #[allow(deprecated)]
        let registration = ClientRegistration {
            client_id: CLIENT.into(),
            client_secret_hash: None,
            redirect_uris: vec![REDIRECT.into()],
            grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            scopes: vec!["openid".into(), "profile".into(), "offline_access".into()],
            require_pkce: true,
            allowed_audiences: vec![],
            token_endpoint_auth_method: None,
            jwks: None,
        };
        assert!(
            clients
                .set(CLIENT, registration, Duration::from_secs(3600))
                .await
                .is_ok(),
            "register synthetic client"
        );
        let store = CompositeOpStore::new(
            clients,
            MemoryStore::<authkestra_op::code::AuthorizationCode>::new(),
            MemoryStore::<authkestra_op::refresh::RefreshToken>::new(),
            MemoryStore::<authkestra_op::device::DeviceCodeSession>::new(),
        );
        let config = OpConfig {
            issuer: ISSUER.into(),
            scopes_supported: vec!["openid".into(), "profile".into(), "offline_access".into()],
            response_types_supported: vec!["code".into()],
            grant_types_supported: vec!["authorization_code".into()],
            id_token_signing_alg: "RS256".into(),
            authorization_code_ttl_secs: 60,
            access_token_ttl_secs: 300,
            device_code_ttl_secs: 600,
            token_exchange_enabled: false,
        };
        let tokens =
            TokenManager::new(SECRET, Some(ISSUER.into())).expect("construct token manager");
        Self {
            config,
            store: Box::new(store),
            tokens,
            provider,
            scope,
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
        let outcome = self.authorize(request(self.scope)).await;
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
        handle_token_with_pre_sign_claims(
            req,
            None,
            &self.config,
            self.store.as_mut(),
            &self.tokens,
            None,
            None,
            self.provider.clone(),
        )
        .await
    }
}

fn request(scope: &str) -> AuthorizeRequest {
    serde_json::from_value(json!({
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": scope,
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

fn verify_claims(token: &str) -> Value {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    decode::<Value>(
        token,
        &DecodingKey::from_secret(SECRET).expect("key"),
        &validation,
    )
    .expect("independent signature verification")
    .claims
}

async fn exchange_once(f: &mut Fixture) -> Result<TokenResponse, TokenErrorResponse> {
    let code = f.code().await;
    f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await
}

#[tokio::test]
async fn provider_runs_only_after_validation_and_keeps_token_kinds_separate() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let p = provider(move |ctx| {
        count.fetch_add(1, Ordering::SeqCst);
        assert_eq!(ctx.grant(), PreSignGrant::AuthorizationCode);
        assert_eq!(ctx.subject(), "synthetic-user");
        assert_eq!(ctx.provider_id(), "claims-fixture");
        assert_eq!(ctx.client_id(), CLIENT);
        assert!(ctx.has_scope("openid") && ctx.has_scope("profile"));
        assert!(!ctx.has_scope("admin"));
        assert_eq!(ctx.audiences(), [CLIENT.to_string()]);
        Ok(PreSignClaims::new()
            .with_access_claim("membership", json!("gold"))
            .with_id_claim("display_tier", json!("gold")))
    });
    let mut f = Fixture::new(Some(p)).await;
    let wrong = f.code().await;
    rejected(
        f.exchange(&wrong, CLIENT, REDIRECT, Some("incorrect-verifier"))
            .await,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0, "not called before PKCE");
    let code = f.code().await;
    let response = f
        .exchange(&code, CLIENT, REDIRECT, Some(VERIFIER))
        .await
        .expect("valid exchange");
    let access = verify_claims(&response.access_token);
    let id = verify_claims(response.id_token.as_ref().unwrap());
    assert_eq!(access["membership"], "gold");
    assert!(access.get("display_tier").is_none());
    assert_eq!(id["display_tier"], "gold");
    assert!(id.get("membership").is_none());
    assert_eq!(id["nonce"], NONCE);
    assert_eq!(access["sub"], "synthetic-user");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "replayed code not enriched"
    );
}

#[tokio::test]
async fn without_a_provider_tokens_are_unchanged() {
    let mut f = Fixture::new(None).await;
    let response = exchange_once(&mut f).await.expect("exchange");
    let access = verify_claims(&response.access_token);
    assert!(access.get("membership").is_none());
    assert!(response.id_token.is_some());
}

#[tokio::test]
async fn provider_errors_and_protected_or_reserved_claims_fail_closed() {
    let protected = [
        "iss",
        "sub",
        "aud",
        "cnf",
        "nonce",
        "amr",
        "client_id",
        "email",
        "name",
        "email_verified",
        "preferred_username",
        "",
        "did",
        "principal_type",
        "att",
        "jti",
        "exp",
        "iat",
        "nbf",
        "scope",
        "ISS",
        "Email",
    ];
    for name in protected {
        for on_access in [true, false] {
            let p = provider(move |_| {
                let c = PreSignClaims::new().with_access_claim("membership", json!("gold"));
                Ok(if on_access {
                    c.with_access_claim(name, json!("forbidden"))
                } else {
                    c.with_id_claim(name, json!("forbidden"))
                })
            });
            let mut f = Fixture::new(Some(p)).await;
            let code = f.code().await;
            let err = f
                .exchange(&code, CLIENT, REDIRECT, Some(VERIFIER))
                .await
                .expect_err("must not issue");
            assert_eq!(err.error, "server_error", "claim {name:?}");
            assert_eq!(err.error_description, "Failed to generate token");
            // The code was consumed before the provider ran: no replay.
            rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
        }
    }
    let p = provider(|_| Err(PreSignClaimsError::provider("backend down")));
    let mut f = Fixture::new(Some(p)).await;
    let err = exchange_once(&mut f).await.expect_err("must not issue");
    assert_eq!(err.error, "server_error");
}

#[tokio::test]
async fn id_claims_without_openid_fail_closed_but_access_claims_work() {
    let p = provider(|_| Ok(PreSignClaims::new().with_id_claim("display_tier", json!("gold"))));
    let mut f = Fixture::with_scope(Some(p), "profile").await;
    let err = exchange_once(&mut f).await.expect_err("must not issue");
    assert_eq!(err.error, "server_error");

    let p = provider(|ctx| {
        assert!(!ctx.has_scope("openid"));
        Ok(PreSignClaims::new().with_access_claim("membership", json!("gold")))
    });
    let mut f = Fixture::with_scope(Some(p), "profile").await;
    let response = exchange_once(&mut f).await.expect("exchange");
    assert!(response.id_token.is_none());
    assert_eq!(verify_claims(&response.access_token)["membership"], "gold");
}

#[tokio::test]
async fn refresh_issued_tokens_do_not_reapply_provider_claims() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let p = provider(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(PreSignClaims::new().with_access_claim("membership", json!("gold")))
    });
    let mut f = Fixture::with_scope(Some(p), "openid offline_access").await;
    let response = exchange_once(&mut f).await.expect("exchange");
    assert_eq!(verify_claims(&response.access_token)["membership"], "gold");
    let mut req = TokenRequest::new("refresh_token".into());
    req.refresh_token = response.refresh_token.clone();
    req.client_id = Some(CLIENT.into());
    let refreshed = handle_token_with_pre_sign_claims(
        req,
        None,
        &f.config,
        f.store.as_mut(),
        &f.tokens,
        None,
        None,
        f.provider.clone(),
    )
    .await
    .expect("refresh");
    // Documented limitation: only authorization_code consults the provider.
    assert!(verify_claims(&refreshed.access_token)
        .get("membership")
        .is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

// A process-wide subscriber installed once, writing to a per-thread buffer:
// per-test `set_default` guards race with tracing's callsite-interest cache
// when other tests run on other threads.
thread_local! {
    static SINK: std::cell::RefCell<Option<Arc<Mutex<Vec<u8>>>>> =
        const { std::cell::RefCell::new(None) };
}

#[derive(Clone, Copy)]
struct ThreadSink;

impl Write for ThreadSink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        SINK.with(|s| {
            if let Some(buf) = s.borrow().as_ref() {
                buf.lock().unwrap().extend_from_slice(b);
            }
        });
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadSink {
    type Writer = ThreadSink;
    fn make_writer(&'a self) -> ThreadSink {
        *self
    }
}

fn capture() -> Arc<Mutex<Vec<u8>>> {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_writer(ThreadSink)
            .with_max_level(tracing::Level::TRACE)
            .without_time()
            .with_ansi(false)
            .try_init();
    });
    let buf = Arc::new(Mutex::new(Vec::new()));
    SINK.with(|s| *s.borrow_mut() = Some(buf.clone()));
    buf
}

#[tokio::test]
async fn failures_log_diagnostics_at_error_without_claim_values() {
    let buf = capture();
    let p =
        provider(
            |_| Ok(PreSignClaims::new().with_access_claim("sub", json!("super-secret-value"))),
        );
    let mut f = Fixture::new(Some(p)).await;
    let err = exchange_once(&mut f).await.expect_err("must not issue");
    assert_eq!(err.error_description, "Failed to generate token");

    let p = provider(|_| Err(PreSignClaimsError::provider("backend down")));
    let mut f = Fixture::new(Some(p)).await;
    exchange_once(&mut f).await.expect_err("must not issue");

    let log = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("ERROR"),
        "contract violation logs at error: {log}"
    );
    assert!(log.contains("WARN"), "provider failure logs at warn: {log}");
    assert!(log.contains("\"sub\""), "names the colliding claim: {log}");
    assert!(log.contains("backend down"), "error chain logged: {log}");
    assert!(!log.contains("super-secret-value"), "claim value leaked");
}

#[tokio::test]
async fn plain_handle_token_never_consults_a_provider() {
    let mut f = Fixture::new(Some(provider(|_| {
        panic!("handle_token must not reach a provider")
    })))
    .await;
    let code = f.code().await;
    let mut req = TokenRequest::new("authorization_code".into());
    req.code = Some(code);
    req.client_id = Some(CLIENT.into());
    req.redirect_uri = Some(REDIRECT.into());
    req.code_verifier = Some(VERIFIER.into());
    handle_token(req, None, &f.config, f.store.as_mut(), &f.tokens)
        .await
        .expect("unchanged behaviour");
}
