# authkestra

[![Crates.io](https://img.shields.io/crates/v/authkestra.svg)](https://crates.io/crates/authkestra)
[![Docs.rs](https://docs.rs/authkestra/badge.svg)](https://docs.rs/authkestra)
[![CI](https://github.com/Authkestra/authkestra/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Authkestra/authkestra/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/authkestra.svg)](https://github.com/Authkestra/authkestra/blob/main/LICENSE-MIT)

Auth bugs in Rust backends usually show up at runtime: a session call with no store behind it, a callback with no CSRF state, a provider that was never registered. With `authkestra`, a wrong auth setup does not compile.

This crate is the facade for the Authkestra workspace. It runs in-process on Axum or Actix Web, uses your own UI and database, and needs no hosted service.

- Typestate builder: methods for components you have not configured do not exist.
- Sign-in: GitHub, Google, Discord, or any OIDC provider, plus passkeys, TOTP, magic links, email/SMS codes, and recovery codes.
- Your database, your schema: trait-based stores (`KvStore`, `SessionStore`, `CredentialStore`, `OpStore`), with memory, Redis, and SQL (`sqlx`) backends included.
- Become your own identity provider with `authkestra::op`.
- AI agent approvals: risky MCP tool calls require a passkey approval bound to the exact arguments.
- Modular Cargo features: compile only the providers, flows, and stores you use.

## Quick start

The fastest way to set up Authkestra is the `ak` CLI (`authkestra-cli`):

```sh
cargo install authkestra-cli
ak new my-app        # scaffold a new runnable project
ak init              # wire auth into an existing crate
ak add               # add auth methods or stores later
```

Or add the facade crate directly to `Cargo.toml`:

```toml
[dependencies]
# Axum web application with GitHub OAuth and in-memory store
authkestra = { version = "0.16", features = ["axum", "github", "memory"] }
```

For an MCP server protecting AI agent tool calls:

```toml
[dependencies]
authkestra = { version = "0.16", features = ["axum", "mcp", "webauthn", "memory"] }
```

### Web application authentication (Axum + OAuth)

```rust,ignore
use authkestra::core::{OAuth2Flow, SessionStore};
use authkestra::providers::github::GithubProvider;
use authkestra::store::memory::MemoryStore;
use authkestra::Authkestra;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let client_id = std::env::var("GITHUB_CLIENT_ID").unwrap();
    let client_secret = std::env::var("GITHUB_CLIENT_SECRET").unwrap();
    let redirect_uri = "http://localhost:3000/auth/github/callback".to_string();

    let github_provider = GithubProvider::new(client_id, client_secret, redirect_uri);
    let session_store: Arc<dyn SessionStore> = Arc::new(MemoryStore::default());

    let auth_engine = Authkestra::builder()
        .provider(OAuth2Flow::new(github_provider))
        .session_store(session_store)
        .build();
}
```

### AI agent MCP tool guard (`authkestra::mcp`)

Define tools that require a fresh passkey approval bound to the exact JCS-canonicalized arguments:

```rust,ignore
use authkestra::core::auth::ReproofRequirement;
use authkestra::mcp::{McpSecurityTier, ToolCallResult, ToolContext, ToolDefinition};
use serde_json::json;

let transfer_tool = ToolDefinition::new(
    "execute_transfer",
    json!({
        "type": "object",
        "properties": {
            "recipient": { "type": "string" },
            "amount": { "type": "number" }
        },
        "required": ["recipient", "amount"]
    }),
    McpSecurityTier::human_approved(
        vec!["scope:transfer"],
        ReproofRequirement::new(60).require_step_up(true),
        120,
    ),
    |args, ctx: ToolContext| async move {
        let recipient = args["recipient"].as_str().unwrap_or("unknown");
        let amount = args["amount"].as_f64().unwrap_or(0.0);
        let approver = ctx
            .approver_identity
            .map(|i| i.external_id)
            .unwrap_or_else(|| "unrecorded".to_string());

        Ok(ToolCallResult::text(format!(
            "Executed transfer of ${amount:.2} to {recipient} (approved by {approver})."
        )))
    },
)
.with_description("Executes a fund transfer. Requires scope:transfer and passkey step-up approval.");
```

See the full runnable example at [`axum_mcp_server.rs`](https://github.com/Authkestra/authkestra/blob/main/crates/authkestra/examples/axum_mcp_server.rs):

```sh
cargo run -p authkestra --example axum_mcp_server --all-features
```

Browse all runnable examples under [`crates/authkestra/examples/`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra/examples).

## Security

Report vulnerabilities privately as described in [SECURITY.md](https://github.com/Authkestra/authkestra/blob/main/SECURITY.md). No independent third-party audit has been performed yet; the repository has been through an automated CodeRabbit Deep Scan, and CI enforces `cargo deny`, an 84% line coverage gate, and store conformance tests (`authkestra-store-testsuite`).

## Feature flags

| Feature | Category | Description |
| --- | --- | --- |
| `full` | Meta | Enables engine, OIDC, OP, MCP, passkeys, TOTP, and providers. Excludes storage backends and TLS choices. |
| `mcp` | AI / Agent | Embedded MCP security guard, RFC 8785 JCS parameter binding, HITL step-up approval, and encrypted token vault. |
| `engine` | Core | Core authentication engine orchestrator, flows, sessions, and credentials. |
| `oidc` | Protocols | OpenID Connect discovery caching, ID token validation, and client flow. |
| `resource` | Protocols | OAuth 2.0 / 2.1 resource server verification (JWT validation, scope checks, DPoP). |
| `op` | Protocols | OpenID Connect Provider / Authorization Server implementation. |
| `devsig` | Protocols | Device-bound signature authentication (proof-of-possession). |
| `ssf` | Protocols | Shared Signals Framework and CAEP event ingestion. |
| `policy` | Authorization | Proof-of-concept AWS Cedar authorization policy engine. |
| `axum` | Framework | Axum adapter (`authkestra-axum`) with extractors and MCP router. |
| `actix` | Framework | Actix Web adapter (`authkestra-actix`) with `ActixState` macro and MCP scope. |
| `github` | Providers | Pre-configured GitHub OAuth 2.0 provider. |
| `google` | Providers | Pre-configured Google OpenID Connect provider. |
| `discord` | Providers | Pre-configured Discord OAuth 2.0 provider. |
| `webauthn` | Auth methods | Passkeys and WebAuthn hardware security keys. |
| `totp` | Auth methods | Time-based One-Time Passwords (RFC 6238). |
| `magic-link` | Auth methods | Passwordless email login links. |
| `otp` | Auth methods | Numeric email/SMS one-time codes. |
| `recovery-codes` | Auth methods | Factor-agnostic backup lookup codes (NIST SP 800-63B). |
| `captcha` | Security | Cloudflare Turnstile and Google reCAPTCHA v3 bot protection. |
| `memory` | Storage | In-memory store for development and testing. |
| `redis` | Storage | Redis session and token store. |
| `sql-postgres` | Storage | PostgreSQL store backed by SQLx. |
| `sql-sqlite` | Storage | SQLite store backed by SQLx. |
| `sql-mysql` | Storage | MySQL / MariaDB store backed by SQLx. |
| `rustls-aws-lc-rs` | TLS | Default. Rustls with `aws-lc-rs` crypto provider. |
| `rustls-no-provider` | TLS | Rustls without crypto provider (install `ring` manually). |

## Choosing a TLS backend

Authkestra needs a TLS backend to call identity providers and token endpoints over HTTPS:

| Feature | Description |
| --- | --- |
| `rustls-aws-lc-rs` | Default. Rustls backed by `aws-lc-rs`. Compiles C and assembly, so it needs a C toolchain. |
| `rustls-no-provider` | Pure-Rust builds (`ring`), `*-unknown-linux-musl`, or `cargo-deny` policies that ban `aws-lc-rs`. |

## AI discoverability and agent skills

- Agent index: [`https://authkestra.com/llms.txt`](https://authkestra.com/llms.txt)
- Full API documentation: [`https://docs.authkestra.com/llms-full.txt`](https://docs.authkestra.com/llms-full.txt)
- Agent skills: [`https://github.com/Authkestra/skills`](https://github.com/Authkestra/skills)

## License

Dual-licensed under [MIT](https://github.com/Authkestra/authkestra/blob/main/LICENSE-MIT) or [Apache 2.0](https://github.com/Authkestra/authkestra/blob/main/LICENSE-APACHE) at your option.
