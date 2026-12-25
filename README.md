<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/logo/mark-on-dark.svg">
  <img src="design/logo/mark-on-light.svg" alt="Authkestra" width="56" height="56">
</picture>

# Authkestra

[![CI](https://github.com/Authkestra/authkestra/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Authkestra/authkestra/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/Authkestra/authkestra/branch/main/graph/badge.svg)](https://codecov.io/gh/Authkestra/authkestra)
[![Crates.io](https://img.shields.io/crates/v/authkestra.svg)](https://crates.io/crates/authkestra)
[![Docs](https://docs.rs/authkestra/badge.svg)](https://docs.rs/authkestra)

Auth bugs in Rust backends usually show up at runtime: a session call with no store behind it, a callback with no CSRF state, a provider that was never registered. With Authkestra, a wrong auth setup does not compile.

It runs in-process on Axum or Actix Web. You bring your own UI and database, and no hosted service is involved.

- Typestate builder: methods for things you have not configured do not exist, so the compiler catches misconfiguration.
- Sign-in: GitHub, Google, Discord, or any OIDC provider, plus passkeys, TOTP, magic links, email/SMS codes, and recovery codes.
- Your database, your schema: trait-based stores (`KvStore`, `SessionStore`, `CredentialStore`, `OpStore`), with memory, Redis, and SQL (`sqlx`) included.
- Become your own identity provider with `authkestra-op`.
- AI agent approvals: risky MCP tool calls require a passkey approval bound to the exact arguments.
- Modular Cargo features: compile only the providers, flows, and stores you need.

## Quick start

The fastest way to wire Authkestra is the `ak` CLI (`authkestra-cli`):

```sh
cargo install authkestra-cli
ak new my-app        # scaffold a new runnable project
ak init              # wire auth into an existing crate
ak add               # add auth methods or stores later
```

Run `ak features` if you only want the exact `cargo add authkestra --features ...` command.

To add the crate by hand, use the `authkestra` facade in `Cargo.toml`. It re-exports the sub-crates behind feature flags so you manage one dependency:

```toml
[dependencies]
authkestra = { version = "0.16", features = ["axum", "github", "memory"] }
```

Individual sub-crates can also be depended on directly if you prefer.

```rust,ignore
use authkestra::core::{OAuth2Flow, SessionStore};
use authkestra::providers::github::GithubProvider;
use authkestra::store::memory::MemoryStore;
use authkestra::Authkestra;
use std::sync::Arc;

let github_provider = GithubProvider::new(client_id, client_secret, redirect_uri);
let session_store: Arc<dyn SessionStore> = Arc::new(MemoryStore::default());

let auth_engine = Authkestra::builder()
    .provider(OAuth2Flow::new(github_provider))
    .session_store(session_store)
    .build();
```

## Examples

Every runnable example lives in the facade crate under [`crates/authkestra/examples/`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra/examples), so a single `cargo run -p authkestra --example <name>` covers both frameworks. Each example's module docs list the environment variables it needs.

| Example | Command |
| --- | --- |
| Axum basic setup | `cargo run -p authkestra --example axum_basic_setup --all-features` |
| Actix basic setup | `cargo run -p authkestra --example actix_basic_setup --all-features` |
| Axum with GitHub OAuth | `cargo run -p authkestra --example axum_oauth2_github --all-features` |
| Axum with Google OIDC | `cargo run -p authkestra --example axum_oidc_google --all-features` |
| Axum stateless OAuth (JWT callback) | `cargo run -p authkestra --example axum_oauth_stateless --all-features` |
| Axum with Redis session | `cargo run -p authkestra --example axum_session_redis --all-features` |
| Axum resource server | `cargo run -p authkestra --example axum_resource_server --all-features` |
| Axum OP server | `cargo run -p authkestra --example axum_op_server --all-features` |
| Axum OP server on SQLx | `cargo run -p authkestra --example axum_op_server_sqlx --all-features` |
| Axum OP server with device attestation | `cargo run -p authkestra --example axum_op_server_attestation --features full` |
| Axum MFA server (TOTP + WebAuthn) | `cargo run -p authkestra --example axum_mfa_server --all-features` |
| Axum device-bound signatures | `cargo run -p authkestra --example axum_devsig --all-features` |
| Axum data-layer macros (`KvStore` derive) | `cargo run -p authkestra --example axum_data_layer_macros --all-features` |
| Axum OP server with a custom grant | `cargo run -p authkestra --example axum_op_server_custom_grant --all-features` |
| Axum resource server with chained strategies | `cargo run -p authkestra --example axum_resource_server_strategy --all-features` |
| Axum MCP security server | `cargo run -p authkestra --example axum_mcp_server --all-features` |

Most of these have an Actix counterpart under the same name with the `actix_` prefix: `actix_basic_setup`, `actix_oauth2_github`, `actix_oidc_google`, `actix_oauth_stateless`, `actix_op_server`, `actix_op_server_sqlx`, `actix_op_server_custom_grant`, `actix_op_server_attestation`, `actix_resource_server_strategy`, and `actix_devsig`. Five scenarios are Axum-only today: `axum_mcp_server`, `axum_mfa_server`, `axum_session_redis`, `axum_data_layer_macros`, and `axum_resource_server`.

Four protocol-level examples live in `authkestra-engine` because they need no web framework:

- [Client Credentials Flow](https://github.com/Authkestra/authkestra/blob/main/crates/authkestra-engine/examples/client_credentials.rs): `cargo run -p authkestra-engine --example client_credentials`
- [Device Flow](https://github.com/Authkestra/authkestra/blob/main/crates/authkestra-engine/examples/device_flow.rs): `cargo run -p authkestra-engine --example device_flow`
- [SD-JWT (Selective Disclosure)](https://github.com/Authkestra/authkestra/blob/main/crates/authkestra-engine/examples/sd_jwt.rs): `cargo run -p authkestra-engine --example sd_jwt`
- [TOTP enrolment and verification](https://github.com/Authkestra/authkestra/blob/main/crates/authkestra-engine/examples/totp_webauthn.rs) (named `totp_webauthn`, exercises the TOTP path only): `cargo run -p authkestra-engine --example totp_webauthn --features totp,sql-sqlite`

## Security

Report vulnerabilities privately through GitHub Security Advisories as described in [SECURITY.md](SECURITY.md). Do not open public issues for security bugs.

No independent third-party audit has been performed yet. The full repository has been through an automated CodeRabbit Deep Scan, and CI runs `cargo deny`, a minimum 84% line coverage gate (`cargo-llvm-cov`), and the shared store conformance suites in `authkestra-store-testsuite`.

## Features

Standards covered: OAuth 2.1, OpenID Connect (client and provider), WebAuthn/Passkeys, TOTP (RFC 6238), DPoP, SD-JWT, SSF/CAEP (RFC 8417), and MCP tool authorization (with RFC 8785 JCS and RFC 9728 metadata).

- **Unified core**: core concerns live in `authkestra-engine`, while `authkestra-axum` and `authkestra-actix` stay thin adapter crates.
- **Stateless OAuth**: OAuth `state` and `nonce` are stored in encrypted cookies instead of your database.
- **Cached OIDC discovery**: discovery documents are refreshed in background `tokio::spawn` tasks to avoid per-request key fetches.
- **Database agnostic**: Authkestra defines no user table and no `UserStore` trait. Data access goes through `KvStore`, `SessionStore`, `CredentialStore`, and `authkestra-op`'s `OpStore` so your application owns its own schema (see `docs/book/ch02-core-engine-and-identity.md`).
- **Strategy chaining**: combine token, session, basic, and custom authentication strategies in a single guard.
- **OpenID Connect Provider (OP)**: build an identity provider and authorization server with `authkestra-op`.
- **Session management**: built-in in-memory, Redis, and SQL (`sqlx`) backends.
- **Passwordless and MFA**: passkeys (WebAuthn), TOTP, magic links, email/SMS one-time codes, and recovery codes. Recovery codes are a factor-agnostic look-up secret authenticator (NIST SP 800-63B §5.1.2), so they work for accounts that never enrolled TOTP.
- **Re-proof gating**: enrolling a second factor requires a fresh proof of identity (`ReproofRequirement`), not just an active session. It is method-agnostic because Authkestra owns no password.
- **SD-JWT (Selective Disclosure)**: issue a single JWT with selectively disclosable claims (`draft-ietf-oauth-selective-disclosure-jwt`) so the holder chooses which claims to reveal per presentation.
- **AI agent and MCP tool security**: `authkestra-mcp` provides three-tier access control (`Public`, `Scoped`, `HumanApproved`), RFC 8785 JCS parameter binding, passkey/WebAuthn step-up approval, single-use `AtomicConsume` execution proofs, and AES-256-GCM downstream token brokering.

## Where Authkestra is heading

Authkestra is built as an embedded protocol engine meant to stay relevant five years out without taking over your user database or requiring an external IdP. On top of what ships in `v0.17`, the longer-term protocol track focuses on four areas:

- **Post-quantum crypto-agility**: protocol-layer ML-DSA tokens and PQC WebAuthn built on audited primitive crates (`RustCrypto`, `aws-lc-rs`) as W3C, FIDO, and IETF specs finalize. (WebAuthn Level 3 currently ships without PQC, and `webauthn-rs` has no ML-DSA hook yet.)
- **GNAP (RFC 9635) and Verifiable Credentials**: intent-driven grant negotiation, OIDC4VP, eIDAS 2.0 wallet interoperability, and unlinkable BBS+ proofs building on shipped SD-JWT support.
- **Full SSF/CAEP continuous trust**: adding Security Event Token transmission and risk-based session attenuation alongside the shipped push receiver.
- **High-assurance legacy migration engine**: dedicated one-way migration for legacy password hashes and SAML assertions onto passkeys and OIDC, verified against live databases (PostgreSQL, MySQL, SQLite) rather than mocks.

See the [Protocol Roadmap](https://docs.authkestra.com/concepts/roadmap/) and [`docs/roadmap.md`](docs/roadmap.md) for current status and upstream blockers.

## Workspace crates

| Crate | Description |
| --- | --- |
| [`authkestra`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra) | Primary facade. Re-exports the other crates behind features and hosts the runnable examples. |
| [`authkestra-cli`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-cli) | The `ak` CLI (`ak new`, `ak init`, `ak add`, `ak features`). |
| [`authkestra-engine`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-engine) | Foundational types, traits, and the `Engine` orchestrator. |
| [`authkestra-mcp`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-mcp) | Embedded MCP security guard, RFC 8785 JCS step-up approval, and encrypted downstream token vault. |
| [`authkestra-resource`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-resource) | Resource server enforcement and validation (JWT, DPoP, scopes). |
| [`authkestra-providers`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-providers) | OAuth provider implementations (GitHub, Google, Discord). |
| [`authkestra-axum`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-axum) | Axum integration, including `AuthSession` extractors. |
| [`authkestra-actix`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-actix) | Actix Web integration, including `ActixState` derive support. |
| [`authkestra-oidc`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-oidc) | OpenID Connect discovery and provider support. |
| [`authkestra-op`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-op) | OpenID Connect Provider (OP) implementation. |
| [`authkestra-devsig`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-devsig) | Device-bound signature authentication (proof-of-possession and issuer attestation). |
| [`authkestra-crypto-util`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-crypto-util) | Shared strict signature and key verification helpers used by `authkestra-op` and `authkestra-devsig`. |
| [`authkestra-policy`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-policy) | Proof of concept ([#21](https://github.com/Authkestra/authkestra/issues/21)): AWS Cedar authorization policies, not yet wired into any guard. |
| [`authkestra-ssf`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-ssf) | Shared Signals Framework: Security Event Token (RFC 8417) ingestion and CAEP events. |
| [`authkestra-store-sqlx`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-store-sqlx) | `OpStore` (and optional `devsig` `ReplayStore`) backed by `sqlx` (PostgreSQL, MySQL, SQLite). |
| [`authkestra-store-testsuite`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-store-testsuite) | Shared conformance suites so a third-party store backend can prove it honours the traits' atomicity contracts. |
| [`authkestra-macros`](https://github.com/Authkestra/authkestra/tree/main/crates/authkestra-macros) | Procedural macros for simplifying Authkestra integration. |

## Design principles

- **Typestate builder**: `Engine::builder()` exposes methods only when their prerequisites are present, turning misconfigurations into compile errors.
- **Trait objects for I/O paths**: `Box<dyn AuthMethod>` and similar trait objects keep compile times down without hurting I/O-bound paths.
- **Framework-agnostic core**: `authkestra-engine` has no web framework dependency. Axum and Actix adapters expose explicit extractors such as `AuthSession(session)`.
- **Explicit plugin traits**: extensions implement `AuthMethod` or `Flow` instead of relying on ordering-dependent middleware.
- **Tracing instrumentation**: handlers, endpoints, and branches emit `tracing` events so request flows are visible in production.

## AI agents and MCP security

When AI agents call backend tools through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/), ambient bearer tokens leave endpoints exposed to prompt injection, confused-deputy calls, and post-approval argument tampering.

`authkestra-mcp` adds four layers to embedded MCP servers:

1. **Three security tiers (`McpSecurityTier`)**:
   - `Public`: unauthenticated or optionally authenticated read-only tools (such as `echo` or `ping`).
   - `Scoped { required_scopes }`: protected by OAuth 2.1 / DPoP access tokens validated through `authkestra-resource`. Returns RFC 9728 `WWW-Authenticate` headers with resource discovery endpoints.
   - `HumanApproved { required_scopes, reproof, approval_ttl_secs }`: high-risk operations (such as transfers or destructive writes) that require human-in-the-loop cryptographic approval.
2. **Parameter binding (RFC 8785 JCS + SHA-256)**:
   Tool arguments are canonicalized with JCS and hashed into a SHA-256 challenge digest over `(session_id, tool_name, jcs_arguments, expires_at)`. Changing any argument after approval causes verification to fail.
3. **Hardware-backed step-up approval**:
   Human approval checks `ReproofRequirement` (passkeys/WebAuthn, TOTP, or device-bound signatures) for freshness before minting a single-use `AtomicConsume` execution proof.
4. **Encrypted downstream token vault (`EncryptedKvTokenVault`)**:
   Downstream OAuth tokens are encrypted at rest with AES-256-GCM. Tool handlers resolve scoped credentials through `ToolContext`, keeping raw tokens and refresh tokens out of LLM prompts.

## AI discoverability and agent skills

- Machine-readable docs index: [`https://authkestra.com/llms.txt`](https://authkestra.com/llms.txt)
- Full API and typestate reference: [`https://docs.authkestra.com/llms-full.txt`](https://docs.authkestra.com/llms-full.txt)
- Agent skills for Antigravity, Claude Code, and Roo Code: [`https://github.com/Authkestra/skills`](https://github.com/Authkestra/skills)

## Feature flags

| Category | Feature flag | Description |
| --- | --- | --- |
| All capabilities | `full` | Enables engine, OIDC, OP, MCP, webauthn, TOTP, devsig, SSF, policy, and all providers. Excludes storage backends and TLS choices. |
| AI / MCP | `mcp` | Embedded MCP security guard, RFC 8785 JCS parameter binding, HITL step-up approval, and encrypted downstream token vault. |
| Core and protocols | `engine` | Core authentication engine orchestrator, flows, sessions, and credentials. |
| | `oidc` | OpenID Connect client, discovery caching, and ID token validation. |
| | `resource` | OAuth 2.0 / 2.1 resource server verification (JWT validation, scope checks, DPoP). |
| | `op` | OpenID Connect Provider / Authorization Server implementation. |
| | `devsig` | Device-bound signature authentication (proof-of-possession). |
| | `ssf` | Shared Signals Framework and CAEP event ingestion. |
| | `policy` | Proof-of-concept AWS Cedar authorization policy engine. |
| Frameworks | `axum` | Axum adapter (`authkestra-axum`) with extractors and middleware. |
| | `actix` | Actix Web adapter (`authkestra-actix`) with `ActixState` derive and extractors. |
| OAuth providers | `github`, `google`, `discord` | Pre-configured OAuth 2.0 / OIDC provider clients. |
| Authentication | `webauthn` | Passkeys and WebAuthn hardware security keys. |
| | `totp` | Time-based One-Time Passwords (RFC 6238). |
| | `magic-link` | Passwordless email login links. |
| | `otp` | Short numeric email/SMS one-time codes. |
| | `recovery-codes` | Factor-agnostic backup lookup codes (NIST SP 800-63B). |
| | `captcha` | Cloudflare Turnstile and Google reCAPTCHA v3 bot protection. |
| Storage backends | `memory` | In-memory store for development and testing. |
| | `redis` | Redis session and token store. |
| | `sql-postgres` | PostgreSQL storage backend via SQLx. |
| | `sql-sqlite` | SQLite storage backend via SQLx. |
| | `sql-mysql` | MySQL / MariaDB storage backend via SQLx. |
| TLS provider | `rustls-aws-lc-rs` | Default. Rustls backed by `aws-lc-rs`. |
| | `rustls-no-provider` | Rustls without a default crypto provider (install `ring` or a custom provider). |

## Choosing a TLS backend

Authkestra talks to identity providers over HTTPS, so it needs a TLS backend. You select it with a feature flag instead of relying on `reqwest`'s defaults:

| Feature | Backend | Notes |
| --- | --- | --- |
| `rustls-aws-lc-rs` | rustls + [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) | Default. Compiles C and assembly, so it needs a C toolchain. |
| `rustls-no-provider` | rustls, provider chosen by you | Pure-Rust builds (`ring`), `*-unknown-linux-musl`, or `cargo-deny` policies that ban `aws-lc-rs`. |

No change is needed unless you want to drop `aws-lc-rs`. To do that, disable default features and install a crypto provider at startup:

```toml
[dependencies]
authkestra = { version = "0.16", default-features = false, features = ["axum", "github", "rustls-no-provider"] }
rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12", "logging"] }
```

```rust,ignore
// Must run before any Authkestra call that builds an HTTP client,
// otherwise reqwest panics at client construction.
rustls::crypto::ring::default_provider()
    .install_default()
    .expect("failed to install rustls crypto provider");
```

Every Authkestra crate that speaks HTTPS exposes the same two features and forwards them to `authkestra-engine`. Cargo features are additive, so if any crate in your dependency graph enables `rustls-aws-lc-rs`, `aws-lc-rs` comes back. Check with `cargo tree -i aws-lc-rs -e features`.

## License

Dual-licensed under either:

- Apache License, Version 2.0 ([LICENSE-APACHE](https://github.com/Authkestra/authkestra/blob/main/LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](https://github.com/Authkestra/authkestra/blob/main/LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
