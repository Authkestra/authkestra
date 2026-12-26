# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.0](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.17.1...authkestra-actix-v0.18.0) - 2026-12-26

### Added

- *(op)* allow validated authorization-code claims enrichment before signing ([#473](https://github.com/Authkestra/authkestra/pull/473))

### Other

- migrate workspace timestamps from chrono to time ([#472](https://github.com/Authkestra/authkestra/pull/472))

## [0.17.0](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.16.3...authkestra-actix-v0.17.0) - 2026-12-23

### Added

- *(cli)* make generated scaffold modular, pool-shared, and production-ready ([#470](https://github.com/Authkestra/authkestra/pull/470))

## [0.16.0](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.15.3...authkestra-actix-v0.16.0) - 2026-12-10

### Added

- [**breaking**] move to jsonwebtoken 12 and ed25519-dalek 3 (curve25519-dalek 5.1) ([#455](https://github.com/Authkestra/authkestra/pull/455))

## [0.15.3](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.15.2...authkestra-actix-v0.15.3) - 2026-11-15

### Other

- fix CI badge links and harden release-plz workflow ([#453](https://github.com/Authkestra/authkestra/pull/453))

## [0.15.2](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.15.1...authkestra-actix-v0.15.2) - 2026-11-15

### Added

- *(op,devsig,examples)* complete client interop follow-ups, role minting & HTTP specs ([#450](https://github.com/Authkestra/authkestra/pull/450))

## [0.15.1](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.15.0...authkestra-actix-v0.15.1) - 2026-11-14

### Added

- *(op,resource,devsig)* CrateStack & Fespalier interop + RFC 9470/9449 resource challenges (#427, #439, #445, #446, #447) ([#448](https://github.com/Authkestra/authkestra/pull/448))

## [0.15.0](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.14.0...authkestra-actix-v0.15.0) - 2026-11-07

### Added

- *(op)* opt-in DPoP-Nonce at the token endpoint (RFC 9449 §8) ([#441](https://github.com/Authkestra/authkestra/pull/441))
- *(devsig)* [**breaking**] device-signature profile v1 with shared conformance vectors ([#440](https://github.com/Authkestra/authkestra/pull/440))

### Fixed

- *(op)* cluster 5 authorization, scope, audience, and replay hardening ([#433](https://github.com/Authkestra/authkestra/pull/433))
- *(security)* session expiry, CSRF protection, and open redirect hardening (Cluster 3) ([#431](https://github.com/Authkestra/authkestra/pull/431))
- *(sec)* policy, MCP, devsig, and SSF security hardening (Cluster 6) ([#434](https://github.com/Authkestra/authkestra/pull/434))
- *(telemetry)* redact credentials from tracing and prevent log injection ([#429](https://github.com/Authkestra/authkestra/pull/429))

## [0.13.3](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.13.2...authkestra-actix-v0.13.3) - 2026-10-26

### Added

- *(policy,ssf)* wire CedarPolicyEngine and OpenID CAEP/SSF receiver into resource, mcp, axum, and actix ([#418](https://github.com/Authkestra/authkestra/pull/418))

## [0.13.2](https://github.com/Authkestra/authkestra/compare/authkestra-actix-v0.13.1...authkestra-actix-v0.13.2) - 2026-10-26

### Added

- *(mcp)* add authkestra-mcp crate, Axum/Actix adapters, and AI agent security ([#415](https://github.com/Authkestra/authkestra/pull/415))

## [0.13.1](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.13.0...authkestra-actix-v0.13.1) - 2026-09-26

### Other

- give every published crate its own crates.io keywords/categories ([#412](https://github.com/marcjazz/authkestra/pull/412))

## [0.13.0](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.12.0...authkestra-actix-v0.13.0) - 2026-09-23

### Other

- Bring the READMEs up to v0.13 ([#409](https://github.com/marcjazz/authkestra/pull/409))

## [0.11.0](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.10.2...authkestra-actix-v0.11.0) - 2026-09-14

### Added

- *(op)* [**breaking**] honour max_age / prompt=login re-authentication at /authorize ([#383](https://github.com/marcjazz/authkestra/pull/383))

### Fixed

- *(engine)* de-feature token — always compile token machinery in ([#377](https://github.com/marcjazz/authkestra/pull/377))
- *(engine)* [**breaking**] remove authkestra-engine's no-op `session` feature ([#375](https://github.com/marcjazz/authkestra/pull/375))

## [0.10.2](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.10.1...authkestra-actix-v0.10.2) - 2026-09-14

### Fixed

- *(actix, axum)* no-op / missing feature-gate audit across the workspace ([#373](https://github.com/marcjazz/authkestra/pull/373))

## [0.9.4](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.9.3...authkestra-actix-v0.9.4) - 2026-09-08

### Other

- *(actix)* share one callback helper instead of two copies of the CSRF check ([#361](https://github.com/marcjazz/authkestra/pull/361))

## [0.9.3](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.9.2...authkestra-actix-v0.9.3) - 2026-09-07

### Added

- instrument the token-validation path, and fix flaky log-capture tests ([#358](https://github.com/marcjazz/authkestra/pull/358))
- *(adapters)* instrument the OAuth login, callback and logout handlers ([#355](https://github.com/marcjazz/authkestra/pull/355))

### Fixed

- *(actix)* log the validated callback identity on the stateless path too ([#357](https://github.com/marcjazz/authkestra/pull/357))
- *(macros)* anchor derive output so the state derives work through the facade ([#344](https://github.com/marcjazz/authkestra/pull/344))

### Other

- *(adapters)* cover the OpenID Provider handlers in both axum and actix ([#346](https://github.com/marcjazz/authkestra/pull/346))

## [0.9.0](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.8.1...authkestra-actix-v0.9.0) - 2026-09-05

### Fixed

- *(actix)* [**breaking**] redirect with 303, matching axum ([#327](https://github.com/marcjazz/authkestra/pull/327))
- *(adapters)* [**breaking**] return 404 for an unknown OAuth provider, and stop the body being sniffed ([#323](https://github.com/marcjazz/authkestra/pull/323))

## [0.8.0](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.7.2...authkestra-actix-v0.8.0) - 2026-09-03

### Other

- Merge next into main: storage rework, DPoP, PKCE/scope hardening ([#300](https://github.com/marcjazz/authkestra/pull/300))

## [0.7.2](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.7.1...authkestra-actix-v0.7.2) - 2026-09-03

### Other

- refresh engine guides, provider docs and the book against current code ([#305](https://github.com/marcjazz/authkestra/pull/305))

## [0.7.0](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.6.3...authkestra-actix-v0.7.0) - 2026-08-31

### Other

- add coverage for auth strategies and flow orchestration ([#297](https://github.com/marcjazz/authkestra/pull/297)) ([#298](https://github.com/marcjazz/authkestra/pull/298))
- Merge next into main (DPoP, migrations, and fixes) ([#292](https://github.com/marcjazz/authkestra/pull/292))

## [0.6.2](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.6.1...authkestra-actix-v0.6.2) - 2026-08-28

### Other

- correct API drift across README, crate docs, website and book ([#269](https://github.com/marcjazz/authkestra/pull/269))

## [0.6.0](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.5.5...authkestra-actix-v0.6.0) - 2026-08-27

### Fixed

- *(actix)* let request extensions reach AuthenticationStrategy ([#252](https://github.com/marcjazz/authkestra/pull/252))

### Other

- massive sweep to add non_exhaustive to all public structs ([#259](https://github.com/marcjazz/authkestra/pull/259))

## [0.5.4](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.5.3...authkestra-actix-v0.5.4) - 2026-08-24

### Added

- *(op)* RFC 8705 certificate-bound access tokens for client_credentials ([#231](https://github.com/marcjazz/authkestra/pull/231))

## [0.5.3](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.5.2...authkestra-actix-v0.5.3) - 2026-08-24

### Other

- *(axum,actix)* add E2E integration tests for engine adapters ([#232](https://github.com/marcjazz/authkestra/pull/232))

## [0.3.4](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.3.3...authkestra-actix-v0.3.4) - 2026-08-05

### Other

- updated the following local packages: authkestra-engine, authkestra-resource, authkestra-op

## [0.3.3](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.3.2...authkestra-actix-v0.3.3) - 2026-08-02

### Fixed

- *(deps)* let consumers choose the TLS backend instead of forcing aws-lc-rs ([#179](https://github.com/marcjazz/authkestra/pull/179))

## [0.3.2](https://github.com/marcjazz/authkestra/compare/authkestra-actix-v0.3.1...authkestra-actix-v0.3.2) - 2026-08-01

### Added

- upgrade jsonwebtoken to v11.x and resolve docs/promises ([#175](https://github.com/marcjazz/authkestra/pull/175)) ([#176](https://github.com/marcjazz/authkestra/pull/176))

### Other

- clean up scratch dir and bump documentation versions to 0.3.1 ([#173](https://github.com/marcjazz/authkestra/pull/173))

## [0.3.1](https://github.com/marcjazz/authkestra/compare/v0.2.4...v0.3.1) - 2026-07-31

### Fixed

- move examples to root crate to permanently resolve cyclic publish failures ([#168](https://github.com/marcjazz/authkestra/pull/168))
- remove circular dev-dependencies from axum and actix adapters ([#159](https://github.com/marcjazz/authkestra/pull/159))

### Other

- release v0.3.0 ([#166](https://github.com/marcjazz/authkestra/pull/166))
- rollback workspace version to 0.2.4 ([#165](https://github.com/marcjazz/authkestra/pull/165))
- merge develop into main (conflict free) ([#155](https://github.com/marcjazz/authkestra/pull/155))
- Release/v0.2.5 ([#149](https://github.com/marcjazz/authkestra/pull/149))

## [0.3.0](https://github.com/marcjazz/authkestra/compare/v0.2.4...v0.3.0) - 2026-07-31

### Fixed

- remove circular dev-dependencies from axum and actix adapters ([#159](https://github.com/marcjazz/authkestra/pull/159))

### Other

- rollback workspace version to 0.2.4 ([#165](https://github.com/marcjazz/authkestra/pull/165))
- merge develop into main (conflict free) ([#155](https://github.com/marcjazz/authkestra/pull/155))
- Release/v0.2.5 ([#149](https://github.com/marcjazz/authkestra/pull/149))
