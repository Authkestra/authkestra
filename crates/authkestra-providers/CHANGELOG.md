# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.17.1](https://github.com/Authkestra/authkestra/compare/authkestra-providers-v0.17.0...authkestra-providers-v0.17.1) - 2026-12-25

### Other

- add 5-year protocol direction to README and commit-signing rule to CONTRIBUTING ([#476](https://github.com/Authkestra/authkestra/pull/476))
- release v0.17.0 ([#475](https://github.com/Authkestra/authkestra/pull/475))

## [0.17.0](https://github.com/Authkestra/authkestra/compare/authkestra-providers-v0.16.3...authkestra-providers-v0.17.0) - 2026-12-25

### Other

- rewrite README opening, bump install to 0.16, add SECURITY.md ([#474](https://github.com/Authkestra/authkestra/pull/474))

## [0.16.1](https://github.com/Authkestra/authkestra/compare/authkestra-providers-v0.16.0...authkestra-providers-v0.16.1) - 2026-12-16

### Added

- *(store-sqlx)* add SqlxReplayStore for authkestra-devsig ([#460](https://github.com/Authkestra/authkestra/pull/460))

## [0.15.3](https://github.com/Authkestra/authkestra/compare/authkestra-providers-v0.15.2...authkestra-providers-v0.15.3) - 2026-11-15

### Other

- fix CI badge links and harden release-plz workflow ([#453](https://github.com/Authkestra/authkestra/pull/453))

## [0.13.2](https://github.com/Authkestra/authkestra/compare/authkestra-providers-v0.13.1...authkestra-providers-v0.13.2) - 2026-10-26

### Added

- *(mcp)* add authkestra-mcp crate, Axum/Actix adapters, and AI agent security ([#415](https://github.com/Authkestra/authkestra/pull/415))

## [0.13.1](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.13.0...authkestra-providers-v0.13.1) - 2026-09-26

### Other

- give every published crate its own crates.io keywords/categories ([#412](https://github.com/marcjazz/authkestra/pull/412))

## [0.13.0](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.12.0...authkestra-providers-v0.13.0) - 2026-09-23

### Other

- Bring the READMEs up to v0.13 ([#409](https://github.com/marcjazz/authkestra/pull/409))

## [0.11.1](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.11.0...authkestra-providers-v0.11.1) - 2026-09-15

### Added

- *(policy)* Cedar policy engine proof of concept + RFC-005 ([#310](https://github.com/marcjazz/authkestra/pull/310))
- *(ssf)* ingest and validate Security Event Tokens (RFC 8417) with typed CAEP events ([#309](https://github.com/marcjazz/authkestra/pull/309))

## [0.11.0](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.10.2...authkestra-providers-v0.11.0) - 2026-09-14

### Fixed

- *(engine)* de-feature token — always compile token machinery in ([#377](https://github.com/marcjazz/authkestra/pull/377))

## [0.9.5](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.9.4...authkestra-providers-v0.9.5) - 2026-09-13

### Other

- Move the docs out, put a landing page in their place ([#362](https://github.com/marcjazz/authkestra/pull/362))

## [0.9.0](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.8.1...authkestra-providers-v0.9.0) - 2026-09-05

### Fixed

- *(providers)* make single-provider builds work ([#321](https://github.com/marcjazz/authkestra/pull/321)) ([#322](https://github.com/marcjazz/authkestra/pull/322))

## [0.8.0](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.7.2...authkestra-providers-v0.8.0) - 2026-09-03

### Other

- Merge next into main: storage rework, DPoP, PKCE/scope hardening ([#300](https://github.com/marcjazz/authkestra/pull/300))

## [0.7.2](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.7.1...authkestra-providers-v0.7.2) - 2026-09-03

### Other

- refresh engine guides, provider docs and the book against current code ([#305](https://github.com/marcjazz/authkestra/pull/305))

## [0.7.0](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.6.3...authkestra-providers-v0.7.0) - 2026-08-31

### Other

- add coverage for auth strategies and flow orchestration ([#297](https://github.com/marcjazz/authkestra/pull/297)) ([#298](https://github.com/marcjazz/authkestra/pull/298))

## [0.6.2](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.6.1...authkestra-providers-v0.6.2) - 2026-08-28

### Other

- correct API drift across README, crate docs, website and book ([#269](https://github.com/marcjazz/authkestra/pull/269))

## [0.5.5](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.5.4...authkestra-providers-v0.5.5) - 2026-08-24

### Other

- *(engine)* add SD-JWT runnable example, doctests, and book/README docs ([#241](https://github.com/marcjazz/authkestra/pull/241))

## [0.3.4](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.3.3...authkestra-providers-v0.3.4) - 2026-08-05

### Other

- updated the following local packages: authkestra-engine

## [0.3.3](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.3.2...authkestra-providers-v0.3.3) - 2026-08-02

### Fixed

- *(deps)* let consumers choose the TLS backend instead of forcing aws-lc-rs ([#179](https://github.com/marcjazz/authkestra/pull/179))

## [0.3.2](https://github.com/marcjazz/authkestra/compare/authkestra-providers-v0.3.1...authkestra-providers-v0.3.2) - 2026-08-01

### Other

- updated the following local packages: authkestra-engine

## [0.3.0](https://github.com/marcjazz/authkestra/compare/v0.2.5...v0.3.0) - 2026-07-31

### Other

- release v0.3.0 ([#166](https://github.com/marcjazz/authkestra/pull/166))
