# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.0](https://github.com/Authkestra/authkestra/compare/authkestra-crypto-util-v0.15.3...authkestra-crypto-util-v0.16.0) - 2026-12-10

### Added

- [**breaking**] move to jsonwebtoken 12 and ed25519-dalek 3 (curve25519-dalek 5.1) ([#455](https://github.com/Authkestra/authkestra/pull/455))

## [0.13.2](https://github.com/Authkestra/authkestra/compare/authkestra-crypto-util-v0.13.1...authkestra-crypto-util-v0.13.2) - 2026-10-26

### Added

- *(mcp)* add authkestra-mcp crate, Axum/Actix adapters, and AI agent security ([#415](https://github.com/Authkestra/authkestra/pull/415))

## [0.13.1](https://github.com/marcjazz/authkestra/compare/authkestra-crypto-util-v0.13.0...authkestra-crypto-util-v0.13.1) - 2026-09-26

### Other

- give every published crate its own crates.io keywords/categories ([#412](https://github.com/marcjazz/authkestra/pull/412))

## [0.7.0](https://github.com/marcjazz/authkestra/compare/authkestra-crypto-util-v0.6.3...authkestra-crypto-util-v0.7.0) - 2026-08-31

### Other

- Merge next into main (DPoP, migrations, and fixes) ([#292](https://github.com/marcjazz/authkestra/pull/292))

## [0.6.0](https://github.com/marcjazz/authkestra/compare/authkestra-crypto-util-v0.5.5...authkestra-crypto-util-v0.6.0) - 2026-08-27

### Fixed

- *(crypto)* add missing description to authkestra-crypto-util for publish ([#263](https://github.com/marcjazz/authkestra/pull/263))
- *(crypto)* [**breaking**] harden authkestra-resource and authkestra-op against low-order Ed25519 keys ([#261](https://github.com/marcjazz/authkestra/pull/261))
