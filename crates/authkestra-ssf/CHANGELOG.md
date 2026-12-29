# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.0](https://github.com/Authkestra/authkestra/compare/authkestra-ssf-v0.17.1...authkestra-ssf-v0.18.0) - 2026-12-26

### Other

- migrate workspace timestamps from chrono to time ([#472](https://github.com/Authkestra/authkestra/pull/472))

## [0.16.0](https://github.com/Authkestra/authkestra/compare/authkestra-ssf-v0.15.3...authkestra-ssf-v0.16.0) - 2026-12-10

### Added

- [**breaking**] move to jsonwebtoken 12 and ed25519-dalek 3 (curve25519-dalek 5.1) ([#455](https://github.com/Authkestra/authkestra/pull/455))

## [0.15.3](https://github.com/Authkestra/authkestra/compare/authkestra-ssf-v0.15.2...authkestra-ssf-v0.15.3) - 2026-11-15

### Other

- fix CI badge links and harden release-plz workflow ([#453](https://github.com/Authkestra/authkestra/pull/453))

## [0.15.0](https://github.com/Authkestra/authkestra/compare/authkestra-ssf-v0.14.0...authkestra-ssf-v0.15.0) - 2026-11-07

### Fixed

- *(sec)* policy, MCP, devsig, and SSF security hardening (Cluster 6) ([#434](https://github.com/Authkestra/authkestra/pull/434))

## [0.13.3](https://github.com/Authkestra/authkestra/compare/authkestra-ssf-v0.13.2...authkestra-ssf-v0.13.3) - 2026-10-26

### Added

- *(policy,ssf)* wire CedarPolicyEngine and OpenID CAEP/SSF receiver into resource, mcp, axum, and actix ([#418](https://github.com/Authkestra/authkestra/pull/418))

## [0.13.1](https://github.com/marcjazz/authkestra/compare/authkestra-ssf-v0.13.0...authkestra-ssf-v0.13.1) - 2026-09-26

### Other

- give every published crate its own crates.io keywords/categories ([#412](https://github.com/marcjazz/authkestra/pull/412))
