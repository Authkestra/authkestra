# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.2](https://github.com/Authkestra/authkestra/compare/authkestra-policy-v0.16.1...authkestra-policy-v0.16.2) - 2026-12-22

### Other

- *(deps)* upgrade cedar-policy to 4.16 to drop transitive chrono dependency ([#464](https://github.com/Authkestra/authkestra/pull/464))

## [0.15.3](https://github.com/Authkestra/authkestra/compare/authkestra-policy-v0.15.2...authkestra-policy-v0.15.3) - 2026-11-15

### Other

- fix CI badge links and harden release-plz workflow ([#453](https://github.com/Authkestra/authkestra/pull/453))

## [0.15.0](https://github.com/Authkestra/authkestra/compare/authkestra-policy-v0.14.0...authkestra-policy-v0.15.0) - 2026-11-07

### Fixed

- *(sec)* policy, MCP, devsig, and SSF security hardening (Cluster 6) ([#434](https://github.com/Authkestra/authkestra/pull/434))

## [0.13.3](https://github.com/Authkestra/authkestra/compare/authkestra-policy-v0.13.2...authkestra-policy-v0.13.3) - 2026-10-26

### Added

- *(policy,ssf)* wire CedarPolicyEngine and OpenID CAEP/SSF receiver into resource, mcp, axum, and actix ([#418](https://github.com/Authkestra/authkestra/pull/418))

## [0.13.1](https://github.com/marcjazz/authkestra/compare/authkestra-policy-v0.13.0...authkestra-policy-v0.13.1) - 2026-09-26

### Other

- give every published crate its own crates.io keywords/categories ([#412](https://github.com/marcjazz/authkestra/pull/412))

## [0.13.0](https://github.com/marcjazz/authkestra/compare/authkestra-policy-v0.12.0...authkestra-policy-v0.13.0) - 2026-09-23

### Added

- *(resource,policy)* say why a token or an authorization was refused ([#408](https://github.com/marcjazz/authkestra/pull/408))

## [0.11.1](https://github.com/marcjazz/authkestra/compare/authkestra-policy-v0.11.0...authkestra-policy-v0.11.1) - 2026-09-15

### Added

- *(policy)* Cedar policy engine proof of concept + RFC-005 ([#310](https://github.com/marcjazz/authkestra/pull/310))
