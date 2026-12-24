# Security Policy

## Supported versions

Authkestra is pre-1.0. Only the latest minor release receives security fixes.

| Version | Supported |
| --- | --- |
| 0.16.x | Yes |
| < 0.16 | No |

## Reporting a vulnerability

Report security vulnerabilities privately through GitHub Security Advisories:

https://github.com/Authkestra/authkestra/security/advisories/new

Do not open public GitHub issues, pull requests, or discussions for suspected vulnerabilities.

Include as much of the following as you have:

- Affected crate(s), feature flags, and version
- Reproduction steps or a minimal proof of concept
- Expected versus actual behavior and security impact
- Suggested fix or mitigation, if you have one

## Response and disclosure

Authkestra is currently maintained by one person. I aim to acknowledge new reports within 7 days and keep you updated as a fix is investigated and prepared.

Fixes follow coordinated disclosure. Once a patched release is available, details are published as a GitHub Security Advisory and submitted to the RustSec Advisory Database.

## Scope

In scope:

- All published `authkestra*` crates in this repository
- The `ak` CLI (`authkestra-cli`)

Out of scope:

- Example binaries under `crates/authkestra/examples/` and `crates/authkestra-engine/examples/`, which are demo code rather than production templates

## Audit status

No independent third-party security audit has been performed yet. Outside reviews and reports are welcome.

The full repository has been through an automated CodeRabbit Deep Scan. CI also runs `cargo deny check`, enforces a minimum 84% line coverage threshold via `cargo-llvm-cov`, and verifies store backends against the shared conformance suites in `authkestra-store-testsuite`.
