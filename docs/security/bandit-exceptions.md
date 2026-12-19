# Bandit Security Exceptions

## Scope

Component: Native Alpine package version comparator.

File: src/cloudops/security/version_comparator.py

Approved for controlled engineering and integration testing.
This decision does not authorize production release.

## B404 — Subprocess Import

Severity: LOW
Confidence: HIGH

The subprocess module is required to execute the native APK
utility for package version validation and comparison.

## B603 — Subprocess Execution

Severity: LOW
Confidence: HIGH

The comparator executes restricted native commands without
a command shell.

## Compensating Controls

- Absolute executable paths.
- Restricted command allowlist.
- Full-length Docker container identifier validation.
- Shell execution disabled.
- Native APK version syntax validation.
- Rejection of option-like and malformed arguments.
- Finite execution timeouts.
- Bounded successful-result caching.
- Automated unit and live integration testing.
- Unexpected output and execution errors rejected.

## Residual Risk

Docker daemon access is privileged.

Docker integration must execute within a trusted engineering
environment with a verified daemon, container identity and
runtime configuration.

The native APK executable and execution environment must
also be trusted.

Docker execution must not be exposed directly to untrusted
API callers.

## Governance

Only B404 and B603 are suppressed at their reviewed locations.

Global Bandit exclusions are prohibited for these findings.

Review these exceptions whenever the comparator, trust
boundary, command construction or execution environment changes,
and before production release.

Original findings remain available through unrestricted
Bandit scanning with --ignore-nosec.

Production release authorized: False.
