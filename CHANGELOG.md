# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

First release.

### Added
- `Ring` seals and opens values with AES-256-GCM under named keys; the first
  key seals, every key opens.
- The `seal1:<key id>:<base64url>` format, with the key id, the version and a
  caller context authenticated.
- `NeedsReseal` and `KeyID` for key rotation, `NewKey` for new keys.
- `cmd/seal` with `keygen`.
