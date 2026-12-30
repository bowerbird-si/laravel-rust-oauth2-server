# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-30

### Added

- Issue and validate OAuth 2.0 bearer tokens with Laravel 0.7 or the standalone core.
- Support authorization codes with PKCE, client credentials, device authorization and refresh token rotation. Password and implicit grants are opt-in.
- Read and write the Defuse v2 authorization codes and refresh tokens used by league/oauth2-server 9.5.0.
