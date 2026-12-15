# ADR 0001: Encrypted Payload Format (`defuse/php-encryption` v2 compatibility)

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

`league/oauth2-server` 9.5.0 encrypts authorization code and refresh token payloads using `defuse/php-encryption` 2.4 (MIT), supporting both a 256-bit `Defuse\Crypto\Key` (serialized in ASCII-safe hex with header `0xDE 0xF0 0x00 0x00` and SHA-256 checksum) and password-based derivation (`encryptWithPassword` / `decryptWithPassword`).

## Decision

Implement the `defuse/php-encryption` v2 wire format (`0xDE 0xF5 0x02 0x00`) natively in pure Rust inside `laravel-rust-oauth2-server-core`:

- **Cipher:** AES-256-CTR with 128-bit big-endian counter (`ctr::Ctr128BE<aes::Aes256>`) and random 16-byte IV.
- **Authentication:** Encrypt-then-MAC using HMAC-SHA256 over `version || salt || iv || ciphertext`, verified in constant time before decryption.
- **Key derivation:** HKDF-SHA256 with random 32-byte salt and domain separation strings `DefusePHP|V2|KeyForEncryption` and `DefusePHP|V2|KeyForAuthentication`.
- **Password mode:** SHA-256 pre-hash of the password followed by PBKDF2-HMAC-SHA256 (100,000 iterations) before HKDF-SHA256.
- **Legacy v1 ciphertexts (`aes-128-cbc`)** are intentionally not accepted.
- **Input bounds:** Ciphertext length is strictly bounded before hex decoding or KDF execution to prevent CPU/memory DoS (especially in password mode).

## Consequences

- Applications migrating from PHP (`league/oauth2-server` / Laravel Passport) can validate and rotate existing in-flight authorization codes and refresh tokens without forcing re-authentication.
- Cross-language interoperability is proven directly against real PHP-generated ciphertexts in `conformance/fixtures/crypto.json` and `conformance/fixtures/grants.json`.
- `defuse/php-encryption` (MIT) is credited in `NOTICE`.
