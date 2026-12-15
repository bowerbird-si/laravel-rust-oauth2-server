#![no_main]

use std::sync::OnceLock;

use laravel_rust_oauth2_server_core::{PublicKey, parse_strict_json, verify_access_token};
use libfuzzer_sys::fuzz_target;

const TEST_KEYS_JSON: &str = include_str!("../../conformance/cases/keys.json");

fn public_key() -> &'static PublicKey {
    static KEY: OnceLock<PublicKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let v: serde_json::Value = serde_json::from_str(TEST_KEYS_JSON).unwrap();
        PublicKey::from_pem(v["rsa2048_public_pem"].as_str().unwrap()).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_strict_json(data);
    if let Ok(token) = std::str::from_utf8(data) {
        let _ = verify_access_token(public_key(), token, 1_797_292_800, 30, true);
    }
});
