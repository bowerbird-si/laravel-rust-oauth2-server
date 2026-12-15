#![no_main]

use std::sync::OnceLock;

use laravel_rust_oauth2_server_core::{DefuseKey, EncryptionKey};
use libfuzzer_sys::fuzz_target;

const TEST_KEYS_JSON: &str = include_str!("../../conformance/cases/keys.json");

fn key_encrypter() -> &'static EncryptionKey {
    static KEY: OnceLock<EncryptionKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let v: serde_json::Value = serde_json::from_str(TEST_KEYS_JSON).unwrap();
        EncryptionKey::from_defuse_ascii(v["defuse_key_ascii"].as_str().unwrap()).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = DefuseKey::from_ascii_safe_string(input);
        let _ = key_encrypter().decrypt(input);
    }
});
