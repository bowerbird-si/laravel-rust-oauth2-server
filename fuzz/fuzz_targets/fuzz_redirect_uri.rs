#![no_main]

use laravel_rust_oauth2_server_core::{DefaultRedirectUriValidator, RedirectUriValidator};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let validator = DefaultRedirectUriValidator::new(vec![
            "https://app.example.test/callback".to_owned(),
            "http://127.0.0.1/callback".to_owned(),
            "http://[::1]/callback".to_owned(),
        ]);
        let _ = validator.validate_redirect_uri(input);
    }
});
