#![no_main]

use laravel_rust_oauth2_server_core::{
    OAuthRequest, is_valid_pkce_token, parse_basic_auth, parse_bearer_token,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let req = OAuthRequest::new("POST").with_header("Authorization", input);
        let _ = parse_basic_auth(&req);
        let _ = parse_bearer_token(input);
        let _ = is_valid_pkce_token(input);
    }
});
