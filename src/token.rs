//! Cryptographically random bearer tokens and SHA-256 token hashing.

use rand::RngCore;
use sha2::{Digest, Sha256};

/// Number of random bytes in a generated token (256 bits of entropy).
pub const TOKEN_BYTES: usize = 32;

/// Expected length of a hex-encoded token string.
pub const TOKEN_HEX_LEN: usize = TOKEN_BYTES * 2;

/// Generate a fresh 32-byte random token encoded as 64 lowercase hex characters.
#[must_use]
pub fn new_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Compute the 32-byte SHA-256 digest of a raw token string.
///
/// Persist only the returned hash in databases so a read-only snapshot never
/// exposes usable credentials.
#[must_use]
pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Return `true` if `token` has the exact shape produced by [`new_token`].
#[must_use]
pub fn is_valid_token(token: &str) -> bool {
    token.len() == TOKEN_HEX_LEN && token.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_unique_and_valid() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), TOKEN_HEX_LEN);
        assert!(is_valid_token(&a));
        assert!(is_valid_token(&b));
        assert_ne!(a, b);
        assert_ne!(hash_token(&a), hash_token(&b));
    }

    #[test]
    fn rejects_malformed_tokens() {
        assert!(!is_valid_token(""));
        assert!(!is_valid_token("abc"));
        assert!(!is_valid_token(&"g".repeat(TOKEN_HEX_LEN)));
        assert!(!is_valid_token(&"a".repeat(TOKEN_HEX_LEN - 1)));
        assert!(!is_valid_token(&"a".repeat(TOKEN_HEX_LEN + 1)));
        assert!(is_valid_token(&"a0F9".repeat(16)));
    }
}
