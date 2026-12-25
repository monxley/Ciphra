//! Frequency-hiding order-revealing encryption (FH-ORE).
//!
//! Classical OPE/ORE maps equal plaintexts to equal ciphertexts, so
//! frequency analysis recovers much of the column (Naveed–Kamara–Wright).
//! FH-ORE assigns equal-frequency buckets over the sorted column and
//! then draws a randomized order token per row:
//!
//! ```text
//! token = bucket (1) ∥ nonce (15) ∥ BLAKE3_keyed(K, bucket ∥ nonce ∥ encode(v))[:16]
//! ```
//!
//! Equal values land in the same bucket (buckets are sized so each holds
//! roughly the same number of rows) but never share a token. Comparison
//! of two tokens is performed by the key holder after opening the sealed
//! payload `(sortable encoding, row id)`; the token itself hides
//! plaintext equality.

use crate::blake3::blake3_keyed;
use crate::rand::fill_random;

pub const TOKEN_LEN: usize = 32;
const MAC_DOMAIN: &[u8] = b"ciphra/fh-ore/v1";

/// Number of equal-frequency buckets for `n` live values. At least 1,
/// at most 256 so the bucket id fits in one byte.
pub fn bucket_count(n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let target = (n as f64).sqrt().ceil() as usize;
    target.clamp(1, 256)
}

/// Assign bucket ids `0..bucket_count` so each bucket holds nearly the
/// same number of entries. `sorted_len` is the number of values after
/// sorting; `rank` is the 0-based position in that order.
pub fn bucket_for_rank(rank: usize, sorted_len: usize) -> u8 {
    let buckets = bucket_count(sorted_len);
    if sorted_len == 0 {
        return 0;
    }
    let bucket = (rank * buckets) / sorted_len;
    bucket.min(buckets - 1) as u8
}

/// Draw a randomized FH-ORE token for `encoded_value` in `bucket`.
pub fn seal_token(ore_key: &[u8; 32], bucket: u8, encoded_value: &[u8]) -> [u8; TOKEN_LEN] {
    let mut nonce = [0u8; 15];
    fill_random(&mut nonce);
    token_with_nonce(ore_key, bucket, &nonce, encoded_value)
}

/// Deterministic token for a caller-supplied nonce (tests / rebuilds
/// that already persisted the nonce).
pub fn token_with_nonce(
    ore_key: &[u8; 32],
    bucket: u8,
    nonce: &[u8; 15],
    encoded_value: &[u8],
) -> [u8; TOKEN_LEN] {
    let mut msg = Vec::with_capacity(MAC_DOMAIN.len() + 1 + 15 + encoded_value.len());
    msg.extend_from_slice(MAC_DOMAIN);
    msg.push(bucket);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(encoded_value);
    let mac = blake3_keyed(ore_key, &msg);
    let mut token = [0u8; TOKEN_LEN];
    token[0] = bucket;
    token[1..16].copy_from_slice(nonce);
    token[16..].copy_from_slice(&mac[..16]);
    token
}

/// Verify a token's MAC under `ore_key` for the claimed encoding.
pub fn verify_token(ore_key: &[u8; 32], token: &[u8; TOKEN_LEN], encoded_value: &[u8]) -> bool {
    let bucket = token[0];
    let nonce: [u8; 15] = token[1..16].try_into().unwrap();
    token_with_nonce(ore_key, bucket, &nonce, encoded_value) == *token
}

/// Bucket id carried by a token (visible to storage; occupancy is
/// equalized across buckets).
pub fn token_bucket(token: &[u8; TOKEN_LEN]) -> u8 {
    token[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        [0x5a; 32]
    }

    #[test]
    fn equal_values_get_distinct_tokens() {
        let k = key();
        let a = seal_token(&k, 0, b"same");
        let b = seal_token(&k, 0, b"same");
        assert_ne!(a, b, "FH-ORE must hide equality of tokens");
        assert!(verify_token(&k, &a, b"same"));
        assert!(verify_token(&k, &b, b"same"));
        assert!(!verify_token(&k, &a, b"other"));
    }

    #[test]
    fn equal_frequency_buckets_spread_ranks() {
        let n = 100;
        let buckets = bucket_count(n);
        assert!(buckets >= 2);
        let mut counts = vec![0usize; buckets];
        for rank in 0..n {
            counts[bucket_for_rank(rank, n) as usize] += 1;
        }
        let min = *counts.iter().min().unwrap();
        let max = *counts.iter().max().unwrap();
        assert!(
            max - min <= 1,
            "buckets must be equal-frequency: {counts:?}"
        );
    }

    #[test]
    fn tampered_token_fails_verification() {
        let k = key();
        let mut token = seal_token(&k, 3, b"v");
        token[20] ^= 0xff;
        assert!(!verify_token(&k, &token, b"v"));
    }
}
