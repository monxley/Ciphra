//! Forward-private dynamic searchable encryption (SSE) labels.
//!
//! Classical deterministic tags (`HMAC(k, value)`) let a storage observer
//! link every future insert of a keyword to every past equality query.
//! Forward-private SSE assigns each insert a fresh label derived from a
//! per-keyword counter:
//!
//! ```text
//! label(w, c) = BLAKE3_keyed(K_w, "ciphra/sse/label/v1" ∥ encode(w) ∥ c)
//! ```
//!
//! A search at counter `c` reveals labels `1..=c`. The next insert uses
//! `c+1`, so it cannot be linked to that past search. Counters only
//! increase (deletes leave holes); that is the standard dynamic-SSE
//! trade for forward privacy.

use crate::blake3::blake3_keyed;

const LABEL_DOMAIN: &[u8] = b"ciphra/sse/label/v1";
const KEYWORD_DOMAIN: &[u8] = b"ciphra/sse/keyword/v1";

/// Opaque 16-byte keyword identifier. Equality of keywords is visible
/// to storage (inherent SSE leakage) but the identifier itself is keyed.
pub fn keyword_tag(sse_key: &[u8; 32], encoded_value: &[u8]) -> [u8; 16] {
    let mut msg = Vec::with_capacity(KEYWORD_DOMAIN.len() + encoded_value.len());
    msg.extend_from_slice(KEYWORD_DOMAIN);
    msg.extend_from_slice(encoded_value);
    let full = blake3_keyed(sse_key, &msg);
    full[..16].try_into().unwrap()
}

/// Forward-private label for the `counter`-th insert of this keyword.
/// `counter` is 1-based.
pub fn insert_label(sse_key: &[u8; 32], encoded_value: &[u8], counter: u64) -> [u8; 16] {
    debug_assert!(counter >= 1);
    let mut msg = Vec::with_capacity(LABEL_DOMAIN.len() + encoded_value.len() + 8);
    msg.extend_from_slice(LABEL_DOMAIN);
    msg.extend_from_slice(encoded_value);
    msg.extend_from_slice(&counter.to_le_bytes());
    let full = blake3_keyed(sse_key, &msg);
    full[..16].try_into().unwrap()
}

/// All search tokens a client needs to recover inserts `1..=counter`.
pub fn search_tokens(sse_key: &[u8; 32], encoded_value: &[u8], counter: u64) -> Vec<[u8; 16]> {
    (1..=counter)
        .map(|c| insert_label(sse_key, encoded_value, c))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        [0x11; 32]
    }

    #[test]
    fn labels_are_deterministic_and_counter_separated() {
        let k = key();
        let a = insert_label(&k, b"alice", 1);
        let b = insert_label(&k, b"alice", 1);
        let c = insert_label(&k, b"alice", 2);
        let d = insert_label(&k, b"bob", 1);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn forward_privacy_new_insert_is_unlinkable_to_past_search() {
        let k = key();
        // Search after two inserts reveals tokens for counters 1 and 2.
        let past_search = search_tokens(&k, b"kw", 2);
        // A later insert uses counter 3; its label is not in the past token set.
        let future = insert_label(&k, b"kw", 3);
        assert!(!past_search.contains(&future));
        // The next search includes it.
        assert!(search_tokens(&k, b"kw", 3).contains(&future));
    }

    #[test]
    fn keyword_tags_hide_the_value_but_repeat_for_equality() {
        let k = key();
        assert_eq!(keyword_tag(&k, b"x"), keyword_tag(&k, b"x"));
        assert_ne!(keyword_tag(&k, b"x"), keyword_tag(&k, b"y"));
        assert_ne!(keyword_tag(&k, b"x"), keyword_tag(&[0x22; 32], b"x"));
    }
}
