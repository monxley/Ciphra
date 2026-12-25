//! Volume-hiding padding for query result batches.
//!
//! The engine fetches sealed rows, pads the batch to the next power of
//! two with dummy ciphertexts, then strips dummies after opening. An
//! observer of the batch size learns only `ceil(log2 N)`, i.e.
//! `log2 log2 N` bits.

use ciphra_crypto::padding::{pad_to_power_of_two, strip_dummies};

/// Marker prefix for dummy sealed payloads generated during padding.
pub const DUMMY_MARK: &[u8] = b"ciphra/volume-dummy/v1";

/// Pad a list of sealed row blobs to the next power of two.
pub fn pad_sealed_batch(rows: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    pad_to_power_of_two(rows, dummy_ciphertext)
}

/// Strip dummy ciphertexts produced by [`pad_sealed_batch`].
pub fn strip_sealed_batch(rows: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, &'static str> {
    strip_dummies(rows, |row| row.starts_with(DUMMY_MARK))
}

fn dummy_ciphertext() -> Vec<u8> {
    let mut dummy = DUMMY_MARK.to_vec();
    let mut nonce = [0u8; 16];
    ciphra_crypto::fill_random(&mut nonce);
    dummy.extend_from_slice(&nonce);
    dummy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_batch_pads_and_strips() {
        let real = vec![b"row-a".to_vec(), b"row-b".to_vec(), b"row-c".to_vec()];
        let padded = pad_sealed_batch(real.clone());
        assert_eq!(padded.len(), 4);
        let stripped = strip_sealed_batch(padded).unwrap();
        assert_eq!(stripped, real);
    }
}
