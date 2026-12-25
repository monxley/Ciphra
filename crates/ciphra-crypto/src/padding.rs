//! Volume-hiding response padding.
//!
//! Returning exactly `N` ciphertexts leaks `log2(N)` bits of the result
//! size. Padding the batch to the next power of two `2^k` leaks only
//! `k = ceil(log2 N)`, i.e. `log2(log2 N)` bits. Dummy ciphertexts are
//! stripped by the key holder after opening.

/// Next power of two covering `n`. `n == 0` pads to 1 so an empty
/// result still has a uniform envelope.
pub fn padded_len(n: usize) -> usize {
    if n <= 1 { 1 } else { n.next_power_of_two() }
}

/// Volume leakage in bits after padding: `log2(log2(max(N, 2)))`.
pub fn padded_volume_leakage_bits(n: usize) -> f64 {
    let k = padded_len(n.max(1)) as f64;
    k.log2().log2().max(0.0)
}

/// Pad `items` with `dummy` values until the length is a power of two.
pub fn pad_to_power_of_two<T, F>(mut items: Vec<T>, mut dummy: F) -> Vec<T>
where
    F: FnMut() -> T,
{
    let target = padded_len(items.len());
    while items.len() < target {
        items.push(dummy());
    }
    items
}

/// Drop dummy entries identified by `is_dummy`, restoring the original
/// result batch. Fails if stripping would leave a length that is not
/// consistent with the padded envelope (tamper / truncation).
pub fn strip_dummies<T, F>(items: Vec<T>, is_dummy: F) -> Result<Vec<T>, &'static str>
where
    F: Fn(&T) -> bool,
{
    let padded = items.len();
    if padded != 0 && padded != padded_len(padded) {
        return Err("padded batch length is not a power of two");
    }
    Ok(items.into_iter().filter(|item| !is_dummy(item)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_to_next_power_of_two() {
        assert_eq!(padded_len(0), 1);
        assert_eq!(padded_len(1), 1);
        assert_eq!(padded_len(2), 2);
        assert_eq!(padded_len(3), 4);
        assert_eq!(padded_len(5), 8);
        assert_eq!(padded_len(8), 8);
        assert_eq!(padded_len(9), 16);
    }

    #[test]
    fn pad_and_strip_roundtrip() {
        let real = vec![10, 20, 30];
        let padded = pad_to_power_of_two(real.clone(), || -1);
        assert_eq!(padded.len(), 4);
        let stripped = strip_dummies(padded, |v| *v < 0).unwrap();
        assert_eq!(stripped, real);
    }

    #[test]
    fn padding_reduces_volume_leakage() {
        // Exact N=1000 leaks ~10 bits; padded k=10 leaks log2(10)≈3.3 bits.
        let exact = (1000f64).log2();
        let padded = padded_volume_leakage_bits(1000);
        assert!(padded < exact);
        assert!(padded <= (exact.log2() + 1.0));
    }
}
