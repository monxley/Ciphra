//! Ciphra cryptography layer — zero third-party dependencies.
//!
//! Everything here is implemented in this crate from the primary
//! specifications and verified against official test vectors:
//! SHA-256 (FIPS 180-4), HMAC (RFC 2104), HKDF (RFC 5869),
//! PBKDF2 (RFC 8018), ChaCha20-Poly1305 (RFC 8439),
//! BLAKE2b (RFC 7693), BLAKE3, Argon2id (RFC 9106), SHA-3/SHAKE (FIPS 202),
//! X25519 (RFC 7748). ML-KEM-768 (FIPS 203) is verified for internal
//! consistency (NTT vs schoolbook, KEM round-trip) — see ARCHITECTURE.
//!
//! Key hierarchy:
//!
//! ```text
//! passphrase ── Argon2id(salt, m, t, p) ─────────► MasterKey (never stored)
//!               (or PBKDF2-HMAC-SHA256, legacy)
//! MasterKey  ── HKDF-SHA256(context) ────────────► CipherKey per table/purpose
//! CipherKey  ── ChaCha20-Poly1305(nonce, AAD) ───► sealed envelope
//! ```
//!
//! Envelope layout: `nonce (12) | ciphertext | tag (16)`. The AAD binds
//! a ciphertext to its location (e.g. table + row id), so an attacker
//! with file access cannot swap encrypted rows around undetected.
//!
//! Threat model v0: protects data at rest against an attacker who can
//! read or tamper with the database files but does not know the
//! passphrase. It does NOT hide access patterns, key names or object
//! sizes — see ARCHITECTURE.md for the full model and the planned
//! upgrades (Argon2id, queryable encryption, audited implementations).
//!
//! ## Backends
//!
//! This crate is the crypto boundary: everything above it depends only
//! on the stable public API below, never on a specific implementation.
//! The default backend is the from-scratch code in this crate. The
//! `audited` Cargo feature is the opt-in seam for building against
//! third-party audited implementations of the same primitives — see
//! [`docs/adr/0004-audited-crypto-backend.md`]. That backend is not
//! bundled here (its crates cannot be vendored in this environment), so
//! enabling the feature fails the build with guidance instead of
//! silently using the from-scratch code.

// Fail closed: `--features audited` must not quietly fall back to the
// from-scratch backend. See docs/adr/0004-audited-crypto-backend.md.
#[cfg(feature = "audited")]
compile_error!(
    "the `audited` crypto backend is not bundled in this repository. It \
     replaces Ciphra's from-scratch primitives (SHA-256, HMAC, HKDF, \
     PBKDF2, ChaCha20-Poly1305, BLAKE2b/Argon2id, SHA-3/SHAKE, X25519, \
     ML-KEM, ML-DSA) with audited third-party crates. See \
     docs/adr/0004-audited-crypto-backend.md for the design and the exact \
     crate mapping. Build with default features to use the from-scratch, \
     test-vector-verified backend."
);

mod aead;
mod argon2;
mod blake2b;
mod blake3;
mod chacha20;
mod hmac;
mod hybrid;
mod keccak;
mod ml_dsa;
mod ml_kem;
pub mod ore;
pub mod padding;
mod poly1305;
mod rand;
mod sha256;
pub mod sse;
mod x25519;
mod zeroize;

pub use argon2::argon2id;
pub use blake2b::{Blake2b, blake2b};
pub use blake3::{Hasher as Blake3, blake3, blake3_keyed};
pub use hmac::{hkdf_expand, hkdf_extract, hmac_sha256, pbkdf2_sha256};
pub use hybrid::{
    CLIENT_HELLO_LEN, ClientHello, ClientState, SERVER_HELLO_LEN, ServerHello, ServerIdentity,
    channel_open, channel_seal, client_finish, client_start, server_respond,
};
pub use ml_dsa::{
    PUBLIC_KEY_LEN as MLDSA_PUBLIC_KEY_LEN, SECRET_KEY_LEN as MLDSA_SECRET_KEY_LEN,
    SEED_LEN as MLDSA_SEED_LEN, SIGNATURE_LEN as MLDSA_SIGNATURE_LEN,
    keypair_from_seed as mldsa_keypair_from_seed, sign as mldsa_sign, verify as mldsa_verify,
};
pub use rand::fill_random;
pub use sha256::{Sha256, sha256};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = aead::TAG_LEN;

/// PBKDF2 work factor used unless the caller picks another one.
/// OWASP's 2023+ recommendation for PBKDF2-HMAC-SHA256.
pub const DEFAULT_KDF_ITERATIONS: u32 = 600_000;

/// Default Argon2id parameters (OWASP recommendation: 19 MiB, t=2, p=1).
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 19_456;
pub const DEFAULT_ARGON2_PASSES: u32 = 2;
pub const DEFAULT_ARGON2_LANES: u32 = 1;

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Decryption failed: wrong key, tampered data, or mismatched AAD.
    Open,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Open => {
                write!(f, "decryption failed: wrong key or tampered data")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Root of the key hierarchy. Derived from a passphrase, never persisted.
/// Its bytes are zeroized on drop (best-effort; see [`zeroize`]).
pub struct MasterKey([u8; KEY_LEN]);

impl Drop for MasterKey {
    fn drop(&mut self) {
        zeroize::secure_zero(&mut self.0);
    }
}

impl MasterKey {
    /// Derive the master key with PBKDF2-HMAC-SHA256.
    /// Use [`random_salt`] for `salt` and persist it; `iterations` is the
    /// work factor (see [`DEFAULT_KDF_ITERATIONS`]).
    ///
    /// Kept for databases created before Argon2id became the default;
    /// prefer [`MasterKey::derive_argon2id`] for new key material.
    pub fn derive_from_passphrase(passphrase: &str, salt: &[u8], iterations: u32) -> Self {
        let mut key = [0u8; KEY_LEN];
        pbkdf2_sha256(passphrase.as_bytes(), salt, iterations, &mut key);
        MasterKey(key)
    }

    /// Derive the master key with Argon2id (memory-hard; the default).
    /// See the `DEFAULT_ARGON2_*` constants for recommended parameters.
    pub fn derive_argon2id(
        passphrase: &str,
        salt: &[u8],
        memory_kib: u32,
        passes: u32,
        lanes: u32,
    ) -> Self {
        let mut key = [0u8; KEY_LEN];
        argon2id(
            passphrase.as_bytes(),
            salt,
            memory_kib,
            passes,
            lanes,
            &mut key,
        );
        MasterKey(key)
    }

    /// Derive a purpose-specific key, e.g. `derive_key("table:users")`.
    /// Deterministic: the same master key and context always yield the
    /// same key, so nothing but the salt needs to be stored.
    pub fn derive_key(&self, context: &str) -> CipherKey {
        let prk = hkdf_extract(b"ciphra/v0/subkey", &self.0);
        let mut key = [0u8; KEY_LEN];
        hkdf_expand(&prk, context.as_bytes(), &mut key);
        CipherKey(key)
    }

    /// Derive a 32-byte seed for a purpose, e.g. a signing key. Like
    /// [`derive_key`](Self::derive_key) but returns raw bytes rather than
    /// a cipher key — used to seed deterministic key generation (ML-DSA
    /// audit-root signing) so the key is reproducible from the passphrase
    /// and never stored.
    pub fn derive_seed(&self, context: &str) -> [u8; 32] {
        let prk = hkdf_extract(b"ciphra/v0/seed", &self.0);
        let mut seed = [0u8; 32];
        hkdf_expand(&prk, context.as_bytes(), &mut seed);
        seed
    }

    /// Deterministic keyed tag: an opaque, stable identifier for `data`
    /// that reveals nothing about it without the master key. Used to
    /// name objects (e.g. tables) inside storage keys, where a random
    /// nonce cannot be used because lookups must be repeatable.
    ///
    /// Leakage: equality only — the same `(purpose, data)` always maps
    /// to the same tag under one master key.
    pub fn keyed_tag(&self, purpose: &str, data: &[u8]) -> [u8; 32] {
        let tag_key = self.derive_key(&format!("tag:{purpose}"));
        hmac_sha256(&tag_key.0, data)
    }
}

/// A ChaCha20-Poly1305 key for one table / purpose. Zeroized on drop
/// (best-effort; see [`zeroize`]).
pub struct CipherKey([u8; KEY_LEN]);

impl Drop for CipherKey {
    fn drop(&mut self) {
        zeroize::secure_zero(&mut self.0);
    }
}

impl CipherKey {
    /// Encrypt `plaintext`, binding it to `aad` (authenticated, not
    /// encrypted). Every call draws a fresh random nonce.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill_random(&mut nonce);
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&aead::seal(&self.0, &nonce, plaintext, aad));
        sealed
    }

    /// Decrypt an envelope produced by [`CipherKey::seal`] with the same `aad`.
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(CryptoError::Open);
        }
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().unwrap();
        aead::open(&self.0, &nonce, rest, aad).ok_or(CryptoError::Open)
    }
}

/// Generate a random salt for [`MasterKey::derive_from_passphrase`].
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::fill_random(&mut salt);
    salt
}

#[cfg(test)]
pub(crate) mod test_util {
    /// Decode a hex string; test helper only.
    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(s.len().is_multiple_of(2), "odd-length hex string");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> MasterKey {
        // Low iteration count: tests exercise correctness, not work factor.
        MasterKey::derive_from_passphrase("correct horse battery staple", b"0123456789abcdef", 2)
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = master().derive_key("table:users");
        let sealed = key.seal(b"top secret row", b"users/1");
        assert!(!sealed.windows(14).any(|w| w == b"top secret row"));
        assert_eq!(key.open(&sealed, b"users/1").unwrap(), b"top secret row");
    }

    #[test]
    fn key_derivation_is_deterministic_and_domain_separated() {
        let a = master().derive_key("table:users");
        let b = master().derive_key("table:users");
        let c = master().derive_key("table:orders");
        let sealed = a.seal(b"x", b"");
        assert_eq!(b.open(&sealed, b"").unwrap(), b"x");
        assert_eq!(c.open(&sealed, b""), Err(CryptoError::Open));
    }

    #[test]
    fn wrong_passphrase_fails_to_open() {
        let key = master().derive_key("table:users");
        let sealed = key.seal(b"data", b"");
        let wrong = MasterKey::derive_from_passphrase("wrong", b"0123456789abcdef", 2)
            .derive_key("table:users");
        assert_eq!(wrong.open(&sealed, b""), Err(CryptoError::Open));
    }

    #[test]
    fn aad_mismatch_is_detected() {
        // A ciphertext moved to another row must not decrypt.
        let key = master().derive_key("t");
        let sealed = key.seal(b"row for id 1", b"users/1");
        assert_eq!(key.open(&sealed, b"users/2"), Err(CryptoError::Open));
    }

    #[test]
    fn nonces_are_unique_per_seal() {
        let key = master().derive_key("t");
        let a = key.seal(b"same plaintext", b"");
        let b = key.seal(b"same plaintext", b"");
        assert_ne!(a, b);
    }

    #[test]
    fn keyed_tags_are_deterministic_and_scoped() {
        let m = master();
        assert_eq!(
            m.keyed_tag("table", b"users"),
            m.keyed_tag("table", b"users")
        );
        assert_ne!(
            m.keyed_tag("table", b"users"),
            m.keyed_tag("table", b"orders")
        );
        assert_ne!(
            m.keyed_tag("table", b"users"),
            m.keyed_tag("index", b"users")
        );
        let other = MasterKey::derive_from_passphrase("other", b"0123456789abcdef", 2);
        assert_ne!(
            m.keyed_tag("table", b"users"),
            other.keyed_tag("table", b"users")
        );
    }

    #[test]
    fn kdf_iterations_are_part_of_the_key() {
        let a = MasterKey::derive_from_passphrase("pass", b"0123456789abcdef", 2);
        let b = MasterKey::derive_from_passphrase("pass", b"0123456789abcdef", 3);
        let sealed = a.derive_key("k").seal(b"x", b"");
        assert_eq!(b.derive_key("k").open(&sealed, b""), Err(CryptoError::Open));
    }
}
