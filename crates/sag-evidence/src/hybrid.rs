//! Hybrid signatures: Ed25519 and ML-DSA-65 together.
//!
//! A hybrid signature is the 64-byte Ed25519 signature followed by the
//! 3309-byte ML-DSA-65 signature (FIPS 204), both over the same message.
//! It is valid only if both halves are, under the two halves of one
//! [`VerifyingKey`]. The halves are never accepted separately, and the
//! length is fixed, so there is no way to present one half alone or to say
//! which scheme a signature is meant for: the key says that.
//!
//! Why both. A large quantum computer would break Ed25519 and, as far as is
//! publicly known, not ML-DSA. ML-DSA is much newer, and the implementation
//! used here (`ml-dsa`, from the RustCrypto project) has not been
//! independently audited. Requiring both means a forger has to break both.
//!
//! ML-DSA signing here is the deterministic variant with the context string
//! [`CONTEXT`]. A signer that has a good source of randomness may use the
//! hedged variant instead: a verifier cannot tell and does not care.
//!
//! Nothing in this module implements lattice or curve arithmetic itself.

use alloc::vec::Vec;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use sag_ir::{VerifyingKey, ML_DSA_65_KEY_LEN};

/// The length in bytes of the Ed25519 half of a signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// The length in bytes of the ML-DSA-65 half of a signature.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// The length in bytes of a hybrid signature.
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_65_SIGNATURE_LEN;

/// The FIPS 204 context string every SAG signature is made under.
pub const CONTEXT: &[u8] = b"SAG";

/// Whether the Ed25519 half verifies, strictly.
fn ed25519_half(key: &[u8; 32], message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
    crate::verify(
        &crate::PublicKey(*key),
        message,
        &crate::Signature(*signature),
    )
}

/// Whether the ML-DSA-65 half verifies.
fn ml_dsa_65_half(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if key.len() != ML_DSA_65_KEY_LEN {
        return false;
    }
    let Ok(key) = EncodedVerifyingKey::<MlDsa65>::try_from(key) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    let Some(signature) = ml_dsa::Signature::<MlDsa65>::decode(&signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, CONTEXT, &signature)
}

/// Whether `signature` is a valid signature of exactly `message` under
/// `key`, by the rules of the key's scheme.
///
/// For a hybrid key that means: the signature is exactly [`SIGNATURE_LEN`]
/// bytes, its first 64 bytes are a strictly valid Ed25519 signature, and
/// the rest is a valid ML-DSA-65 signature under [`CONTEXT`]. Returns
/// `false`, and does not panic, for anything else, including a key or a
/// signature of the wrong length.
#[must_use]
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    match key {
        VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 } => {
            // The post-quantum half must be exactly its length too; its
            // decoding refuses anything else.
            let Some((classical, post_quantum)) =
                signature.split_first_chunk::<ED25519_SIGNATURE_LEN>()
            else {
                return false;
            };
            // Both halves are always checked, so that how long this takes
            // does not say which half failed.
            let classical_ok = ed25519_half(ed25519, message, classical);
            let post_quantum_ok = ml_dsa_65_half(ml_dsa_65, message, post_quantum);
            classical_ok & post_quantum_ok
        }
    }
}

/// A hybrid signing key: an Ed25519 key and an ML-DSA-65 key.
///
/// Tests and tools need it; a verifier does not.
pub struct SigningKey {
    classical: crate::SigningKey,
    post_quantum: ml_dsa::SigningKey<MlDsa65>,
}

impl SigningKey {
    /// The signing key made of the Ed25519 key with the first seed and the
    /// ML-DSA-65 key with the second. The two seeds are the secret and
    /// should be independent of each other.
    pub fn from_seeds(ed25519: &[u8; 32], ml_dsa_65: &[u8; 32]) -> Self {
        SigningKey {
            classical: crate::SigningKey::from_seed(ed25519),
            post_quantum: ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*ml_dsa_65).into()),
        }
    }

    /// The key that verifies this key's signatures.
    pub fn public(&self) -> VerifyingKey {
        use ml_dsa::signature::Keypair;
        VerifyingKey::Ed25519MlDsa65 {
            ed25519: self.classical.public().0,
            ml_dsa_65: self.post_quantum.verifying_key().encode().to_vec(),
        }
    }

    /// Signs exactly `message` with both keys. Deterministic: the same key
    /// and message always give the same [`SIGNATURE_LEN`] bytes.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&self.classical.sign(message).0);
        let post_quantum = self
            .post_quantum
            .expanded_key()
            .sign_deterministic(message, CONTEXT)
            .expect("the context string is shorter than 256 bytes");
        out.extend_from_slice(&post_quantum.encode());
        out
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigningKey(public: {:?})", self.public())
    }
}
