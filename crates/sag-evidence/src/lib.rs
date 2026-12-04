//! Signatures over SAG statements.
//!
//! SAG wants continuation and approval to be checkable by anyone who holds
//! a public key: a verifier checks a signature over a canonical
//! statement, and that statement includes the digest of the netlist it was
//! made under. This crate is the signature half. The statement half is
//! [`sag_ir::encode`], re-exported here as [`encode`], and
//! [`sag_ir::ValidNetlist::digest`].
//!
//! # What is here
//!
//! * [`hybrid`]: what SAG actually uses. A signature is Ed25519 and
//!   ML-DSA-65 (FIPS 204) together, and both must verify, so that a forger
//!   has to break both the elliptic curve and the lattice scheme.
//! * [`verify`]: strict Ed25519 verification of a message under a public
//!   key. It returns `false` for anything it does not accept, including
//!   bytes that are not a key at all, and does not panic.
//! * [`SigningKey`]: makes signatures from a 32-byte seed. Tests and tools
//!   need it; a verifier does not.
//!
//! The elliptic-curve arithmetic is `ed25519-dalek`. Nothing in this crate
//! implements curve operations itself.
//!
//! # What "strict" means
//!
//! [`verify`] uses `ed25519-dalek`'s `verify_strict`. On top of the basic
//! equation it rejects a public key of small order, a signature whose `R`
//! is of small order, and a signature whose `s` is not reduced. Without
//! those checks one signature can be valid for several messages or keys,
//! or exist in several encodings.
//!
//! # What is not here
//!
//! This crate does not define any statement, does not say which key may
//! sign what, and stores no keys. A signature that verifies shows only
//! that the holder of the key signed exactly those bytes. Statements must
//! start with their own domain constant (see
//! [`Encoder::domain`](sag_ir::encode::Encoder::domain)) so that a
//! signature over one kind of statement cannot be presented as another.
//!
//! This is not a core crate: it depends on a crate from outside the
//! workspace. It is still `no_std`.

#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

pub mod hybrid;

use core::fmt;

use ed25519_dalek::Signer;

pub use sag_ir::encode;
pub use sag_ir::Digest;

/// An Ed25519 public key: 32 bytes, as in RFC 8032.
///
/// Any 32 bytes can be held here. Whether they are a usable key is decided
/// by [`verify`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(pub [u8; 32]);

/// An Ed25519 signature: 64 bytes, as in RFC 8032.
///
/// Any 64 bytes can be held here. Whether they are a signature of anything
/// is decided by [`verify`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature(pub [u8; 64]);

fn hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        hex(&self.0, f)?;
        f.write_str(")")
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(")?;
        hex(&self.0, f)?;
        f.write_str(")")
    }
}

/// Whether `signature` is a valid Ed25519 signature of exactly `message`
/// under `key`, by the strict rules described in the crate documentation.
///
/// Returns `false`, and does not panic, for a key that is not a point on
/// the curve, a key of small order, a signature that is not in canonical
/// form, or a signature that simply does not match.
#[must_use]
pub fn verify(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&key.0) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
    key.verify_strict(message, &signature).is_ok()
}

/// An Ed25519 signing key.
///
/// The key is wiped from memory when this value is dropped. It is not
/// `Clone` and its `Debug` output shows only the public key.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// The signing key derived from a 32-byte seed, as in RFC 8032. Every
    /// seed gives a key. The seed is the secret: whoever has it can sign.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        SigningKey(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The public key that verifies this key's signatures.
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }

    /// Signs exactly `message`. Ed25519 signing is deterministic: the same
    /// key and message always give the same signature.
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).to_bytes())
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(public: ")?;
        hex(&self.public().0, f)?;
        f.write_str(")")
    }
}
