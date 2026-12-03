//! Hybrid signatures: both halves are needed, and the ML-DSA half agrees
//! with a second, independent implementation.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sag_evidence::hybrid::{
    verify, SigningKey, CONTEXT, ED25519_SIGNATURE_LEN, ML_DSA_65_SIGNATURE_LEN, SIGNATURE_LEN,
};
use sag_ir::{sha256, VerifyingKey, ML_DSA_65_KEY_LEN};

fn seeds(name: &str) -> ([u8; 32], [u8; 32]) {
    (
        sha256(format!("sag example key: {name}").as_bytes()),
        sha256(format!("sag example key: {name} / ML-DSA-65").as_bytes()),
    )
}

fn key(name: &str) -> SigningKey {
    let (ed, ml) = seeds(name);
    SigningKey::from_seeds(&ed, &ml)
}

fn halves(k: &VerifyingKey) -> ([u8; 32], Vec<u8>) {
    let VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 } = k;
    (*ed25519, ml_dsa_65.clone())
}

const MESSAGE: &[u8] = b"SAG-APPROVAL\0 a statement";

#[test]
fn sizes_and_determinism() {
    assert_eq!(ED25519_SIGNATURE_LEN, 64);
    assert_eq!(ML_DSA_65_SIGNATURE_LEN, 3309);
    assert_eq!(SIGNATURE_LEN, 3373);
    let k = key("Approver");
    let (_, ml) = halves(&k.public());
    assert_eq!(ml.len(), ML_DSA_65_KEY_LEN);
    let a = k.sign(MESSAGE);
    assert_eq!(a.len(), SIGNATURE_LEN);
    assert_eq!(a, k.sign(MESSAGE), "signing is deterministic");
    assert_ne!(a, k.sign(b"another message"));
    assert!(verify(&k.public(), MESSAGE, &a));
    assert!(!verify(&k.public(), b"another message", &a));
    assert!(!verify(&key("Writer").public(), MESSAGE, &a));
}

#[test]
fn a_second_implementation_derives_the_example_approvers_key() {
    let (_, ml_seed) = seeds("Approver");
    let (theirs, _) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
    let (_, ours) = halves(&sag_ir::examples::example_approver_key());
    assert_eq!(theirs.into_bytes().as_slice(), ours.as_slice());
}

#[test]
fn the_ml_dsa_half_agrees_with_a_second_implementation() {
    for name in [
        "Approver", "Writer", "Analyst", "Operator", "a", "b", "c", "d",
    ] {
        let ours = key(name);
        let (_, our_public) = halves(&ours.public());
        let (_, ml_seed) = seeds(name);
        let (their_public, their_secret) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
        assert_eq!(
            their_public.clone().into_bytes().as_slice(),
            our_public.as_slice(),
            "{name}: the two implementations derive different public keys"
        );
        for message in [&b""[..], b"x", MESSAGE, &[0xA5; 5000]] {
            let signature = ours.sign(message);
            let (classical, post_quantum) = signature.split_at(ED25519_SIGNATURE_LEN);
            // Their verifier accepts our ML-DSA half, under our context.
            let as_theirs: [u8; ML_DSA_65_SIGNATURE_LEN] = post_quantum.try_into().unwrap();
            assert!(their_public.verify(message, &as_theirs, CONTEXT), "{name}");
            assert!(!their_public.verify(message, &as_theirs, b""), "{name}");
            // Their deterministic signature is ours, byte for byte.
            let theirs = their_secret
                .try_sign_with_seed(&[0; 32], message, CONTEXT)
                .unwrap();
            assert_eq!(theirs.as_slice(), post_quantum, "{name}");
            // Our verifier accepts a hybrid built from their half.
            let mut mixed = classical.to_vec();
            mixed.extend_from_slice(&theirs);
            assert!(verify(&ours.public(), message, &mixed));
        }
    }
}

#[test]
fn a_signature_made_under_another_context_is_refused() {
    let ours = key("Approver");
    let (_, ml_seed) = seeds("Approver");
    let (_, their_secret) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
    let good = ours.sign(MESSAGE);
    for context in [&b""[..], b"SAG2", b"sag", b"SA"] {
        let other = their_secret
            .try_sign_with_seed(&[0; 32], MESSAGE, context)
            .unwrap();
        let mut mixed = good[..ED25519_SIGNATURE_LEN].to_vec();
        mixed.extend_from_slice(&other);
        assert!(!verify(&ours.public(), MESSAGE, &mixed), "{context:?}");
    }
}

#[test]
fn neither_half_is_enough_on_its_own() {
    let approver = key("Approver");
    let forger = key("Writer");
    let public = approver.public();
    let good = approver.sign(MESSAGE);
    let forged = forger.sign(MESSAGE);
    let (good_ed, good_ml) = good.split_at(ED25519_SIGNATURE_LEN);
    let (forged_ed, forged_ml) = forged.split_at(ED25519_SIGNATURE_LEN);
    let join = |a: &[u8], b: &[u8]| [a, b].concat();

    assert!(verify(&public, MESSAGE, &join(good_ed, good_ml)));
    // An attacker who can forge Ed25519 but not ML-DSA, and the reverse.
    assert!(!verify(&public, MESSAGE, &join(good_ed, forged_ml)));
    assert!(!verify(&public, MESSAGE, &join(forged_ed, good_ml)));
    assert!(!verify(&public, MESSAGE, &join(forged_ed, forged_ml)));
    // A genuine half over another message beside a genuine half over this.
    let other = approver.sign(b"another message");
    let (other_ed, other_ml) = other.split_at(ED25519_SIGNATURE_LEN);
    assert!(!verify(&public, MESSAGE, &join(good_ed, other_ml)));
    assert!(!verify(&public, MESSAGE, &join(other_ed, good_ml)));
    // One half presented alone, padded, repeated, or with anything added.
    assert!(!verify(&public, MESSAGE, good_ed));
    assert!(!verify(&public, MESSAGE, good_ml));
    assert!(!verify(
        &public,
        MESSAGE,
        &join(good_ed, &[0; ML_DSA_65_SIGNATURE_LEN])
    ));
    assert!(!verify(
        &public,
        MESSAGE,
        &join(&[0; ED25519_SIGNATURE_LEN], good_ml)
    ));
    assert!(!verify(&public, MESSAGE, &join(good_ml, good_ed)));
    assert!(!verify(&public, MESSAGE, &join(&good, &[0])));
    assert!(!verify(&public, MESSAGE, &good[..SIGNATURE_LEN - 1]));
    assert!(!verify(&public, MESSAGE, &[]));
    assert!(!verify(&public, MESSAGE, &[0; SIGNATURE_LEN]));

    // A key assembled from one party's Ed25519 half and another's ML-DSA
    // half verifies neither party's signatures.
    let (approver_ed, approver_ml) = halves(&public);
    let (forger_ed, forger_ml) = halves(&forger.public());
    for mixed_key in [
        VerifyingKey::Ed25519MlDsa65 {
            ed25519: approver_ed,
            ml_dsa_65: forger_ml.clone(),
        },
        VerifyingKey::Ed25519MlDsa65 {
            ed25519: forger_ed,
            ml_dsa_65: approver_ml.clone(),
        },
    ] {
        assert!(!verify(&mixed_key, MESSAGE, &good));
        assert!(!verify(&mixed_key, MESSAGE, &forged));
    }
}

#[test]
fn a_flipped_bit_anywhere_in_the_signature_is_refused() {
    let k = key("Approver");
    let public = k.public();
    let good = k.sign(MESSAGE);
    // Every bit of the Ed25519 half, and one bit of every byte of the
    // ML-DSA half, a different bit each time.
    for bit in 0..ED25519_SIGNATURE_LEN * 8 {
        let mut bent = good.clone();
        bent[bit / 8] ^= 1 << (bit % 8);
        assert!(!verify(&public, MESSAGE, &bent), "Ed25519 bit {bit}");
    }
    for byte in ED25519_SIGNATURE_LEN..SIGNATURE_LEN {
        let mut bent = good.clone();
        bent[byte] ^= 1 << (byte % 8);
        assert!(!verify(&public, MESSAGE, &bent), "byte {byte}");
    }
}

#[test]
fn a_flipped_bit_in_the_key_or_the_message_is_refused() {
    let k = key("Approver");
    let good = k.sign(MESSAGE);
    let (ed, ml) = halves(&k.public());
    for byte in 0..32 {
        let mut bent = ed;
        bent[byte] ^= 1 << (byte % 8);
        let bent_key = VerifyingKey::Ed25519MlDsa65 {
            ed25519: bent,
            ml_dsa_65: ml.clone(),
        };
        assert!(
            !verify(&bent_key, MESSAGE, &good),
            "Ed25519 key byte {byte}"
        );
    }
    for byte in (0..ML_DSA_65_KEY_LEN).step_by(7) {
        let mut bent = ml.clone();
        bent[byte] ^= 1 << (byte % 8);
        let bent_key = VerifyingKey::Ed25519MlDsa65 {
            ed25519: ed,
            ml_dsa_65: bent,
        };
        assert!(!verify(&bent_key, MESSAGE, &good), "ML-DSA key byte {byte}");
    }
    for byte in 0..MESSAGE.len() {
        let mut bent = MESSAGE.to_vec();
        bent[byte] ^= 1;
        assert!(!verify(&k.public(), &bent, &good), "message byte {byte}");
    }
}

#[test]
fn a_malformed_key_is_refused_without_panicking() {
    let k = key("Approver");
    let good = k.sign(MESSAGE);
    let (ed, ml) = halves(&k.public());
    for bad in [
        Vec::new(),
        vec![0; ML_DSA_65_KEY_LEN],
        vec![0xFF; ML_DSA_65_KEY_LEN],
        ml[..ML_DSA_65_KEY_LEN - 1].to_vec(),
        [ml.as_slice(), &[0]].concat(),
    ] {
        let bad_key = VerifyingKey::Ed25519MlDsa65 {
            ed25519: ed,
            ml_dsa_65: bad,
        };
        assert!(!verify(&bad_key, MESSAGE, &good));
    }
    for bad in [[0u8; 32], [0xFF; 32]] {
        let bad_key = VerifyingKey::Ed25519MlDsa65 {
            ed25519: bad,
            ml_dsa_65: ml.clone(),
        };
        assert!(!verify(&bad_key, MESSAGE, &good));
    }
}

/// Prints the example keys as Rust source. Run with
/// `cargo test -p sag-evidence --test hybrid print_example_keys -- --ignored --nocapture`.
#[test]
#[ignore = "a generator, not a check"]
fn print_example_keys() {
    for name in sag_ir::examples::EXAMPLE_PRINCIPALS {
        let (ed, ml) = halves(&key(name).public());
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        println!("KEY {name} {} {}", hex(&ed), hex(&ml));
    }
}

#[test]
fn every_example_key_is_the_key_its_seeds_give() {
    for name in sag_ir::examples::EXAMPLE_PRINCIPALS {
        assert_eq!(
            Some(key(name).public()),
            sag_ir::examples::example_key(name),
            "{name}"
        );
    }
    assert_eq!(sag_ir::examples::example_key("Nobody"), None);
}
