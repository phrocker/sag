//! Ed25519 signing and strict verification.
//!
//! Known answers come from RFC 8032 section 7.1. The rest is hostile
//! input: every single-bit change to a message, a signature or a key;
//! keys and signatures that are all zero, of small order, or not in
//! canonical form; random garbage; and a signed statement built with the
//! canonical encoder in which each field is changed in turn.
//!
//! Runs are deterministic: the generator is seeded.

use sag_evidence::encode::Encoder;
use sag_evidence::{verify, Digest, PublicKey, Signature, SigningKey};
use sag_ir::examples::{ledger_os, ledger_os_with_review};

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N, "wrong length: {text}");
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

struct Vector {
    seed: [u8; 32],
    public: [u8; 32],
    message: &'static [u8],
    signature: [u8; 64],
}

/// RFC 8032 section 7.1, TEST 1, TEST 2 and TEST 3.
fn rfc8032() -> [Vector; 3] {
    [
        Vector {
            seed: unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
            public: unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
            message: &[],
            signature: unhex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        },
        Vector {
            seed: unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
            public: unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
            message: &[0x72],
            signature: unhex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        },
        Vector {
            seed: unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
            public: unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
            message: &[0xaf, 0x82],
            signature: unhex(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        },
    ]
}

#[test]
fn rfc8032_vectors_sign() {
    for (i, v) in rfc8032().iter().enumerate() {
        let key = SigningKey::from_seed(&v.seed);
        assert_eq!(key.public(), PublicKey(v.public), "TEST {}", i + 1);
        assert_eq!(
            key.sign(v.message),
            Signature(v.signature),
            "TEST {}",
            i + 1
        );
    }
}

#[test]
fn rfc8032_vectors_verify() {
    for (i, v) in rfc8032().iter().enumerate() {
        assert!(
            verify(&PublicKey(v.public), v.message, &Signature(v.signature)),
            "TEST {}",
            i + 1
        );
    }
}

#[test]
fn rfc8032_vectors_do_not_verify_for_one_another() {
    let vectors = rfc8032();
    for (i, a) in vectors.iter().enumerate() {
        for (j, b) in vectors.iter().enumerate() {
            if i == j {
                continue;
            }
            // Wrong key, wrong message, wrong signature.
            assert!(!verify(
                &PublicKey(b.public),
                a.message,
                &Signature(a.signature)
            ));
            assert!(!verify(
                &PublicKey(a.public),
                b.message,
                &Signature(a.signature)
            ));
            assert!(!verify(
                &PublicKey(a.public),
                a.message,
                &Signature(b.signature)
            ));
        }
    }
}

/// A longer message than the RFC vectors used here have, so that bit flips
/// in a message get real coverage.
fn long_case() -> (PublicKey, Vec<u8>, Signature) {
    let key = SigningKey::from_seed(&[7u8; 32]);
    let message: Vec<u8> = (0..150).map(|i| (i % 251) as u8).collect();
    let signature = key.sign(&message);
    (key.public(), message, signature)
}

fn cases() -> Vec<(PublicKey, Vec<u8>, Signature)> {
    let mut out: Vec<_> = rfc8032()
        .iter()
        .map(|v| {
            (
                PublicKey(v.public),
                v.message.to_vec(),
                Signature(v.signature),
            )
        })
        .collect();
    out.push(long_case());
    out
}

#[test]
fn any_flipped_bit_in_the_message_fails() {
    for (key, message, signature) in cases() {
        assert!(verify(&key, &message, &signature));
        for byte in 0..message.len() {
            for bit in 0..8 {
                let mut changed = message.clone();
                changed[byte] ^= 1 << bit;
                assert!(!verify(&key, &changed, &signature), "byte {byte} bit {bit}");
            }
        }
    }
}

#[test]
fn any_flipped_bit_in_the_signature_fails() {
    for (key, message, signature) in cases() {
        for byte in 0..64 {
            for bit in 0..8 {
                let mut changed = signature;
                changed.0[byte] ^= 1 << bit;
                assert!(!verify(&key, &message, &changed), "byte {byte} bit {bit}");
            }
        }
    }
}

#[test]
fn any_flipped_bit_in_the_key_fails() {
    for (key, message, signature) in cases() {
        for byte in 0..32 {
            for bit in 0..8 {
                let mut changed = key;
                changed.0[byte] ^= 1 << bit;
                assert!(
                    !verify(&changed, &message, &signature),
                    "byte {byte} bit {bit}"
                );
            }
        }
    }
}

#[test]
fn a_changed_message_length_fails() {
    let (key, message, signature) = long_case();
    assert!(!verify(&key, &message[..message.len() - 1], &signature));
    assert!(!verify(&key, &message[1..], &signature));
    assert!(!verify(&key, &[], &signature));
    let mut longer = message.clone();
    longer.push(0);
    assert!(!verify(&key, &longer, &signature));
}

#[test]
fn the_wrong_key_fails() {
    let message = b"pay acct-7";
    let ours = SigningKey::from_seed(&[1u8; 32]);
    let theirs = SigningKey::from_seed(&[2u8; 32]);
    assert_ne!(ours.public(), theirs.public());
    let signature = ours.sign(message);
    assert!(verify(&ours.public(), message, &signature));
    assert!(!verify(&theirs.public(), message, &signature));
    assert!(!verify(&ours.public(), message, &theirs.sign(message)));
}

#[test]
fn signing_is_deterministic_and_depends_on_everything() {
    let a = SigningKey::from_seed(&[1u8; 32]);
    let again = SigningKey::from_seed(&[1u8; 32]);
    assert_eq!(a.public(), again.public());
    assert_eq!(a.sign(b"m"), again.sign(b"m"));
    assert_ne!(a.sign(b"m"), a.sign(b"n"));
    assert_ne!(a.sign(b""), a.sign(b"\0"));
    let b = SigningKey::from_seed(&[2u8; 32]);
    assert_ne!(a.sign(b"m"), b.sign(b"m"));
}

#[test]
fn all_zero_inputs_fail() {
    let (key, message, signature) = long_case();
    let zero_key = PublicKey([0u8; 32]);
    let zero_signature = Signature([0u8; 64]);
    assert!(!verify(&zero_key, &message, &signature));
    assert!(!verify(&key, &message, &zero_signature));
    assert!(!verify(&zero_key, &message, &zero_signature));
    assert!(!verify(&zero_key, &[], &zero_signature));
    assert!(!verify(&PublicKey([0xff; 32]), &message, &signature));
    assert!(!verify(&key, &message, &Signature([0xff; 64])));
    assert!(!verify(&PublicKey([0xff; 32]), &[], &Signature([0xff; 64])));
}

/// The encodings of the points of small order on the curve, including the
/// non-canonical ones. A key that is one of these signs nothing: for some
/// of them a fixed "signature" would otherwise pass for every message.
const SMALL_ORDER: [&str; 14] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

#[test]
fn small_order_keys_fail() {
    let (_, message, real_signature) = long_case();
    for key_hex in SMALL_ORDER {
        let key = PublicKey(unhex(key_hex));
        assert!(!verify(&key, &message, &real_signature), "key {key_hex}");
        // `R` of small order and `s = 0`: with the neutral element as key
        // and as `R`, the plain verification equation holds for every
        // message. Strict verification must refuse all of these.
        for r_hex in SMALL_ORDER {
            let mut forged = [0u8; 64];
            forged[..32].copy_from_slice(&unhex::<32>(r_hex));
            for m in [&[][..], &message[..], b"any message at all"] {
                assert!(
                    !verify(&key, m, &Signature(forged)),
                    "key {key_hex}, R {r_hex}"
                );
            }
        }
    }
}

#[test]
fn small_order_r_fails_under_a_real_key() {
    let (key, message, real) = long_case();
    for r_hex in SMALL_ORDER {
        let mut forged = real;
        forged.0[..32].copy_from_slice(&unhex::<32>(r_hex));
        assert!(!verify(&key, &message, &forged), "R {r_hex}");
        forged.0[32..].fill(0);
        assert!(!verify(&key, &message, &forged), "R {r_hex}, s = 0");
    }
}

/// The order of the base point, little-endian:
/// 2^252 + 27742317777372353535851937790883648493.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// `s + L` describes the same scalar as `s`, so a verifier that does not
/// insist on the reduced form accepts a second encoding of every
/// signature. Strict verification must not.
#[test]
fn a_signature_with_unreduced_s_fails() {
    for (key, message, signature) in cases() {
        let mut changed = signature;
        let mut carry = 0u16;
        for (byte, order) in changed.0[32..].iter_mut().zip(GROUP_ORDER) {
            let sum = u16::from(*byte) + u16::from(order) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "s + L fits in 32 bytes");
        assert_ne!(changed, signature);
        assert!(verify(&key, &message, &signature));
        assert!(!verify(&key, &message, &changed));
    }
}

// ---- random garbage ----

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = (self.next() >> 32) as u8;
        }
    }
}

fn iterations() -> usize {
    std::env::var("SAG_CHAOS_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500)
}

#[test]
fn random_keys_and_signatures_fail_without_panicking() {
    let mut r = Rng(0xed25_5190_0000_0001);
    let (real_key, real_message, real_signature) = long_case();
    for _ in 0..iterations() {
        let mut key = [0u8; 32];
        let mut signature = [0u8; 64];
        let mut message = vec![0u8; (r.next() % 80) as usize];
        r.fill(&mut key);
        r.fill(&mut signature);
        r.fill(&mut message);
        // About half of all 32-byte strings are not a point at all.
        assert!(!verify(&PublicKey(key), &message, &Signature(signature)));
        assert!(!verify(&PublicKey(key), &real_message, &real_signature));
        assert!(!verify(&real_key, &real_message, &Signature(signature)));
        assert!(!verify(&real_key, &message, &real_signature));
    }
}

#[test]
fn random_keys_sign_and_verify() {
    let mut r = Rng(0xed25_5190_0000_0002);
    let mut previous: Option<(PublicKey, Vec<u8>, Signature)> = None;
    for _ in 0..iterations() / 10 {
        let mut seed = [0u8; 32];
        let mut message = vec![0u8; (r.next() % 300) as usize];
        r.fill(&mut seed);
        r.fill(&mut message);
        let key = SigningKey::from_seed(&seed);
        let signature = key.sign(&message);
        assert!(verify(&key.public(), &message, &signature));
        if let Some((other_key, other_message, other_signature)) = &previous {
            assert!(!verify(other_key, &message, &signature));
            assert!(!verify(&key.public(), other_message, &signature));
            assert!(!verify(&key.public(), &message, other_signature));
        }
        previous = Some((key.public(), message, signature));
    }
}

// ---- a statement built with the canonical encoder ----

/// A stand-in for the statements other crates will define: a domain
/// constant, the digest of a netlist, and a few fields of each shape.
#[derive(Clone, Debug, PartialEq)]
struct Statement {
    netlist: Digest,
    lineage: u64,
    channel: String,
    verb: String,
    gates: Vec<String>,
    expiry: Option<u64>,
    delta: i64,
    consumed: bool,
}

impl Statement {
    fn encode(&self) -> Vec<u8> {
        let Statement {
            netlist,
            lineage,
            channel,
            verb,
            gates,
            expiry,
            delta,
            consumed,
        } = self;
        let mut e = Encoder::new();
        e.domain(b"SAG-TEST-STATEMENT\0");
        e.bytes(&netlist.0);
        e.u64(*lineage);
        e.str(channel);
        e.str(verb);
        e.seq(gates, |e, g| e.str(g));
        e.option(*expiry, |e, v| e.u64(v));
        e.i64(*delta);
        e.bool(*consumed);
        e.finish()
    }
}

fn statement() -> Statement {
    Statement {
        netlist: ledger_os().validate().expect("valid").digest(),
        lineage: 3,
        channel: "analyst-to-writer".into(),
        verb: "propose".into(),
        gates: vec!["CommitGate".into(), "ReviewGate".into()],
        expiry: Some(900),
        delta: -1,
        consumed: false,
    }
}

fn changed_statements() -> Vec<(&'static str, Statement)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, change: &dyn Fn(&mut Statement)| {
        let mut s = statement();
        change(&mut s);
        out.push((name, s));
    };
    add("another netlist", &|s| {
        s.netlist = ledger_os_with_review().digest();
    });
    add("one bit of the netlist digest", &|s| s.netlist.0[31] ^= 1);
    add("lineage", &|s| s.lineage = 4);
    add("channel", &|s| s.channel = "reviewer-to-writer".into());
    add("verb", &|s| s.verb = "review".into());
    add("channel and verb swapped", &|s| {
        std::mem::swap(&mut s.channel, &mut s.verb);
    });
    add("channel and verb split differently", &|s| {
        s.channel = "analyst-to-writerp".into();
        s.verb = "ropose".into();
    });
    add("a gate removed", &|s| {
        s.gates.pop();
    });
    add("a gate added", &|s| s.gates.push("ThirdGate".into()));
    add("gates reordered", &|s| s.gates.swap(0, 1));
    add("gates merged", &|s| {
        s.gates = vec!["CommitGateReviewGate".into()];
    });
    add("no gates", &|s| s.gates.clear());
    add("expiry", &|s| s.expiry = Some(901));
    add("no expiry", &|s| s.expiry = None);
    add("expiry zero", &|s| s.expiry = Some(0));
    add("delta", &|s| s.delta = 1);
    add("consumed", &|s| s.consumed = true);
    out
}

#[test]
fn a_signed_statement_verifies_and_any_changed_field_fails() {
    let key = SigningKey::from_seed(&[9u8; 32]);
    let original = statement();
    let bytes = original.encode();
    let signature = key.sign(&bytes);
    assert!(verify(&key.public(), &bytes, &signature));
    // Encoding again gives the same bytes, so the signature still holds.
    assert!(verify(&key.public(), &statement().encode(), &signature));

    let changed = changed_statements();
    assert!(changed.len() >= 15);
    let mut seen = vec![bytes.clone()];
    for (name, s) in &changed {
        assert_ne!(*s, original, "`{name}` changed nothing");
        let other = s.encode();
        assert!(
            !seen.contains(&other),
            "`{name}` encodes like an earlier statement"
        );
        assert!(
            !verify(&key.public(), &other, &signature),
            "the signature still verifies after: {name}"
        );
        // And the other way round.
        assert!(verify(&key.public(), &other, &key.sign(&other)));
        assert!(!verify(&key.public(), &bytes, &key.sign(&other)), "{name}");
        seen.push(other);
    }
}

#[test]
fn a_signature_over_a_netlist_digest_binds_the_netlist() {
    let key = SigningKey::from_seed(&[5u8; 32]);
    let sign = |digest: Digest| {
        let mut e = Encoder::new();
        e.domain(b"SAG-TEST-NETLIST-APPROVAL\0");
        e.bytes(&digest.0);
        let bytes = e.finish();
        (key.sign(&bytes), bytes)
    };
    let (plain_signature, plain) = sign(ledger_os().digest());
    let (review_signature, review) = sign(ledger_os_with_review().digest());
    assert!(verify(&key.public(), &plain, &plain_signature));
    assert!(verify(&key.public(), &review, &review_signature));
    assert!(!verify(&key.public(), &review, &plain_signature));
    assert!(!verify(&key.public(), &plain, &review_signature));

    // One changed field of the netlist is enough.
    let mut edited = ledger_os();
    edited.version += 1;
    let (_, edited_bytes) = sign(edited.digest());
    assert!(!verify(&key.public(), &edited_bytes, &plain_signature));

    // A signature over the raw netlist encoding is not a signature over
    // the approval statement, and the reverse: the domains differ.
    let raw = ledger_os().encode();
    assert!(!verify(&key.public(), &raw, &plain_signature));
    assert!(!verify(&key.public(), &plain, &key.sign(&raw)));
}

#[test]
fn debug_output_does_not_show_the_seed() {
    let seed = [0xabu8; 32];
    let key = SigningKey::from_seed(&seed);
    let shown = format!("{key:?}");
    assert!(!shown.contains("abababab"), "{shown}");
    let public: String = key.public().0.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(shown, format!("SigningKey(public: {public})"));
    assert_eq!(
        format!("{:?}", key.public()),
        format!("PublicKey({public})")
    );
    let signature = Signature([0x0f; 64]);
    assert_eq!(
        format!("{signature:?}"),
        format!("Signature({})", "0f".repeat(64))
    );
}
