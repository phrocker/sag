//! Evidence as text: it reads back as what was written, and what is not
//! evidence is refused with a place.

use std::collections::BTreeSet;

use sag_authority::{Atom, Authority, Constraint, Privilege};
use sag_compiler::{compile_evidence, print_evidence, EvidenceFile};
use sag_ir::Digest;
use sag_model::artifact::{Artifact, Step};

fn held(privileges: impl IntoIterator<Item = Privilege>) -> Authority {
    let mut a = Authority::none();
    for p in privileges {
        a.insert(p).unwrap();
    }
    a
}

fn sample() -> EvidenceFile {
    let p = |op: &str, c: Constraint, gates: &[&str]| {
        Privilege::new(
            "Ledger",
            op,
            c,
            gates.iter().map(|g| sag_authority::GateId::from(*g)),
        )
        .unwrap()
    };
    let any = Constraint::any;
    EvidenceFile {
        system: Digest([7; 32]),
        artifacts: vec![
            Artifact {
                step: Step::Originate {
                    origin: "operator-request".into(),
                    nonce: 0,
                },
                principal: "Analyst".into(),
                bound: held([
                    p(
                        "read",
                        any().with("account", Atom::one_of(["a", "b \"q\" \\"])),
                        &[],
                    ),
                    p(
                        "append",
                        any()
                            .with("n", Atom::range(-3, 9))
                            .with("path", Atom::prefix("/x")),
                        &["G1", "G2"],
                    ),
                ]),
                expiry: 100,
                signature: vec![0x00, 0xab, 0xff],
            },
            Artifact {
                step: Step::Continue {
                    parent: Digest([1; 32]),
                    channel: "a-to-b".into(),
                    verb: "propose".into(),
                },
                principal: "Writer".into(),
                bound: held([p("append", any(), &["G1"])]),
                expiry: i64::MAX as u64,
                signature: Vec::new(),
            },
            Artifact {
                step: Step::Attenuate {
                    parent: Digest([2; 32]),
                },
                principal: "Writer".into(),
                bound: Authority::none(),
                expiry: 0,
                signature: vec![1],
            },
            Artifact {
                step: Step::Join {
                    parents: BTreeSet::from([Digest([3; 32]), Digest([4; 32]), Digest([0xfe; 32])]),
                },
                principal: "Writer".into(),
                bound: Authority::none(),
                expiry: 5,
                signature: Vec::new(),
            },
            Artifact {
                step: Step::Originate {
                    origin: "o".into(),
                    nonce: i64::MAX as u64,
                },
                principal: "P".into(),
                bound: Authority::none(),
                expiry: 1,
                signature: Vec::new(),
            },
        ],
    }
}

#[test]
fn evidence_reads_back_as_what_was_written() {
    let file = sample();
    let text = print_evidence(&file);
    let back = compile_evidence(&text).unwrap_or_else(|d| panic!("{d}\n{text}"));
    assert_eq!(back, file);
    assert_eq!(print_evidence(&back), text);
    // Each artifact is introduced by its name.
    for a in &file.artifacts {
        assert!(text.contains(&format!("\n# {}\nARTIFACT {{\n", a.id(&file.system))));
    }
    // An unsigned artifact has no signature line; a signed one has its bytes.
    assert_eq!(text.matches("SIGNATURE").count(), 2);
    assert!(text.contains("  SIGNATURE \"00abff\";\n"));
    let empty = EvidenceFile {
        system: Digest([0; 32]),
        artifacts: Vec::new(),
    };
    assert_eq!(compile_evidence(&print_evidence(&empty)).unwrap(), empty);
    assert_eq!(
        print_evidence(&empty),
        format!("EVIDENCE FOR \"{}\";\n", "00".repeat(32))
    );
}

#[test]
fn the_text_is_read_field_by_field() {
    let d = |b: u8| format!("{b:02x}").repeat(32);
    let text = format!(
        "// by hand\nEVIDENCE FOR \"{}\";\nARTIFACT {{ EXPIRES 9; SIGNATURE \"0A0b\"; MAY R.o; AT P; MAY R.p VIA G; JOIN \"{}\", \"{}\"; }}\nARTIFACT {{ AT Q; ORIGINATE o NONCE 3; EXPIRES 4; }}",
        d(0xAB),
        d(2),
        d(1)
    );
    let file = compile_evidence(&text).unwrap();
    assert_eq!(file.system, Digest([0xab; 32]));
    assert_eq!(file.artifacts.len(), 2);
    let a = &file.artifacts[0];
    assert_eq!(
        a.step,
        Step::Join {
            parents: BTreeSet::from([Digest([1; 32]), Digest([2; 32])])
        }
    );
    assert_eq!(
        (a.principal.0.as_str(), a.expiry, a.signature.as_slice()),
        ("P", 9, &[0x0a, 0x0b][..])
    );
    assert_eq!(a.bound.privileges().count(), 2);
    let b = &file.artifacts[1];
    assert_eq!(
        b.step,
        Step::Originate {
            origin: "o".into(),
            nonce: 3
        }
    );
    assert_eq!(
        (b.principal.0.as_str(), b.expiry, b.signature.is_empty()),
        ("Q", 4, true)
    );
    assert_eq!(b.bound, Authority::none());
}

#[test]
fn what_is_not_evidence_is_refused() {
    let d = "11".repeat(32);
    let head = format!("EVIDENCE FOR \"{d}\";\n");
    let says = |body: &str, part: &str| {
        let text = format!("{head}{body}");
        let e = compile_evidence(&text)
            .err()
            .unwrap_or_else(|| panic!("accepted: {body}"));
        assert!(e.line >= 1 && e.column >= 1);
        assert!(
            e.message.contains(part),
            "{body}\nsaid: {e}\nwanted: {part}"
        );
    };
    let ok = "ORIGINATE o NONCE 1; AT P; EXPIRES 1;";
    assert!(compile_evidence(&format!("{head}ARTIFACT {{ {ok} }}")).is_ok());
    says("ARTIFACT { AT P; EXPIRES 1; }", "has no step");
    says(
        "ARTIFACT { ORIGINATE o NONCE 1; EXPIRES 1; }",
        "has no principal",
    );
    says("ARTIFACT { ORIGINATE o NONCE 1; AT P; }", "has no expiry");
    says(
        &format!("ARTIFACT {{ {ok} ATTENUATE \"{d}\"; }}"),
        "one step",
    );
    says(
        &format!("ARTIFACT {{ {ok} CONTINUE \"{d}\" OVER c DO v; }}"),
        "one step",
    );
    says(&format!("ARTIFACT {{ {ok} JOIN \"{d}\"; }}"), "one step");
    says(
        &format!("ARTIFACT {{ {ok} ORIGINATE o NONCE 1; }}"),
        "one step",
    );
    says(&format!("ARTIFACT {{ {ok} AT Q; }}"), "one principal");
    says(&format!("ARTIFACT {{ {ok} EXPIRES 2; }}"), "one expiry");
    says(
        &format!("ARTIFACT {{ {ok} SIGNATURE \"00\"; SIGNATURE \"00\"; }}"),
        "one signature",
    );
    says(
        &format!("ARTIFACT {{ {ok} SIGNATURE \"\"; }}"),
        "cannot be empty",
    );
    says(
        &format!("ARTIFACT {{ {ok} SIGNATURE \"0\"; }}"),
        "even number of hex digits",
    );
    says(
        &format!("ARTIFACT {{ {ok} MAY R.o; MAY R.o VIA G; }}"),
        "listed twice",
    );
    says(
        &format!("ARTIFACT {{ {ok} MAY R.o WHERE n in 2..1; }}"),
        "allows nothing",
    );
    says(&format!("ARTIFACT {{ {ok} GRANT R.o; }}"), "not `GRANT`");
    says(
        "ARTIFACT { ORIGINATE o NONCE -1; AT P; EXPIRES 1; }",
        "out of range",
    );
    says(
        "ARTIFACT { ORIGINATE o NONCE 1; AT P; EXPIRES -1; }",
        "out of range",
    );
    says(
        "ARTIFACT { ATTENUATE \"abcd\"; AT P; EXPIRES 1; }",
        "64 hex digits; this is 4",
    );
    says(
        &format!("ARTIFACT {{ ATTENUATE \"{d}00\"; AT P; EXPIRES 1; }}"),
        "this is 66",
    );
    says("ARTIFACT { ATTENUATE abcd; AT P; EXPIRES 1; }", "in quotes");
    says(
        &format!("ARTIFACT {{ JOIN \"{d}\", \"{d}\"; AT P; EXPIRES 1; }}"),
        "listed twice",
    );
    says(
        &format!("ARTIFACT {{ CONTINUE \"{d}\" DO v; AT P; EXPIRES 1; }}"),
        "expected `OVER`",
    );
    says(&format!("ARTIFACT {{ {ok} "), "found the end of the text");
    says("PRINCIPAL P { identity measured; }", "expected `ARTIFACT`");
    for text in [
        "",
        "EVIDENCE",
        "EVIDENCE FOR",
        "EVIDENCE FOR \"00\";",
        "SYSTEM S VERSION 1;",
        &head[..head.len() - 2],
    ] {
        assert!(compile_evidence(text).is_err(), "{text:?}");
    }
    // A system is not evidence, and evidence is not a system.
    assert!(sag_compiler::compile(&format!("{head}ARTIFACT {{ {ok} }}")).is_err());
    // Hidden characters are refused here too.
    assert!(compile_evidence(&format!("{head}# \u{202E}\n")).is_err());
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[test]
fn damaged_evidence_is_refused_or_understood_but_never_panics() {
    let source = print_evidence(&sample());
    for (cut, _) in source.char_indices() {
        let _ = compile_evidence(&source[..cut]);
    }
    let tokens: Vec<&str> = source.split_inclusive([' ', '\n']).collect();
    let junk = [
        "{",
        "}",
        ";",
        "\"",
        "\"\"",
        "\\",
        "-1",
        "99999999999999999999",
        ",",
        "MAY",
        "AT",
        "JOIN",
        "ARTIFACT",
        "\n",
        "#",
    ];
    let mut rng = Rng(0xe71d_e7ce);
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..6000 {
        let mut t = tokens.clone();
        for _ in 0..=rng.below(2) {
            let at = rng.below(t.len());
            match rng.below(4) {
                0 => {
                    t.remove(at);
                }
                1 => t.insert(at, junk[rng.below(junk.len())]),
                2 => {
                    let other = rng.below(t.len());
                    t.swap(at, other);
                }
                _ => {
                    let other = t[rng.below(t.len())];
                    t.insert(at, other);
                }
            }
        }
        match compile_evidence(&t.concat()) {
            Ok(file) => {
                accepted += 1;
                assert_eq!(compile_evidence(&print_evidence(&file)).unwrap(), file);
            }
            Err(d) => {
                refused += 1;
                assert!(!d.message.is_empty());
            }
        }
    }
    assert!(
        accepted > 100 && refused > 1000,
        "{accepted} accepted, {refused} refused"
    );
}
