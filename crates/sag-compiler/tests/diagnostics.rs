//! Text that is not a system is refused, with a place and a reason, and
//! never by panicking.

use sag_compiler::{compile, print};

const HEAD: &str =
    "SYSTEM S VERSION 1;\nLABEL CONFIDENTIALITY low < high;\nLABEL INTEGRITY weak < strong;\n";

fn refused(body: &str) -> String {
    let text = format!("{HEAD}{body}");
    match compile(&text) {
        Ok(n) => panic!("accepted:\n{body}\n{n:?}"),
        Err(d) => {
            assert!(d.line >= 1 && d.column >= 1);
            d.to_string()
        }
    }
}

fn says(body: &str, part: &str) {
    let message = refused(body);
    assert!(
        message.contains(part),
        "{body}\nsaid: {message}\nwanted: {part}"
    );
}

#[test]
fn a_diagnostic_points_at_the_place() {
    let d = compile("SYSTEM S VERSION 1;\n  WIDGET x;").unwrap_err();
    assert_eq!((d.line, d.column), (2, 3));
    assert!(d.message.contains("WIDGET"));
    assert!(d.to_string().starts_with("2:3: "));
}

#[test]
fn declarations_cannot_be_repeated() {
    says(
        "PRINCIPAL A { identity measured; }\nPRINCIPAL A { identity measured; }",
        "declared twice",
    );
    says(
        "RESOURCE R { OP a(); }\nRESOURCE R { OP b(); }",
        "declared twice",
    );
    says("RESOURCE R { OP a(); OP a(); }", "declared twice");
    says("RESOURCE R { OP a(x: Str, x: Int); }", "given twice");
    says("GATE G { }\nGATE G { }", "declared twice");
    says(
        "ORIGIN o: A -> B { }\nORIGIN o: A -> B { }",
        "declared twice",
    );
    says("ORIGIN A -> B { }\nORIGIN A -> C { }", "declared twice");
    says("CHANNEL A -> B { }\nCHANNEL A -> B { }", "declared twice");
    says("LABEL INTEGRITY a < b;", "declared twice");
    says("LABEL CONFIDENTIALITY a;", "declared twice");
    says("TYPE T = Str;\nTYPE T = Int;", "declared twice");
    says("TYPE Str = Int;", "declared twice");
    says(
        "DECLASSIFY d: A FROM high TO R.o FIELD 1 BITS BUDGET 1;\nDECLASSIFY d: A FROM high TO R.o FIELD 1 BITS BUDGET 1;",
        "declared twice",
    );
    says(
        "PRINCIPAL A { identity measured; identity measured; }",
        "given twice",
    );
    says(
        "PRINCIPAL A { identity measured; instance per_request; instance long_lived; }",
        "given twice",
    );
    says(
        "GATE G { APPROVAL LIFETIME 1m; APPROVAL LIFETIME 2m; }",
        "given twice",
    );
}

#[test]
fn authority_is_stated_once_and_cannot_be_empty() {
    says(
        "BIND A -> R.o;\nBIND A -> R.o WHERE x in 1..2;",
        "listed twice",
    );
    says(
        "ORIGIN A -> B { GRANT R.o; GRANT R.o VIA G; }",
        "listed twice",
    );
    says(
        "CHANNEL A -> B { FORWARD R.o; FORWARD R.o; }",
        "listed twice",
    );
    says(
        "BIND A -> R.o WHERE x in 1..2 AND x in 3..4;",
        "constrained twice",
    );
    says("BIND A -> R.o WHERE x in 5..4;", "allows nothing");
    says("BIND A -> R.o WHERE x in {};", "allows nothing");
    says("BIND A -> R.o WHERE x;", "expected `in` or `prefix`");
    says(
        "BIND A -> R.o WHERE x in {true};",
        "expected a string or a number",
    );
}

#[test]
fn a_principal_is_spelled_out() {
    says("PRINCIPAL A { }", "has no identity");
    says(
        "PRINCIPAL A { identity trusted; }",
        "expected `measured` or `external root <name>`",
    );
    says(
        "PRINCIPAL A { identity measured; instance sometimes; }",
        "expected `per_request` or `long_lived`",
    );
    says(
        "PRINCIPAL A { identity measured; ambient all; }",
        "no ambient authority",
    );
    says(
        "PRINCIPAL A { identity measured; colour red; }",
        "not `colour`",
    );
    says(
        "PRINCIPAL A { identity measured; key ed25519 \"zz\" ml_dsa_65 \"00\"; }",
        "even number of hex digits",
    );
    says(
        "PRINCIPAL A { identity measured; key ed25519 \"abc\" ml_dsa_65 \"00\"; }",
        "even number of hex digits",
    );
    says(
        "PRINCIPAL A { identity measured; key ed25519 \"abcd\" ml_dsa_65 \"00\"; }",
        "32 bytes; this is 2",
    );
    says(
        "PRINCIPAL A { identity measured; key ml_dsa_65 \"00\"; }",
        "expected `ed25519`",
    );
}

#[test]
fn a_principal_has_one_key() {
    let key = format!("key ed25519 \"{}\" ml_dsa_65 \"00\";", "ab".repeat(32));
    says(
        &format!("PRINCIPAL A {{ identity measured; {key} {key} }}"),
        "given twice",
    );
}

#[test]
fn labels_and_types_must_exist() {
    says(
        "RESOURCE R { OP a() YIELDS nowhere; }",
        "not a declared label",
    );
    says("RESOURCE R { OP a() YIELDS high, low; }", "already yields");
    says("RESOURCE R { OP a(x: Widget); }", "`Widget` is not a type");
    says(
        "LABEL NOISE a < b;",
        "expected CONFIDENTIALITY or INTEGRITY",
    );
    let both = compile(
        "SYSTEM S VERSION 1;\nLABEL CONFIDENTIALITY a < b;\nLABEL INTEGRITY b < c;\nRESOURCE R { OP o() YIELDS b; }",
    )
    .unwrap_err();
    assert!(both.message.contains("both"), "{both}");
}

#[test]
fn approvers_and_gates() {
    says("CHANNEL A -> G { ALLOW APPROVE; }", "not a declared gate");
    says(
        "GATE G { }\nCHANNEL A -> G { ALLOW APPROVE; ALLOW DO x; }",
        "can do nothing else",
    );
    says(
        "GATE G { }\nCHANNEL A -> G { ALLOW APPROVE; ACCEPTS low; }",
        "can do nothing else",
    );
    says(
        "GATE G { }\nCHANNEL n: A -> G { ALLOW APPROVE; }",
        "can do nothing else",
    );
    says(
        "GATE G { REQUIRE approval.signed_in_blood; }",
        "not `signed_in_blood`",
    );
    says(
        "GATE G { REQUIRE luck; }",
        "expected `approval.<requirement>`",
    );
    says("GATE G { APPROVAL LIFETIME 15 fortnights; }", "s, m or h");
    says(
        "GATE G { APPROVAL LIFETIME 18446744073709551 h; }",
        "s, m or h",
    );
    says("GATE G { APPROVAL LIFETIME -1 s; }", "out of range");
    says("GATE G { DESTROY approval; }", "not `DESTROY`");
    says("CHANNEL A -> B { RENDER untrusted; }", "expected `trusted`");
    says("CHANNEL A -> B { BLOCK x; }", "not `BLOCK`");
    says(
        "CHANNEL A -> B { ALLOW DO v(x: T; }",
        "a verb's parameters are shown as",
    );
    says(
        "CHANNEL A -> B { ALLOW DO v(x: T",
        "found the end of the text",
    );
    says(
        "CHANNEL A -> B { ALLOW DO v(x: \"T\"); }",
        "a verb's parameters are shown as",
    );
    says(
        "CHANNEL A -> B { ALLOW DO v((x)); }",
        "a verb's parameters are shown as",
    );
    says(
        "CHANNEL A -> B { ACCEPTS low; ACCEPTS high; }",
        "ACCEPTS is given twice",
    );
    says(
        "CHANNEL A -> B { ENDORSES weak; FORWARD R.o; ENDORSES strong; }",
        "ENDORSES is given twice",
    );
    says(
        "CHANNEL A -> B { RENDER trusted; }",
        "belongs on a channel to a gate",
    );
    says(
        "CHANNEL A -> B { ALLOW DO v; RENDER trusted; }",
        "belongs on a channel to a gate",
    );
    says(
        "GATE G { REQUIRE approval.bound_to_action; }\nCHANNEL A -> G { ALLOW APPROVE; RENDER trusted; }",
        "does not REQUIRE approval.rendered_trusted",
    );
}

#[test]
fn numbers_must_fit() {
    assert!(compile("SYSTEM S VERSION -1;")
        .unwrap_err()
        .message
        .contains("out of range"));
    assert!(compile("SYSTEM S VERSION 4294967296;")
        .unwrap_err()
        .message
        .contains("out of range"));
    says(
        "DECLASSIFY d: A FROM high TO R.o FIELD -1 BITS BUDGET 1;",
        "out of range",
    );
    says(
        "DECLASSIFY d: A FROM high TO R.o FIELD 1 BITS BUDGET -1;",
        "out of range",
    );
    says(
        "DECLASSIFY d: A FROM high TO R.o BUDGET 1;",
        "expected `FIELD <n> BITS` or `HUMAN VIA <gate>`",
    );
    says("INVARIANT A NEVER SLEEPS;", "not `SLEEPS`");
}

#[test]
fn the_text_must_be_whole() {
    for text in [
        "",
        "SYSTEM",
        "SYSTEM S",
        "SYSTEM S VERSION",
        "SYSTEM S VERSION 1",
        "S VERSION 1;",
    ] {
        assert!(compile(text).is_err(), "{text:?}");
    }
    says(
        "PRINCIPAL A { identity measured;",
        "found the end of the text",
    );
    says("PRINCIPAL A { identity measured }", "expected `;`");
    says("BIND A -> R.o", "expected `;`");
    says("BIND A R.o;", "expected `->`");
    says("\"loose\"", "expected a declaration, found the string");
    says("7", "expected a declaration, found the number 7");
    says(
        "PRINCIPAL A { identity external root \"x\"; }",
        "expected the identity root",
    );
    says("BIND A -> R.o WHERE x prefix 7;", "in quotes");
    says(
        "BIND A -> R.o WHERE x in 1..\"z\";",
        "expected the high end of a range",
    );
    says("BIND A -> R.o WHERE x prefix \"unfinished;", "");
    says("BIND A -> R.o @;", "");
}

/// A small generator, so the runs are the same every time.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn damaged_text_is_refused_or_understood_but_never_panics() {
    let mut sources = vec![include_str!("../../../examples/ledger_os.sag").to_string()];
    sources.push(print(&sag_ir::examples::ledger_os_with_mail()));
    sources.push(print(&sag_ir::examples::ledger_os_with_review()));
    let junk = [
        "{",
        "}",
        ";",
        "->",
        "..",
        "\"",
        "\\",
        "é",
        "\0",
        "9999999999999999999999",
        "-",
        "VIA",
        "WHERE",
        "in",
        "//",
        "#",
        "\n",
        "<",
        ">=",
        ".",
        "(",
        ")",
        ",",
    ];
    let mut rng = Rng(0x5a17_c0de);
    let (mut accepted, mut refused) = (0, 0);
    for source in &sources {
        // Every prefix, cut at a character.
        for (cut, _) in source.char_indices().step_by(7) {
            let _ = compile(&source[..cut]);
        }
        let tokens: Vec<&str> = source.split_inclusive([' ', '\n']).collect();
        for _ in 0..3000 {
            let mut t: Vec<&str> = tokens.clone();
            for _ in 0..=rng.below(3) {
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
            let text: String = t.concat();
            match compile(&text) {
                Ok(n) => {
                    accepted += 1;
                    // What was understood can be written down and read
                    // back the same.
                    let again =
                        compile(&print(&n)).unwrap_or_else(|d| panic!("{d}\n{}", print(&n)));
                    assert_eq!(again, n);
                }
                Err(d) => {
                    refused += 1;
                    assert!(d.line >= 1 && d.column >= 1 && !d.message.is_empty());
                }
            }
        }
    }
    assert!(
        accepted > 100 && refused > 1000,
        "{accepted} accepted, {refused} refused"
    );
}
