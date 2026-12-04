//! Signing and verifying evidence from files, as a user would.

use std::path::PathBuf;
use std::process::{Command, Output};

use sag_compiler::{compile_evidence, print_evidence, EvidenceFile};
use sag_ir::examples::ledger_os;
use sag_model::artifact::{Artifact, Evidence, Step, Verifier};

fn sagc(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sagc"))
        .args(args)
        .output()
        .expect("sagc runs")
}

fn out(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn example(name: &str) -> String {
    format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn key(name: &str) -> String {
    example(&format!("keys/{name}.key"))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sagc-evidence-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const GRANT: &str = "  MAY Ledger.read WHERE account in {\"acct-7\", \"acct-9\"};
  MAY Ledger.append WHERE account in {\"acct-7\", \"acct-9\"} VIA CommitGate;
  MAY Model.complete;";

fn system() -> String {
    example("ledger_os.keyed.sag")
}

fn header() -> String {
    format!(
        "EVIDENCE FOR \"{}\";\n",
        ledger_os().validate().unwrap().digest()
    )
}

fn request(nonce: u64, expires: u64) -> String {
    format!(
        "{}ARTIFACT {{\n  ORIGINATE operator-request NONCE {nonce};\n  AT Analyst;\n{GRANT}\n  EXPIRES {expires};\n}}\n",
        header()
    )
}

/// Signs `text` with a key and returns the signed evidence.
fn signed(s: &Scratch, text: &str, who: &str) -> String {
    let file = s.file("unsigned.sagev", text);
    let o = sagc(&["sign", &system(), &file, &key(who)]);
    assert!(o.status.success(), "{}", err(&o));
    out(&o)
}

fn ids(evidence: &str) -> Vec<String> {
    evidence
        .lines()
        .filter_map(|l| l.strip_prefix("# "))
        .map(str::to_string)
        .collect()
}

fn verify(s: &Scratch, evidence: &str, now: &str) -> Output {
    let file = s.file("evidence.sagev", evidence);
    sagc(&["verify", &system(), &file, "--now", now])
}

fn refused_because(o: &Output, why: &str) {
    assert_eq!(o.status.code(), Some(1), "{}{}", out(o), err(o));
    assert!(out(o).is_empty(), "a refusal prints nothing as its result");
    assert!(err(o).contains(why), "said: {}\nwanted: {why}", err(o));
}

#[test]
fn a_request_is_signed_sent_on_and_verified() {
    let s = Scratch::new("flow");
    // The operator signs a request.
    let file = s.file("first.sagev", &request(1, 100));
    let report = err(&sagc(&["sign", &system(), &file, &key("operator")]));
    assert!(report.contains("signed as Operator: originate operator-request nonce 1 at Analyst ("));
    assert!(report.contains(
        "    may Ledger.append WHERE account in {\"acct-7\", \"acct-9\"} VIA CommitGate\n"
    ));
    assert!(report.contains("    expires 100\n"));
    let first = signed(&s, &request(1, 100), "operator");
    let root = ids(&first).remove(0);
    let o = verify(&s, &first, "50");
    assert!(o.status.success(), "{}", err(&o));
    let report = out(&o);
    assert!(report.contains(&format!(
        "{root}\n  verified  at Analyst, on request {root} from origin operator-request, until 100"
    )));
    assert!(report.contains(
        "  may       Ledger.append WHERE account in {\"acct-7\", \"acct-9\"} VIA CommitGate"
    ));
    assert!(report.contains("  may       Model.complete\n"));
    assert!(report.contains("all 1 artifacts verified at time 50"));

    // The analyst sends it on to the writer, with what the channel carries.
    let onward = format!(
        "{first}\nARTIFACT {{\n  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Writer;\n  MAY Ledger.append WHERE account in {{\"acct-7\", \"acct-9\"}} VIA CommitGate;\n  EXPIRES 90;\n}}\n"
    );
    let second = signed(&s, &onward, "analyst");
    let names = ids(&second);
    assert_eq!(names.len(), 2);
    assert_eq!(
        names[0], root,
        "signing one artifact leaves the others as they were"
    );
    let o = verify(&s, &second, "50");
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains(&format!(
        "{}\n  verified  at Writer, on request {root} from origin operator-request, until 90\n  may       Ledger.append WHERE account in {{\"acct-7\", \"acct-9\"}} VIA CommitGate\n",
        names[1]
    )));
    assert!(out(&o).contains("all 2 artifacts verified"));

    // What the tool signed is what the library accepts, with the same bound.
    let n = ledger_os().validate().unwrap();
    let file = compile_evidence(&second).unwrap();
    let system = n.digest();
    let evidence: Evidence = file
        .artifacts
        .iter()
        .map(|a| (a.id(&system), a.clone()))
        .collect();
    let verifier = Verifier::new(&n, sag_evidence::hybrid::verify);
    let tip = file.artifacts[1].id(&system);
    assert_eq!(tip.to_string(), names[1]);
    let v = verifier.verify(&evidence, &tip, 50).unwrap();
    assert_eq!((v.principal.0.as_str(), v.expiry), ("Writer", 90));
    assert_eq!(v.bound, file.artifacts[1].bound);

    // Time passes: first the message expires, then the request.
    let o = verify(&s, &second, "90");
    assert!(o.status.success());
    let o = verify(&s, &second, "91");
    refused_because(&o, "1 of 2 artifacts refused at time 91");
    assert!(err(&o).contains(&format!("{}\n  REFUSED   it has expired", names[1])));
    assert!(err(&o).contains(&format!("{root}\n  verified")));
    let o = verify(&s, &second, "101");
    refused_because(&o, "2 of 2 artifacts refused");
}

#[test]
fn what_was_not_signed_by_the_right_key_is_refused() {
    let s = Scratch::new("wrong");
    // Not signed at all.
    let o = verify(&s, &request(1, 100), "0");
    refused_because(&o, "does not carry its signer's signature");
    // A principal that is not the origin's does not sign a request: the
    // tool leaves it unsigned and says whose it is.
    for who in ["analyst", "writer", "approver"] {
        let file = s.file("r.sagev", &request(1, 100));
        let o = sagc(&["sign", &system(), &file, &key(who)]);
        refused_because(&o, "nothing here is unsigned and for");
        assert!(err(&o).contains("left unsigned: originate operator-request nonce 1 at Analyst"));
        assert!(err(&o).contains("it is for Operator to sign"));
    }
    // The writer cannot send itself the analyst's request.
    let first = signed(&s, &request(1, 100), "operator");
    let root = ids(&first).remove(0);
    let step = format!("ARTIFACT {{\n  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Writer;\n  EXPIRES 90;\n}}\n");
    let file = s.file("o.sagev", &format!("{first}\n{step}"));
    let o = sagc(&["sign", &system(), &file, &key("writer")]);
    refused_because(&o, "nothing here is unsigned and for Writer to sign");
    assert!(err(&o).contains("it is for Analyst to sign"));
    // A step whose parent is not in the file is nobody's to sign here.
    let file = s.file("orphan.sagev", &format!("{}{step}", header()));
    let o = sagc(&["sign", &system(), &file, &key("analyst")]);
    refused_because(&o, "nothing here is unsigned and for Analyst to sign");
    assert!(err(&o).contains("a principal this file does not show"));
    // A narrowing is for its holder to sign, not for whoever is asked.
    let narrowing = format!(
        "{first}\nARTIFACT {{\n  ATTENUATE \"{root}\";\n  AT Writer;\n  EXPIRES 100;\n}}\n"
    );
    let file = s.file("n.sagev", &narrowing);
    refused_because(
        &sagc(&["sign", &system(), &file, &key("analyst")]),
        "it is for Writer to sign",
    );
    // Signed by the writer, it is still not a narrowing of the analyst's
    // context.
    let o = verify(&s, &signed(&s, &narrowing, "writer"), "0");
    refused_because(
        &o,
        "a narrowing or a join is at a principal other than its parent's",
    );
    // A signature made outside the tool with the wrong key is refused
    // when verified.
    let n = ledger_os().validate().unwrap();
    let mut forged = compile_evidence(&request(1, 100)).unwrap();
    let wrong = sag_evidence::hybrid::SigningKey::from_seeds(
        &sag_ir::sha256(b"sag example key: Analyst"),
        &sag_ir::sha256(b"sag example key: Analyst / ML-DSA-65"),
    );
    forged.artifacts[0].signature = wrong.sign(&forged.artifacts[0].statement(&n.digest()));
    refused_because(
        &verify(&s, &print_evidence(&forged), "0"),
        "does not carry its signer's signature",
    );
    // A key from outside the system signs nothing.
    let outside = s.0.join("outside.key");
    assert!(sagc(&["keygen", outside.to_str().unwrap()])
        .status
        .success());
    let file = s.file("r.sagev", &request(1, 100));
    let o = sagc(&["sign", &system(), &file, outside.to_str().unwrap()]);
    refused_because(&o, "not the key of any principal of LedgerOS");
}

#[test]
fn a_step_cannot_take_more_than_it_is_allowed() {
    let s = Scratch::new("more");
    let first = signed(&s, &request(1, 100), "operator");
    let root = ids(&first).remove(0);
    let step = |body: &str| format!("{first}\nARTIFACT {{\n{body}\n}}\n");
    let cases = [
        // More accounts than the request has.
        ("  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Writer;\n  MAY Ledger.append VIA CommitGate;\n  EXPIRES 90;", "a bound is larger than its step allows"),
        // Without the gate.
        ("  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Writer;\n  MAY Ledger.append WHERE account in {\"acct-7\"};\n  EXPIRES 90;", "a bound is larger than its step allows"),
        // Something the channel does not carry.
        ("  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Writer;\n  MAY Model.complete;\n  EXPIRES 90;", "a bound is larger than its step allows"),
        // Longer than the request lives.
        ("  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Writer;\n  EXPIRES 101;", "an expiry is later than that of the step before it"),
        ("  CONTINUE \"{root}\" OVER analyst-to-writer DO delete;\n  AT Writer;\n  EXPIRES 90;", "the channel does not allow this verb"),
        ("  CONTINUE \"{root}\" OVER analyst-to-writer DO propose;\n  AT Approver;\n  EXPIRES 90;", "the channel does not lead to this principal"),
        ("  CONTINUE \"{root}\" OVER side-door DO propose;\n  AT Writer;\n  EXPIRES 90;", "the system declares no such channel"),
        // Narrowing may not widen, move, or change the expiry.
        ("  ATTENUATE \"{root}\";\n  AT Analyst;\n  MAY Ledger.read;\n  EXPIRES 100;", "a bound is larger than its step allows"),
        ("  ATTENUATE \"{root}\";\n  AT Analyst;\n  EXPIRES 99;", "a narrowing or a join changed the expiry"),
        ("  JOIN \"{root}\";\n  AT Analyst;\n  EXPIRES 100;", "a join of fewer than two contexts"),
    ];
    for (body, why) in cases {
        let text = step(&body.replace("{root}", &root));
        let o = verify(&s, &signed(&s, &text, "analyst"), "0");
        refused_because(&o, why);
        assert!(err(&o).contains("1 of 2 artifacts refused"), "{body}");
    }
    // A narrowing that is one is accepted.
    let text = step(&format!("  ATTENUATE \"{root}\";\n  AT Analyst;\n  MAY Ledger.read WHERE account in {{\"acct-7\"}};\n  EXPIRES 100;"));
    let o = verify(&s, &signed(&s, &text, "analyst"), "0");
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("  may       Ledger.read WHERE account in {\"acct-7\"}\n"));
    // And one that gives everything up holds nothing.
    let text = step(&format!(
        "  ATTENUATE \"{root}\";\n  AT Analyst;\n  EXPIRES 100;"
    ));
    let o = verify(&s, &signed(&s, &text, "analyst"), "0");
    assert!(out(&o).contains("  may       nothing\n"), "{}", err(&o));
    // A request for more than its origin grants.
    let greedy = request(1, 100).replace("WHERE account in {\"acct-7\", \"acct-9\"};", ";");
    assert!(greedy.contains("MAY Ledger.read ;"));
    let o = verify(&s, &signed(&s, &greedy, "operator"), "0");
    refused_because(&o, "a bound is larger than its step allows");
    let elsewhere = request(1, 100).replace("AT Analyst", "AT Writer");
    let o = verify(&s, &signed(&s, &elsewhere, "operator"), "0");
    refused_because(&o, "its origin does not enter at this principal");
    // An origin the system does not declare is nobody's to sign.
    let unknown = request(1, 100).replace("operator-request", "back-door");
    let file = s.file("unknown.sagev", &unknown);
    let o = sagc(&["sign", &system(), &file, &key("operator")]);
    refused_because(&o, "nothing here is unsigned and for Operator to sign");
}

#[test]
fn changing_signed_evidence_breaks_it() {
    let s = Scratch::new("tamper");
    let first = signed(&s, &request(1, 100), "operator");
    assert!(verify(&s, &first, "0").status.success());
    let unsigned = "does not carry its signer's signature";
    for (from, to, why) in [
        ("EXPIRES 100;", "EXPIRES 1000;", unsigned),
        ("NONCE 1;", "NONCE 2;", unsigned),
        (
            "AT Analyst;",
            "AT Writer;",
            "its origin does not enter at this principal",
        ),
        (
            "\"acct-7\", \"acct-9\"} VIA",
            "\"acct-7\", \"acct-8\", \"acct-9\"} VIA",
            "a bound is larger than its step allows",
        ),
        ("\"acct-7\", \"acct-9\"} VIA", "\"acct-7\"} VIA", unsigned),
        ("  MAY Model.complete;\n", "", unsigned),
    ] {
        let changed = first.replacen(from, to, 1);
        assert_ne!(changed, first, "{from}");
        refused_because(&verify(&s, &changed, "0"), why);
    }
    // One flipped digit of the signature, in either half.
    let at = first.find("SIGNATURE \"").unwrap() + "SIGNATURE \"".len();
    for offset in [0, 127, 128, 3000, 6745] {
        let mut bytes = first.clone().into_bytes();
        bytes[at + offset] = if bytes[at + offset] == b'0' {
            b'1'
        } else {
            b'0'
        };
        let changed = String::from_utf8(bytes).unwrap();
        refused_because(
            &verify(&s, &changed, "0"),
            "does not carry its signer's signature",
        );
    }
    // A step whose parent is not in the file.
    let root = ids(&first).remove(0);
    let orphan = format!(
        "{}ARTIFACT {{\n  ATTENUATE \"{root}\";\n  AT Analyst;\n  EXPIRES 100;\n}}\n",
        header()
    );
    refused_because(
        &verify(&s, &signed(&s, &orphan, "analyst"), "0"),
        &format!("it rests on artifact {root}, which was not supplied"),
    );
    // The same artifact twice.
    let twice = format!("{first}{}", first.split_once('\n').unwrap().1);
    refused_because(&verify(&s, &twice, "0"), "appears twice");
    // Evidence for another system.
    let other = first.replacen(
        &header(),
        &format!("EVIDENCE FOR \"{}\";\n", "ab".repeat(32)),
        1,
    );
    refused_because(&verify(&s, &other, "0"), "this evidence is for system abab");
    let file = s.file(
        "other.sagev",
        &request(1, 100).replacen(
            &header(),
            &format!("EVIDENCE FOR \"{}\";\n", "ab".repeat(32)),
            1,
        ),
    );
    refused_because(
        &sagc(&["sign", &system(), &file, &key("operator")]),
        "this evidence is for system abab",
    );
    // Nothing to verify, nothing to sign.
    refused_because(&verify(&s, &header(), "0"), "no artifacts to verify");
    let file = s.file("done.sagev", &first);
    refused_because(
        &sagc(&["sign", &system(), &file, &key("operator")]),
        "nothing here is unsigned and for Operator to sign",
    );
    // Not evidence at all.
    let o = verify(&s, "ARTIFACT { }", "0");
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains(":1:1: expected `EVIDENCE`"));
}

#[test]
fn evidence_made_by_the_library_is_read_by_the_tool() {
    let s = Scratch::new("library");
    let n = ledger_os().validate().unwrap();
    let system = n.digest();
    let grant = n.netlist().origins[&"operator-request".into()]
        .grant
        .clone();
    let seeds = |name: &str| {
        sag_evidence::hybrid::SigningKey::from_seeds(
            &sag_ir::sha256(format!("sag example key: {name}").as_bytes()),
            &sag_ir::sha256(format!("sag example key: {name} / ML-DSA-65").as_bytes()),
        )
    };
    let mut a = Artifact {
        step: Step::Originate {
            origin: "operator-request".into(),
            nonce: 7,
        },
        principal: "Analyst".into(),
        bound: grant,
        expiry: 500,
        signature: Vec::new(),
    };
    a.signature = seeds("Operator").sign(&a.statement(&system));
    let text = print_evidence(&EvidenceFile {
        system,
        artifacts: vec![a.clone()],
    });
    let o = verify(&s, &text, "500");
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains(&format!("{}\n  verified  at Analyst", a.id(&system))));
    // The example key files are the example keys.
    for name in sag_ir::examples::EXAMPLE_PRINCIPALS {
        let line = out(&sagc(&["pubkey", &key(&name.to_lowercase())]));
        let sag_ir::VerifyingKey::Ed25519MlDsa65 { ed25519, .. } =
            sag_ir::examples::example_key(name).unwrap();
        let hex: String = ed25519.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            line.starts_with(&format!("key ed25519 \"{hex}\"")),
            "{name}"
        );
    }
}

#[test]
fn verify_is_used_correctly_or_says_how() {
    for args in [
        &["verify"][..],
        &["verify", "a"],
        &["verify", "a", "b", "--now"],
        &["verify", "a", "b", "--now", "soon"],
        &["verify", "a", "b", "--now", "-1"],
        &["sign", "a", "b"],
        &["sign", "a", "b", "c", "d"],
    ] {
        let o = sagc(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(out(&o).is_empty());
    }
    // Without --now the clock is the real one, far past these expiries.
    let s = Scratch::new("clock");
    let file = s.file("e.sagev", &signed(&s, &request(1, 100), "operator"));
    refused_because(&sagc(&["verify", &system(), &file]), "it has expired");
}
