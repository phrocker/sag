//! The tool, run as a user would run it.

use std::path::PathBuf;
use std::process::{Command, Output};

use sag_compiler::print;
use sag_ir::examples::{ledger_os, ledger_os_with_mail, ledger_os_with_review};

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

/// A fresh directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sagc-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn example(name: &str) -> String {
    format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_keyed_examples_are_what_the_library_builds() {
    // To regenerate: `sagc fmt` cannot make these from nothing; run this
    // test with SAG_WRITE_EXAMPLES=1.
    for (file, n) in [
        ("ledger_os.keyed.sag", ledger_os()),
        ("ledger_os_review.keyed.sag", ledger_os_with_review()),
        ("ledger_os_mail.keyed.sag", ledger_os_with_mail()),
    ] {
        let path = example(file);
        if std::env::var_os("SAG_WRITE_EXAMPLES").is_some() {
            std::fs::write(&path, print(&n)).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), print(&n), "{file}");
        let digest = sagc(&["digest", &path]);
        assert!(digest.status.success(), "{}", err(&digest));
        assert_eq!(
            out(&digest).trim(),
            n.validate().unwrap().digest().to_string()
        );
        let checked = sagc(&["check", &path]);
        assert!(checked.status.success());
        assert!(out(&checked).contains("is a valid system"));
        assert!(!out(&checked).contains("no key for"));
        assert!(
            out(&checked).contains("sign with published example keys"),
            "{file}"
        );
        let formatted = sagc(&["fmt", &path]);
        assert_eq!(out(&formatted), std::fs::read_to_string(&path).unwrap());
    }
}

#[test]
fn a_system_without_keys_is_refused_until_its_approver_has_one() {
    let dir = scratch("keys");
    let source = std::fs::read_to_string(example("ledger_os.sag")).unwrap();
    let plain = sagc(&["check", &example("ledger_os.sag")]);
    assert_eq!(plain.status.code(), Some(1));
    assert!(err(&plain).contains("`Approver` approves at gate `CommitGate` and has no key"));
    assert!(err(&plain).contains("(1 problem)"));
    assert!(out(&plain).is_empty());

    // Make a key, paste its line into the approver, and check again.
    let secret = dir.join("approver.key");
    let secret = secret.to_str().unwrap();
    let made = sagc(&["keygen", secret]);
    assert!(made.status.success(), "{}", err(&made));
    let line = out(&made);
    assert!(line.starts_with("key ed25519 \""));
    let keyed = source.replacen(
        "PRINCIPAL Approver { identity external root OpsIdP; ambient none; instance per_request; }",
        &format!(
            "PRINCIPAL Approver {{ identity external root OpsIdP; instance per_request; {line} }}"
        ),
        1,
    );
    assert_ne!(keyed, source);
    let file = dir.join("keyed.sag");
    std::fs::write(&file, &keyed).unwrap();
    let checked = sagc(&["check", file.to_str().unwrap()]);
    assert!(checked.status.success(), "{}", err(&checked));
    assert!(out(&checked).contains("LedgerOS version 1 is a valid system"));
    assert!(out(&checked).contains("4 principals, 2 resources, 1 gates, 1 origins, 1 channels"));
    assert!(out(&checked).contains("records     3 invariants (not checked), 0 declassifiers"));
    assert!(!out(&checked).contains("WARNING"));
    assert!(out(&checked).contains("no key for Analyst, Operator, Writer;"));

    // The key line can be had again, and is the same.
    assert_eq!(out(&sagc(&["pubkey", secret])), line);
    // A key is never written over.
    let again = sagc(&["keygen", secret]);
    assert_eq!(again.status.code(), Some(1));
    assert!(out(&again).is_empty());
    assert_eq!(out(&sagc(&["pubkey", secret])), line);
    // Two keys are different keys.
    let other = dir.join("other.key");
    assert_ne!(out(&sagc(&["keygen", other.to_str().unwrap()])), line);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(secret).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The secret is not what is printed.
    let body = std::fs::read_to_string(secret).unwrap();
    let seeds: Vec<&str> = body.lines().skip(1).collect();
    assert_eq!(seeds.len(), 2);
    assert_ne!(seeds[0], seeds[1], "the two halves have seeds of their own");
    for seed in seeds {
        assert_eq!(seed.len(), 64);
        assert!(!line.contains(seed));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn what_is_not_a_signing_key_is_refused() {
    let dir = scratch("badkeys");
    let good = dir.join("good.key");
    assert!(sagc(&["keygen", good.to_str().unwrap()]).status.success());
    let body = std::fs::read_to_string(&good).unwrap();
    let lines: Vec<&str> = body.lines().collect();
    let bad = [
        String::new(),
        "not a key\n".to_string(),
        format!("{}\n{}\n", lines[0], lines[1]),
        format!("{}\n{}\n{}\n", lines[0], lines[1], &lines[2][..62]),
        format!("{}\n{}\n{}\n", lines[0], lines[1], &lines[2][..63]),
        format!("{}\n{}\n{}\n", lines[0], &lines[1][..63], lines[2]),
        format!("{}\n{}\n{}00\n", lines[0], lines[1], lines[2]),
        format!(
            "{}\n{}\n{}\n",
            lines[0],
            lines[1],
            lines[2].replacen(|c: char| c.is_ascii_hexdigit(), "g", 1)
        ),
        format!("wrong header\n{}\n{}\n", lines[1], lines[2]),
        format!("{body}extra\n"),
    ];
    for (i, text) in bad.iter().enumerate() {
        let file = dir.join(format!("bad{i}.key"));
        std::fs::write(&file, text).unwrap();
        let o = sagc(&["pubkey", file.to_str().unwrap()]);
        assert_eq!(o.status.code(), Some(1), "case {i}");
        assert!(err(&o).contains("not a SAG signing key"), "case {i}");
        assert!(out(&o).is_empty());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mistakes_are_reported_with_their_place() {
    let dir = scratch("mistakes");
    let file = dir.join("broken.sag");
    std::fs::write(&file, "SYSTEM S VERSION 1;\n  WIDGET x;\n").unwrap();
    let path = file.to_str().unwrap();
    for command in ["check", "digest", "fmt"] {
        let o = sagc(&[command, path]);
        assert_eq!(o.status.code(), Some(1));
        assert!(out(&o).is_empty());
        assert!(err(&o).starts_with(&format!("{path}:2:3: ")), "{}", err(&o));
    }
    std::fs::write(
        &file,
        "SYSTEM S VERSION 1;\nBIND Ghost -> Nothing.op;\nJOIN Ghost OVER a;\n",
    )
    .unwrap();
    let o = sagc(&["digest", path]);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).is_empty(), "an invalid system has no digest");
    assert!(err(&o).contains("`Ghost` is not a declared principal"));
    assert!(err(&o).contains("problems)"));
    let missing = sagc(&["check", dir.join("absent.sag").to_str().unwrap()]);
    assert_eq!(missing.status.code(), Some(1));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn misuse_is_told_apart_from_refusal() {
    for args in [
        &[][..],
        &["check"],
        &["check", "a", "b"],
        &["frobnicate"],
        &["keygen"],
    ] {
        let o = sagc(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(err(&o).contains("sagc check FILE"));
        assert!(out(&o).is_empty());
    }
    let v = sagc(&["version"]);
    assert!(v.status.success());
    assert_eq!(out(&v), format!("sagc {}\n", env!("CARGO_PKG_VERSION")));
    assert!(out(&sagc(&["--help"])).contains("sagc keygen SECRET_FILE"));
}

#[test]
fn a_full_disk_is_a_refusal_and_not_a_crash() {
    if !std::path::Path::new("/dev/full").exists() {
        return;
    }
    let o = Command::new(env!("CARGO_BIN_EXE_sagc"))
        .args(["digest", &example("ledger_os.keyed.sag")])
        .stdout(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("standard output"));
}
