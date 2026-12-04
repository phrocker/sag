//! `sagc`: check a system written in the SAG system language, name it by
//! its digest, and make the keys its principals sign with.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::Read as _;
use std::process::ExitCode;

use sag_compiler::{
    compile, compile_evidence, print, print_evidence, print_privilege, EvidenceFile,
};
use sag_evidence::hybrid::SigningKey;
use sag_ir::{Netlist, ValidNetlist, VerifyingKey};
use sag_model::artifact::{Evidence, Step, Verifier};

const USAGE: &str = "\
sagc: check and name SAG systems

  sagc check FILE          compile and validate; say what the system is
  sagc digest FILE         print the digest that names the system
  sagc fmt FILE            print the system in canonical form
  sagc keygen SECRET_FILE  make a signing key; print the `key` line for it
  sagc pubkey SECRET_FILE  print the `key` line of an existing signing key
  sagc sign FILE EVIDENCE SECRET_FILE
                           sign every unsigned artifact; print the evidence
  sagc verify FILE EVIDENCE [--now SECONDS]
                           verify every artifact against the system
  sagc version

FILE may be `-` for standard input. Exit status: 0 good, 1 refused,
2 used wrongly.";

const SECRET_HEADER: &str = "sag-secret-key ed25519-ml-dsa-65 v1";

/// Why a command did not succeed: what to print, and the exit status.
struct Failure {
    message: String,
    status: u8,
}

fn refused(message: impl Into<String>) -> Failure {
    Failure {
        message: message.into(),
        status: 1,
    }
}

fn misuse(message: impl Into<String>) -> Failure {
    Failure {
        message: format!("{}\n\n{USAGE}", message.into()),
        status: 2,
    }
}

fn read(path: &str) -> Result<String, Failure> {
    if path == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| refused(format!("standard input: {e}")))?;
        return Ok(text);
    }
    std::fs::read_to_string(path).map_err(|e| refused(format!("{path}: {e}")))
}

/// The netlist a file declares, checked.
fn load(path: &str) -> Result<(Netlist, ValidNetlist), Failure> {
    let text = read(path)?;
    let netlist = compile(&text).map_err(|d| refused(format!("{path}:{d}")))?;
    let valid = netlist.clone().validate().map_err(|errors| {
        let mut message = String::new();
        for e in &errors {
            let _ = writeln!(message, "{path}: {e}");
        }
        let _ = write!(
            message,
            "{path}: not a valid system ({} problem{})",
            errors.len(),
            if errors.len() == 1 { "" } else { "s" }
        );
        refused(message)
    })?;
    Ok((netlist, valid))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    let bytes: Vec<u8> = digits?
        .chunks(2)
        .map(|p| p.iter().fold(0, |acc, d| acc << 4 | d))
        .collect();
    (text.len() == 64).then(|| <[u8; 32]>::try_from(bytes).ok())?
}

fn key_line(key: &SigningKey) -> String {
    let VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 } = key.public();
    format!(
        "key ed25519 \"{}\"\n    ml_dsa_65 \"{}\";",
        hex(&ed25519),
        hex(&ml_dsa_65)
    )
}

fn check(path: &str) -> Result<String, Failure> {
    let (n, valid) = load(path)?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{path}: {} version {} is a valid system",
        n.system, n.version
    );
    let _ = writeln!(out, "  digest      {}", valid.digest());
    let _ = writeln!(
        out,
        "  declares    {} principals, {} resources, {} gates, {} origins, {} channels",
        n.principals.len(),
        n.resources.len(),
        n.gates.len(),
        n.origins.len(),
        n.channels.len()
    );
    let _ = writeln!(
        out,
        "  records     {} invariants (not checked), {} declassifiers",
        n.invariants.len(),
        n.declassifiers.len()
    );
    let keyless: Vec<&str> = n
        .principals
        .iter()
        .filter(|(_, p)| p.key.is_none())
        .map(|(id, _)| id.0.as_str())
        .collect();
    let example: Vec<&str> = n
        .principals
        .iter()
        .filter(|(_, p)| {
            p.key.is_some()
                && sag_ir::examples::EXAMPLE_PRINCIPALS
                    .iter()
                    .any(|name| sag_ir::examples::example_key(name) == p.key)
        })
        .map(|(id, _)| id.0.as_str())
        .collect();
    if !example.is_empty() {
        let _ = writeln!(
            out,
            "  WARNING     {} sign with published example keys, which anyone can make; this system protects nothing",
            example.join(", ")
        );
    }
    if !keyless.is_empty() {
        let _ = writeln!(
            out,
            "  note        no key for {}; nothing they sign can be verified, so a monitor will admit no request from or through them",
            keyless.join(", ")
        );
    }
    Ok(out)
}

fn fmt(path: &str) -> Result<String, Failure> {
    let (n, _) = load(path)?;
    let text = print(&n);
    // The text must mean the system it was written from. Nothing the
    // compiler accepts is known to fail this; it is here so that a gap
    // between the two shows as a refusal and not as wrong text.
    match compile(&text) {
        Ok(back) if back == n => Ok(text),
        _ => Err(refused(format!(
            "{path}: this system uses names the language cannot write back; nothing was printed"
        ))),
    }
}

fn keygen(path: &str) -> Result<String, Failure> {
    let mut seeds = [0u8; 64];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seeds))
        .map_err(|e| refused(format!("no source of randomness (/dev/urandom): {e}")))?;
    let (classical, post_quantum) = seeds.split_at(32);
    let body = format!(
        "{SECRET_HEADER}\n{}\n{}\n",
        hex(classical),
        hex(post_quantum)
    );
    let mut options = std::fs::OpenOptions::new();
    // Never over an existing key, and readable by its owner alone.
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|e| refused(format!("{path}: {e}")))?;
    std::io::Write::write_all(&mut file, body.as_bytes())
        .map_err(|e| refused(format!("{path}: {e}")))?;
    pubkey(path)
}

fn secret(path: &str) -> Result<SigningKey, Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| refused(format!("{path}: {e}")))?;
    let lines: Vec<&str> = text.lines().collect();
    let seeds = match lines.as_slice() {
        [SECRET_HEADER, a, b] => unhex(a).zip(unhex(b)),
        _ => None,
    };
    let Some((classical, post_quantum)) = seeds else {
        return Err(refused(format!("{path}: not a SAG signing key")));
    };
    Ok(SigningKey::from_seeds(&classical, &post_quantum))
}

fn pubkey(path: &str) -> Result<String, Failure> {
    Ok(format!("{}\n", key_line(&secret(path)?)))
}

/// The evidence a file holds, which must be for this system.
fn evidence_for(path: &str, system: &ValidNetlist) -> Result<EvidenceFile, Failure> {
    let file = compile_evidence(&read(path)?).map_err(|d| refused(format!("{path}:{d}")))?;
    if file.system != system.digest() {
        return Err(refused(format!(
            "{path}: this evidence is for system {}, and the system given is {}",
            file.system,
            system.digest()
        )));
    }
    Ok(file)
}

fn step(step: &Step) -> String {
    match step {
        Step::Originate { origin, nonce } => format!("originate {} nonce {nonce}", origin.0),
        Step::Continue { channel, verb, .. } => format!("continue over {} do {verb}", channel.0),
        Step::Attenuate { .. } => "attenuate".to_string(),
        Step::Join { parents } => format!("join of {}", parents.len()),
    }
}

fn sign(system_path: &str, evidence_path: &str, secret_path: &str) -> Result<String, Failure> {
    let (netlist, valid) = load(system_path)?;
    let mut file = evidence_for(evidence_path, &valid)?;
    let key = secret(secret_path)?;
    let public = key.public();
    let Some(signer) = netlist
        .principals
        .iter()
        .find(|(_, p)| p.key.as_ref() == Some(&public))
        .map(|(id, _)| id.0.clone())
    else {
        return Err(refused(format!(
            "{secret_path}: this is not the key of any principal of {}",
            netlist.system
        )));
    };
    let system = valid.digest();
    // Who would have to sign each artifact, as far as this file shows.
    let holders: std::collections::BTreeMap<_, _> = file
        .artifacts
        .iter()
        .map(|a| (a.id(&system), a.principal.clone()))
        .collect();
    let mut signed = 0;
    for a in file.artifacts.iter_mut().filter(|a| a.signature.is_empty()) {
        let id = a.id(&system);
        let due = match &a.step {
            Step::Originate { origin, .. } => {
                netlist.origins.get(origin).map(|o| o.principal.clone())
            }
            Step::Continue { parent, .. } => holders.get(parent).cloned(),
            Step::Attenuate { .. } | Step::Join { .. } => Some(a.principal.clone()),
        };
        // A key signs only what its principal is the one to sign. Anything
        // else would be refused when verified, and a signature on it is a
        // signature given away.
        if due.as_ref().map(|p| p.0.as_str()) != Some(signer.as_str()) {
            eprintln!(
                "left unsigned: {} at {} ({id}); it is for {} to sign",
                step(&a.step),
                a.principal.0,
                due.map_or("a principal this file does not show".to_string(), |p| p.0)
            );
            continue;
        }
        a.signature = key.sign(&a.statement(&system));
        signed += 1;
        eprintln!(
            "signed as {signer}: {} at {} ({id})",
            step(&a.step),
            a.principal.0
        );
        for p in a.bound.privileges() {
            eprintln!("    may {}", print_privilege(p));
        }
        if a.bound.privileges().next().is_none() {
            eprintln!("    may nothing");
        }
        eprintln!("    expires {}", a.expiry);
    }
    if signed == 0 {
        return Err(refused(format!(
            "{evidence_path}: nothing here is unsigned and for {signer} to sign"
        )));
    }
    let text = print_evidence(&file);
    match compile_evidence(&text) {
        Ok(back) if back == file => Ok(text),
        _ => Err(refused(format!(
            "{evidence_path}: this evidence holds a number the language cannot write; nothing was printed"
        ))),
    }
}

fn verify(system_path: &str, evidence_path: &str, now: u64) -> Result<String, Failure> {
    let (_, valid) = load(system_path)?;
    let file = evidence_for(evidence_path, &valid)?;
    let system = valid.digest();
    let mut evidence = Evidence::new();
    for a in &file.artifacts {
        // An artifact's name does not cover its signature, so two with one
        // name could differ in it. Which was meant would be a guess.
        if evidence.insert(a.id(&system), a.clone()).is_some() {
            return Err(refused(format!(
                "{evidence_path}: artifact {} appears twice",
                a.id(&system)
            )));
        }
    }
    if evidence.is_empty() {
        return Err(refused(format!("{evidence_path}: no artifacts to verify")));
    }
    let verifier = Verifier::new(&valid, sag_evidence::hybrid::verify);
    let mut out = String::new();
    let mut refusals = 0;
    for a in &file.artifacts {
        let id = a.id(&system);
        let _ = writeln!(out, "{id}");
        match verifier.verify(&evidence, &id, now) {
            Ok(v) => {
                let _ = writeln!(
                    out,
                    "  verified  at {}, on request {} from origin {}, until {}",
                    v.principal.0, v.root, v.origin.0, v.expiry
                );
                for p in v.bound.privileges() {
                    let _ = writeln!(out, "  may       {}", print_privilege(p));
                }
                if v.bound.privileges().next().is_none() {
                    let _ = writeln!(out, "  may       nothing");
                }
            }
            Err(why) => {
                refusals += 1;
                let _ = writeln!(out, "  REFUSED   {why}");
            }
        }
    }
    if refusals > 0 {
        return Err(refused(format!(
            "{out}{evidence_path}: {refusals} of {} artifacts refused at time {now}",
            file.artifacts.len()
        )));
    }
    let _ = writeln!(
        out,
        "{evidence_path}: all {} artifacts verified at time {now}",
        file.artifacts.len()
    );
    Ok(out)
}

fn clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn run(args: &[String]) -> Result<String, Failure> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["check", path] => check(path),
        ["digest", path] => Ok(format!("{}\n", load(path)?.1.digest())),
        ["fmt", path] => fmt(path),
        ["keygen", path] => keygen(path),
        ["pubkey", path] => pubkey(path),
        ["sign", system, evidence, key] => sign(system, evidence, key),
        ["verify", system, evidence] => verify(system, evidence, clock()),
        ["verify", system, evidence, "--now", now] => match now.parse() {
            Ok(now) => verify(system, evidence, now),
            Err(_) => Err(misuse(format!("`{now}` is not a time in seconds"))),
        },
        ["sign", ..] => Err(misuse(
            "`sign` takes a system, an evidence file and a secret key",
        )),
        ["verify", ..] => Err(misuse("`verify` takes a system and an evidence file")),
        ["version" | "--version" | "-V"] => Ok(format!("sagc {}\n", env!("CARGO_PKG_VERSION"))),
        ["help" | "--help" | "-h"] => Ok(format!("{USAGE}\n")),
        [] => Err(misuse("no command given")),
        [command @ ("check" | "digest" | "fmt" | "keygen" | "pubkey"), ..] => {
            Err(misuse(format!("`{command}` takes one file")))
        }
        [other, ..] => Err(misuse(format!("`{other}` is not a command"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => match std::io::Write::write_all(&mut std::io::stdout(), out.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("standard output: {e}");
                ExitCode::from(1)
            }
        },
        Err(failure) => {
            eprintln!("{}", failure.message);
            ExitCode::from(failure.status)
        }
    }
}
