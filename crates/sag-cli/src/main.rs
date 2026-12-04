//! `sagc`: check a system written in the SAG system language, name it by
//! its digest, and make the keys its principals sign with.

use std::fmt::Write as _;
use std::io::Read as _;
use std::process::ExitCode;

use sag_compiler::{compile, print};
use sag_evidence::hybrid::SigningKey;
use sag_ir::{Netlist, ValidNetlist, VerifyingKey};

const USAGE: &str = "\
sagc: check and name SAG systems

  sagc check FILE          compile and validate; say what the system is
  sagc digest FILE         print the digest that names the system
  sagc fmt FILE            print the system in canonical form
  sagc keygen SECRET_FILE  make a signing key; print the `key` line for it
  sagc pubkey SECRET_FILE  print the `key` line of an existing signing key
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
        "  checks      {} invariants, {} declassifiers",
        n.invariants.len(),
        n.declassifiers.len()
    );
    let keyless: Vec<&str> = n
        .principals
        .iter()
        .filter(|(_, p)| p.key.is_none())
        .map(|(id, _)| id.0.as_str())
        .collect();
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

fn pubkey(path: &str) -> Result<String, Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| refused(format!("{path}: {e}")))?;
    let lines: Vec<&str> = text.lines().collect();
    let seeds = match lines.as_slice() {
        [SECRET_HEADER, a, b] => unhex(a).zip(unhex(b)),
        _ => None,
    };
    let Some((classical, post_quantum)) = seeds else {
        return Err(refused(format!("{path}: not a SAG signing key")));
    };
    Ok(format!(
        "{}\n",
        key_line(&SigningKey::from_seeds(&classical, &post_quantum))
    ))
}

fn run(args: &[String]) -> Result<String, Failure> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["check", path] => check(path),
        ["digest", path] => Ok(format!("{}\n", load(path)?.1.digest())),
        ["fmt", path] => fmt(path),
        ["keygen", path] => keygen(path),
        ["pubkey", path] => pubkey(path),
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
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("{}", failure.message);
            ExitCode::from(failure.status)
        }
    }
}
