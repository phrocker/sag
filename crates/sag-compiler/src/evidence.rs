//! Evidence as text: the signed steps that carried a request from its
//! origin to where it is.

use std::fmt::Write as _;

use sag_ir::Digest;
use sag_model::artifact::{Artifact, Step};

use crate::lex::{self, Diagnostic};
use crate::parse::Parser;
use crate::print::{hex, privilege};

/// What an evidence file holds: the system the artifacts are for, and the
/// artifacts in the order they were written.
///
/// An artifact whose signature is empty is not signed yet.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EvidenceFile {
    /// The digest of the system every artifact here is for.
    pub system: Digest,
    /// The artifacts.
    pub artifacts: Vec<Artifact>,
}

/// Reads an evidence file. Nothing is verified: this is what the text
/// says, not whether any of it is true.
pub fn compile_evidence(source: &str) -> Result<EvidenceFile, Diagnostic> {
    Parser::new(lex::lex(source)?).evidence()
}

/// Writes an evidence file. Each artifact is preceded by a comment giving
/// its name, which is what a later step refers to it by.
///
/// A nonce or an expiry above `i64::MAX` cannot be written in the
/// language, and text holding one does not compile back.
pub fn print_evidence(file: &EvidenceFile) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "EVIDENCE FOR \"{}\";", file.system);
    for a in &file.artifacts {
        let _ = writeln!(out, "\n# {}", a.id(&file.system));
        out.push_str("ARTIFACT {\n");
        let _ = match &a.step {
            Step::Originate { origin, nonce } => {
                writeln!(out, "  ORIGINATE {} NONCE {nonce};", origin.0)
            }
            Step::Continue {
                parent,
                channel,
                verb,
            } => writeln!(out, "  CONTINUE \"{parent}\" OVER {} DO {verb};", channel.0),
            Step::Attenuate { parent } => writeln!(out, "  ATTENUATE \"{parent}\";"),
            Step::Join { parents } => {
                let parents: Vec<String> = parents.iter().map(|p| format!("\"{p}\"")).collect();
                writeln!(out, "  JOIN {};", parents.join(", "))
            }
        };
        let _ = writeln!(out, "  AT {};", a.principal.0);
        for p in a.bound.privileges() {
            let _ = writeln!(out, "  MAY {};", privilege(p));
        }
        let _ = writeln!(out, "  EXPIRES {};", a.expiry);
        if !a.signature.is_empty() {
            let _ = writeln!(out, "  SIGNATURE \"{}\";", hex(&a.signature));
        }
        out.push_str("}\n");
    }
    out
}
