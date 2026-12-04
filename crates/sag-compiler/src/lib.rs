//! The SAG system language.
//!
//! A system is declared as text and compiled to a [`Netlist`], the data
//! everything else works from. [`compile`] reads the text; [`print()`]
//! writes a netlist back out as text that compiles to the same netlist.
//!
//! ```text
//! SYSTEM LedgerOS VERSION 1;
//!
//! LABEL CONFIDENTIALITY public < internal < ledger;
//! LABEL INTEGRITY untrusted < reviewed < approved;
//!
//! PRINCIPAL Operator { identity external root OpsIdP; }
//! PRINCIPAL Analyst  { identity measured; }
//!
//! RESOURCE Ledger {
//!   OP read(account: Str) ACCEPTS ledger YIELDS ledger, untrusted;
//! }
//!
//! ORIGIN operator-request: Operator -> Analyst {
//!   GRANT Ledger.read WHERE account in {"acct-7", "acct-9"};
//! }
//!
//! BIND Analyst -> Ledger.read;
//! ```
//!
//! Compiling checks the text, not the system: a name that is used and
//! never declared compiles, and is then refused by
//! [`Netlist::validate`]. The command-line tool does both.
//!
//! See `docs/language.md` for the whole language.

#![forbid(unsafe_code)]

mod evidence;
mod lex;
mod parse;
mod print;

pub use evidence::{compile_evidence, print_evidence, EvidenceFile};
pub use lex::Diagnostic;
pub use print::{print, privilege as print_privilege};

use sag_ir::Netlist;

/// Compiles the text of a system to a netlist, or says where it went
/// wrong. The netlist is not validated.
pub fn compile(source: &str) -> Result<Netlist, Diagnostic> {
    let tokens = lex::lex(source)?;
    parse::Parser::new(tokens).system()
}
