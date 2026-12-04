//! The grammar of an evidence file.

use std::collections::BTreeSet;

use sag_authority::Authority;
use sag_ir::Digest;
use sag_model::artifact::{Artifact, Step};

use super::{Parsed, Parser};
use crate::evidence::EvidenceFile;
use crate::lex::Tok;

impl Parser {
    fn digest(&mut self, what: &str) -> Parsed<Digest> {
        let (line, column) = (self.peek().line, self.peek().column);
        let bytes = self.hex(what)?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Digest)
            .or_else(|_| {
                Self::fail_at(
                    line,
                    column,
                    format!("{what} is 64 hex digits; this is {}", bytes.len() * 2),
                )
            })
    }

    pub(crate) fn evidence(mut self) -> Parsed<EvidenceFile> {
        self.keyword("EVIDENCE")?;
        self.keyword("FOR")?;
        let system = self.digest("the system's digest")?;
        self.sym(";")?;
        let mut artifacts = Vec::new();
        while self.peek().tok != Tok::End {
            self.keyword("ARTIFACT")?;
            artifacts.push(self.artifact()?);
        }
        Ok(EvidenceFile { system, artifacts })
    }

    fn artifact(&mut self) -> Parsed<Artifact> {
        let (line, column) = (self.peek().line, self.peek().column);
        self.sym("{")?;
        let mut step = None;
        let mut principal = None;
        let mut bound = Authority::none();
        let mut expiry = None;
        let mut signature = None;
        while !self.eat_sym("}") {
            let (i_line, i_column) = (self.peek().line, self.peek().column);
            let item = self.word("a step, AT, MAY, EXPIRES or SIGNATURE")?;
            let once = |set: bool, what: &str| -> Parsed<()> {
                if set {
                    Self::fail_at(i_line, i_column, format!("an artifact has one {what}"))
                } else {
                    Ok(())
                }
            };
            match item.as_str() {
                "ORIGINATE" => {
                    once(step.is_some(), "step")?;
                    let origin = self.word("an origin")?;
                    self.keyword("NONCE")?;
                    step = Some(Step::Originate {
                        origin: origin.as_str().into(),
                        nonce: self.count("the nonce")?,
                    });
                }
                "CONTINUE" => {
                    once(step.is_some(), "step")?;
                    let parent = self.digest("the parent's name")?;
                    self.keyword("OVER")?;
                    let channel = self.word("a channel")?;
                    self.keyword("DO")?;
                    step = Some(Step::Continue {
                        parent,
                        channel: channel.as_str().into(),
                        verb: self.word("a verb")?,
                    });
                }
                "ATTENUATE" => {
                    once(step.is_some(), "step")?;
                    step = Some(Step::Attenuate {
                        parent: self.digest("the parent's name")?,
                    });
                }
                "JOIN" => {
                    once(step.is_some(), "step")?;
                    let mut parents = BTreeSet::new();
                    loop {
                        let (p_line, p_column) = (self.peek().line, self.peek().column);
                        if !parents.insert(self.digest("a parent's name")?) {
                            return Self::fail_at(p_line, p_column, "this parent is listed twice");
                        }
                        if !self.eat_sym(",") {
                            break;
                        }
                    }
                    step = Some(Step::Join { parents });
                }
                "AT" => {
                    once(principal.is_some(), "principal")?;
                    principal = Some(self.word("a principal")?);
                }
                "MAY" => {
                    let p = self.privilege()?;
                    Self::add(&mut bound, p, i_line, i_column)?;
                }
                "EXPIRES" => {
                    once(expiry.is_some(), "expiry")?;
                    expiry = Some(self.count("the expiry")?);
                }
                "SIGNATURE" => {
                    once(signature.is_some(), "signature")?;
                    let bytes = self.hex("the signature")?;
                    if bytes.is_empty() {
                        return Self::fail_at(
                            i_line,
                            i_column,
                            "a signature cannot be empty; leave the line out of an artifact that is not signed yet",
                        );
                    }
                    signature = Some(bytes);
                }
                other => {
                    return Self::fail_at(
                        i_line,
                        i_column,
                        format!(
                            "an artifact has a step (ORIGINATE, CONTINUE, ATTENUATE or JOIN), AT, MAY, EXPIRES and SIGNATURE; not `{other}`"
                        ),
                    )
                }
            }
            self.sym(";")?;
        }
        let missing =
            |what: &str| Self::fail_at(line, column, format!("this artifact has no {what}"));
        let Some(step) = step else {
            return missing("step");
        };
        let Some(principal) = principal else {
            return missing("principal (AT)");
        };
        let Some(expiry) = expiry else {
            return missing("expiry (EXPIRES)");
        };
        Ok(Artifact {
            step,
            principal: principal.as_str().into(),
            bound,
            expiry,
            signature: signature.unwrap_or_default(),
        })
    }
}
