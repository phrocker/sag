//! A netlist, written out as text that compiles back to it.

use std::fmt::Write as _;

use sag_authority::{Atom, Authority, Privilege, Value};
use sag_ir::{
    DeclassifierKind, FlowTarget, GatePredicate, Identity, Instance, Invariant, Netlist, ParamType,
    Sink, VerifyingKey,
};

fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One privilege, as it is written in the language.
pub fn privilege(p: &Privilege) -> String {
    let mut out = format!("{}.{}", p.resource().0, p.operation().0);
    let atoms: Vec<String> = p
        .constraint()
        .atoms()
        .into_iter()
        .flatten()
        .map(|(param, atom)| match atom {
            Atom::Set(values) => {
                let values: Vec<String> = values
                    .iter()
                    .map(|v| match v {
                        Value::Int(i) => i.to_string(),
                        Value::Str(s) => quoted(s),
                    })
                    .collect();
                format!("{param} in {{{}}}", values.join(", "))
            }
            Atom::Range { lo, hi } => format!("{param} in {lo}..{hi}"),
            Atom::Prefix(prefix) => format!("{param} prefix {}", quoted(prefix)),
        })
        .collect();
    if !atoms.is_empty() {
        let _ = write!(out, " WHERE {}", atoms.join(" AND "));
    }
    if !p.gates().is_empty() {
        let gates: Vec<&str> = p.gates().iter().map(|g| g.0.as_str()).collect();
        let _ = write!(out, " VIA {}", gates.join(", "));
    }
    out
}

fn privileges(out: &mut String, keyword: &str, held: &Authority) {
    for p in held.privileges() {
        let _ = writeln!(out, "  {keyword} {};", privilege(p));
    }
}

/// Writes a netlist as text in the system language. Compiling the text
/// gives back an equal netlist.
///
/// Every channel, origin and declassifier is written with its name. Names
/// and labels are written as they are: a netlist whose names are not
/// words of the language (containing spaces, say) does not survive the
/// trip, and [`Netlist::validate`](sag_ir::Netlist::validate) is not what
/// catches that. The command-line tool checks by compiling what it wrote.
pub fn print(n: &Netlist) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "SYSTEM {} VERSION {};", n.system, n.version);
    if !n.labels.confidentiality.is_empty() {
        let _ = writeln!(
            out,
            "\nLABEL CONFIDENTIALITY {};",
            n.labels.confidentiality.join(" < ")
        );
    }
    if !n.labels.integrity.is_empty() {
        let _ = writeln!(out, "LABEL INTEGRITY {};", n.labels.integrity.join(" < "));
    }
    out.push('\n');
    for (id, p) in &n.principals {
        let _ = writeln!(out, "PRINCIPAL {} {{", id.0);
        match &p.identity {
            Identity::Measured => out.push_str("  identity measured;\n"),
            Identity::External { root } => {
                let _ = writeln!(out, "  identity external root {root};");
            }
        }
        if p.instance == Instance::PerRequest {
            out.push_str("  instance per_request;\n");
        }
        if let Some(VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 }) = &p.key {
            let _ = writeln!(
                out,
                "  key ed25519 \"{}\"\n      ml_dsa_65 \"{}\";",
                hex(ed25519),
                hex(ml_dsa_65)
            );
        }
        out.push_str("}\n");
    }
    for (id, r) in &n.resources {
        let _ = writeln!(out, "\nRESOURCE {} {{", id.0);
        for (op_id, op) in &r.operations {
            let params: Vec<String> = op
                .params
                .iter()
                .map(|(name, ty)| {
                    let ty = match ty {
                        ParamType::Int => "Int",
                        ParamType::Str => "Str",
                        ParamType::Opaque => "Opaque",
                    };
                    format!("{name}: {ty}")
                })
                .collect();
            let _ = write!(out, "  OP {}({})", op_id.0, params.join(", "));
            if let Some(label) = &op.accepts {
                let _ = write!(out, " ACCEPTS {label}");
            }
            let yields: Vec<&str> = [&op.yields_confidentiality, &op.yields_integrity]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            if !yields.is_empty() {
                let _ = write!(out, " YIELDS {}", yields.join(", "));
            }
            out.push_str(";\n");
        }
        out.push_str("}\n");
    }
    for (id, g) in &n.gates {
        let _ = writeln!(out, "\nGATE {} {{", id.0);
        for predicate in &g.requires {
            let _ = match predicate {
                GatePredicate::ApprovalBoundToAction => {
                    writeln!(out, "  REQUIRE approval.bound_to_action;")
                }
                GatePredicate::ApprovalRenderedTrusted => {
                    writeln!(out, "  REQUIRE approval.rendered_trusted;")
                }
                GatePredicate::IntegrityAtLeast(label) => {
                    writeln!(out, "  REQUIRE integrity >= {label};")
                }
            };
        }
        if let Some(seconds) = g.approval_lifetime_secs {
            let _ = writeln!(out, "  APPROVAL LIFETIME {seconds}s;");
        }
        if g.consumes_approval {
            out.push_str("  CONSUME approval;\n");
        }
        out.push_str("}\n");
        for approver in &g.approvers {
            let _ = writeln!(
                out,
                "CHANNEL {} -> {} {{ ALLOW APPROVE; }}",
                approver.0, id.0
            );
        }
    }
    for (id, o) in &n.origins {
        let _ = writeln!(
            out,
            "\nORIGIN {}: {} -> {} {{",
            id.0, o.principal.0, o.entry.0
        );
        privileges(&mut out, "GRANT", &o.grant);
        out.push_str("}\n");
    }
    for (id, c) in &n.channels {
        let _ = writeln!(out, "\nCHANNEL {}: {} -> {} {{", id.0, c.from.0, c.to.0);
        if !c.allow.is_empty() {
            let verbs: Vec<&str> = c.allow.iter().map(String::as_str).collect();
            let _ = writeln!(out, "  ALLOW DO {};", verbs.join(", "));
        }
        privileges(&mut out, "FORWARD", &c.carry);
        if let Some(label) = &c.accepts {
            let _ = writeln!(out, "  ACCEPTS {label};");
        }
        if let Some(label) = &c.endorses {
            let _ = writeln!(out, "  ENDORSES {label};");
        }
        out.push_str("}\n");
    }
    if !n.binds.is_empty() {
        out.push('\n');
    }
    for (principal, held) in &n.binds {
        for p in held.privileges() {
            let _ = writeln!(out, "BIND {} -> {};", principal.0, privilege(p));
        }
    }
    if !n.joins.is_empty() {
        out.push('\n');
    }
    for j in &n.joins {
        let channels: Vec<&str> = j.channels.iter().map(|c| c.0.as_str()).collect();
        let _ = writeln!(out, "JOIN {} OVER {};", j.at.0, channels.join(", "));
    }
    if !n.declassifiers.is_empty() {
        out.push('\n');
    }
    for (id, d) in &n.declassifiers {
        let to = match &d.to {
            Sink::Operation(resource, operation) => format!("{}.{}", resource.0, operation.0),
            Sink::Channel(channel) => format!("CHANNEL {}", channel.0),
        };
        let kind = match &d.kind {
            DeclassifierKind::TypedField { bits_per_release } => {
                format!("FIELD {bits_per_release} BITS")
            }
            DeclassifierKind::Human { gate } => format!("HUMAN VIA {}", gate.0),
        };
        let _ = writeln!(
            out,
            "DECLASSIFY {}: {} FROM {} TO {to} {kind} BUDGET {};",
            id.0, d.principal.0, d.from_label, d.releases_per_lineage
        );
    }
    if !n.invariants.is_empty() {
        out.push('\n');
    }
    for invariant in &n.invariants {
        let _ = match invariant {
            Invariant::NeverDirect {
                principal,
                resource,
                operation,
            } => writeln!(
                out,
                "INVARIANT {} NEVER DIRECT {}.{};",
                principal.0, resource.0, operation.0
            ),
            Invariant::NeverCausesWithout {
                principal,
                resource,
                operation,
                gate,
            } => writeln!(
                out,
                "INVARIANT {} NEVER CAUSES {}.{} WITHOUT {};",
                principal.0, resource.0, operation.0, gate.0
            ),
            Invariant::NeverFlowsTo { label, to } => match to {
                FlowTarget::Resource(resource) => {
                    writeln!(
                        out,
                        "INVARIANT {label} NEVER FLOWS_TO RESOURCE {};",
                        resource.0
                    )
                }
                FlowTarget::AcceptingAtMost(at_most) => {
                    writeln!(out, "INVARIANT {label} NEVER FLOWS_TO {at_most};")
                }
            },
        };
    }
    out
}
