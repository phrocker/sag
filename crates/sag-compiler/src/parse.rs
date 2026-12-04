//! The grammar, and the netlist it builds.

use std::collections::{BTreeMap, BTreeSet};

use sag_authority::{Atom, Authority, Constraint, GateId, Privilege, Value};
use sag_ir::{
    Channel, Declassifier, DeclassifierKind, FlowTarget, Gate, GatePredicate, Identity, Instance,
    Invariant, Join, Labels, Netlist, Operation, Origin, ParamType, Principal, PrincipalId,
    Resource, Sink, VerifyingKey, SCHEMA_VERSION,
};

use crate::lex::{Diagnostic, Tok, Token};

mod evidence;

type Parsed<T> = Result<T, Diagnostic>;

/// A label an operation yields, to be sorted into its order once both
/// orders are known.
struct Yield {
    resource: String,
    operation: String,
    label: String,
    line: usize,
    column: usize,
}

pub(crate) struct Parser {
    tokens: Vec<Token>,
    at: usize,
    types: BTreeMap<String, ParamType>,
    yields: Vec<Yield>,
    approvers: Vec<(GateId, PrincipalId, usize, usize, bool)>,
}

impl Parser {
    pub(crate) fn new(tokens: Vec<Token>) -> Self {
        Parser {
            tokens,
            at: 0,
            types: BTreeMap::from([
                ("Str".to_string(), ParamType::Str),
                ("Int".to_string(), ParamType::Int),
                ("Opaque".to_string(), ParamType::Opaque),
            ]),
            yields: Vec::new(),
            approvers: Vec::new(),
        }
    }

    // ---- tokens ----

    fn peek(&self) -> &Token {
        &self.tokens[self.at.min(self.tokens.len() - 1)]
    }

    fn fail<T>(&self, message: impl Into<String>) -> Parsed<T> {
        let t = self.peek();
        Err(Diagnostic {
            line: t.line,
            column: t.column,
            message: message.into(),
        })
    }

    fn fail_at<T>(line: usize, column: usize, message: impl Into<String>) -> Parsed<T> {
        Err(Diagnostic {
            line,
            column,
            message: message.into(),
        })
    }

    fn describe(tok: &Tok) -> String {
        match tok {
            Tok::Word(w) => format!("`{w}`"),
            Tok::Text(t) => format!("the string {t:?}"),
            Tok::Number(n) => format!("the number {n}"),
            Tok::Sym(s) => format!("`{s}`"),
            Tok::End => "the end of the text".to_string(),
        }
    }

    fn found(&self) -> String {
        Self::describe(&self.peek().tok)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(&self.peek().tok, Tok::Word(w) if w == word)
    }

    fn is_sym(&self, symbol: &str) -> bool {
        matches!(&self.peek().tok, Tok::Sym(s) if *s == symbol)
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let hit = self.is_word(word);
        self.at += usize::from(hit);
        hit
    }

    fn eat_sym(&mut self, symbol: &str) -> bool {
        let hit = self.is_sym(symbol);
        self.at += usize::from(hit);
        hit
    }

    fn word(&mut self, what: &str) -> Parsed<String> {
        match &self.peek().tok {
            Tok::Word(w) => {
                let w = w.clone();
                self.at += 1;
                Ok(w)
            }
            _ => self.fail(format!("expected {what}, found {}", self.found())),
        }
    }

    fn keyword(&mut self, word: &str) -> Parsed<()> {
        if self.eat_word(word) {
            Ok(())
        } else {
            self.fail(format!("expected `{word}`, found {}", self.found()))
        }
    }

    fn sym(&mut self, symbol: &str) -> Parsed<()> {
        if self.eat_sym(symbol) {
            Ok(())
        } else {
            self.fail(format!("expected `{symbol}`, found {}", self.found()))
        }
    }

    fn text(&mut self, what: &str) -> Parsed<String> {
        match &self.peek().tok {
            Tok::Text(t) => {
                let t = t.clone();
                self.at += 1;
                Ok(t)
            }
            _ => self.fail(format!("expected {what} in quotes, found {}", self.found())),
        }
    }

    fn number(&mut self, what: &str) -> Parsed<i64> {
        match &self.peek().tok {
            Tok::Number(n) => {
                let n = *n;
                self.at += 1;
                Ok(n)
            }
            _ => self.fail(format!("expected {what}, found {}", self.found())),
        }
    }

    fn count<T: TryFrom<i64>>(&mut self, what: &str) -> Parsed<T> {
        let (line, column) = (self.peek().line, self.peek().column);
        let n = self.number(what)?;
        T::try_from(n)
            .or_else(|_| Self::fail_at(line, column, format!("{n} is out of range for {what}")))
    }

    // ---- the system ----

    pub(crate) fn system(mut self) -> Parsed<Netlist> {
        self.keyword("SYSTEM")?;
        let system = self.word("the system's name")?;
        self.keyword("VERSION")?;
        let version = self.count("the version")?;
        self.sym(";")?;
        let mut n = Netlist {
            schema: SCHEMA_VERSION,
            system,
            version,
            labels: Labels::default(),
            principals: BTreeMap::new(),
            resources: BTreeMap::new(),
            gates: BTreeMap::new(),
            origins: BTreeMap::new(),
            channels: BTreeMap::new(),
            binds: BTreeMap::new(),
            joins: BTreeSet::new(),
            declassifiers: BTreeMap::new(),
            invariants: BTreeSet::new(),
        };
        while self.peek().tok != Tok::End {
            let (line, column) = (self.peek().line, self.peek().column);
            let head = self.word("a declaration")?;
            match head.as_str() {
                "LABEL" => self.label(&mut n)?,
                "TYPE" => self.type_alias()?,
                "PRINCIPAL" => self.principal(&mut n)?,
                "RESOURCE" => self.resource(&mut n)?,
                "ORIGIN" => self.origin(&mut n)?,
                "CHANNEL" => self.channel(&mut n)?,
                "BIND" => self.bind(&mut n)?,
                "GATE" => self.gate(&mut n)?,
                "JOIN" => self.join(&mut n)?,
                "DECLASSIFY" => self.declassify(&mut n)?,
                "INVARIANT" => self.invariant(&mut n)?,
                other => {
                    return Self::fail_at(
                        line,
                        column,
                        format!("`{other}` does not start a declaration"),
                    )
                }
            }
        }
        self.finish(n)
    }

    /// Settles what could not be decided until everything was read.
    fn finish(self, mut n: Netlist) -> Parsed<Netlist> {
        for y in &self.yields {
            let confidential = n.labels.confidentiality.contains(&y.label);
            let integrity = n.labels.integrity.contains(&y.label);
            let op = n
                .resources
                .get_mut(&y.resource.as_str().into())
                .and_then(|r| r.operations.get_mut(&y.operation.as_str().into()));
            let Some(op) = op else { continue };
            let slot = match (confidential, integrity) {
                (true, false) => &mut op.yields_confidentiality,
                (false, true) => &mut op.yields_integrity,
                (false, false) => {
                    return Self::fail_at(
                        y.line,
                        y.column,
                        format!("`{}` is not a declared label", y.label),
                    )
                }
                (true, true) => {
                    return Self::fail_at(
                        y.line,
                        y.column,
                        format!(
                            "`{}` is both a confidentiality and an integrity label, so what this yields is unclear",
                            y.label
                        ),
                    )
                }
            };
            if slot.is_some() {
                return Self::fail_at(
                    y.line,
                    y.column,
                    format!(
                        "this operation already yields a label of the kind `{}` is",
                        y.label
                    ),
                );
            }
            *slot = Some(y.label.clone());
        }
        for (gate, approver, line, column, rendered) in &self.approvers {
            match n.gates.get_mut(gate) {
                Some(g) => {
                    if *rendered && !g.requires.contains(&GatePredicate::ApprovalRenderedTrusted) {
                        return Self::fail_at(
                            *line,
                            *column,
                            format!(
                                "this says RENDER trusted, and the gate `{}` does not REQUIRE approval.rendered_trusted, so nothing would enforce it",
                                gate.0
                            ),
                        );
                    }
                    g.approvers.insert(approver.clone());
                }
                None => {
                    return Self::fail_at(
                        *line,
                        *column,
                        format!(
                            "`{}` is not a declared gate, so nobody can approve at it",
                            gate.0
                        ),
                    )
                }
            }
        }
        Ok(n)
    }

    fn label(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let kind = self.word("CONFIDENTIALITY or INTEGRITY")?;
        let order = match kind.as_str() {
            "CONFIDENTIALITY" => &mut n.labels.confidentiality,
            "INTEGRITY" => &mut n.labels.integrity,
            other => {
                return Self::fail_at(
                    line,
                    column,
                    format!("expected CONFIDENTIALITY or INTEGRITY, found `{other}`"),
                )
            }
        };
        if !order.is_empty() {
            return Self::fail_at(line, column, format!("{kind} labels are declared twice"));
        }
        let mut labels = vec![self.word("a label")?];
        while self.eat_sym("<") {
            labels.push(self.word("a label")?);
        }
        self.sym(";")?;
        match kind.as_str() {
            "CONFIDENTIALITY" => n.labels.confidentiality = labels,
            _ => n.labels.integrity = labels,
        }
        Ok(())
    }

    fn type_alias(&mut self) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let name = self.word("a type name")?;
        self.sym("=")?;
        let of = self.param_type()?;
        self.sym(";")?;
        if self.types.insert(name.clone(), of).is_some() {
            return Self::fail_at(line, column, format!("the type `{name}` is declared twice"));
        }
        Ok(())
    }

    fn param_type(&mut self) -> Parsed<ParamType> {
        let (line, column) = (self.peek().line, self.peek().column);
        let name = self.word("a type")?;
        self.types.get(&name).copied().map_or_else(
            || {
                Self::fail_at(
                    line,
                    column,
                    format!("`{name}` is not a type; the built-in types are Str, Int and Opaque, and TYPE declares others"),
                )
            },
            Ok,
        )
    }

    fn principal(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let name = self.word("the principal's name")?;
        self.sym("{")?;
        let mut identity = None;
        let mut instance = None;
        let mut key = None;
        while !self.eat_sym("}") {
            let (line, column) = (self.peek().line, self.peek().column);
            let item = self.word("identity, instance, ambient or key")?;
            let twice = |set: bool| -> Parsed<()> {
                if set {
                    Self::fail_at(line, column, format!("`{item}` is given twice"))
                } else {
                    Ok(())
                }
            };
            match item.as_str() {
                "identity" => {
                    twice(identity.is_some())?;
                    identity = Some(if self.eat_word("measured") {
                        Identity::Measured
                    } else if self.eat_word("external") {
                        self.keyword("root")?;
                        Identity::External {
                            root: self.word("the identity root")?,
                        }
                    } else {
                        return self.fail(format!(
                            "expected `measured` or `external root <name>`, found {}",
                            self.found()
                        ));
                    });
                }
                "instance" => {
                    twice(instance.is_some())?;
                    instance = Some(if self.eat_word("per_request") {
                        Instance::PerRequest
                    } else if self.eat_word("long_lived") {
                        Instance::LongLived
                    } else {
                        return self.fail(format!(
                            "expected `per_request` or `long_lived`, found {}",
                            self.found()
                        ));
                    });
                }
                "ambient" => {
                    // Stated for the reader. Nothing else is possible: a
                    // principal has no authority that is not declared.
                    if !self.eat_word("none") {
                        return self.fail(
                            "a principal has no ambient authority; the only thing to say here is `ambient none`",
                        );
                    }
                }
                "key" => {
                    twice(key.is_some())?;
                    self.keyword("ed25519")?;
                    let ed25519 = self.hex("the Ed25519 key")?;
                    self.keyword("ml_dsa_65")?;
                    let ml_dsa_65 = self.hex("the ML-DSA-65 key")?;
                    let Ok(ed25519) = <[u8; 32]>::try_from(ed25519.as_slice()) else {
                        return Self::fail_at(
                            line,
                            column,
                            format!("an Ed25519 key is 32 bytes; this is {}", ed25519.len()),
                        );
                    };
                    key = Some(VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 });
                }
                other => {
                    return Self::fail_at(
                        line,
                        column,
                        format!(
                            "a principal has identity, instance, ambient and key; not `{other}`"
                        ),
                    )
                }
            }
            self.sym(";")?;
        }
        let Some(identity) = identity else {
            return Self::fail_at(
                line,
                column,
                format!("the principal `{name}` has no identity"),
            );
        };
        let principal = Principal {
            identity,
            // Unless it is said to be made afresh for each request, a
            // principal is taken to remember: what it read on one request
            // then counts against it on the next.
            instance: instance.unwrap_or(Instance::LongLived),
            key,
        };
        if n.principals
            .insert(name.as_str().into(), principal)
            .is_some()
        {
            return Self::fail_at(
                line,
                column,
                format!("the principal `{name}` is declared twice"),
            );
        }
        Ok(())
    }

    fn hex(&mut self, what: &str) -> Parsed<Vec<u8>> {
        let (line, column) = (self.peek().line, self.peek().column);
        let text = self.text(what)?;
        let digits: Option<Vec<u8>> = text
            .chars()
            .map(|c| c.to_digit(16).map(|d| d as u8))
            .collect();
        match digits {
            Some(d) if d.len() % 2 == 0 => Ok(d.chunks(2).map(|p| p[0] << 4 | p[1]).collect()),
            _ => Self::fail_at(
                line,
                column,
                format!("{what} must be an even number of hex digits"),
            ),
        }
    }

    fn resource(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let name = self.word("the resource's name")?;
        self.sym("{")?;
        let mut resource = Resource::default();
        while !self.eat_sym("}") {
            self.keyword("OP")?;
            let (op_line, op_column) = (self.peek().line, self.peek().column);
            let op_name = self.word("the operation's name")?;
            let mut op = Operation::default();
            self.sym("(")?;
            while !self.eat_sym(")") {
                let (p_line, p_column) = (self.peek().line, self.peek().column);
                let param = self.word("a parameter name")?;
                self.sym(":")?;
                let ty = self.param_type()?;
                if op.params.insert(param.clone(), ty).is_some() {
                    return Self::fail_at(
                        p_line,
                        p_column,
                        format!("the parameter `{param}` is given twice"),
                    );
                }
                if !self.is_sym(")") {
                    self.sym(",")?;
                }
            }
            if self.eat_word("ACCEPTS") {
                op.accepts = Some(self.word("a confidentiality label")?);
            }
            if self.eat_word("YIELDS") {
                loop {
                    let (line, column) = (self.peek().line, self.peek().column);
                    let label = self.word("a label")?;
                    self.yields.push(Yield {
                        resource: name.clone(),
                        operation: op_name.clone(),
                        label,
                        line,
                        column,
                    });
                    if !self.eat_sym(",") {
                        break;
                    }
                }
            }
            self.sym(";")?;
            if resource
                .operations
                .insert(op_name.as_str().into(), op)
                .is_some()
            {
                return Self::fail_at(
                    op_line,
                    op_column,
                    format!("the operation `{name}.{op_name}` is declared twice"),
                );
            }
        }
        if n.resources.insert(name.as_str().into(), resource).is_some() {
            return Self::fail_at(
                line,
                column,
                format!("the resource `{name}` is declared twice"),
            );
        }
        Ok(())
    }

    /// `Resource.operation [WHERE ...] [VIA Gate, ...]`
    fn privilege(&mut self) -> Parsed<Privilege> {
        let (line, column) = (self.peek().line, self.peek().column);
        let resource = self.word("a resource")?;
        self.sym(".")?;
        let operation = self.word("an operation")?;
        let mut constraint = Constraint::any();
        if self.eat_word("WHERE") {
            loop {
                let (c_line, c_column) = (self.peek().line, self.peek().column);
                let param = self.word("a parameter name")?;
                let atom = if self.eat_word("prefix") {
                    Atom::prefix(&self.text("the prefix")?)
                } else if self.eat_word("in") {
                    if self.eat_sym("{") {
                        let mut values: Vec<Value> = Vec::new();
                        while !self.eat_sym("}") {
                            values.push(match &self.peek().tok {
                                Tok::Text(t) => Value::from(t.as_str()),
                                Tok::Number(n) => Value::Int(*n),
                                _ => {
                                    return self.fail(format!(
                                        "expected a string or a number, found {}",
                                        self.found()
                                    ))
                                }
                            });
                            self.at += 1;
                            if !self.is_sym("}") {
                                self.sym(",")?;
                            }
                        }
                        Atom::one_of(values)
                    } else {
                        let lo = self.number("the low end of a range")?;
                        self.sym("..")?;
                        let hi = self.number("the high end of a range")?;
                        Atom::range(lo, hi)
                    }
                } else {
                    return self.fail(format!(
                        "expected `in` or `prefix` after the parameter `{param}`, found {}",
                        self.found()
                    ));
                };
                if constraint
                    .atoms()
                    .is_some_and(|mut atoms| atoms.any(|(name, _)| name == param.as_str()))
                {
                    return Self::fail_at(
                        c_line,
                        c_column,
                        format!("the parameter `{param}` is constrained twice"),
                    );
                }
                constraint = constraint.with(param.as_str(), atom);
                if !self.eat_word("AND") {
                    break;
                }
            }
        }
        let mut gates: Vec<GateId> = Vec::new();
        if self.eat_word("VIA") {
            loop {
                gates.push(self.word("a gate")?.as_str().into());
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        Privilege::new(resource.as_str(), operation.as_str(), constraint, gates).map_or_else(
            || {
                Self::fail_at(
                    line,
                    column,
                    format!("`{resource}.{operation}` is constrained so that it allows nothing"),
                )
            },
            Ok,
        )
    }

    fn add(held: &mut Authority, p: Privilege, line: usize, column: usize) -> Parsed<()> {
        let name = format!("{}.{}", p.resource().0, p.operation().0);
        held.insert(p).or_else(|_| {
            Self::fail_at(
                line,
                column,
                format!("`{name}` is listed twice here; say it once, with one constraint"),
            )
        })
    }

    /// `[name:] From -> To`
    fn link(&mut self) -> Parsed<(Option<String>, String, String)> {
        let first = self.word("a name")?;
        let (name, from) = if self.eat_sym(":") {
            (Some(first), self.word("a principal")?)
        } else {
            (None, first)
        };
        self.sym("->")?;
        Ok((name, from, self.word("where it leads")?))
    }

    fn origin(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let (name, principal, entry) = self.link()?;
        let name = name.unwrap_or_else(|| format!("{}-request", principal.to_lowercase()));
        self.sym("{")?;
        let mut grant = Authority::none();
        while !self.eat_sym("}") {
            let (g_line, g_column) = (self.peek().line, self.peek().column);
            self.keyword("GRANT")?;
            let p = self.privilege()?;
            Self::add(&mut grant, p, g_line, g_column)?;
            self.sym(";")?;
        }
        let origin = Origin {
            principal: principal.as_str().into(),
            entry: entry.as_str().into(),
            grant,
        };
        if n.origins.insert(name.as_str().into(), origin).is_some() {
            return Self::fail_at(
                line,
                column,
                format!("the origin `{name}` is declared twice"),
            );
        }
        Ok(())
    }

    fn channel(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let (name, from, to) = self.link()?;
        self.sym("{")?;
        let mut channel = Channel {
            from: from.as_str().into(),
            to: to.as_str().into(),
            allow: BTreeSet::new(),
            carry: Authority::none(),
            accepts: None,
            endorses: None,
        };
        let mut approves = false;
        let mut other = false;
        let mut rendered = None;
        while !self.eat_sym("}") {
            let (i_line, i_column) = (self.peek().line, self.peek().column);
            let item = self.word("ALLOW, FORWARD, ACCEPTS, ENDORSES or RENDER")?;
            match item.as_str() {
                "ALLOW" => {
                    if self.eat_word("APPROVE") {
                        approves = true;
                    } else {
                        self.keyword("DO")?;
                        other = true;
                        loop {
                            let verb = self.word("a verb")?;
                            // A verb may show its parameters, for the
                            // reader. They are not checked or kept.
                            // Only names, `:` and `,` may stand there, so
                            // an unclosed bracket cannot swallow what
                            // follows it.
                            if self.eat_sym("(") {
                                while !self.eat_sym(")") {
                                    let shown = matches!(&self.peek().tok, Tok::Word(_))
                                        || self.is_sym(":")
                                        || self.is_sym(",");
                                    if !shown {
                                        return self.fail(format!(
                                            "a verb's parameters are shown as `name: Type, ...` and closed with `)`; found {}",
                                            self.found()
                                        ));
                                    }
                                    self.at += 1;
                                }
                            }
                            channel.allow.insert(verb);
                            if !self.eat_sym(",") {
                                break;
                            }
                        }
                    }
                }
                "FORWARD" => {
                    other = true;
                    let p = self.privilege()?;
                    Self::add(&mut channel.carry, p, i_line, i_column)?;
                }
                "ACCEPTS" => {
                    other = true;
                    let label = self.word("a confidentiality label")?;
                    if channel.accepts.replace(label).is_some() {
                        return Self::fail_at(i_line, i_column, "ACCEPTS is given twice");
                    }
                }
                "ENDORSES" => {
                    other = true;
                    let label = self.word("an integrity label")?;
                    if channel.endorses.replace(label).is_some() {
                        return Self::fail_at(i_line, i_column, "ENDORSES is given twice");
                    }
                }
                "RENDER" => {
                    // Stated for the reader, and checked: it may stand
                    // only where the gate really requires an approval
                    // seen through the trusted renderer.
                    self.keyword("trusted")?;
                    rendered = Some((i_line, i_column));
                }
                unknown => {
                    return Self::fail_at(
                        i_line,
                        i_column,
                        format!("a channel has ALLOW, FORWARD, ACCEPTS, ENDORSES and RENDER; not `{unknown}`"),
                    )
                }
            }
            self.sym(";")?;
        }
        if approves {
            // `CHANNEL Approver -> Gate { ALLOW APPROVE; }` names an
            // approver. It is not a channel between principals.
            if other || name.is_some() {
                return Self::fail_at(
                    line,
                    column,
                    "a channel that allows APPROVE leads to a gate and can do nothing else",
                );
            }
            self.approvers.push((
                to.as_str().into(),
                from.as_str().into(),
                line,
                column,
                rendered.is_some(),
            ));
            return Ok(());
        }
        if let Some((r_line, r_column)) = rendered {
            return Self::fail_at(
                r_line,
                r_column,
                "RENDER trusted belongs on a channel to a gate; here it would mean nothing",
            );
        }
        let name =
            name.unwrap_or_else(|| format!("{}-to-{}", from.to_lowercase(), to.to_lowercase()));
        if n.channels.insert(name.as_str().into(), channel).is_some() {
            return Self::fail_at(
                line,
                column,
                format!(
                    "the channel `{name}` is declared twice; give one of them a name of its own"
                ),
            );
        }
        Ok(())
    }

    fn bind(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let principal = self.word("a principal")?;
        self.sym("->")?;
        let p = self.privilege()?;
        self.sym(";")?;
        let held = n
            .binds
            .entry(principal.as_str().into())
            .or_insert_with(Authority::none);
        Self::add(held, p, line, column)
    }

    fn gate(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let name = self.word("the gate's name")?;
        self.sym("{")?;
        let mut gate = Gate::default();
        while !self.eat_sym("}") {
            let (i_line, i_column) = (self.peek().line, self.peek().column);
            let item = self.word("REQUIRE, APPROVAL or CONSUME")?;
            match item.as_str() {
                "REQUIRE" => {
                    let predicate = if self.eat_word("integrity") {
                        self.sym(">=")?;
                        GatePredicate::IntegrityAtLeast(self.word("an integrity label")?)
                    } else if self.eat_word("approval") {
                        self.sym(".")?;
                        let (line, column) = (self.peek().line, self.peek().column);
                        match self.word("bound_to_action or rendered_trusted")?.as_str() {
                            "bound_to_action" => GatePredicate::ApprovalBoundToAction,
                            "rendered_trusted" => GatePredicate::ApprovalRenderedTrusted,
                            other => {
                                return Self::fail_at(
                                    line,
                                    column,
                                    format!("an approval can be required to be bound_to_action or rendered_trusted; not `{other}`"),
                                )
                            }
                        }
                    } else {
                        return self.fail(format!(
                            "expected `approval.<requirement>` or `integrity >= <label>`, found {}",
                            self.found()
                        ));
                    };
                    gate.requires.insert(predicate);
                }
                "APPROVAL" => {
                    self.keyword("LIFETIME")?;
                    let (line, column) = (self.peek().line, self.peek().column);
                    let amount: u64 = self.count("a duration")?;
                    let unit = self.word("a unit: s, m or h")?;
                    let seconds = match unit.as_str() {
                        "s" => Some(1),
                        "m" => Some(60),
                        "h" => Some(3600),
                        _ => None,
                    }
                    .and_then(|per| amount.checked_mul(per));
                    let Some(seconds) = seconds else {
                        return Self::fail_at(
                            line,
                            column,
                            "a duration is a number and a unit: s, m or h",
                        );
                    };
                    if gate.approval_lifetime_secs.replace(seconds).is_some() {
                        return Self::fail_at(
                            i_line,
                            i_column,
                            "the approval lifetime is given twice",
                        );
                    }
                }
                "CONSUME" => {
                    self.keyword("approval")?;
                    gate.consumes_approval = true;
                }
                other => {
                    return Self::fail_at(
                        i_line,
                        i_column,
                        format!("a gate has REQUIRE, APPROVAL LIFETIME and CONSUME; not `{other}`"),
                    )
                }
            }
            self.sym(";")?;
        }
        if n.gates.insert(name.as_str().into(), gate).is_some() {
            return Self::fail_at(line, column, format!("the gate `{name}` is declared twice"));
        }
        Ok(())
    }

    fn join(&mut self, n: &mut Netlist) -> Parsed<()> {
        let at = self.word("the principal that joins")?;
        self.keyword("OVER")?;
        let mut channels = BTreeSet::new();
        loop {
            channels.insert(self.word("a channel")?.as_str().into());
            if !self.eat_sym(",") {
                break;
            }
        }
        self.sym(";")?;
        n.joins.insert(Join {
            at: at.as_str().into(),
            channels,
        });
        Ok(())
    }

    fn declassify(&mut self, n: &mut Netlist) -> Parsed<()> {
        let (line, column) = (self.peek().line, self.peek().column);
        let name = self.word("the declassifier's name")?;
        self.sym(":")?;
        let principal = self.word("a principal")?;
        self.keyword("FROM")?;
        let from_label = self.word("a confidentiality label")?;
        self.keyword("TO")?;
        let to = if self.eat_word("CHANNEL") {
            Sink::Channel(self.word("a channel")?.as_str().into())
        } else {
            let resource = self.word("a resource, or CHANNEL")?;
            self.sym(".")?;
            Sink::Operation(
                resource.as_str().into(),
                self.word("an operation")?.as_str().into(),
            )
        };
        let kind = if self.eat_word("FIELD") {
            let bits_per_release = self.count("a number of bits")?;
            self.keyword("BITS")?;
            DeclassifierKind::TypedField { bits_per_release }
        } else if self.eat_word("HUMAN") {
            self.keyword("VIA")?;
            DeclassifierKind::Human {
                gate: self.word("a gate")?.as_str().into(),
            }
        } else {
            return self.fail(format!(
                "expected `FIELD <n> BITS` or `HUMAN VIA <gate>`, found {}",
                self.found()
            ));
        };
        self.keyword("BUDGET")?;
        let releases_per_lineage = self.count("a number of releases per request")?;
        self.sym(";")?;
        let declassifier = Declassifier {
            principal: principal.as_str().into(),
            from_label,
            to,
            kind,
            releases_per_lineage,
        };
        if n.declassifiers
            .insert(name.as_str().into(), declassifier)
            .is_some()
        {
            return Self::fail_at(
                line,
                column,
                format!("the declassifier `{name}` is declared twice"),
            );
        }
        Ok(())
    }

    fn invariant(&mut self, n: &mut Netlist) -> Parsed<()> {
        let subject = self.word("a principal or a label")?;
        self.keyword("NEVER")?;
        let (line, column) = (self.peek().line, self.peek().column);
        let verb = self.word("DIRECT, CAUSES or FLOWS_TO")?;
        let invariant = match verb.as_str() {
            "DIRECT" => {
                let resource = self.word("a resource")?;
                self.sym(".")?;
                Invariant::NeverDirect {
                    principal: subject.as_str().into(),
                    resource: resource.as_str().into(),
                    operation: self.word("an operation")?.as_str().into(),
                }
            }
            "CAUSES" => {
                let resource = self.word("a resource")?;
                self.sym(".")?;
                let operation = self.word("an operation")?;
                self.keyword("WITHOUT")?;
                Invariant::NeverCausesWithout {
                    principal: subject.as_str().into(),
                    resource: resource.as_str().into(),
                    operation: operation.as_str().into(),
                    gate: self.word("a gate")?.as_str().into(),
                }
            }
            "FLOWS_TO" => Invariant::NeverFlowsTo {
                label: subject,
                to: if self.eat_word("RESOURCE") {
                    FlowTarget::Resource(self.word("a resource")?.as_str().into())
                } else {
                    FlowTarget::AcceptingAtMost(self.word("a confidentiality label, or RESOURCE")?)
                },
            },
            other => {
                return Self::fail_at(
                    line,
                    column,
                    format!(
                    "an invariant says NEVER DIRECT, NEVER CAUSES or NEVER FLOWS_TO; not `{other}`"
                ),
                )
            }
        };
        self.sym(";")?;
        n.invariants.insert(invariant);
        Ok(())
    }
}
