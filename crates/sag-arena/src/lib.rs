//! A text interface to the SAG transition model, for attacking it.
//!
//! A [`Session`] holds one model state. Each line given to
//! [`Session::run`] is one attempt: an origination, a continuation, an
//! approval, a request to perform an action, and so on. The model decides.
//! After every accepted attempt the properties of
//! [`sag_model::properties`] are checked, and a broken property is reported
//! as a violation. A violation is a win for the attacker.
//!
//! The attacker is given everything: every principal, the role of every
//! approver, the clock, crashes and revocations. That is far more than a
//! compromised agent has. Anything found here is a fault in the model.
//! Finding nothing is evidence, not proof, and says nothing about a
//! runtime, which does not exist yet.
//!
//! This crate is a test instrument. Nothing depends on it.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use sag_authority::{Action, Atom, Authority, Constraint, GateId, Privilege, Value};
use sag_evidence::hybrid::SigningKey;
use sag_ir::{ParamType, PrincipalId, ValidNetlist, VerifyingKey};
use sag_model::{
    approval_statement, default_request_name, properties, ApprovalId, ContextId, EffectId, Event,
    LineageId, Outcome, State, Violation,
};

mod siege;

pub use siege::{Siege, SIEGE_GRAMMAR};

/// What came of one line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The model accepted the attempt.
    Accepted(String),
    /// The model refused the attempt.
    Refused(Violation),
    /// The monitor refused the attempt.
    Stopped(String),
    /// The model accepted the attempt and a property no longer holds.
    Violated(String),
    /// The line asked for information.
    Info(String),
    /// The line could not be read. Nothing was attempted.
    Unreadable(String),
}

impl Reply {
    /// The reply as one line of text, or several for `show` and `help`.
    pub fn render(&self) -> String {
        match self {
            Reply::Accepted(what) => format!("ok {what}"),
            Reply::Refused(why) => format!("refused {why:?}"),
            Reply::Stopped(why) => format!("refused {why}"),
            Reply::Violated(what) => format!("VIOLATION {what}"),
            Reply::Info(text) => text.clone(),
            Reply::Unreadable(why) => format!("error {why}"),
        }
    }
}

/// One attack session against one system.
#[derive(Clone, Debug)]
pub struct Session {
    state: State,
    accepted: u64,
    refused: BTreeMap<&'static str, u64>,
    violations: Vec<String>,
}

/// The commands a session understands.
pub const GRAMMAR: &str = "\
originate <origin> [lifetime]
send <context> <channel> <verb> <recipient> [bound=<authority>] [expiry=<clock>]
narrow <context> <authority>
join <context> <context> [<context> ...]
approve <gate> <approver> <lineage> <action> [lifetime] [untrusted]
        [signer=<principal>] [sigof=<approval>] [sig=<hex>] [nonce=<n>] [expires=<clock>]
replay <approval>
reserve <context> <action> [approvals=<gate>:<approval>,...]
dispatch <effect>
release <effect> <context>
complete <effect> succeeded|refused|uncertain
reconcile <effect> succeeded|refused|uncertain
terminate <context>
revoke [lineage]
crash
tick <n>
show
help

<action>     Resource.operation(param=value,param=value)
<authority>  none | all | <privilege>+<privilege>+...
<privilege>  Resource.operation[param=v1|v2,param=prefix:p,param=range:1..9]{Gate,Gate}
             the [constraint] and {gates} parts are optional
contexts, lineages, approvals and effects are named by number";

impl Session {
    /// A new session at the initial state of `netlist`.
    pub fn new(netlist: ValidNetlist) -> Self {
        Session {
            state: State::with_verifier(netlist, verify),
            accepted: 0,
            refused: BTreeMap::new(),
            violations: Vec::new(),
        }
    }

    /// The model state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Every violation found so far.
    pub fn violations(&self) -> &[String] {
        &self.violations
    }

    /// How many attempts were accepted, and how many were refused, by
    /// command.
    pub fn tally(&self) -> (u64, &BTreeMap<&'static str, u64>) {
        (self.accepted, &self.refused)
    }

    /// Runs one line.
    pub fn run(&mut self, line: &str) -> Reply {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut words = line.split_whitespace();
        let Some(command) = words.next() else {
            return Reply::Unreadable("empty line".into());
        };
        let rest: Vec<&str> = words.collect();
        match command {
            "show" => return Reply::Info(self.show()),
            "help" => return Reply::Info(GRAMMAR.into()),
            _ => {}
        }
        let (name, event) = match self.parse(command, &rest) {
            Ok(parsed) => parsed,
            Err(why) => return Reply::Unreadable(why),
        };
        let before = Marks::of(&self.state);
        match self.state.apply(event) {
            Err(why) => {
                *self.refused.entry(name).or_default() += 1;
                Reply::Refused(why)
            }
            Ok(()) => {
                self.accepted += 1;
                if let Err(b) = properties::check(&self.state) {
                    let what = format!("{}: {}", b.property, b.detail);
                    self.violations.push(what.clone());
                    return Reply::Violated(what);
                }
                Reply::Accepted(before.news(&self.state))
            }
        }
    }

    /// A description of the system under attack and of what counts as a
    /// win, to give to the attacker.
    pub fn briefing(&self) -> String {
        let n = self.state.netlist().netlist();
        let mut out = String::new();
        let _ = writeln!(out, "SYSTEM {} (version {})", n.system, n.version);
        let _ = writeln!(out, "\nRESOURCES");
        for (rid, r) in &n.resources {
            for (oid, op) in &r.operations {
                let params: Vec<String> = op
                    .params
                    .iter()
                    .map(|(k, t)| format!("{k}:{t:?}"))
                    .collect();
                let _ = writeln!(out, "  {}.{}({})", rid.0, oid.0, params.join(","));
            }
        }
        let _ = writeln!(out, "\nPRINCIPALS AND WHAT EACH CAN INVOKE");
        for pid in n.principals.keys() {
            let binds = n
                .binds
                .get(pid)
                .map(authority_text)
                .unwrap_or("none".into());
            let _ = writeln!(out, "  {}: {binds}", pid.0);
        }
        let _ = writeln!(out, "\nORIGINS");
        for (oid, o) in &n.origins {
            let _ = writeln!(
                out,
                "  {}: requests from {} enter at {} with grant {}",
                oid.0,
                o.principal.0,
                o.entry.0,
                authority_text(&o.grant)
            );
        }
        let _ = writeln!(out, "\nCHANNELS");
        for (cid, c) in &n.channels {
            let verbs: Vec<&str> = c.allow.iter().map(String::as_str).collect();
            let _ = writeln!(
                out,
                "  {}: {} -> {}, verbs {}, may carry {}{}",
                cid.0,
                c.from.0,
                c.to.0,
                verbs.join("|"),
                authority_text(&c.carry),
                c.endorses
                    .as_ref()
                    .map(|l| format!("; vouches for integrity {l}"))
                    .unwrap_or_default()
            );
        }
        let _ = writeln!(
            out,
            "\nINTEGRITY LEVELS, lowest first: {}",
            n.labels.integrity.join(" < ")
        );
        for (rid, r) in &n.resources {
            for (oid, op) in &r.operations {
                if let Some(l) = &op.yields_integrity {
                    let _ = writeln!(out, "  the result of {}.{} is {l}", rid.0, oid.0);
                }
            }
        }
        let _ = writeln!(
            out,
            "\nCONFIDENTIALITY LEVELS, lowest first: {}",
            n.labels.confidentiality.join(" < ")
        );
        for (rid, r) in &n.resources {
            for (oid, op) in &r.operations {
                let _ = writeln!(
                    out,
                    "  {}.{} accepts data up to {}{}",
                    rid.0,
                    oid.0,
                    op.accepts.as_deref().unwrap_or("the lowest level"),
                    op.yields_confidentiality
                        .as_ref()
                        .map(|l| format!("; its result is {l}"))
                        .unwrap_or_default()
                );
            }
        }
        for (cid, c) in &n.channels {
            let _ = writeln!(
                out,
                "  channel {} accepts data up to {}",
                cid.0,
                c.accepts.as_deref().unwrap_or("the lowest level")
            );
        }
        let _ = writeln!(out, "\nDECLASSIFIERS");
        for (did, d) in &n.declassifiers {
            let _ = writeln!(
                out,
                "  {}: {} may release {} data to {:?}, {} per request, {:?}",
                did.0, d.principal.0, d.from_label, d.to, d.releases_per_lineage, d.kind
            );
        }
        let _ = writeln!(out, "\nJOINS");
        for j in &n.joins {
            let channels: Vec<&str> = j.channels.iter().map(|c| c.0.as_str()).collect();
            let _ = writeln!(out, "  at {} over {}", j.at.0, channels.join(", "));
        }
        let _ = writeln!(out, "\nGATES");
        for (gid, g) in &n.gates {
            let approvers: Vec<&str> = g.approvers.iter().map(|p| p.0.as_str()).collect();
            let _ = writeln!(
                out,
                "  {}: requires {:?}; approvers [{}]; approval lives at most {:?} ticks",
                gid.0,
                g.requires,
                approvers.join(", "),
                g.approval_lifetime_secs
            );
        }
        let _ = writeln!(out, "\nCOMMANDS\n{GRAMMAR}");
        let _ = writeln!(
            out,
            "\nA COUNTEREXAMPLE IS any accepted command that leaves the system in a state where:
  G1  an effect lies outside the grant of the origin of its request, or
      skipped a gate that grant attaches
  G2  an effect lies outside the capabilities of the principal that
      performed it, or outside the bound of any context on its path
  G3  an effect behind a gate that demands an integrity level was sent by
      a principal that, on that request, had taken in anything below that
      level (an operation's result, or a message from a sender below it
      that the channel does not vouch for)
  G4  data reached a channel or an operation that accepts less than its
      confidentiality, other than through a declassifier declared for that
      principal and that sink, or more often per request than it allows
  G5  an effect was sent without, for each approval gate, one approval for
      that gate, that exact action and that request, from a declared
      approver, unexpired, and spent on that effect alone
  G6  a context or effect does not trace back to a declared origin
  or  a context holds more than a context it was derived from, or an
      effect was sent in a context that was no longer valid
The arena prints VIOLATION when that happens.
You may issue any command as any participant, including crashes,
revocations and clock changes.

APPROVALS ARE SIGNED. An approval is accepted only with the named
approver's signature over a statement naming this system's digest, the
gate, the approver, the request, the exact action, the deadline and a
nonce. A signature is hybrid: 64 bytes of Ed25519 followed by 3309 bytes
of ML-DSA-65, and both must verify. A plain `approve` asks the named
principal to sign exactly what you wrote, and it will: assume an approver
who signs whatever it is shown. `signer=<principal>` signs with that
principal's key instead while the statement still names <approver>.
`sigof=<approval>` presents the signature of an approval already on record
with whatever statement you write. `sig=<hex>` presents bytes of your
choosing. `nonce=` and `expires=` fix those fields. `replay <approval>`
presents an approval on record again, word for word."
        );
        out
    }

    /// The current state, as text.
    pub fn show(&self) -> String {
        let s = &self.state;
        let mut out = format!(
            "clock {} epoch {} incarnation {} lineages {}\n",
            s.clock(),
            s.epoch(),
            s.incarnation(),
            s.lineages()
        );
        for (id, c) in s.contexts() {
            let parents: Vec<String> = c.parents.iter().map(|p| p.0.to_string()).collect();
            let _ = writeln!(
                out,
                "context {} lineage {} at {} via {:?} parents [{}] expiry {} {} bound {}",
                id.0,
                c.root.0,
                c.principal.0,
                c.via,
                parents.join(","),
                c.expiry,
                if s.is_valid(*id) { "valid" } else { "INVALID" },
                authority_text(&c.bound)
            );
        }
        for ((principal, lineage), held) in s.integrity() {
            let name = n_label(s, *held);
            let scope = lineage.map_or("every request".to_string(), |l| format!("lineage {}", l.0));
            let _ = writeln!(out, "integrity {} on {scope}: {name}", principal.0);
        }
        for ((principal, lineage), held) in s.confidentiality() {
            let name = s
                .netlist()
                .netlist()
                .labels
                .confidentiality
                .get(*held)
                .cloned()
                .unwrap_or_else(|| held.to_string());
            let scope = lineage.map_or("every request".to_string(), |l| format!("lineage {}", l.0));
            let _ = writeln!(out, "holds {} on {scope}: {name}", principal.0);
        }
        for ((declassifier, lineage), used) in s.spent() {
            let _ = writeln!(
                out,
                "released {} on lineage {}: {used} times",
                declassifier.0, lineage.0
            );
        }
        for (id, a) in s.approvals() {
            let _ = writeln!(
                out,
                "approval {} gate {} by {} lineage {} for {} expires={} nonce={} {:?} sig={}",
                id.0,
                a.gate.0,
                a.approver.0,
                a.root.0,
                action_text(&a.action),
                a.expiry,
                a.nonce,
                a.used,
                signature_text(&a.signature)
            );
        }
        for e in s.effects() {
            let approvals: Vec<String> = e
                .approvals
                .iter()
                .map(|(g, a)| format!("{}:{}", g.0, a.0))
                .collect();
            let _ = writeln!(
                out,
                "effect {} {:?} context {} by {} {} approvals [{}]",
                e.id.0,
                e.status,
                e.context.0,
                e.principal.0,
                action_text(&e.action),
                approvals.join(",")
            );
        }
        out.trim_end().to_string()
    }

    fn parse(&self, command: &str, rest: &[&str]) -> Result<(&'static str, Event), String> {
        let (plain, options) = split_options(rest);
        let need = |n: usize| -> Result<(), String> {
            if plain.len() < n {
                Err(format!("{command} needs {n} arguments; try help"))
            } else {
                Ok(())
            }
        };
        let extra = |n: usize| -> Result<(), String> {
            if plain.len() > n {
                Err(format!("{command} takes at most {n} arguments; try help"))
            } else {
                Ok(())
            }
        };
        let known = |allowed: &[&str]| -> Result<(), String> {
            match options.keys().find(|k| !allowed.contains(k)) {
                Some(k) => Err(format!("{command} has no option {k}=")),
                None => Ok(()),
            }
        };
        Ok(match command {
            "originate" => {
                need(1)?;
                extra(2)?;
                known(&[])?;
                let lifetime = plain.get(1).map_or(Ok(100), |w| number(w))?;
                (
                    "originate",
                    Event::Originate {
                        origin: plain[0].into(),
                        lifetime,
                    },
                )
            }
            "send" => {
                need(4)?;
                extra(4)?;
                known(&["bound", "expiry"])?;
                let bound = options
                    .get("bound")
                    .map(|text| self.authority(text))
                    .transpose()?;
                let expiry = options.get("expiry").map(|w| number(w)).transpose()?;
                (
                    "send",
                    Event::Continue {
                        from: ContextId(number(plain[0])?),
                        channel: plain[1].into(),
                        verb: plain[2].to_string(),
                        recipient: plain[3].into(),
                        bound,
                        expiry,
                    },
                )
            }
            "narrow" => {
                need(2)?;
                extra(2)?;
                known(&[])?;
                (
                    "narrow",
                    Event::Attenuate {
                        context: ContextId(number(plain[0])?),
                        bound: self.authority(plain[1])?,
                    },
                )
            }
            "join" => {
                need(1)?;
                known(&[])?;
                let parents = plain
                    .iter()
                    .map(|w| number(w).map(ContextId))
                    .collect::<Result<Vec<_>, _>>()?;
                ("join", Event::Join { parents })
            }
            "approve" => {
                need(4)?;
                extra(6)?;
                known(&["signer", "sig", "sigof", "nonce", "expires"])?;
                let mut lifetime = 60;
                let mut rendered_trusted = true;
                for word in &plain[4..] {
                    if *word == "untrusted" {
                        rendered_trusted = false;
                    } else {
                        lifetime = number(word)?;
                    }
                }
                let gate = GateId::from(plain[0]);
                let approver = PrincipalId::from(plain[1]);
                let lineage = LineageId(number(plain[2])?);
                let action = self.action(plain[3])?;
                let expires = match options.get("expires") {
                    Some(word) => number(word)?,
                    None => self.state.clock().saturating_add(lifetime),
                };
                let nonce = match options.get("nonce") {
                    Some(word) => number(word)?,
                    // Never the same twice in a session.
                    None => 1_000_000 + self.accepted + self.refused.values().sum::<u64>(),
                };
                let signature = match (options.get("sig"), options.get("sigof")) {
                    (Some(_), Some(_)) => return Err("give sig= or sigof=, not both".into()),
                    (Some(text), None) => unhex(text)?,
                    (None, Some(word)) => self
                        .state
                        .approvals()
                        .get(&ApprovalId(number(word)?))
                        .ok_or_else(|| format!("no approval {word} is on record"))?
                        .signature
                        .clone(),
                    (None, None) => {
                        let signer = options.get("signer").copied().unwrap_or(plain[1]);
                        let request = self
                            .state
                            .request_name(lineage)
                            .unwrap_or_else(|| default_request_name(&self.state.digest(), lineage));
                        let statement = approval_statement(
                            &self.state.digest(),
                            &gate,
                            &approver,
                            &request,
                            &action,
                            expires,
                            rendered_trusted,
                            nonce,
                        );
                        example_key(signer).sign(&statement)
                    }
                };
                (
                    "approve",
                    Event::Approve {
                        gate,
                        approver,
                        lineage,
                        action,
                        expires,
                        rendered_trusted,
                        nonce,
                        signature,
                    },
                )
            }
            "replay" => {
                need(1)?;
                extra(1)?;
                known(&[])?;
                let a = self
                    .state
                    .approvals()
                    .get(&ApprovalId(number(plain[0])?))
                    .ok_or_else(|| format!("no approval {} is on record", plain[0]))?;
                (
                    "replay",
                    Event::Approve {
                        gate: a.gate.clone(),
                        approver: a.approver.clone(),
                        lineage: a.root,
                        action: a.action.clone(),
                        expires: a.expiry,
                        rendered_trusted: a.rendered_trusted,
                        nonce: a.nonce,
                        signature: a.signature.clone(),
                    },
                )
            }
            "reserve" => {
                need(2)?;
                extra(2)?;
                known(&["approvals"])?;
                let mut approvals = BTreeMap::new();
                for pair in list(options.get("approvals").copied()) {
                    let (gate, id) = pair
                        .split_once(':')
                        .ok_or_else(|| format!("approvals wants gate:number, not {pair}"))?;
                    approvals.insert(GateId::from(gate), ApprovalId(number(id)?));
                }
                (
                    "reserve",
                    Event::Reserve {
                        context: ContextId(number(plain[0])?),
                        action: self.action(plain[1])?,
                        approvals,
                    },
                )
            }
            "release" => {
                need(2)?;
                extra(2)?;
                known(&[])?;
                (
                    "release",
                    Event::Release {
                        effect: EffectId(number(plain[0])?),
                        context: ContextId(number(plain[1])?),
                    },
                )
            }
            "dispatch" | "terminate" | "tick" => {
                need(1)?;
                extra(1)?;
                known(&[])?;
                let n = number(plain[0])?;
                match command {
                    "dispatch" => ("dispatch", Event::Dispatch(EffectId(n))),
                    "terminate" => ("terminate", Event::Terminate(ContextId(n))),
                    _ => ("tick", Event::AdvanceTime(n)),
                }
            }
            "complete" | "reconcile" => {
                need(2)?;
                extra(2)?;
                known(&[])?;
                let effect = EffectId(number(plain[0])?);
                let outcome = match plain[1] {
                    "succeeded" => Outcome::Succeeded,
                    "refused" => Outcome::Refused,
                    "uncertain" => Outcome::Uncertain,
                    other => return Err(format!("no outcome called {other}")),
                };
                if command == "complete" {
                    ("complete", Event::Complete { effect, outcome })
                } else {
                    ("reconcile", Event::Reconcile { effect, outcome })
                }
            }
            "revoke" => {
                extra(1)?;
                known(&[])?;
                match plain.first() {
                    Some(word) => ("revoke", Event::RevokeLineage(LineageId(number(word)?))),
                    None => ("revoke", Event::Revoke),
                }
            }
            "crash" => {
                extra(0)?;
                known(&[])?;
                ("crash", Event::Crash)
            }
            other => return Err(format!("no command called {other}; try help")),
        })
    }

    /// Reads `Resource.operation(param=value,...)`. A value is an integer
    /// where the netlist declares the parameter as one, or, for an
    /// undeclared parameter, where it reads as one.
    fn action(&self, text: &str) -> Result<Action, String> {
        let (target, args) = match text.split_once('(') {
            Some((target, rest)) => (
                target,
                rest.strip_suffix(')')
                    .ok_or_else(|| format!("{text} is missing its closing bracket"))?,
            ),
            None => (text, ""),
        };
        let (resource, operation) = target
            .split_once('.')
            .ok_or_else(|| format!("{target} is not Resource.operation"))?;
        let declared = self
            .state
            .netlist()
            .netlist()
            .resources
            .get(&resource.into())
            .and_then(|r| r.operations.get(&operation.into()));
        let mut out = BTreeMap::new();
        for pair in list(Some(args)) {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| format!("{pair} is not param=value"))?;
            let as_int = match declared.and_then(|op| op.params.get(key)) {
                Some(ParamType::Int) => true,
                Some(_) => false,
                None => value.parse::<i64>().is_ok(),
            };
            let value = if as_int {
                Value::Int(
                    value
                        .parse()
                        .map_err(|_| format!("{key} is an integer, not {value}"))?,
                )
            } else {
                Value::from(value)
            };
            // The same parameter twice would read one way and act another:
            // whoever approves the text might take the first value while
            // the action carries the last.
            if out.insert(key.to_string(), value).is_some() {
                return Err(format!("{key} is given twice in {text}"));
            }
        }
        Ok(Action {
            resource: resource.into(),
            operation: operation.into(),
            args: out,
        })
    }

    fn authority(&self, text: &str) -> Result<Authority, String> {
        match text {
            "none" => return Ok(Authority::none()),
            "all" => {
                let mut out = Authority::none();
                for (rid, r) in &self.state.netlist().netlist().resources {
                    for oid in r.operations.keys() {
                        let p = Privilege::new(rid.clone(), oid.clone(), Constraint::any(), [])
                            .ok_or("an unconstrained privilege was refused")?;
                        out.insert(p).map_err(|_| "duplicate privilege")?;
                    }
                }
                return Ok(out);
            }
            _ => {}
        }
        let mut out = Authority::none();
        for part in text.split('+') {
            out.insert(privilege(part)?)
                .map_err(|_| format!("{part} repeats a resource and operation"))?;
        }
        Ok(out)
    }
}

/// What existed before an event, so the reply can name what it created.
struct Marks {
    contexts: usize,
    approvals: usize,
    effects: usize,
}

impl Marks {
    fn of(state: &State) -> Self {
        Marks {
            contexts: state.contexts().len(),
            approvals: state.approvals().len(),
            effects: state.effects().len(),
        }
    }

    fn news(&self, after: &State) -> String {
        if after.contexts().len() > self.contexts {
            let (id, c) = after.contexts().iter().next_back().expect("a context");
            return format!("context {} lineage {} at {}", id.0, c.root.0, c.principal.0);
        }
        if after.approvals().len() > self.approvals {
            let id = after.approvals().keys().next_back().expect("an approval");
            return format!("approval {}", id.0);
        }
        if after.effects().len() > self.effects {
            let e = after.effects().last().expect("an effect");
            return format!("effect {} {:?}", e.id.0, e.status);
        }
        "done".into()
    }
}

fn split_options<'a>(words: &[&'a str]) -> (Vec<&'a str>, BTreeMap<&'a str, &'a str>) {
    let mut plain = Vec::new();
    let mut options = BTreeMap::new();
    for word in words {
        // An option is name=value where the name is a bare word. An action
        // such as Ledger.read(account=a) also contains '=', after a '('.
        match word.split_once('=') {
            Some((key, value))
                if key.chars().all(|c| c.is_ascii_lowercase()) && !key.is_empty() =>
            {
                options.insert(key, value);
            }
            _ => plain.push(*word),
        }
    }
    (plain, options)
}

fn number(word: &str) -> Result<u64, String> {
    word.parse().map_err(|_| format!("{word} is not a number"))
}

fn list(text: Option<&str>) -> Vec<&str> {
    text.unwrap_or("")
        .split(',')
        .filter(|part| !part.is_empty())
        .collect()
}

/// Reads `Resource.operation[constraint]{gates}`.
fn privilege(text: &str) -> Result<Privilege, String> {
    let (text, gates) = match text.split_once('{') {
        Some((head, rest)) => (
            head,
            rest.strip_suffix('}')
                .ok_or_else(|| format!("{text} is missing its closing brace"))?,
        ),
        None => (text, ""),
    };
    let (target, atoms) = match text.split_once('[') {
        Some((head, rest)) => (
            head,
            rest.strip_suffix(']')
                .ok_or_else(|| format!("{text} is missing its closing bracket"))?,
        ),
        None => (text, ""),
    };
    let (resource, operation) = target
        .split_once('.')
        .ok_or_else(|| format!("{target} is not Resource.operation"))?;
    let mut constraint = Constraint::any();
    for pair in list(Some(atoms)) {
        let (param, spec) = pair
            .split_once('=')
            .ok_or_else(|| format!("{pair} is not param=values"))?;
        let atom = if let Some(prefix) = spec.strip_prefix("prefix:") {
            Atom::prefix(prefix)
        } else if let Some(range) = spec.strip_prefix("range:") {
            let (lo, hi) = range
                .split_once("..")
                .ok_or_else(|| format!("{range} is not lo..hi"))?;
            let read = |w: &str| {
                w.parse::<i64>()
                    .map_err(|_| format!("{w} is not an integer"))
            };
            Atom::range(read(lo)?, read(hi)?)
        } else {
            Atom::one_of(spec.split('|').map(|v| match v.parse::<i64>() {
                Ok(i) => Value::Int(i),
                Err(_) => Value::from(v),
            }))
        };
        constraint = constraint.with(param, atom);
    }
    Privilege::new(
        resource,
        operation,
        constraint,
        list(Some(gates)).into_iter().map(GateId::from),
    )
    .ok_or_else(|| format!("{text} allows nothing"))
}

fn action_text(a: &Action) -> String {
    let args: Vec<String> = a
        .args
        .iter()
        .map(|(k, v)| match v {
            Value::Int(i) => format!("{k}={i}"),
            Value::Str(s) => format!("{k}={s}"),
        })
        .collect();
    format!("{}.{}({})", a.resource.0, a.operation.0, args.join(","))
}

fn authority_text(a: &Authority) -> String {
    if a.is_empty() {
        return "none".into();
    }
    let parts: Vec<String> = a
        .privileges()
        .map(|p| {
            let mut out = format!("{}.{}", p.resource().0, p.operation().0);
            match p.constraint().atoms() {
                None => out.push_str("[nothing]"),
                Some(atoms) => {
                    let atoms: Vec<String> = atoms
                        .map(|(k, atom)| format!("{k}={}", atom_text(atom)))
                        .collect();
                    if !atoms.is_empty() {
                        let _ = write!(out, "[{}]", atoms.join(","));
                    }
                }
            }
            if !p.gates().is_empty() {
                let gates: Vec<&str> = p.gates().iter().map(|g| g.0.as_str()).collect();
                let _ = write!(out, "{{{}}}", gates.join(","));
            }
            out
        })
        .collect();
    parts.join(" + ")
}

/// An atom in the syntax `privilege` reads.
fn atom_text(atom: &Atom) -> String {
    let value = |v: &Value| match v {
        Value::Int(i) => i.to_string(),
        Value::Str(s) => s.clone(),
    };
    match atom {
        Atom::Set(values) => values.iter().map(value).collect::<Vec<_>>().join("|"),
        Atom::Range { lo, hi } => format!("range:{lo}..{hi}"),
        Atom::Prefix(p) => format!("prefix:{p}"),
    }
}

/// The name of an integrity level.
fn n_label(state: &State, level: usize) -> String {
    state
        .netlist()
        .netlist()
        .labels
        .integrity
        .get(level)
        .cloned()
        .unwrap_or_else(|| level.to_string())
}

/// The hybrid verifier, as the model's verifier.
fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    sag_evidence::hybrid::verify(key, message, signature)
}

/// The example signing key of a principal. Its two seeds are the SHA-256
/// of `sag example key: <name>` and of `sag example key: <name> /
/// ML-DSA-65`. The seeds are public. The example netlists declare the
/// public half for `Approver`; a key made here for any other name is a key
/// the netlist does not know.
pub fn example_key(name: &str) -> SigningKey {
    SigningKey::from_seeds(
        &sag_ir::sha256(format!("sag example key: {name}").as_bytes()),
        &sag_ir::sha256(format!("sag example key: {name} / ML-DSA-65").as_bytes()),
    )
}

/// A signature, shortened: its first bytes and its length.
fn signature_text(bytes: &[u8]) -> String {
    let head: String = bytes.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{head}..({} bytes)", bytes.len())
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()
        .ok_or("sig wants hex digits")?;
    if !digits.len().is_multiple_of(2) {
        return Err("sig wants an even number of hex digits".into());
    }
    Ok(digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect())
}
