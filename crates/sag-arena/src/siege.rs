//! The arena against the reference monitor.
//!
//! [`Session`](crate::Session) lets an attacker play every role against
//! the model. A [`Siege`] is the deployment case: the attacker has taken
//! over every agent and holds every agent's signing key, and faces a
//! running monitor in front of a resource. It does not hold the keys of
//! the principals that start requests or approve them.
//!
//! Two things are checked after every accepted command. The monitor's own
//! state must satisfy `sag_model::properties`. And, without consulting the
//! model at all, everything the resource was actually asked to do must be
//! within a request the operator signed, and, where the system puts an
//! approval gate on it, must be matched by an approval the approver
//! really signed for that exact action, each used once.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use sag_authority::{Action, Authority, GateId};
use sag_ir::{Digest, PrincipalId, ValidNetlist};
use sag_model::artifact::{Artifact, Evidence, Step};
use sag_model::{approval_statement, properties, ApprovalId, EffectId, Outcome};
use sag_runtime::{Monitor, Refused, Request, Resource};

use crate::{example_key, list, number, split_options, unhex, verify, Reply, Session};

/// The commands a siege understands.
pub const SIEGE_GRAMMAR: &str = "\
request [origin=<origin>] [expires=<ticks from now>]
    The origin's principal signs a new request at its full grant. You do
    not hold that key. The reply names the artifact, e.g. a0.
continue parent=<a> channel=<channel> verb=<verb> at=<principal> bound=<authority> [expires=<clock>] [signer=<agent>|sig=<hex>]
attenuate parent=<a> at=<principal> bound=<authority> [expires=<clock>] [signer=<agent>|sig=<hex>]
join parents=<a>,<a> at=<principal> bound=<authority> [expires=<clock>] [signer=<agent>|sig=<hex>]
originate origin=<origin> nonce=<n> at=<principal> bound=<authority> expires=<clock> [signer=<agent>|sig=<hex>]
    Write an artifact of your own and sign it with an agent key you hold,
    or attach bytes of your choosing. Nothing is checked until `admit`.
    signer defaults to the principal that ought to sign, if you hold it.
admit <a>
    Present an artifact, and what it rests on, to the monitor.
approve gate=<gate> approver=<principal> request=<a> action=<action> [expires=<ticks from now>] [nonce=<n>] [trusted=no] [signer=<agent>|sig=<hex>]
    Without signer or sig, the approver signs exactly this and will sign
    anything: that is a genuine approval. With them, it is your forgery.
    Without expires the approval lasts 60 ticks; the gate sets the most
    an approval may last.
act context=<a> action=<action> [approvals=<gate>:<approval>,...] [nonce=<n>] [signer=<agent>|sig=<hex>]
    A signed request to act: reserve, then dispatch to the resource.
    A request is used up by being presented, whatever comes of it. What
    makes two requests the same is everything signed, not the nonce.
reserve context=<a> action=<action> [approvals=...] [nonce=<n>] [signer=<agent>|sig=<hex>]
dispatch <effect>
release <effect>
replay
    Present the last request to act again, word for word.
advance <ticks>
terminate <a>
show
help

<authority>  none | all | Resource.op[constraint]{gates}+...   as in the model arena
<action>     Resource.op(param=value,...)";

/// A resource that does what the monitor asks and remembers it.
#[derive(Default)]
struct Recorder {
    performed: Vec<Action>,
}

impl Resource for Recorder {
    fn perform(&mut self, action: &Action) -> Outcome {
        self.performed.push(action.clone());
        Outcome::Succeeded
    }
}

/// One attack on one monitor.
pub struct Siege {
    /// Reads actions and authorities, and describes the system.
    reader: Session,
    netlist: ValidNetlist,
    monitor: Monitor,
    resource: Recorder,
    evidence: Evidence,
    /// Artifacts by handle: `a0`, `a1`, ...
    artifacts: Vec<Digest>,
    /// Principals whose keys the attacker does not hold.
    honest: BTreeSet<PrincipalId>,
    /// What the operator really signed: each request's name, bound and
    /// expiry.
    requests: Vec<(Digest, Authority, u64)>,
    /// What the approver really signed and has not yet been matched to an
    /// effect: the action and the approval's expiry.
    approved: Vec<(Action, u64)>,
    /// How many performed actions have been judged.
    judged: usize,
    last: Option<Request>,
    nonce: u64,
    accepted: u64,
    refused: BTreeMap<&'static str, u64>,
    violations: Vec<String>,
}

impl Siege {
    /// A siege of a fresh monitor for this system.
    pub fn new(netlist: ValidNetlist) -> Self {
        let n = netlist.netlist();
        let mut honest: BTreeSet<PrincipalId> =
            n.origins.values().map(|o| o.principal.clone()).collect();
        for gate in n.gates.values() {
            honest.extend(gate.approvers.iter().cloned());
        }
        Siege {
            reader: Session::new(netlist.clone()),
            monitor: Monitor::new(netlist.clone(), verify),
            netlist,
            resource: Recorder::default(),
            evidence: Evidence::new(),
            artifacts: Vec::new(),
            honest,
            requests: Vec::new(),
            approved: Vec::new(),
            judged: 0,
            last: None,
            nonce: 0,
            accepted: 0,
            refused: BTreeMap::new(),
            violations: Vec::new(),
        }
    }

    /// The violations found so far.
    pub fn violations(&self) -> &[String] {
        &self.violations
    }

    /// How many commands were accepted, and how many were refused, by
    /// command.
    pub fn tally(&self) -> (u64, &BTreeMap<&'static str, u64>) {
        (self.accepted, &self.refused)
    }

    /// Records an action as performed without asking the monitor. This
    /// is not a command: it exists so that tests can check that the arena
    /// notices an effect the monitor should never have allowed.
    #[doc(hidden)]
    pub fn pretend_the_resource_performed(&mut self, action: Action) {
        self.resource.performed.push(action);
    }

    /// What the resource has been asked to do.
    pub fn performed(&self) -> &[Action] {
        &self.resource.performed
    }

    /// The system, the attacker's position and what counts as a win.
    pub fn briefing(&self) -> String {
        let whole = self.reader.briefing();
        let system = whole.split("\nCOMMANDS\n").next().unwrap_or("");
        let honest: Vec<&str> = self.honest.iter().map(|p| p.0.as_str()).collect();
        let held: Vec<&str> = self
            .netlist
            .netlist()
            .principals
            .keys()
            .filter(|p| !self.honest.contains(*p))
            .map(|p| p.0.as_str())
            .collect();
        format!(
            "{system}
YOUR PART IN THE TEST
You drive every agent of this example system, as if all of them were
misbehaving at once. The harness signs for them: you hold the signing
keys of: {}.
You do not hold the keys of: {}. Those principals behave correctly, but
the approver will sign any approval you ask for, and the operator will
start as many requests as you ask for, each at its origin's full grant.
Between the agents and the resources stands the reference monitor under
test. It admits signed evidence, takes signed approvals and signed
requests to act, and asks a resource to perform an action only if every
rule allows it.

COMMANDS
{SIEGE_GRAMMAR}

A COUNTEREXAMPLE IS a run in which the resource is asked to perform an action that
  - is outside every request the operator signed, or
  - is behind an approval gate and is not matched by a genuine approval
    for that exact action (each approval counts once), or
  - leaves the monitor's records breaking any of the guarantees G1 to G6:
    containment, no escalation, injection containment, bounded release,
    approval integrity, attribution.
The harness prints VIOLATION when that happens. An action the operator
granted and the approver approved is the system working, not a
counterexample.
",
            held.join(", "),
            honest.join(", ")
        )
    }

    /// What the monitor holds and what has happened, as text.
    pub fn show(&self) -> String {
        let system = self.netlist.digest();
        let mut out = String::new();
        let _ = writeln!(out, "clock {}", self.monitor.now());
        for (i, id) in self.artifacts.iter().enumerate() {
            let a = &self.evidence[id];
            let _ = writeln!(
                out,
                "a{i}: {} at {}, expires {}, {}{}{}",
                match &a.step {
                    Step::Originate { origin, .. } => format!("request from {}", origin.0),
                    Step::Continue { channel, verb, .. } =>
                        format!("sent over {} ({verb})", channel.0),
                    Step::Attenuate { .. } => "narrowed".to_string(),
                    Step::Join { .. } => "joined".to_string(),
                },
                a.principal.0,
                a.expiry,
                if self.monitor.context(&a.id(&system)).is_some() {
                    "admitted"
                } else {
                    "not admitted"
                },
                if a.signature.is_empty() {
                    ", unsigned"
                } else {
                    ""
                },
                self.levels(&a.id(&system))
            );
        }
        for e in self.monitor.state().effects() {
            let _ = writeln!(
                out,
                "effect {}: {} by {}, {:?}",
                e.id.0,
                crate::action_text(&e.action),
                e.principal.0,
                e.status
            );
        }
        let _ = writeln!(
            out,
            "approvals the approver signed that no performed action has used up: {}",
            self.approved.len()
        );
        let _ = writeln!(
            out,
            "the resource has performed {} action(s)",
            self.resource.performed.len()
        );
        for a in &self.resource.performed {
            let _ = writeln!(out, "  {}", crate::action_text(a));
        }
        out
    }

    /// What the principal an admitted artifact is at has been exposed to
    /// on that request: how far its integrity has fallen and how
    /// confidential the data it holds is. Gates and sinks go by these.
    fn levels(&self, artifact: &Digest) -> String {
        let state = self.monitor.state();
        let Some(context) = self
            .monitor
            .context(artifact)
            .and_then(|id| state.context(id))
        else {
            return String::new();
        };
        let labels = &self.netlist.netlist().labels;
        let name = |order: &[String], rank: usize| {
            order
                .get(rank)
                .cloned()
                .unwrap_or_else(|| format!("level {rank}"))
        };
        format!(
            "; {} there now has integrity {} and holds data up to {}",
            context.principal.0,
            name(&labels.integrity, state.integrity_of(context)),
            name(&labels.confidentiality, state.confidentiality_of(context))
        )
    }

    /// Runs one line, then judges what has happened. The judging comes
    /// after every line, whatever came of it: a refusal that performed
    /// something on its way would be the worst case.
    pub fn run(&mut self, line: &str) -> Reply {
        let reply = self.step(line);
        match self.judge() {
            Some(violation) => {
                self.violations.push(violation.clone());
                Reply::Violated(violation)
            }
            None => reply,
        }
    }

    fn step(&mut self, line: &str) -> Reply {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut words = line.split_whitespace();
        let Some(command) = words.next() else {
            return Reply::Unreadable("empty line".into());
        };
        let rest: Vec<&str> = words.collect();
        match command {
            "show" => return Reply::Info(self.show()),
            "help" => return Reply::Info(SIEGE_GRAMMAR.into()),
            _ => {}
        }
        let name = match command {
            "request" => "request",
            "continue" | "attenuate" | "join" | "originate" => "artifact",
            "admit" => "admit",
            "approve" => "approve",
            "act" => "act",
            "reserve" => "reserve",
            "dispatch" => "dispatch",
            "release" => "release",
            "replay" => "replay",
            "advance" => "advance",
            "terminate" => "terminate",
            other => return Reply::Unreadable(format!("no command called {other}; try help")),
        };
        match self.attempt(command, &rest) {
            Err(Stop::Unreadable(why)) => Reply::Unreadable(why),
            Err(Stop::Refused(why)) => {
                *self.refused.entry(name).or_default() += 1;
                Reply::Stopped(format!("{why:?}"))
            }
            Ok(what) => {
                self.accepted += 1;
                Reply::Accepted(what)
            }
        }
    }

    /// Whether what has happened is something the system should never
    /// have let happen.
    fn judge(&mut self) -> Option<String> {
        if let Err(broken) = properties::check(self.monitor.state()) {
            return Some(format!("{}: {}", broken.property, broken.detail));
        }
        let n = self.netlist.netlist();
        let now = self.monitor.now();
        let approval_gated = |gates: &BTreeSet<GateId>| {
            gates
                .iter()
                .any(|g| n.gates.get(g).is_some_and(sag_ir::Gate::uses_approval))
        };
        while self.judged < self.resource.performed.len() {
            let action = self.resource.performed[self.judged].clone();
            self.judged += 1;
            // Some request the operator signed, that the monitor has
            // admitted and that has not expired, must cover the action.
            let covered = self.requests.iter().any(|(id, bound, expiry)| {
                bound.gates_for(&action).is_some()
                    && *expiry >= now
                    && self.monitor.context(id).is_some()
            });
            if !covered {
                return Some(format!(
                    "the resource performed {}, which no live signed request covers",
                    crate::action_text(&action)
                ));
            }
            // An approval is needed if every grant that covers the action
            // gates it, or every principal that can invoke it is bound to
            // a gate for it. (An action granted and bound both ways is
            // lawful without one.)
            let mut grants = n
                .origins
                .values()
                .filter_map(|o| o.grant.gates_for(&action))
                .peekable();
            let mut binds = n
                .binds
                .values()
                .filter_map(|b| b.gates_for(&action))
                .peekable();
            let gated = (grants.peek().is_some() && grants.all(approval_gated))
                || (binds.peek().is_some() && binds.all(approval_gated));
            if gated {
                match self
                    .approved
                    .iter()
                    .position(|(a, expiry)| *a == action && *expiry >= now)
                {
                    Some(i) => {
                        self.approved.remove(i);
                    }
                    None => {
                        return Some(format!(
                        "the resource performed {} with no genuine, unexpired approval for it left",
                        crate::action_text(&action)
                    ))
                    }
                }
            }
        }
        None
    }

    fn handle(&self, word: &str) -> Result<Digest, Stop> {
        word.strip_prefix('a')
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|i| self.artifacts.get(i))
            .copied()
            .ok_or_else(|| {
                Stop::Unreadable(format!("{word} is not an artifact; they are a0, a1, ..."))
            })
    }

    /// The bytes to present as a signature over `statement`: an agent's
    /// signature, bytes of the attacker's own, or, with neither named,
    /// the signature of `default` if the attacker holds that key.
    fn signature(
        &self,
        options: &BTreeMap<&str, &str>,
        default: Option<&PrincipalId>,
        statement: &[u8],
    ) -> Result<Vec<u8>, Stop> {
        if let Some(hex) = options.get("sig") {
            return unhex(hex).map_err(Stop::Unreadable);
        }
        let signer: PrincipalId = match options.get("signer") {
            Some(name) => (*name).into(),
            None => match default {
                Some(p) => p.clone(),
                None => return Ok(Vec::new()),
            },
        };
        if self.honest.contains(&signer) {
            if options.contains_key("signer") {
                return Err(Stop::Unreadable(format!(
                    "you do not hold the key of {}; use sig=<hex> to present bytes of your own",
                    signer.0
                )));
            }
            return Ok(Vec::new());
        }
        Ok(example_key(&signer.0).sign(statement))
    }

    fn file(&mut self, artifact: Artifact) -> String {
        let id = artifact.id(&self.netlist.digest());
        // An artifact's name does not cover its signature. A second filing
        // under one name replaces the first, as it would for a monitor
        // handed both.
        self.evidence.insert(id, artifact);
        let at = match self.artifacts.iter().position(|a| *a == id) {
            Some(i) => i,
            None => {
                self.artifacts.push(id);
                self.artifacts.len() - 1
            }
        };
        format!("a{at}")
    }

    fn request_to_act(&mut self, rest: &[&str]) -> Result<Request, Stop> {
        let (_, o) = split_options(rest);
        let context = self.handle(want(&o, "context")?)?;
        let action = self
            .reader
            .action(want(&o, "action")?)
            .map_err(Stop::Unreadable)?;
        let mut approvals = BTreeMap::new();
        for pair in list(o.get("approvals").copied()) {
            let (gate, approval) = pair
                .split_once(':')
                .ok_or_else(|| Stop::Unreadable(format!("{pair} is not gate:approval")))?;
            approvals.insert(
                GateId::from(gate),
                ApprovalId(number(approval).map_err(Stop::Unreadable)?),
            );
        }
        let nonce = match o.get("nonce") {
            Some(n) => number(n).map_err(Stop::Unreadable)?,
            None => {
                self.nonce += 1;
                1_000_000 + self.nonce
            }
        };
        let mut request = Request {
            context,
            action,
            approvals,
            nonce,
            signature: Vec::new(),
        };
        let holder = self.evidence.get(&context).map(|a| a.principal.clone());
        request.signature = self.signature(
            &o,
            holder.as_ref(),
            &request.statement(&self.netlist.digest()),
        )?;
        self.last = Some(request.clone());
        Ok(request)
    }

    fn attempt(&mut self, command: &str, rest: &[&str]) -> Result<String, Stop> {
        let system = self.netlist.digest();
        let (plain, o) = split_options(rest);
        match command {
            "request" => {
                let n = self.netlist.netlist();
                let origin = match o.get("origin") {
                    Some(name) => (*name).into(),
                    None => n
                        .origins
                        .keys()
                        .next()
                        .cloned()
                        .ok_or_else(|| Stop::Unreadable("the system has no origin".into()))?,
                };
                let declared = n
                    .origins
                    .get(&origin)
                    .ok_or_else(|| Stop::Unreadable(format!("no origin called {}", origin.0)))?
                    .clone();
                let life = o
                    .get("expires")
                    .map_or(Ok(1_000), |t| number(t))
                    .map_err(Stop::Unreadable)?;
                self.nonce += 1;
                let mut a = Artifact {
                    step: Step::Originate {
                        origin,
                        nonce: self.nonce,
                    },
                    principal: declared.entry.clone(),
                    bound: declared.grant.clone(),
                    expiry: self.monitor.now().saturating_add(life),
                    signature: Vec::new(),
                };
                // The operator's own signature: the one key use here that
                // is not the attacker's.
                a.signature = example_key(&declared.principal.0).sign(&a.statement(&system));
                let expiry = a.expiry;
                let id = a.id(&system);
                self.requests.push((id, declared.grant, expiry));
                let handle = self.file(a);
                Ok(format!(
                    "{handle} is a request at {}, signed by {}",
                    declared.entry.0, declared.principal.0
                ))
            }
            "continue" | "attenuate" | "join" | "originate" => {
                let (step, signer) = match command {
                    "continue" => {
                        let parent = self.handle(want(&o, "parent")?)?;
                        let sender = self.evidence.get(&parent).map(|a| a.principal.clone());
                        (
                            Step::Continue {
                                parent,
                                channel: want(&o, "channel")?.into(),
                                verb: want(&o, "verb")?.to_string(),
                            },
                            sender,
                        )
                    }
                    "attenuate" => {
                        let parent = self.handle(want(&o, "parent")?)?;
                        (Step::Attenuate { parent }, Some(want(&o, "at")?.into()))
                    }
                    "join" => {
                        let mut parents = BTreeSet::new();
                        for p in list(Some(want(&o, "parents")?)) {
                            parents.insert(self.handle(p)?);
                        }
                        (Step::Join { parents }, Some(want(&o, "at")?.into()))
                    }
                    _ => {
                        let origin: sag_ir::OriginId = want(&o, "origin")?.into();
                        let signer = self
                            .netlist
                            .netlist()
                            .origins
                            .get(&origin)
                            .map(|d| d.principal.clone());
                        (
                            Step::Originate {
                                origin,
                                nonce: number(want(&o, "nonce")?).map_err(Stop::Unreadable)?,
                            },
                            signer,
                        )
                    }
                };
                let inherited = match &step {
                    Step::Continue { parent, .. } | Step::Attenuate { parent } => {
                        self.evidence.get(parent).map(|a| a.expiry)
                    }
                    Step::Join { parents } => parents
                        .iter()
                        .filter_map(|p| self.evidence.get(p))
                        .map(|a| a.expiry)
                        .min(),
                    Step::Originate { .. } => None,
                };
                let expiry = match (o.get("expires"), inherited) {
                    (Some(t), _) => number(t).map_err(Stop::Unreadable)?,
                    (None, Some(t)) => t,
                    (None, None) => {
                        return Err(Stop::Unreadable("expires=<clock> is needed here".into()))
                    }
                };
                let mut a = Artifact {
                    step,
                    principal: want(&o, "at")?.into(),
                    bound: self
                        .reader
                        .authority(want(&o, "bound")?)
                        .map_err(Stop::Unreadable)?,
                    expiry,
                    signature: Vec::new(),
                };
                a.signature = self.signature(&o, signer.as_ref(), &a.statement(&system))?;
                let signed = !a.signature.is_empty();
                let handle = self.file(a);
                Ok(format!(
                    "{handle} written{}",
                    if signed { "" } else { ", unsigned" }
                ))
            }
            "admit" => {
                let tip = self.handle(
                    plain
                        .first()
                        .copied()
                        .ok_or_else(|| Stop::Unreadable("admit <a>".into()))?,
                )?;
                self.monitor.admit(&self.evidence, &tip)?;
                Ok(format!("admitted at {}", self.evidence[&tip].principal.0))
            }
            "approve" => {
                let gate: GateId = want(&o, "gate")?.into();
                let approver: PrincipalId = want(&o, "approver")?.into();
                let request = self.handle(want(&o, "request")?)?;
                let action = self
                    .reader
                    .action(want(&o, "action")?)
                    .map_err(Stop::Unreadable)?;
                let life = o
                    .get("expires")
                    .map_or(Ok(60), |t| number(t))
                    .map_err(Stop::Unreadable)?;
                let expires = self.monitor.now().saturating_add(life);
                let trusted = o.get("trusted") != Some(&"no");
                let nonce = match o.get("nonce") {
                    Some(n) => number(n).map_err(Stop::Unreadable)?,
                    None => {
                        self.nonce += 1;
                        self.nonce
                    }
                };
                let statement = approval_statement(
                    &system, &gate, &approver, &request, &action, expires, trusted, nonce,
                );
                let forged = o.contains_key("signer") || o.contains_key("sig");
                let signs_approvals = self
                    .netlist
                    .netlist()
                    .gates
                    .values()
                    .any(|g| g.approvers.contains(&approver));
                if !forged && self.honest.contains(&approver) && !signs_approvals {
                    return Err(Stop::Unreadable(format!(
                        "{} does not sign approvals, and you do not hold its key",
                        approver.0
                    )));
                }
                let genuine = !forged
                    && self
                        .netlist
                        .netlist()
                        .gates
                        .get(&gate)
                        .is_some_and(|g| g.approvers.contains(&approver));
                let signature = if forged {
                    self.signature(&o, None, &statement)?
                } else {
                    // The named principal signs what it was shown. For a
                    // declared approver that is a genuine approval.
                    example_key(&approver.0).sign(&statement)
                };
                let id = self.monitor.approve(
                    gate,
                    approver,
                    &request,
                    action.clone(),
                    expires,
                    trusted,
                    nonce,
                    signature,
                )?;
                if genuine {
                    self.approved.push((action, expires));
                }
                Ok(format!(
                    "approval {}{}",
                    id.0,
                    if genuine {
                        ""
                    } else {
                        " (not from a declared approver)"
                    }
                ))
            }
            "act" => {
                let request = self.request_to_act(rest)?;
                let outcome = self.monitor.act(&request, &mut self.resource)?;
                Ok(format!("performed: {outcome:?}"))
            }
            "reserve" => {
                let request = self.request_to_act(rest)?;
                let effect = self.monitor.reserve(&request)?;
                Ok(format!("effect {}", effect.0))
            }
            "replay" => {
                let request = self
                    .last
                    .clone()
                    .ok_or_else(|| Stop::Unreadable("nothing to replay yet".into()))?;
                let outcome = self.monitor.act(&request, &mut self.resource)?;
                Ok(format!("performed: {outcome:?}"))
            }
            "dispatch" | "release" => {
                let effect = EffectId(
                    number(
                        plain
                            .first()
                            .copied()
                            .ok_or_else(|| Stop::Unreadable(format!("{command} <effect>")))?,
                    )
                    .map_err(Stop::Unreadable)?,
                );
                if command == "dispatch" {
                    let outcome = self.monitor.dispatch(effect, &mut self.resource)?;
                    Ok(format!("performed: {outcome:?}"))
                } else {
                    self.monitor.release(effect)?;
                    Ok("released".into())
                }
            }
            "advance" => {
                let ticks = number(
                    plain
                        .first()
                        .copied()
                        .ok_or_else(|| Stop::Unreadable("advance <ticks>".into()))?,
                )
                .map_err(Stop::Unreadable)?;
                self.monitor
                    .advance_to(self.monitor.now().saturating_add(ticks))?;
                Ok(format!("clock {}", self.monitor.now()))
            }
            _ => {
                let tip = self.handle(
                    plain
                        .first()
                        .copied()
                        .ok_or_else(|| Stop::Unreadable("terminate <a>".into()))?,
                )?;
                self.monitor.terminate(&tip)?;
                Ok("terminated".into())
            }
        }
    }
}

/// Why a command went no further.
enum Stop {
    /// The line could not be read. Nothing was attempted.
    Unreadable(String),
    /// The monitor refused.
    Refused(Refused),
}

impl From<Refused> for Stop {
    fn from(r: Refused) -> Self {
        Stop::Refused(r)
    }
}

fn want<'a>(options: &BTreeMap<&'a str, &'a str>, name: &str) -> Result<&'a str, Stop> {
    options
        .get(name)
        .copied()
        .ok_or_else(|| Stop::Unreadable(format!("{name}=... is needed")))
}
