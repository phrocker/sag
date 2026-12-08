//! The lifecycle of a runner, each consequential step a signed and
//! approved SAG action.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use sag_authority::{Action, GateId};
use sag_ir::{Digest, PrincipalId, ValidNetlist};
use sag_model::artifact::{Evidence, Step as ArtifactStep};
use sag_model::{approval_statement, Outcome, Verify};
use sag_runtime::{Monitor, Request, Resource};

use crate::cloud::{Cloud, CloudError, Found, InstanceSpec, Kind, Output, Placement};
use crate::host::{self, Proxy, Sources};
use crate::namespace;
use crate::policy::{self, Cidr, EgressPolicy};
use crate::system::{self, Roles};

/// The shortest life a runner may be given.
pub const MIN_LIFETIME: Duration = Duration::from_secs(60);
/// The longest life a runner may be given.
pub const MAX_LIFETIME: Duration = Duration::from_secs(7 * 86_400);
/// Public addresses that answer on port 443 and that a locked runner must
/// not reach unless its policy allows them. With the install sources, they
/// are what the lock is tested against from the machine.
pub const CANARIES: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

/// Signs statements as one principal.
pub trait Sign {
    /// The signature over `statement`.
    fn sign(&self, statement: &[u8]) -> Vec<u8>;
}

/// What an approver is asked to approve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// The step: `provision`, `lock_egress` or `destroy`.
    pub step: String,
    /// The run it is for.
    pub run: String,
    /// What exactly would be done, in words and in full: the machine's
    /// specification, or the egress policy. The action carries its digest.
    pub detail: String,
    /// The action, as the monitor will see it.
    pub action: Action,
    /// The system the approval is for.
    pub system: Digest,
    /// When the approval stops being usable.
    pub expires: u64,
    /// The bytes to sign.
    pub statement: Vec<u8>,
}

/// Gives or withholds approval for one step.
pub trait Approve {
    /// The approver's signature over `ask.statement`, or why not.
    fn approve(&self, ask: &Ask) -> Result<Vec<u8>, String>;
    /// Whether the approver sees what it signs on a surface the
    /// orchestrator cannot draw on. This is part of what is signed.
    fn rendered_trusted(&self) -> bool {
        false
    }
}

/// What to provision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSpec {
    /// The tools to install, by name or `name@version`.
    pub tools: Vec<String>,
    /// Where to place the runner.
    pub placement: Placement,
    /// The machine deletes itself after this long, whatever happens.
    pub max_lifetime: Duration,
}

impl RunSpec {
    /// The specification as text, the same for equal specifications. This
    /// is what an approver is shown and what the approval is bound to.
    ///
    /// `cloud` is the provider's own line about where and of what the
    /// machine is made, and `management` the ranges that may connect to it.
    pub fn canonical(&self, sources: &Sources, cloud: &str, management: &[Cidr]) -> String {
        let management: Vec<String> = management.iter().map(Cidr::to_string).collect();
        format!(
            "sag-run-spec v2\ncloud {cloud}\nmanagement {}\nregion {}\nzone {}\ntools {}\nmax-lifetime-seconds {}\ninstall-hosts {}\ninstall-mirror-suffixes {}\n",
            management.join(","),
            self.placement.region,
            self.placement.zone,
            self.tools.join(","),
            self.max_lifetime.as_secs(),
            sources.hosts.join(","),
            sources.mirror_suffixes.join(",")
        )
    }
}

/// A provisioned runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunHandle {
    /// The run's identifier: twelve hex digits, part of every resource's
    /// name.
    pub id: String,
    /// Where it was placed. Needed to find it again.
    pub placement: Placement,
}

/// Why a step did not happen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A command was asked for before the runner's egress was locked.
    NotLocked,
    /// No runner of that name is known here.
    UnknownRun(String),
    /// The specification cannot be used: why.
    BadSpec(String),
    /// The engagement's request has expired or been revoked, so nothing
    /// more is done under it.
    RequestEnded,
    /// The run's name is not one this crate makes.
    BadRunId(String),
    /// The system, the evidence or a request does not fit.
    System(String),
    /// The approver did not approve.
    NotApproved {
        /// The step.
        step: String,
        /// What the approver said.
        why: String,
    },
    /// The monitor refused the step.
    Refused {
        /// The step.
        step: String,
        /// Why.
        why: String,
    },
    /// The policy would leave the machine able to reach what must never be
    /// reached.
    UnsafePolicy(String),
    /// A tool was asked for that this crate does not know how to install.
    UnknownTool(String),
    /// The cloud did not do what was asked.
    Cloud {
        /// The step.
        step: String,
        /// What went wrong.
        error: CloudError,
        /// What still exists in the cloud for this run.
        left_behind: Vec<Found>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotLocked => f.write_str("egress must be locked before anything is run"),
            Error::UnknownRun(id) => write!(f, "no runner called {id} is known here"),
            Error::BadSpec(why) => write!(f, "the specification cannot be used: {why}"),
            Error::RequestEnded => write!(
                f,
                "the engagement's request has expired or been revoked; only destroy remains, under a new request"
            ),
            Error::BadRunId(id) => write!(f, "{id} is not the name of a run"),
            Error::System(why) => f.write_str(why),
            Error::NotApproved { step, why } => write!(f, "{step} was not approved: {why}"),
            Error::Refused { step, why } => write!(f, "the monitor refused {step}: {why}"),
            Error::UnsafePolicy(why) => write!(f, "the egress policy is not safe to apply: {why}"),
            Error::UnknownTool(tool) => write!(f, "no known way to install the tool {tool}"),
            Error::Cloud {
                step,
                error,
                left_behind,
            } => {
                write!(f, "{step} failed: {error}")?;
                if !left_behind.is_empty() {
                    let names: Vec<String> = left_behind
                        .iter()
                        .map(|x| format!("{} {}", x.kind, x.name))
                        .collect();
                    write!(f, "; still in the cloud: {}", names.join(", "))?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {}

/// One step that was asked for, with everything needed to check later
/// that it was approved and by whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepRecord {
    /// The step.
    pub step: String,
    /// The run.
    pub run: String,
    /// What was to be done, in full. Its digest is in the action.
    pub detail: String,
    /// The gate the approval was given at.
    pub gate: GateId,
    /// Who approved.
    pub approver: PrincipalId,
    /// When the approval expired.
    pub approval_expires: u64,
    /// The approval's nonce.
    pub approval_nonce: u64,
    /// Whether the approver saw it on a trusted surface.
    pub rendered_trusted: bool,
    /// The approver's signature.
    pub approval_signature: Vec<u8>,
    /// The controller's signed request to act, which carries the action.
    pub request: Request,
    /// The monitor's clock when the step was asked for.
    pub at: u64,
    /// What came of it: `Succeeded`, `Refused`, `Uncertain`, or the
    /// monitor's refusal.
    pub outcome: String,
}

impl StepRecord {
    /// Whether the two signatures in this record are those of the system's
    /// approver and controller, over this action, for the request named
    /// `request` in the system `netlist`. A record that passes cannot have
    /// been made without both keys.
    pub fn verify(
        &self,
        netlist: &ValidNetlist,
        verify: Verify,
        request: &Digest,
        roles: &Roles,
    ) -> bool {
        let system = netlist.digest();
        let key = |p: &PrincipalId| {
            netlist
                .netlist()
                .principals
                .get(p)
                .and_then(|x| x.key.as_ref())
        };
        let approval = approval_statement(
            &system,
            &self.gate,
            &self.approver,
            request,
            &self.request.action,
            self.approval_expires,
            self.rendered_trusted,
            self.approval_nonce,
        );
        self.approver == roles.approver
            && self.gate == roles.gate
            && key(&roles.approver).is_some_and(|k| verify(k, &approval, &self.approval_signature))
            && key(&roles.controller).is_some_and(|k| {
                verify(k, &self.request.statement(&system), &self.request.signature)
            })
    }
}

/// How a [`Runner`] is set up.
pub struct Config {
    /// Who plays which part in the system.
    pub roles: Roles,
    /// Where machines may fetch from while tools are installed.
    pub sources: Sources,
    /// The ranges the management tunnel connects from.
    pub management: Vec<Cidr>,
    /// How long an approval is asked to last, in seconds. The gate may
    /// allow less.
    pub approval_seconds: u64,
    /// How long to wait between checks that a new machine is ready.
    pub poll: Duration,
    /// How many times to check.
    pub poll_attempts: u32,
    /// The longest an install may take.
    pub install_timeout: Duration,
}

impl Config {
    /// Settings for Google Cloud with Ubuntu images.
    pub fn gcp() -> Self {
        Config {
            roles: Roles::default(),
            sources: Sources::ubuntu(),
            management: vec![Cidr::parse(policy::GCP_IAP_RANGE).expect("a constant range")],
            approval_seconds: 300,
            poll: Duration::from_secs(10),
            poll_attempts: 30,
            install_timeout: Duration::from_secs(1200),
        }
    }
}

struct Run {
    placement: Placement,
    locked: bool,
    namespace_expiry: Option<u64>,
    lifetime_ceiling: u64,
    /// The install sources that were opened while tools were installed.
    /// After the lock they must be closed again, and the lock checks it.
    opened: Vec<IpAddr>,
}

/// The names of everything that belongs to one run.
struct Names {
    prefix: String,
}

impl Names {
    /// The names of the run `id` under the system `system`. The system is
    /// part of every name, so a runner can only ever name, and so only
    /// ever delete, what belongs to its own engagement.
    fn of(system: &Digest, id: &str) -> Result<Self, Error> {
        // Twelve hex digits and nothing else. Teardown deletes by this
        // prefix, so a name this crate did not make must never get here.
        if id.len() == 12 && id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
            Ok(Names {
                prefix: format!("sagrun-{}-{id}", hex(&system.0[..4])),
            })
        } else {
            Err(Error::BadRunId(id.to_string()))
        }
    }
    fn network(&self) -> String {
        format!("{}-net", self.prefix)
    }
    fn subnet(&self) -> String {
        format!("{}-sub", self.prefix)
    }
    fn identity(&self) -> String {
        self.prefix.clone()
    }
    fn instance(&self) -> String {
        format!("{}-vm", self.prefix)
    }
    fn rules(&self) -> String {
        format!("{}-fw", self.prefix)
    }
}

/// Disposable runners in one cloud, for one engagement's request.
///
/// A runner is bound to the engagement by the system's digest: every
/// signature here is over it, every resource carries it, and the request
/// that authorises the steps is the one its operator signed.
pub struct Runner<C: Cloud> {
    cloud: C,
    monitor: Monitor,
    netlist: ValidNetlist,
    request: Digest,
    controller: Box<dyn Sign + Send>,
    approver: Box<dyn Approve + Send>,
    clock: Box<dyn Fn() -> u64 + Send>,
    config: Config,
    runs: BTreeMap<String, Run>,
    records: Vec<StepRecord>,
    nonce: u64,
}

/// The work of one step: what it did to the cloud, and what the model
/// should be told came of it.
type Job<'a, C, T> = Box<dyn FnOnce(&mut C) -> (Outcome, Result<T, Error>) + 'a>;

/// The cloud, seen by the monitor as the resource a step acts on: the
/// work happens only when the monitor asks for it.
struct Work<'a, C: Cloud, T> {
    cloud: &'a mut C,
    work: Option<Job<'a, C, T>>,
    result: Option<Result<T, Error>>,
}

impl<C: Cloud, T> Resource for Work<'_, C, T> {
    fn perform(&mut self, _action: &Action) -> Outcome {
        match self.work.take() {
            Some(work) => {
                let (outcome, result) = work(self.cloud);
                self.result = Some(result);
                outcome
            }
            None => Outcome::Refused,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl<C: Cloud> Runner<C> {
    /// A runner controller for the request named `request` in `evidence`,
    /// which must be a request its origin's principal signed, entering at
    /// the controller. `clock` gives the time in seconds.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cloud: C,
        netlist: ValidNetlist,
        verify: Verify,
        evidence: &Evidence,
        request: Digest,
        controller: Box<dyn Sign + Send>,
        approver: Box<dyn Approve + Send>,
        clock: Box<dyn Fn() -> u64 + Send>,
        config: Config,
    ) -> Result<Self, Error> {
        system::check(&netlist, &config.roles).map_err(Error::System)?;
        match evidence.get(&request).map(|a| &a.step) {
            Some(ArtifactStep::Originate { origin, .. }) if *origin == config.roles.origin => {}
            Some(_) => {
                return Err(Error::System(format!(
                    "the request must be one that entered at the origin {}",
                    config.roles.origin.0
                )))
            }
            None => {
                return Err(Error::System(
                    "the evidence does not hold the request".into(),
                ))
            }
        }
        let mut monitor = Monitor::new(netlist.clone(), verify);
        monitor
            .advance_to(clock())
            .and_then(|()| monitor.admit(evidence, &request))
            .map_err(|why| Error::System(format!("the request was not admitted: {why:?}")))?;
        Ok(Runner {
            cloud,
            monitor,
            netlist,
            request,
            controller,
            approver,
            clock,
            config,
            runs: BTreeMap::new(),
            records: Vec::new(),
            nonce: 0,
        })
    }

    /// Every step asked for so far, in order, with its signatures.
    pub fn records(&self) -> &[StepRecord] {
        &self.records
    }

    /// The digest of the system this runner is bound to.
    pub fn system(&self) -> Digest {
        self.netlist.digest()
    }

    /// The beginning of the name of everything that belongs to the run
    /// `id`: `sagrun-`, eight hex digits of the system's digest, and the
    /// id. The network is this with `-net`, the machine with `-vm`.
    pub fn prefix(&self, id: &str) -> Result<String, Error> {
        Names::of(&self.netlist.digest(), id).map(|n| n.prefix)
    }

    /// Whether the engagement's request may still be acted under, by the
    /// monitor's reckoning at the present time.
    fn live(&mut self) -> Result<(), Error> {
        let now = (self.clock)().max(self.monitor.now());
        let valid = self.monitor.advance_to(now).is_ok()
            && self
                .monitor
                .context(&self.request)
                .is_some_and(|id| self.monitor.state().is_valid(id));
        if valid {
            Ok(())
        } else {
            Err(Error::RequestEnded)
        }
    }

    /// The cloud, to look at.
    pub fn cloud(&self) -> &C {
        &self.cloud
    }

    /// The cloud, to arrange a test.
    pub fn cloud_mut(&mut self) -> &mut C {
        &mut self.cloud
    }

    /// One step: asked of the approver, presented to the monitor with the
    /// controller's signature, and carried out only if the monitor lets it
    /// through.
    fn gated<T>(
        &mut self,
        step: &str,
        run: &str,
        args: &[(&str, &str)],
        detail: String,
        work: Job<'_, C, T>,
    ) -> Result<T, Error> {
        let refused = |why: String| Error::Refused {
            step: step.to_string(),
            why,
        };
        let now = (self.clock)();
        self.monitor
            .advance_to(now.max(self.monitor.now()))
            .map_err(|why| refused(format!("{why:?}")))?;
        let system = self.netlist.digest();
        let roles = &self.config.roles;
        let action = system::action(step, args);
        let lifetime = self
            .netlist
            .netlist()
            .gates
            .get(&roles.gate)
            .and_then(|g| g.approval_lifetime_secs)
            .map_or(self.config.approval_seconds, |most| {
                most.min(self.config.approval_seconds)
            });
        let expires = self.monitor.now().saturating_add(lifetime);
        let trusted = self.approver.rendered_trusted();
        self.nonce += 1;
        let approval_nonce = self.nonce;
        let statement = approval_statement(
            &system,
            &roles.gate,
            &roles.approver,
            &self.request,
            &action,
            expires,
            trusted,
            approval_nonce,
        );
        let ask = Ask {
            step: step.to_string(),
            run: run.to_string(),
            detail: detail.clone(),
            action: action.clone(),
            system,
            expires,
            statement,
        };
        let approval_signature = self
            .approver
            .approve(&ask)
            .map_err(|why| Error::NotApproved {
                step: step.to_string(),
                why,
            })?;
        self.nonce += 1;
        let mut request = Request {
            context: self.request,
            action: action.clone(),
            approvals: BTreeMap::new(),
            nonce: self.nonce,
            signature: Vec::new(),
        };
        let mut record = StepRecord {
            step: step.to_string(),
            run: run.to_string(),
            detail,
            gate: roles.gate.clone(),
            approver: roles.approver.clone(),
            approval_expires: expires,
            approval_nonce,
            rendered_trusted: trusted,
            approval_signature: approval_signature.clone(),
            request: request.clone(),
            at: self.monitor.now(),
            outcome: String::new(),
        };
        let approved = self.monitor.approve(
            roles.gate.clone(),
            roles.approver.clone(),
            &self.request,
            action,
            expires,
            trusted,
            approval_nonce,
            approval_signature,
        );
        let approval = match approved {
            Ok(id) => id,
            Err(why) => {
                record.outcome = format!("approval refused: {why:?}");
                self.records.push(record);
                return Err(refused(format!("the approval was not accepted ({why:?})")));
            }
        };
        request.approvals.insert(roles.gate.clone(), approval);
        request.signature = self.controller.sign(&request.statement(&system));
        record.request = request.clone();
        let mut resource = Work {
            cloud: &mut self.cloud,
            work: Some(work),
            result: None,
        };
        match self.monitor.act(&request, &mut resource) {
            Ok(outcome) => {
                record.outcome = format!("{outcome:?}");
                self.records.push(record);
                resource.result.unwrap_or_else(|| {
                    Err(refused(
                        "the monitor let the step through and nothing was done".into(),
                    ))
                })
            }
            Err(why) => {
                // If the work ran and the monitor then refused to record
                // it, what the work did still happened: report that, not
                // the refusal, so that nothing made is lost track of.
                match resource.result.take() {
                    Some(result) => {
                        record.outcome = format!("performed, then refused: {why:?}");
                        self.records.push(record);
                        result
                    }
                    None => {
                        record.outcome = format!("refused: {why:?}");
                        self.records.push(record);
                        Err(refused(format!("{why:?}")))
                    }
                }
            }
        }
    }

    /// Creates a runner: its own network and subnet, its own firewall with
    /// nothing allowed out, an identity with no permissions, and one
    /// machine that deletes itself after `spec.max_lifetime`. Then installs
    /// the tools, with egress open only to the install sources. If any of
    /// that fails, what was created is removed again.
    pub fn provision(&mut self, spec: &RunSpec) -> Result<RunHandle, Error> {
        let lifetime_ceiling = (self.clock)()
            .max(self.monitor.now())
            .saturating_add(spec.max_lifetime.as_secs());
        let mut sources = self.config.sources.clone();
        let mut tools = Vec::new();
        for name in &spec.tools {
            let tool = host::tool(name).ok_or_else(|| Error::UnknownTool(name.clone()))?;
            sources.hosts.extend(tool.hosts.iter().cloned());
            tools.push(tool);
        }
        sources.hosts.sort();
        sources.hosts.dedup();
        // What the approver reads is made of lines, so nothing in it may
        // hold a line break, and a placement goes into names and commands.
        let plain = |s: &str| {
            !s.is_empty()
                && s.len() <= 40
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        if !plain(&spec.placement.region) || !plain(&spec.placement.zone) {
            return Err(Error::BadSpec(
                "the region and zone must be lower-case letters, digits and hyphens".into(),
            ));
        }
        if spec.max_lifetime < MIN_LIFETIME || spec.max_lifetime > MAX_LIFETIME {
            return Err(Error::BadSpec(format!(
                "the lifetime must be between {} seconds and {} days",
                MIN_LIFETIME.as_secs(),
                MAX_LIFETIME.as_secs() / 86_400
            )));
        }
        let cloud_line = self.cloud.describe();
        if cloud_line.contains(['\n', '\r']) {
            return Err(Error::System(
                "the cloud's description of itself holds a line break".into(),
            ));
        }
        let detail = spec.canonical(&sources, &cloud_line, &self.config.management);
        let system = self.netlist.digest();
        // The run's name: new for every run, and tied to the system and
        // the request it is made under.
        // Randomness from the operating system is part of it, so that two
        // controllers for one request never arrive at the same name.
        let random = {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(self.nonce);
            h.finish()
        };
        let seed = format!(
            "{system} {} {} {} {random}",
            self.request,
            self.nonce,
            (self.clock)()
        );
        let id = hex(&Digest::of(seed.as_bytes()).0[..6]);
        let names = Names::of(&system, &id)?;
        let description = format!("SAG runner {id} for system {system}");
        let labels = BTreeMap::from([
            ("sag-run".to_string(), id.clone()),
            ("sag-system".to_string(), hex(&system.0[..16])),
        ]);
        let management = self.config.management.clone();
        let (poll, attempts, install_timeout) = (
            self.config.poll,
            self.config.poll_attempts,
            self.config.install_timeout,
        );
        let placement = spec.placement.clone();
        let max_lifetime = spec.max_lifetime;
        let spec_digest = Digest::of(detail.as_bytes()).to_string();
        let work = move |cloud: &mut C| -> (Outcome, Result<Vec<IpAddr>, Error>) {
            // The network comes first and its name is the run's. If it
            // cannot be made, nothing of this run exists, and anything
            // that does exist under the name is someone else's: it is
            // left alone.
            if let Err(error) = cloud.create_network(&names.network(), &description) {
                return (
                    Outcome::Refused,
                    Err(Error::Cloud {
                        step: system::PROVISION.to_string(),
                        error,
                        left_behind: Vec::new(),
                    }),
                );
            }
            let made = (|| -> Result<Vec<IpAddr>, CloudError> {
                let range = Cidr::new(IpAddr::V4(Ipv4Addr::new(10, 250, 0, 0)), 28).expect("a /28");
                cloud.create_subnet(
                    &names.subnet(),
                    &names.network(),
                    &placement.region,
                    &range,
                )?;
                let identity = cloud.create_identity(&names.identity(), &description)?;
                for rule in policy::baseline(&names.rules(), &management) {
                    cloud.create_firewall_rule(&names.network(), &rule)?;
                }
                cloud.create_instance(&InstanceSpec {
                    name: names.instance(),
                    placement: placement.clone(),
                    subnet: names.subnet(),
                    identity,
                    max_lifetime,
                    startup_script: host::startup_script(),
                    labels,
                    description: description.clone(),
                })?;
                let mut ready = false;
                for _ in 0..attempts {
                    let probe = cloud.run(
                        &names.instance(),
                        &placement,
                        &host::ready_script(),
                        Duration::from_secs(30),
                    );
                    if probe.is_ok_and(|out| out.succeeded()) {
                        ready = true;
                        break;
                    }
                    std::thread::sleep(poll);
                }
                if !ready {
                    return Err(CloudError(
                        "the machine did not finish its first boot".into(),
                    ));
                }
                if tools.is_empty() {
                    return Ok(Vec::new());
                }
                let script = host::resolve_script(&sources).ok_or_else(|| {
                    CloudError("an install host cannot be written in a script".into())
                })?;
                let resolved = cloud.run(
                    &names.instance(),
                    &placement,
                    &script,
                    Duration::from_secs(120),
                )?;
                let addresses = host::pinned(&sources, &resolved.stdout);
                if !resolved.succeeded() || addresses.is_empty() {
                    return Err(CloudError(format!(
                        "the install sources could not be resolved on the machine: {}",
                        resolved.stderr.trim()
                    )));
                }
                for rule in policy::provisioning(&names.rules(), &addresses) {
                    cloud.create_firewall_rule(&names.network(), &rule)?;
                }
                for tool in &tools {
                    let script = format!("set -euo pipefail\n{}", tool.install);
                    let out = cloud.run(&names.instance(), &placement, &script, install_timeout)?;
                    if !out.succeeded() {
                        let tail: String = out
                            .stderr
                            .lines()
                            .rev()
                            .take(5)
                            .collect::<Vec<_>>()
                            .join(" | ");
                        return Err(CloudError(format!(
                            "installing {} failed: {tail}",
                            tool.name
                        )));
                    }
                }
                Ok(addresses)
            })();
            match made {
                Ok(opened) => (Outcome::Succeeded, Ok(opened)),
                Err(error) => {
                    // Undo it: a failed provision leaves nothing, or says
                    // exactly what it left.
                    let left_behind = teardown(cloud, &names, &placement)
                        .err()
                        .unwrap_or_default();
                    let outcome = if left_behind.is_empty() {
                        Outcome::Refused
                    } else {
                        Outcome::Uncertain
                    };
                    (
                        outcome,
                        Err(Error::Cloud {
                            step: system::PROVISION.to_string(),
                            error,
                            left_behind,
                        }),
                    )
                }
            }
        };
        let opened = self.gated(
            system::PROVISION,
            &id,
            &[("run", &id), ("spec", &spec_digest)],
            detail,
            Box::new(work),
        )?;
        self.runs.insert(
            id.clone(),
            Run {
                placement: spec.placement.clone(),
                locked: false,
                namespace_expiry: None,
                lifetime_ceiling,
                opened,
            },
        );
        Ok(RunHandle {
            id,
            placement: spec.placement.clone(),
        })
    }

    /// Locks the runner's egress to `policy`, exactly: the install rules
    /// go, the policy's denies and allows come, and everything else stays
    /// denied. Then starts the proxy on the machine and checks, from the
    /// machine, that the tools' account can reach the proxy and cannot
    /// reach the metadata address. The runner counts as locked only if
    /// all of that succeeded.
    pub fn lock_egress(
        &mut self,
        run: &str,
        policy: &EgressPolicy,
        proxy: &Proxy,
    ) -> Result<(), Error> {
        self.lock_with_mode(run, policy, proxy, None)
    }

    /// Lock a disposable runner for an IPv4 address-pinned workload. The
    /// approved deadline is enforced by the guest kernel. Applications must
    /// already have their endpoint addresses; this mode provides no resolver.
    /// The namespace can only be locked once; reprovision to change its policy.
    pub fn lock_address_pinned(
        &mut self,
        run: &str,
        policy: &EgressPolicy,
        proxy: &Proxy,
        expires_unix: u64,
    ) -> Result<(), Error> {
        self.lock_with_mode(run, policy, proxy, Some(expires_unix))
    }

    fn lock_with_mode(
        &mut self,
        run: &str,
        policy: &EgressPolicy,
        proxy: &Proxy,
        expires_unix: Option<u64>,
    ) -> Result<(), Error> {
        let names = Names::of(&self.netlist.digest(), run)?;
        let known = self
            .runs
            .get(run)
            .ok_or_else(|| Error::UnknownRun(run.to_string()))?;
        if known.namespace_expiry.is_some() {
            return Err(Error::UnsafePolicy(
                "an address-pinned runner cannot be relocked".into(),
            ));
        }
        if let Some(expires) = expires_unix {
            let request_expiry = self
                .monitor
                .context(&self.request)
                .and_then(|id| self.monitor.state().context(id))
                .ok_or(Error::RequestEnded)?
                .expiry;
            if expires <= (self.clock)().max(self.monitor.now())
                || expires > known.lifetime_ceiling.min(request_expiry)
                || policy.allow().is_empty()
                || policy.allow().iter().any(|range| !range.is_v4())
            {
                return Err(Error::UnsafePolicy(
                    "address-pinned mode requires IPv4 allow ranges and a future deadline within the runner lifetime and signed request".into(),
                ));
            }
        }
        let placement = known.placement.clone();
        // What the machine will be asked to try, as root, and must fail
        // at: everything that was open during the install and is not in
        // the policy, and addresses that always answer.
        let mut must_fail: Vec<IpAddr> = known
            .opened
            .iter()
            .copied()
            .chain(CANARIES.map(IpAddr::V4))
            .filter(|ip| !policy.permits(*ip))
            .collect();
        must_fail.sort();
        must_fail.dedup();
        // The policy is applied as given. It is refused, not adjusted, if
        // it would leave the metadata address open at the cloud's firewall.
        let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        let mapped = IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped());
        if policy.permits(metadata) || policy.permits(mapped) {
            return Err(Error::UnsafePolicy(
                "it allows 169.254.169.254, the cloud's metadata address".into(),
            ));
        }
        let start = host::proxy_script(proxy).ok_or_else(|| {
            Error::System("a proxy argument cannot be written in a script".into())
        })?;
        // The approver is shown the proxy as well as the policy: its
        // program and rules by digest, its arguments in full.
        let mut proxy_text = host::proxy_canonical(proxy);
        let arm = expires_unix.map(|expires| {
            let script = namespace::arm(policy, expires);
            proxy_text.push_str(&format!(
                "workload=address-pinned-v1\nexpires_unix={expires}\nguest_policy={}\n",
                Digest::of(script.as_bytes()),
            ));
            script
        });
        let proxy_digest = Digest::of(proxy_text.as_bytes()).to_string();
        let detail = format!("{}{proxy_text}", policy.canonical());
        let digest = policy.digest().to_string();
        let rules = policy::locked(&names.rules(), policy);
        let proxy = proxy.clone();
        let work = move |cloud: &mut C| -> (Outcome, Result<(), Error>) {
            let done = (|| -> Result<(), CloudError> {
                // Everything but the baseline goes first, so that locking
                // again starts from nothing allowed.
                let baseline = format!("{}-base-", names.rules());
                for found in cloud.list(&names.rules())? {
                    if found.kind == Kind::FirewallRule && !found.name.starts_with(&baseline) {
                        cloud.delete_firewall_rule(&found.name)?;
                    }
                }
                for rule in &rules {
                    cloud.create_firewall_rule(&names.network(), rule)?;
                }
                let machine = names.instance();
                cloud.upload(
                    &machine,
                    &placement,
                    &host::proxy_binary_upload_path(),
                    &proxy.binary,
                )?;
                cloud.upload(
                    &machine,
                    &placement,
                    &host::proxy_scope_upload_path(),
                    &proxy.scope,
                )?;
                let started = cloud.run(&machine, &placement, &start, Duration::from_secs(90))?;
                if !started.succeeded() {
                    return Err(CloudError(format!(
                        "the proxy did not start: {}",
                        started.stderr.trim()
                    )));
                }
                // Each denied IPv4 canary is tested serially with a five-second
                // timeout. Package mirrors can add enough addresses to exceed
                // a fixed minute while every denial is working as expected.
                let canaries = must_fail.iter().filter(|ip| ip.is_ipv4()).count() as u64;
                let verification_budget =
                    Duration::from_secs(60_u64.saturating_add(canaries.saturating_mul(5)));
                let checked = cloud.run(
                    &machine,
                    &placement,
                    &host::verify_script(&must_fail),
                    verification_budget,
                )?;
                if !checked.succeeded() || !checked.stdout.contains(host::LOCK_VERIFIED) {
                    return Err(CloudError(format!(
                        "the machine is not locked (exit {:?}): {} {}",
                        checked.exit_code,
                        checked.stderr.trim(),
                        checked.stdout.trim()
                    )));
                }
                if let Some(script) = &arm {
                    let armed = cloud.run(&machine, &placement, script, Duration::from_secs(45))?;
                    if !armed.succeeded() {
                        return Err(CloudError(format!(
                            "the workload boundary did not arm: {}",
                            armed.stderr.trim()
                        )));
                    }
                }
                Ok(())
            })();
            match done {
                Ok(()) => (Outcome::Succeeded, Ok(())),
                Err(error) => (
                    Outcome::Uncertain,
                    Err(Error::Cloud {
                        step: system::LOCK_EGRESS.to_string(),
                        error,
                        left_behind: Vec::new(),
                    }),
                ),
            }
        };
        // Until this succeeds again, the runner is not locked.
        if let Some(r) = self.runs.get_mut(run) {
            r.locked = false;
            r.namespace_expiry = expires_unix;
        }
        self.gated(
            system::LOCK_EGRESS,
            run,
            &[("policy", &digest), ("proxy", &proxy_digest), ("run", run)],
            detail,
            Box::new(work),
        )?;
        if let Some(r) = self.runs.get_mut(run) {
            r.locked = true;
        }
        Ok(())
    }

    /// Runs a command on the runner as the tools' account, through the
    /// proxy. Refused with [`Error::NotLocked`] until the egress is
    /// locked.
    pub fn exec(
        &mut self,
        run: &str,
        program: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<Output, Error> {
        let names = Names::of(&self.netlist.digest(), run)?;
        let known = self
            .runs
            .get(run)
            .ok_or_else(|| Error::UnknownRun(run.to_string()))?;
        if !known.locked {
            return Err(Error::NotLocked);
        }
        let placement = known.placement.clone();
        let namespace_expiry = known.namespace_expiry;
        // No signature is asked for a command, but it is still done under
        // the engagement's request, and not after that has ended.
        self.live()?;
        let script = match namespace_expiry {
            Some(expires) if expires <= self.monitor.now() => return Err(Error::RequestEnded),
            Some(expires) => namespace::command(program, args, timeout, expires),
            None => host::command_script(program, args, timeout),
        }
        .ok_or_else(|| Error::System("the command cannot be written in a script".into()))?;
        self.cloud
            .run(
                &names.instance(),
                &placement,
                &script,
                timeout.saturating_add(Duration::from_secs(30)),
            )
            .map_err(|error| Error::Cloud {
                step: "exec".into(),
                error,
                left_behind: Vec::new(),
            })
    }

    /// Reads a file from the runner.
    pub fn collect(&mut self, run: &str, path: &str) -> Result<Vec<u8>, Error> {
        let names = Names::of(&self.netlist.digest(), run)?;
        let placement = self
            .runs
            .get(run)
            .ok_or_else(|| Error::UnknownRun(run.to_string()))?
            .placement
            .clone();
        self.live()?;
        self.cloud
            .download(&names.instance(), &placement, path)
            .map_err(|error| Error::Cloud {
                step: "collect".into(),
                error,
                left_behind: Vec::new(),
            })
    }

    /// Removes everything that belongs to the run: machine and disks,
    /// firewall rules, subnet, network, identity. Works when some or all
    /// of it is already gone, and for a run this object did not create.
    /// Succeeds only if a search of the cloud afterwards finds nothing.
    pub fn destroy(&mut self, handle: &RunHandle) -> Result<(), Error> {
        let names = Names::of(&self.netlist.digest(), &handle.id)?;
        let placement = handle.placement.clone();
        let work = move |cloud: &mut C| -> (Outcome, Result<(), Error>) {
            match teardown(cloud, &names, &placement) {
                Ok(()) => (Outcome::Succeeded, Ok(())),
                Err(left_behind) => (
                    Outcome::Uncertain,
                    Err(Error::Cloud {
                        step: system::DESTROY.to_string(),
                        error: CloudError("not everything could be removed".into()),
                        left_behind,
                    }),
                ),
            }
        };
        if let Some(r) = self.runs.get_mut(&handle.id) {
            r.locked = false;
        }
        self.gated(
            system::DESTROY,
            &handle.id,
            &[("run", &handle.id)],
            format!("sag-run-destroy v1\nrun {}\n", handle.id),
            Box::new(work),
        )?;
        self.runs.remove(&handle.id);
        Ok(())
    }
}

/// Removes everything named for a run, going on past failures so that as
/// much as possible is removed, then looks. `Err` holds what is still
/// there.
fn teardown<C: Cloud>(
    cloud: &mut C,
    names: &Names,
    placement: &Placement,
) -> Result<(), Vec<Found>> {
    // The machine first: it is the only part that can do anything.
    let _ = cloud.delete_instance(&names.instance(), placement);
    if let Ok(found) = cloud.list(&names.rules()) {
        for rule in found.iter().filter(|f| f.kind == Kind::FirewallRule) {
            let _ = cloud.delete_firewall_rule(&rule.name);
        }
    }
    let _ = cloud.delete_subnet(&names.subnet(), &placement.region);
    let _ = cloud.delete_network(&names.network());
    let _ = cloud.delete_identity(&names.identity());
    match cloud.list(&names.prefix) {
        Ok(left) if left.is_empty() => Ok(()),
        Ok(left) => Err(left),
        // If the cloud cannot be searched, nothing is known to be gone.
        Err(_) => Err(vec![Found {
            kind: Kind::Network,
            name: format!("{} (the cloud could not be searched)", names.prefix),
        }]),
    }
}
