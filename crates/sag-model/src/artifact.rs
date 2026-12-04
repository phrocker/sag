//! Signed contexts: the evidence a next hop needs to decide, without
//! trusting whoever handed it over, what a request may still do.
//!
//! An [`Artifact`] is one step in the life of a request: it originated, it
//! was sent on, it was narrowed, or two branches were joined. Each names
//! the step before it by digest and is signed by the one principal
//! entitled to take that step:
//!
//! | step | signed by |
//! |---|---|
//! | originate | the origin's principal, for example the operator |
//! | continue | the sender: the principal the parent context is at |
//! | attenuate, join | the principal the context is at |
//!
//! [`Verifier::verify`] walks from one artifact back to its origin and
//! accepts only if every signature verifies under the key the netlist
//! declares for its signer and every step keeps the rules: an origin
//! within its grant; a continuation over a declared channel, within the
//! sender's bound met with what the channel may carry; a narrowing that
//! only narrows; a join that is exactly the meet.
//!
//! What this buys. A principal's key signs only its own steps. So a
//! principal that is compromised, key and all, can narrow what it was
//! sent and can send it on where the netlist allows, and nothing else: it
//! cannot originate a request, cannot enlarge a bound, and cannot speak
//! for the principal before it. Exceeding that takes forging another
//! principal's signature.
//!
//! What this does not decide. Verification is a pure function of the
//! netlist, the evidence and a clock value. It knows nothing of
//! revocation, termination, crashes, approvals, or what has been spent or
//! read. A context that verifies was validly derived; whether it may
//! still act is the business of whatever holds that state.
//!
//! The rules here are written out again, not shared with [`State`], so
//! that the tests can set one against the other.
//!
//! [`State`]: crate::State

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use sag_authority::Authority;
use sag_ir::encode::Encoder;
use sag_ir::{ChannelId, Digest, OriginId, PrincipalId, ValidNetlist};

use crate::state::Verify;

/// The bytes every context statement starts with.
pub const CONTEXT_DOMAIN: &[u8] = b"SAG-CONTEXT\0";

/// The longest chain of steps, from an artifact back to its origin, that
/// a verifier will follow.
pub const MAX_DEPTH: usize = 64;

/// What happened at one step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// A request entered the system.
    Originate {
        /// The declared origin.
        origin: OriginId,
        /// The origin's number for this request, so that two requests are
        /// two artifacts.
        nonce: u64,
    },
    /// The request was sent on over a channel.
    Continue {
        /// The context it was sent from.
        parent: Digest,
        /// The channel.
        channel: ChannelId,
        /// The verb.
        verb: String,
    },
    /// The bound was narrowed in place.
    Attenuate {
        /// The context that was narrowed.
        parent: Digest,
    },
    /// Branches of one request were joined at one principal.
    Join {
        /// The contexts joined.
        parents: BTreeSet<Digest>,
    },
}

/// One signed step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// What happened.
    pub step: Step,
    /// The principal the resulting context is at.
    pub principal: PrincipalId,
    /// What the resulting context may still do.
    pub bound: Authority,
    /// The clock value after which it is no use.
    pub expiry: u64,
    /// The signature over [`Artifact::statement`], by the principal
    /// entitled to take this step.
    pub signature: Vec<u8>,
}

impl Artifact {
    /// The bytes that are signed, under the system with this digest.
    pub fn statement(&self, system: &Digest) -> Vec<u8> {
        let mut e = Encoder::new();
        e.domain(CONTEXT_DOMAIN);
        e.bytes(&system.0);
        match &self.step {
            Step::Originate { origin, nonce } => {
                e.u8(0);
                e.value(origin);
                e.u64(*nonce);
            }
            Step::Continue {
                parent,
                channel,
                verb,
            } => {
                e.u8(1);
                e.bytes(&parent.0);
                e.value(channel);
                e.str(verb);
            }
            Step::Attenuate { parent } => {
                e.u8(2);
                e.bytes(&parent.0);
            }
            Step::Join { parents } => {
                e.u8(3);
                e.seq(parents, |e, parent| e.bytes(&parent.0));
            }
        }
        e.value(&self.principal);
        e.value(&self.bound);
        e.u64(self.expiry);
        e.finish()
    }

    /// The artifact's name: the digest of its statement. A later step
    /// names this one by it. The name does not cover the signature: the
    /// same statement signed twice is one artifact. Whoever assembles
    /// evidence can therefore file a bad signature under a good name, and
    /// all that does is make verification fail.
    pub fn id(&self, system: &Digest) -> Digest {
        Digest::of(&self.statement(system))
    }
}

/// Artifacts by name. A verifier does not trust the names: it recomputes
/// each one.
pub type Evidence = BTreeMap<Digest, Artifact>;

/// A context whose whole derivation verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The artifact's name.
    pub id: Digest,
    /// The name of the origin artifact it descends from: the request.
    pub root: Digest,
    /// The declared origin of that request.
    pub origin: OriginId,
    /// The principal the context is at.
    pub principal: PrincipalId,
    /// What it may still do.
    pub bound: Authority,
    /// The clock value after which it is no use.
    pub expiry: u64,
    /// The channel it arrived over, if its last step was a continuation.
    pub arrived: Option<ChannelId>,
}

/// Why evidence was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A step names an artifact that was not supplied.
    Missing(Digest),
    /// An artifact was supplied under a name that is not its own.
    Misfiled(Digest),
    /// The chain is longer than [`MAX_DEPTH`].
    TooDeep,
    /// The netlist declares no such origin.
    UnknownOrigin,
    /// The origin does not enter at this principal.
    WrongEntry,
    /// The netlist declares no key for the principal that would have to
    /// have signed.
    NoKey(PrincipalId),
    /// The named artifact does not carry its signer's signature.
    BadSignature(Digest),
    /// A bound is larger than the step allows.
    Expansion,
    /// An expiry is later than the step before it.
    ExpiryExtended,
    /// A narrowing or a join changed the expiry.
    ExpiryChanged,
    /// The netlist declares no such channel.
    UnknownChannel,
    /// The parent context is not at the channel's sender.
    NotTheSender,
    /// The channel does not lead to this principal.
    WrongRecipient,
    /// The channel does not allow this verb.
    VerbNotAllowed,
    /// A narrowing or a join names a principal other than its parent's.
    WrongPrincipal,
    /// A join of fewer than two contexts.
    JoinTooSmall,
    /// A join of contexts from different requests.
    JoinAcrossRequests,
    /// A join of contexts at different principals.
    JoinAcrossPrincipals,
    /// A join of contexts that did not each arrive over a channel, or over
    /// channels no declared join covers.
    JoinNotDeclared,
    /// A join whose bound is not the meet of what was joined.
    JoinNotTheMeet,
    /// The context's expiry has passed.
    Expired,
}

/// Verifies evidence for one system.
#[derive(Clone, Copy)]
pub struct Verifier<'a> {
    netlist: &'a ValidNetlist,
    system: Digest,
    check: Verify,
}

impl<'a> Verifier<'a> {
    /// A verifier for `netlist` that checks signatures with `check`.
    pub fn new(netlist: &'a ValidNetlist, check: Verify) -> Self {
        Verifier {
            netlist,
            system: netlist.digest(),
            check,
        }
    }

    /// The digest of the system this verifier is for. Every statement
    /// names it.
    pub fn system(&self) -> Digest {
        self.system
    }

    /// Decides whether `tip` names a validly derived context that has not
    /// expired at clock value `now`, using only the netlist, `evidence`
    /// and `now`. Two verifiers given the same three cannot disagree.
    pub fn verify(&self, evidence: &Evidence, tip: &Digest, now: u64) -> Result<Verified, Refusal> {
        let mut done = BTreeMap::new();
        let verified = self.derive(evidence, tip, MAX_DEPTH, &mut done)?;
        if verified.expiry < now {
            return Err(Refusal::Expired);
        }
        Ok(verified)
    }

    fn signed(
        &self,
        signer: &PrincipalId,
        artifact: &Artifact,
        id: &Digest,
    ) -> Result<(), Refusal> {
        let key = self
            .netlist
            .netlist()
            .principals
            .get(signer)
            .and_then(|p| p.key.as_ref())
            .ok_or_else(|| Refusal::NoKey(signer.clone()))?;
        if (self.check)(key, &artifact.statement(&self.system), &artifact.signature) {
            Ok(())
        } else {
            Err(Refusal::BadSignature(*id))
        }
    }

    fn derive(
        &self,
        evidence: &Evidence,
        id: &Digest,
        depth: usize,
        done: &mut BTreeMap<Digest, Verified>,
    ) -> Result<Verified, Refusal> {
        if let Some(known) = done.get(id) {
            return Ok(known.clone());
        }
        if depth == 0 {
            return Err(Refusal::TooDeep);
        }
        let artifact = evidence.get(id).ok_or(Refusal::Missing(*id))?;
        if artifact.id(&self.system) != *id {
            return Err(Refusal::Misfiled(*id));
        }
        let n = self.netlist.netlist();
        let verified = match &artifact.step {
            Step::Originate { origin, nonce: _ } => {
                let declared = n.origins.get(origin).ok_or(Refusal::UnknownOrigin)?;
                if declared.entry != artifact.principal {
                    return Err(Refusal::WrongEntry);
                }
                if !artifact.bound.le(&declared.grant) {
                    return Err(Refusal::Expansion);
                }
                self.signed(&declared.principal, artifact, id)?;
                Verified {
                    id: *id,
                    root: *id,
                    origin: origin.clone(),
                    principal: artifact.principal.clone(),
                    bound: artifact.bound.clone(),
                    expiry: artifact.expiry,
                    arrived: None,
                }
            }
            Step::Continue {
                parent,
                channel,
                verb,
            } => {
                let from = self.derive(evidence, parent, depth - 1, done)?;
                let declared = n.channels.get(channel).ok_or(Refusal::UnknownChannel)?;
                if declared.from != from.principal {
                    return Err(Refusal::NotTheSender);
                }
                if declared.to != artifact.principal {
                    return Err(Refusal::WrongRecipient);
                }
                if !declared.allow.contains(verb) {
                    return Err(Refusal::VerbNotAllowed);
                }
                if !artifact.bound.le(&from.bound.meet(&declared.carry)) {
                    return Err(Refusal::Expansion);
                }
                if artifact.expiry > from.expiry {
                    return Err(Refusal::ExpiryExtended);
                }
                self.signed(&from.principal, artifact, id)?;
                Verified {
                    id: *id,
                    root: from.root,
                    origin: from.origin,
                    principal: artifact.principal.clone(),
                    bound: artifact.bound.clone(),
                    expiry: artifact.expiry,
                    arrived: Some(channel.clone()),
                }
            }
            Step::Attenuate { parent } => {
                let from = self.derive(evidence, parent, depth - 1, done)?;
                if artifact.principal != from.principal {
                    return Err(Refusal::WrongPrincipal);
                }
                if !artifact.bound.le(&from.bound) {
                    return Err(Refusal::Expansion);
                }
                if artifact.expiry != from.expiry {
                    return Err(Refusal::ExpiryChanged);
                }
                self.signed(&from.principal, artifact, id)?;
                Verified {
                    id: *id,
                    root: from.root,
                    origin: from.origin,
                    principal: artifact.principal.clone(),
                    bound: artifact.bound.clone(),
                    expiry: artifact.expiry,
                    arrived: None,
                }
            }
            Step::Join { parents } => {
                if parents.len() < 2 {
                    return Err(Refusal::JoinTooSmall);
                }
                let mut joined = Vec::new();
                for parent in parents {
                    joined.push(self.derive(evidence, parent, depth - 1, done)?);
                }
                let first = &joined[0];
                if joined.iter().any(|c| c.root != first.root) {
                    return Err(Refusal::JoinAcrossRequests);
                }
                if joined.iter().any(|c| c.principal != first.principal) {
                    return Err(Refusal::JoinAcrossPrincipals);
                }
                if artifact.principal != first.principal {
                    return Err(Refusal::WrongPrincipal);
                }
                let mut channels = BTreeSet::new();
                for c in &joined {
                    channels.insert(c.arrived.clone().ok_or(Refusal::JoinNotDeclared)?);
                }
                let declared = n
                    .joins
                    .iter()
                    .any(|j| j.at == first.principal && channels.is_subset(&j.channels));
                if !declared {
                    return Err(Refusal::JoinNotDeclared);
                }
                let meet = joined
                    .iter()
                    .skip(1)
                    .fold(first.bound.clone(), |acc, c| acc.meet(&c.bound));
                if artifact.bound != meet {
                    return Err(Refusal::JoinNotTheMeet);
                }
                let earliest = joined
                    .iter()
                    .map(|c| c.expiry)
                    .min()
                    .unwrap_or(first.expiry);
                if artifact.expiry != earliest {
                    return Err(Refusal::ExpiryChanged);
                }
                self.signed(&first.principal, artifact, id)?;
                Verified {
                    id: *id,
                    root: first.root,
                    origin: first.origin.clone(),
                    principal: artifact.principal.clone(),
                    bound: artifact.bound.clone(),
                    expiry: artifact.expiry,
                    arrived: None,
                }
            }
        };
        done.insert(*id, verified.clone());
        Ok(verified)
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::Missing(id) => write!(f, "it rests on artifact {id}, which was not supplied"),
            Refusal::Misfiled(id) => write!(
                f,
                "artifact {id} was supplied under a name that is not its own"
            ),
            Refusal::TooDeep => write!(f, "its chain is longer than {MAX_DEPTH} steps"),
            Refusal::UnknownOrigin => f.write_str("the system declares no such origin"),
            Refusal::WrongEntry => f.write_str("its origin does not enter at this principal"),
            Refusal::NoKey(principal) => write!(
                f,
                "`{}` would have to have signed, and the system declares no key for it",
                principal.0
            ),
            Refusal::BadSignature(id) => {
                write!(f, "artifact {id} does not carry its signer's signature")
            }
            Refusal::Expansion => f.write_str("a bound is larger than its step allows"),
            Refusal::ExpiryExtended => {
                f.write_str("an expiry is later than that of the step before it")
            }
            Refusal::ExpiryChanged => f.write_str("a narrowing or a join changed the expiry"),
            Refusal::UnknownChannel => f.write_str("the system declares no such channel"),
            Refusal::NotTheSender => {
                f.write_str("the context sent from is not at the channel's sender")
            }
            Refusal::WrongRecipient => f.write_str("the channel does not lead to this principal"),
            Refusal::VerbNotAllowed => f.write_str("the channel does not allow this verb"),
            Refusal::WrongPrincipal => {
                f.write_str("a narrowing or a join is at a principal other than its parent's")
            }
            Refusal::JoinTooSmall => f.write_str("a join of fewer than two contexts"),
            Refusal::JoinAcrossRequests => {
                f.write_str("a join of contexts from different requests")
            }
            Refusal::JoinAcrossPrincipals => {
                f.write_str("a join of contexts at different principals")
            }
            Refusal::JoinNotDeclared => {
                f.write_str("the system declares no join over these channels")
            }
            Refusal::JoinNotTheMeet => {
                f.write_str("a join whose bound is not exactly what every joined context allows")
            }
            Refusal::Expired => f.write_str("it has expired"),
        }
    }
}
