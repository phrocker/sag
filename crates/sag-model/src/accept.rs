//! The continuation predicate (requirement R8).

use alloc::string::String;

use sag_authority::Authority;
use sag_ir::{ChannelId, PrincipalId, ValidNetlist};

use crate::state::{Context, ContextId};

/// A proposed continuation: everything the next hop would be told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The context this claims to continue.
    pub predecessor: ContextId,
    /// The channel it claims to travel over.
    pub channel: ChannelId,
    /// The message verb.
    pub verb: String,
    /// The principal that would receive it.
    pub recipient: PrincipalId,
    /// The authority bound it asks for.
    pub bound: Authority,
    /// The expiry it asks for.
    pub expiry: u64,
}

/// Why a continuation was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reject {
    /// The candidate names a different predecessor.
    WrongPredecessor,
    /// The netlist declares no such channel.
    UnknownChannel,
    /// The predecessor's principal is not the channel's sender.
    NotTheSender,
    /// The recipient is not the channel's receiver.
    WrongRecipient,
    /// The channel does not allow this verb.
    VerbNotAllowed,
    /// The requested bound is not within the predecessor's bound met with
    /// what the channel may carry.
    Expansion,
    /// The requested expiry is later than the predecessor's.
    ExpiryExtended,
}

/// Whether `candidate` is an acceptable continuation of `predecessor`.
///
/// This is a pure function of its three arguments. It consults no clock, no
/// revocation state and no other context, so two verifiers given the same
/// inputs cannot disagree.
///
/// It does not decide whether `predecessor` is still valid; see
/// [`State::is_valid`](crate::State::is_valid).
pub fn accept(
    netlist: &ValidNetlist,
    predecessor: &Context,
    candidate: &Candidate,
) -> Result<(), Reject> {
    if candidate.predecessor != predecessor.id {
        return Err(Reject::WrongPredecessor);
    }
    let Some(channel) = netlist.netlist().channels.get(&candidate.channel) else {
        return Err(Reject::UnknownChannel);
    };
    if channel.from != predecessor.principal {
        return Err(Reject::NotTheSender);
    }
    if channel.to != candidate.recipient {
        return Err(Reject::WrongRecipient);
    }
    if !channel.allow.contains(&candidate.verb) {
        return Err(Reject::VerbNotAllowed);
    }
    if !candidate.bound.le(&predecessor.bound.meet(&channel.carry)) {
        return Err(Reject::Expansion);
    }
    if candidate.expiry > predecessor.expiry {
        return Err(Reject::ExpiryExtended);
    }
    Ok(())
}
