# Concepts

This explains the ideas behind SAG's authority stack in plain terms, in
the order you need them. [guide.md](guide.md) is the hands-on version,
[language.md](language.md) the reference, and
[SECURITY.md](../SECURITY.md) the statement of what holds.

## The problem

A language-model agent does what its input persuades it to do. Any text it
reads, a web page, a file, another agent's reply, may contain instructions,
and no prompt reliably stops it following them. So assume the worst: every
agent in your system may be working for an attacker at any moment, with
everything the agent has, including its credentials.

What is left to defend with is structure. If a compromised agent *cannot*
do a thing, it does not matter what it was told. SAG is a way to write that
structure down, and to enforce it without trusting any agent.

## A system is declared, then named

You write down, once, the parts of your system:

- **Principals**: the parties that act. Agents, and the people or services
  that start requests and approve things. Each has a signing key.
- **Resources** and their **operations**: what can be acted on, and the
  exact shape of each call.
- **Origins**: where a request may enter, who may start one, and the most
  it can ever be allowed to do. This is the only place authority comes
  from.
- **Channels**: who may hand a request to whom, with which verbs, and the
  most a hand-off may carry.
- **Bindings**: what each principal is able to do itself.
- **Gates**: conditions on particular actions, such as "someone approved
  exactly this" or "the actor has not read untrusted data".

The declaration compiles to a **netlist**, and the netlist has a
**digest**. The digest is the system's name. Everything signed is signed
*for that digest*, so evidence for one system is worthless in another, and
changing anything, a key, a constraint, a gate, makes a different system
in which nothing signed before counts.

## Authority only narrows

A request starts at an origin holding some authority: a set of
**privileges**, each an operation with constraints on its arguments and
the gates it must pass.

As the request moves, each step produces a new **context** with a
**bound**, the most that may be done there. The rule for every kind of
step is the same: the new bound is at most the old one, cut down by
whatever the step itself allows.

- **Handing off** over a channel: at most what the sender held *and* the
  channel forwards.
- **Narrowing**: a holder may give up part of what it holds.
- **Joining** branches of one request: exactly what every branch allows.

Nothing adds. A right dropped along the way is gone for everything after,
and a gate attached along the way stays attached. This is what is proved
in Lean: for *any* sequence of steps any agents choose, an action allowed
at the end was allowed at the start.

And an action needs two things at once: the request's bound must allow it,
and the acting principal's own bindings must allow it. A request that
carries the right to append reaches a principal that can append, or
nothing happens. That is how the analyst in the example can carry a right
it cannot use.

## Evidence instead of trust

Each step is a small signed statement, an **artifact**: "this request,
having been here, is now there, holding this." The origin's principal
signs the first; whoever holds the request signs each step after.

A chain of artifacts is **evidence**. Checking it does not mean believing
it. The verifier recomputes, from the system's declaration, what each step
was allowed to produce, and refuses an artifact that claims more, however
validly it is signed. An agent holding its own key can therefore lie only
in ways that are refused. What it cannot do is forge the signatures of
principals it is not: the operator who starts requests, the approver.

## The monitor

Verifying evidence tells you what a request may do. The **monitor** makes
sure that is all that happens. It sits between the agents and a resource,
and an action reaches the resource only if:

1. the evidence for the context verifies, and the context is still live
   (not expired, revoked or finished);
2. the request to act is signed by the principal the context is at, and
   has not been presented before;
3. the request's bound and the principal's bindings both allow the action,
   with exactly the declared arguments;
4. every gate on it is satisfied.

The resource never sees a refused action. It is the only component that
needs to hold real credentials.

## Approvals

Some actions should need a person, or a second party. A gate can require
an **approval**: a statement signed by a declared approver, naming one
exact action on one request, valid for a limited time, and used up by the
action it permits. An approval for "append this entry to acct-7 on request
R" does nothing for another entry, another account or another request,
and nothing a second time.

What this does not give you is the approver's attention. The signature
says the approver signed. Whether they read it is outside any system's
reach.

## Reading changes what you may do

The two remaining guarantees are about data, and they work by labels.

**Integrity.** Operations declare how trustworthy their results are. A
principal that reads something untrusted, a model's output, an inbound
email, is from then on *tainted*: its integrity level drops, and so does that of
anyone it then sends a message to. A level never comes back up. The one
exception to the spread is a channel declared to endorse, such as one from
a reviewer: what arrives over it counts as reviewed, because the system
says it trusts that sender to have checked it. A gate can demand a minimum
level. So an agent that has read
attacker-controlled text cannot, on its own, take the actions you marked
as needing clean hands. This is the structural answer to prompt
injection: it does not try to detect the injection, it limits what a
possibly-injected agent can do.

**Confidentiality.** Operations declare how secret their results are, and
sinks declare the most they accept. A principal that has read secret data
cannot send to a lower sink. The only way down is a declared
**declassifier**, a narrow, budgeted release, optionally behind a human
gate.

Both depend on a choice you make per principal. A `long_lived` principal
is one thing across all requests: what it read on one counts on the next.
A `per_request` principal is tracked request by request, which is only
sound if whatever runs the agent really gives it no memory between
requests. `long_lived` is the default because it is the safe reading.

## What you still have to get right

SAG enforces what you declared. It cannot tell you whether what you
declared is what you meant.

- A grant that is too wide is enforced as written.
- A label that is wrong, an operation returning untrusted text and not
  saying so, removes the protection that depended on it.
- A key that leaks is a principal that anyone can be.
- One monitor must guard each resource, and nothing may reach the resource
  around it.

These, and the rest, are spelled out in [SECURITY.md](../SECURITY.md).
Read it before you rely on any of this.

## Words used here

| Word | Meaning |
|---|---|
| Principal | A party that acts and signs: an agent, an operator, an approver |
| Privilege | One operation, with constraints on its arguments and gates it must pass |
| Authority | A set of privileges |
| Origin | A declared entry point for requests, with the most any request from it can hold |
| Context | A request at one principal, with its bound |
| Bound | The most that may be done in a context |
| Artifact | One signed step in a request's history |
| Evidence | The artifacts a context rests on |
| Gate | A condition on an action: an approval, an integrity level |
| Netlist | The compiled form of a declared system |
| Digest | The SHA-256 of the netlist's canonical encoding; the system's name |
| Monitor | The component that admits evidence and lets through only allowed actions |
