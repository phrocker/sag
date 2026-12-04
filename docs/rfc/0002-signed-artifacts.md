# RFC-0002: SAG signed artifacts

Status: draft, describing what is implemented on `main`. It will change.
Nothing here is frozen, and no artifact signed today is promised to verify
tomorrow: the pinned digests in the tests change whenever the format does.

SAG defines its own format. It takes ideas from earlier work on provenance
chains (predecessor linkage, non-expansion, relaxation as a separate
authorized step) and depends on none of it.

## 1. What is signed, and why

RFC-0001 requires that a next hop can decide from signed evidence alone
whether a request may continue, and that no valid evidence exists for a
continuation that exceeds its authority. Two kinds of statement are signed:

| Statement | Says | Signed by |
|---|---|---|
| Context | this request is now at this principal, with this bound, until this time, by this step from that context | the principal entitled to take the step |
| Approval | this exact action on this request may happen once at this gate until this time | a declared approver of the gate |

Both name the digest of the netlist, so a signature is worth nothing under
a system that differs in any way, including in which keys it declares.

## 2. Encoding

All statements use the canonical encoding of `sag_ir::encode`:

- integers are fixed width, big endian; `bool` is one byte, 0 or 1;
- a byte string or text is a `u64` length followed by the bytes;
- a sequence, set or map is a `u64` count followed by its members, sets
  and maps in sorted order;
- an option is one byte, 0 or 1, then the value if present;
- an enum is a one-byte tag, then the variant's fields;
- a struct is its fields in declaration order.

The only unprefixed bytes are the domain constants below. None is a prefix
of another.

| Constant | Starts |
|---|---|
| `SAG-NETLIST\0` | the netlist encoding |
| `SAG-APPROVAL\0` | an approval statement |
| `SAG-CONTEXT\0` | a context statement |

The **system digest** is SHA-256 of the netlist encoding.

## 3. Signatures

A principal's key is declared in the netlist with its scheme. There is one
scheme: `Ed25519MlDsa65`, a 32-byte Ed25519 key and a 1952-byte ML-DSA-65
key (FIPS 204). A signature is 64 bytes of Ed25519 followed by 3309 bytes
of ML-DSA-65 over the same statement, ML-DSA under the context string
`SAG`. It is valid only if both halves verify, Ed25519 strictly. A netlist
is refused if two principals share either half of a key.

## 4. Context statements

```
SAG-CONTEXT\0
system digest          32 bytes, length-prefixed
step                   tag, then:
  0 originate          origin id, nonce (u64)
  1 continue           parent name, channel id, verb
  2 attenuate          parent name
  3 join               set of parent names
principal              where the resulting context is
bound                  the authority it carries
expiry                 u64
```

An artifact's **name** is SHA-256 of its statement. A step names its
parents by name. The name does not cover the signature.

A verifier is given the netlist, a set of artifacts, the name of one of
them and a clock value. It accepts only if every artifact from that one
back to an origin is present under its own name, carries the signature of
the principal in the table, and keeps the rule in the table.

| Step | Signed by | Rule |
|---|---|---|
| originate | the origin's principal | the principal is the origin's entry; the bound is within the origin's grant |
| continue | the principal the parent is at | the channel is declared, from that principal to this one, and allows the verb; the bound is within the parent's bound met with what the channel may carry; the expiry is no later than the parent's |
| attenuate | the principal the parent is at | same principal; the bound is within the parent's; same expiry |
| join | the principal the parents are at | two or more parents, of one request, at this one principal, each arrived by a continuation, over channels one declared join covers; the bound is exactly the meet; the expiry is exactly the earliest |

Finally the named artifact's expiry must not have passed. A chain longer
than 64 steps is refused.

The **request** a context belongs to is the name of its origin artifact.

### What follows

A key signs only its holder's own steps. A principal that is compromised,
key and all, can narrow what it was sent and send it on where the netlist
allows. It cannot originate a request, enlarge a bound, drop a gate, or
speak for the principal before it. Any of those takes another principal's
signature.

### What does not follow

Verification is a pure function of the netlist, the artifacts and the
clock. It does not know whether a request has been revoked or a context
terminated, whether the runtime has restarted, what has been approved,
spent, read or released, or whether the same evidence was presented
before. A context that verifies was validly derived. Whether it may still
act is decided by whatever holds that state.

## 5. Approval statements

```
SAG-APPROVAL\0
system digest          32 bytes, length-prefixed
gate id
approver               principal id
request                32 bytes, length-prefixed: the name of the request
action                 resource, operation, arguments
expires                u64
rendered trusted       bool
nonce                  u64
```

The request is named by the name of its origin artifact, so an approval is
for one request wherever it is presented.

An approval is accepted only if the gate takes approvals and names the
approver, the approver's declared key verifies the signature, the deadline
has not passed and is within the gate's maximum, and the same statement
has not been presented before. It is spent by at most one dispatched
effect.

## 5a. Requests to act

```
SAG-ACT\0
system digest          32 bytes, length-prefixed
context                32 bytes, length-prefixed: the name of the context
action                 resource, operation, arguments
approvals              map of gate id to approval number (u64)
nonce                  u64
```

Signed by the principal the context is at. Whoever sent a context on holds
its evidence too; this is what stops them acting in it. A monitor accepts
a given statement once.

The approval numbers are the monitor's own, handed back when an approval
is presented. They are not portable between monitors.

## 5b. The reference monitor

`sag-runtime` is the one place the pieces meet. It admits contexts from
evidence, accepts approvals and requests to act, and calls a resource only
for an effect the transition model admits. It holds what verification
cannot: the clock, revocation, termination, restarts, what has been
approved and spent, and each principal's integrity and confidentiality
levels and release budgets.

Its other entry points (move the clock, revoke, terminate, release,
reconcile, restart, dispatch a reserved effect) are for whoever operates
it. Each can only take authority away or record what a resource reported.

## 6. What supports this

Tested, not proved:

- that different netlists never encode to the same bytes (single-point
  variants, random values, injected faults);
- that the verifier accepts exactly what the transition model accepts: an
  attacker holding every agent's key, and neither the operator's nor the
  approver's, signs thousands of artifacts, and everything that verifies
  is rebuilt in the model, which accepts it with the same bound;
- the ML-DSA half against a second, independent implementation;
- the monitor end to end: an attacker holding every agent's key drives it
  for 10,000 steps with forged evidence, forged and replayed approvals and
  requests in every context. The resource is asked for exactly what the
  record says was sent, every property of the model holds throughout, and
  the only gated action that ever happens is the one that was approved,
  once.

Assumed: each key is held only by its principal; Ed25519 or ML-DSA-65 is
unforgeable; SHA-256 is collision resistant; the netlist the verifier
holds is the intended one.

## 7. Open questions

1. **One monitor per system.** Integrity levels, confidentiality levels
   and budgets live in the monitor and are not carried in evidence. Two
   monitors for one system do not share them.
2. **Agents do not hold keys.** A "principal's key" is held by whatever
   runs that principal. That runtime, and how its key is attested, is not
   specified.
3. **Revocation and freshness** are state. How a verifier learns that a
   request was revoked is not specified.
4. **Scheme agility.** One scheme exists. Adding pure ML-DSA is one more
   variant of the key type.
5. **Size.** A signature is 3373 bytes, so a ten-step chain carries about
   34 kB of signatures. Aggregation or a checkpoint signed by a trusted
   verifier would shorten it; neither is designed.
6. **Effects are not artifacts.** There is no signed receipt that an
   effect was dispatched or what came of it.
7. **The monitor keeps nothing across a restart.** Every request that
   existed is dead afterwards. A journal would let it recover.
