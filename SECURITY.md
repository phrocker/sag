# Security

This covers the Rust authority stack in `crates/` (the `0.1` preview). It
says what is claimed, how strongly, what is assumed, and what is not
covered. The Java and Python message libraries make none of these claims.

**This is a preview. It has not had an independent audit. Do not put it
in front of anything you cannot afford to lose.**

## Reporting a problem

Use GitHub's private vulnerability reporting on this repository
(Security → Report a vulnerability). Please do not open a public issue
for something exploitable. A way to make the monitor perform an effect
that the six guarantees below forbid is the most valuable report there
is; so is a mistake in what this file claims.

## What is claimed

For a system that validates, the reference monitor (`sag-runtime`) asks
its resource only for effects that are:

| | Guarantee | In short |
|---|---|---|
| G1 | Containment | within what the request's origin was granted |
| G2 | No escalation | within what the acting principal may do, and within every bound on the path to it |
| G3 | Injection containment | not past a gate that demands an integrity level the principal lost by reading untrusted data |
| G4 | Bounded release | not a flow to a sink below the data's level, except through a declared release, within its budget and no wider than declared |
| G5 | Approval integrity | backed, at each approval gate, by one signed approval for that exact action on that request, used once |
| G6 | Attribution | traceable to a request that its origin's principal signed |

The attacker these are meant to hold against controls every agent
completely, including its signing key: it can sign any message an agent
could sign. A prompt injection is a special case. (For what an agent can
carry in its own memory from one request to the next, see assumption 6.) The attacker does not
hold the keys of origins or approvers it is not, and does not control the
monitor.

## How strongly

| Claim | Evidence | Not established |
|---|---|---|
| G1, G2, G6 hold in the abstract model | proved in Lean 4, no axioms, rebuilt in CI (`formal/`) | that the Rust code is that model |
| G3, G4, G5 hold in the Rust model | exhaustive and random exploration of about 128,000 states; an independent replay of every run; about 170 faults injected into the model, each of which the tests must catch | a proof |
| The Rust model matches the proofs | the same properties checked on the Rust model's runs | a mechanical link |
| The monitor enforces the model | an attacker holding every agent key takes 10,000 random steps; the only append that ever happens is the approved one, once | a proof; anything outside the modelled interface |
| Signed evidence means what it says | a separately written verifier; every accepted artifact is replayed on the model and must be accepted there with the same bound | |
| Signatures | hybrid Ed25519 + ML-DSA-65 (FIPS 204), both halves required; RustCrypto implementations, cross-checked against a second ML-DSA implementation | side-channel resistance of those libraries; they are not ours and the ML-DSA crate is young |

"Tested" means what it says. A fault of a kind nobody thought to inject,
on a path nobody thought to explore, can be there.

## What is assumed

1. **Each signing key is held only by its principal.** An origin's key
   can start requests at that origin's full grant. An approver's key can
   approve. Nothing here protects a key at rest; `sagc keygen` writes a
   file readable by its owner and that is all.
2. **One monitor guards each resource, and nothing reaches the resource
   around it.** Two monitors for one system do not share state: an
   approval could be spent once at each.
3. **A monitor process is never replaced while anything it has seen is
   still live.** The monitor's memory is its state, and it is not saved.
   A new process knows nothing of the old one: evidence and approvals
   that have not expired can be presented to it again, and an approval
   already used could be used a second time. Until the monitor keeps a
   journal, replace a monitor only after everything signed before has
   expired, or raise the system's `VERSION`, which changes its digest and
   so voids every earlier signature.
4. **The clock handed to the monitor is right.** Expiry is only as good
   as the time.
5. **The resource does what it reports.** If it performs an action and
   reports failure, the model's books are wrong. An outcome it is unsure
   of should be reported as uncertain.
6. **A `per_request` principal really is made afresh for each request.**
   Injection containment and bounded release track what a principal has
   read. For a principal declared `instance per_request` they track it
   per request, on the understanding that whatever hosts the agent gives
   it no memory and no side channel from one request to the next. If
   that is not so, an agent can read secret or untrusted data on one
   request and act on it in another, and G3 and G4 do not hold for it.
   A principal is `long_lived` unless the system says otherwise, and for
   a `long_lived` principal the levels carry across requests. Agents on
   different principals that share memory outside the system are outside
   what is modelled in the same way.
7. **Approvers and endorsers are not the attacker's.** Validation
   refuses an approver that can itself invoke what its gate guards. It
   cannot tell whether the approver is a person or another agent. In the
   same way, a channel that `ENDORSES` makes its sender trusted: whatever
   that principal sends on counts as reviewed, even if what it received
   was not. An agent in that position that has been taken over gets
   untrusted material past any gate that demands the endorsed level.
   Gates that demand a signed approval are not affected.
8. **The system file says what you mean.** Validation catches a system
   that is malformed. It does not catch one that grants too much.
   `INVARIANT` lines are recorded, not yet checked.
9. **Labels on operations are right.** An operation with no `YIELDS` is
   taken to return public, trusted data. Injection containment and bounded
   release work from what each operation is declared to yield and accept.

## What is not covered

- **Covert channels**: timing, resource use, the order of events, and
  whether a request was refused.
- **What a release reveals, beyond what is declared.** A field release
  carries one number of the declared width and nothing else, and a
  release over a channel carries the fact that it was sent; both are
  counted per request, so the declared releases of a request add up to a
  known number of bits. Not measured: a release approved by a person,
  which reveals whatever that person approved; and anything an agent can
  signal through things that are not data, such as when it acts, which
  expiry it picks, or whether it acts at all (covert channels, above).
- **What an agent does with data inside its own level.** An agent allowed
  to read a ledger and call a model can send the ledger to that model.
- **Denial of service.** An agent can waste its own request's budget and
  the monitor's time. In particular, a reservation that can no longer be
  dispatched (its approval expired, or what its principal has read since
  now forbids it) keeps the approval or the release it holds until it is
  given up; nothing gives it up automatically.
- **The approver's judgement.** G5 says an approval is for one exact
  action and was signed by the approver. It does not say the approver
  read it. The `rendered_trusted` flag is a claim the approver signs.
- **Look-alike text.** System and evidence files may hold printable
  ASCII and, in strings and comments, letters and digits of other
  scripts; everything else is refused, including every invisible,
  blank, combining or reordering character we know of. Letters of
  different scripts that merely look alike (a Cyrillic `а`) are not
  told apart. Keep names and strings ASCII if that matters to you.
- **`sag-isolation`'s confinement of a machine.** The guarantees above
  cover its three gated steps: none is carried out without the approver's
  and the controller's signatures over that exact step. That the machine
  is then confined rests on the cloud's firewall and on rules the machine
  sets on itself, which are not part of what is claimed here and have not
  been run against a real project. Its README says what they do and do
  not cover; in particular, root on the machine can reach the cloud's
  metadata address, and DNS through the cloud's resolver is a channel
  no firewall rule closes: it is shut to the account tools run as, and
  open to the proxy's account and to root.
- **The Java and Python libraries, the demos and the benchmarks.**

## Dependencies that matter

`ed25519-dalek` and `ml-dsa` (RustCrypto) do the signatures. SHA-256, which
names systems and artifacts, is implemented in `sag-ir` and checked
against the FIPS 180-4 vectors.
The core crates (`sag-authority`, `sag-ir`, `sag-model`) depend on
nothing outside this repository and build without the standard library.
