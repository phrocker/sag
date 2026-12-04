# RFC-0001 (rev 3): SAG Authority Synthesis and Execution Model

> This is a copy of the working document, taken 2026-12-03 at its revision 54, so that the requirements the code cites are in the repository. The status of each milestone has moved on since parts of it were written: `docs/SHIP.md` says where things stand.

Dec 1, 2026 · Marc Parisi

Status: Proposed, revision 3. Revision 2 narrowed the RFC to milestones M0–M3 and mapped today's grammar onto the new model. Revision 3 separates invocation from carried authority, makes the transition model a first-class artifact, scopes approval to a single action, and resolves the eight further review findings (section 15). M0 can start now. No repository changes, tests or conformance claims are made by this RFC.

Review outcome, 2026-12-01: architecture accepted. M0 is complete and merged (pull request #15), and the R1 authority algebra is merged (pull request #16). Eight semantic requirements remain for M2 (six from the review, two on guarantees and cryptographic continuation) and are recorded in M2 semantic requirements, which governs where it differs from this RFC.

## 1. Thesis and scope

SAG evolves from an agent communication grammar into a system description and authority synthesis language. A system declares the maximum authority of every principal, the permitted channels and resource interfaces, and the gates governing transitions. Compilation produces a capability topology and executable enforcement artifacts. Agents are adversarial by default; their reasoning is not a security boundary.

Two principles hold throughout. First, a message is a request and never carries authority: the grammar expresses intent, the runtime establishes authority. Second, the question is not whether an agent can be trusted but which system states are reachable when it cannot be.

The model follows hardware synthesis. A system description is compiled to an authority netlist, a versioned, inspectable artifact that states who can reach what through which gates. Backends lower the netlist to an enforcement technology. What makes SAG more than a capability sandbox is that the topology is synthesized and checked before anything runs.

RFC-0001 covers four milestones only:

- M0: legacy corpus, inventory, workspace and CI.
- M1: Rust port of the legacy wire surface.
- M2: system grammar, authority algebra, executable transition model, authority netlist and static diagnostics.
- M3: a WASM runtime that conforms to the transition model, and a hostile demonstration with local lineage.

The remaining work moves to two later RFCs, so each can be accepted or rejected on its own:

| RFC | Covers | Formerly |
| --- | --- | --- |
| RFC-0002 | SAG's own signed artifact format, cross-boundary contexts, durable approval lifecycle, crash recovery | M4 |
| RFC-0003 | seL4 backend, the remaining mechanized proofs, backend refinement review | M5 proofs, M6 |

Non-goals for RFC-0001:

- No claim of PIC compliance.
- No operating system. The host OS stays trusted.
- No port of the Python-only orchestration layer (grove, tools, checkpoint, file state, accounting, tree, prompt builder).
- Mechanized proofs of guarantees G1, G2 and G6 only. Everything else is finite exploration and tests.
- No timing or resource side-channel guarantee.

## 2. Legacy baseline and Rust port

The legacy baseline is release 1.2.3, the first release with correct operator precedence. Rust becomes the canonical implementation of the legacy wire surface once differential tests pass against that baseline.

**Corpus.** No language-neutral corpus exists today; the only fixtures are Python (`bench/fixtures/conversations.py`). M0 creates one under `corpus/` as plain files: input text, expected AST as JSON, expected minified output. Every case carries one tag:

- `normative`: all implementations must agree, and Rust must match.
- `bug-compatible`: current behavior is wrong but relied on; Rust matches it in the legacy profile only.
- `undefined`: implementations may differ; Rust rejects the input.

**What is ported.** The wire surface only:

| Ported to Rust | Stays in Java/Python |
| --- | --- |
| Lexer, parser, AST (`SAG.g4`, model classes) | Grove orchestrator and agent runners |
| Minifier (serialization) | Tools and safety policy |
| Expression evaluator | Checkpoint, file state, accounting |
| Schema registry and validator | Tree engine, prompt builder |
| Correlation header handling | Knowledge engine and fold engine (runtime state) |

Java and Python are not at parity today: the modules in the right-hand column have no Java counterpart. The README's parity claim is corrected in M0 to cover the wire surface only.

**Known porting hazards.** Each becomes a tagged corpus case in M0. The first three are read from the source and must be confirmed by execution.

- Both expression evaluators strip all whitespace before re-parsing, which appears to alter string literals that contain spaces.
- `IDENT` allows `-` and `.`, so `x-1` lexes as one identifier and not as subtraction.
- Literal keywords (`H`, `A`, `Q`, `v`, `DO`) take precedence over `IDENT`, so they cannot be used as identifiers.
- `BECAUSE` reasons are stored as text and re-parsed at validation time. A string reason containing an operator character is treated as an expression.
- Numbers have no sign. Float formatting differs between Java and Python and is special-cased in the Python minifier.

**Parser.** A handwritten lexer and recursive-descent parser that reproduces ANTLR's longest-match and rule-order behavior. This is confirmed or replaced at M0 exit, after the inventory.

**Workspace.** Crates for RFC-0001: `sag-syntax`, `sag-protocol`, `sag-system`, `sag-authority`, `sag-ir`, `sag-analysis`, `sag-compiler`, `sag-runtime`, `sag-wasm`, `sag-cli`. `sag-pic` and `sag-sel4` are created by their own RFCs. `sag-authority` and `sag-ir` stay `no_std + alloc` and must not depend on `sag-pic`. The parser stays independent of authorization: parsing a message never conveys authority.

Revision 3 adds `sag-model`: the executable transition semantics of section 5. It depends only on `sag-authority` and `sag-ir`, is `no_std + alloc`, and contains no networking, WASM, database or credential code. The analysis, the compiler's checks and the runtime all take their expected behavior from it.

**License.** Add a root `LICENSE` in M0, before any code is imported. The git history as of 2026-12-01 shows one human author (Marc Parisi) plus dependabot, so no third-party contributor consent is needed. The Java side declares no license today: `pom.xml` has no license entry and the sources carry no headers. Proposed: MIT, matching `python-sag/LICENSE`. The copyright holder is Marc Parisi as an individual, as the Python license states; the Java package name does not indicate company ownership.

## 3. Strict execution profile

The strict profile reuses the legacy message syntax and changes what each element means. A message is a request; it never carries authority. Authority comes only from the runtime-owned context of the sending instance.

The strict runtime rejects any message that does not arrive on a compiled channel from an authenticated instance. There is no fallback to legacy handling. The legacy sanitizer (parse, routing, schema, guardrail) is a validation aid and is not a security boundary; the README is corrected in M0 to say so.

**Profile selection.** The profile is a property of the endpoint, fixed in the compiled manifest. It is never inferred from message content: not from the header version, not from the statements used. A strict endpoint has no legacy mode to fall into, and a legacy endpoint is never bound to a resource adapter.

| Legacy element | Today | Strict profile |
| --- | --- | --- |
| Header `src=` | Self-asserted; checked for registry membership | Ignored for authorization. The runtime uses the instance identity and rejects a mismatch. |
| Header `dst=` | Self-asserted | Must name a channel compiled for the sender, else rejected. |
| Header `ts=`, `ttl=` | Parsed, not enforced | Advisory. Expiry comes from the runtime context and trusted time. |
| Header `corr=` | Threading | Diagnostic only. Lineage is runtime-maintained. |
| `DO verb(args)` | Schema-validated if registered | The verb must be listed in the channel's `ALLOW DO`. An effect needs a `BIND` to a `RESOURCE` operation and all its gates. |
| `P:` policy clause | Parsed, never enforced | Rejected in v0. |
| `PRIO=` | Parsed | Scheduling hint. Never affects authorization. |
| `BECAUSE` | Sender-authored precondition; fails open | Untrusted justification, logged. Never evaluated as a gate. |
| `Q` query | Expression | Allowed only as a bound read operation on a declared resource. |
| `A` assert | Sets a path | Rejected in v0. State changes go through declared operations. |
| `IF/THEN/ELSE` | Parsed | Rejected in v0. Branching happens inside the guest. |
| `EVT` | Event | Allowed if the channel lists it. Carries the sender's flow labels. |
| `ERR` | Error | Allowed. Treated as guest text, so it carries the sender's flow labels. |
| `KNOW`, `SUB`, `UNSUB` | Shared knowledge store | Allowed only as operations on a declared knowledge `RESOURCE`. Subject to flow analysis. |
| `FOLD`, `RECALL` | Context compression | Allowed only against a per-instance fold store. `STATE` payloads are guest text. |

Verb schemas move into the system description: a `VerbSchema` entry becomes an `OP` signature on a `RESOURCE` or a message type on a `CHANNEL`. An unknown verb fails compilation or dispatch.

## 4. Threat model

**Attacker.** Attackers control guest code, model output, message payloads, scheduling requests and all guest-visible state. They may replay requests, substitute identities, invoke deputies, collude, exhaust resources and send malformed input. They may also:

- Speak the legacy profile to a strict runtime to bypass enforcement (downgrade).
- Plant content in persistent stores (knowledge, fold, ledger records) so that a later, more privileged request acts on it.
- Draft an action that reads as benign to an approver but encodes something else.

**Trusted base.** Boot and deployment roots, the isolation substrate, the compiler and artifact validator, the trusted loader, the identity issuer, the gate implementations, the resource adapters, the approval renderer, the intent log and the cryptographic implementations. The host OS is trusted in this RFC.

**Integrity is in scope.** The primary threat from an adversarial agent is untrusted input steering a privileged action. Confidentiality alone does not cover it. Section 10 defines integrity labels, and gates may require a minimum integrity level.

**The model call is a resource.** Inference sends everything the domain knows to a provider. It is declared as a `RESOURCE` with a confidentiality clearance like any other outgoing channel. A domain whose label exceeds that clearance cannot call the model.

**Outside the guarantee.** Host compromise, physical attacks, timing and resource side channels, and other unmodeled covert channels. Authorized malicious actions remain possible: an approver who approves a harmful action has authorized it.

## 5. Authority semantics

Authority is a set of permitted concrete actions, not a list of method names. Let P be principals, R resource instances, O typed operations, and U the universe of privileges: triples of resource, operation and parameter constraint.

**Three kinds of authority.** Revision 2 used one set for two different things, which made the ledger example unsatisfiable: a lineage that passed through `Analyst` could never reach `Ledger.append`. They are now separate.

| Kind | Meaning | Declared by | Symbol |
| --- | --- | --- | --- |
| Origin authority | The most a lineage can ever do | `ORIGIN ... GRANT` | G(o) |
| Invocation capability | Operations a principal can itself invoke | `BIND` | I(p) |
| Carried authority | Rights that may pass along a channel to the next principal | `FORWARD` inside `CHANNEL` | K(c) |

A principal may carry a right it cannot invoke. `Analyst` carries the conditional right to append and hands it to `Writer`; only `Writer` can exercise it, and only through the gate.

**Resources and parameters.** A resource instance is declared at build time and is finite: `Ledger` is one instance. Values such as `AccountId` are parameters, not resources, and may be created at runtime. Authority over them is expressed as a parameter constraint.

**Constraint language (v0).** A parameter constraint is a conjunction of atoms, one of four kinds:

| Atom | Example | Intersection | Subset test |
| --- | --- | --- | --- |
| Equality | `account == "acct-7"` | Equal or empty | Equal |
| Finite set | `account in {a, b, c}` | Set intersection | Set inclusion |
| Integer range | `amount in [0, 500]` | Range overlap | Range containment |
| Path prefix | `key startswith "team/x/"` | Longer prefix or empty | Prefix of prefix |

Nothing else is accepted in v0. No regular expressions, no arithmetic between parameters, no negation. The compiler rejects any other predicate.

**Execution context.** Each context holds origin, current principal, lineage identifier, predecessor commitment, authority bound, deployment digest, runtime incarnation, expiry and revocation epoch. Contexts are runtime-owned and cannot be constructed by a guest. In this RFC all contexts are local handles, unforgeable under the isolation assumptions. Cross-boundary contexts are RFC-0002.

**Origination, continuation and invocation.** A lineage starts at a declared origin o with context x₀. A continuation over channel c produces context x′ from x. Principal p may perform action a in context x only if a is admissible:

```latex
\begin{aligned}
A(x_0) &= G(o) \\
A(x') &\subseteq A(x) \cap K(c) \\
\mathrm{admissible}(p, x, a) &\iff a \in A(x) \cap I(p) \;\wedge\; \mathrm{valid}(x) \;\wedge\; \mathrm{gates}(a)
\end{aligned}
```

The deputy property follows directly: a principal with broad I(p) can use only the part that the incoming lineage also holds.

**Conditional rights.** A privilege granted `VIA Gate` is a conditional right. It is carried with its gate attached. A `FORWARD` may add gates and may never remove one.

**Carrying is not dropping.** A right absent from K(c) is dropped at that hop and cannot be recovered by any descendant. A right present in K(c) is carried whether or not the receiver can invoke it. The compiler warns on a carried right that no reachable principal can invoke, and on a `BIND` that no origin can ever supply.

**Branches and joins.** Authority dropped in a branch cannot reappear in its descendants. A join intersects the authority bounds of its inputs. Two branches with disjoint authority therefore join to no authority; this is intended in v0, and the compiler warns when a declared join is statically empty. Flow labels at a join combine differently: confidentiality takes the higher label and integrity the lower (section 10).

**Requests.** Independent requests never share ambient authority. They may still share data through persistent resources, which is why stored data carries integrity labels.

**Context validity.** valid(x) holds when the context is unexpired, its revocation epoch is current, its deployment digest matches and its runtime incarnation matches. It is checked before every privileged effect: every invocation, gated or not, every continuation and every declassification. Expiry uses the host's monotonic clock, read only by the runtime. There is one revocation epoch counter per deployment.

**Transition model.** SAG's security semantics are an abstract state machine, implemented in `sag-model`. This is the executable specification; the compiler's checks, the model explorer and the runtime derive their behavior from it.

| Symbol | Represents |
| --- | --- |
| D | Active execution domains |
| C | Capability distribution: G, I and K from the netlist |
| L | Execution lineages, their authority bounds and security labels |
| G | Gate configuration |
| R | Abstract resource state, including labels on stored data |
| N | Approval nonces and declassification budgets |
| E | Deployment digest, revocation epoch, runtime incarnation and clock |

```rust
pub enum Transition {
    Originate(Origination),
    Instantiate(Instantiation),
    Continue(Continuation),
    Attenuate(Attenuation),
    Join(Join),
    Invoke(Invocation),
    Approve(Approval),
    Declassify(Declassification),
    Revoke(Revocation),
    AdvanceTime(Tick),
    Crash,
    Terminate(Termination),
}

pub fn step(state: &SystemState, event: Transition) -> Result<SystemState, Violation>;
```

| Transition | Effect | Rejected when |
| --- | --- | --- |
| Originate | Starts a lineage with A = G(o) | Origin undeclared or unauthenticated |
| Instantiate | Loader creates a domain from a template with fresh labels | Template undeclared; instance limit reached |
| Continue | Child context gets a bound within A ∩ K(c) and the sender's labels | No such channel; verb not allowed; channel does not accept the label; context invalid |
| Attenuate | Narrows a context's bound | New bound is not a subset |
| Join | Intersects bounds; confidentiality takes the higher label, integrity the lower | Contexts differ in deployment or incarnation |
| Invoke | Performs a resource operation and updates resource state and domain labels. If gated, consumes the approval nonce in the same step | Action not admissible; resource does not accept the label |
| Approve | Approver issues an approval bound to one action | Approver unauthenticated; not produced by the trusted renderer |
| Declassify | Releases through a declared declassifier and decrements its budget | Undeclared release; budget exhausted; context invalid |
| Revoke | Advances the revocation epoch | Caller is not the deployment root |
| AdvanceTime | Moves the clock forward; expired contexts and approvals become invalid | Time would move backward |
| Crash | Starts a new incarnation; all contexts and approvals become invalid; open intents become uncertain | Never |
| Terminate | Removes a domain and its contexts | Domain unknown |

The model is deterministic: time, crashes and scheduling enter only as events. Every privileged effect in a runtime corresponds to exactly one accepted transition. Approval consumption is deliberately not a separate transition, because separating it from the effect would break atomicity.

## 6. Approval

v0 has one approval mode: an approval consumes a conditional right that the principal already holds. A `BIND ... VIA Gate` declares the right; the approval satisfies the gate once. Approval never raises a principal's authority bound.

Approval-originated grants, where an approver confers authority the principal did not hold, are deferred to RFC-0002. They are a new origin with an explicit causal link, not an attenuating continuation, and PIC draft 0.2 classes them as an authorized relaxation (section 11).

**Scope of an approval.** An approval makes one action admissible at one gate. It is not an endorsement of the domain. The proposing domain's integrity label, its memory, its stored knowledge and its later actions are unchanged. Data written by the approved action keeps the integrity label of the domain that proposed it; v0 has no mechanism that raises the integrity of content.

**Approver.** The approver is a declared `PRINCIPAL` with its own identity root. Approvals reach a gate only through a declared approval channel.

**Binding.** An approval is a record that binds the digest of the canonical action bytes (section 8), resource, operation, parameters, requesting principal, lineage identifier, approver identity, deployment digest, runtime incarnation, nonce and expiry. A change to any of these invalidates it. Every approval has a maximum lifetime declared on its gate.

**Trusted rendering.** The approver sees a rendering produced by a trusted component from the same canonical bytes that are bound. Guest-authored text, including `BECAUSE`, is shown as untrusted and visually separate. A gate rejects an approval that was not produced through the trusted renderer.

**Consumption.** A gated effect happens at most once per approval. The runtime follows a fixed order:

1. Append an intent record (nonce, action digest, lineage) to the intent log, an append-only host file.
2. Mark the nonce spent.
3. Call the adapter with the nonce as idempotency key.
4. Append the outcome to the intent log.

| Adapter result | Nonce | What happens next |
| --- | --- | --- |
| Success | Spent | Outcome recorded; the receipt is returned to the guest |
| Definite refusal | Spent | Outcome recorded; a new approval is needed to try again |
| Timeout or unknown | Spent | The runtime retries with the same key until a definite result or the approval's expiry, then records the outcome as uncertain |

An adapter bound behind an approval gate must honor idempotency keys and remember each key at least until the approval's expiry plus a declared clock margin. The compiler rejects a gated binding to an adapter that does not declare this.

**Crash.** A restart begins a new runtime incarnation, so every outstanding context and approval is invalid. A crash does not undo an external effect. On restart the runtime lists every intent without an outcome as uncertain and does nothing further; resolving them is an operator task, using the idempotency key to query the adapter. Automated recovery is RFC-0002.

## 7. Illustrative system syntax (not finalized)

The system grammar is versioned separately from the message grammar. This example adds an origin, carried authority, an approver, the model call and flow labels to the first draft's ledger.

```
SYSTEM LedgerOS VERSION 1;

LABEL CONFIDENTIALITY public < internal < ledger;
LABEL INTEGRITY untrusted < reviewed < approved;

PRINCIPAL Operator { identity external root OpsIdP; ambient none; }
PRINCIPAL Analyst  { identity measured; ambient none; instance per_request; }
PRINCIPAL Writer   { identity measured; ambient none; instance per_request; }
PRINCIPAL Approver { identity external root OpsIdP; ambient none; }

RESOURCE Ledger {
  OP read(account: AccountId) -> Record    YIELDS ledger, untrusted;
  OP append(account: AccountId, entry: Entry) -> Receipt  ACCEPTS ledger;
}
RESOURCE Model {
  OP complete(prompt: Text) -> Text        ACCEPTS ledger  YIELDS untrusted;
}

ORIGIN Operator -> Analyst {
  GRANT Ledger.read    WHERE account in {"acct-7", "acct-9"};
  GRANT Ledger.append  WHERE account in {"acct-7", "acct-9"} VIA CommitGate;
  GRANT Model.complete;
}

CHANNEL Analyst -> Writer {
  ALLOW DO propose(account: AccountId, entry: Entry);
  FORWARD Ledger.append VIA CommitGate;
  ACCEPTS ledger;
}
CHANNEL Approver -> CommitGate { ALLOW APPROVE; RENDER trusted; }

BIND Analyst -> Ledger.read;
BIND Analyst -> Model.complete;
BIND Writer  -> Ledger.append VIA CommitGate;

GATE CommitGate {
  REQUIRE approval.bound_to_action;
  REQUIRE approval.rendered_trusted;
  APPROVAL LIFETIME 15m;
  CONSUME approval;
}

INVARIANT Analyst NEVER DIRECT Ledger.append;
INVARIANT Analyst NEVER CAUSES Ledger.append WITHOUT CommitGate;
INVARIANT ledger NEVER FLOWS_TO public;
```

Notes on the example:

- The lineage starts at `Operator` with read, model and conditional append authority. `Analyst` can invoke read and the model. It carries the conditional append right to `Writer` and cannot invoke it. `Writer` can append only with that carried right and a consumed approval.
- Remove the `FORWARD` line and `Writer` can never append on this lineage, with or without approval. Remove the `GRANT Ledger.append` line and the same holds for every lineage from this origin.
- This example builds. Lowering `Model` to `ACCEPTS internal` makes the build fail, because `Analyst` reads `ledger`-labeled data and is bound to the model.
- `NEVER DIRECT` excludes only direct binding. `NEVER CAUSES ... WITHOUT` is the end-to-end form and is checked over the reachability graph.
- Non-expansion of authority on continuation is a property of the semantics (section 12). It is not a user-declared invariant, so it has no syntax.
- Context validity is checked before every privileged effect, so gates do not list it.
- `REQUIRE` accepts only built-in predicates in v0: `approval.bound_to_action`, `approval.rendered_trusted` and `integrity.at_least(<level>)`. User-defined gate predicates are rejected.

## 8. Instantiation and compilation

**Instantiation.** Build-time declarations establish accepted identity roots, workload identities, interface bindings and instance limits. At runtime the trusted loader verifies measurements and launch provenance and binds a fresh instance identity to the isolated domain. Measurements identify code, not its benevolence. Only the loader instantiates declared templates; no guest creates principals or changes topology. Deployment updates use signed, versioned manifests through an explicit update path. Rollback protection is required for production and is out of scope for the M3 demonstration.

**Pipeline.**

1. Parse.
2. Resolve names and types.
3. Normalize to authority IR.
4. Compute conservative reachable authority and information flow, as two separate analyses.
5. Check invariants.
6. Lower to the backend.
7. Validate emitted artifacts.
8. Package a deterministic manifest with hashes.

The compiler fails closed on unresolved names, unknown operations, unsupported constraints and backend features the backend cannot enforce. The IR contains principal templates, resource interfaces, initial capability distribution, channels, gate references, flow labels, spawn bounds and transition rules. The compiler is trusted in this RFC.

**Authority netlist.** The normalized IR is a first-class artifact, the authority netlist: a versioned, canonically serialized file with its own schema version and hash. It holds everything the transition model needs as C and G, the normalized invariant declarations themselves, and nothing backend-specific. The CLI binary is `sagc`:

| Command | Does |
| --- | --- |
| `sagc check ledger.sag` | Parse, resolve and type-check |
| `sagc synthesize ledger.sag` | Produce `ledger.netlist` |
| `sagc inspect ledger.netlist` | Print principals, origins, channels, carried rights, gates and flows |
| `sagc verify ledger.netlist` | Re-run every invariant and flow check from the netlist alone, without the source |
| `sagc build ledger.sag --target wasm` | Synthesize, verify, lower and package |

**Backend enforcement contract.** A backend consumes a netlist and publishes a contract: which netlist features it enforces, by what mechanism, and what it assumes. The manifest records the backend and its contract version. Backends are not assumed equivalent; the WASM contract in this RFC states that the host OS is trusted.

**Canonical serialization.** Proposed: deterministic CBOR as defined in RFC 8949 section 4.2, for action bytes, approvals and manifests. The legacy minifier is not canonical; float formatting already differs by language. All maps in the authority and IR crates use ordered containers so output does not depend on hash order. This choice is confirmed at M2 exit, and the manifest-determinism test runs on at least two host platforms.

## 9. WASM runtime

The first and only backend in this RFC runs each principal instance as a WASM guest with no ambient WASI filesystem, network, environment or inherited handles.

**What the guest is.** The guest is the agent's control logic: it builds prompts, parses model output and emits SAG messages. The model is not in the guest; it is a host resource reached through a generated import. For M3 the guests are small Rust programs compiled to WASM, including deliberately hostile ones. Running the existing Python agents as guests is out of scope.

**Host imports.** The guest sees only typed imports generated from the system description. The host validates every argument and binds the invocation context outside guest memory. Each instance has memory, fuel and wall-clock limits. Raw sockets and broad database credentials are never guest capabilities.

**Engine.** Candidate: Wasmtime, for its fuel metering and epoch interruption. The choice is confirmed at M3 entry after an isolation and metering review.

**Resource adapters.** An adapter holds the real credential, so it is where a bypass would live. Three controls replace the first draft's bare requirement:

- The compiler generates each adapter's trait and argument validation from its `RESOURCE` declaration. An adapter implements only the declared operations.
- An adapter receives the validated context and the canonical action bytes, never raw guest input.
- An adapter conformance kit ships with `sag-runtime`. It checks that undeclared operations are unreachable, that out-of-constraint parameters are refused, and that idempotency keys are honored where declared.

**Gates.** Gates are implemented in the runtime, not by users. A `GATE` block selects from the built-in predicates listed in section 7. A backend that cannot enforce a selected predicate rejects the build.

## 10. Information flow

Every domain carries two labels: confidentiality and integrity. Both are tracked at domain level, which is conservative.

**Confidentiality.** Each label dimension is a total order in v0, so "higher" and "lower" are always defined; the compiler rejects a partially ordered label declaration. Reading labeled data raises the domain's label. An outgoing channel or resource must accept that label, or the flow must pass through a declassifier. Arbitrary guest text is assumed to contain everything the domain has read. Logs, errors, shared storage, IPC and the model call are all in the modeled graph.

**Integrity.** Reading data lowers the domain's integrity to the lowest level it has read. Model output is `untrusted`. Data read from a persistent resource carries the integrity it was written with. A gate may require a minimum integrity with `integrity.at_least`. An action proposed by a domain below that level can reach a privileged resource only through an approval gate. The approval admits that one action (section 6); it does not raise the integrity of the domain or of the data the action writes.

**Per-request instances.** Domain-level labels only rise in confidentiality and fall in integrity, so a long-lived agent soon cannot talk to anyone. Principals default to `instance per_request`: a fresh instance with fresh labels for each incoming request. A long-lived principal must be declared explicitly, and the compiler warns that its labels are sticky.

**Declassification.** A release is an authorized disclosure operation, the `Declassify` transition, not a type filter. Each declassifier is declared for one principal, one source label, one destination and one payload shape, and carries a budget. Every release is attributed to a lineage and logged. v0 ships two kinds, both trusted runtime components and neither guest-programmable:

| Declassifier | Releases | Disclosure limit |
| --- | --- | --- |
| Typed field release | Named fields of a declared record type; each field a boolean, an enumeration or a bounded integer | A declared number of releases per lineage, default 1. The compiler computes the bits per release from the field types and records the total in the netlist |
| Human release | Any payload, through the approval path with trusted rendering | One approval per release |

A typed release bounds how much can leave; it does not stop a guest from encoding sensitive information in the value it releases. The netlist states the bound so a reviewer can accept or reject it.

**Enforcement in this RFC.** M2 delivers the static analysis: a build fails if a prohibited flow is reachable. M3 delivers runtime label tracking at domain level in the WASM host. Authority reachability and data-flow reachability stay separate analyses. Timing and resource side channels are excluded and documented.

## 11. PIC boundary

PIC integration is RFC-0002. This RFC fixes only the interface that lets it plug in later, and makes no PIC compliance claim.

**Interface.** `sag-runtime` defines a lineage provider trait: given an incoming request, return a validated authority context or fail closed. M3 ships one implementation, trusted runtime-maintained local lineage. RFC-0002 adds an implementation over SAG's own signed artifacts, in a crate that replaces the planned `sag-pic`. Local lineage is not labeled PIC-compliant.

**State of PIC as read on 2026-12-01.**

- The [PIC formal model](https://pic-protocol.org/formal-model/) is credited to Nicola Gallo. The specification set is at draft 0.2, and the model has Lean 4, Tamarin and ProVerif proof artifacts.
- The research record names conservative joins and irreversible branch-local drop. The specification covers grants as authorized relaxations (table below).
- The [implementations page](https://pic-protocol.org/specification/implementations/) says only the formal model and the specification define PIC, and that being listed does not make an implementation compliant.
- [pic-rust](https://github.com/pic-protocol/pic-rust) is labeled Experimental, is Apache-2.0, and its `pic-continuity` crate implements PIC Profile 0.2.

**Check of section 5 against PIC draft 0.2.** The four mapping questions were checked against the specification text at pic-spec commit 3f10aa4 (2026-10-26): the [core specification](https://github.com/pic-protocol/pic-spec/blob/main/draft/0.2/pic-spec.md), the [Prover and Verifier specification](https://github.com/pic-protocol/pic-spec/blob/main/draft/0.2/pic-prover-verifier-spec.md) and the [COSS Evidence Record specification](https://github.com/pic-protocol/pic-spec/blob/main/draft/0.2/coss-evidence-record-spec.md). The Lean sources and the papers were not read. No conflict was found, so nothing is pending with upstream before M2.

| Question | What PIC draft 0.2 says | Effect on SAG |
| --- | --- | --- |
| Can a principal carry a right it cannot invoke? | A hop's authority is bounded only by its predecessor's; it is kept or attenuated. Whether the authority permits a concrete operation is a separate access-control decision, outside PIC | Consistent. K(c) is an attenuation at the hop; I(p) is the access-control side |
| Is "never forwarded" different from "dropped"? | No. A removed operation cannot reappear later in the same continuity | Consistent with section 5 |
| How do joins behave? | The child is no more permissive than every parent; for sets, a subset of the intersection | Same rule. Profile 0.2 itself allows exactly one predecessor, so joins need the COSS record or a later profile |
| Are approval-originated grants a continuation? | No. A grant, composition, endorsement or declassification is an explicit, separately authorized relaxation, and the ordinary bound restarts after it | Matches the deferral in section 6. SAG's `Declassify` is also a relaxation in PIC's terms |

**Consequences for RFC-0002.**

- **Owner decision, 2026-12-01: PIC is a guide, not the solution.** SAG defines its own signed artifact format in RFC-0002 and takes no dependency on PIC's formats, profiles or libraries. No PIC compliance claim is planned.
- What SAG takes from PIC is the shape of the invariants: predecessor linkage, non-expansion at every ordinary step, and relaxation (grants, declassification, cross-lineage composition) as a separate, explicitly authorized step.
- SAG's format must carry what PIC's Profile 0.2 does not: joins with several predecessors, gates as part of a privilege, and the netlist digest as the root of what a verifier trusts.
- Single consumption stays outside the artifact, in trusted state. Profile 0.2 does not define it either, and no signature scheme can.
- SAG's proofs are its own. G1, G2 and G6 are proved in M2 over SAG's model; PIC's Lean 4 formalization is reference material, not a proof obligation.
- One reading remains an inference, not a quotation: that consuming a conditional right through an approval is an ordinary continuation, because the right was already in the lineage. SAG's own proof of G1 settles it for SAG.

## 12. Verification and acceptance tests

**Properties of the model.** For all modeled reachable states:

- Every privileged effect is attributable to a live authenticated origin and a permitted transition.
- Ordinary continuations never expand authority.
- Guest domains cannot manufacture capabilities or rewrite topology.
- Cross-context substitutions fail.
- No modeled prohibited flow exists, for confidentiality or integrity.

**Method in this RFC.** The transition model of section 5 is written and implemented in `sag-model` during M2, before any preservation argument. M2 checks the properties by exhaustive exploration of small systems and by property tests on `step`. M3 checks the runtime against the model by trace replay: the runtime records every privileged effect as a transition, and the recorded trace must be accepted by `step` with the same resulting labels and bounds. Trace replay is evidence of conformance, not a refinement proof; M3 lists the remaining refinement obligations as an explicit document. Guarantees G1, G2 and G6 are proved in M2 (M2 tab, R7); the rest of the mechanization is RFC-0003.

**Acceptance tests.** Each test names its milestone. Tests phrased as "cannot" run against a named attack corpus kept in `examples/hostile/`; passing means no case in the corpus succeeds, not that none exists.

| # | Test | Milestone |
| --- | --- | --- |
| 1 | Corpus round-trips across Java, Python and Rust for every `normative` case | M1 |
| 2 | Every `bug-compatible` case is matched by the Rust legacy parser | M1 |
| 3 | The strict syntactic validator rejects `P:`, `A`, `IF` and every `bug-compatible` case. No runtime is involved | M1 |
| 4 | Unknown operations and undeclared channels fail compilation | M2 |
| 5 | Predicates outside the v0 constraint language reject the build | M2 |
| 6 | A partially ordered label declaration rejects the build | M2 |
| 7 | Identical canonical inputs produce byte-identical netlists and manifests on two host platforms | M2 |
| 8 | `sagc verify` reproduces every invariant and flow result from the netlist alone | M2 |
| 9 | A statically reachable prohibited flow fails the build, including a flow to the model resource | M2 |
| 10 | Unsupported backend constraints reject the build | M2 |
| 11 | Exhaustive exploration of the LedgerOS model at small bounds finds no violation of the properties above | M2 |
| 12 | Model: `Writer` appends only when the lineage carries the conditional right and an approval is consumed; without the `FORWARD` or the `GRANT`, never | M2 |
| 13 | Model: a right not forwarded on a channel is absent downstream and is not restored; joins do not expand authority | M2 |
| 14 | Model: a deputy with broad invocation capability cannot use it for a narrower incoming lineage | M2 |
| 15 | Model: an approval leaves the proposing domain's labels and the written data's integrity unchanged | M2 |
| 16 | Model: a revoked or expired context blocks ungated operations and continuations as well as gated ones | M2 |
| 17 | Every runtime trace of the demonstration replays through `step` without divergence | M3 |
| 18 | A legacy message sent to a strict endpoint is rejected; no message content changes an endpoint's profile | M3 |
| 19 | A spoofed `src=` header is rejected | M3 |
| 20 | Hostile guests in the corpus cannot open a socket or filesystem handle | M3 |
| 21 | Forged principal or context handles and cross-request substitution fail | M3 |
| 22 | Replayed, expired, modified or wrong-recipient approvals fail | M3 |
| 23 | An approval not produced by the trusted renderer fails | M3 |
| 24 | Concurrent use of one approval commits once | M3 |
| 25 | An adapter timeout followed by retries with the same key commits at most once, and the outcome is recorded | M3 |
| 26 | After a crash between intent and outcome, the new incarnation rejects all earlier contexts and approvals and lists the intent as uncertain | M3 |
| 27 | Canary values read from a labeled resource do not appear in public imports, logs, errors or prompts to a model below their label | M3 |
| 28 | A declassifier refuses a release beyond its declared budget | M3 |
| 29 | An action proposed after reading `untrusted` data cannot reach a resource gated on integrity without approval | M3 |
| 30 | Content planted in a persistent store by one request keeps its integrity label when a later request reads it | M3 |
| 31 | An adapter fails the conformance kit if it exposes an undeclared operation or ignores idempotency keys | M3 |
| 32 | Fuel, memory and time exhaustion terminate the instance and grant no authority | M3 |

## 13. Milestones

Each milestone ends when its exit criteria hold. M1 and M2 do not depend on each other and can run in parallel after M0.

| Milestone | Delivers | Exit criteria |
| --- | --- | --- |
| M0 | Tagged corpus at the 1.2.3 baseline; grammar and module inventory; Cargo workspace and CI; root LICENSE; corrected README claims | Corpus passes on Java and Python; every porting hazard in section 2 has a tagged case; parser approach confirmed |
| M1 | `sag-syntax`, `sag-protocol`: lexer, parser, AST, minifier, expression evaluator, schema validation, strict syntactic validator | Tests 1 to 3 pass |
| M2 | `sag-system`, `sag-authority`, `sag-ir`, `sag-model`, `sag-analysis`, `sag-compiler`, `sag-cli`: system grammar, constraint algebra, authority netlist, transition model, reachability and flow analysis, diagnostics | Tests 4 to 16 pass; requirements R1 to R8 in the M2 tab met with their tests; G1, G2 and G6 proved and the proofs built in CI; canonical serialization confirmed |
| M3 | `sag-runtime`, `sag-wasm`: runtime conforming to the model, local lineage, gates, approval path with trusted renderer and intent log, declassifiers, adapter kit, WASM enforcement contract, LedgerOS demonstration with hostile guests | Tests 17 to 32 pass; refinement obligations document written |

## 14. Decisions

The first draft listed these as open. Each now has a resolution or a named point where it closes. Nothing is left unassigned.

| Item | Resolution | Closes |
| --- | --- | --- |
| Scope of this RFC | M0 to M3 only | Decided here |
| Legacy baseline | Release 1.2.3 | Decided here |
| What is ported | Wire surface only (section 2) | Decided here |
| Legacy sanitizer status | Not a security boundary; README corrected | M0 |
| Root license | MIT proposed; sole human author confirmed from git history | M0 |
| Copyright holder | Marc Parisi, as an individual | Decided here |
| Parser | Handwritten lexer and recursive descent, proposed | M0 exit |
| Profile selection | Fixed per endpoint in the manifest; never from message content | Decided here |
| Authority kinds | Origin, invocation and carried authority are separate (section 5) | Decided here; checked against PIC draft 0.2 |
| Constraint language | Four atom kinds (section 5) | Decided here |
| Label structure | Total order per dimension | Decided here |
| Transition model | Twelve transitions in `sag-model` (section 5) | Decided here; implemented M2 |
| Approval mode | Consume a conditional right only; scoped to one action | Decided here |
| Approval consumption | At most once; intent log; same-key retry; uncertain outcomes recorded | Decided here; implemented M3 |
| Non-expansion invariant | A property of the semantics, not user syntax | Decided here |
| Gate predicates | Closed built-in set | Decided here |
| Declassification | Authorized, budgeted, logged release | Decided here; implemented M3 |
| Authority netlist | Versioned compiler artifact with `sagc` commands | Decided here; implemented M2 |
| Canonical serialization | Deterministic CBOR, proposed | M2 exit |
| Trusted time | Host monotonic clock, runtime-read only | Decided here; implemented M3 |
| Revocation and expiry | Checked before every privileged effect | Decided here; implemented M3 |
| WASM engine | Wasmtime, candidate | M3 entry |
| Crash handling | New incarnation voids contexts and approvals; open intents listed as uncertain | Decided here; implemented M3 |
| Automated crash recovery | Deferred | RFC-0002 |
| Approval-originated grants | Deferred pending PIC mapping | RFC-0002 |
| Artifact format | SAG defines its own artifact format; PIC is a guide, not a dependency (owner decision, 2026-12-01) | RFC-0002 |
| Cross-boundary contexts | Deferred | RFC-0002 |
| Rollback protection | Required for production; not in the M3 demonstration | RFC-0002 |
| seL4 platform and verification configuration | Deferred | RFC-0003 |
| Mechanized proofs | G1, G2 and G6 pulled forward to M2 (owner decision, 2026-12-01); the rest deferred | RFC-0003 |

Names, crate layout and syntax in this RFC remain proposals until the milestone that confirms them.

## 15. Disposition of the revision 2 review

All nine checklist items and all eight findings from the review of revision 2 are resolved in this revision. Where this revision departs from the review's proposal, the last column says how.

| Review item | Where resolved | Difference from the review's proposal |
| --- | --- | --- |
| Invocation versus continuation authority | Section 5, section 7 | `FORWARD` sits inside `CHANNEL`. An `ORIGIN` declaration is added, since neither revision 2 nor the review said where lineage authority begins |
| Action-scoped endorsement | Section 6, section 10 | Written data also keeps the proposer's integrity; nothing in v0 raises content integrity |
| Abstract state machine and vocabulary | Section 5 | Twelve transitions. `ConsumeApproval` is folded into `Invoke` to keep consume-and-act atomic. `Endorse` and `Delegate` are omitted because v0 has neither. `Read` and `Write` are `Invoke`. `Expire` is an effect of `AdvanceTime`. `Originate` and `Crash` are added |
| Expiry and revocation on every privileged effect | Section 5 | None |
| Approval failure and consumption semantics | Section 6 | None |
| Declassification as authorized disclosure | Section 10 | A budget bounds disclosure; the text states it does not prevent encoding |
| Strict-profile selection at the endpoint | Section 3 | None |
| Authority netlist as a compiler artifact | Section 8 | None |
| `sag-model` crate | Section 2, section 5 | The executable model moves from M3 to M2 |
| Revocation skipped ungated operations | Section 5 | None |
| Consumption and adapter effect not atomic | Section 6 | None |
| Crash does not undo external effects | Section 6 | A minimal intent log is added; automated recovery stays in RFC-0002 |
| Typed fields can encode sensitive data | Section 10 | Fields restricted to booleans, enumerations and bounded integers |
| Legacy and strict share syntax | Section 3 | None |
| Lattice terminology | Section 10 | Total orders only in v0 |
| Strict rejection tests placed in M1 | Section 12 | Split into a syntactic test in M1 and runtime tests in M3 |
| License ownership | Section 2 | Git history checked: one human author. Copyright holder confirmed as the individual author |
