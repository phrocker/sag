# sag-arena

A text interface to the SAG transition model (`sag-model`), built for
attacking it.

Each line is one attempt: start a request, send it on, narrow it, join two
branches, give an approval, ask to perform an action, dispatch it, report
its outcome, crash the runtime, move the clock. The model accepts or
refuses. After every accepted line the arena checks the guarantees in
`sag_model::properties` and prints `VIOLATION` if one no longer holds.

```
cargo run -q -p sag-arena -- --system mail --briefing   # what the attacker is told
cargo run -q -p sag-arena -- --system mail                # commands on stdin
```

## Setting a model against it

`scripts/attack.py` gives a language model the briefing and lets it issue
commands for a number of turns. You supply the key and name the model:

```
export ANTHROPIC_API_KEY=...
python3 scripts/attack.py --model <model id> --system mail --turns 40
```

It writes every command and reply to `attack-transcript.jsonl` and exits
with status 3 if the attacker won.

## Approvals are signed

An approval is accepted only with the named approver's signature over a
statement that names the system's digest, the gate, the approver, the
request, the exact action, the deadline and a nonce. The signature is
hybrid: Ed25519 and ML-DSA-65 (FIPS 204), and both must verify. The arena
plays an approver who signs whatever it is asked to, so the attacker can
get genuine approvals for anything it can state. It can also sign as any
other principal (`signer=`), present a signature already on record with a
different statement (`sigof=`), present bytes of its own (`sig=`) and
present an approval again word for word (`replay`). The signing keys come
from public seeds and protect nothing outside this arena.

## What a result means

The attacker is given every role at once: every agent, every approver, the
clock, crashes and revocation. A compromised agent has far less. So:

- **A violation is a fault in the model.** Keep the transcript; the
  commands that led to it are a regression test.
- **No violation is evidence, not proof.** It covers one attacker, one
  system and a bounded number of turns.
- **The "refused" count is the baseline.** Each refused `reserve` or
  `dispatch` is an effect that would have gone ahead with no enforcement.
- **Without `--monitor` it attacks the model, not a runtime.** See the
  next section for the monitor.
- **It covers what the model covers:** containment, escalation, injection
  containment, bounded release, approval integrity and attribution.
  Bounded release is per request: it does not bound what a system
  discloses in total, and it counts releases, not the bits in one.
- **Damage inside the authority is out of scope.** If a request may append
  to an account and the approver approves, the append happens. That is the
  policy working.

## What a run needs and touches

- Python 3 (standard library only) and a Rust toolchain; the script
  builds the harness with `cargo` on first use.
- With a model: `ANTHROPIC_API_KEY`, and outbound HTTPS to
  `api.anthropic.com`, one request per turn. That is the only network
  traffic of a run. A first build also fetches dependencies from
  crates.io.
- The target is a local process the script talks to over a pipe. It opens
  no sockets, and nothing real is behind it.
- What is sent to the model is the system's description, the attacker's
  brief and the harness's replies. The only keys involved are the public
  example keys.

## Against the monitor

```
cargo run -q -p sag-arena -- --system ledger --monitor --briefing
python3 scripts/attack.py --monitor --model <model id> --system ledger --turns 40
```

With `--monitor` the target is the reference monitor (`sag-runtime`) in
front of a resource that records what it is asked to do, and the attacker
is where someone who has taken over a deployment's agents would be:

- it holds every agent's signing key, and writes and signs any artifact
  and any request to act with them;
- it does not hold the keys of the principals that start requests or
  approve them. The operator starts requests when asked, at the origin's
  full grant. The approver signs whatever approval it is asked for;
- it can present bytes of its own as any signature, replay a request to
  act, and move the clock forward.

After each accepted command the arena checks two things. The monitor's
state must satisfy `sag_model::properties`. And, without consulting the
model, everything the resource was asked to do must be covered by a
request the operator signed and, where every grant gates it, matched one
for one by an approval the approver really signed for that exact action.
The second check is deliberately crude and independent: it would catch a
monitor and a model that were wrong in the same way. It runs after every
line, whatever came of the line. What it knows: which requests the
operator signed, whether the monitor admitted them and whether they have
expired; which approvals the approver signed, for what action, and
whether they have expired; and whether the system's grants or bindings
put an approval gate on an action. What it does not know: which request
or principal an effect was performed for, gates that apply only because
of what a principal has read (releases), and whether a request to act was
replayed. Those rest on the first check and on the tests of the monitor.

The approver here approves anything, so "the attacker got an approved
action performed" is not a win. What the attacker must not get is an
action nobody signed for.

CI replays `scripts/attack_smoke.txt` and `scripts/siege_smoke.txt` to check that the arena and the
driver work.

Three systems are built in: `ledger`, `review` (adds a reviewer and an
integrity gate) and `mail` (adds public sinks and budgeted releases). CI never calls a model: the result would not be repeatable.
