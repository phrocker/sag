# SAG

**Declare who may do what in a multi-agent system, and have it enforced
with signatures, so that an agent that has been taken over still cannot
do more than its request allowed.**

An agent that reads a web page, an email or another agent's output can be
talked into anything. Asking it nicely not to be is not a control. SAG
moves the control out of the agent: authority is declared once, travels
with each request as signed evidence that can only narrow, and is checked
by a monitor that stands between the agents and the things they act on.

> **Status: preview (`0.1.0-preview.1`), not audited.** Read
> [SECURITY.md](SECURITY.md) before relying on it. Formats and interfaces
> will change before 1.0.

## What it looks like

A system is a file. This one says an operator's request enters at an
analyst, who can read a ledger and call a model, and can hand a writer
the right to append, which works only with an approval:

```text
SYSTEM LedgerOS VERSION 1;

ORIGIN operator-request: Operator -> Analyst {
  GRANT Ledger.read   WHERE account in {"acct-7", "acct-9"};
  GRANT Ledger.append WHERE account in {"acct-7", "acct-9"} VIA CommitGate;
  GRANT Model.complete;
}

CHANNEL Analyst -> Writer {
  ALLOW DO propose(account: AccountId, entry: Entry);
  FORWARD Ledger.append VIA CommitGate;
}

BIND Analyst -> Ledger.read;
BIND Writer  -> Ledger.append VIA CommitGate;

GATE CommitGate {
  REQUIRE approval.bound_to_action;
  APPROVAL LIFETIME 15m;
  CONSUME approval;
}
CHANNEL Approver -> CommitGate { ALLOW APPROVE; }
```

(The whole file is [examples/ledger_os.sag](examples/ledger_os.sag).)

From that, and nothing else:

- The analyst cannot append, whatever it is told. It holds that right only
  to pass on.
- The writer can append only on a request that came from the operator
  through the analyst, only to the accounts that request named, and only
  with an approval the approver signed for that exact entry, once.
- A stolen analyst key does not change any of this. The analyst can sign
  a message claiming more; the signature is genuine and the message is
  still refused, because what a step may carry is computed from the
  system, not read from the message.

## Try it

You need a Rust toolchain.

```sh
cargo build --release -p sag-cli
./target/release/sagc check examples/ledger_os.keyed.sag
cargo run -p sag-runtime --example ledger
```

The last command runs a monitor in front of a ledger through one request:
a read, a refused direct append, a hand-off, a refused unapproved append,
an approved one, and a refused replay.

[docs/guide.md](docs/guide.md) then takes about ten minutes: sign a
request, pass it on, verify it, and watch an attempt to take more get
refused. Every command in it is run in CI.

## What is guaranteed

For a valid system, the monitor asks a resource only for effects that are:

| | | |
|---|---|---|
| G1 | **Contained** | within what the request's origin was granted |
| G2 | **Not escalated** | within what the acting principal may do, and every bound on the way to it |
| G3 | **Not injected** | not past a gate demanding integrity the principal lost by reading untrusted data |
| G4 | **Not leaked** | not a flow to a lower sink, except a declared release within its budget |
| G5 | **Approved** | backed by one signed approval for that exact action on that request, used once |
| G6 | **Attributed** | traceable to a request its origin's principal signed |

The attacker these are meant to hold against controls every agent
completely, signing keys included.

How strongly each is established differs, and the difference matters:

- G1, G2 and G6 are **proved** in Lean 4 for the abstract model, with no
  axioms ([formal/](formal/)).
- G3, G4 and G5 are **tested, not proved**: exhaustive exploration of
  about 128,000 states, an independent replay of every run, and several
  hundred deliberately injected faults that the tests must each catch.
- That the Rust code is the model the proofs are about is tested, not
  proved.

[SECURITY.md](SECURITY.md) has the full statement: what is claimed, what
is assumed (keys, one monitor, honest labels, and more), and what is not
covered (covert channels, denial of service, the approver's judgement).

## How it fits together

```text
  system.sag ──sagc check──▶ netlist ──digest──▶ the system's name
                                │
   signed artifacts             ▼
   (requests, hand-offs) ──▶ verifier ──▶ monitor ──▶ your resource
   signed approvals ────────────────────────▲
```

| Crate | What it is |
|---|---|
| `sag-authority` | Privileges, constraints and gates; the order and meet that "can only narrow" rests on |
| `sag-ir` | The netlist: a declared system, its validation, canonical encoding and digest |
| `sag-model` | The transition model, the six guarantees as checkable properties, and the evidence verifier |
| `sag-evidence` | Signatures: hybrid Ed25519 + ML-DSA-65, both halves required |
| `sag-runtime` | The reference monitor |
| `sag-compiler` | The system language and the evidence file format |
| `sag-cli` | `sagc`: `check`, `digest`, `fmt`, `keygen`, `pubkey`, `sign`, `verify` |
| `sag-arena` | A harness for attacking the model or the monitor, by script or with a language model |
| `sag-isolation` | Disposable, network-locked machines in a cloud account, each step approved and signed under a system. Google Cloud first; not yet run against a real project |

The first three build without the standard library and depend on nothing
outside this repository.

## Documentation

| To | Read |
|---|---|
| understand the ideas | [docs/concepts.md](docs/concepts.md) |
| follow it end to end | [docs/guide.md](docs/guide.md) |
| write a system | [docs/language.md](docs/language.md), [examples/](examples/) |
| know what you can rely on | [SECURITY.md](SECURITY.md) |
| attack it | [crates/sag-arena/README.md](crates/sag-arena/README.md) |
| see the design and its reasons | [docs/rfc/](docs/rfc/) |
| see what is done and what is not | [docs/SHIP.md](docs/SHIP.md), [CHANGELOG.md](CHANGELOG.md) |
| everything | [docs/README.md](docs/README.md) |

## Where SAG came from: the message grammar

SAG started as a grammar for the messages agents send each other: compact,
parseable without a language model, with a sanitizer, context folding and
a multi-agent orchestrator, in Java and Python. Those libraries are
stable, published and still here. They are a separate layer: they make no
security claims, and the authority stack does not depend on them.

[docs/message-grammar.md](docs/message-grammar.md) is their documentation.
Bringing the message grammar onto the authority stack, so that a message's
verbs are checked against what its sender may ask for, is planned work
(milestone M1 of [RFC-0001](docs/rfc/0001-authority-synthesis.md)).

## Contributing

Every change to the Rust crates has to pass the same checks CI runs:
format, lints, tests, a crate-boundary check, the proofs, the guide, and
mutation testing, in which several hundred deliberately broken versions
of the code must each be caught by a test. [CLAUDE.md](CLAUDE.md) lists
the commands. A way to make the monitor do something the guarantees
forbid is the most useful thing you can send: see
[SECURITY.md](SECURITY.md) for how.

## License

MIT. See [LICENSE](LICENSE).
