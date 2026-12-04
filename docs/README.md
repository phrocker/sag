# Documentation

## The authority stack

Start here, in this order:

| | |
|---|---|
| [concepts.md](concepts.md) | The ideas, in plain terms: why authority only narrows, what evidence and the monitor do, how reading taints |
| [guide.md](guide.md) | Ten minutes, hands on: check a system, sign a request, pass it on, verify it, see an attack refused. CI runs every command |
| [language.md](language.md) | Reference for system files and evidence files |
| [../SECURITY.md](../SECURITY.md) | What is claimed, how strongly, what is assumed, what is not covered, how to report a problem |

For particular purposes:

| | |
|---|---|
| [../examples/](../examples/) | Example systems, and the public example keys |
| [../crates/sag-arena/README.md](../crates/sag-arena/README.md) | Attacking the model or the monitor, by script or with a language model |
| [../crates/sag-isolation/README.md](../crates/sag-isolation/README.md) | Disposable cloud machines locked to a set of addresses, with every step approved and signed: what confines them, what does not, and what a live run must still confirm |
| [attack-runs/](attack-runs/README.md) | Each run of the harness with a language model: what it tried, the result, and what it did not cover |
| [../formal/README.md](../formal/README.md) | The Lean proofs: what is proved, what is not, how to check them |
| [rfc/0001-authority-synthesis.md](rfc/0001-authority-synthesis.md) | The design: the model, the milestones, the reasons |
| [rfc/0002-signed-artifacts.md](rfc/0002-signed-artifacts.md) | The format of signed artifacts and how they are verified |

For maintainers:

| | |
|---|---|
| [SHIP.md](SHIP.md) | What is done for the preview, what is the owner's to decide, what is left out on purpose |
| [RELEASING.md](RELEASING.md) | The steps of a release, and which cannot be undone |
| [../CHANGELOG.md](../CHANGELOG.md) | What each version contains |
| [../CLAUDE.md](../CLAUDE.md) | Build and check commands, and the conventions the code follows |
| [m0/INVENTORY.md](m0/INVENTORY.md) | The inventory of the earlier libraries taken before this work began |

## The message grammar

| | |
|---|---|
| [message-grammar.md](message-grammar.md) | The original SAG: the grammar, the Java and Python libraries, the sanitizer, folding, the orchestrator, benchmarks and demos |
| [../corpus/README.md](../corpus/README.md) | The compatibility corpus that pins the two implementations to each other |

## Which document says what

To keep them from drifting apart, each fact has one home:

- **What is guaranteed and assumed** lives in `SECURITY.md`. Other
  documents summarise it and link there.
- **What the language accepts** lives in `language.md`.
- **What is and is not done** lives in `SHIP.md`.
- **Why it is designed this way** lives in the RFCs. They record decisions
  as they were made; where an RFC and the code disagree about the present,
  the code and `SHIP.md` are right.
