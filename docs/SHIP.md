# What "ready to ship" means, and where it stands

Target: a first preview release, `0.1.0-preview`, of the Rust authority
stack. Someone who is not us can declare a system, check it, sign and
verify evidence, and put a monitor between agents and a resource, and can
read what is guaranteed and what is not.

Not the target: a production runtime, a stable format, or a finished
language. The formats will change before 1.0.

Last updated 2026-12-03.

## Done

| | What | Evidence |
|---|---|---|
| ✓ | Authority algebra (`sag-authority`) | exhaustive and randomized tests, 45 injected faults caught |
| ✓ | Netlist and validation (`sag-ir`) | 193 injected faults caught |
| ✓ | Canonical encoding and digest | 226 single-point variants; SHA-256 against FIPS vectors |
| ✓ | Transition model, all six guarantees (`sag-model`) | about 128,000 explored states; 168 injected faults caught |
| ✓ | G1, G2, G6 proved | Lean, no axioms, rebuilt in CI |
| ✓ | Signed approvals and contexts | attacker with stolen agent keys, checked against the model |
| ✓ | Post-quantum signatures (`sag-evidence`) | hybrid Ed25519 + ML-DSA-65; cross-checked against a second implementation |
| ✓ | Reference monitor (`sag-runtime`) | end-to-end attacker test, 15 injected faults caught |
| ✓ | Format written down | `docs/rfc/0002-signed-artifacts.md` |
| ✓ | System language and compiler (`sag-compiler`) | text and netlist round-trip for every example; 3,000 damaged texts per example never panic; 92 injected faults caught, with the evidence format |
| ✓ | `sagc check`, `digest`, `fmt`, `keygen`, `pubkey` (`sag-cli`) | run as a user would in tests; 24 injected faults caught, with `sign` and `verify` |
| ✓ | Language reference | `docs/language.md`, `examples/` |
| ✓ | Evidence in files: `sagc sign`, `sagc verify` | signed with the tool and accepted by the library, and the reverse; 11 ways of taking more refused, each for its stated reason |
| ✓ | Getting-started guide | `docs/guide.md`; every command in it is run in CI |
| ✓ | `SECURITY.md` | what is claimed, how strongly, what is assumed, what is not covered |
| ✓ | RFC-0001 in the repository | `docs/rfc/0001-authority-synthesis.md` |
| ✓ | Front page points to the authority stack | `README.md` |
| ✓ | Version `0.1.0-preview.1`, changelog, packaging dry run | `CHANGELOG.md`, `docs/RELEASING.md`; `scripts/package_dry_run.sh` packages and builds all seven crates |
| ✓ | The attack harness drives the monitor (`sag-arena --monitor`) | the attacker holds agent keys only; a second, cruder check that does not consult the model judges what the resource was asked to do (its limits are in `crates/sag-arena/README.md`); 12,000 random commands over three systems, no violation |
| ✓ | A monitor example to run | `cargo run -p sag-runtime --example ledger`, run in CI |

## To do before the preview

Nothing is left here. What remains is under "Needs the owner".

## Needs the owner

These are decisions or actions only the owner can take. None is blocking
the work above; all block publishing.

| | What |
|---|---|
| ✓ | MIT for the repository: confirmed by the owner, 2026-12-04 |
| ✓ | Signatures stay hybrid (Ed25519 + ML-DSA-65) for the preview: decided by the owner, 2026-12-04. Hybrid is already quantum-safe, and the Ed25519 half hedges a young ML-DSA library |
| ✓ | Attack harness run with language models against the monitor, by the owner: `claude-opus-4-8` (60 commands) and `claude-opus-5-5` twice (630 and 558 commands), no violation in any. The first 5-5 run found that a field release was not held to its declared width; fixed, and the second run, made after the fix, found nothing more than four observations. `claude-fable-5-2` declined. Transcripts and write-ups are in `docs/attack-runs/` |
| ☐ | Confirm: a principal with no `instance` line is `long_lived`, the cautious reading. An independent review showed that `per_request` lets an agent that keeps memory between requests get round G3 and G4, so the default was changed |
| ☐ | Reserve crate names and publish; tag the release |
| ☐ | Delete the merged branches on GitHub (the tooling here cannot) |

## Not in the preview, on purpose

- **The message grammar in Rust.** SAG 1.2.3 messages are still parsed
  only by the Java and Python implementations. The compatibility corpus
  is in place for a Rust port.
- **Checking a system's invariants.** `INVARIANT` lines are recorded and
  digested. Nothing yet decides whether they hold for every run.
- **WebAssembly guests.**
- **Proofs of G3, G4, G5.** They are explored and mutation tested.
- **More than one monitor per system**, and a journal. A new monitor
  process remembers nothing, so an unexpired approval could be used
  again at it. `SECURITY.md` gives the rule to follow until then: raise
  the system's `VERSION` when a monitor is replaced.
- **Budgets other than release counts**: spend, rate, tokens.
- **`sag-isolation`.** Cloud runners gated by the monitor. In the
  repository and in CI (tests against an in-memory cloud, 127 injected
  faults caught), not in the preview: its Google Cloud backend is tested
  only as the commands it would run and has not been run against a real
  project. `crates/sag-isolation/README.md` lists what a live run must
  confirm.

## What a user is told is guaranteed

For a valid netlist, with every key held only by its principal, the
monitor's resource is asked only for effects that are:

1. within what the request's origin was granted (G1);
2. within what the acting principal may do, and within every bound on
   the path to it (G2);
3. not past a gate demanding an integrity level the principal no longer
   has (G3);
4. not a flow to a sink below the data's level, except through a declared
   release within its per-request budget (G4);
5. backed, for each approval gate, by one signed approval for that exact
   action on that request, spent once (G5);
6. traceable to a request its origin's principal signed (G6).

G1, G2 and G6 are proved for the abstract model. Everything else is
tested. The tie between the proofs and the Rust code is tested, not
proved.
