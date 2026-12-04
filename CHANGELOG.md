# Changelog

This covers the Rust authority stack in `crates/`. The Java and Python
libraries are versioned on their own.

## 0.1.0-preview.1 (not yet released)

The first preview. Formats and interfaces will change before 1.0.

### What it does

- **Authority algebra** (`sag-authority`): privileges with constraints
  and gates; meet, order and admission.
- **Netlist** (`sag-ir`): the declared system, its validation, a
  canonical encoding and the SHA-256 digest that names it.
- **Transition model** (`sag-model`): requests, contexts, approvals,
  effects, integrity and confidentiality levels, declassifiers; the six
  guarantees as checkable properties; a verifier for signed contexts.
- **Signatures** (`sag-evidence`): hybrid Ed25519 + ML-DSA-65.
- **Reference monitor** (`sag-runtime`): admits signed evidence and
  approvals, and asks a resource only for effects every rule allows.
- **System language** (`sag-compiler`): systems and evidence as text.
- **`sagc`** (`sag-cli`): `check`, `digest`, `fmt`, `keygen`, `pubkey`,
  `sign`, `verify`.

### What stands behind it

- Containment, no escalation and attribution are proved in Lean 4 for the
  abstract model, with no axioms.
- Injection containment, bounded release and approval integrity are
  explored over about 128,000 states and checked by an independent
  replay.
- About 540 deliberately injected faults across seven crates must each
  be caught by the tests, in CI.
- An attacker holding every agent key is run against the verifier and
  against the whole monitor.

### Found by attacking it

- An independent review and two runs with language models searching for
  counterexamples found no way to get an effect performed that nobody
  signed for. They found other things, all fixed before this release;
  the most serious were text that granted more than it showed, action
  arguments that went unchecked, and a release declared as a few bits
  that could carry anything. `docs/attack-runs/` has the model runs.

### In the repository, not in this release

- **`sag-isolation`**: disposable cloud machines locked to a set of
  addresses, whose creation, locking and removal each need a signed
  approval at the monitor. Google Cloud first. Tested against an
  in-memory cloud; not yet run against a real project.

### Dependencies

- `ed25519-dalek` 3 (was 2), which brings `curve25519-dalek` 5.1 and so
  clears RUSTSEC-2026-0620. The advisory concerns a backend that the
  older version used only when built with a nightly compiler, which this
  project does not do; signatures and every pinned digest are unchanged.

### Known limits

See `SECURITY.md`. The ones that most affect use: one monitor per
system; no journal, so a monitor must not be replaced while anything
signed before is live; invariants are recorded and not yet checked; G3
and G4 for a `per_request` principal rest on the agent having no memory
between requests; no independent audit.
