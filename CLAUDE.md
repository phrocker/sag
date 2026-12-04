# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

SAG has two layers, and they are independent.

1. **The authority stack** (Rust, `crates/`). A system of agents is declared in a text file: who may start requests, who may hand what to whom, which actions need an approval. Authority travels with each request as signed evidence that can only narrow, and a reference monitor lets an action through only if every rule allows it. It makes security claims (`SECURITY.md`), and most of the rules below exist to keep those claims true. This is where current work happens.
2. **The message grammar** (Java at the root, Python in `python-sag/`). The original SAG: a DSL for structured inter-agent messages, with a sanitizer, a fold/unfold protocol for context compression, benchmarks and demos. Stable and published. It makes no security claims.

`README.md` is the front page, `docs/README.md` indexes every document, and `docs/SHIP.md` says what is done and what is not.

## Authority stack: commands

The pinned toolchain in `rust-toolchain.toml` may not be downloadable in a sandbox; `export RUSTUP_TOOLCHAIN=stable` works for everything below.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # about two minutes; the exploration tests dominate
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
python3 scripts/check_crate_boundaries.py       # which crate may depend on which
python3 scripts/check_guide.py                  # runs every command in docs/guide.md
cargo run -p sag-runtime --example ledger       # the monitor example
python3 scripts/mutation_test.py sag-compiler   # one crate; several minutes. sag-model is slow: leave it to CI
python3 scripts/attack.py --replay scripts/attack_smoke.txt
python3 scripts/attack.py --monitor --system ledger --replay scripts/siege_smoke.txt
scripts/check_proofs.sh                         # Lean 4.24.0; needs elan
scripts/package_dry_run.sh                      # packages the seven crates without publishing
```

CI runs all of these. A change is not done until they pass.

## Authority stack: layout

| Crate | Role | May depend on |
|---|---|---|
| `sag-authority` | Privileges, constraints, gates; order and meet | nothing |
| `sag-ir` | Netlist, validation, canonical encoding, SHA-256 digest, example systems | `sag-authority` |
| `sag-model` | Transition model (`state.rs`), the guarantees as properties (`properties.rs`), evidence verifier (`artifact.rs`) | the two above |
| `sag-evidence` | Hybrid Ed25519 + ML-DSA-65 signatures | `sag-ir` |
| `sag-runtime` | Reference monitor. It is handed a verify function; `sag-evidence` is used only in its tests | authority, ir, model |
| `sag-compiler` | System language and evidence file format (lexer, parser, printer) | authority, ir, model |
| `sag-cli` | `sagc` | compiler, ir, model, evidence |
| `sag-arena` | Attack harness: `Session` against the model, `Siege` against the monitor | model, evidence, runtime |
| `sag-isolation` | Disposable cloud runners whose `provision`, `lock_egress` and `destroy` are gated by the monitor. `Cloud` is the provider trait; `gcp` shells out to `gcloud`; `fake` is the in-memory cloud the tests use. The live test needs `--features live-gcp` and a project | authority, ir, model, runtime (evidence in tests) |

`sag-syntax`, `sag-protocol`, `sag-system`, `sag-analysis` and `sag-wasm` are empty places kept for later milestones. `formal/` holds the Lean proofs of G1, G2 and G6. `scripts/check_crate_boundaries.py` is the authority on dependencies; change it deliberately.

## Authority stack: rules of the house

- **Every rule gets a test that fails without it.** `scripts/mutation_test.py` holds several hundred deliberately broken versions of the code ("mutants"), each of which some test must catch. When you add a check, add a mutant that removes it, and run the crate's mutants. A mutant that survives means a test is missing. A mutant reported `STALE` means the code it patched has moved: update its text. New mutants go immediately before the line `]` that precedes `# Test files that search`.
- **Signed formats are pinned.** Tests pin the digests of the netlist encoding and of every signed statement. If one changes, every earlier signature stops verifying. Change a pin only on purpose, and say so.
- **Oracles are written separately.** `properties.rs` replays runs without using the model's own bookkeeping, the evidence verifier does not share code with `State`, and the arena's second check does not consult the model. Do not "simplify" by making one call the other: their independence is the point.
- **Claims stay honest.** G1, G2 and G6 are proved for the abstract model. G3, G4 and G5 are tested. Never write "proved" or "guaranteed" for the tested ones, and when a limit is found, put it in `SECURITY.md` and `docs/SHIP.md` in the same change.
- **The text of a system is reviewed by people.** The lexer allows only characters that show as themselves. Parsing never silently ignores, replaces or defaults in a direction that grants more. Where something must be defaulted, default to the cautious reading.
- **Errors say what is wrong in words**, with a place where there is one. No `Debug` output in what a user sees.
- **No `unsafe`, and the three core crates build without the standard library.**
- **Each fact has one home** (see the end of `docs/README.md`). Do not restate what `SECURITY.md` guarantees in another document; summarise and link.
- **Nothing irreversible without the owner**: no `cargo publish`, no tags, `publish = false` stays in `Cargo.toml`.

## Message grammar: build commands

### Java
```bash
mvn clean install          # Full build: compile + test + package
mvn compile                # Compile only (includes ANTLR code generation)
mvn test                   # Run all tests
mvn test -Dtest=SAGMessageParserTest                    # Run single test class
mvn test -Dtest=SAGMessageParserTest#testParseSimpleAction  # Run single test method
```
Java 17 is required.

### Python
```bash
cd python-sag
make generate              # Copy grammar + generate ANTLR Python files
make test                  # Run all tests
make lint                  # Run ruff linter
make build                 # Build pip-installable package
```
Python 3.10+ required. Uses venv at `python-sag/.venv/`.

### Benchmarks
```bash
source python-sag/.venv/bin/activate
python bench/benchmarks/token_efficiency.py    # SAG vs JSON vs NL token counts
python bench/benchmarks/fold_compression.py    # Compression ratios at various fold sizes
python bench/benchmarks/context_budget.py      # Linear vs SAG+folding context simulation
python bench/benchmarks/roundtrip_fidelity.py  # Fold -> unfold -> diff
```

### Demo
```bash
cd demo
python demo.py --no-api                        # Chatbot echo mode (no API key needed)
python demo.py --api-key <key>                 # Chatbot with Claude API
python demo.py --budget 5000 --threshold 0.5   # Custom memory settings
python tree_demo.py --no-api "Build a REST API"                  # Grove echo mode
python tree_demo.py --api-key <key> "Build a REST API"           # Grove with Claude
```

## Message grammar: architecture

### Parsing Pipeline

Raw SAG text flows through: `SAGMessageParser.parse()` → ANTLR4 lexer/parser (auto-generated from `src/main/antlr4/SAG.g4`) → `SAGModelVisitor` (visitor over parse tree) → `Message` object containing a `Header` and `List<Statement>`.

### Feature Subsystems

- **Parser** (`SAGMessageParser`, `SAGModelVisitor`, `SAG.g4`): Core parsing from string to typed model objects.
- **Guardrail Validator** (`GuardrailValidator`, `ExpressionEvaluator`, `Context`/`MapContext`): Validates `BECAUSE` clauses on `ActionStatement`. Expression-style reasons are re-parsed through ANTLR and evaluated against a `Context`.
- **Message Minifier** (`MessageMinifier`): Serializes `Message` back to compact wire format. Provides token counting (chars/4 heuristic) and SAG-vs-JSON comparison.
- **Correlation Engine** (`CorrelationEngine`): Per-agent instance managing `corr=` header threading, monotonic message IDs, conversation thread tracing, and tree building.
- **Schema Enforcement** (`VerbSchema`, `SchemaRegistry`, `SchemaValidator`): Registry mapping verb names to schemas. Validates positional/named arguments with optional constraints (enum, pattern, range).
- **Sanitizer** (Python only: `SAGSanitizer`, `AgentRegistry`): Four-layer validation pipeline: Grammar Parse → Routing Guard → Schema Validate → Guardrail Check.
- **Fold Protocol** (`FoldStatement`, `RecallStatement`, `FoldEngine`): Grammar-level fold/unfold for context compression. `FOLD <id> "summary" [STATE {...}]` and `RECALL <id>`. 100% roundtrip fidelity.
- **Prompt Builder** (`PromptBuilder`, `SAGGenerator`): Generates LLM system prompts from embedded EBNF grammar + schema docs. `SAGGenerator` wraps any `LLMClient` with a parse-validate-retry loop.
- **Schema Profiles** (`SoftwareDevProfile`): Pre-built `SchemaRegistry` with 12 CI/CD verbs (build, test, deploy, rollback, review, merge, lint, scan, release, provision, monitor, migrate).
- **Knowledge Engine** (`KnowledgeEngine`, `topic_matches`): Per-agent versioned fact store with topic-based subscriptions, wildcard matching (`*`, `**`), delta propagation via version vectors, and auto-fold when exceeding knowledge budget.
- **Tree Engine** (`AgentNode`, `TreeEngine`): Agent tree topology management. Each node has its own `KnowledgeEngine` + `CorrelationEngine`. Supports bottom-up traversal, parent-child knowledge propagation, and ASCII rendering.
- **Grove** (`Grove`, `AgentRunner`, `LLMAgentRunner`, `EchoAgentRunner`, `GroveResult`): Multi-agent tree orchestrator. Executes agents bottom-up, propagates knowledge via SAG messages (with proper headers and KNOW statements), and aggregates results. `AgentRunner` protocol allows swapping LLM/echo/custom backends. Callback hooks for UI observation.

### Data Model

`Statement` has eleven implementations: `ActionStatement`, `QueryStatement`, `AssertStatement`, `ControlStatement`, `EventStatement`, `ErrorStatement`, `FoldStatement`, `RecallStatement`, `SubscribeStatement`, `UnsubscribeStatement`, `KnowledgeStatement`. `Message` owns a `Header` and `List<Statement>`. Java uses immutable POJOs; Python uses frozen dataclasses.

### Package Layout

#### Java
- `com.sentrius.sag` — all main classes
- `com.sentrius.sag.model` — immutable data model POJOs
- `com.sentrius.sag.profiles` — schema profiles

#### Python (`python-sag/src/sag/`)
- `parser.py`, `visitor.py` — core parsing
- `model.py` — frozen dataclasses
- `expression.py`, `context.py` — expression evaluation
- `guardrail.py`, `schema.py` — validation subsystems
- `minifier.py`, `correlation.py` — serialization + threading
- `sanitizer.py` — four-layer firewall
- `fold.py` — fold/unfold engine
- `knowledge.py` — knowledge propagation engine
- `tree.py` — agent tree topology (`AgentNode`, `TreeEngine`)
- `grove.py` — multi-agent orchestrator (`Grove`, runners, `GroveResult`)
- `prompt.py` — LLM prompt builder + validate-retry generator
- `profiles/software_dev.py` — pre-built verb schemas

### Directory structure (message grammar)
- `/` — Java library (Maven)
- `python-sag/` — Python library (pip-installable)
- `bench/` — Benchmarking harness (reads from `bench/fixtures/conversations.py`)
- `demo/` — Live chatbot demo + grove multi-agent demo with TUI
- `.github/workflows/` — CI for Java + Python
