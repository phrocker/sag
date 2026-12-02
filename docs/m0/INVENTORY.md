# M0 inventory

Inventory of SAG as it stands at the 1.2.3 baseline, taken for milestone M0
of RFC-0001. It records what exists, where the two implementations differ,
which porting hazards were confirmed, and the parser decision for the Rust
port.

Everything in the "Confirmed by execution" sections was run against the
Python implementation while this inventory was written. Java could not be
built in that environment, so Java was first read and then executed in CI:
the Java corpus runner asserts every `normative` and `bug-compatible` case,
and prints what it observes on every `undefined` case. The Java column of
the divergence table below is taken from those CI logs on pull request #15,
not from reading the source. Reading the source got two of them wrong.

## Baseline

| Item | Value |
| --- | --- |
| Baseline release | 1.2.3 |
| Commit | `7ce3d9b` (grammar last changed in `b6afd62`, the precedence fix) |
| Git tags | None. The release is identified by commit `2c4c488` and the PyPI package. |
| Python package | `semantic-action-grammar` 1.2.3 (`python-sag/pyproject.toml`) |
| Java artifact | `com.sentrius:sag` **1.2.0** (`pom.xml`). The Java version was not bumped with the Python one. |
| Grammar | `src/main/antlr4/SAG.g4`, 114 lines, 39 parser rules, 9 lexer rules |
| ANTLR | Java builds with 4.13.2. Python pins the 4.13.2 runtime in `pyproject.toml`, but the Makefile and CI generate with, and CI installs, 4.13.1. |
| Python tests | 518 before this change; the README said 346 |
| Java tests | 179 before this change (276 with the 97 corpus tests, from the CI run on pull request #15); the README said 146 |

Two things to settle outside this change:

- The published 1.2.3 wheel contains `sag/parity.py`, which is not in this
  repository. Every other source file in the wheel is identical to the
  repository copy.
- `CLAUDE.md` says the sanitizer is Python-only. `SAGSanitizer.java` exists.

## Grammar

One message is a header line, a newline, and one or more statements
separated by `;`.

| Statement | Form |
| --- | --- |
| Action | `DO verb(args) [P:policy[:expr]] [PRIO=level] [BECAUSE "text" or expr]` |
| Query | `Q expr [WHERE expr]` |
| Assert | `A path = value` |
| Control | `IF expr THEN statement [ELSE statement]` |
| Event | `EVT name(args)` |
| Error | `ERR code ["message"]` |
| Fold | `FOLD id "summary" [STATE object]` |
| Recall | `RECALL id` |
| Subscribe | `SUB topic [WHERE expr]` |
| Unsubscribe | `UNSUB topic` |
| Knowledge | `KNOW topic = value v INT` |

Whitespace is a token, not skipped. It is required where the grammar names
it and forbidden elsewhere, including inside expressions.

## Modules

"Wire" marks the surface RFC-0001 ports to Rust.

| Capability | Java | Python | Wire |
| --- | --- | --- | --- |
| Parser and visitor | `SAGMessageParser`, `SAGModelVisitor` | `parser.py`, `visitor.py` | yes |
| Model | `model/*` | `model.py` | yes |
| Minifier | `MessageMinifier` | `minifier.py` | yes |
| Expression evaluator | `ExpressionEvaluator`, `Context`, `MapContext` | `expression.py`, `context.py` | yes |
| Guardrail validator | `GuardrailValidator` | `guardrail.py` | yes |
| Schema registry and validator | `VerbSchema`, `SchemaRegistry`, `SchemaValidator` | `schema.py` | yes |
| Sanitizer and agent registry | `SAGSanitizer`, `AgentRegistry` | `sanitizer.py` | yes |
| Correlation engine | `CorrelationEngine` | `correlation.py` | header handling only |
| Software-dev profile | `profiles/SoftwareDevProfile` | `profiles/software_dev.py` | no |
| Fold engine | none | `fold.py` | no |
| Knowledge engine | none | `knowledge.py` | no |
| Tree engine | none | `tree.py` | no |
| Grove orchestrator | none | `grove.py` | no |
| Tools and safety policy | none | `tools.py` | no |
| Checkpoint, file state, accounting | none | `checkpoint.py`, `file_state.py`, `accounting.py` | no |
| Prompt builder | none | `prompt.py` | no |

Java and Python are at parity on the wire surface and not beyond it. The
README has been corrected to say so.

## Confirmed by execution (Python)

Each row is a corpus case. All are tagged `bug-compatible` unless noted.

### Lexing and parsing

| Hazard | Case | Observed |
| --- | --- | --- |
| Numbers have no sign | `b001` | `DO f(-1)` is a syntax error |
| A trailing newline is rejected | `b002` | `DO start()\n` is a syntax error |
| Whitespace inside an expression is rejected in a message | `b003` | `BECAUSE balance > 1000` is a syntax error |
| `IDENT` allows `-` | `b004` | `x-1` is one identifier, not subtraction |
| `IDENT` allows `.` | `b005` | `a.b.c` is one identifier and a valid verb |
| Literal keywords cannot be identifiers | `b007`, `b008` | `v` and `A` are rejected as an argument and a verb |
| `PRIORITY` words lex before `IDENT` | `b009` | `DO f(HIGH)` is a syntax error |
| `TOPIC_PATTERN` lexes before `IDENT` | `b015` | `a.*` cannot be a value |
| Longest match rescues keyword prefixes | `b010` | `truthy` is an identifier |
| Leading whitespace is rejected | `b018` | a space before `H` is a syntax error |

### Values and round trips

| Hazard | Case | Observed |
| --- | --- | --- |
| Unquoting replaces escapes in the wrong order | `b011` | `"a\\nb"` (escaped backslash, then `n`) becomes a newline |
| A path and a string are the same AST value | `b012` | `DO f(health.status)` minifies to `DO f("health.status")` |
| A string reason and an expression reason are the same AST value | `b016` | `BECAUSE "a>b"` minifies to `BECAUSE a>b` |
| An expression reason with only logical operators is quoted | `b020` | `BECAUSE ready&&armed` minifies to `BECAUSE "ready&&armed"` |
| A string query loses its quotes | `b019` | `Q "hello world"` minifies to `Q hello world`, which does not parse |
| Duplicate named arguments and object keys | `b013`, `b014` | The last one wins, silently |

### Expressions

| Hazard | Case | Observed |
| --- | --- | --- |
| All whitespace is stripped before parsing | `e100` | `name=="a b"` is true when `name` is `ab` |
| Stripping turns spaced subtraction into an identifier | `e101` | `balance - 1 > 0` looks up the missing path `balance-1` and is false |
| Operators bind correctly at 1.2.3 | `e001` to `e004` (normative) | `2+3*4` is 14 |

### Guardrail

| Hazard | Case | Observed |
| --- | --- | --- |
| No `BECAUSE` clause passes | `g100` | valid |
| A string reason passes without evaluation | `g101` | valid |
| A string reason containing an operator is evaluated | `g102` | `"cost > budget is fine"` fails the precondition |
| An arithmetic-only reason is treated as a string | `g103` | `BECAUSE balance+1` is valid |

## Divergences between implementations

Tagged `undefined`. Both columns were executed: Python locally, Java in CI.

| Case | Input | Python | Java |
| --- | --- | --- | --- |
| `u003` | Value integer above 2^31-1 | Accepted | Parse error |
| `u005` | Timestamp above 2^63-1 | Accepted | Parse error |
| `u006` | TTL above 2^31-1 | Accepted | Parse error |
| `u004` | `10000000000000000000000.0` | Minified as `1e+22`, which does not parse | Minified as `1.0E22`, which does not parse |
| `u007`, `u008`, `u009` | Literal `true` or `null` as a query or condition | Minified as `True` / `None`, which re-parse as paths | Minified as `true` / `null` |
| `e200` | `true==1` | true (bool is a number) | false |
| `e201` | `flag>0` with a boolean | true | error |
| `e203` | Integer literal above 2^31-1 in an expression | Evaluated | error |

Three things stood out. The first two are fixed.

- **The wire form differed between implementations. Fixed.** At the 1.2.3
  baseline the Java visitor kept named arguments and object keys in a
  `HashMap`, so `DO f(b=1, a=2)` minified as `a=2,b=1` in Java and
  `b=1,a=2` in Python. Java now uses an insertion-ordered map, and order is
  normative (`p031` to `p035`). An earlier test input, `zeta, alpha, mid`,
  agreed by coincidence of hash buckets, which is why agreement on one
  input was not accepted as evidence.
- **Java could be crashed by a 6 KB message. Fixed.** At the 1.2.3
  baseline, lists, parentheses or `IF` statements nested 3000 deep raised
  `StackOverflowError` in `SAGMessageParser.parse` and
  `ExpressionEvaluator.evaluate`. Both caught `Exception`, and this is an
  `Error`, so it escaped and could kill the handling thread. Both now turn
  it into `SAGParseException`, and the cases are normative (`p106` to
  `p108`, `e016`): every implementation must reject them cleanly. Python
  rejects them because the interpreter's recursion limit trips. Neither
  implementation has a stated nesting limit yet; that remains a decision
  for M1.
- **Reading the source was not enough.** Two predictions made from the Java
  source were wrong and were corrected by running it: division by zero is
  an error in Java too (now the normative case `e015`), and the first
  named-argument case chose keys whose hash order matched insertion order.

## Stress testing

Chaos-style checks run against this change, all on 2026-12-01.

| Attack | Scope | Result |
| --- | --- | --- |
| Mutated and generated messages thrown at the Python parser, minifier and guardrail | 5,045 inputs | No exception other than `SAGParseException`. 203 inputs parsed; every round-trip failure among them is one already in the corpus (`b019`, `u004`, `u007`). |
| Random expressions thrown at the Python evaluator | 5,000 inputs | No exception other than `SAGParseException` |
| Deep nesting and very large inputs | Depths 50 to 5000; up to 2 MB | Python: recursion limit near depth 200 to 400, reported as a parse error. Java at the baseline: `StackOverflowError` at depth 3000, since fixed. Parsing is linear but slow in Python: 40,000 statements take about 3 seconds. |
| Every asserted expectation in the corpus corrupted, one at a time | 327 corruptions | The Python runner rejected all 327 |
| Runner self-tests with damaged cases | 7 per language | Both runners fail as required; these now run in CI |

The fuzzing was Python-only and is not in CI. It found no new hazard,
which is weak evidence that the hazard list is complete for inputs of this
shape, and no evidence about Java beyond the corpus.

## Parser decision for the Rust port

**Decision: a handwritten lexer and recursive-descent parser.** This
confirms the proposal in RFC-0001 section 2.

Reasons, each backed by a case above:

1. The lexer's behaviour depends on ANTLR's two tie-breaking rules, longest
   match and then first rule listed. `PRIORITY`, `BOOL` and `TOPIC_PATTERN`
   win over `IDENT` only by rule order, and the literal keywords (`H`, `v`,
   `A`, `Q`, `DO`, ...) are implicit tokens that also precede `IDENT`.
   A handwritten lexer states these rules explicitly; a parser library
   would have to be coaxed into reproducing them.
2. Whitespace is significant and positional. Most parser libraries assume
   it is skipped.
3. The legacy profile must reproduce specific faults (`b011`, `b012`,
   `b016`, `b019`) and the strict profile must reject them. Two profiles
   over one handwritten parser is simpler than two grammars.
4. Expressions are parsed twice today: once inside a message, where
   whitespace is an error, and again by the evaluator after stripping all
   whitespace. The Rust port needs both entry points and must decide, per
   profile, whether to keep the stripping.

The expression grammar is small enough for precedence climbing with five
levels: `*` `/`, then `+` `-`, then the six relational operators, then
`&&`, then `||`.

## Decisions the corpus forces on M1

These are not decided here. Each needs an answer before the Rust minifier
is written. One earlier entry is settled: named arguments and object keys
are written in insertion order, which both implementations now do.

| Question | Why it cannot be deferred |
| --- | --- |
| Does the legacy Rust profile reproduce `True` / `None` (`u007` to `u009`)? | It is a Python-only fault. Matching Java (`true` / `null`) is correct and breaks nothing that parses today. |
| Integer width for values, timestamps and TTL | Python is unbounded, Java is 32 or 64 bit. Rust needs a stated width and a stated error. |
| Does the Rust evaluator strip whitespace inside string literals (`e100`)? | Both implementations do. It is tagged bug-compatible, so legacy must and strict must not. |
| What are the limits on message size and nesting depth? | Neither implementation states one. Java now survives deep nesting by catching the stack overflow, and Python by its recursion limit; both depend on the runtime's stack, not on a rule. The Rust parser needs explicit limits and a defined error for exceeding them, in both profiles. |

## Fixed since the baseline

- The Java crash on deep nesting: `SAGMessageParser.parse` and
  `ExpressionEvaluator.evaluate` report `SAGParseException`.
- Java's minified order: the visitor uses insertion-ordered maps, so Java
  and Python produce the same wire form for named arguments and objects.
  This changes Java's output for any message with two or more named
  arguments or object keys whose hash order differed from the order
  written.

## M0 exit criteria

| Criterion | State |
| --- | --- |
| Tagged corpus at the 1.2.3 baseline | Done: 103 cases (71 parse, 24 expression, 8 guardrail); 63 normative, 30 bug-compatible, 10 undefined |
| Corpus passes on Python | Done, executed |
| Corpus passes on Java | Done: the corpus tests pass in the Maven workflow on pull request #15, including seven self-tests that require the runner to fail on damaged cases |
| Every porting hazard has a tagged case | Done |
| Grammar and module inventory | This document |
| Cargo workspace and CI | Done; the `no_std` build of the core crates passes in CI |
| Root LICENSE | Added (MIT) |
| README claims corrected | Done |
| Parser approach confirmed | Done, above |
