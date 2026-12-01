# SAG compatibility corpus

This directory pins what SAG release 1.2.3 does, in files that any
implementation can read. It exists so that the Rust port (RFC-0001,
milestone M1) cannot drift from the Java and Python implementations without
a test failing.

The corpus is evidence about compatibility. It makes no security claim.

## Tags

Every case carries one tag in `meta.txt`. Tags are assigned by judgement,
not by what the reference implementation happens to do.

| Tag | Meaning | What a runner does |
| --- | --- | --- |
| `normative` | Correct behaviour. All implementations must agree. | Assert. |
| `bug-compatible` | Wrong or surprising, but relied on. Rust matches it in the legacy profile only; the strict profile rejects it. | Assert. |
| `undefined` | Implementations differ, or the output is unusable. Rust rejects the input. | Execute, assert nothing. The Java runner prints a `CORPUS-OBSERVED` line with what it saw, including errors that are not parse errors. |

## Layout

```
corpus/
  parse/<id>/       a whole message: parse, canonical AST, minified form
  expr/<id>/        an expression evaluated against a context
  guardrail/<id>/   a BECAUSE clause validated against a context
  tools/            the canonical serializer and the corpus builder
```

Case ids start with `p`, `e` or `g` for normative cases, `b` (or a `1xx`
number) for bug-compatible ones, and `u` (or `2xx`) for undefined ones.
The tag in `meta.txt` is authoritative, not the id.

### Files in a case

| File | Present in | Content |
| --- | --- | --- |
| `meta.txt` | all | `key: value` lines: `tag`, `expect` (`ok`, `error` or `unspecified`), `baseline`, `note`, and for parse cases `roundtrip` |
| `input.sag` | parse, guardrail | The message, byte for byte. No newline is added. |
| `expr.txt` | expr | The expression, byte for byte. |
| `context.tsv` | expr, guardrail | One `path<TAB>type<TAB>value` row per context entry. Types: `int`, `float`, `bool`, `string`, `null`. May be empty. |
| `expected.ast.json` | parse, `expect: ok` | Canonical AST followed by one newline. |
| `expected.min.sag` | parse, `expect: ok` | Minified message, byte for byte. |
| `expected.txt` | expr, guardrail | Canonical value or `error` (expr); `valid` or `invalid <CODE>` (guardrail). One trailing newline. |
| `observed.python.*` | undefined cases | What the Python reference did. Informational only. |

`roundtrip` records what happens when the minified form is parsed again:
`stable` (same AST), `changed` (different AST) or `unparseable`.

For a guardrail case the validator is applied to the first statement of the
message, which is always an action.

## Canonical forms

Runners compare strings, so every implementation must produce these forms
byte for byte. The reference is `tools/sag_canon.py`; the Java equivalent
is in `src/test/java/com/sentrius/sag/CorpusTest.java`.

**Values**

- `null`, `true`, `false`.
- Integers in decimal.
- Floats as `{"$f64":"<16 hex digits>"}`: the IEEE 754 binary64 bits,
  big-endian, lower-case. This avoids every language's float formatting.
- Strings in double quotes. `"` and `\` are escaped with a backslash.
  Code points below U+0020 are written `\u00xx` in lower-case hex. All other
  characters are written as themselves in UTF-8.
- Lists as `[a,b]` with no spaces.
- Objects as `{"k":v}` with no spaces, keys sorted. Corpus keys stay within
  the Basic Multilingual Plane so that code-point order and UTF-16 order
  agree.

**AST**

An object with `header` then `statements`. Keys appear in exactly this
order:

| Node | Keys |
| --- | --- |
| header | `version`, `id`, `src`, `dst`, `ts`, `corr`, `ttl` |
| action | `type`, `verb`, `args`, `named_args`, `policy`, `policy_expr`, `priority`, `reason` |
| query | `type`, `expression`, `constraint` |
| assert | `type`, `path`, `value` |
| control | `type`, `condition`, `then`, `else` |
| event | `type`, `name`, `args`, `named_args` |
| error | `type`, `code`, `message` |
| fold | `type`, `fold_id`, `summary`, `state` |
| recall | `type`, `fold_id` |
| subscribe | `type`, `topic`, `filter` |
| unsubscribe | `type`, `topic` |
| knowledge | `type`, `topic`, `value`, `version` |

`type` is the lower-case node name. Absent optional fields are `null`.
`named_args` and object values are sorted by key, so the canonical AST does
not record argument order.

## Changing the corpus

Cases are authored in `tools/cases.py`. Expected files are generated:

```
python-sag/.venv/bin/python corpus/tools/build_corpus.py --report
```

The builder derives expected output from the Python implementation, so a
new `normative` case must be reviewed by a person before it is committed:
the builder records what the reference does, and only review decides
whether that is correct. CI rebuilds the corpus and fails if the committed
files differ.

## Can the runners fail?

Yes, and it is tested. Each runner has self-tests that copy a real case,
damage one expectation and require a failure: a wrong AST, a wrong minified
form, a wrong round-trip claim, a wrong expression result, a wrong
guardrail verdict, an input that should have been rejected and one that
should have parsed.

## Runners

| Implementation | Runner | Status |
| --- | --- | --- |
| Python | `python-sag/tests/test_corpus.py` | Runs in the Python workflow |
| Java | `src/test/java/com/sentrius/sag/CorpusTest.java` | Runs in the Maven workflow |
| Rust | not written | Milestone M1 |
