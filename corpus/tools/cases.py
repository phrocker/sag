"""Authoring source for the SAG compatibility corpus.

Each case names its input, its tag and a one-line note. Expected outputs are
not written here: build_corpus.py derives them from the reference
implementation (python-sag at the 1.2.3 baseline) and writes the case
directories. Tags are assigned by judgement, not by what the reference does:

  normative       all implementations must agree; Rust must match.
  bug-compatible  current behaviour is wrong or surprising but relied on;
                  Rust matches it in the legacy profile only.
  undefined       implementations differ or the result is unusable;
                  nothing is asserted; Rust rejects the input.
"""

H = "H v 1 id=m1 src=a dst=b ts=1\n"

N, B, U = "normative", "bug-compatible", "undefined"

# (id, tag, input, note)
PARSE = [
    ("p001-minimal-action", N, H + "DO start()", "Smallest valid message."),
    ("p002-header-corr-ttl", N, "H v 1 id=msg1 src=agent1 dst=agent2 ts=1234567890 corr=parent1 ttl=30\nDO start()", "Optional header fields."),
    ("p003-header-corr-dash", N, "H v 1 id=m1 src=a dst=b ts=1 corr=-\nDO start()", "corr=- means no correlation."),
    ("p004-positional-scalars", N, H + 'DO f("s",42,1.5,true,false,null)', "Every scalar value type."),
    ("p005-named-arg", N, H + 'DO deploy("app1", version=42)', "One named argument after a positional one."),
    ("p006-policy-prio-reason", N, H + 'DO deploy("app1") P:security PRIO=HIGH BECAUSE balance>1000', "All three optional action clauses."),
    ("p007-reason-string", N, H + 'DO deploy("app1") BECAUSE "manual request"', "String reason."),
    ("p008-policy-expr", N, H + 'DO deploy("app1") P:security:role=="admin"', "Policy clause with an expression."),
    ("p009-query-where", N, H + "Q cpu WHERE cpu>80", "Query with constraint."),
    ("p010-assert", N, H + "A state.ready = true", "Assert a path."),
    ("p011-control-else", N, H + "IF ready==true THEN DO start() ELSE DO wait()", "Control statement with both branches."),
    ("p012-control-no-else", N, H + "IF ready==true THEN DO start()", "Control statement without ELSE."),
    ("p013-event", N, H + 'EVT deployComplete("app1")', "Event with one argument."),
    ("p014-error-with-message", N, H + 'ERR TIMEOUT "Connection timed out"', "Error with message."),
    ("p015-error-bare", N, H + "ERR TIMEOUT", "Error without message."),
    ("p016-fold-state", N, H + 'FOLD fold123 "Summary of prior work" STATE {"key": "value"}', "Fold with single-key state."),
    ("p017-fold-no-state", N, H + 'FOLD fold123 "Summary"', "Fold without state."),
    ("p018-recall", N, H + "RECALL fold123", "Recall."),
    ("p019-subscribe-filter", N, H + "SUB sys.** WHERE level>3", "Subscribe to a wildcard topic with a filter."),
    ("p020-unsubscribe", N, H + "UNSUB sys.*", "Unsubscribe from a single-level wildcard."),
    ("p021-know", N, H + 'KNOW config.region = "eu" v 3', "Knowledge statement with version."),
    ("p022-multi-statement", N, H + 'DO a(); Q x;A s.t = 1;', "Separators with and without space, trailing semicolon."),
    ("p023-list-values", N, H + "DO f([1,2,3],[[1],[]])", "Lists and nested lists."),
    ("p024-object-single-key", N, H + 'DO f({"k": [1, {"n": null}]})', "Object and nested object, one key each."),
    ("p025-path-colon-suffix", N, H + "A memory:abc.field = 1", "Path segment with a colon suffix."),
    ("p026-string-escapes", N, H + r'DO f("a\"b","tab\there","nl\nx")', "Quote, tab and newline escapes."),
    ("p027-crlf", N, "H v 1 id=m1 src=a dst=b ts=1\r\nDO start()", "CRLF between header and body."),
    ("p028-blank-lines", N, "H v 1 id=m1 src=a dst=b ts=1\n\n\nDO start()", "Several newlines between header and body."),
    ("p029-number-normalization", N, H + "DO f(007,1.50)", "Leading zeros and trailing fraction zeros are not preserved."),
    ("p031-named-args-keep-order", N, H + "DO f(b=1, a=2)", "Named arguments are minified in the order written, not sorted and not in hash order."),
    ("p032-object-keys-keep-order", N, H + 'DO f({"b": 1, "a": 2})', "Object keys are minified in the order written."),
    ("p033-three-named-args", N, H + "DO f(zeta=1, alpha=2, mid=3)", "Three named arguments, in the order written."),
    ("p034-event-named-args-keep-order", N, H + "EVT done(b=1, a=2)", "Event named arguments keep their order too."),
    ("p035-fold-state-keeps-order", N, H + 'FOLD f1 "s" STATE {"b": 1, "a": {"d": 1, "c": 2}}', "Fold state keeps key order at every level."),
    ("p030-readme-example", N, 'H v 1 id=msg1 src=agent1 dst=agent2 ts=1234567890 corr=parent1 ttl=30\nDO deploy("app1", version=42) P:security PRIO=HIGH BECAUSE balance>1000;Q health.status WHERE cpu>80;A state.ready = true;IF ready==true THEN DO start() ELSE DO wait();EVT deployComplete("app1");ERR TIMEOUT "Connection timed out";FOLD fold123 "Summary of prior work" STATE {"key": "value"};RECALL fold123', "The README example as one message."),
    # --- must be rejected ---
    ("p100-no-header", N, "DO start()", "Header is mandatory."),
    ("p101-empty", N, "", "Empty input."),
    ("p102-header-only", N, "H v 1 id=m1 src=a dst=b ts=1\n", "Body is mandatory."),
    ("p103-unknown-statement", N, H + "RUN start()", "Unknown statement keyword."),
    ("p104-unterminated-string", N, H + 'DO f("abc)', "Unterminated string."),
    ("p105-header-field-order", N, "H v 1 src=a id=m1 dst=b ts=1\nDO start()", "Header fields are positional."),
    ("p106-deep-list-nesting", N, H + "DO f(" + "[" * 3000 + "]" * 3000 + ")", "Lists nested 3000 deep are rejected as a parse failure, never as a crash."),
    ("p107-deep-paren-nesting", N, H + "Q " + "(" * 3000 + "1" + ")" * 3000, "Parentheses nested 3000 deep are rejected as a parse failure, never as a crash."),
    ("p108-deep-if-chain", N, H + "IF a==1 THEN " * 3000 + "DO f()", "IF statements nested 3000 deep are rejected as a parse failure, never as a crash."),
    # --- hazards: surprising but relied on ---
    ("b001-negative-number", B, H + "DO f(-1)", "Numbers have no sign."),
    ("b002-trailing-newline", B, H + "DO start()\n", "A trailing newline after the body."),
    ("b003-space-in-expr", B, H + "DO f() BECAUSE balance > 1000", "Whitespace inside an expression in a message."),
    ("b004-hyphen-ident", B, H + "DO f(x-1)", "IDENT allows '-': x-1 is one identifier, not subtraction."),
    ("b005-dotted-verb", B, H + "DO a.b.c()", "IDENT allows '.': a dotted name is one identifier."),
    ("b006-subtraction-in-query", B, H + "Q 10-2*3", "Subtraction only lexes when the left side is not an identifier."),
    ("b007-keyword-v-as-arg", B, H + "DO f(v)", "'v' is a literal token and cannot be a bare identifier."),
    ("b008-keyword-a-as-verb", B, H + "DO A()", "'A' is a literal token and cannot be a verb."),
    ("b009-priority-word-as-arg", B, H + "DO f(HIGH)", "PRIORITY words lex before IDENT."),
    ("b010-bool-prefix-ident", B, H + "DO f(truthy)", "Longest match: an identifier that starts with a keyword."),
    ("b011-escape-order", B, H + r'DO f("a\\nb")', "Escaped backslash followed by n: unquote order turns it into a newline."),
    ("b012-path-string-conflation", B, H + "DO f(health.status)", "A path value and a string are the same AST value; minify writes the path back as a quoted string."),
    ("b013-duplicate-named-arg", B, H + "DO f(a=1, a=2)", "Duplicate named arguments: the last one wins silently."),
    ("b014-duplicate-object-key", B, H + 'DO f({"k": 1, "k": 2})', "Duplicate object keys: the last one wins silently."),
    ("b015-topic-pattern-as-value", B, H + "DO f(a.*)", "TOPIC_PATTERN lexes before IDENT, so a wildcard is not a value."),
    ("b016-reason-string-roundtrip", B, H + 'DO f() BECAUSE "a>b"', "A string reason and an expression reason are the same AST value."),
    ("b017-ident-leading-digit", B, H + "DO f(1abc)", "INT then IDENT with no separator."),
    ("b018-leading-space", B, " " + H + "DO start()", "Leading whitespace before the header."),
    ("b019-query-string-literal", B, H + 'Q "hello world"', "A string query is minified without quotes and no longer parses."),
    ("b020-logical-reason-quoted", B, H + "DO f() BECAUSE ready&&armed", "An expression reason with only logical operators is minified as a quoted string."),
    # --- implementations differ or output is unusable ---
    ("u003-int-over-32-bits", U, H + "DO f(2147483648)", "Java parses value INT with Integer.parseInt and fails; Python accepts."),
    ("u004-large-float", U, H + "DO f(10000000000000000000000.0)", "Python minifies to 1e+22, Java to 1.0E22; neither re-parses."),
    ("u005-timestamp-over-64-bits", U, "H v 1 id=m1 src=a dst=b ts=99999999999999999999\nDO start()", "Java parses ts with Long.parseLong and fails; Python accepts."),
    ("u007-query-bool-literal", U, H + "Q true", "Python minifies the literal as True, which re-parses as a path; Java writes true."),
    ("u008-query-null-literal", U, H + "Q null", "Python minifies the literal as None, which re-parses as a path; Java writes null."),
    ("u009-control-bool-condition", U, H + "IF true THEN DO start()", "Python minifies the condition as True; Java writes true."),
    ("u006-ttl-over-32-bits", U, "H v 1 id=m1 src=a dst=b ts=1 ttl=2147483648\nDO start()", "Java parses ttl with Integer.parseInt and fails; Python accepts."),
]

# (id, tag, expression, context rows [(path, type, value)], note)
EXPR = [
    ("e001-mul-before-add", N, "2+3*4", [], "Precedence fixed in 1.2.3."),
    ("e002-mul-before-sub", N, "10-2*3", [], "Precedence fixed in 1.2.3."),
    ("e003-and-before-or", N, "true||false&&false", [], "Precedence fixed in 1.2.3."),
    ("e004-rel-before-and", N, 'role=="admin"&&env=="prod"', [("role", "string", "admin"), ("env", "string", "prod")], "Precedence fixed in 1.2.3."),
    ("e005-path-compare", N, "balance>1000", [("balance", "int", "1500")], "Path lookup and numeric comparison."),
    ("e006-path-compare-false", N, "balance>1000", [("balance", "int", "5")], "Comparison that fails."),
    ("e007-parentheses", N, "(1+2)*3", [], "Parentheses."),
    ("e008-nested-path", N, "a.b>=2", [("a.b", "int", "2")], "Dotted path into a nested context."),
    ("e009-int-float-equal", N, "1==1.0", [], "Numbers compare by value."),
    ("e010-missing-equals-null", N, "missing==null", [], "A missing path is null."),
    ("e011-missing-compare", N, "missing>5", [], "Ordering against null is false, not an error."),
    ("e012-string-compare-error", N, '"a">1', [], "Ordering on non-numbers is an error."),
    ("e013-arithmetic-result", N, "7/2", [], "Arithmetic always yields a float."),
    ("e014-string-equality", N, 'name=="ab"', [("name", "string", "ab")], "String equality."),
    ("e016-deep-paren-nesting", N, "(" * 3000 + "1" + ")" * 3000, [], "Parentheses nested 3000 deep are an error, never a crash."),
    ("e015-division-by-zero", N, "1/0", [], "Division by zero is an error in both implementations."),
    ("e100-whitespace-in-string", B, 'name=="a b"', [("name", "string", "ab")], "All whitespace is stripped before parsing, including inside string literals."),
    ("e101-spaced-subtraction", B, "balance - 1 > 0", [("balance", "int", "5")], "After whitespace stripping, balance-1 is one identifier and looks up a missing path."),
    ("e102-spaced-expression", B, "balance > 1000", [("balance", "int", "1500")], "Whitespace around operators is accepted by the evaluator, though not inside a message."),
    ("e103-string-truthiness", B, '"x"&&true', [], "Non-empty strings are truthy."),
    ("e104-number-truthiness", B, "0||false", [], "Zero is falsy."),
    ("e200-bool-equals-int", U, "true==1", [], "Python treats bool as a number and returns true; Java returns false."),
    ("e201-bool-ordering", U, "flag>0", [("flag", "bool", "true")], "Python returns true; Java raises because Boolean is not a Number."),
    ("e203-int-over-32-bits", U, "2147483648>1", [], "Java fails to parse the literal; Python evaluates."),
]

# (id, tag, message input, context rows, note)
GUARDRAIL = [
    ("g001-expr-true", N, H + "DO deploy() BECAUSE balance>1000", [("balance", "int", "1500")], "Expression reason that holds."),
    ("g002-expr-false", N, H + "DO deploy() BECAUSE balance>1000", [("balance", "int", "5")], "Expression reason that fails."),
    ("g003-missing-path", N, H + "DO deploy() BECAUSE limit>5", [], "A missing path fails the precondition."),
    ("g100-no-reason", B, H + "DO deploy()", [], "No BECAUSE clause passes: the guardrail is opt-in by the sender."),
    ("g101-string-reason", B, H + 'DO deploy() BECAUSE "because I said so"', [], "A string reason passes without evaluation."),
    ("g102-string-with-operator", B, H + 'DO deploy() BECAUSE "cost > budget is fine"', [], "A string reason containing an operator character is evaluated as an expression."),
    ("g103-arithmetic-reason", B, H + "DO deploy() BECAUSE balance+1", [("balance", "int", "5")], "An expression with no comparison or logical operator is treated as a plain string and passes."),
    ("g104-string-with-equals", B, H + 'DO deploy() BECAUSE "a==a"', [], "A string reason that happens to be a true expression."),
]
