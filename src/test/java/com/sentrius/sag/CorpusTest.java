package com.sentrius.sag;

import com.sentrius.sag.model.*;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs the language-neutral compatibility corpus in {@code corpus/}.
 *
 * The corpus format, including the canonical AST and value forms produced
 * here, is specified in corpus/README.md. Normative and bug-compatible cases
 * are asserted. Undefined cases are executed but their outcome is not
 * asserted.
 */
class CorpusTest {

    private static final Path CORPUS = Paths.get("corpus");

    // ---- canonical forms (must match corpus/tools/sag_canon.py byte for byte) ----

    static String canonString(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '"') {
                sb.append("\\\"");
            } else if (ch == '\\') {
                sb.append("\\\\");
            } else if (ch < 0x20) {
                sb.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
            } else {
                sb.append(ch);
            }
        }
        return sb.append('"').toString();
    }

    @SuppressWarnings("unchecked")
    static String canonValue(Object v) {
        if (v == null) {
            return "null";
        }
        if (v instanceof Boolean) {
            return v.toString();
        }
        if (v instanceof Double || v instanceof Float) {
            long bits = Double.doubleToLongBits(((Number) v).doubleValue());
            return "{\"$f64\":\"" + String.format(Locale.ROOT, "%016x", bits) + "\"}";
        }
        if (v instanceof Number) {
            return v.toString();
        }
        if (v instanceof String) {
            return canonString((String) v);
        }
        if (v instanceof List) {
            return ((List<Object>) v).stream().map(CorpusTest::canonValue)
                .collect(Collectors.joining(",", "[", "]"));
        }
        if (v instanceof Map) {
            TreeMap<String, Object> sorted = new TreeMap<>((Map<String, Object>) v);
            return sorted.entrySet().stream()
                .map(e -> canonString(e.getKey()) + ":" + canonValue(e.getValue()))
                .collect(Collectors.joining(",", "{", "}"));
        }
        throw new IllegalArgumentException("no canonical form for " + v.getClass().getName());
    }

    private static String obj(String... keysAndValues) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < keysAndValues.length; i += 2) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(canonString(keysAndValues[i])).append(':').append(keysAndValues[i + 1]);
        }
        return sb.append('}').toString();
    }

    static String canonStatement(Statement stmt) {
        if (stmt instanceof ActionStatement) {
            ActionStatement a = (ActionStatement) stmt;
            return obj(
                "type", canonString("action"),
                "verb", canonString(a.getVerb()),
                "args", canonValue(a.getArgs()),
                "named_args", canonValue(a.getNamedArgs()),
                "policy", canonValue(a.getPolicy()),
                "policy_expr", canonValue(a.getPolicyExpr()),
                "priority", canonValue(a.getPriority()),
                "reason", canonValue(a.getReason()));
        }
        if (stmt instanceof QueryStatement) {
            QueryStatement q = (QueryStatement) stmt;
            return obj(
                "type", canonString("query"),
                "expression", canonValue(q.getExpression()),
                "constraint", canonValue(q.getConstraint()));
        }
        if (stmt instanceof AssertStatement) {
            AssertStatement a = (AssertStatement) stmt;
            return obj(
                "type", canonString("assert"),
                "path", canonString(a.getPath()),
                "value", canonValue(a.getValue()));
        }
        if (stmt instanceof ControlStatement) {
            ControlStatement c = (ControlStatement) stmt;
            return obj(
                "type", canonString("control"),
                "condition", canonValue(c.getCondition()),
                "then", c.getThenStatement() != null ? canonStatement(c.getThenStatement()) : "null",
                "else", c.getElseStatement() != null ? canonStatement(c.getElseStatement()) : "null");
        }
        if (stmt instanceof EventStatement) {
            EventStatement e = (EventStatement) stmt;
            return obj(
                "type", canonString("event"),
                "name", canonString(e.getEventName()),
                "args", canonValue(e.getArgs()),
                "named_args", canonValue(e.getNamedArgs()));
        }
        if (stmt instanceof ErrorStatement) {
            ErrorStatement e = (ErrorStatement) stmt;
            return obj(
                "type", canonString("error"),
                "code", canonString(e.getErrorCode()),
                "message", canonValue(e.getMessage()));
        }
        if (stmt instanceof FoldStatement) {
            FoldStatement f = (FoldStatement) stmt;
            return obj(
                "type", canonString("fold"),
                "fold_id", canonString(f.getFoldId()),
                "summary", canonString(f.getSummary()),
                "state", canonValue(f.getState()));
        }
        if (stmt instanceof RecallStatement) {
            return obj(
                "type", canonString("recall"),
                "fold_id", canonString(((RecallStatement) stmt).getFoldId()));
        }
        if (stmt instanceof SubscribeStatement) {
            SubscribeStatement s = (SubscribeStatement) stmt;
            return obj(
                "type", canonString("subscribe"),
                "topic", canonString(s.getTopic()),
                "filter", canonValue(s.getFilterExpr()));
        }
        if (stmt instanceof UnsubscribeStatement) {
            return obj(
                "type", canonString("unsubscribe"),
                "topic", canonString(((UnsubscribeStatement) stmt).getTopic()));
        }
        if (stmt instanceof KnowledgeStatement) {
            KnowledgeStatement k = (KnowledgeStatement) stmt;
            return obj(
                "type", canonString("knowledge"),
                "topic", canonString(k.getTopic()),
                "value", canonValue(k.getValue()),
                "version", String.valueOf(k.getVersion()));
        }
        throw new IllegalArgumentException("unknown statement " + stmt.getClass().getName());
    }

    static String canonMessage(Message msg) {
        Header h = msg.getHeader();
        String header = obj(
            "version", String.valueOf(h.getVersion()),
            "id", canonString(h.getMessageId()),
            "src", canonString(h.getSource()),
            "dst", canonString(h.getDestination()),
            "ts", String.valueOf(h.getTimestamp()),
            "corr", canonValue(h.getCorrelation()),
            "ttl", canonValue(h.getTtl()));
        String statements = msg.getStatements().stream().map(CorpusTest::canonStatement)
            .collect(Collectors.joining(",", "[", "]"));
        return obj("header", header, "statements", statements);
    }

    // ---- corpus access ----

    private static String read(Path path) throws IOException {
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }

    private static Map<String, String> meta(Path caseDir) throws IOException {
        Map<String, String> out = new HashMap<>();
        for (String line : read(caseDir.resolve("meta.txt")).split("\n")) {
            int sep = line.indexOf(": ");
            if (sep > 0) {
                out.put(line.substring(0, sep), line.substring(sep + 2));
            }
        }
        return out;
    }

    private static MapContext context(Path caseDir) throws IOException {
        MapContext ctx = new MapContext();
        for (String line : read(caseDir.resolve("context.tsv")).split("\n")) {
            if (line.isEmpty()) {
                continue;
            }
            String[] parts = line.split("\t", -1);
            String path = parts[0];
            String type = parts[1];
            String value = parts[2];
            switch (type) {
                case "int":
                    ctx.set(path, Integer.parseInt(value));
                    break;
                case "float":
                    ctx.set(path, Double.parseDouble(value));
                    break;
                case "bool":
                    ctx.set(path, "true".equals(value));
                    break;
                case "string":
                    ctx.set(path, value);
                    break;
                case "null":
                    ctx.set(path, null);
                    break;
                default:
                    throw new IllegalArgumentException("unknown context type " + type);
            }
        }
        return ctx;
    }

    private static String oneLine(String s) {
        String flat = s.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n");
        return flat.length() > 160 ? flat.substring(0, 160) + "..." : flat;
    }

    private static void report(Path caseDir, String observed) {
        System.out.println("CORPUS-OBSERVED java " + caseDir.getFileName() + " " + observed);
    }

    private static List<Path> cases(String kind) throws IOException {
        try (Stream<Path> stream = Files.list(CORPUS.resolve(kind))) {
            return stream.filter(Files::isDirectory).sorted().collect(Collectors.toList());
        }
    }

    // ---- tests ----

    @Test
    void corpusIsPresent() throws IOException {
        assertFalse(cases("parse").isEmpty());
        assertFalse(cases("expr").isEmpty());
        assertFalse(cases("guardrail").isEmpty());
    }

    @TestFactory
    Stream<DynamicTest> parseCases() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (Path caseDir : cases("parse")) {
            tests.add(DynamicTest.dynamicTest(caseDir.getFileName().toString(), () -> runParse(caseDir)));
        }
        return tests.stream();
    }

    private static void runParse(Path caseDir) throws IOException {
        Map<String, String> meta = meta(caseDir);
        String text = read(caseDir.resolve("input.sag"));

        if ("undefined".equals(meta.get("tag"))) {
            // Nothing is asserted. The outcome is printed so that a CI log
            // records what this implementation does, including errors that
            // are not SAGParseException.
            String observed;
            try {
                observed = "ok " + oneLine(MessageMinifier.toMinifiedString(SAGMessageParser.parse(text)));
            } catch (SAGParseException e) {
                observed = "SAGParseException";
            } catch (Throwable t) {
                observed = "UNCAUGHT " + t.getClass().getName();
            }
            report(caseDir, observed);
            return;
        }

        if ("error".equals(meta.get("expect"))) {
            assertThrows(SAGParseException.class, () -> SAGMessageParser.parse(text));
            return;
        }

        Message message;
        try {
            message = SAGMessageParser.parse(text);
        } catch (SAGParseException e) {
            fail("expected a successful parse: " + e.getMessage());
            return;
        }
        String ast = canonMessage(message);
        assertEquals(read(caseDir.resolve("expected.ast.json")), ast + "\n");

        String minified = MessageMinifier.toMinifiedString(message);
        assertEquals(read(caseDir.resolve("expected.min.sag")), minified);

        String roundtrip;
        try {
            String again = canonMessage(SAGMessageParser.parse(minified));
            roundtrip = again.equals(ast) ? "stable" : "changed";
        } catch (SAGParseException e) {
            roundtrip = "unparseable";
        }
        assertEquals(meta.get("roundtrip"), roundtrip);
    }

    @TestFactory
    Stream<DynamicTest> exprCases() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (Path caseDir : cases("expr")) {
            tests.add(DynamicTest.dynamicTest(caseDir.getFileName().toString(), () -> runExpr(caseDir)));
        }
        return tests.stream();
    }

    private static void runExpr(Path caseDir) throws IOException {
        Map<String, String> meta = meta(caseDir);
        String expr = read(caseDir.resolve("expr.txt"));
        MapContext ctx = context(caseDir);

        if ("undefined".equals(meta.get("tag"))) {
            String observed;
            try {
                observed = "ok " + canonValue(ExpressionEvaluator.evaluate(expr, ctx));
            } catch (SAGParseException e) {
                observed = "error";
            } catch (Throwable t) {
                observed = "UNCAUGHT " + t.getClass().getName();
            }
            report(caseDir, observed);
            return;
        }

        String result;
        try {
            result = canonValue(ExpressionEvaluator.evaluate(expr, ctx));
        } catch (SAGParseException e) {
            result = "error";
        }
        assertEquals(read(caseDir.resolve("expected.txt")), result + "\n");
    }

    @TestFactory
    Stream<DynamicTest> guardrailCases() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (Path caseDir : cases("guardrail")) {
            tests.add(DynamicTest.dynamicTest(caseDir.getFileName().toString(), () -> runGuardrail(caseDir)));
        }
        return tests.stream();
    }

    private static void runGuardrail(Path caseDir) throws IOException, SAGParseException {
        Map<String, String> meta = meta(caseDir);
        Message message = SAGMessageParser.parse(read(caseDir.resolve("input.sag")));
        GuardrailValidator.ValidationResult outcome =
            GuardrailValidator.validate((ActionStatement) message.getStatements().get(0), context(caseDir));
        String result = outcome.isValid() ? "valid" : "invalid " + outcome.getErrorCode();

        if ("undefined".equals(meta.get("tag"))) {
            return;
        }
        assertEquals(read(caseDir.resolve("expected.txt")), result + "\n");
    }

    // ---- the runner must be able to fail ----
    //
    // A corpus that is green is only evidence if a wrong expectation turns it
    // red. Each test copies a real case, damages one expectation, and
    // requires the runner to object.

    private interface Edit {
        String apply(String old);
    }

    private static Path damaged(String kind, String caseId, String file, Edit edit) throws IOException {
        Path copy = Files.createTempDirectory("sag-corpus-").resolve(caseId);
        Files.createDirectories(copy);
        try (Stream<Path> files = Files.list(CORPUS.resolve(kind).resolve(caseId))) {
            for (Path f : files.collect(Collectors.toList())) {
                Files.copy(f, copy.resolve(f.getFileName()), StandardCopyOption.REPLACE_EXISTING);
            }
        }
        Path target = copy.resolve(file);
        Files.write(target, edit.apply(read(target)).getBytes(StandardCharsets.UTF_8));
        return copy;
    }

    @Test
    void runnerDetectsAWrongAst() throws IOException {
        Path c = damaged("parse", "p004-positional-scalars", "expected.ast.json", old -> old.replace("42", "43"));
        assertThrows(AssertionError.class, () -> runParse(c));
    }

    @Test
    void runnerDetectsAWrongMinifiedForm() throws IOException {
        Path c = damaged("parse", "p005-named-arg", "expected.min.sag", old -> old + " ");
        assertThrows(AssertionError.class, () -> runParse(c));
    }

    @Test
    void runnerDetectsAWrongRoundtripClaim() throws IOException {
        Path c = damaged("parse", "b019-query-string-literal", "meta.txt",
            old -> old.replace("roundtrip: unparseable", "roundtrip: stable"));
        assertThrows(AssertionError.class, () -> runParse(c));
    }

    @Test
    void runnerDetectsAnInputThatShouldHaveBeenRejected() throws IOException {
        Path c = damaged("parse", "p100-no-header", "input.sag", old -> "H v 1 id=m1 src=a dst=b ts=1\nDO start()");
        assertThrows(AssertionError.class, () -> runParse(c));
    }

    @Test
    void runnerDetectsAnInputThatShouldHaveParsed() throws IOException {
        Path c = damaged("parse", "p001-minimal-action", "input.sag", old -> "DO start()");
        assertThrows(AssertionError.class, () -> runParse(c));
    }

    @Test
    void runnerDetectsAWrongExpressionResult() throws IOException {
        Path c = damaged("expr", "e005-path-compare", "expected.txt", old -> "false\n");
        assertThrows(AssertionError.class, () -> runExpr(c));
    }

    @Test
    void runnerDetectsAWrongGuardrailVerdict() throws IOException {
        Path c = damaged("guardrail", "g002-expr-false", "expected.txt", old -> "valid\n");
        assertThrows(AssertionError.class, () -> runGuardrail(c));
    }

    @Test
    void floatCanonicalFormIsBitExact() {
        assertEquals("{\"$f64\":\"3ff8000000000000\"}", canonValue(1.5));
        assertNotEquals(canonValue(0.1 + 0.2), canonValue(0.3));
        assertNotEquals(canonValue(1), canonValue(1.0));
        assertEquals("true", canonValue(Boolean.TRUE));
    }
}
