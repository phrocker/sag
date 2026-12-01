package com.sentrius.sag;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Deeply nested input must fail as a parse error. Before this was guarded, a
 * small message raised StackOverflowError, which is not an Exception and
 * escaped every caller's error handling.
 *
 * The depths here are far beyond what any default thread stack survives, so
 * the tests do not depend on the exact stack size of the JVM that runs them.
 */
class NestingTest {

    private static final String HEADER = "H v 1 id=m1 src=a dst=b ts=1\n";
    private static final int DEPTH = 100_000;

    private static String repeat(String s, int n) {
        StringBuilder sb = new StringBuilder(s.length() * n);
        for (int i = 0; i < n; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    /** What happened, as a word, so that assertions sit outside the try. */
    private static String outcomeOfParsing(String message) {
        try {
            SAGMessageParser.parse(message);
            return "accepted";
        } catch (SAGParseException expected) {
            return "parse error";
        } catch (Throwable t) {
            return "escaped as " + t.getClass().getName();
        }
    }

    private static void assertRejectedCleanly(String message) {
        assertEquals("parse error", outcomeOfParsing(message));
    }

    @Test
    void deeplyNestedListsAreAParseError() {
        assertRejectedCleanly(HEADER + "DO f(" + repeat("[", DEPTH) + repeat("]", DEPTH) + ")");
    }

    @Test
    void deeplyNestedObjectsAreAParseError() {
        assertRejectedCleanly(HEADER + "DO f(" + repeat("{\"k\":", DEPTH) + "1" + repeat("}", DEPTH) + ")");
    }

    @Test
    void deeplyNestedParenthesesAreAParseError() {
        assertRejectedCleanly(HEADER + "Q " + repeat("(", DEPTH) + "1" + repeat(")", DEPTH));
    }

    @Test
    void deeplyNestedIfStatementsAreAParseError() {
        assertRejectedCleanly(HEADER + repeat("IF a==1 THEN ", DEPTH) + "DO f()");
    }

    @Test
    void deeplyNestedExpressionIsAnEvaluationError() {
        String expr = repeat("(", DEPTH) + "1" + repeat(")", DEPTH);
        String outcome;
        try {
            ExpressionEvaluator.evaluate(expr, new MapContext());
            outcome = "accepted";
        } catch (SAGParseException expected) {
            outcome = "error";
        } catch (Throwable t) {
            outcome = "escaped as " + t.getClass().getName();
        }
        assertEquals("error", outcome);
    }

    @Test
    void theParserStillWorksAfterAnOverflow() throws SAGParseException {
        // The generated parser shares prediction caches between instances.
        // An overflow must not leave them unusable.
        assertRejectedCleanly(HEADER + "DO f(" + repeat("[", DEPTH) + repeat("]", DEPTH) + ")");
        assertEquals(1, SAGMessageParser.parse(HEADER + "DO f([1,[2,[3]]])").getStatements().size());
        assertEquals(Boolean.TRUE, ExpressionEvaluator.evaluate("((1+2))*3==9", new MapContext()));
    }
}
