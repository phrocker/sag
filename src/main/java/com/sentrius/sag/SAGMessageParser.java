package com.sentrius.sag;

import com.sentrius.sag.model.Message;
import org.antlr.v4.runtime.*;

public class SAGMessageParser {

    public static Message parse(String input) throws SAGParseException {
        try {
            CharStream charStream = CharStreams.fromString(input);
            SAGLexer lexer = new SAGLexer(charStream);
            lexer.removeErrorListeners();
            lexer.addErrorListener(ThrowingErrorListener.INSTANCE);
            
            CommonTokenStream tokens = new CommonTokenStream(lexer);
            SAGParser parser = new SAGParser(tokens);
            parser.removeErrorListeners();
            parser.addErrorListener(ThrowingErrorListener.INSTANCE);
            
            SAGParser.MessageContext messageContext = parser.message();
            
            SAGModelVisitor visitor = new SAGModelVisitor();
            return (Message) visitor.visit(messageContext);
        } catch (Exception e) {
            throw new SAGParseException("Failed to parse SAG message: " + e.getMessage(), e);
        } catch (StackOverflowError e) {
            // Deeply nested input exhausts the stack in the recursive-descent
            // parser or the visitor. That is an Error, not an Exception, so
            // without this clause one small message would escape as an
            // uncaught error and take the calling thread with it.
            throw new SAGParseException("Failed to parse SAG message: nesting too deep");
        }
    }

    private static class ThrowingErrorListener extends BaseErrorListener {
        public static final ThrowingErrorListener INSTANCE = new ThrowingErrorListener();

        @Override
        public void syntaxError(Recognizer<?, ?> recognizer, Object offendingSymbol,
                              int line, int charPositionInLine, String msg, RecognitionException e) {
            throw new RuntimeException("Syntax error at line " + line + ":" + charPositionInLine + " - " + msg);
        }
    }
}
