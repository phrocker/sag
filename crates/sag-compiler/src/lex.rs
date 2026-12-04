//! Tokens.

use std::fmt;

/// Where and why the text was refused. Lines and columns count from one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// The line.
    pub line: usize,
    /// The column.
    pub column: usize,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.line, self.column, self.message)
    }
}

impl std::error::Error for Diagnostic {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    /// A name or a keyword.
    Word(String),
    /// A quoted string, unescaped.
    Text(String),
    /// An integer.
    Number(i64),
    /// Punctuation.
    Sym(&'static str),
    /// The end of the text.
    End,
}

#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub tok: Tok,
    pub line: usize,
    pub column: usize,
}

const SYMBOLS: [&str; 13] = [
    "->", ">=", "..", "{", "}", "(", ")", ";", ":", ",", ".", "<", "=",
];

/// Whether a character may appear in the text at all, given the one
/// after it.
///
/// The text is a policy that people review, so what a reviewer sees must
/// be what is compiled. Allowed: printable ASCII, tab, a line feed, a
/// carriage return directly before a line feed, and letters and digits of
/// other scripts. Refused, everywhere, comments and strings included:
/// every other control code (a lone carriage return makes some editors and
/// every terminal show a different line), other line and paragraph
/// separators, spaces other than the ASCII space, characters with no width
/// or that reorder the display, combining marks and variation selectors,
/// symbols and punctuation outside ASCII, and letters that display as
/// blank.
fn allowed(c: char, next: Option<char>) -> bool {
    match c {
        '\n' | '\t' | ' '..='~' => true,
        '\r' => next == Some('\n'),
        _ if c.is_ascii() => false,
        // Letters that are shown as nothing.
        '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{3164}' | '\u{FFA0}' => false,
        _ => c.is_alphanumeric(),
    }
}

pub(crate) fn lex(source: &str) -> Result<Vec<Token>, Diagnostic> {
    let chars: Vec<char> = source.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line, mut column) = (0usize, 1usize, 1usize);
    let fail = |line, column, message: &str| Diagnostic {
        line,
        column,
        message: message.to_string(),
    };
    // Before anything else, and everywhere: a comment or a string is no
    // place to hide a character either.
    let (mut l, mut col) = (1usize, 1usize);
    for (at, &c) in chars.iter().enumerate() {
        if !allowed(c, chars.get(at + 1).copied()) {
            return Err(fail(
                l,
                col,
                &format!(
                    "the character U+{:04X} is not allowed anywhere, comments and strings included: it cannot be seen, or looks like something else, or changes how the text is shown",
                    c as u32
                ),
            ));
        }
        if c == '\n' {
            l += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    while i < chars.len() {
        let c = chars[i];
        let (at_line, at_column) = (line, column);
        let mut advance = |n: usize, i: &mut usize| {
            for _ in 0..n {
                if chars[*i] == '\n' {
                    line += 1;
                    column = 1;
                } else {
                    column += 1;
                }
                *i += 1;
            }
        };
        if c.is_whitespace() {
            advance(1, &mut i);
            continue;
        }
        // Comments run to the end of the line.
        if c == '#' || (c == '/' && chars.get(i + 1) == Some(&'/')) {
            while i < chars.len() && chars[i] != '\n' {
                advance(1, &mut i);
            }
            continue;
        }
        if c == '"' {
            let mut text = String::new();
            let mut j = i + 1;
            loop {
                match chars.get(j) {
                    None | Some('\n') => {
                        return Err(fail(at_line, at_column, "this string is never closed"))
                    }
                    Some('"') => break,
                    Some('\\') => match chars.get(j + 1) {
                        Some(e @ ('"' | '\\')) => {
                            text.push(*e);
                            j += 2;
                        }
                        _ => {
                            return Err(fail(
                                at_line,
                                at_column + (j - i),
                                "in a string, a backslash may only come before a quote or another backslash",
                            ))
                        }
                    },
                    Some(other) => {
                        text.push(*other);
                        j += 1;
                    }
                }
            }
            advance(j + 1 - i, &mut i);
            out.push(Token {
                tok: Tok::Text(text),
                line: at_line,
                column: at_column,
            });
            continue;
        }
        let negative = c == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit);
        if c.is_ascii_digit() || negative {
            let mut j = i + usize::from(negative);
            while chars.get(j).is_some_and(char::is_ascii_digit) {
                j += 1;
            }
            let digits: String = chars[i..j].iter().collect();
            let value = digits
                .parse::<i64>()
                .map_err(|_| fail(at_line, at_column, "this number does not fit in 64 bits"))?;
            advance(j - i, &mut i);
            out.push(Token {
                tok: Tok::Number(value),
                line: at_line,
                column: at_column,
            });
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let mut j = i;
            loop {
                match chars.get(j) {
                    Some(ch) if ch.is_ascii_alphanumeric() || *ch == '_' => j += 1,
                    // A hyphen belongs to a name only between two name
                    // characters, so that `a->b` is still an arrow.
                    Some('-')
                        if chars
                            .get(j + 1)
                            .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '_') =>
                    {
                        j += 1
                    }
                    _ => break,
                }
            }
            let word: String = chars[i..j].iter().collect();
            advance(j - i, &mut i);
            out.push(Token {
                tok: Tok::Word(word),
                line: at_line,
                column: at_column,
            });
            continue;
        }
        let rest: String = chars[i..chars.len().min(i + 2)].iter().collect();
        match SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
            Some(symbol) => {
                advance(symbol.len(), &mut i);
                out.push(Token {
                    tok: Tok::Sym(symbol),
                    line: at_line,
                    column: at_column,
                });
            }
            None => {
                return Err(fail(
                    at_line,
                    at_column,
                    &format!("the character {c:?} is not part of the language"),
                ))
            }
        }
    }
    out.push(Token {
        tok: Tok::End,
        line,
        column,
    });
    Ok(out)
}
