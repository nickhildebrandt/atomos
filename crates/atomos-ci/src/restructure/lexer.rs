// SPDX-License-Identifier: Apache-2.0

//! Where each line of Rust source begins: in code, and at which depth of
//! braces, or inside a string or a block comment. That is what moving a
//! test module needs to know of Rust's lexical grammar (the Reference,
//! "Tokens"): a line that begins inside a string is part of the string's
//! value and keeps its indentation; every other line of the module is
//! indented by its block, and a brace closes a block only in code. What
//! a file's comments say is read by where each lies ([`comments`]).

use std::ops::Range;

/// Where a line begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// In code, inside this many braces.
    Code(usize),
    /// Inside a string literal: its value goes on.
    String,
    /// Inside a block comment.
    Comment,
}

/// What the lexer is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Code,
    Line,
    Block(usize),
    Quoted,
    Raw(usize),
}

/// Where each line of `source` begins, a line being what `str::lines`
/// gives; braces a string or comment holds are none.
#[must_use]
pub fn starts(source: &str) -> Vec<Start> {
    let bytes = source.as_bytes();
    let mut starts = vec![Start::Code(0)];
    let mut lexer = Lexer::of(bytes);
    while let Some(step) = lexer.next() {
        // Every line's end passed over, whatever the step: an escaped line
        // end in a string is one too.
        for _ in bytes[step].iter().filter(|byte| **byte == b'\n') {
            starts.push(match lexer.state {
                State::Code | State::Line => Start::Code(lexer.depth),
                State::Block(_) => Start::Comment,
                State::Quoted | State::Raw(_) => Start::String,
            });
        }
    }
    // `str::lines` gives no line after a final line end.
    if source.ends_with('\n') || source.is_empty() {
        starts.pop();
    }
    starts
}

/// The bytes of each comment of `source`, in order: a line comment --
/// a documentation comment among them -- from its `//` to its line's end,
/// and a block comment from its `/*` to its `*/`, the comments nested in it
/// with it. One never closed reaches the end.
#[must_use]
pub fn comments(source: &str) -> Vec<Range<usize>> {
    let mut lexer = Lexer::of(source.as_bytes());
    let mut comments = Vec::new();
    let mut open = None;
    while let Some(step) = lexer.next() {
        let inside = matches!(lexer.state, State::Line | State::Block(_));
        match open {
            None if inside => open = Some(step.start),
            Some(start) if !inside => {
                comments.push(start..step.end);
                open = None;
            }
            _ => {}
        }
    }
    comments.extend(open.map(|start| start..source.len()));
    comments
}

/// Rust's lexical grammar, as far as strings and comments: each step a
/// token's opening or closing, or a byte between, with the state after it.
struct Lexer<'a> {
    /// The source.
    bytes: &'a [u8],
    /// Where the next step begins.
    at: usize,
    /// What the lexer is in after the last step.
    state: State,
    /// The braces of code open after the last step.
    depth: usize,
}

impl<'a> Lexer<'a> {
    /// The lexer at the beginning of `bytes`, in code.
    fn of(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            state: State::Code,
            depth: 0,
        }
    }
}

impl Iterator for Lexer<'_> {
    /// The bytes of a step.
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        let bytes = self.bytes;
        let at = self.at;
        let byte = *bytes.get(at)?;
        let next = bytes.get(at + 1).copied();
        let mut step = 1;
        match self.state {
            State::Code => match byte {
                b'/' if next == Some(b'/') => self.state = State::Line,
                b'/' if next == Some(b'*') => {
                    self.state = State::Block(1);
                    step = 2;
                }
                b'"' => self.state = State::Quoted,
                b'r' if raw_start(bytes, at) => {
                    let hashes = bytes[at + 1..]
                        .iter()
                        .take_while(|byte| **byte == b'#')
                        .count();
                    self.state = State::Raw(hashes);
                    step = 2 + hashes;
                }
                b'\'' => step = quote(bytes, at),
                b'{' => self.depth += 1,
                b'}' => self.depth = self.depth.saturating_sub(1),
                _ => {}
            },
            State::Line => {
                if byte == b'\n' {
                    self.state = State::Code;
                }
            }
            State::Block(nested) => {
                if byte == b'/' && next == Some(b'*') {
                    self.state = State::Block(nested + 1);
                    step = 2;
                } else if byte == b'*' && next == Some(b'/') {
                    self.state = if nested == 1 {
                        State::Code
                    } else {
                        State::Block(nested - 1)
                    };
                    step = 2;
                }
            }
            State::Quoted => match byte {
                b'\\' => step = 2,
                b'"' => self.state = State::Code,
                _ => {}
            },
            State::Raw(hashes) => {
                let closes = byte == b'"'
                    && bytes.len() > at + hashes
                    && bytes[at + 1..=at + hashes].iter().all(|byte| *byte == b'#');
                if closes {
                    self.state = State::Code;
                    step = 1 + hashes;
                }
            }
        }
        let end = (at + step).min(bytes.len());
        self.at = end;
        Some(at..end)
    }
}

/// Whether the `r` at `at` begins a raw string: `r"`, `r#"`, `br"`, `cr"`
/// and their hashed forms, the `r` no identifier's last letter.
fn raw_start(bytes: &[u8], at: usize) -> bool {
    let hashes = bytes[at + 1..]
        .iter()
        .take_while(|byte| **byte == b'#')
        .count();
    if bytes.get(at + 1 + hashes) != Some(&b'"') {
        return false;
    }
    let ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;
    match at.checked_sub(1).map(|before| bytes[before]) {
        None => true,
        Some(b'b' | b'c') => at < 2 || !ident(bytes[at - 2]),
        Some(before) => !ident(before),
    }
}

/// How far the `'` at `at` reaches: past a character literal -- `'x'`,
/// `'\n'`, `'\''`, `'\u{1F600}'`, or one character of several bytes --
/// or only itself, a lifetime's or a label's.
fn quote(bytes: &[u8], at: usize) -> usize {
    if bytes.get(at + 1) == Some(&b'\\') {
        // An escape: to the quote after it.
        return bytes
            .get(at + 3..)
            .and_then(|rest| rest.iter().position(|byte| *byte == b'\''))
            .map_or(1, |close| close + 4);
    }
    // One character, of one to four bytes, then the closing quote.
    let width = bytes.get(at + 1).map_or(0, |lead| match lead {
        0xf0.. => 4,
        0xe0.. => 3,
        0xc0.. => 2,
        _ => 1,
    });
    if width > 0 && bytes.get(at + 1 + width) == Some(&b'\'') {
        width + 2
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use super::{Start, comments, starts};

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    #[test]
    fn a_brace_in_code_opens_a_block_and_one_in_a_string_or_comment_does_not() {
        let source =
            "fn f() {\n    let x = \"{\";\n    // {\n    /* { */ let y = '{';\n    g(x, '}');\n}\n";
        assert_eq!(
            starts(source),
            [
                Start::Code(0),
                Start::Code(1),
                Start::Code(1),
                Start::Code(1),
                Start::Code(1),
                Start::Code(1),
            ]
        );
    }

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_inside_a_string_or_a_block_comment_says_so() {
        let source = "a(\"one\n  two\\\n three\");\nb(r#\"x\n\"# );\n/* c\n /* nested\n */\n d */\nbr\"y\n\";\nc\"\nz\";\n";
        assert_eq!(
            starts(source),
            [
                Start::Code(0),
                Start::String,
                Start::String,
                Start::Code(0),
                Start::String,
                Start::Code(0),
                Start::Comment,
                Start::Comment,
                Start::Comment,
                Start::Code(0),
                Start::String,
                Start::Code(0),
                Start::String,
            ]
        );
    }

    /// Verifies: REQ-CI-598. Technique: boundary. Oracle: specification.
    #[test]
    fn a_lifetime_is_no_character_and_an_identifier_s_r_no_raw_string() {
        let source = "fn f<'a>(x: &'a str) -> char { let r#type = 1; let bar = 2; 'l: loop { break 'l; }; '\\'' }\n{\nx\n";
        assert_eq!(
            starts(source),
            [Start::Code(0), Start::Code(0), Start::Code(1)]
        );
        let wide = "let s = ['\u{e9}', '\u{2192}', '\u{1f600}', '\\u{41}', '\\n']; {\n}";
        assert_eq!(starts(wide), [Start::Code(0), Start::Code(1)]);
        // A quote at the end, and an escape never closed.
        assert_eq!(starts("'"), [Start::Code(0)]);
        assert_eq!(starts("'\\x"), [Start::Code(0)]);
        assert_eq!(starts("'\\"), [Start::Code(0)]);
        assert_eq!(starts("bar\"x\n\""), [Start::Code(0), Start::String]);
        assert_eq!(starts("r#x"), [Start::Code(0)]);
        assert_eq!(starts("abr\"\n\""), [Start::Code(0), Start::String]);
        assert_eq!(starts("r\"\n\""), [Start::Code(0), Start::String]);
        assert_eq!(starts(""), Vec::<Start>::new());
        assert_eq!(starts("}\n{"), [Start::Code(0), Start::Code(0)]);
    }

    /// Verifies: REQ-DEP-288. Technique: partition -- a line comment, a
    /// documentation comment, a nested block comment, the markers inside a
    /// string, a raw string and a character, and a comment never closed.
    /// Oracle: specification -- each comment's bytes whole, nothing of a
    /// literal's.
    #[test]
    fn a_comment_is_read_whole_and_a_literal_s_markers_are_none() {
        let source = "let a = \"// no\"; // one\n/// two\nlet b = r#\"/* no */\"#; /* three /* in */ */\nlet c = '/'; /* open";
        let said: Vec<&str> = comments(source)
            .into_iter()
            .map(|comment| &source[comment])
            .collect();
        assert_eq!(
            said,
            ["// one\n", "/// two\n", "/* three /* in */ */", "/* open"]
        );
        assert_eq!(comments(""), Vec::<Range<usize>>::new());
    }
}
