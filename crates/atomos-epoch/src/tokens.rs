// SPDX-License-Identifier: Apache-2.0

//! Rust source as the tokens a reading of its paths needs, for
//! [`crate::reach`]: identifiers, `::`, the marks that delimit an item, and
//! the contents of string literals -- with comments, character literals,
//! lifetimes and numbers taken apart and left out.
//!
//! It is a lexer, not a parser, and it is total: any text, Rust or not, is
//! some tokens. What it must not do is let a comment or a string decide a
//! path: `"http://..."` is a string, not the start of a comment that hides
//! the rest of its line, and `// crate::x` in a comment names nothing.

/// One token of Rust source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token<'a> {
    /// An identifier or a keyword, a raw identifier without its `r#`.
    Name(&'a str),
    /// `::`.
    Separator,
    /// `->` or `=>`: neither closes an angle bracket.
    Arrow,
    /// A string literal of any kind, as written between its quotes.
    Text(&'a str),
    /// A lifetime or a label, `'a`.
    Lifetime,
    /// A character or a number.
    Value,
    /// Any other character: brackets, braces, `;`, `,`, `#`, `!`, `<`, `>`.
    Mark(char),
}

/// The tokens of `text`, comments left out.
pub(crate) fn of(text: &str) -> Vec<Token<'_>> {
    let mut lexer = Lexer { text, at: 0 };
    let mut tokens = Vec::new();
    while let Some(token) = lexer.next_token() {
        tokens.push(token);
    }
    tokens
}

/// Where a reading of `text` is.
struct Lexer<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Lexer<'a> {
    /// What is left of the text.
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    /// The character at the reading, if any.
    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    /// The character after the one at the reading, if any.
    fn peek_second(&self) -> Option<char> {
        self.rest().chars().nth(1)
    }

    /// Past one character, if there is one.
    fn bump(&mut self) {
        if let Some(character) = self.peek() {
            self.at += character.len_utf8();
        }
    }

    /// The next token, or none at the end of the text.
    fn next_token(&mut self) -> Option<Token<'a>> {
        loop {
            let character = self.peek()?;
            if character.is_whitespace() {
                self.bump();
            } else if self.rest().starts_with("//") {
                self.skip_line();
            } else if self.rest().starts_with("/*") {
                self.skip_block();
            } else {
                return Some(self.token(character));
            }
        }
    }

    /// The token that starts with `character`, which is no space and no
    /// comment.
    fn token(&mut self, character: char) -> Token<'a> {
        if character == '_' || character.is_ascii_alphabetic() {
            return self.word();
        }
        if character.is_ascii_digit() {
            while self
                .peek()
                .is_some_and(|next| next == '_' || next.is_ascii_alphanumeric())
            {
                self.bump();
            }
            return Token::Value;
        }
        if character == '"' {
            return self.quoted(0, false);
        }
        if character == '\'' {
            return self.quote_or_lifetime();
        }
        for (pair, token) in [
            ("::", Token::Separator),
            ("->", Token::Arrow),
            ("=>", Token::Arrow),
        ] {
            if self.rest().starts_with(pair) {
                self.at += pair.len();
                return token;
            }
        }
        self.bump();
        Token::Mark(character)
    }

    /// An identifier, a keyword, a raw identifier, or a string literal
    /// with a prefix: `b"…"`, `r#"…"#`, `c"…"`.
    fn word(&mut self) -> Token<'a> {
        let start = self.at;
        while self
            .peek()
            .is_some_and(|next| next == '_' || next.is_ascii_alphanumeric())
        {
            self.bump();
        }
        let word = &self.text[start..self.at];
        let raw = matches!(word, "r" | "br" | "cr");
        match self.peek() {
            Some('"') if raw || matches!(word, "b" | "c") => self.quoted(0, raw),
            Some('#') if raw => {
                let hashes = self.rest().bytes().take_while(|byte| *byte == b'#').count();
                if self.rest()[hashes..].starts_with('"') {
                    self.at += hashes;
                    self.quoted(hashes, true)
                } else if word == "r" {
                    // `r#name`: a raw identifier, the name without its `r#`.
                    self.bump();
                    let start = self.at;
                    while self
                        .peek()
                        .is_some_and(|next| next == '_' || next.is_ascii_alphanumeric())
                    {
                        self.bump();
                    }
                    Token::Name(&self.text[start..self.at])
                } else {
                    Token::Name(word)
                }
            }
            Some('\'') if word == "b" => {
                self.quote_or_lifetime();
                Token::Value
            }
            _ => Token::Name(word),
        }
    }

    /// A string literal from its opening quote: up to the quote that ends
    /// it -- with `hashes` hashes after it -- or the end of the text. A
    /// `raw` string knows no escapes.
    fn quoted(&mut self, hashes: usize, raw: bool) -> Token<'a> {
        self.bump();
        let start = self.at;
        let closing = format!("\"{}", "#".repeat(hashes));
        loop {
            let Some(character) = self.peek() else {
                return Token::Text(&self.text[start..]);
            };
            if !raw && character == '\\' {
                self.bump();
                self.bump();
            } else if self.rest().starts_with(&closing) {
                let end = self.at;
                self.at += closing.len();
                return Token::Text(&self.text[start..end]);
            } else {
                self.bump();
            }
        }
    }

    /// A character literal, or a lifetime or a label: `'a'` and `'\n'` are
    /// characters, `'a` is a lifetime.
    fn quote_or_lifetime(&mut self) -> Token<'a> {
        self.bump();
        if self.peek() == Some('\\') {
            self.bump();
            self.bump();
            while self.peek().is_some_and(|next| next != '\'') {
                self.bump();
            }
            self.bump();
            return Token::Value;
        }
        if self.peek_second() == Some('\'') {
            self.bump();
            self.bump();
            return Token::Value;
        }
        while self
            .peek()
            .is_some_and(|next| next == '_' || next.is_ascii_alphanumeric())
        {
            self.bump();
        }
        Token::Lifetime
    }

    /// Past a line comment, to its line's end.
    fn skip_line(&mut self) {
        while self.peek().is_some_and(|next| next != '\n') {
            self.bump();
        }
    }

    /// Past a block comment, which nests, to its end or the text's.
    fn skip_block(&mut self) {
        let mut depth = 0usize;
        while !self.rest().is_empty() {
            if self.rest().starts_with("/*") {
                depth += 1;
                self.at += 2;
            } else if self.rest().starts_with("*/") {
                self.at += 2;
                depth -= 1;
                if depth == 0 {
                    return;
                }
            } else {
                self.bump();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Token, of};

    #[test]
    fn a_comment_names_nothing_and_a_string_hides_no_code() {
        // Technique: example-based against the Rust Reference's lexical
        // grammar (comments nest; a string's `//` is no comment).
        let tokens = of("let a = \"http://x\"; crate::b // crate::c\n/* crate::d /* e */ f */ g");
        assert_eq!(
            tokens,
            [
                Token::Name("let"),
                Token::Name("a"),
                Token::Mark('='),
                Token::Text("http://x"),
                Token::Mark(';'),
                Token::Name("crate"),
                Token::Separator,
                Token::Name("b"),
                Token::Name("g"),
            ]
        );
    }

    #[test]
    fn every_kind_of_literal_is_one_token() {
        // Technique: equivalence classes of the Reference's literals --
        // plain, escaped, byte, C and raw strings, characters (an escape of
        // one character and of several), bytes, numbers -- against lifetimes
        // and raw identifiers.
        let tokens = of(
            "r#\"a \" b\"# br\"c\" b\"d\\\"\" c\"e\" 'x' '\\'' '\\u{e9}' b'y' 'a: 0x1f_u8 r#type -> => r\"\\\"",
        );
        assert_eq!(
            tokens,
            [
                Token::Text("a \" b"),
                Token::Text("c"),
                Token::Text("d\\\""),
                Token::Text("e"),
                Token::Value,
                Token::Value,
                Token::Value,
                Token::Value,
                Token::Lifetime,
                Token::Mark(':'),
                Token::Value,
                Token::Name("type"),
                Token::Arrow,
                Token::Arrow,
                Token::Text("\\"),
            ]
        );
    }

    #[test]
    fn text_cut_short_ends_its_last_token() {
        // Technique: boundary values -- each construct the text ends inside.
        assert_eq!(of("\"open"), [Token::Text("open")]);
        assert_eq!(of("r##\"open\"#"), [Token::Text("open\"#")]);
        assert_eq!(of("/* open /* deeper */"), []);
        assert_eq!(of("'\\"), [Token::Value]);
        assert_eq!(of("r#"), [Token::Name("")]);
        assert_eq!(
            of("br#x"),
            [Token::Name("br"), Token::Mark('#'), Token::Name("x")]
        );
        assert_eq!(of("\u{e9}"), [Token::Mark('\u{e9}')]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_to_its_end(text in any::<String>()) {
            // Technique: property-based; oracle: totality -- the lexer
            // returns for every input, and never more tokens than characters.
            let tokens = of(&text);
            proptest::prop_assert!(tokens.len() <= text.chars().count());
        }
    }
}
