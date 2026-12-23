// SPDX-License-Identifier: Apache-2.0

//! The ruleset's text cut into tokens: words, quoted strings, punctuation,
//! the ends of lines -- which end a statement in nftables' language, as `;`
//! does -- and comments, which run from `#` to the end of their line.

/// What a token is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// A run of characters that are none of the others: a keyword, a
    /// number, an address, a prefix, a name, `@set`, a lone `.` or `:`.
    Word(String),
    /// A string between double quotes, without them.
    Quoted(String),
    /// One of `{ } ( ) , ; & | =`, or `==` and `!=`.
    Punctuation(&'static str),
    /// The end of a line.
    Newline,
    /// A comment, from after its `#` to the end of its line.
    Comment(String),
}

/// A token, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Token {
    /// What it is.
    pub(super) kind: Kind,
    /// Its line, from 1.
    pub(super) line: usize,
    /// Its first byte in the text.
    pub(super) start: usize,
    /// The byte after its last.
    pub(super) end: usize,
}

/// Why the text cannot be cut into tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Untokenised {
    /// A quoted string the line ends inside.
    Unterminated(usize),
    /// A `!` that is not the beginning of `!=`.
    LoneBang(usize),
}

/// The characters that end a word.
const SEPARATING: &[char] = &['{', '}', '(', ')', ',', ';', '&', '|', '"', '#', '=', '!'];

/// `text`, cut into tokens.
pub(super) fn cut(text: &str) -> Result<Vec<Token>, Untokenised> {
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut characters = text.char_indices().peekable();
    while let Some((start, character)) = characters.next() {
        let single = |kind: Kind, end: usize| Token {
            kind,
            line,
            start,
            end,
        };
        match character {
            '\n' => {
                tokens.push(single(Kind::Newline, start + 1));
                line += 1;
            }
            ' ' | '\t' | '\r' => {}
            '#' => {
                let mut end = start + 1;
                while let Some(&(at, next)) = characters.peek() {
                    if next == '\n' {
                        break;
                    }
                    end = at + next.len_utf8();
                    characters.next();
                }
                tokens.push(single(
                    Kind::Comment(text[start + 1..end].trim().to_owned()),
                    end,
                ));
            }
            '"' => {
                let mut end = None;
                for (at, next) in characters.by_ref() {
                    match next {
                        '"' => {
                            end = Some(at);
                            break;
                        }
                        '\n' => break,
                        _ => {}
                    }
                }
                let end = end.ok_or(Untokenised::Unterminated(line))?;
                tokens.push(single(
                    Kind::Quoted(text[start + 1..end].to_owned()),
                    end + 1,
                ));
            }
            '=' => {
                if characters.next_if(|&(_, next)| next == '=').is_some() {
                    tokens.push(single(Kind::Punctuation("=="), start + 2));
                } else {
                    tokens.push(single(Kind::Punctuation("="), start + 1));
                }
            }
            '!' => {
                characters
                    .next_if(|&(_, next)| next == '=')
                    .ok_or(Untokenised::LoneBang(line))?;
                tokens.push(single(Kind::Punctuation("!="), start + 2));
            }
            '{' | '}' | '(' | ')' | ',' | ';' | '&' | '|' => {
                let punctuation = match character {
                    '{' => "{",
                    '}' => "}",
                    '(' => "(",
                    ')' => ")",
                    ',' => ",",
                    ';' => ";",
                    '&' => "&",
                    _ => "|",
                };
                tokens.push(single(Kind::Punctuation(punctuation), start + 1));
            }
            _ => {
                let mut end = start + character.len_utf8();
                while let Some(&(at, next)) = characters.peek() {
                    if next.is_whitespace() || SEPARATING.contains(&next) {
                        break;
                    }
                    end = at + next.len_utf8();
                    characters.next();
                }
                tokens.push(single(Kind::Word(text[start..end].to_owned()), end));
            }
        }
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::{Kind, Untokenised, cut};

    fn kinds(text: &str) -> Vec<Kind> {
        cut(text)
            .expect("the text cuts")
            .into_iter()
            .map(|token| token.kind)
            .collect()
    }

    fn word(text: &str) -> Kind {
        Kind::Word(text.to_owned())
    }

    /// Verifies: REQ-FIREWALL-1. Technique: syntax, every token class once.
    /// Oracle: specification (nftables' lexical grammar, the subset atomos
    /// writes).
    #[test]
    fn every_kind_of_token_is_cut_where_nftables_cuts_it() {
        assert_eq!(
            kinds("iifname { \"a\", \"b\" } tcp flags & (fin|syn) == syn ip daddr != @x.y;\n"),
            vec![
                word("iifname"),
                Kind::Punctuation("{"),
                Kind::Quoted("a".to_owned()),
                Kind::Punctuation(","),
                Kind::Quoted("b".to_owned()),
                Kind::Punctuation("}"),
                word("tcp"),
                word("flags"),
                Kind::Punctuation("&"),
                Kind::Punctuation("("),
                word("fin"),
                Kind::Punctuation("|"),
                word("syn"),
                Kind::Punctuation(")"),
                Kind::Punctuation("=="),
                word("syn"),
                word("ip"),
                word("daddr"),
                Kind::Punctuation("!="),
                word("@x.y"),
                Kind::Punctuation(";"),
                Kind::Newline,
            ]
        );
        assert_eq!(
            kinds("policy = { a: 1 }\taccept\t# why, \"quoted\"\n# alone"),
            vec![
                word("policy"),
                Kind::Punctuation("="),
                Kind::Punctuation("{"),
                word("a:"),
                word("1"),
                Kind::Punctuation("}"),
                word("accept"),
                Kind::Comment("why, \"quoted\"".to_owned()),
                Kind::Newline,
                Kind::Comment("alone".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-FIREWALL-1. Technique: partition, each invalid class.
    /// Oracle: specification.
    #[test]
    fn a_string_left_open_and_a_lone_bang_are_refused_with_their_lines() {
        assert_eq!(cut("a\n\"open\nb\""), Err(Untokenised::Unterminated(2)));
        assert_eq!(cut("\"open"), Err(Untokenised::Unterminated(1)));
        assert_eq!(cut("a\n\nb ! c"), Err(Untokenised::LoneBang(3)));
    }

    /// Verifies: REQ-FIREWALL-1. Technique: boundary, the lines a token
    /// spans and its bytes. Oracle: specification.
    #[test]
    fn a_token_knows_its_line_and_its_bytes() {
        let tokens = cut("a\n  bb \"c\"").expect("the text cuts");
        let places: Vec<(usize, usize, usize)> = tokens
            .iter()
            .map(|token| (token.line, token.start, token.end))
            .collect();
        assert_eq!(places, vec![(1, 0, 1), (1, 1, 2), (2, 4, 6), (2, 7, 10)]);
    }
}
