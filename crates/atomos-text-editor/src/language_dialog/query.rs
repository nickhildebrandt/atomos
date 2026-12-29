// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-language-dialog.c`, `src/editor-language-row.c`;
//! ported to Rust, folded by the desktop's one folding where upstream lowers.
//!
//! What a person typed into the search of the language and the encoding
//! dialog, and which rows it keeps (GNOME Text Editor's
//! `editor_language_dialog_filter` and `_editor_language_row_match`,
//! `src/editor-language-dialog.c`, `src/editor-language-row.c`).
//!
//! Upstream lowers the text, puts it between two `*` and turns every space
//! into one, and matches the result as a GLib pattern against a row's
//! identifier and its name, both lowered: "c sharp" finds "C#"'s row by
//! its name "c sharp", and "py 3" finds "python3". A `*` the person types
//! is any run of characters and a `?` any one, as GLib's patterns read
//! them. Here the text and the row are folded by the desktop's one folding
//! ([`atomos_matching::folded`], decision 0205) where upstream lowers
//! them, so that case and accents are aside alike, and a `?` stands for
//! one character of the folding. Only the ASCII `*` and `?` and white
//! space typed are a pattern's own -- any white space, as the desktop's
//! one matching splits words, the ideographic space an input method types
//! too, where upstream turns the ASCII space alone into a run: the text
//! is split at them before the runs between are folded, so that a
//! full-width `\u{FF1F}` or `\u{FF0A}`, and the spacing diaeresis
//! `\u{A8}`, whose folding is a space, are characters to find.

use atomos_matching::folded;

/// A part of a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    /// Any run of characters, the empty run too: a `*` or white space
    /// typed.
    Run,
    /// Any one character: a `?` typed.
    One,
    /// This character, of the folding of what was typed.
    Character(char),
}

/// A search of the rows: the folded pattern, or nothing, which keeps
/// every row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Query {
    /// The pattern, `None` where the search is empty.
    pattern: Option<Vec<Token>>,
}

impl Query {
    /// The search for `text`, as typed.
    #[must_use]
    pub fn new(text: &str) -> Self {
        if text.is_empty() {
            return Self::default();
        }
        let mut pattern = vec![Token::Run];
        let mut literal = String::new();
        for character in text.chars() {
            let wildcard = match character {
                '?' => Token::One,
                '*' => Token::Run,
                _ if character.is_whitespace() => Token::Run,
                _ => {
                    literal.push(character);
                    continue;
                }
            };
            pattern.extend(folded(&literal).chars().map(Token::Character));
            literal.clear();
            pattern.push(wildcard);
        }
        pattern.extend(folded(&literal).chars().map(Token::Character));
        pattern.push(Token::Run);
        Self {
            pattern: Some(pattern),
        }
    }

    /// Whether a row of `identifier` and `name` is kept: always where the
    /// search is empty, else where either matches, compared folded.
    #[must_use]
    pub fn keeps(&self, identifier: &str, name: &str) -> bool {
        match &self.pattern {
            None => true,
            Some(pattern) => [identifier, name].iter().any(|text| {
                let text: Vec<char> = folded(text).chars().collect();
                matches(pattern, &text)
            }),
        }
    }
}

/// Whether `text` matches the GLib pattern `pattern`: a run any run, one
/// any one character, every other character itself. Iterative, with one
/// point to return to, so that its time is bounded by the product of the
/// lengths.
fn matches(pattern: &[Token], text: &[char]) -> bool {
    let (mut at, mut from) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while from < text.len() {
        match pattern.get(at) {
            Some(Token::Run) => {
                star = Some((at, from));
                at += 1;
            }
            Some(Token::One) => {
                at += 1;
                from += 1;
            }
            Some(&Token::Character(expected)) if expected == text[from] => {
                at += 1;
                from += 1;
            }
            _ => match star {
                Some((star_at, star_from)) => {
                    at = star_at + 1;
                    from = star_from + 1;
                    star = Some((star_at, star_from + 1));
                }
                None => return false,
            },
        }
    }
    pattern[at..].iter().all(|token| *token == Token::Run)
}

#[cfg(test)]
mod tests {
    use super::Token::{Character, Run};
    use super::{Query, matches};

    #[test]
    fn an_empty_search_keeps_every_row() {
        assert!(Query::new("").keeps("c", "C"));
        assert!(Query::new("").keeps("", ""));
    }

    #[test]
    fn a_search_finds_a_part_of_the_identifier_or_the_name() {
        let query = Query::new("Py");
        assert!(query.keeps("python3", "Python 3"));
        assert!(Query::new("script").keeps("js", "JavaScript"));
        assert!(!Query::new("rust").keeps("c", "C"));
    }

    #[test]
    fn a_space_is_any_run_of_characters() {
        assert!(Query::new("py 3").keeps("python3", "Python 3"));
        assert!(Query::new("utf 16").keeps("utf-16le", "Unicode (UTF-16LE)"));
        assert!(!Query::new("3 py").keeps("python3", "Python 3"));
    }

    #[test]
    fn a_typed_star_and_question_mark_are_wildcards_as_in_glib() {
        assert!(Query::new("c?").keeps("cpp", "C++"));
        assert!(Query::new("c*p").keeps("cpp", "C++"));
        assert!(!Query::new("x?").keeps("x", "X"));
    }

    #[test]
    fn upper_and_lower_case_are_one() {
        assert!(Query::new("JAVASCRIPT").keeps("js", "JavaScript"));
        assert!(Query::new("\u{e4}").keeps("x", "\u{c4}"));
    }

    #[test]
    fn the_rows_and_the_text_fold_by_the_desktops_one_folding() {
        // Accents either way round, and the full case folding.
        assert!(Query::new("a").keeps("x", "\u{c4}"));
        assert!(Query::new("\u{e4}").keeps("x", "A"));
        assert!(Query::new("strasse").keeps("x", "Stra\u{df}e"));
        assert!(Query::new("cyrillic \u{ff08}").keeps("koi8-r", "Cyrillic (KOI8-R)"));
        // A vowel sign of class 0 still tells words apart.
        assert!(!Query::new("\u{915}\u{93E}").keeps("x", "\u{915}\u{93F}"));
    }

    #[test]
    fn only_the_ascii_wildcards_typed_are_wildcards() {
        // The full-width question mark and star fold to the ASCII ones,
        // and are still characters to find.
        assert!(!Query::new("c\u{FF1F}").keeps("cpp", "C++"));
        assert!(Query::new("c\u{FF1F}").keeps("x", "C?"));
        assert!(!Query::new("c\u{FF0A}p").keeps("cpp", "C++"));
        assert!(Query::new("c\u{FF0A}p").keeps("x", "c*p"));
        // The spacing diaeresis folds to a space, which is no wildcard
        // either: it finds a space alone.
        assert!(!Query::new("py\u{A8}3").keeps("python3", "Python3"));
        assert!(Query::new("py\u{A8}3").keeps("x", "Py 3"));
    }

    #[test]
    fn any_white_space_typed_is_a_run() {
        // The ideographic space an input method types, and an em space.
        assert!(Query::new("py\u{3000}3").keeps("python3", "Python 3"));
        assert!(Query::new("utf\u{2003}16").keeps("utf-16le", "Unicode (UTF-16LE)"));
        assert!(Query::new("\u{3000}").keeps("c", "C"));
    }

    #[test]
    fn matching_backtracks_past_a_false_start() {
        assert!(matches(
            &[Run, Character('a'), Character('b'), Run],
            &['a', 'a', 'b']
        ));
        assert!(!matches(&[Character('a')], &['a', 'b']));
        assert!(matches(&[Run], &[]));
        assert!(!matches(&[Character('a')], &[]));
    }
}
