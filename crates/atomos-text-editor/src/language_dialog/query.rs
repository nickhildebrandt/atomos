// SPDX-License-Identifier: GPL-3.0-or-later

//! What a person typed into the search of the language and the encoding
//! dialog, and which rows it keeps (GNOME Text Editor 51.0's
//! `editor_language_dialog_filter` and `_editor_language_row_match`,
//! `src/editor-language-dialog.c`, `src/editor-language-row.c`).
//!
//! Upstream lowers the text, puts it between two `*` and turns every space
//! into one, and matches the result as a GLib pattern against a row's
//! identifier and its name, both lowered: "c sharp" finds "C#"'s row by
//! its name "c sharp", and "py 3" finds "python3". A `*` the person types
//! is any run of characters and a `?` any one, as GLib's patterns read
//! them.

/// A search of the rows: the lowered pattern, or nothing, which keeps
/// every row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Query {
    /// The pattern's characters, `None` where the search is empty.
    pattern: Option<Vec<char>>,
}

impl Query {
    /// The search for `text`, as typed.
    #[must_use]
    pub fn new(text: &str) -> Self {
        if text.is_empty() {
            return Self::default();
        }
        let mut pattern = vec!['*'];
        pattern.extend(
            text.to_lowercase()
                .chars()
                .map(|character| if character == ' ' { '*' } else { character }),
        );
        pattern.push('*');
        Self {
            pattern: Some(pattern),
        }
    }

    /// Whether a row of `identifier` and `name` is kept: always where the
    /// search is empty, else where either matches, compared lowered.
    #[must_use]
    pub fn keeps(&self, identifier: &str, name: &str) -> bool {
        match &self.pattern {
            None => true,
            Some(pattern) => [identifier, name].iter().any(|text| {
                let text: Vec<char> = text.to_lowercase().chars().collect();
                matches(pattern, &text)
            }),
        }
    }
}

/// Whether `text` matches the GLib pattern `pattern`: `*` any run, `?` any
/// one character, every other character itself. Iterative, with one point
/// to return to, so that its time is bounded by the product of the lengths.
fn matches(pattern: &[char], text: &[char]) -> bool {
    let (mut at, mut from) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while from < text.len() {
        match pattern.get(at) {
            Some('*') => {
                star = Some((at, from));
                at += 1;
            }
            Some(&expected) if expected == '?' || expected == text[from] => {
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
    pattern[at..].iter().all(|character| *character == '*')
}

#[cfg(test)]
mod tests {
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
    fn matching_backtracks_past_a_false_start() {
        assert!(matches(&['*', 'a', 'b', '*'], &['a', 'a', 'b']));
        assert!(!matches(&['a'], &['a', 'b']));
        assert!(matches(&['*'], &[]));
        assert!(!matches(&['a'], &[]));
    }
}
