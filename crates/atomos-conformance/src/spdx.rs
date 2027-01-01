// SPDX-License-Identifier: Apache-2.0

//! The one reader of an SPDX licence expression (SPDX specification,
//! annex D), which every check of a licence asks: the `deps` stage's
//! licence rule (`atomos-ci`'s `deps::licences`, which spells what it reads
//! as its table writes it) and C-LICENCE-2's judgement of what a fuzz
//! target feeds (this crate's `licence_headers`). An expression is read into
//! its alternatives, each the set of licences that all apply, so that what
//! an expression offers is a question of sets, never of its text.

use std::collections::BTreeSet;

/// How many alternatives an expression may have once its `AND`s are
/// multiplied out: a crate's licence has a handful, and a text that has
/// more is no licence of a crate's.
pub const ALTERNATIVES: usize = 256;

/// How deep an expression's parentheses may nest: the reader's one depth
/// bound (CONTRIBUTING.md §7, C-DEPTH-1), each parenthesis a step of its
/// recursion. No licence of either lock nests deeper than two; the bound
/// leaves room, and holds the reader on the fuzz workspace's fixed stack
/// (measurement 0249).
pub const DEPTH: usize = 16;

/// The words of an expression that are its operators, never a licence.
const OPERATORS: [&str; 3] = ["AND", "OR", "WITH"];

atomos_error::error! {
    /// An expression that is no SPDX expression a crate writes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// It ends where a licence or a parenthesis is still to come.
        #[error("{0:?} ends before its end")]
        Ended(String),
        /// A parenthesis is never closed.
        #[error("an unclosed parenthesis in {0:?}")]
        Unclosed(String),
        /// Tokens are left after a whole expression.
        #[error("{0:?} is no SPDX expression")]
        Left(String),
        /// An operator or a parenthesis stands where a licence is to come.
        #[error("{0:?} names an operator where a licence is to come")]
        Operator(String),
        /// A character no SPDX expression is written in.
        #[error("{0:?} holds a character no SPDX expression is written in")]
        Character(String),
        /// Its parentheses nest deeper than [`DEPTH`].
        #[error("{0:?} nests its parentheses deeper than {depth}", .0, depth = DEPTH)]
        Deep(String),
        /// Multiplied out, it has more alternatives than [`ALTERNATIVES`].
        #[error("{0:?} has more alternatives than {most}", .0, most = ALTERNATIVES)]
        Many(String),
    }
}

/// An SPDX expression's tokens: parentheses, and each run of the
/// characters an identifier or an operator is written in (letters, digits,
/// `.`, `-`, `+`, and `:` of a document's reference); cargo's old `/` is
/// `OR`.
fn tokens(expression: &str) -> Result<Vec<String>, Unread> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    for character in expression.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '+' | '-' | ':') {
            word.push(character);
            continue;
        }
        if !word.is_empty() {
            tokens.push(std::mem::take(&mut word));
        }
        match character {
            '(' | ')' => tokens.push(character.to_string()),
            '/' => tokens.push("OR".to_owned()),
            ' ' | '\t' | '\n' | '\r' => {}
            _ => return Err(Unread::Character(expression.to_owned())),
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    Ok(tokens)
}

/// An identifier as the SPDX list now writes it: cargo's old `+` after one
/// is `-or-later`, and a GNU licence named by its version alone -- the
/// list's deprecated `GPL-2.0`, `LGPL-2.1`, `AGPL-3.0` -- is that version
/// `-only`, whatever the case it is written in.
fn spelled(token: &str) -> String {
    if let Some(name) = token.strip_suffix('+') {
        return format!("{name}-or-later");
    }
    let bare = ["GPL-", "LGPL-", "AGPL-"].iter().any(|family| {
        token
            .get(..family.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(family))
            .and_then(|_| token.get(family.len()..))
            .is_some_and(|version| {
                let mut parts = version.split('.');
                matches!(
                    (parts.next(), parts.next(), parts.next()),
                    (Some(major), Some(minor), None)
                        if !major.is_empty() && !minor.is_empty()
                            && major.bytes().chain(minor.bytes()).all(|byte| byte.is_ascii_digit())
                )
            })
    });
    if bare {
        format!("{token}-only")
    } else {
        token.to_owned()
    }
}

/// An expression's alternatives: each the licences all of which apply.
pub type Alternatives = Vec<BTreeSet<String>>;

/// A reader of an expression's tokens.
struct Reader<'a> {
    /// The expression, as written.
    expression: &'a str,
    /// Its tokens.
    tokens: Vec<String>,
    /// Where the reader is.
    position: usize,
    /// How many parentheses are open.
    depth: usize,
}

impl Reader<'_> {
    /// The next token, unread.
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.position).map(String::as_str)
    }

    /// The next token, read.
    fn take(&mut self) -> Result<String, Unread> {
        let token = self
            .tokens
            .get(self.position)
            .cloned()
            .ok_or_else(|| Unread::Ended(self.expression.to_owned()))?;
        self.position += 1;
        Ok(token)
    }

    /// The next token, read, where it is a licence's or an exception's
    /// name.
    fn name(&mut self) -> Result<String, Unread> {
        let token = self.take()?;
        if OPERATORS.contains(&token.as_str()) || token == ")" || token == "(" {
            return Err(Unread::Operator(self.expression.to_owned()));
        }
        Ok(token)
    }

    /// A licence, `WITH` its exception, or an expression in parentheses.
    fn primary(&mut self) -> Result<Alternatives, Unread> {
        if self.peek() == Some("(") {
            self.take()?;
            self.depth += 1;
            if self.depth > DEPTH {
                return Err(Unread::Deep(self.expression.to_owned()));
            }
            let value = self.alternatives()?;
            if self.take()? != ")" {
                return Err(Unread::Unclosed(self.expression.to_owned()));
            }
            self.depth -= 1;
            return Ok(value);
        }
        let mut id = spelled(&self.name()?);
        if self.peek() == Some("WITH") {
            self.take()?;
            let exception = self.name()?;
            id = format!("{id} WITH {exception}");
        }
        Ok(vec![BTreeSet::from([id])])
    }

    /// Licences joined by `AND`: every alternative of one side with every
    /// one of the other.
    fn conjunction(&mut self) -> Result<Alternatives, Unread> {
        let mut value = self.primary()?;
        while self.peek() == Some("AND") {
            self.take()?;
            let other = self.primary()?;
            if value.len().saturating_mul(other.len()) > ALTERNATIVES {
                return Err(Unread::Many(self.expression.to_owned()));
            }
            value = value
                .iter()
                .flat_map(|left| {
                    other
                        .iter()
                        .map(move |right| left.union(right).cloned().collect())
                })
                .collect();
        }
        Ok(value)
    }

    /// Licences joined by `OR`: the alternatives of either side.
    fn alternatives(&mut self) -> Result<Alternatives, Unread> {
        let mut value = self.conjunction()?;
        while self.peek() == Some("OR") {
            self.take()?;
            value.extend(self.conjunction()?);
            if value.len() > ALTERNATIVES {
                return Err(Unread::Many(self.expression.to_owned()));
            }
        }
        Ok(value)
    }
}

/// The alternatives of the SPDX `expression`, in its order: an `OR`'s
/// sides, an `AND` multiplied out, a licence `WITH` its exception one
/// identifier, cargo's old `+` read as `-or-later` and its `/` as `OR`, a
/// GNU licence named by its version alone as `-only`; every identifier as
/// written otherwise, its case too, which SPDX does not distinguish.
///
/// # Errors
///
/// The expression is no SPDX expression, nests deeper or has more
/// alternatives than a crate's licence does.
pub fn alternatives(expression: &str) -> Result<Alternatives, Unread> {
    let mut reader = Reader {
        expression,
        tokens: tokens(expression)?,
        position: 0,
        depth: 0,
    };
    let value = reader.alternatives()?;
    if reader.position == reader.tokens.len() {
        Ok(value)
    } else {
        Err(Unread::Left(expression.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{DEPTH, Unread, alternatives};

    /// The set of `names`.
    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: C-DEPTH-1. Technique: boundary value analysis of the
    /// nesting. Oracle: the rule -- parentheses as deep as the bound are
    /// read, one more is refused with the reader's own error, before the
    /// recursion goes deeper.
    #[test]
    fn parentheses_nest_as_deep_as_the_bound_and_no_deeper() {
        let nested = |depth: usize| format!("{}MIT{}", "(".repeat(depth), ")".repeat(depth));
        assert!(alternatives(&nested(DEPTH)).is_ok());
        let deeper = nested(DEPTH + 1);
        assert!(matches!(
            alternatives(&deeper),
            Err(Unread::Deep(refused)) if refused == deeper
        ));
        assert_eq!(
            Unread::Deep("((MIT))".to_owned()).to_string(),
            "\"((MIT))\" nests its parentheses deeper than 16"
        );
    }

    /// Verifies: REQ-DEP-24 and C-DEPTH-1. Technique: syntax (each
    /// production and each malformation). Oracle: specification (SPDX's
    /// annex D, cargo's old forms, the list's deprecated identifiers).
    #[test]
    fn expressions_are_read_as_spdx_writes_them() {
        // Partition: OR's sides, AND multiplied out, WITH one identifier,
        // cargo's old slash and plus, the list's deprecated identifiers,
        // a document's reference, parentheses; malformed: unclosed,
        // trailing, empty, an operator for a licence, a foreign character,
        // too deep, too many alternatives.
        assert_eq!(
            alternatives("MIT OR Apache-2.0"),
            Ok(vec![set(&["MIT"]), set(&["Apache-2.0"])])
        );
        assert_eq!(
            alternatives("(MIT OR GPL-3.0+) AND Apache-2.0 WITH LLVM-exception"),
            Ok(vec![
                set(&["MIT", "Apache-2.0 WITH LLVM-exception"]),
                set(&["GPL-3.0-or-later", "Apache-2.0 WITH LLVM-exception"]),
            ])
        );
        assert_eq!(
            alternatives("MIT/Apache-2.0"),
            Ok(vec![set(&["MIT"]), set(&["Apache-2.0"])])
        );
        // The list's deprecated GNU identifiers, a version alone, are
        // `-only`; any other form is passed on as written.
        let written = "GPL-2.0 OR LGPL-2.1+ OR\tAGPL-3.0\nOR GPL-3 OR GPL-3.0.1 OR GPL-a.0 OR GPL-.0 OR GPL-3.";
        let read: Vec<BTreeSet<String>> = [
            "GPL-2.0-only",
            "LGPL-2.1-or-later",
            "AGPL-3.0-only",
            "GPL-3",
            "GPL-3.0.1",
            "GPL-a.0",
            "GPL-.0",
            "GPL-3.",
        ]
        .iter()
        .map(|id| set(&[id]))
        .collect();
        assert_eq!(alternatives(written), Ok(read));
        // Any other identifier is passed on as written, its case too: the
        // deps stage spells what its table classes.
        assert_eq!(
            alternatives("mit OR apache-2.0 WITH llvm-exception OR gpl-2.0"),
            Ok(vec![
                set(&["mit"]),
                set(&["apache-2.0 WITH llvm-exception"]),
                set(&["gpl-2.0-only"]),
            ])
        );
        assert_eq!(
            alternatives("DocumentRef-a:LicenseRef-b"),
            Ok(vec![set(&["DocumentRef-a:LicenseRef-b"])])
        );
        assert_eq!(alternatives("(MIT"), Err(Unread::Ended("(MIT".to_owned())));
        assert_eq!(
            alternatives("(MIT MIT"),
            Err(Unread::Unclosed("(MIT MIT".to_owned()))
        );
        assert_eq!(
            alternatives("MIT MIT"),
            Err(Unread::Left("MIT MIT".to_owned()))
        );
        assert_eq!(alternatives(""), Err(Unread::Ended(String::new())));
        assert_eq!(
            alternatives("MIT OR ("),
            Err(Unread::Ended("MIT OR (".to_owned()))
        );
        for operator in ["MIT OR )", "AND MIT", "MIT WITH OR", "()"] {
            assert_eq!(
                alternatives(operator),
                Err(Unread::Operator(operator.to_owned())),
                "{operator}"
            );
        }
        assert_eq!(
            alternatives("MIT;"),
            Err(Unread::Character("MIT;".to_owned()))
        );
        let deep = format!("{}MIT{}", "(".repeat(17), ")".repeat(17));
        assert_eq!(alternatives(&deep), Err(Unread::Deep(deep.clone())));
        let deepest = format!("{}MIT{}", "(".repeat(16), ")".repeat(16));
        assert_eq!(alternatives(&deepest), Ok(vec![set(&["MIT"])]));
        let wide = ["(A OR B)"; 9].join(" AND ");
        assert_eq!(alternatives(&wide), Err(Unread::Many(wide.clone())));
        let long = ["A"; 257].join(" OR ");
        assert_eq!(alternatives(&long), Err(Unread::Many(long.clone())));
        assert_eq!(
            alternatives(&["(A OR B)"; 8].join(" AND ")).map(|read| read.len()),
            Ok(256)
        );
        for (unread, said) in [
            (
                Unread::Deep("x".to_owned()),
                "\"x\" nests its parentheses deeper than 16",
            ),
            (
                Unread::Many("x".to_owned()),
                "\"x\" has more alternatives than 256",
            ),
        ] {
            assert_eq!(unread.to_string(), said);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: C-DEPTH-1. Technique: fuzzing by property (any short
        /// text). Oracle: the reader's contract -- an expression read has
        /// alternatives, none of them empty, and nothing panics.
        #[test]
        fn any_text_is_read_without_a_panic(text in ".{0,60}") {
            if let Ok(read) = alternatives(&text) {
                prop_assert!(!read.is_empty() && read.iter().all(|alternative| !alternative.is_empty()));
            }
        }
    }
}
