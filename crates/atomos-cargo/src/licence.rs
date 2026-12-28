// SPDX-License-Identifier: Apache-2.0

//! An SPDX licence expression (SPDX specification 3.0.1, annex B, "SPDX
//! license expressions"): identifiers joined by `AND`, `OR` and `WITH`, grouped by
//! parentheses -- what a manifest's `license` is, what a release's own
//! files say it is licensed under, and what a project names a font of its
//! own under (D-20261227-1526-29). The one grammar of it and the one type
//! of an expression read by it, [`Licence`], which a recipe's licence and a
//! configuration's are both read into.
//!
//! The grammar alone: an identifier is held to the shape of one, never to
//! the SPDX License List -- `Proprietary` reads as `MIT` does. Which
//! identifiers a use allows is that use's own; the one reader of the list
//! is roadmap M22.720's **Left**, carried by 04-cireaders.
//!
//! ```
//! use atomos_cargo::licence::{Licence, is_expression};
//!
//! assert!(is_expression("(MIT OR Apache-2.0) AND OFL-1.1"));
//! assert!(is_expression("LicenseRef-Example-Font-EULA"));
//! assert!(!is_expression("MIT and BSD"));
//! let read: Licence = "OFL-1.1 OR MIT".parse().expect("an expression");
//! assert_eq!(read.as_str(), "OFL-1.1 OR MIT");
//! ```

use std::fmt;
use std::str::FromStr;

/// An SPDX licence expression, as written, read by [`is_expression`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Licence(String);

impl Licence {
    /// The expression as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Licence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for Licence {
    type Error = NoExpression;

    fn try_from(text: String) -> Result<Self, NoExpression> {
        if is_expression(&text) {
            Ok(Self(text))
        } else {
            Err(NoExpression(text))
        }
    }
}

impl FromStr for Licence {
    type Err = NoExpression;

    fn from_str(text: &str) -> Result<Self, NoExpression> {
        Self::try_from(text.to_owned())
    }
}

/// A text that is no SPDX licence expression by its grammar: the text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0:?} is no SPDX licence expression: identifiers such as Apache-2.0 or OFL-1.1, or \
     LicenseRef- and a name for a maker's own terms, joined by AND, OR or WITH, grouped by \
     parentheses"
)]
pub struct NoExpression(pub String);

/// Whether `text` is an SPDX licence expression by its grammar: a compound
/// expression of simple ones, as the specification's grammar has it, its
/// words apart by white space and parentheses, each identifier of an
/// identifier's shape. A licence of no list's -- a maker's own terms -- is
/// spelled as the specification spells one, `LicenseRef-` and a name of
/// its own; that a word is on the list is not asked here.
#[must_use]
pub fn is_expression(text: &str) -> bool {
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut at = 0;
    compound(&tokens, &mut at) && at == tokens.len()
}

/// A compound expression from `tokens[*at]`: terms joined by `AND` or `OR`.
fn compound(tokens: &[&str], at: &mut usize) -> bool {
    if !term(tokens, at) {
        return false;
    }
    while matches!(tokens.get(*at), Some(&("AND" | "OR"))) {
        *at += 1;
        if !term(tokens, at) {
            return false;
        }
    }
    true
}

/// A term: a parenthesised compound, or an identifier, with an exception
/// after `WITH`.
fn term(tokens: &[&str], at: &mut usize) -> bool {
    match tokens.get(*at) {
        Some(&"(") => {
            *at += 1;
            let inner = compound(tokens, at);
            let closed = tokens.get(*at) == Some(&")");
            *at += 1;
            inner && closed
        }
        Some(identifier) if is_identifier(identifier) => {
            *at += 1;
            if tokens.get(*at) == Some(&"WITH") {
                *at += 1;
                // An exception has no `+`: only a licence has a later
                // version.
                let exception = tokens
                    .get(*at)
                    .is_some_and(|word| is_identifier(word) && !word.ends_with('+'));
                *at += 1;
                exception
            } else {
                true
            }
        }
        _ => false,
    }
}

/// Whether `word` is an SPDX licence or exception identifier: letters,
/// digits, `-` and `.`, with a `+` only at its end; not an operator.
fn is_identifier(word: &str) -> bool {
    let body = word.strip_suffix('+').unwrap_or(word);
    !body.is_empty()
        && !matches!(word, "AND" | "OR" | "WITH")
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

#[cfg(test)]
mod tests {
    use super::{Licence, NoExpression, is_expression};

    /// Verifies: REQ-IMAGE-358. Technique: partition. Oracle:
    /// specification (an expression reads as written; anything else is
    /// refused with its text).
    #[test]
    fn a_licence_is_read_as_written_or_refused_with_its_text() {
        let read: Result<Licence, _> = "(MIT OR Apache-2.0) AND OFL-1.1".parse();
        assert_eq!(
            read.as_ref().map(Licence::as_str),
            Ok("(MIT OR Apache-2.0) AND OFL-1.1")
        );
        assert_eq!(
            read.map(|licence| licence.to_string()),
            Ok("(MIT OR Apache-2.0) AND OFL-1.1".to_owned())
        );
        // The grammar alone: a word of an identifier's shape off the list
        // reads too.
        assert!("Proprietary".parse::<Licence>().is_ok());
        let refused = Licence::try_from("MIT and BSD".to_owned());
        assert_eq!(refused, Err(NoExpression("MIT and BSD".to_owned())));
        assert_eq!(
            refused.map_err(|no| atomos_error::said(&no)),
            Err(
                "\"MIT and BSD\" is no SPDX licence expression: identifiers such as Apache-2.0 \
                 or OFL-1.1, or LicenseRef- and a name for a maker's own terms, joined by AND, \
                 OR or WITH, grouped by parentheses"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-IMAGE-358. Technique: syntax.
    /// Oracle: specification (the SPDX specification's expression grammar).
    #[test]
    fn an_expression_is_identifiers_joined_by_operators_and_grouped() {
        for read in [
            "Apache-2.0",
            "Zlib",
            "OFL-1.1",
            "LGPL-2.1-or-later",
            "GPL-2.0+",
            "MIT OR Apache-2.0",
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
            "GPL-2.0-only WITH Linux-syscall-note",
            "GPL-3.0-or-later WITH Font-exception-2.0",
            "LicenseRef-Example-Font-EULA",
            "((MIT))",
        ] {
            assert!(is_expression(read), "{read:?}");
        }
        for refused in [
            "",
            "MIT OR",
            "AND MIT",
            "(MIT",
            "MIT)",
            "()",
            "MIT WITH",
            "MIT WITH (Classpath)",
            "MIT and BSD",
            "GPL+2.0",
            "+",
            "MIT, BSD",
            "OR",
            "MIT WITH OR",
            "GPL-2.0-only WITH Classpath-exception-2.0+",
        ] {
            assert!(!is_expression(refused), "{refused:?}");
        }
    }
}
