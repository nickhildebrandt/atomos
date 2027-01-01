// SPDX-License-Identifier: Apache-2.0

//! Why a rule is not carried: refused whole, with its sid, its place and
//! the keyword named, so that the engine counts the refusals per keyword
//! and says them -- never a rule dropped in silence, never one read in
//! part (decision 0402 §2).

use std::fmt;

use atomos_text_location::Location;

/// What the refusal names: a keyword of the options, or a part of the
/// header or of the text, by the word the census counts it under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// An option, by its name as the census writes it (lower case).
    Keyword(String),
    /// The rule's action, by its word.
    Action(String),
    /// The rule's protocol, by its word.
    Protocol(String),
    /// The header's addresses, ports or direction.
    Header,
    /// The rule's text itself: its parentheses, quotes or escapes.
    Text,
}

impl fmt::Display for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keyword(name) => write!(formatter, "keyword {name}"),
            Self::Action(word) => write!(formatter, "action {word}"),
            Self::Protocol(word) => write!(formatter, "protocol {word}"),
            Self::Header => formatter.write_str("the header"),
            Self::Text => formatter.write_str("the rule's text"),
        }
    }
}

/// Why the subject refuses the rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Outside the carried set: a keyword, a protocol or an action no
    /// enabled rule of the pinned rule set uses.
    Uncarried,
    /// A value of a form the rule language does not have, or one the
    /// carried set does not hold; the text says which.
    Malformed(String),
    /// A value in a place the rule language refuses at load: a relative
    /// modifier with no content before it, modifiers that conflict, a
    /// transform with no sticky buffer, a second value where one is
    /// allowed.
    Misplaced(String),
    /// A variable the caller's table does not resolve.
    Unresolved(String),
    /// Something every rule needs is missing: its sid, its options.
    Missing(String),
}

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uncarried => formatter.write_str("outside the carried set"),
            Self::Malformed(why) | Self::Misplaced(why) | Self::Missing(why) => {
                formatter.write_str(why)
            }
            Self::Unresolved(name) => write!(formatter, "the variable ${name} is not resolved"),
        }
    }
}

atomos_error::error! {
    /// Why a keyword's value is none the rule language or the carried set
    /// has: what each keyword's reader returns, the text saying how, and what
    /// a refusal says as its [`Reason::Malformed`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Error {
        /// The value is of no form its keyword has; the text says which.
        #[error("{0}")]
        Malformed(String),
    }
}

#[cfg(test)]
impl Error {
    /// What the error says.
    pub(crate) fn why(&self) -> &str {
        match self {
            Self::Malformed(why) => why,
        }
    }
}

impl From<String> for Error {
    fn from(why: String) -> Self {
        Self::Malformed(why)
    }
}

impl From<Error> for Reason {
    fn from(error: Error) -> Self {
        match error {
            Error::Malformed(why) => Self::Malformed(why),
        }
    }
}

atomos_error::error! {
    /// A rule refused whole: its sid where the text gave one, the place of
    /// the part that refuses it, and why.
    #[error("the rule{} at {at}: {subject}: {reason}", sid.map_or_else(String::new, |sid| format!(" with sid {sid}")))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// The rule's sid, where its text holds one that reads.
        pub sid: Option<u32>,
        /// Where the refusing part begins, in the text read.
        pub at: Location,
        /// The keyword or part refused.
        pub subject: Subject,
        /// Why.
        pub reason: Reason,
    }
}

/// A refusal of the part at a byte of the text read, before the rule's
/// sid is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refused {
    /// The byte the refusing part begins at.
    pub(crate) at: usize,
    /// The part refused.
    pub(crate) subject: Subject,
    /// Why.
    pub(crate) reason: Reason,
}

impl Refused {
    /// The refusal of the rule whose sid is `sid`, its place said by the
    /// text's `lines`.
    pub(crate) fn of(self, sid: Option<u32>, lines: &atomos_text_location::Lines<'_>) -> Refusal {
        Refusal {
            sid,
            at: lines.location(self.at),
            subject: self.subject,
            reason: self.reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Lines;

    use super::{Reason, Refused, Subject};

    /// Verifies: REQ-IDS-1. Technique: partition. Oracle: specification.
    /// A refusal names its sid, its place, the keyword and why, in one
    /// line (decision 0402 §2).
    #[test]
    fn a_refusal_says_its_sid_its_place_its_keyword_and_why() {
        let text = "\n\n  alert ip any any -> any any (sid:2000001; lua:x;)";
        let lines = Lines::of(text);
        let refused = Refused {
            at: text.find("lua").expect("the keyword"),
            subject: Subject::Keyword("lua".to_owned()),
            reason: Reason::Uncarried,
        };
        assert_eq!(
            refused.clone().of(Some(2_000_001), &lines).to_string(),
            "the rule with sid 2000001 at line 3, column 45: keyword lua: outside the carried set"
        );
        assert_eq!(
            refused.of(None, &lines).to_string(),
            "the rule at line 3, column 45: keyword lua: outside the carried set"
        );
    }

    /// Verifies: REQ-IDS-1. Technique: partition. Oracle: specification.
    /// Every subject and reason is said in words.
    #[test]
    fn every_subject_and_reason_is_said() {
        let said: Vec<String> = [
            Subject::Action("drop".to_owned()),
            Subject::Protocol("quic".to_owned()),
            Subject::Header,
            Subject::Text,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "action drop",
                "protocol quic",
                "the header",
                "the rule's text"
            ]
        );
        let reasons: Vec<String> = [
            Reason::Malformed("no number".to_owned()),
            Reason::Misplaced("no content before it".to_owned()),
            Reason::Unresolved("HOME_NET".to_owned()),
            Reason::Missing("no sid".to_owned()),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            reasons,
            [
                "no number",
                "no content before it",
                "the variable $HOME_NET is not resolved",
                "no sid"
            ]
        );
    }
}
