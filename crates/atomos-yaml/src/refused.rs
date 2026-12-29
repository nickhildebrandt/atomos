// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A type's refusal of a value as it is read, handed to the reader whole.
//!
//! serde lets a type refuse what it is handed only through its
//! deserializer's error, and only as text (`serde::de::Error::custom`).
//! A refusal said that way has lost its parts: what is wrong, what would
//! have been taken, what was there and what to do -- the parts a
//! configuration's refusal is shown by, each on its line (decision 0018 as
//! amended, D-20261225-0413-6). [`refuse`] is the one channel by which a
//! type gives them to atomos's reader as they are: it holds the
//! [`Refused`] for the length of the one call to the error's `custom`,
//! where this reader's [`crate::Error`] takes it whole
//! ([`crate::Kind::Refused`]); a reader of another format is handed the
//! refusal's text, and the slot is empty again before `refuse` returns, so
//! that nothing it held reaches another refusal. Nothing is ever read back
//! out of the text.
//!
//! A type's words, like the reader's, never quote the value: it may be a
//! secret written where a reference belongs (CONTRIBUTING.md §6), so
//! `found` says what was there by its kind.

use std::cell::RefCell;
use std::fmt;

/// What a type said of a value it refused as the value was read: the
/// parts of a refusal, each in the type's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// What is wrong, in one clause: what is said after the field.
    pub problem: String,
    /// What would have been taken.
    pub expected: String,
    /// What was there, by its kind, never the value itself.
    pub found: String,
    /// What to do about it.
    pub help: String,
}

/// The whole refusal on one line, for a reader that takes text alone.
impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {}; expected {}; {}",
            self.problem, self.found, self.expected, self.help
        )
    }
}

thread_local! {
    /// The refusal [`refuse`] hands over, for the length of its one call
    /// to the error's `custom`.
    static HANDED: RefCell<Option<Refused>> = const { RefCell::new(None) };
}

/// The error of the deserializer `E` that refuses the value as `refused`
/// says: atomos's reader takes it whole, any other its text.
#[must_use]
pub fn refuse<E: serde::de::Error>(refused: Refused) -> E {
    let text = refused.to_string();
    HANDED.with(|handed| *handed.borrow_mut() = Some(refused));
    let error = E::custom(text);
    HANDED.with(|handed| handed.borrow_mut().take());
    error
}

/// The refusal [`refuse`] is handing over, taken: what this reader's
/// `custom` says in place of the text it is given.
pub(crate) fn taken() -> Option<Refused> {
    HANDED.with(|handed| handed.borrow_mut().take())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::{Refused, refuse};
    use crate::Kind;

    /// A word that refuses every text but `yes`, as a type of a
    /// configuration refuses what it does not take.
    #[derive(Debug)]
    struct Yes;

    impl<'de> Deserialize<'de> for Yes {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let written = String::deserialize(deserializer)?;
            if written == "yes" {
                Ok(Self)
            } else {
                Err(refuse(said()))
            }
        }
    }

    fn said() -> Refused {
        Refused {
            problem: "not yes".to_owned(),
            expected: "yes".to_owned(),
            found: "another word, not repeated here".to_owned(),
            help: "write yes".to_owned(),
        }
    }

    /// Verifies: a type's refusal reaches the reader with its parts, at
    /// the value. Technique: partition (refused, taken). Oracle:
    /// specification (decision 0018 as amended, D-20261225-0413-6).
    #[test]
    fn a_type_s_refusal_reaches_the_reader_whole_at_the_value() {
        let refused = crate::read::<Yes>("secret").expect_err("refused");
        assert_eq!(refused.kind(), &Kind::Refused(Box::new(said())));
        assert_eq!(
            (refused.location().line(), refused.location().column()),
            (1, 1)
        );
        assert_eq!(refused.kind().help().as_deref(), Some("write yes"));
        let said = atomos_error::said(&refused);
        assert!(!said.contains("secret"), "{said}");
        assert!(crate::read::<Yes>("yes").is_ok());
    }

    /// Verifies: nothing a refusal handed stays for the next: a type's
    /// text refusal after a typed one is said as its text. Technique:
    /// state transition. Oracle: specification (the module's slot is
    /// empty once `refuse` returns).
    #[test]
    fn a_refusal_handed_stays_for_no_other() {
        let _ = crate::read::<Yes>("no");
        let error: crate::Error = serde::de::Error::custom("a type's own words");
        assert_eq!(error.kind(), &Kind::Custom("a type's own words".to_owned()));
    }

    /// Verifies: a reader of another format is handed the refusal's text,
    /// every part in it. Technique: partition (another reader). Oracle:
    /// specification (`Refused`'s one line).
    #[test]
    fn another_reader_is_handed_the_refusal_s_text() {
        let error: serde::de::value::Error = refuse(said());
        assert_eq!(
            error.to_string(),
            "not yes: another word, not repeated here; expected yes; write yes"
        );
        assert_eq!(super::taken(), None, "and the slot is empty");
    }
}
