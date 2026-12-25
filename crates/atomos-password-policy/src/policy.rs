// SPDX-License-Identifier: Apache-2.0

//! The policy, and a new password judged by it (NIST SP 800-63B-4,
//! 3.1.1.2).
//!
//! A password is taken when, in its one form ([`normalised`]):
//!
//! - it has at least the policy's minimum of characters -- 15 where it is
//!   the only factor, the standard ([`STANDARD_MINIMUM`]); never fewer than
//!   8, NIST's floor where every login also asks a second factor
//!   ([`FLOOR`]) -- and at most [`LONGEST`], more than the 64 NIST asks to
//!   be allowed;
//! - it holds no control character -- every character a person can type
//!   is allowed, a space and every script of Unicode among them, but a
//!   control character is no character typed, and one ends a password
//!   early in every program written in C;
//! - it is no word of its context made into a password ([`Context`]): the
//!   account's name, the person's, the machine's or the project's, alone,
//!   repeated, or with only digits and punctuation added;
//! - it is not on the list of compromised passwords ([`Blocklist`]).
//!
//! Nothing else: no rule of composition -- no class of character asked
//! for, no character refused for repeating -- and no expiry. Those make
//! passwords harder to remember and no harder to guess.
//!
//! A password already set is never judged again by length or context: a
//! verifier asks only whether it is now on the list, which is evidence that
//! it is compromised and the one reason to have it changed
//! ([`Policy::compromised`]).

use atomos_secret::SecretString;

use crate::blocklist::Blocklist;
use crate::normalisation::{length, normalised};

/// The minimum length where a password is the only factor: the standard,
/// and the policy of a project that writes none (NIST SP 800-63B-4,
/// 3.1.1.2).
pub const STANDARD_MINIMUM: u16 = 15;

/// The lowest minimum a project may write: NIST's where every login also
/// asks a second factor.
pub const FLOOR: u16 = 8;

/// The highest minimum a project may write: one that leaves a person the
/// 64 characters NIST asks to be allowed at the least.
pub const HIGHEST_MINIMUM: u16 = 64;

/// The most characters a password may have: more than the 64 NIST asks,
/// and -- at four bytes a character at most in UTF-8 -- within the 510
/// bytes every PAM conversation carries whole, polkit's helper among them.
pub const LONGEST: usize = 120;

/// The fewest letters a word of the context must have to be one: a
/// shorter one is in too many passwords by chance.
pub const SHORTEST_WORD: usize = 3;

/// A project's password policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// The fewest characters a password may have.
    minimum: u16,
}

impl Default for Policy {
    /// The standard: [`STANDARD_MINIMUM`].
    fn default() -> Self {
        Self {
            minimum: STANDARD_MINIMUM,
        }
    }
}

/// Why a minimum is no policy's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a minimum of {minimum} characters is outside {FLOOR} to {HIGHEST_MINIMUM}: below {FLOOR} \
     no second factor makes a password strong enough, above {HIGHEST_MINIMUM} a person has fewer \
     than the 64 characters NIST asks to be allowed"
)]
pub struct OutOfRange {
    /// The minimum asked for.
    pub minimum: u16,
}

/// Why a password is not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Fewer characters than the policy's minimum.
    #[error(
        "the password has {length} characters, and needs at least {minimum}: a longer one -- a \
         few unrelated words -- is easier to remember than a short one with symbols"
    )]
    Short {
        /// How many it has.
        length: usize,
        /// How many it needs.
        minimum: u16,
    },
    /// More than [`LONGEST`] characters.
    #[error("the password has {length} characters, and may have at most {LONGEST}")]
    Long {
        /// How many it has.
        length: usize,
    },
    /// A control character in it.
    #[error(
        "the password holds a control character, which no keyboard types: every letter, digit, \
         space and symbol is allowed, of every script"
    )]
    Control,
    /// A word of its context made into a password.
    #[error(
        "the password is made of \"{word}\", which anybody who knows the account can guess: \
         choose words that have nothing to do with it"
    )]
    Context {
        /// The word, as the context gave it.
        word: String,
    },
    /// Shorter than every password on the list judged by: the list cannot
    /// say whether it is compromised, so it is not taken.
    #[error(
        "the password has {length} characters, and the list of compromised passwords it is \
         judged by holds none shorter than {shortest}, so it cannot be judged: choose one of at \
         least {shortest}"
    )]
    Unjudged {
        /// How many it has.
        length: usize,
        /// The fewest characters of a password on the list.
        shortest: u16,
    },
    /// On the list of compromised passwords.
    #[error(
        "the password is on the list of passwords known from breaches, which are guessed first: \
         choose another"
    )]
    Compromised,
}

/// The words a password is judged against beside the list: what anybody
/// who knows the account knows -- the account's name, the person's name,
/// the machine's and the project's, and atomos's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// Each word as given, and folded to its letters.
    words: Vec<(String, String)>,
}

impl Default for Context {
    /// atomos's own name alone.
    fn default() -> Self {
        Self::of(&["atomos"])
    }
}

impl Context {
    /// The context of `texts`, `"atomos"` among them: each text a word,
    /// and each of its words too -- a person's name "Ada Lovelace" is
    /// "Ada Lovelace", "Ada" and "Lovelace". A word with fewer than
    /// [`SHORTEST_WORD`] letters is none.
    #[must_use]
    pub fn of(texts: &[&str]) -> Self {
        let mut words: Vec<(String, String)> = Vec::new();
        let given = std::iter::once("atomos").chain(texts.iter().copied());
        for text in given {
            let parts = std::iter::once(text).chain(text.split(|c: char| !c.is_alphanumeric()));
            for word in parts {
                let letters = letters(word);
                if letters.chars().count() >= SHORTEST_WORD
                    && !words.iter().any(|(_, known)| *known == letters)
                {
                    words.push((word.to_owned(), letters));
                }
            }
        }
        Self { words }
    }

    /// The word of the context `password` -- normalised -- is made of: its
    /// letters, folded, one word of the context once or repeated.
    fn made_of(&self, password: &str) -> Option<&str> {
        let letters = letters(password);
        self.words
            .iter()
            .find(|(_, word)| repeats(&letters, word))
            .map(|(given, _)| given.as_str())
    }
}

/// The letters of `text` in the one folding of case, accents and
/// compatibility forms, everything else -- digits, punctuation, spaces --
/// left out.
fn letters(text: &str) -> String {
    atomos_matching::folded(text)
        .chars()
        .filter(|c| c.is_alphabetic())
        .collect()
}

/// Whether `letters` is `word` once or more, and nothing else.
fn repeats(letters: &str, word: &str) -> bool {
    !letters.is_empty()
        && letters.len().is_multiple_of(word.len())
        && letters == word.repeat(letters.len() / word.len())
}

impl Policy {
    /// The policy of `minimum` characters at the least.
    ///
    /// # Errors
    ///
    /// [`OutOfRange`] for a minimum below [`FLOOR`] or above
    /// [`HIGHEST_MINIMUM`].
    pub const fn of(minimum: u16) -> Result<Self, OutOfRange> {
        if minimum < FLOOR || minimum > HIGHEST_MINIMUM {
            return Err(OutOfRange { minimum });
        }
        Ok(Self { minimum })
    }

    /// The fewest characters a password may have.
    #[must_use]
    pub const fn minimum(self) -> u16 {
        self.minimum
    }

    /// Whether the policy is weaker than the standard: a minimum below
    /// [`STANDARD_MINIMUM`], right only where every login asks a second
    /// factor as well.
    #[must_use]
    pub const fn below_standard(self) -> bool {
        self.minimum < STANDARD_MINIMUM
    }

    /// `password`, as a person chose it, judged as a new password in
    /// `context` against `list`: its normal form, the one to store and to
    /// hand on, where it is taken.
    ///
    /// # Errors
    ///
    /// The first [`Refusal`] it meets, in the order a person can mend
    /// them: a control character, the length, the context, the list -- a
    /// password shorter than every password on `list` is not taken, as
    /// `list` cannot judge it.
    pub fn judge(
        self,
        password: &str,
        context: &Context,
        list: &Blocklist<'_>,
    ) -> Result<SecretString, Refusal> {
        let normal = normalised(password);
        let text = normal.expose_secret();
        if text.chars().any(char::is_control) {
            return Err(Refusal::Control);
        }
        let length = length(text);
        if length < usize::from(self.minimum) {
            return Err(Refusal::Short {
                length,
                minimum: self.minimum,
            });
        }
        if length > LONGEST {
            return Err(Refusal::Long { length });
        }
        if let Some(word) = context.made_of(text) {
            return Err(Refusal::Context {
                word: word.to_owned(),
            });
        }
        if length < usize::from(list.shortest()) {
            return Err(Refusal::Unjudged {
                length,
                shortest: list.shortest(),
            });
        }
        if list.contains(text) {
            return Err(Refusal::Compromised);
        }
        Ok(normal)
    }

    /// Whether `password`, a person's password just verified, is on `list`
    /// -- evidence that it is compromised, and the one reason a password
    /// set is to be changed (NIST SP 800-63B-4, 3.1.1.2). Its length and
    /// context are not judged again: a password taken stays taken.
    #[must_use]
    pub fn compromised(password: &str, list: &Blocklist<'_>) -> bool {
        list.contains(normalised(password).expose_secret())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Context, FLOOR, HIGHEST_MINIMUM, LONGEST, OutOfRange, Policy, Refusal, STANDARD_MINIMUM,
    };
    use crate::blocklist::{Blocklist, build};

    fn list(passwords: &[&str]) -> Vec<u8> {
        build(passwords.iter().copied(), FLOOR).expect("a list")
    }

    /// Verifies: REQ-LOGIN-6, REQ-LOGIN-7. Technique: boundary. Oracle: specification.
    #[test]
    fn the_standard_is_fifteen_and_a_project_writes_eight_to_sixty_four() {
        assert_eq!(Policy::default().minimum(), STANDARD_MINIMUM);
        assert!(!Policy::default().below_standard());
        assert_eq!(Policy::of(FLOOR).map(Policy::minimum), Ok(8));
        assert!(Policy::of(12).is_ok_and(Policy::below_standard));
        assert!(Policy::of(HIGHEST_MINIMUM).is_ok_and(|policy| !policy.below_standard()));
        assert_eq!(Policy::of(7), Err(OutOfRange { minimum: 7 }));
        assert_eq!(Policy::of(65), Err(OutOfRange { minimum: 65 }));
        assert_eq!(
            OutOfRange { minimum: 7 }.to_string(),
            "a minimum of 7 characters is outside 8 to 64: below 8 no second factor makes a \
             password strong enough, above 64 a person has fewer than the 64 characters NIST \
             asks to be allowed"
        );
    }

    /// Verifies: REQ-LOGIN-3, REQ-LOGIN-5, REQ-LOGIN-2. Technique: partition, boundary.
    /// Oracle: specification.
    #[test]
    fn a_long_password_of_any_script_is_taken_in_its_normal_form() {
        let bytes = list(&["correct horse battery staple"]);
        let list = Blocklist::read(&bytes).expect("a list");
        let policy = Policy::default();
        let context = Context::default();
        // No class of character asked for: lower-case words and spaces.
        let taken = policy
            .judge("tulips under a violet harbour", &context, &list)
            .expect("taken");
        assert_eq!(taken.expose_secret(), "tulips under a violet harbour");
        // Greek, emoji and full-width: counted in characters, normalised.
        let taken = policy
            .judge("\u{FF21}\u{3B1}\u{3B2}\u{3B3} \u{1F511}\u{1F511} \u{3B4}\u{3B5}\u{3B6} \u{3B7}\u{3B8}\u{3B9}", &context, &list)
            .expect("taken");
        assert_eq!(taken.expose_secret().chars().next(), Some('A'));
        // Exactly the minimum, and exactly the longest.
        assert!(policy.judge(&"q".repeat(15), &context, &list).is_ok());
        assert!(policy.judge(&"q".repeat(LONGEST), &context, &list).is_ok());
    }

    /// Verifies: REQ-LOGIN-3, REQ-LOGIN-4. Technique: decision-table, boundary.
    /// Oracle: specification.
    #[test]
    fn each_refusal_is_met_and_said() {
        let bytes = list(&["correct horse battery staple"]);
        let list = Blocklist::read(&bytes).expect("a list");
        let policy = Policy::default();
        let context = Context::of(&["ada", "Ada Lovelace", "gw01", "Example Studio"]);
        let judged = |password: &str| policy.judge(password, &context, &list).err();
        assert_eq!(
            judged("short one"),
            Some(Refusal::Short {
                length: 9,
                minimum: 15
            })
        );
        assert_eq!(
            judged(&"q".repeat(LONGEST + 1)),
            Some(Refusal::Long {
                length: LONGEST + 1
            })
        );
        assert_eq!(
            judged("a password with a\ttab inside"),
            Some(Refusal::Control)
        );
        // A word of the context: alone with digits and symbols, repeated,
        // in another case or form.
        for password in [
            "Lovelace1815-12-10!",
            "adaadaadaadaadaada",
            "ADA LOVELACE 2026!!",
            "atomos-atomos-123",
            "\u{FF21}\u{FF24}\u{FF21}2026-12-22!!",
        ] {
            assert!(
                matches!(judged(password), Some(Refusal::Context { .. })),
                "{password}"
            );
        }
        assert_eq!(
            judged("ADA LOVELACE 2026!!"),
            Some(Refusal::Context {
                word: "Ada Lovelace".to_owned()
            })
        );
        // A word of the context among others is a password of its own.
        assert_eq!(judged("ada likes quiet mountain lakes"), None);
        // On the list, in any form it normalises from.
        assert_eq!(
            judged("correct horse battery staple"),
            Some(Refusal::Compromised)
        );
        assert_eq!(
            judged("correct horse battery st\u{FF41}ple"),
            Some(Refusal::Compromised)
        );
        // The order: a control character before the length.
        assert_eq!(judged("\u{0}"), Some(Refusal::Control));
    }

    #[test]
    fn a_password_shorter_than_the_list_judged_by_is_not_taken() {
        // A list of the standard's passwords, and a project's minimum of
        // eight: a password of thirteen is not judged by it, one of
        // twenty-one is.
        let bytes = build(["correct horse battery staple"], STANDARD_MINIMUM).expect("a list");
        let list = Blocklist::read(&bytes).expect("a list");
        let policy = Policy::of(FLOOR).expect("a minimum");
        let context = Context::default();
        let refused = policy.judge("violet tulips", &context, &list).err();
        assert_eq!(
            refused,
            Some(Refusal::Unjudged {
                length: 13,
                shortest: STANDARD_MINIMUM
            })
        );
        assert_eq!(
            refused.map(|refusal| refusal.to_string()).as_deref(),
            Some(
                "the password has 13 characters, and the list of compromised passwords it is \
                 judged by holds none shorter than 15, so it cannot be judged: choose one of at \
                 least 15"
            )
        );
        assert!(
            policy
                .judge("violet tulips at noon", &context, &list)
                .is_ok()
        );
        assert_eq!(
            policy
                .judge("correct horse battery staple", &context, &list)
                .err(),
            Some(Refusal::Compromised)
        );
    }

    #[test]
    fn every_refusal_says_what_to_do() {
        let said = |refusal: Refusal| refusal.to_string();
        assert_eq!(
            said(Refusal::Short {
                length: 9,
                minimum: 15
            }),
            "the password has 9 characters, and needs at least 15: a longer one -- a few \
             unrelated words -- is easier to remember than a short one with symbols"
        );
        assert_eq!(
            said(Refusal::Long { length: 121 }),
            "the password has 121 characters, and may have at most 120"
        );
        assert!(said(Refusal::Control).starts_with("the password holds a control character"));
        assert_eq!(
            said(Refusal::Context {
                word: "ada".to_owned()
            }),
            "the password is made of \"ada\", which anybody who knows the account can guess: \
             choose words that have nothing to do with it"
        );
        assert!(said(Refusal::Compromised).starts_with("the password is on the list"));
        assert!(
            said(Refusal::Unjudged {
                length: 9,
                shortest: 15
            })
            .ends_with("choose one of at least 15")
        );
    }

    /// Verifies: REQ-LOGIN-4. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_short_word_is_no_word_of_the_context() {
        let context = Context::of(&["al", "x-y", ""]);
        assert_eq!(context.made_of("alalalalalalalal"), None);
        assert_eq!(context.made_of("atomosatomos"), Some("atomos"));
        // Nothing but digits and symbols is made of no word.
        assert_eq!(context.made_of("1234567890123456!"), None);
    }

    /// Verifies: REQ-LOGIN-21, REQ-LOGIN-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_password_set_is_compromised_only_by_the_list() {
        let bytes = list(&["correct horse battery staple"]);
        let list = Blocklist::read(&bytes).expect("a list");
        assert!(Policy::compromised("correct horse battery staple", &list));
        assert!(Policy::compromised(
            "correct horse battery st\u{FF41}ple",
            &list
        ));
        // Short, or a word of the context: not judged again.
        assert!(!Policy::compromised("short", &list));
    }
}
