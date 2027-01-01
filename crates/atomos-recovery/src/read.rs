// SPDX-License-Identifier: Apache-2.0

//! The one reader of a recovery code, whatever types it -- the terminal,
//! the dialog's form, Setup's screen, a file -- and whoever wrote what it
//! reads.
//!
//! What is typed is read the way a person copies a paper:
//!
//! - **White space, case and hyphens** are no part of a code; a position's
//!   number, as the paper prints it before each word, neither.
//! - **A word is known by its first four letters**, or in full where it has
//!   three, and a word that is none of its list is refused at its place,
//!   before anything else is looked at: an entry field says so as it is
//!   typed ([`Language::looked_up`]).
//! - **The language** is the one asked for, or else the one of the first
//!   word that is on one list alone ("this looks like an English code").
//! - **The check** is held under the kind asked for. Where it holds as a
//!   code of another kind, that is said, naming what the code is, before
//!   any key is derived. Where one word is wrong it is corrected and named
//!   -- "word 14 is probably 'alarm'; correct your paper too" -- and the
//!   corrected code must still carry its own kind's byte; more than one is
//!   refused.
//!
//! The reader names a position, never a typed word: what is typed is a
//! secret, and a refusal is shown and logged.

use atomos_secret::{SecretBox, SecretString};

use crate::check::{self, DATA, Held, WORDS};
use crate::code::{Code, Symbols, carries, header};
use crate::kind::{Kind, KindName};
use crate::words::{Language, Lookup};

/// A code read: the code, the language it was read in and how that was
/// known, and the one word corrected, where one was.
#[derive(Debug)]
pub struct Reading<K: Kind> {
    code: Code<K>,
    language: Language,
    detected: bool,
    corrected: Option<Correction>,
}

impl<K: Kind> Reading<K> {
    /// The code.
    #[must_use]
    pub fn code(&self) -> &Code<K> {
        &self.code
    }

    /// The language it was read in.
    #[must_use]
    pub fn language(&self) -> Language {
        self.language
    }

    /// Where the language was told from the words rather than asked for:
    /// what an entry field says ("this looks like an English code").
    #[must_use]
    pub fn detected(&self) -> Option<&'static str> {
        self.detected.then_some(match self.language {
            Language::English => "this looks like an English code",
            Language::German => "this looks like a German code",
        })
    }

    /// The one word corrected, where one was: what the person is told, so
    /// that the paper is corrected too.
    #[must_use]
    pub fn corrected(&self) -> Option<&Correction> {
        self.corrected.as_ref()
    }

    /// The code, verified for `scope` against `expected`, the public half
    /// its record holds: what proves it is the one in use.
    ///
    /// # Errors
    ///
    /// As [`Code::verify`].
    pub fn verified<C: crate::Construction>(
        self,
        scope: &crate::Scope,
        expected: &C::Public,
    ) -> Result<crate::Verified<K>, crate::Unverified<C::Error>> {
        self.code.verify::<C>(scope, expected)?;
        Ok(crate::Verified::of(self.code, scope.clone()))
    }
}

/// A word the reader corrected: its position, from one, and the word it
/// is on the list -- a word of the code, which its `Debug` leaves out.
#[derive(Clone, PartialEq, Eq)]
pub struct Correction {
    /// Its position, from one.
    pub position: usize,
    /// The word the code holds there.
    pub word: &'static str,
}

impl std::fmt::Debug for Correction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Correction")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for Correction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "word {} is probably '{}'; correct your paper too",
            self.position, self.word
        )
    }
}

atomos_error::error! {
    /// Why what was typed is no code of the kind asked for.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A word that is none of the list, nor of either list where the
        /// language is not known yet.
        #[error("word {position} is no word of {}", listed(*language))]
        NoWord {
            /// Its position, from one.
            position: usize,
            /// The list it was looked up in; none where both were.
            language: Option<Language>,
        },
        /// A word of fewer than four letters that begins several.
        #[error("word {position} is unfinished: type at least four letters of it")]
        Unfinished {
            /// Its position, from one.
            position: usize,
        },
        /// Not 27 words.
        #[error("a recovery code is 27 words, and {found} were typed")]
        Count {
            /// How many were.
            found: usize,
        },
        /// Every word is on both lists, so the language cannot be told.
        #[error(
            "every word is on the English list and the German alike: choose the language the paper \
             names"
        )]
        Undetermined,
        /// A code, whole, of another kind than the one asked for.
        #[error("these words are {found}, not {expected}: {}", found.opens())]
        OtherKind {
            /// The kind asked for.
            expected: KindName,
            /// The kind the words are.
            found: KindName,
        },
        /// The check does not hold: more than one word differs from the paper.
        #[error(
            "the words do not hold together: more than one of them differs from the paper -- \
             compare it word by word"
        )]
        Broken,
        /// The check holds, and the words carry another kind or version than
        /// they are written as: a paper atomos did not write.
        #[error("these words hold together but are no recovery code atomos writes")]
        Foreign,
    }
}

/// The list `language` names, or both, for a refusal's words.
fn listed(language: Option<Language>) -> String {
    match language {
        Some(language) => format!("the {language} list"),
        None => "the English list nor the German".to_owned(),
    }
}

/// `typed`, read as a code of the kind `K`: in `language` where one is
/// given -- the paper's, chosen in the field -- or in the language its
/// words tell.
///
/// # Errors
///
/// A [`Refusal`]: a word at its place, the count, the language, another
/// kind, or a check that does not hold.
pub fn read<K: Kind>(typed: &str, language: Option<Language>) -> Result<Reading<K>, Refusal> {
    let lower = SecretString::from(typed.to_ascii_lowercase());
    let tokens = tokens(lower.expose_secret());
    let (language, detected) = match language {
        Some(language) => (language, false),
        None => (told(&tokens)?, true),
    };
    let mut symbols = Symbols::default();
    for (index, token) in tokens.iter().enumerate() {
        let position = index + 1;
        let index = match language.looked_up(token) {
            Lookup::Word(index) => index,
            Lookup::Begun(_) => return Err(Refusal::Unfinished { position }),
            Lookup::NoWord => {
                return Err(Refusal::NoWord {
                    position,
                    language: Some(language),
                });
            }
        };
        if let Some(symbol) = symbols.expose_secret_mut().get_mut(index_at(position)) {
            *symbol = index;
        }
    }
    if tokens.len() != WORDS {
        return Err(Refusal::Count {
            found: tokens.len(),
        });
    }
    let (code, corrected) = checked::<K>(symbols.expose_secret(), language)?;
    Ok(Reading {
        code,
        language,
        detected,
        corrected,
    })
}

/// The words of `lower`, as the reader takes them: white space and hyphens
/// part them, and a position's number, as the paper prints it, is none.
pub(crate) fn tokens(lower: &str) -> Vec<&str> {
    lower
        .split(|character: char| character.is_whitespace() || character == '-')
        .filter(|token| !token.is_empty() && !token.bytes().all(|byte| byte.is_ascii_digit()))
        .collect()
}

/// The index of the word at `position`, from one.
fn index_at(position: usize) -> usize {
    position - 1
}

/// The language the first word on one list alone is in.
fn told(tokens: &[&str]) -> Result<Language, Refusal> {
    for (index, token) in tokens.iter().enumerate() {
        let position = index + 1;
        match (
            Language::English.looked_up(token),
            Language::German.looked_up(token),
        ) {
            (Lookup::Word(_), Lookup::Word(_)) => {}
            (Lookup::Word(_), _) => return Ok(Language::English),
            (_, Lookup::Word(_)) => return Ok(Language::German),
            (Lookup::NoWord, Lookup::NoWord) => {
                return Err(Refusal::NoWord {
                    position,
                    language: None,
                });
            }
            _ => return Err(Refusal::Unfinished { position }),
        }
    }
    if tokens.len() == WORDS {
        Err(Refusal::Undetermined)
    } else {
        Err(Refusal::Count {
            found: tokens.len(),
        })
    }
}

/// The code `words` are, of the kind `K`, and the word corrected: the check
/// held whole under each kind's header first, then corrected under each.
fn checked<K: Kind>(
    words: &[u16; WORDS],
    language: Language,
) -> Result<(Code<K>, Option<Correction>), Refusal> {
    for kind in KindName::ALL {
        if check::held(&header(kind, language), words) == Held::Whole {
            if kind != K::NAME {
                return Err(Refusal::OtherKind {
                    expected: K::NAME,
                    found: kind,
                });
            }
            let code = Code::carried(&words[..DATA]).ok_or(Refusal::Foreign)?;
            return Ok((code, None));
        }
    }
    for kind in KindName::ALL {
        let Held::Corrected { at, value } = check::held(&header(kind, language), words) else {
            continue;
        };
        let mut fixed = SecretBox::copied(words);
        fixed.expose_secret_mut()[at] = value;
        let data = &fixed.expose_secret()[..DATA];
        if kind == K::NAME {
            if let Some(code) = Code::carried(data) {
                let correction = Correction {
                    position: at + 1,
                    word: language.word_at(value),
                };
                return Ok((code, Some(correction)));
            }
        } else if carries(kind, data) {
            return Err(Refusal::OtherKind {
                expected: K::NAME,
                found: kind,
            });
        }
    }
    Err(Refusal::Broken)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Correction, Refusal, read};
    use crate::code::tests::code_of;
    use crate::kind::{KindName, PersonalRecoveryCode, ProjectRecoveryKey, ReleaseRoot};
    use crate::words::Language;
    use crate::{Code, Kind, WORDS};

    /// The 27 words of `code` in `language`, as a person types them: one
    /// line, a space between each.
    fn written<K: Kind>(code: &Code<K>, language: Language) -> Vec<&'static str> {
        code.symbols(language)
            .expose_secret()
            .iter()
            .map(|symbol| language.word_at(*symbol))
            .collect()
    }

    fn bytes(seed: u8) -> [u8; 32] {
        std::array::from_fn(|index| seed.wrapping_mul(31) ^ u8::try_from(index).expect("small"))
    }

    /// The 27 words, as indices, of a code of the kind `made` whose secret
    /// is `secret`, in `language`.
    fn symbols_of(made: KindName, secret: [u8; 32], language: Language) -> [u16; WORDS] {
        let symbols = match made {
            KindName::ProjectRecoveryKey => code_of::<ProjectRecoveryKey>(secret).symbols(language),
            KindName::PersonalRecoveryCode => {
                code_of::<PersonalRecoveryCode>(secret).symbols(language)
            }
            KindName::ReleaseRoot => code_of::<ReleaseRoot>(secret).symbols(language),
        };
        *symbols.expose_secret()
    }

    /// `typed` read as a code of the kind `asked`, in `language`: the kind
    /// it was read as, or why it was not.
    fn read_as(asked: KindName, typed: &str, language: Language) -> Result<KindName, Refusal> {
        let language = Some(language);
        match asked {
            KindName::ProjectRecoveryKey => {
                read::<ProjectRecoveryKey>(typed, language).map(|_| asked)
            }
            KindName::PersonalRecoveryCode => {
                read::<PersonalRecoveryCode>(typed, language).map(|_| asked)
            }
            KindName::ReleaseRoot => read::<ReleaseRoot>(typed, language).map(|_| asked),
        }
    }

    #[test]
    fn every_kind_is_read_as_itself_and_refused_as_every_other_in_either_language() {
        // Partition by the kind made and the kind asked, every pair of the
        // nine, in both languages, whole and with one word miscopied;
        // oracle: the specification -- a code is read as its own kind, and
        // as another refused before any key is derived, naming what it is.
        for language in Language::ALL {
            for made in KindName::ALL {
                let symbols = symbols_of(made, bytes(9), language);
                let mut miscopied = symbols;
                miscopied[17] = (miscopied[17] + 1) & 0x7ff;
                for asked in KindName::ALL {
                    let expected = if made == asked {
                        Ok(asked)
                    } else {
                        Err(Refusal::OtherKind {
                            expected: asked,
                            found: made,
                        })
                    };
                    for words in [symbols, miscopied] {
                        let typed: Vec<&str> = words
                            .iter()
                            .map(|symbol| language.word_at(*symbol))
                            .collect();
                        assert_eq!(
                            read_as(asked, &typed.join(" "), language),
                            expected,
                            "{made:?} read as {asked:?} in {language}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_code_typed_as_the_paper_shows_it_reads_back_whatever_the_spacing() {
        let code = code_of::<ProjectRecoveryKey>(bytes(1));
        let words = written(&code, Language::English);
        for typed in [
            words.join(" "),
            words.join("\n"),
            words.join("-").to_uppercase(),
            words
                .iter()
                .enumerate()
                .map(|(index, word)| format!("{} {word}", index + 1))
                .collect::<Vec<_>>()
                .join("  "),
            // Four letters of each, as an entry field completes them.
            words
                .iter()
                .map(|word| &word[..word.len().min(4)])
                .collect::<Vec<_>>()
                .join(" "),
        ] {
            let reading = read::<ProjectRecoveryKey>(&typed, None).expect(&typed);
            assert!(reading.code().is(&code));
            assert_eq!(reading.language(), Language::English);
            assert_eq!(reading.detected(), Some("this looks like an English code"));
            assert_eq!(reading.corrected(), None);
        }
        // Asked in its language, nothing is told.
        let asked =
            read::<ProjectRecoveryKey>(&words.join(" "), Some(Language::English)).expect("reads");
        assert_eq!(asked.detected(), None);
    }

    #[test]
    fn a_word_that_is_none_is_refused_at_its_place() {
        let code = code_of::<PersonalRecoveryCode>(bytes(2));
        let mut words: Vec<String> = written(&code, Language::German)
            .into_iter()
            .map(str::to_owned)
            .collect();
        words[6] = "xylophonx".to_owned();
        let said = read::<PersonalRecoveryCode>(&words.join(" "), Some(Language::German))
            .expect_err("no word");
        assert_eq!(
            said,
            Refusal::NoWord {
                position: 7,
                language: Some(Language::German)
            }
        );
        assert_eq!(said.to_string(), "word 7 is no word of the German list");
        // Before the language is known, on neither list.
        words[0] = "qqqq".to_owned();
        let said = read::<PersonalRecoveryCode>(&words.join(" "), None).expect_err("no word");
        assert_eq!(
            said.to_string(),
            "word 1 is no word of the English list nor the German"
        );
        // Unfinished, there and once the language is known.
        words[0] = "ab".to_owned();
        let said = read::<PersonalRecoveryCode>(&words.join(" "), None).expect_err("unfinished");
        assert_eq!(
            said.to_string(),
            "word 1 is unfinished: type at least four letters of it"
        );
        words[0] = "zwirn".to_owned();
        words[6] = "ab".to_owned();
        assert_eq!(
            read::<PersonalRecoveryCode>(&words.join(" "), None).err(),
            Some(Refusal::Unfinished { position: 7 })
        );
        // A word that is a number and a letter is none either.
        words[6] = "4b".to_owned();
        assert!(matches!(
            read::<PersonalRecoveryCode>(&words.join(" "), Some(Language::German)),
            Err(Refusal::NoWord { position: 7, .. })
        ));
    }

    #[test]
    fn a_code_of_another_length_is_refused_by_its_count() {
        let code = code_of::<ProjectRecoveryKey>(bytes(3));
        let words = written(&code, Language::English);
        let said = read::<ProjectRecoveryKey>(&words[..26].join(" "), None).expect_err("short");
        assert_eq!(said, Refusal::Count { found: 26 });
        assert_eq!(
            said.to_string(),
            "a recovery code is 27 words, and 26 were typed"
        );
        let mut longer = words.clone();
        longer.push("zoo");
        assert_eq!(
            read::<ProjectRecoveryKey>(&longer.join(" "), Some(Language::English)).err(),
            Some(Refusal::Count { found: 28 })
        );
        // Nothing typed, or only words on both lists, and too few.
        assert_eq!(
            read::<ProjectRecoveryKey>("", None).err(),
            Some(Refusal::Count { found: 0 })
        );
        assert_eq!(
            read::<ProjectRecoveryKey>("baby ball", None).err(),
            Some(Refusal::Count { found: 2 })
        );
    }

    #[test]
    fn twenty_seven_words_on_both_lists_ask_for_the_language() {
        let typed = vec!["baby"; WORDS].join(" ");
        let said = read::<ProjectRecoveryKey>(&typed, None).expect_err("undetermined");
        assert_eq!(said, Refusal::Undetermined);
        assert_eq!(
            said.to_string(),
            "every word is on the English list and the German alike: choose the language the \
             paper names"
        );
        // Told, they are read -- and do not hold.
        assert_eq!(
            read::<ProjectRecoveryKey>(&typed, Some(Language::German)).err(),
            Some(Refusal::Broken)
        );
    }

    #[test]
    fn a_code_of_another_kind_is_named_before_any_key_is_derived() {
        let code = code_of::<ProjectRecoveryKey>(bytes(4));
        let words = written(&code, Language::English).join(" ");
        let said = read::<PersonalRecoveryCode>(&words, None).expect_err("another kind");
        assert_eq!(
            said,
            Refusal::OtherKind {
                expected: KindName::PersonalRecoveryCode,
                found: KindName::ProjectRecoveryKey
            }
        );
        assert_eq!(
            said.to_string(),
            "these words are a project's recovery key, not a person's recovery code for their \
             passwords and keys: it opens a project's vault and admits an administrator, and \
             nothing of a person's"
        );
        // With one word wrong as well.
        let mut wrong: Vec<&str> = words.split(' ').collect();
        wrong[10] = if wrong[10] == "zoo" { "zone" } else { "zoo" };
        assert!(matches!(
            read::<ReleaseRoot>(&wrong.join(" "), None),
            Err(Refusal::OtherKind {
                expected: KindName::ReleaseRoot,
                found: KindName::ProjectRecoveryKey
            })
        ));
    }

    #[test]
    fn one_wrong_word_is_corrected_and_named_at_every_place() {
        let code = code_of::<PersonalRecoveryCode>(bytes(5));
        let words = written(&code, Language::German);
        for at in 0..WORDS {
            let mut typed = words.clone();
            typed[at] = if words[at] == "abbau" {
                "abbild"
            } else {
                "abbau"
            };
            let reading = read::<PersonalRecoveryCode>(&typed.join(" "), Some(Language::German))
                .expect("corrected");
            assert!(reading.code().is(&code));
            let correction = reading.corrected().expect("one");
            assert_eq!(
                correction,
                &Correction {
                    position: at + 1,
                    word: words[at]
                }
            );
            assert_eq!(
                correction.to_string(),
                format!(
                    "word {} is probably '{}'; correct your paper too",
                    at + 1,
                    words[at]
                )
            );
            // Its Debug, which a log may hold, names the place alone.
            assert_eq!(
                format!("{correction:?}"),
                format!("Correction {{ position: {}, .. }}", at + 1)
            );
            // The language told from the words: a German code.
            let told = read::<PersonalRecoveryCode>(&typed.join(" "), None).expect("corrected");
            assert_eq!(told.detected(), Some("this looks like a German code"));
        }
    }

    #[test]
    fn words_that_hold_but_carry_another_kind_are_no_code_atomos_writes() {
        // A codeword under the project's header whose first byte says a
        // person's code: made by hand, as no ceremony makes one.
        let code = code_of::<PersonalRecoveryCode>(bytes(6));
        let symbols = code.symbols(Language::English);
        let mut words = *symbols.expose_secret();
        let checks = crate::check::checked(
            &crate::code::header(KindName::ProjectRecoveryKey, Language::English),
            words[..crate::check::DATA].try_into().expect("24"),
        );
        words[crate::check::DATA..].copy_from_slice(&checks);
        let typed: Vec<&str> = words
            .iter()
            .map(|symbol| Language::English.word_at(*symbol))
            .collect();
        let said = read::<ProjectRecoveryKey>(&typed.join(" "), Some(Language::English))
            .expect_err("foreign");
        assert_eq!(said, Refusal::Foreign);
        assert_eq!(
            said.to_string(),
            "these words hold together but are no recovery code atomos writes"
        );
        // With a word wrong, the correction is refused for the same reason.
        let mut wrong = typed.clone();
        wrong[20] = if wrong[20] == "zoo" { "zone" } else { "zoo" };
        assert_eq!(
            read::<ProjectRecoveryKey>(&wrong.join(" "), Some(Language::English)).err(),
            Some(Refusal::Broken)
        );
        // Asked as a release root, the words correct under the project's
        // header, which their byte does not carry: no project's key either.
        assert_eq!(
            read::<ReleaseRoot>(&wrong.join(" "), Some(Language::English)).err(),
            Some(Refusal::Broken)
        );
    }

    #[test]
    fn two_wrong_words_are_refused_saying_so() {
        let code = code_of::<ProjectRecoveryKey>(bytes(7));
        let mut words = written(&code, Language::English);
        words[2] = if words[2] == "zoo" { "zone" } else { "zoo" };
        words[20] = if words[20] == "zoo" { "zone" } else { "zoo" };
        let said = read::<ProjectRecoveryKey>(&words.join(" "), None).expect_err("broken");
        assert_eq!(said, Refusal::Broken);
        assert_eq!(
            said.to_string(),
            "the words do not hold together: more than one of them differs from the paper -- \
             compare it word by word"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn every_code_written_reads_back_in_either_language(
            secret in any::<[u8; 32]>(),
            german in any::<bool>(),
        ) {
            let language = if german { Language::German } else { Language::English };
            let code = code_of::<PersonalRecoveryCode>(secret);
            let typed = written(&code, language).join(" ");
            let reading = read::<PersonalRecoveryCode>(&typed, Some(language)).expect("reads");
            prop_assert!(reading.code().is(&code));
            prop_assert!(reading.corrected().is_none());
            // Read without the language, it is told -- the code being of 27
            // words, one is on one list alone but for a chance too small to
            // meet.
            let told = read::<PersonalRecoveryCode>(&typed, None).expect("told");
            prop_assert_eq!(told.language(), language);
        }

        #[test]
        fn two_or_three_wrong_words_are_never_read_as_the_code(
            secret in any::<[u8; 32]>(),
            places in prop::sample::subsequence((0..WORDS).collect::<Vec<_>>(), 2..=3),
            by in prop::collection::vec(1u16..2048, 3),
        ) {
            let code = code_of::<ProjectRecoveryKey>(secret);
            let mut symbols = *code.symbols(Language::English).expose_secret();
            for (at, by) in places.iter().zip(&by) {
                symbols[*at] ^= by;
            }
            let typed: Vec<&str> =
                symbols.iter().map(|symbol| Language::English.word_at(*symbol)).collect();
            match read::<ProjectRecoveryKey>(&typed.join(" "), Some(Language::English)) {
                // Two wrong words: never corrected (the code's distance is
                // four). Three: refused, or corrected into another code --
                // never into this one -- which the public half then refuses.
                Ok(reading) => {
                    prop_assert_eq!(places.len(), 3);
                    prop_assert!(!reading.code().is(&code));
                }
                Err(refusal) => prop_assert!(
                    matches!(refusal, Refusal::Broken | Refusal::OtherKind { .. }),
                    "refused as {:?}",
                    refusal
                ),
            }
        }

        #[test]
        fn any_text_is_a_code_or_refused(text in ".{0,400}") {
            let _ = read::<ProjectRecoveryKey>(&text, None);
            let _ = read::<ReleaseRoot>(&text, Some(Language::German));
        }
    }
}
