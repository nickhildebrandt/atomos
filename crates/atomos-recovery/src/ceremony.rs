// SPDX-License-Identifier: Apache-2.0

//! The ceremony that makes a code: made, shown, confirmed and committed --
//! or abandoned, without effect.
//!
//! A new code exists nowhere but in its ceremony until a person has typed
//! it back from the paper they wrote: the ceremony gives its words to be
//! shown and nothing to derive a key from. A [`Confirmed`] is had from
//! [`Ceremony::confirm`] alone, with the words typed right, and the
//! [`Committed`] code -- what its keys are derived from -- and its event
//! from that alone:
//!
//! ```compile_fail,E0599
//! // No ceremony is committed but through its confirmation.
//! use atomos_recovery::{Administrator, Ceremony, Language, ProjectRecoveryKey};
//! let ada = Administrator::signed("SHA256:ada");
//! let ceremony = Ceremony::<ProjectRecoveryKey>::replace(&ada, Language::English).unwrap();
//! let committed = ceremony.commit();
//! ```
//!
//! ```
//! // What does commit one: the words typed back.
//! # use std::time::Duration;
//! use atomos_recovery::{Administrator, Ceremony, Language, Outcome, ProjectRecoveryKey, Surface};
//! let ada = Administrator::signed("SHA256:ada");
//! let mut ceremony = Ceremony::<ProjectRecoveryKey>::replace(&ada, Language::English).unwrap();
//! ceremony.show(Duration::ZERO);
//! let typed = ceremony.presentation(Surface::Terminal, "office").unwrap().rows_text();
//! ceremony.written(Duration::from_secs(30)).unwrap();
//! let Outcome::Confirmed(confirmed) = ceremony.confirm(typed.expose_secret(), Duration::from_secs(40)) else {
//!     panic!("typed right");
//! };
//! let (committed, made) = confirmed.commit();
//! ```
//!
//! The rules the ceremony keeps, from the reviews of personalsecrets:
//!
//! - **Hidden before the confirmation** (P37): once the person says the
//!   words are written, they are hidden, and the confirmation is typed from
//!   the paper -- every word for a kind made rarely, two at places drawn at
//!   random for a person's code.
//! - **Three tries** (P38): the third wrong confirmation abandons the code,
//!   and the person is told to destroy the paper they wrote; a new code
//!   follows.
//! - **A minute without input hides the words** (B11); a key press inside
//!   the form shows them again. The session's idle lock is not held off: a
//!   lock hides them, and the unlock shows the same code again (P39).
//! - **Ten minutes without input end the form** (P39): not its whole time.
//! - **A suspend voids a code not committed** (N11): the resume says the
//!   code is void and its paper to be destroyed.

use std::time::Duration;

use atomos_secret::SecretString;

use crate::check::WORDS;
use crate::code::{Code, Unmade};
use crate::event::{Act, Event, Unrooted};
use crate::kind::{Authority, Confirmation, Kind, Surface, Unshown};
use crate::presentation::Presentation;
use crate::read::{Refusal, read, tokens};
use crate::words::{Language, Lookup};

/// How long the words are seen without input before they hide.
pub const HIDDEN_AFTER: Duration = Duration::from_secs(60);

/// How long a form waits for input before it ends.
pub const ENDED_AFTER: Duration = Duration::from_secs(600);

/// How many wrong confirmations a code survives: the third ends it.
pub const TRIES: u8 = 3;

/// Where a ceremony stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The code is made, and not shown yet.
    Made,
    /// The code is shown: its words seen, or hidden after a minute
    /// without input.
    Shown {
        /// Whether the words are seen.
        seen: bool,
    },
    /// The session is locked: the words hidden until it is unlocked.
    Locked,
    /// The words are hidden, and these positions, from one, are asked
    /// for from the paper.
    Confirming {
        /// The positions asked for.
        asked: Vec<usize>,
    },
    /// The ceremony ended, the code never committed.
    Abandoned(Abandonment),
}

/// Why a ceremony ended without its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abandonment {
    /// The person ended it.
    Cancelled,
    /// Ten minutes passed without input.
    TimedOut,
    /// Three confirmations did not match the code.
    Unconfirmed,
    /// The machine suspended before the code was committed.
    Suspended,
}

impl std::fmt::Display for Abandonment {
    /// What the person is told: the code is void, and its paper to go.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "The code was not made: destroy any paper you wrote it on.",
            Self::TimedOut => {
                "Ten minutes passed without input: the code you were writing is void; destroy \
                 that paper."
            }
            Self::Unconfirmed => {
                "The words typed back did not match three times: the code is void; destroy the \
                 paper you wrote."
            }
            Self::Suspended => "The code you were writing is void; destroy that paper.",
        })
    }
}

atomos_error::error! {
    /// A wrong confirmation, and what to do about it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Mistake {
        /// The ceremony asks for no confirmation now.
        #[error("no confirmation is asked for now: the words are written first")]
        NotAsked,
        /// So many words were typed where others were asked for.
        #[error("{asked} words are asked for, and {typed} were typed")]
        Count {
            /// How many were asked for.
            asked: usize,
            /// How many were typed.
            typed: usize,
        },
        /// The word at this position is not the code's.
        #[error(
            "word {position} on your paper is not the code's: compare it with the words shown and correct it"
        )]
        Word {
            /// Its position, from one.
            position: usize,
        },
        /// The words typed are another code.
        #[error("the words typed are not the code shown: compare them with the words shown")]
        Other,
        /// The words typed are no code at all.
        #[error("{0}")]
        Unread(Refusal),
    }
}

/// What a confirmation came to.
#[derive(Debug)]
pub enum Outcome<K: Kind> {
    /// The words typed are the code's: it may be committed.
    Confirmed(Confirmed<K>),
    /// They are not: the ceremony, to try again, and why.
    Again(Ceremony<K>, Mistake),
    /// They were not, a third time: the ceremony ended without its code.
    Abandoned(Abandonment),
}

/// A code being made.
#[derive(Debug)]
pub struct Ceremony<K: Kind> {
    code: Code<K>,
    language: Language,
    replacing: Option<String>,
    state: State,
    input: Duration,
    mistakes: u8,
}

impl<K: Kind> Ceremony<K> {
    /// A first code of the kind `K`, to be written in `language`: begun
    /// with its record's proof that it holds none yet.
    ///
    /// # Errors
    ///
    /// [`Unmade`], where the machine gave no randomness.
    pub fn begin(_first: &Unrooted<K>, language: Language) -> Result<Self, Unmade> {
        Self::made(language, None)
    }

    /// A new code of the kind `K` in place of the one `authority` -- the
    /// kind's own -- replaces, to be written in `language`.
    ///
    /// # Errors
    ///
    /// [`Unmade`], where the machine gave no randomness.
    pub fn replace(authority: &K::Authority, language: Language) -> Result<Self, Unmade> {
        Self::made(language, Some(authority.said()))
    }

    fn made(language: Language, replacing: Option<String>) -> Result<Self, Unmade> {
        Ok(Self {
            code: Code::generated()?,
            language,
            replacing,
            state: State::Made,
            input: Duration::ZERO,
            mistakes: 0,
        })
    }

    /// Where the ceremony stands.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The code laid out for `name`, on `surface`: its words where they are
    /// seen, their places hidden otherwise.
    ///
    /// # Errors
    ///
    /// [`Unshown`], for a surface the kind is never shown on.
    pub fn presentation(&self, surface: Surface, name: &str) -> Result<Presentation, Unshown> {
        K::shows(surface)?;
        Ok(if self.state == (State::Shown { seen: true }) {
            Presentation::shown(
                K::NAME,
                name,
                self.language,
                self.code.symbols(self.language),
            )
        } else {
            Presentation::hidden(K::NAME, name, self.language)
        })
    }

    /// The words shown, at `now`: from the start, from the confirmation
    /// to look again, or once more after a minute hid them. A locked
    /// session is unlocked first, and an ended ceremony -- ten minutes
    /// without input end it here too -- shows nothing.
    pub fn show(&mut self, now: Duration) -> &State {
        self.elapsed(now);
        if matches!(
            self.state,
            State::Made | State::Shown { .. } | State::Confirming { .. }
        ) {
            self.state = State::Shown { seen: true };
            self.input = now;
        }
        &self.state
    }

    /// A key pressed inside the form, at `now`: the words seen again where
    /// a minute without input hid them, and nothing where ten ended it.
    pub fn input(&mut self, now: Duration) -> &State {
        self.elapsed(now);
        match self.state {
            State::Shown { .. } => {
                self.state = State::Shown { seen: true };
                self.input = now;
            }
            State::Confirming { .. } => self.input = now,
            State::Made | State::Locked | State::Abandoned(_) => {}
        }
        &self.state
    }

    /// The time `now`, on the caller's monotonic clock: a form ten minutes
    /// without input ends, and words a minute without input hide.
    pub fn elapsed(&mut self, now: Duration) -> &State {
        if !matches!(self.state, State::Shown { .. } | State::Confirming { .. }) {
            return &self.state;
        }
        let quiet = now.saturating_sub(self.input);
        if quiet >= ENDED_AFTER {
            self.state = State::Abandoned(Abandonment::TimedOut);
        } else if quiet >= HIDDEN_AFTER && matches!(self.state, State::Shown { .. }) {
            self.state = State::Shown { seen: false };
        }
        &self.state
    }

    /// The session locked: the words hidden, the code kept.
    pub fn locked(&mut self) -> &State {
        if matches!(self.state, State::Shown { .. } | State::Confirming { .. }) {
            self.state = State::Locked;
        }
        &self.state
    }

    /// The session unlocked at `now`: the same code shown again.
    pub fn unlocked(&mut self, now: Duration) -> &State {
        if self.state == State::Locked {
            self.state = State::Shown { seen: true };
            self.input = now;
        }
        &self.state
    }

    /// The machine suspended: a code not committed is void.
    pub fn suspended(&mut self) -> &State {
        self.ended(Abandonment::Suspended)
    }

    /// The person ended the ceremony.
    pub fn cancelled(&mut self) -> &State {
        self.ended(Abandonment::Cancelled)
    }

    fn ended(&mut self, why: Abandonment) -> &State {
        if !matches!(self.state, State::Abandoned(_)) {
            self.state = State::Abandoned(why);
        }
        &self.state
    }

    /// The person says, at `now`, that the words are written: they are
    /// hidden, and the positions the kind confirms are asked for -- unless
    /// ten minutes without input ended the form.
    ///
    /// # Errors
    ///
    /// [`Unmade`], where the machine gave no randomness to draw the
    /// positions with.
    pub fn written(&mut self, now: Duration) -> Result<&State, Unmade> {
        self.elapsed(now);
        if matches!(self.state, State::Shown { .. }) {
            self.state = State::Confirming {
                asked: asked(K::CONFIRMED)?,
            };
            self.input = now;
        }
        Ok(&self.state)
    }

    /// The words `typed` from the paper at `now`, held to the positions
    /// asked for: confirmed, to try again, or -- the third time wrong, ten
    /// minutes after the last input, or once the ceremony ended --
    /// abandoned.
    #[must_use]
    pub fn confirm(mut self, typed: &str, now: Duration) -> Outcome<K> {
        self.elapsed(now);
        let matched = {
            let asked = match &self.state {
                State::Confirming { asked } => asked,
                State::Abandoned(why) => return Outcome::Abandoned(*why),
                State::Made | State::Shown { .. } | State::Locked => {
                    return Outcome::Again(self, Mistake::NotAsked);
                }
            };
            self.matched(asked, typed)
        };
        self.input = now;
        let Err(mistake) = matched else {
            return Outcome::Confirmed(Confirmed {
                code: self.code,
                replacing: self.replacing,
            });
        };
        self.mistakes += 1;
        if self.mistakes >= TRIES {
            return Outcome::Abandoned(Abandonment::Unconfirmed);
        }
        Outcome::Again(self, mistake)
    }

    /// Whether `typed` holds the words at `asked`: the whole code, read and
    /// compared, where all are asked for; the words at those positions
    /// otherwise.
    fn matched(&self, asked: &[usize], typed: &str) -> Result<(), Mistake> {
        if asked.len() == WORDS {
            let reading = read::<K>(typed, Some(self.language)).map_err(Mistake::Unread)?;
            if let Some(correction) = reading.corrected() {
                return Err(Mistake::Word {
                    position: correction.position,
                });
            }
            return if reading.code().is(&self.code) {
                Ok(())
            } else {
                Err(Mistake::Other)
            };
        }
        let lower = SecretString::from(typed.to_ascii_lowercase());
        let words = tokens(lower.expose_secret());
        if words.len() != asked.len() {
            return Err(Mistake::Count {
                asked: asked.len(),
                typed: words.len(),
            });
        }
        let symbols = self.code.symbols(self.language);
        for (word, position) in words.iter().zip(asked) {
            let held = symbols.expose_secret()[position - 1];
            if self.language.looked_up(word) != Lookup::Word(held) {
                return Err(Mistake::Word {
                    position: *position,
                });
            }
        }
        Ok(())
    }
}

/// The positions, from one, `confirmation` asks for: all, or so many
/// drawn at random without repeating, in order.
fn asked(confirmation: Confirmation) -> Result<Vec<usize>, Unmade> {
    let Confirmation::Words(count) = confirmation else {
        return Ok((1..=WORDS).collect());
    };
    let mut positions: Vec<usize> = (1..=WORDS).collect();
    // A partial Fisher-Yates shuffle.
    for at in 0..count.min(WORDS) {
        let drawn = uniform(WORDS - at, || {
            let mut bytes = [0u8; 2];
            atomos_cryptography::random::private(&mut bytes)?;
            Ok(u16::from_be_bytes(bytes))
        })?;
        positions.swap(at, at + drawn);
    }
    positions.truncate(count.min(WORDS));
    positions.sort_unstable();
    Ok(positions)
}

/// A choice below `choices` -- at most 65,535 -- each as likely: a value
/// from `next` is taken where it is below the largest multiple of
/// `choices` sixteen bits hold, and another drawn otherwise.
fn uniform(choices: usize, mut next: impl FnMut() -> Result<u16, Unmade>) -> Result<usize, Unmade> {
    let choices = u16::try_from(choices).unwrap_or(u16::MAX);
    let limit = u16::MAX - u16::MAX % choices;
    loop {
        let value = next()?;
        if value < limit {
            return Ok(usize::from(value % choices));
        }
    }
}

/// A code typed back right: what may be committed.
#[derive(Debug)]
pub struct Confirmed<K: Kind> {
    code: Code<K>,
    replacing: Option<String>,
}

impl<K: Kind> Confirmed<K> {
    /// The event that it was confirmed.
    #[must_use]
    pub fn event(&self) -> Event<K> {
        Event::new(Act::Confirmed, None)
    }

    /// The code committed -- its caller publishing what it prepared -- and
    /// the event of it: made, or replaced and by whom.
    #[must_use]
    pub fn commit(self) -> (Committed<K>, Event<K>) {
        let event = match self.replacing {
            Some(by) => Event::new(Act::Replaced, Some(by)),
            None => Event::new(Act::Made, None),
        };
        (Committed { code: self.code }, event)
    }
}

/// A code committed: confirmed, and to be published -- the one thing its
/// keys are derived from.
#[derive(Debug)]
pub struct Committed<K: Kind> {
    code: Code<K>,
}

impl<K: Kind> Committed<K> {
    /// The code.
    #[must_use]
    pub fn code(&self) -> &Code<K> {
        &self.code
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Abandonment, Ceremony, ENDED_AFTER, HIDDEN_AFTER, Mistake, Outcome, State, TRIES, asked,
        uniform,
    };
    use crate::event::Act;
    use crate::event::{Event, Ledger, Unrooted};
    use crate::kind::Surface;
    use crate::kind::{
        Administrator, Confirmation, PersonalRecoveryCode, PreviousCode, ProjectRecoveryKey,
    };
    use crate::presentation::Cell;
    use crate::read::Refusal;
    use crate::words::Language;
    use crate::{Kind, WORDS};

    /// A record of the test's own, holding no code.
    struct Empty;

    impl<K: Kind> Ledger<K> for Empty {
        fn rooted(&self) -> bool {
            false
        }

        fn record(&mut self, _: Event<K>) {}
    }

    /// The proof that no code of the kind is there yet.
    fn first<K: Kind>() -> Unrooted<K> {
        Unrooted::of(&Empty).expect("an empty record")
    }

    const fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// The words of `ceremony`, read off its presentation while shown.
    fn words<K: Kind>(ceremony: &Ceremony<K>) -> Vec<&'static str> {
        ceremony
            .presentation(K::SHOWN[0], "anna")
            .expect("shown where the kind is")
            .rows()
            .iter()
            .flatten()
            .map(|(_, cell)| match cell {
                Cell::Word(word) => *word,
                Cell::Hidden | Cell::Blank => panic!("the words are seen"),
            })
            .collect()
    }

    /// A ceremony of a person's code, shown at naught and written at ten.
    fn confirming() -> (
        Ceremony<PersonalRecoveryCode>,
        Vec<&'static str>,
        Vec<usize>,
    ) {
        let mut ceremony = Ceremony::<PersonalRecoveryCode>::begin(&first(), Language::German)
            .expect("randomness");
        assert_eq!(ceremony.state(), &State::Made);
        assert!(
            !ceremony
                .presentation(Surface::Dialog, "anna")
                .expect("the dialog")
                .is_shown()
        );
        ceremony.show(seconds(0));
        // A person's code is shown on the dialog, and never on a terminal.
        assert_eq!(
            ceremony.presentation(Surface::Terminal, "anna").err(),
            Some(crate::kind::Unshown {
                kind: crate::KindName::PersonalRecoveryCode,
                surface: Surface::Terminal
            })
        );
        let shown = words(&ceremony);
        let State::Confirming { asked } = ceremony.written(seconds(10)).expect("drawn").clone()
        else {
            panic!("confirming");
        };
        (ceremony, shown, asked)
    }

    #[test]
    fn the_words_hide_after_a_minute_without_input_and_a_key_press_shows_them() {
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        assert_eq!(ceremony.show(seconds(0)), &State::Shown { seen: true });
        assert_eq!(ceremony.elapsed(seconds(59)), &State::Shown { seen: true });
        assert_eq!(
            ceremony.elapsed(HIDDEN_AFTER),
            &State::Shown { seen: false }
        );
        assert!(
            !ceremony
                .presentation(Surface::Terminal, "office")
                .expect("a terminal")
                .is_shown()
        );
        assert_eq!(ceremony.input(seconds(70)), &State::Shown { seen: true });
        assert!(
            ceremony
                .presentation(Surface::Terminal, "office")
                .expect("a terminal")
                .is_shown()
        );
        // The minute is counted from the last key press.
        assert_eq!(ceremony.elapsed(seconds(129)), &State::Shown { seen: true });
        assert_eq!(
            ceremony.elapsed(seconds(130)),
            &State::Shown { seen: false }
        );
        // Ten minutes without input end the form; its total time does not.
        assert_eq!(ceremony.input(seconds(500)), &State::Shown { seen: true });
        assert_eq!(
            ceremony.elapsed(seconds(1_099)),
            &State::Shown { seen: false }
        );
        assert_eq!(
            ceremony.elapsed(seconds(500) + ENDED_AFTER),
            &State::Abandoned(Abandonment::TimedOut)
        );
        // Ended, nothing brings it back.
        assert_eq!(
            ceremony.show(seconds(1_200)),
            &State::Abandoned(Abandonment::TimedOut)
        );
        assert_eq!(
            ceremony.input(seconds(1_200)),
            &State::Abandoned(Abandonment::TimedOut)
        );
        assert_eq!(
            ceremony.suspended(),
            &State::Abandoned(Abandonment::TimedOut)
        );
    }

    #[test]
    fn a_lock_hides_the_code_and_the_unlock_shows_the_same_code_again() {
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        // Neither a lock nor a key press counts before the code is shown.
        assert_eq!(ceremony.locked(), &State::Made);
        assert_eq!(ceremony.input(seconds(1)), &State::Made);
        assert_eq!(ceremony.elapsed(seconds(5_000)), &State::Made);
        assert_eq!(ceremony.unlocked(seconds(1)), &State::Made);
        ceremony.show(seconds(0));
        let before = words(&ceremony);
        assert_eq!(ceremony.locked(), &State::Locked);
        assert!(
            !ceremony
                .presentation(Surface::Terminal, "office")
                .expect("a terminal")
                .is_shown()
        );
        // Locked, neither time nor a key press nor a show counts: the
        // unlock does.
        assert_eq!(ceremony.elapsed(seconds(3_600)), &State::Locked);
        assert_eq!(ceremony.input(seconds(3_600)), &State::Locked);
        assert_eq!(ceremony.show(seconds(3_600)), &State::Locked);
        assert_eq!(
            ceremony.unlocked(seconds(3_601)),
            &State::Shown { seen: true }
        );
        assert_eq!(words(&ceremony), before);
        // An unlock where nothing is locked changes nothing.
        assert_eq!(
            ceremony.unlocked(seconds(3_602)),
            &State::Shown { seen: true }
        );
    }

    #[test]
    fn a_suspend_voids_a_code_not_committed_and_says_to_destroy_its_paper() {
        let (mut ceremony, _, _) = confirming();
        assert_eq!(
            ceremony.suspended(),
            &State::Abandoned(Abandonment::Suspended)
        );
        assert_eq!(
            Abandonment::Suspended.to_string(),
            "The code you were writing is void; destroy that paper."
        );
        assert!(matches!(
            ceremony.confirm("abbau abbild", seconds(20)),
            Outcome::Abandoned(Abandonment::Suspended)
        ));
        // Asked before the words are written: no confirmation yet.
        let ceremony = Ceremony::<PersonalRecoveryCode>::begin(&first(), Language::German)
            .expect("randomness");
        let Outcome::Again(_, mistake) = ceremony.confirm("abbau abbild", seconds(1)) else {
            panic!("not asked");
        };
        assert_eq!(mistake, Mistake::NotAsked);
    }

    #[test]
    fn ten_minutes_without_input_end_the_form_whatever_comes_next() {
        // Each step taken after ten quiet minutes finds the form ended:
        // a key press, the words said written, a confirmation, a show.
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        ceremony.show(seconds(0));
        assert_eq!(
            ceremony.input(ENDED_AFTER),
            &State::Abandoned(Abandonment::TimedOut)
        );
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        ceremony.show(seconds(0));
        assert!(matches!(
            ceremony.written(ENDED_AFTER),
            Ok(State::Abandoned(Abandonment::TimedOut))
        ));
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        ceremony.show(seconds(0));
        assert_eq!(
            ceremony.show(ENDED_AFTER),
            &State::Abandoned(Abandonment::TimedOut)
        );
        // Typed right, but ten minutes after the words were said written.
        let (ceremony, shown, asked) = confirming();
        let typed = format!("{} {}", shown[asked[0] - 1], shown[asked[1] - 1]);
        assert!(matches!(
            ceremony.confirm(&typed, seconds(10) + ENDED_AFTER),
            Outcome::Abandoned(Abandonment::TimedOut)
        ));
        // Ten seconds short of it, the same words confirm.
        let (ceremony, shown, asked) = confirming();
        let typed = format!("{} {}", shown[asked[0] - 1], shown[asked[1] - 1]);
        assert!(matches!(
            ceremony.confirm(&typed, ENDED_AFTER),
            Outcome::Confirmed(_)
        ));
    }

    #[test]
    fn two_words_are_typed_as_the_paper_numbers_them_or_hyphened() {
        // The one reader's tokens: a position's number and a hyphen part
        // words, and count as none.
        let (ceremony, shown, asked) = confirming();
        let typed = format!(
            "{} {}-{}",
            asked[0],
            shown[asked[0] - 1],
            shown[asked[1] - 1]
        );
        assert!(matches!(
            ceremony.confirm(&typed, seconds(20)),
            Outcome::Confirmed(_)
        ));
    }

    #[test]
    fn a_person_s_code_is_confirmed_by_two_words_typed_from_the_paper() {
        let (mut ceremony, shown, asked) = confirming();
        assert_eq!(asked.len(), 2);
        assert!(asked[0] < asked[1] && asked[1] <= WORDS);
        // The words are hidden while they are asked for.
        assert!(
            !ceremony
                .presentation(Surface::Dialog, "anna")
                .expect("the dialog")
                .is_shown()
        );
        assert!(matches!(
            ceremony.input(seconds(12)),
            State::Confirming { .. }
        ));
        // A time without input within ten minutes changes nothing.
        assert!(matches!(
            ceremony.elapsed(seconds(400)),
            State::Confirming { .. }
        ));
        let typed = format!("{} {}", shown[asked[0] - 1], shown[asked[1] - 1]).to_uppercase();
        let Outcome::Confirmed(confirmed) = ceremony.confirm(&typed, seconds(20)) else {
            panic!("confirmed");
        };
        assert_eq!(confirmed.event().act(), Act::Confirmed);
        let scope = crate::Scope::named("anna").expect("a name");
        let key = crate::KeyName::SshEd25519;
        let (committed, made) = confirmed.commit();
        let seed = committed.code().seed(&scope, key).expect("derived");
        assert_eq!(seed.expose_secret().len(), 32);
        assert_eq!(made.act(), Act::Made);
        assert_eq!(made.by(), None);
    }

    #[test]
    fn three_wrong_confirmations_abandon_the_code_and_one_right_after_two_does_not() {
        let (ceremony, shown, asked) = confirming();
        // Another word than the code's at `position`: of the code shown, as
        // each ceremony shows its own.
        let wrong = |shown: &[&str], position: usize| {
            if shown[position - 1] == "abbau" {
                "abbild"
            } else {
                "abbau"
            }
        };
        let typed = format!("{} {}", shown[asked[0] - 1], wrong(&shown, asked[1]));
        let Outcome::Again(ceremony, mistake) = ceremony.confirm(&typed, seconds(20)) else {
            panic!("again");
        };
        assert_eq!(mistake, Mistake::Word { position: asked[1] });
        assert_eq!(
            mistake.to_string(),
            format!(
                "word {} on your paper is not the code's: compare it with the words shown and correct it",
                asked[1]
            )
        );
        let Outcome::Again(mut ceremony, mistake) = ceremony.confirm("abbau", seconds(30)) else {
            panic!("again");
        };
        assert_eq!(mistake, Mistake::Count { asked: 2, typed: 1 });
        assert_eq!(
            mistake.to_string(),
            "2 words are asked for, and 1 were typed"
        );
        // Back to the words to correct the paper; the tries are kept.
        assert_eq!(ceremony.show(seconds(31)), &State::Shown { seen: true });
        let State::Confirming { asked } = ceremony.written(seconds(40)).expect("drawn").clone()
        else {
            panic!("confirming");
        };
        let right = format!("{} {}", shown[asked[0] - 1], shown[asked[1] - 1]);
        assert!(matches!(
            ceremony.confirm(&right, seconds(50)),
            Outcome::Confirmed(_)
        ));
        // Three wrong in a row end it.
        let (mut ceremony, shown, asked) = confirming();
        for _ in 1..TRIES {
            let typed = format!("{} {}", wrong(&shown, asked[0]), shown[asked[1] - 1]);
            let Outcome::Again(again, _) = ceremony.confirm(&typed, seconds(20)) else {
                panic!("again");
            };
            ceremony = again;
        }
        let typed = format!("{} {}", wrong(&shown, asked[0]), shown[asked[1] - 1]);
        let Outcome::Abandoned(why) = ceremony.confirm(&typed, seconds(20)) else {
            panic!("abandoned");
        };
        assert_eq!(why, Abandonment::Unconfirmed);
        assert_eq!(
            why.to_string(),
            "The words typed back did not match three times: the code is void; destroy the \
             paper you wrote."
        );
    }

    #[test]
    fn the_project_s_key_is_confirmed_by_every_word_and_a_corrected_word_is_a_mistake() {
        let ada = Administrator::signed("SHA256:ada");
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::replace(&ada, Language::English).expect("randomness");
        // No confirmation before the words are written.
        assert!(matches!(ceremony.written(seconds(0)), Ok(State::Made)));
        ceremony.show(seconds(0));
        let shown = words(&ceremony);
        let State::Confirming { asked } = ceremony.written(seconds(5)).expect("drawn").clone()
        else {
            panic!("confirming");
        };
        assert_eq!(asked, (1..=WORDS).collect::<Vec<_>>());
        let mut typed = shown.clone();
        typed[13] = if typed[13] == "zoo" { "zone" } else { "zoo" };
        let Outcome::Again(ceremony, mistake) = ceremony.confirm(&typed.join(" "), seconds(9))
        else {
            panic!("again");
        };
        assert_eq!(mistake, Mistake::Word { position: 14 });
        let Outcome::Again(ceremony, mistake) = ceremony.confirm("zoo", seconds(10)) else {
            panic!("again");
        };
        assert_eq!(mistake, Mistake::Unread(Refusal::Count { found: 1 }));
        assert_eq!(
            mistake.to_string(),
            "a recovery code is 27 words, and 1 were typed"
        );
        let Outcome::Confirmed(confirmed) = ceremony.confirm(&shown.join(" "), seconds(11)) else {
            panic!("confirmed");
        };
        let (_, replaced) = confirmed.commit();
        assert_eq!(replaced.act(), Act::Replaced);
        assert_eq!(
            replaced.by(),
            Some("the administrator whose key is SHA256:ada")
        );
    }

    #[test]
    fn another_code_typed_whole_is_no_confirmation() {
        let mut ceremony =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        let mut other =
            Ceremony::<ProjectRecoveryKey>::begin(&first(), Language::English).expect("randomness");
        other.show(seconds(0));
        let typed = other
            .presentation(Surface::Terminal, "office")
            .expect("a terminal")
            .rows_text();
        ceremony.show(seconds(0));
        ceremony.written(seconds(1)).expect("drawn");
        let Outcome::Again(mut ceremony, mistake) =
            ceremony.confirm(typed.expose_secret(), seconds(2))
        else {
            panic!("again");
        };
        assert_eq!(mistake, Mistake::Other);
        assert_eq!(
            mistake.to_string(),
            "the words typed are not the code shown: compare them with the words shown"
        );
        assert_eq!(
            ceremony.cancelled(),
            &State::Abandoned(Abandonment::Cancelled)
        );
        assert_eq!(
            Abandonment::Cancelled.to_string(),
            "The code was not made: destroy any paper you wrote it on."
        );
        assert!(Abandonment::TimedOut.to_string().contains("Ten minutes"));
        assert_eq!(
            Mistake::NotAsked.to_string(),
            "no confirmation is asked for now: the words are written first"
        );
    }

    #[test]
    fn a_person_s_code_is_replaced_by_its_previous_code_alone() {
        // The previous code, read and verified, is the authority.
        let old = crate::code::tests::code_of::<PersonalRecoveryCode>([3; 32]);
        let scope = crate::Scope::named("anna").expect("a name");
        let previous = PreviousCode::of(crate::Verified::of(old, scope));
        assert_eq!(previous.verified().scope().to_string(), "anna");
        let mut ceremony =
            Ceremony::<PersonalRecoveryCode>::replace(&previous, Language::English).expect("made");
        ceremony.show(seconds(0));
        let shown = words(&ceremony);
        let State::Confirming { asked } = ceremony.written(seconds(1)).expect("drawn").clone()
        else {
            panic!("confirming");
        };
        let typed = format!("{} {}", shown[asked[0] - 1], shown[asked[1] - 1]);
        let Outcome::Confirmed(confirmed) = ceremony.confirm(&typed, seconds(2)) else {
            panic!("confirmed");
        };
        let (_, replaced) = confirmed.commit();
        assert_eq!(
            replaced.by(),
            Some("the personal recovery code it replaces")
        );
        assert_eq!(previous.verified().used().act(), Act::Used);
    }

    #[test]
    fn a_value_above_the_last_whole_multiple_is_drawn_again() {
        // Boundary of the rejection: of 27 choices, 65,529 values are
        // 2,427 whole rounds; 65,529 and above would favour the first six.
        let mut values = [65_529u16, 65_528].into_iter();
        let drawn = uniform(27, || Ok(values.next().unwrap_or_default()));
        assert_eq!(drawn.expect("drawn"), 65_528 % 27);
        assert_eq!(values.next(), None);
        let mut values = [65_535u16, 65_530, 28].into_iter();
        assert_eq!(
            uniform(27, || Ok(values.next().unwrap_or_default())).expect("drawn"),
            1
        );
    }

    #[test]
    fn the_positions_asked_are_all_or_so_many_drawn_evenly() {
        assert_eq!(
            asked(Confirmation::Whole).expect("all"),
            (1..=WORDS).collect::<Vec<_>>()
        );
        // Every position is drawn, over many draws, about as often as
        // every other: 2,700 draws of two, 200 for each position expected.
        let mut drawn = [0usize; WORDS];
        for _ in 0..2_700 {
            let two = asked(Confirmation::Words(2)).expect("drawn");
            assert_eq!(two.len(), 2);
            assert!(two[0] < two[1]);
            for position in two {
                drawn[position - 1] += 1;
            }
        }
        assert!(
            drawn.iter().all(|count| (120..=280).contains(count)),
            "{drawn:?}"
        );
        assert_eq!(asked(Confirmation::Words(40)).expect("all").len(), WORDS);
    }
}
