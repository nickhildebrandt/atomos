// SPDX-License-Identifier: Apache-2.0

//! A reading of one source, and the one way it becomes a verdict:
//! [`judge`].
//!
//! The rule this module exists to hold by construction: a status can say
//! "All well." only where everything was read and judged well. A
//! [`Judged`] has no public constructor; [`judge`] makes it, and it hands a
//! rule only a value that was read within its bounds. A source that could
//! not be read, a value older than its rule allows, a fact told as of a
//! moment past its bound or told without one where its rule bounds it, and a value read after the moment it is judged
//! at are each [`Verdict::Unknown`], said with why, whatever the rule would
//! have said. What the machine cannot know is [`Reading::Absent`]: said
//! with why and where to look, given no verdict at all -- never fine, and
//! never a problem of this machine's.

use std::borrow::Cow;
use std::time::Duration;

use atomos_catalogue::status::Verdict;
use atomos_catalogue::{Entry, runtime};
use jiff::Timestamp;

use crate::value::{Fact, Facts};

/// One reading of one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading<T> {
    /// Read: the value, when, and -- for a fact the machine was told, not
    /// measured, such as the newest version or a vulnerability feed -- as
    /// of when it holds.
    Read {
        /// The value.
        value: T,
        /// When it was read.
        at: Timestamp,
        /// As of when it holds, where it was told.
        as_of: Option<Timestamp>,
    },
    /// The source was there to be read and could not be.
    Unreadable(Unreadable),
    /// This machine cannot know it.
    Absent(Absence),
}

/// Why a source could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreadable {
    /// The source itself: gone, refused, garbled, too large, too slow --
    /// said as its reader said it.
    Source {
        /// Why, as the reader said it.
        why: String,
    },
    /// Only the agent, `atomos-node`, reads it, and the agent did not
    /// answer: counted apart, so that "the agent is down" is told from "a
    /// source is unreadable" (decision 0302's exit codes).
    Agent,
}

/// What the machine cannot know, and where it is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Absence {
    /// Why this machine cannot know it: from the item's catalogue entry, or
    /// read back from the agent's answer.
    pub because: Cow<'static, str>,
    /// Where it is known: a command, a machine, a page.
    pub look: String,
}

/// How old what a rule judges may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    /// How long after its reading a value may still be judged.
    pub read_within: Duration,
    /// How long after the moment it holds as of a told fact may still be
    /// judged; none where the source tells nothing as of a moment.
    pub told_within: Option<Duration>,
}

/// A judgement of one kind of value: a runtime check of the catalogue
/// (roadmap M7.18), whose thresholds, bounds and texts are its own --
/// this crate writes none.
pub trait Rule<T> {
    /// The verdict on a value read within the rule's bounds.
    fn verdict(&self, value: &T) -> Verdict;
    /// How old what it judges may be.
    fn freshness(&self) -> Freshness;
    /// The runtime catalogue's entry it is, where it is one.
    fn entry(&self) -> Option<&'static Entry>;
    /// The source's word for the state a value was read in, where the rule
    /// judges states: what its entry's text of what to do is chosen by,
    /// as two states of one verdict need not be mended alike.
    fn state(&self, value: &T) -> Option<&'static str>;
}

/// The rule of a fact that is only said: read within its bound, it is fine,
/// and there is nothing to do about it -- a machine's name, its model, the
/// image's version. No threshold: a fact a check judges has its check's
/// rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stated {
    /// How old it may be.
    pub freshness: Freshness,
}

impl<T> Rule<T> for Stated {
    fn verdict(&self, _value: &T) -> Verdict {
        Verdict::Fine
    }

    fn freshness(&self) -> Freshness {
        self.freshness
    }

    fn entry(&self) -> Option<&'static Entry> {
        None
    }

    fn state(&self, _value: &T) -> Option<&'static str> {
        None
    }
}

/// Why an item is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// Its source could not be read.
    Unreadable(Unreadable),
    /// It was read longer ago than its rule allows.
    Stale {
        /// When it was read.
        at: Timestamp,
    },
    /// It was told as of a moment longer ago than its rule allows, or
    /// still to come.
    Expired {
        /// As of when it holds.
        as_of: Timestamp,
    },
    /// Its rule bounds how old a told fact may be, and it was read without
    /// the moment it holds as of.
    Undated,
    /// It says it was read after the moment it is judged at: the clock went
    /// back, or the reading is not what it says.
    Ahead {
        /// When it says it was read.
        at: Timestamp,
    },
}

/// What a judgement found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assessment {
    /// Read within its bounds and judged.
    Judged {
        /// The verdict.
        verdict: Verdict,
        /// What it says.
        facts: Vec<Fact>,
        /// When it was read.
        at: Timestamp,
        /// As of when it holds, where it was told.
        as_of: Option<Timestamp>,
    },
    /// Unknown: not read within its rule's bounds, for its cause.
    Unknown(Cause),
    /// Not this machine's to know.
    Absent(Absence),
    /// Its value is for a tier above the caller's, and only its verdict was
    /// told: what a caller reads back from the agent's answer for an item
    /// it does not see ([`crate::wire::read`]), and nothing else makes --
    /// none for what the machine cannot know.
    Withheld(Option<Verdict>),
}

/// A reading judged: made by [`judge`] alone. It holds the entry it was
/// judged by and the verdict, never a text: what to do is the catalogue's,
/// asked of the entry where a page says it ([`Judged::remedy`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    assessment: Assessment,
    entry: Option<&'static Entry>,
    state: Option<Cow<'static, str>>,
}

impl Judged {
    /// What the judgement found.
    #[must_use]
    pub fn assessment(&self) -> &Assessment {
        &self.assessment
    }

    /// The verdict: none for what the machine cannot know.
    #[must_use]
    pub fn verdict(&self) -> Option<Verdict> {
        match &self.assessment {
            Assessment::Judged { verdict, .. } => Some(*verdict),
            Assessment::Unknown(_) => Some(Verdict::Unknown),
            Assessment::Absent(_) => None,
            Assessment::Withheld(verdict) => *verdict,
        }
    }

    /// The runtime catalogue's entry it was judged by.
    #[must_use]
    pub fn entry(&self) -> Option<&'static Entry> {
        self.entry
    }

    /// The source's word for the state it was read in, where its rule
    /// judges states.
    #[must_use]
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    /// A judgement as the agent made it and told it, read back: the one
    /// way besides [`judge`], for [`crate::wire::read`] alone.
    pub(crate) fn told(
        assessment: Assessment,
        entry: Option<&'static Entry>,
        state: Option<Cow<'static, str>>,
    ) -> Self {
        Self {
            assessment,
            entry,
            state,
        }
    }

    /// The state its source was read in as a person reads it: what it
    /// means, the source's word beside it (`stopped with an error: ...
    /// (systemd: failed)`); none where its rule judges no states.
    #[must_use]
    pub fn stated(&self) -> Option<runtime::Meant<'_>> {
        match (self.state.as_deref(), &self.entry?.check()?.rule) {
            (Some(word), runtime::Rule::States(states)) => Some(states.of(word)),
            _ => None,
        }
    }

    /// What to do about it, asked of the check its catalogue entry holds,
    /// the one place of what to do: the one text its rule says at its
    /// verdict and, where texts differ by state, of its state; none rather
    /// than a guess where two states of the verdict are mended apart and
    /// the state is not known. An unknown its rule says nothing to is a
    /// word its states do not name, said with their own text, or a source
    /// not read within its bounds, said with the check's text for that;
    /// none for what the machine cannot know, or an entry without a check.
    #[must_use]
    pub fn remedy(&self) -> Option<runtime::Action> {
        let check = self.entry?.check()?;
        let verdict = self.verdict()?;
        let mut said = check.rule.remedies().into_iter().filter(|remedy| {
            remedy.verdict == verdict
                && (remedy.state.is_none()
                    || self
                        .state
                        .as_deref()
                        .is_none_or(|word| remedy.state == Some(word)))
        });
        match (said.next(), said.next()) {
            (Some(remedy), None) => Some(remedy.action),
            (None, _) if verdict == Verdict::Unknown => Some(match (&self.state, &check.rule) {
                (Some(_), runtime::Rule::States(states)) => states.unlisted,
                _ => check.unreadable,
            }),
            // Two texts and no state to choose by, or none at a verdict
            // the rule says nothing at.
            _ => None,
        }
    }
}

/// Judges a reading by its rule at a moment. The rule sees only a value
/// read within its bounds; every other reading is judged here, the same way
/// for every item.
pub fn judge<T: Facts>(reading: &Reading<T>, rule: &impl Rule<T>, now: Timestamp) -> Judged {
    let freshness = rule.freshness();
    let mut state = None;
    let assessment = match reading {
        Reading::Read { value, at, as_of } => {
            let since = |moment: Timestamp| now.duration_since(moment).unsigned_abs();
            if *at > now {
                Assessment::Unknown(Cause::Ahead { at: *at })
            } else if since(*at) > freshness.read_within {
                Assessment::Unknown(Cause::Stale { at: *at })
            } else if let Some(bound) = freshness.told_within
                && let Some(expired) = match *as_of {
                    None => Some(Cause::Undated),
                    Some(as_of) if as_of > now || since(as_of) > bound => {
                        Some(Cause::Expired { as_of })
                    }
                    Some(_) => None,
                }
            {
                Assessment::Unknown(expired)
            } else {
                state = rule.state(value).map(Cow::Borrowed);
                Assessment::Judged {
                    verdict: rule.verdict(value),
                    facts: value.facts(),
                    at: *at,
                    as_of: *as_of,
                }
            }
        }
        Reading::Unreadable(unreadable) => {
            Assessment::Unknown(Cause::Unreadable(unreadable.clone()))
        }
        Reading::Absent(absence) => Assessment::Absent(absence.clone()),
    };
    Judged {
        assessment,
        entry: rule.entry(),
        state,
    }
}
