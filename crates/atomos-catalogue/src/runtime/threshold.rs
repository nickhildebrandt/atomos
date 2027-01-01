// SPDX-License-Identifier: Apache-2.0

//! How a reading is judged: a row of the one table of thresholds, a list
//! of a source's states, or the marks a source states itself.

use core::fmt;

use super::{Action, Exact, Measure};
use crate::status::Verdict;

/// Which way a quantity is worse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Worse {
    /// The more, the worse: a pool's room used, a clock's offset.
    Higher,
    /// The less, the worse: a certificate's time left, a battery's charge.
    Lower,
}

/// Where a verdict begins, and what to do from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// The quantity at which the verdict begins: a reading at it, or past
    /// it the worse way, is given the verdict.
    pub at: Exact,
    /// What to do from there.
    pub remedy: Action,
}

/// A row of the one table of thresholds: where a quantity in its base unit
/// turns from fine to notice, warning or fault.
#[derive(Debug, PartialEq, Eq)]
pub struct Threshold {
    /// Its name, which the table, its page and the fleet's rules know it
    /// by: lower case, words joined by hyphens.
    pub name: &'static str,
    /// The quantity it judges, in words.
    pub quantity: &'static str,
    /// The quantity's base unit.
    pub measure: Measure,
    /// Which way the quantity is worse.
    pub worse: Worse,
    /// Where a notice begins, where it has one.
    pub notice: Option<Bound>,
    /// Where a warning begins, where it has one.
    pub warning: Option<Bound>,
    /// Where a fault begins, where it has one.
    pub fault: Option<Bound>,
    /// Over what the quantity is read: now, or the average or count over a
    /// window.
    pub window: &'static str,
    /// Where its numbers come from, and why they are these.
    pub source: &'static str,
    /// Readings below, at and above each bound, with the verdict each must
    /// be given.
    pub vectors: &'static [(Exact, Verdict)],
    /// The crates that read its numbers themselves, besides the checks
    /// that judge by it, which their entries name. A row no check judges
    /// by names one at least (REQ-OBSERVE-390).
    pub readers: &'static [Reader],
}

/// A crate of atomos's that reads a row of the table of thresholds itself,
/// and what it does with it: the storage module's room watch reads its
/// row's fault. C-WARNINGS-3 holds the crate to reading the row in its
/// code, and the crate's own test holds the row to naming it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reader {
    /// The crate's name, as its directory under `crates/` is named:
    /// `atomos-modules`.
    pub name: &'static str,
    /// What it reads the row for, in words.
    pub reads: &'static str,
}

impl Threshold {
    /// `quantity` judged: the worst verdict whose bound it is at or past,
    /// else fine.
    #[must_use]
    pub fn judge(&self, quantity: Exact) -> Verdict {
        let past = |bound: &Option<Bound>| {
            bound.is_some_and(|bound| match self.worse {
                Worse::Higher => quantity >= bound.at,
                Worse::Lower => quantity <= bound.at,
            })
        };
        if past(&self.fault) {
            Verdict::Fault
        } else if past(&self.warning) {
            Verdict::Warning
        } else if past(&self.notice) {
            Verdict::Notice
        } else {
            Verdict::Fine
        }
    }

    /// Its bound of `verdict`: none for fine and unknown, and for a verdict
    /// it has no bound of.
    #[must_use]
    pub fn bound(&self, verdict: Verdict) -> Option<&Bound> {
        match verdict {
            Verdict::Notice => self.notice.as_ref(),
            Verdict::Warning => self.warning.as_ref(),
            Verdict::Fault => self.fault.as_ref(),
            Verdict::Fine | Verdict::Unknown => None,
        }
    }

    /// Its bounds, mildest first, each with its verdict.
    #[must_use]
    pub fn bounds(&self) -> Vec<(Verdict, &Bound)> {
        [Verdict::Notice, Verdict::Warning, Verdict::Fault]
            .into_iter()
            .filter_map(|verdict| self.bound(verdict).map(|bound| (verdict, bound)))
            .collect()
    }

    /// Its fault in whole per cent, as a program that counts whole per cent
    /// judges a share by it -- a pool's room watch, and a new pool sized to
    /// start below it: a bound between two whole per cent taken at the
    /// lower, so that such a program says it early rather than late; nought
    /// where its fault is below nought. Only of a ratio worse the higher it
    /// is, where the lower whole per cent is the earlier: none of any other
    /// row, and none of a row without a fault.
    #[must_use]
    pub fn fault_in_whole_per_cent(&self) -> Option<u64> {
        if (self.measure, self.worse) != (Measure::Ratio, Worse::Higher) {
            return None;
        }
        self.fault
            .as_ref()
            .map(|bound| u64::try_from(bound.at.hundredths()).unwrap_or_default())
    }
}

/// One state of a source, and its verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// The source's word for it, as it says it.
    pub word: &'static str,
    /// What it means, as the source's own documentation defines the word,
    /// shortened where a person needs less: a phrase, no full stop --
    /// systemd's table of unit states, `zpoolconcepts(7)`'s device states.
    /// A person reads it with the word beside it ([`States::of`]).
    pub meaning: &'static str,
    /// Its verdict.
    pub verdict: Verdict,
    /// What to do in it: none where it is fine.
    pub remedy: Option<Action>,
}

/// What a person reads of a word a source said that its list does not
/// name: never guessed.
pub const UNLISTED_MEANING: &str = "a word atomos does not know";

/// A word another program said, as a person reads it: what it means, and
/// the program's own word beside it for the one who searches for it --
/// `running without its full redundancy: ... (ZFS: DEGRADED)`. Its
/// [`Display`](fmt::Display) is that text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meant<'word> {
    /// Who said it: `systemd`, `ZFS`.
    pub source: &'static str,
    /// What it means; [`UNLISTED_MEANING`] for a word its list does not
    /// name.
    pub meaning: &'static str,
    /// The word as the source said it.
    pub word: &'word str,
}

impl fmt::Display for Meant<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({}: {})",
            self.meaning, self.source, self.word
        )
    }
}

/// A check's states: the source's words, each with its verdict.
#[derive(Debug, PartialEq, Eq)]
pub struct States {
    /// Who says the words, as a person names it beside a word: `systemd`,
    /// `ZFS`.
    pub source: &'static str,
    /// Why there is no threshold.
    pub because: &'static str,
    /// Every state the source names.
    pub states: &'static [State],
    /// What to do where the source said a word the list does not name:
    /// unknown, though it was read.
    pub unlisted: Action,
    /// Words with the verdict each must be given, a word the list does not
    /// name among them.
    pub vectors: &'static [(&'static str, Verdict)],
}

impl States {
    /// `word` judged: its state's verdict; unknown for a word the list does
    /// not name, which is never guessed fine.
    #[must_use]
    pub fn judge(&self, word: &str) -> Verdict {
        self.state(word)
            .map_or(Verdict::Unknown, |state| state.verdict)
    }

    /// What to do about `word`: its state's text, none for a state that
    /// needs nothing done, and [`States::unlisted`] for a word the list
    /// does not name.
    #[must_use]
    pub fn remedy(&self, word: &str) -> Option<Action> {
        self.state(word)
            .map_or(Some(self.unlisted), |state| state.remedy)
    }

    /// `word` as a person reads it, with what it means; a word the list
    /// does not name is one atomos does not know, never guessed.
    #[must_use]
    pub fn of<'word>(&self, word: &'word str) -> Meant<'word> {
        Meant {
            source: self.source,
            meaning: self
                .state(word)
                .map_or(UNLISTED_MEANING, |state| state.meaning),
            word,
        }
    }

    /// The state named `word`.
    fn state(&self, word: &str) -> Option<&State> {
        self.states.iter().find(|state| state.word == word)
    }
}

/// A quantity with the marks its source states beside it: a sensor's
/// reading, its own high and critical marks, and whether it raised its
/// alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marked {
    /// The reading.
    pub value: Exact,
    /// The mark at which it is too high, where the source states one.
    pub high: Option<Exact>,
    /// The mark at which it is critical, where the source states one.
    pub critical: Option<Exact>,
    /// Whether the source raised its own alarm.
    pub alarm: bool,
}

/// A check judged by the marks its source states.
#[derive(Debug, PartialEq, Eq)]
pub struct Marks {
    /// Why there is no threshold of atomos's.
    pub because: &'static str,
    /// Why a reading whose source states no mark and raised no alarm is
    /// absent: no item is raised of it, and it is never said fine.
    pub unmarked: &'static str,
    /// The unit of the reading and its marks.
    pub measure: Measure,
    /// The least a mark may be: a source's mark below it is none.
    pub least: Exact,
    /// What to do at a warning: the reading at or above its high mark.
    pub warning: &'static str,
    /// What to do at a fault: the reading at or above its critical mark,
    /// or the source's alarm raised.
    pub fault: &'static str,
    /// Readings with the verdict each must be given.
    pub vectors: &'static [(Marked, Verdict)],
}

impl Marks {
    /// `marked` judged: a fault at or past its critical mark or with its
    /// alarm, a warning at or past its high mark, fine below a mark it
    /// states; unknown where it states no mark and raised no alarm, which
    /// nothing says is fine.
    #[must_use]
    pub fn judge(&self, marked: &Marked) -> Verdict {
        let reached =
            |mark: Option<Exact>| self.mark(mark).is_some_and(|mark| marked.value >= mark);
        if marked.alarm || reached(marked.critical) {
            Verdict::Fault
        } else if reached(marked.high) {
            Verdict::Warning
        } else if self.is_marked(marked) {
            Verdict::Fine
        } else {
            Verdict::Unknown
        }
    }

    /// Whether `marked` states a mark of at least [`Marks::least`], or
    /// raised its alarm: whether there is anything to judge it by.
    #[must_use]
    pub fn is_marked(&self, marked: &Marked) -> bool {
        marked.alarm || self.mark(marked.high).is_some() || self.mark(marked.critical).is_some()
    }

    /// `mark`, where it is one: at least [`Marks::least`].
    fn mark(&self, mark: Option<Exact>) -> Option<Exact> {
        mark.filter(|mark| *mark >= self.least)
    }

    /// What to do at `verdict`: the warning's and the fault's.
    #[must_use]
    pub fn remedy(&self, verdict: Verdict) -> Option<Action> {
        match verdict {
            Verdict::Warning => Some(Action::said(self.warning)),
            Verdict::Fault => Some(Action::said(self.fault)),
            Verdict::Fine | Verdict::Notice | Verdict::Unknown => None,
        }
    }
}
