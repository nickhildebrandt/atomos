// SPDX-License-Identifier: MIT OR Apache-2.0

//! The runtime part of the one catalogue (roadmap M7.18, [decision
//! 0302](../../../../docs/decisions/0302-what-a-machine-says-of-itself.md),
//! research grafana-dashboards §3.1): every check a running machine judges
//! itself by, as an [`Entry`] of the same type and the same
//! identifiers as the build's findings, with its runtime part, a
//! [`Check`]: the item of `atomos status` it judges, what it reads, its
//! [`Rule`], what it means, what to do at each problem verdict and the
//! test vectors every evaluator of it is held to.
//!
//! - [`Threshold`] is a row of the one table of thresholds ([`rows`]):
//!   where a quantity in its base unit turns from fine to notice, warning
//!   or fault, with why those numbers and what to do past each, and who
//!   reads it. The same row judges `atomos status`'s item on the device
//!   and is to colour the Resource Monitor's figure and `resmon`'s; the
//!   fleet's rules are to be generated from it (M7.57), never written
//!   again. A row no check judges by names the crate that reads it itself
//!   ([`Reader`]), and a row nothing reads is not kept: a figure only a
//!   colour is to say, such as how busy the processor is, which status
//!   deliberately leaves out (study statusview §1.5: status judges
//!   pressure, not load), takes its row in with the block that reads it.
//! - [`entries`] holds the runtime entries, and [`evaluate`] their
//!   evaluators: one function a check, which takes what its inputs are,
//!   derives the reading and judges it -- the one place each entry is
//!   raised. Each takes its reading as `Option`, `None` for a source that
//!   could not be read, so that a caller says unknown through it and never
//!   a reading it does not have. The node agent and `atomos status` are to
//!   call them (decision 0302; their rows); the power service and the
//!   session call the battery's today, the health watch the temperature's.
//! - [`results`] holds systemd's words for how a service's run ended, each
//!   with its meaning, as the states of a check hold theirs.
//! - [`health`] holds the words the health watch tells systemd its verdict
//!   in, which the claims of a test image read back.
//!
//! Every check here is judged on the device (A16): the Management
//! Plane's rules judge only what needs history or many machines, and
//! never a device's check again (grafana-dashboards §3.2).
//!
//! A verdict is judged from a reading only; a source that could not be
//! read is [`Observed::Unreadable`], judged [`Verdict::Unknown`] by
//! every check, and what to do then is the check's own
//! [`Check::unreadable`]. No rule can call a reading fine that it does not
//! know: a reading of a kind its rule does not judge, or a state its rule
//! does not name, is unknown too.

pub mod entries;
pub mod evaluate;
mod exact;
pub mod health;
pub mod results;
pub mod rows;
mod threshold;

use crate::Entry;
use crate::status::Verdict;

pub use exact::{Bytes, Exact, Measure};
pub use threshold::{
    Bound, Marked, Marks, Meant, Reader, State, States, Threshold, UNLISTED_MEANING, Worse,
};

/// The runtime part of an entry: what a running machine judges, and how.
#[derive(Debug, PartialEq, Eq)]
pub struct Check {
    /// The item of `atomos status` it judges, as the status model's table
    /// writes its row (decision 0302): its category's word first, then its
    /// path -- `time`, `storage.state`, `health.pressure` -- and, for a row
    /// of one item for each subject, the subject's place last:
    /// `storage.pool.<pool>`. A check of a row without one judges the
    /// row's one item, whatever subject it reads: every sensor's
    /// temperature is `hardware`, the one line of the hardware.
    pub item: &'static str,
    /// The function of [`evaluate`] that raises it.
    pub evaluator: &'static str,
    /// What it reads: the series or the record each input is, in the
    /// one table of names (M7.57) where it has a name there.
    pub inputs: &'static [&'static str],
    /// How a reading is judged.
    pub rule: Rule,
    /// What a finding of it means, in a few sentences, in English: the
    /// text every surface says, translated where a surface is.
    pub explanation: &'static str,
    /// What to do where its source could not be read: what judges the
    /// [`Verdict::Unknown`] it then gives.
    pub unreadable: Action,
}

/// How a check judges a reading: by a threshold, or -- where it has none
/// -- by its source's own states or marks, each saying why.
#[derive(Debug, PartialEq, Eq)]
pub enum Rule {
    /// A quantity, judged by a row of the one table of thresholds.
    Bounds(&'static Threshold),
    /// A state its source names, judged by a list of them: no threshold,
    /// because the source says how it is in words.
    States(&'static States),
    /// A quantity, judged by marks its source states itself: no threshold
    /// of atomos's, because the hardware knows its own.
    Marks(&'static Marks),
}

/// What a check judges: a reading of its source, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed<'a> {
    /// An exact number, a quantity's value in its base unit.
    Exact(Exact),
    /// A state, in its source's word.
    State(&'a str),
    /// A quantity with the marks its source states.
    Marked(Marked),
    /// Nothing: the source could not be read, or what it said is no
    /// reading.
    Unreadable,
}

/// A reading and the verdict every evaluator must give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vector {
    /// What is read.
    pub observed: Observed<'static>,
    /// What it is judged.
    pub verdict: Verdict,
}

impl Rule {
    /// `observed` judged: unknown for what could not be read and for a
    /// reading of another kind than the rule judges.
    #[must_use]
    pub fn judge(&self, observed: &Observed<'_>) -> Verdict {
        match (self, observed) {
            (Self::Bounds(threshold), Observed::Exact(quantity)) => threshold.judge(*quantity),
            (Self::States(states), Observed::State(word)) => states.judge(word),
            (Self::Marks(marks), Observed::Marked(marked)) => marks.judge(marked),
            _ => Verdict::Unknown,
        }
    }

    /// Its test vectors: each reading and the verdict it must be given.
    #[must_use]
    pub fn vectors(&self) -> Vec<Vector> {
        match self {
            Self::Bounds(threshold) => threshold
                .vectors
                .iter()
                .map(|(quantity, verdict)| Vector {
                    observed: Observed::Exact(*quantity),
                    verdict: *verdict,
                })
                .collect(),
            Self::States(states) => states
                .vectors
                .iter()
                .map(|(word, verdict)| Vector {
                    observed: Observed::State(word),
                    verdict: *verdict,
                })
                .collect(),
            Self::Marks(marks) => marks
                .vectors
                .iter()
                .map(|(marked, verdict)| Vector {
                    observed: Observed::Marked(*marked),
                    verdict: *verdict,
                })
                .collect(),
        }
    }

    /// What to do about `observed`: the text of the bound it reaches, or of
    /// the state it names -- each state its own, as two states of one
    /// verdict need not be mended alike -- and the states' own text for a
    /// word they do not name; none where it is fine, and none for what the
    /// rule cannot read, which its check says ([`Check::remedy`]).
    #[must_use]
    pub fn remedy(&self, observed: &Observed<'_>) -> Option<Action> {
        let verdict = self.judge(observed);
        match (self, observed) {
            (Self::Bounds(threshold), _) => threshold.bound(verdict).map(|bound| bound.remedy),
            (Self::States(states), Observed::State(word)) => states.remedy(word),
            // A reading that states no mark was read: why it is absent, not
            // the unread text.
            (Self::Marks(marks), Observed::Marked(marked)) if !marks.is_marked(marked) => {
                Some(Action::said(marks.unmarked))
            }
            (Self::Marks(marks), _) => marks.remedy(verdict),
            (Self::States(_), _) => None,
        }
    }

    /// Every text of what to do it holds, worst last: each with the verdict
    /// it is said at, and the state it is said of where the rule judges
    /// states.
    #[must_use]
    pub fn remedies(&self) -> Vec<Remedy> {
        let mut remedies: Vec<Remedy> = match self {
            Self::Bounds(threshold) => threshold
                .bounds()
                .into_iter()
                .map(|(verdict, bound)| Remedy {
                    verdict,
                    state: None,
                    action: bound.remedy,
                })
                .collect(),
            Self::States(states) => states
                .states
                .iter()
                .filter_map(|state| {
                    Some(Remedy {
                        verdict: state.verdict,
                        state: Some(state.word),
                        action: state.remedy?,
                    })
                })
                .collect(),
            Self::Marks(marks) => vec![
                Remedy {
                    verdict: Verdict::Warning,
                    state: None,
                    action: Action::said(marks.warning),
                },
                Remedy {
                    verdict: Verdict::Fault,
                    state: None,
                    action: Action::said(marks.fault),
                },
            ],
        };
        remedies.sort_by_key(|remedy| remedy.verdict);
        remedies
    }

    /// Every verdict it can give a reading, best first: fine, and each
    /// its bounds or its states name.
    #[must_use]
    pub fn verdicts(&self) -> Vec<Verdict> {
        let mut verdicts = vec![Verdict::Fine];
        match self {
            Self::Bounds(threshold) => verdicts.extend(
                [Verdict::Notice, Verdict::Warning, Verdict::Fault]
                    .into_iter()
                    .filter(|verdict| threshold.bound(*verdict).is_some()),
            ),
            Self::States(states) => {
                verdicts.extend(states.states.iter().map(|state| state.verdict));
            }
            Self::Marks(_) => verdicts.extend([Verdict::Warning, Verdict::Fault]),
        }
        verdicts.sort_unstable();
        verdicts.dedup();
        verdicts
    }
}

impl Check {
    /// `observed` judged: [`Verdict::Unknown`] for what could not be read.
    #[must_use]
    pub fn judge(&self, observed: &Observed<'_>) -> Verdict {
        self.rule.judge(observed)
    }

    /// What to do about `observed`: the rule's text for the bound it
    /// reaches or the state it names -- a word the states do not name
    /// among them -- and [`Check::unreadable`] for any other unknown; none
    /// where it is fine.
    #[must_use]
    pub fn remedy(&self, observed: &Observed<'_>) -> Option<Action> {
        match self.judge(observed) {
            Verdict::Unknown => self.rule.remedy(observed).or(Some(self.unreadable)),
            _ => self.rule.remedy(observed),
        }
    }
}

/// A text of what to do a rule holds: the verdict it is said at, and the
/// state it is said of where the rule judges states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remedy {
    /// The verdict it is said at.
    pub verdict: Verdict,
    /// The source's word for the state it is said of, where the rule
    /// judges states.
    pub state: Option<&'static str>,
    /// What to do.
    pub action: Action,
}

/// What to do, in English, and the command it names to run, where it
/// names one: the command apart from the text, so that every surface lays
/// it out as lines to copy -- under the text, never wrapped into it and
/// never broken in the middle (decision 0028, 2026-12-28). The text names
/// it as "this".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action {
    /// What to do.
    pub text: &'static str,
    /// The command it names, a line to copy, where it names one.
    pub run: Option<&'static str>,
}

impl Action {
    /// What to do, naming no command.
    #[must_use]
    pub const fn said(text: &'static str) -> Self {
        Self { text, run: None }
    }

    /// What to do, and the command `run` it names as "this".
    #[must_use]
    pub const fn run(text: &'static str, run: &'static str) -> Self {
        Self {
            text,
            run: Some(run),
        }
    }
}

/// One finding of a runtime entry, raised: the entry, its subject where it
/// has one, and the verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The entry it is.
    pub entry: &'static Entry,
    /// Which of its entry's subjects it is about: the pool's name, the
    /// certificate's -- as [`Entry::subject`] says.
    pub subject: Option<String>,
    /// How it is.
    pub verdict: Verdict,
    /// What to do about it, as its check says for what was read: none
    /// where it is fine.
    pub remedy: Option<Action>,
}

impl Judged {
    /// `observed` judged by `entry`'s check, about `subject`: unknown, and
    /// nothing to do said, where the entry has no check.
    fn of(entry: &'static Entry, subject: Option<&str>, observed: &Observed<'_>) -> Self {
        Self {
            entry,
            subject: subject.map(str::to_owned),
            verdict: entry
                .check()
                .map_or(Verdict::Unknown, |check| check.judge(observed)),
            remedy: entry.check().and_then(|check| check.remedy(observed)),
        }
    }

    /// The identifier of the item of `atomos status` it judges, in the
    /// status model's grammar: its check's row, and for a row of one item
    /// for each subject a dot and the subject's name as it was read --
    /// which a page escapes as every text from the machine; none where such
    /// a row was given no subject, or an empty one.
    #[must_use]
    pub fn item(&self) -> Option<String> {
        let item = self.entry.check()?.item;
        match item.split_once(".<") {
            Some((row, _)) => {
                let subject = self
                    .subject
                    .as_deref()
                    .filter(|subject| !subject.is_empty())?;
                Some(format!("{row}.{subject}"))
            }
            None => Some(item.to_owned()),
        }
    }
}

#[cfg(test)]
mod tests;
