// SPDX-License-Identifier: Apache-2.0

//! The one vocabulary of outcomes a person reads (docs/cli/standard.md,
//! "Outcomes"): how one thing a command checked came out ([`Outcome`]),
//! how a run of such checks concluded ([`Concluded`]), and how a step of a
//! route ended ([`Ended`], [`StepOutcome`]) -- each a word with one
//! meaning, its mark and its definition written here and nowhere else.
//! The word a person reads is each one's [`Display`](fmt::Display); a
//! format's spelling is a `word()`, as the glossary has it.
//!
//! The formats a run is written in keep their own words: the test record's
//! schema (`held`, `not_asked`, ...), CTRF's (`passed`, `skipped`, ...),
//! the test daemons' answer lines, the hardware harness's records and the
//! timeline's events. Each is mapped onto this vocabulary by one total
//! `match` where it is read, so that an outcome a format adds cannot reach
//! a person unnamed: the match does not compile until it says which word
//! the person reads.
//!
//! A machine's status judges in verdicts of its own -- fine, notice,
//! warning, unknown, fault (decision 0302) -- which are another scale, of a
//! machine's live state rather than of a check asked: no word of this
//! vocabulary is a verdict's word, so that `failed` beside `fault` never
//! means the same thing twice.

use core::fmt;

/// What "failed" means wherever it is said: of a check, of a run of checks
/// and of a step alike -- one sense, so the definition is one text. A run
/// fails exactly where it holds an outcome that [`Outcome::fails`], each
/// named here.
const FAILED: &str = "It did not come out as it must: a check's claim does not hold; a run holds \
                      an outcome that fails it -- failed, held while broken, not mended or not \
                      judged; or a step could not do its work, and the command stops there and \
                      says why.";

/// How one thing a command checked came out ([`crate::Output::outcome`]):
/// a claim of `atomos test`, a hardware claim, a fold's check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// It was asked, and it holds.
    Held,
    /// It was asked, and it does not hold.
    Failed,
    /// It held while its breaker broke it, which proves nothing (Q-230).
    HeldWhileBroken,
    /// It failed while broken and did not hold again once mended.
    NotMended,
    /// It was to be asked, and what came before it left the machine unfit
    /// to judge it: no pass.
    NotJudged,
    /// It was to be asked and nobody asked it, and why: a gap of the run,
    /// never a pass.
    NotAsked,
    /// It was measured, and the measurement cannot be trusted: it says
    /// nothing of the machine, and is made again.
    Invalid,
    /// It was measured, and its samples decide its bound neither way at
    /// the confidence it is held to: it is made again.
    Undecided,
    /// It is about what atomos does not build yet.
    NotBuilt,
    /// Nothing breaks it yet, so it is not shown able to fail.
    NotBreakable,
    /// What it needs is not there now -- a machine on mains power for a
    /// battery's drain -- so it was not asked: neither held nor failed.
    NotApplicable,
    /// It was measured and kept for the trend, with no bound to hold it to
    /// yet.
    Recorded,
}

impl Outcome {
    /// Every outcome, in the order a summary counts them.
    pub const ALL: [Self; 12] = [
        Self::Held,
        Self::Failed,
        Self::HeldWhileBroken,
        Self::NotMended,
        Self::NotJudged,
        Self::NotAsked,
        Self::Invalid,
        Self::Undecided,
        Self::NotBuilt,
        Self::NotBreakable,
        Self::NotApplicable,
        Self::Recorded,
    ];

    /// The word a person reads it as, in a sentence, `not asked`: its
    /// [`Display`](fmt::Display).
    const fn text(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Failed => "failed",
            Self::HeldWhileBroken => "held while broken",
            Self::NotMended => "not mended",
            Self::NotJudged => "not judged",
            Self::NotAsked => "not asked",
            Self::Invalid => "invalid",
            Self::Undecided => "undecided",
            Self::NotBuilt => "not built",
            Self::NotBreakable => "not breakable",
            Self::NotApplicable => "not applicable",
            Self::Recorded => "recorded",
        }
    }

    /// The word as a summary's row or section begins with it: `Not asked`.
    #[must_use]
    pub fn heading(self) -> String {
        capitalised(self.text())
    }

    /// What it means, in one sentence: the definition the command-line
    /// standard's table of outcomes is written from.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Held => "It was asked, and what it claims holds.",
            Self::Failed => FAILED,
            Self::HeldWhileBroken => {
                "It held while its breaker broke it, which proves nothing: the claim is not \
                 shown able to fail."
            }
            Self::NotMended => {
                "Its breaker broke it, as it should, and it did not hold again once the breaker \
                 mended what it broke."
            }
            Self::NotJudged => {
                "It was to be asked, and what came before it left the machine unfit to judge it: \
                 no pass, and the run fails."
            }
            Self::NotAsked => {
                "It was to be asked and nobody asked it, and why: a gap of the run, never a pass."
            }
            Self::Invalid => {
                "It was measured, and the measurement cannot be trusted -- events lost, a clock's \
                 error too large: it says nothing of the machine and is made again."
            }
            Self::Undecided => {
                "It was measured, and its samples decide its bound neither way at the confidence \
                 it is held to: it is made again, and the runs are judged together."
            }
            Self::NotBuilt => "It is about what atomos does not build yet, and why.",
            Self::NotBreakable => "Nothing breaks it yet, and why: it is not shown able to fail.",
            Self::NotApplicable => {
                "What it needs is not there now -- a machine on mains power for a battery's \
                 drain -- so it was not asked: neither held nor failed."
            }
            Self::Recorded => {
                "It was measured and kept for the trend, with no bound to hold it to yet."
            }
        }
    }

    /// Its mark, before what it is: a check mark for what held, a cross
    /// for what did not, `?` for what has no verdict yet and is asked or
    /// made again, `-` for what there was nothing to judge of.
    #[must_use]
    pub const fn mark(self) -> &'static str {
        match self {
            Self::Held => crate::look::CHECK,
            Self::Failed | Self::HeldWhileBroken | Self::NotMended | Self::NotJudged => {
                crate::look::CROSS
            }
            Self::NotAsked | Self::Invalid | Self::Undecided => "?",
            Self::NotBuilt | Self::NotBreakable | Self::NotApplicable | Self::Recorded => "-",
        }
    }

    /// Whether it counts against what was asked: the run that holds it
    /// concludes [`Concluded::Failed`].
    #[must_use]
    pub const fn fails(self) -> bool {
        matches!(
            self,
            Self::Failed | Self::HeldWhileBroken | Self::NotMended | Self::NotJudged
        )
    }
}

/// How a run of checks concluded, as its summary's title says it: `Test
/// passed`, `Breaking FAILED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Concluded {
    /// Nothing it asked failed.
    Passed,
    /// Something it asked failed ([`Outcome::fails`]).
    Failed,
}

impl Concluded {
    /// Both, passed first.
    pub const ALL: [Self; 2] = [Self::Passed, Self::Failed];

    /// The run's conclusion from whether anything it asked failed.
    #[must_use]
    pub const fn of(failed: bool) -> Self {
        if failed { Self::Failed } else { Self::Passed }
    }

    /// What it means, in one sentence.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Passed => {
                "The run holds no outcome that fails it: each check held, or came out as a gap \
                 its summary lists -- not asked, invalid, undecided, not built, not breakable, \
                 not applicable or recorded."
            }
            Self::Failed => FAILED,
        }
    }

    /// A summary's title: what ran, then how it concluded -- `Test passed`.
    #[must_use]
    pub fn title(self, what: &str) -> String {
        format!("{what} {self}")
    }
}

/// How a step ended, besides failing: what [`crate::Route::end`] is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It did its work.
    Done,
    /// Its result was kept from an earlier run.
    Cached,
    /// It asked another and got nothing it could use, and the command goes
    /// on without it: [`crate::Route::ask`].
    Unanswered,
}

/// How a step of a route ended, failing included: the one vocabulary its
/// line on the route, the command's timeline and the build record say it
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StepOutcome {
    /// It did its work: its line has the check mark and its time.
    Done,
    /// Its result was kept from an earlier run: its line has the check mark
    /// and `cached`.
    Cached,
    /// It asked and got no answer it could use, and the command goes on
    /// without it: its line says `no answer after` its time.
    Unanswered,
    /// It could not do its work: its line says `failed after` its time, and
    /// the route stops there.
    Failed,
}

impl StepOutcome {
    /// Every ending, in the order of a step's line.
    pub const ALL: [Self; 4] = [Self::Done, Self::Cached, Self::Unanswered, Self::Failed];

    /// What it means, in one sentence.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Done => "The step did its work; its line says the time it took.",
            Self::Cached => {
                "The step's result was kept from an earlier run, and nothing was redone."
            }
            Self::Unanswered => {
                "The step asked another -- a resolver, a server, a feed -- and got nothing it \
                 could use; the command goes on without it, and its answer says what it lacks."
            }
            Self::Failed => FAILED,
        }
    }

    /// Its spelling in the command's timeline and the build record, the
    /// formats' own: `ran`, `cached`, `unanswered`, `failed`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Done => "ran",
            Self::Cached => "cached",
            Self::Unanswered => "unanswered",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.text())
    }
}

/// The word a summary's title says it with: `FAILED` in capitals, so that
/// it is read first, with colour or without.
impl fmt::Display for Concluded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Passed => "passed",
            Self::Failed => "FAILED",
        })
    }
}

/// The word a person reads at the end of the step's line.
impl fmt::Display for StepOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Done => "done",
            Self::Cached => "cached",
            Self::Unanswered => "no answer",
            Self::Failed => "failed",
        })
    }
}

impl From<Ended> for StepOutcome {
    fn from(ended: Ended) -> Self {
        match ended {
            Ended::Done => Self::Done,
            Ended::Cached => Self::Cached,
            Ended::Unanswered => Self::Unanswered,
        }
    }
}

/// `word` with its first letter in capitals.
fn capitalised(word: &str) -> String {
    let mut letters = word.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_catalogue::status::Verdict;

    use super::{Concluded, Ended, Outcome, StepOutcome};

    /// Every word a person reads of an outcome, a conclusion or a step's
    /// ending, with its definition.
    fn spoken() -> Vec<(String, &'static str)> {
        let mut words: Vec<_> = Outcome::ALL
            .iter()
            .map(|outcome| (outcome.to_string(), outcome.meaning()))
            .collect();
        words.extend(
            Concluded::ALL
                .iter()
                .map(|concluded| (concluded.to_string(), concluded.meaning())),
        );
        words.extend(
            StepOutcome::ALL
                .iter()
                .map(|ending| (ending.to_string(), ending.meaning())),
        );
        words
    }

    /// Verifies: CLI-046. Technique: exhaustive (every variant of every
    /// vocabulary of outcomes a person reads). Oracle: invariant (a word
    /// said twice is said with one definition, and none is a status
    /// verdict's word).
    ///
    /// One word, one sense across every vocabulary of
    /// outcomes a person reads -- a word said twice is said with one
    /// definition, and none is a status verdict's word (decision 0302's
    /// fine, notice, warning, unknown, fault), so that "failed" and
    /// "fault", or an outcome and "unknown", never name one thing twice.
    #[test]
    fn every_word_a_person_reads_names_one_sense_and_no_verdict() {
        let mut senses: BTreeMap<String, &str> = BTreeMap::new();
        for (word, meaning) in spoken() {
            assert!(
                !word.is_empty() && meaning.ends_with('.'),
                "{word}: {meaning}"
            );
            let word = word.to_lowercase();
            let said = senses.entry(word.clone()).or_insert(meaning);
            assert_eq!(*said, meaning, "{word} said with two senses");
        }
        for verdict in Verdict::ALL {
            assert!(
                !senses.contains_key(verdict.word()),
                "{} is a status verdict's word",
                verdict.word()
            );
        }
        // "failed" is the one word said of a check, a run and a step.
        assert_eq!(
            Outcome::Failed.meaning(),
            StepOutcome::Failed.meaning(),
            "one sense"
        );
        assert_eq!(Concluded::Failed.meaning(), Outcome::Failed.meaning());
    }

    /// Verifies: CLI-045. Technique: decision-table (a row per outcome).
    /// Oracle: specification (the table of outcomes docs/cli/standard.md
    /// states).
    ///
    /// Each outcome is its word, its heading, its mark and
    /// whether it fails the run -- the table docs/cli/standard.md states.
    #[test]
    fn each_outcome_is_its_word_heading_mark_and_weight() {
        let table = [
            (Outcome::Held, "held", "Held", "\u{2713}", false),
            (Outcome::Failed, "failed", "Failed", "\u{2717}", true),
            (
                Outcome::HeldWhileBroken,
                "held while broken",
                "Held while broken",
                "\u{2717}",
                true,
            ),
            (
                Outcome::NotMended,
                "not mended",
                "Not mended",
                "\u{2717}",
                true,
            ),
            (
                Outcome::NotJudged,
                "not judged",
                "Not judged",
                "\u{2717}",
                true,
            ),
            (Outcome::NotAsked, "not asked", "Not asked", "?", false),
            (Outcome::Invalid, "invalid", "Invalid", "?", false),
            (Outcome::Undecided, "undecided", "Undecided", "?", false),
            (Outcome::NotBuilt, "not built", "Not built", "-", false),
            (
                Outcome::NotBreakable,
                "not breakable",
                "Not breakable",
                "-",
                false,
            ),
            (
                Outcome::NotApplicable,
                "not applicable",
                "Not applicable",
                "-",
                false,
            ),
            (Outcome::Recorded, "recorded", "Recorded", "-", false),
        ];
        assert_eq!(
            table.map(|(outcome, ..)| outcome),
            Outcome::ALL,
            "a row for each"
        );
        for (outcome, word, heading, mark, fails) in table {
            assert_eq!(
                (
                    outcome.to_string(),
                    outcome.heading(),
                    outcome.mark(),
                    outcome.fails()
                ),
                (word.to_owned(), heading.to_owned(), mark, fails),
                "{outcome:?}"
            );
        }
    }

    /// What a run's conclusion means is written from
    /// `Outcome::fails`, which decides it: FAILED names every outcome that
    /// fails a run, passed every other but held, each a gap it lists --
    /// never "each check held" where a claim was not asked (the review of
    /// outcomewords, finding 2). Technique: exhaustive over the outcomes.
    /// Oracle: `Outcome::fails`.
    #[test]
    fn a_run_s_conclusions_mean_what_fails_decides() {
        for outcome in Outcome::ALL {
            let word = outcome.to_string();
            let (named, other) = if outcome.fails() {
                (Concluded::Failed.meaning(), Concluded::Passed.meaning())
            } else {
                (Concluded::Passed.meaning(), Concluded::Failed.meaning())
            };
            if outcome != Outcome::Held {
                assert!(named.contains(&word), "{word}: {named}");
            }
            // "held" is a part of "held while broken", which FAILED names.
            assert!(
                outcome == Outcome::Held || !other.contains(&word),
                "{word} named in {other}"
            );
        }
    }

    /// A run concludes failed exactly where something it
    /// asked fails, and its title says so in its words. Technique:
    /// boundary. Oracle: the standard's table.
    #[test]
    fn a_run_concludes_failed_where_an_outcome_fails() {
        assert_eq!(Concluded::of(false).title("Test"), "Test passed");
        assert_eq!(Concluded::of(true).title("Breaking"), "Breaking FAILED");
        assert_eq!(
            Concluded::ALL.map(|concluded| concluded.to_string()),
            ["passed", "FAILED"]
        );
    }

    /// Each step's ending has its person's word and the
    /// timeline's, and every ending told to `Route::end` is one of them.
    /// Technique: decision table. Oracle: the standard's table; the
    /// timeline's words as the build record has written them since
    /// M15.49 (`ran`, `cached`).
    #[test]
    fn each_ending_is_its_word_and_its_recorded_word() {
        assert_eq!(
            StepOutcome::ALL.map(|ending| (ending.to_string(), ending.word())),
            [
                ("done".to_owned(), "ran"),
                ("cached".to_owned(), "cached"),
                ("no answer".to_owned(), "unanswered"),
                ("failed".to_owned(), "failed"),
            ]
        );
        assert_eq!(
            [Ended::Done, Ended::Cached, Ended::Unanswered].map(StepOutcome::from),
            [
                StepOutcome::Done,
                StepOutcome::Cached,
                StepOutcome::Unanswered
            ]
        );
    }
}
