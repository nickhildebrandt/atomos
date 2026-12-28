// SPDX-License-Identifier: Apache-2.0

//! The summary a test daemon ends a round of its answers with
//! (`docs/boot/testd.md`, "What it says"), and the round held to it: what
//! the summary counts, by each count it says, against the answers the
//! daemon's line carried.
//!
//! ```text
//! TESTD booted 0f1e2d3c4b5a69788796a5b4c3d2e1f0
//! TESTD round 1
//! TESTD ok system:hostname/live [hostname:4]
//! TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]<TAB>nothing matched
//! TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged
//! TESTD probed round 1
//! TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]
//! TESTD probed summary 1 answered, 0 failed
//! ```
//!
//! (each `<TAB>` a tab)
//!
//! A round of the daemon inside the machine begins with `TESTD round <n>`,
//! the prober's with `TESTD probed round <n>`, each numbered from one each
//! time the daemon starts ([`begun`]). Each claim of a round is answered
//! once, on the line said as its answer is final; a case of a person's
//! suite is said after its claim's line and counted in none
//! ([`crate::answer::suite_of`]); a line of the claims file the daemon could
//! not read is a failure of its own, `TESTD failed <line 7>` and why. The
//! summary counts what was said: the daemon's the answers `ok` --
//! "answered" -- `failed`, `elsewhere`, `unbuilt` and `unjudged`, and no
//! `skipped`; the prober's every answer that did not fail as "answered",
//! and those that did, an `unjudged` one among them, which is never a pass.
//! An answer said outside a round -- one claim asked on the daemon's
//! line, `ask <id>` -- is in none.
//!
//! A round whose answers do not add up to its summary lost answers on the
//! way, or said some it did not count: either way it is not the round the
//! daemon said, and each count that differs is a [`Difference`] saying both
//! numbers and how many are missing. Lines the daemon's own writer left out
//! of its line, where nobody read it for so long that what it still had to
//! write outgrew its bound, are said by a line of their own where they went
//! missing, `TESTD unsent <n>` ([`UNSENT`]): a difference of every round
//! open there, and of none where no round was: of a round no summary ended
//! too, one a new boot cut short or one still open where what was said
//! ends. A round begun again before its summary -- the daemon started again
//! within the boot in the middle of it -- has no summary to hold it to, and
//! is a difference too. A round a new boot cut short with no line left out
//! is no difference: nothing summed it up, and whoever waits for its
//! summary waits in vain, saying so. The daemon writes its summary by
//! [`Summary::written`], and every reader holds what it said to it by
//! [`differences`] (§5d rule 28).

use std::fmt;

use crate::answer::{Answer, BOOTED, Speaker, Verdict, suite_of};

/// What the line the daemon's writer says where it left lines out of its
/// line begins with: `TESTD unsent <n>`, how many in a row it left out
/// there (`docs/boot/testd.md`, "Said on its line").
pub const UNSENT: &str = "TESTD unsent ";

/// What the line of a claims file's line the daemon could not read begins
/// with: `TESTD failed <line <n>>` and why after a tab.
const UNREADABLE: &str = "TESTD failed <line ";

/// What a summary counts: each a word of its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Counted {
    /// `answered`: of the daemon inside the machine, the answers `ok`; of
    /// the prober, every answer that did not fail.
    Answered,
    /// `failed`: the answers `failed`, and of the daemon inside the
    /// machine each line of the claims file it could not read; of the
    /// prober, its answers `unjudged` too, never a pass.
    Failed,
    /// `elsewhere`: the daemon's answers `elsewhere`; the prober does not
    /// count them apart.
    Elsewhere,
    /// `unbuilt`: the daemon's answers `unbuilt`; the prober does not
    /// count them apart.
    Unbuilt,
    /// `unjudged`: the daemon's answers `unjudged` -- not passed, and not
    /// failed of themselves (decision 0152); the prober counts them with
    /// what failed.
    Unjudged,
}

impl Counted {
    /// The word its count is said with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Failed => "failed",
            Self::Elsewhere => "elsewhere",
            Self::Unbuilt => "unbuilt",
            Self::Unjudged => "unjudged",
        }
    }

    /// What a summary of `speaker`'s counts, in the order it says them.
    #[must_use]
    pub const fn of(speaker: Speaker) -> &'static [Self] {
        match speaker {
            Speaker::Machine => &[
                Self::Answered,
                Self::Failed,
                Self::Elsewhere,
                Self::Unbuilt,
                Self::Unjudged,
            ],
            Speaker::Prober => &[Self::Answered, Self::Failed],
            // The run says its answers in no round: nothing sums them up.
            Speaker::Run => &[],
        }
    }

    /// What an answer of `speaker`'s with `verdict` is counted as: none
    /// for the daemon's `skipped`, which its summary does not count, and
    /// none of the run's, which says no summary.
    #[must_use]
    pub const fn verdict(speaker: Speaker, verdict: Verdict) -> Option<Self> {
        match (speaker, verdict) {
            (Speaker::Run, _) | (Speaker::Machine, Verdict::Skipped) => None,
            (_, Verdict::Failed) | (Speaker::Prober, Verdict::Unjudged) => Some(Self::Failed),
            (Speaker::Machine, Verdict::Elsewhere) => Some(Self::Elsewhere),
            (Speaker::Machine, Verdict::Unbuilt) => Some(Self::Unbuilt),
            (Speaker::Machine, Verdict::Unjudged) => Some(Self::Unjudged),
            (Speaker::Machine, Verdict::Ok)
            | (
                Speaker::Prober,
                Verdict::Ok | Verdict::Elsewhere | Verdict::Unbuilt | Verdict::Skipped,
            ) => Some(Self::Answered),
        }
    }
}

/// A round's summary: who said it, and each count in the order its line
/// says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Who said it.
    speaker: Speaker,
    /// Its counts, each of [`Counted::of`] its speaker, in that order.
    counts: Vec<(Counted, usize)>,
}

impl Summary {
    /// The summary of `speaker`'s that says `counts`, each of
    /// [`Counted::of`] its speaker in that order: none where they are not
    /// those.
    #[must_use]
    pub fn new(speaker: Speaker, counts: &[(Counted, usize)]) -> Option<Self> {
        let said: Vec<Counted> = counts.iter().map(|(counted, _)| *counted).collect();
        (said == Counted::of(speaker)).then(|| Self {
            speaker,
            counts: counts.to_vec(),
        })
    }

    /// The summary of `speaker`'s of answers with `verdicts` and of
    /// `unreadable` lines of the claims file: each answer counted as
    /// [`Counted::verdict`] says, and each such line a failure.
    #[must_use]
    pub fn of(
        speaker: Speaker,
        verdicts: impl IntoIterator<Item = Verdict>,
        unreadable: usize,
    ) -> Self {
        let counted: Vec<Counted> = verdicts
            .into_iter()
            .filter_map(|verdict| Counted::verdict(speaker, verdict))
            .chain(std::iter::repeat_n(Counted::Failed, unreadable))
            .collect();
        let counts = Counted::of(speaker)
            .iter()
            .map(|word| (*word, counted.iter().filter(|one| *one == word).count()))
            .collect();
        Self { speaker, counts }
    }

    /// Who said it.
    #[must_use]
    pub const fn speaker(&self) -> Speaker {
        self.speaker
    }

    /// How many it counts as `counted`: none where its speaker's summary
    /// does not count such.
    #[must_use]
    pub fn count(&self, counted: Counted) -> Option<usize> {
        self.counts
            .iter()
            .find(|(each, _)| *each == counted)
            .map(|(_, count)| *count)
    }

    /// How many it counts in all, every kind it counts together.
    #[must_use]
    pub fn total(&self) -> usize {
        self.counts
            .iter()
            .fold(0, |total, (_, count)| total.saturating_add(*count))
    }

    /// The line that says it, without its line feed: `TESTD summary 41
    /// answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged`, `TESTD
    /// probed summary 2 answered, 1 failed`.
    #[must_use]
    pub fn written(&self) -> String {
        let counts: Vec<String> = self
            .counts
            .iter()
            .map(|(counted, count)| format!("{count} {}", counted.word()))
            .collect();
        format!("{}summary {}", self.speaker.prefix(), counts.join(", "))
    }

    /// The summary `line` says, where it says one whole, as
    /// [`Self::written`] writes it. None for any other line, a summary cut
    /// short or garbled among them.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (speaker, counts) =
            [Speaker::Prober, Speaker::Machine]
                .into_iter()
                .find_map(|speaker| {
                    let counts = line
                        .strip_prefix(speaker.prefix())?
                        .strip_prefix("summary ")?;
                    Some((speaker, counts))
                })?;
        let counts: Vec<(Counted, usize)> = counts
            .split(", ")
            .zip(Counted::of(speaker))
            .map(|(said, counted)| {
                let number = said.strip_suffix(counted.word())?.strip_suffix(' ')?;
                if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                Some((*counted, number.parse().ok()?))
            })
            .collect::<Option<_>>()?;
        let summary = Self::new(speaker, &counts)?;
        (summary.written() == line).then_some(summary)
    }
}

/// A round of a speaker's, ended by its summary.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Round {
    /// The verdicts of its answers, in the order they were said.
    verdicts: Vec<Verdict>,
    /// The lines of the claims file the daemon said it could not read.
    unreadable: usize,
    /// The lines its writer left out of its line while the round was said
    /// ([`UNSENT`]).
    unsent: usize,
}

impl Round {
    /// A round just begun.
    const fn begun() -> Self {
        Self {
            verdicts: Vec::new(),
            unreadable: 0,
            unsent: 0,
        }
    }

    /// Each count `summary` says that the round's answers do not add up
    /// to, with both numbers; and the lines left unsent while it was said.
    /// None where it holds whole.
    fn held_to(&self, summary: &Summary) -> Vec<Difference> {
        let speaker = summary.speaker();
        let received = Summary::of(speaker, self.verdicts.iter().copied(), self.unreadable);
        let mut differences: Vec<Difference> = Counted::of(speaker)
            .iter()
            .filter_map(|counted| {
                let summed = summary.count(*counted)?;
                let got = received.count(*counted)?;
                (summed != got).then(|| Difference::Count {
                    summary: summary.written(),
                    counted: *counted,
                    summed,
                    received: got,
                })
            })
            .collect();
        if self.unsent > 0 {
            differences.push(Difference::Unsent {
                summary: summary.written(),
                unsent: self.unsent,
            });
        }
        differences
    }

    /// The lines left out of `speaker`'s round, where no summary ended it:
    /// none where none were.
    fn unsummed(&self, speaker: Speaker) -> Option<Difference> {
        (self.unsent > 0).then_some(Difference::Unsummed {
            speaker,
            answers: self.verdicts.len(),
            unsent: self.unsent,
        })
    }
}

/// How what a test daemon said fails the rounds it summed up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// A count of a round's summary that its answers do not add up to.
    Count {
        /// The summary, as its line says it.
        summary: String,
        /// What it counts.
        counted: Counted,
        /// How many it says.
        summed: usize,
        /// How many such answers the line carried.
        received: usize,
    },
    /// Lines the daemon's writer left out of its line while it said the
    /// round.
    Unsent {
        /// The round's summary, as its line says it.
        summary: String,
        /// How many.
        unsent: usize,
    },
    /// A round of the daemon's begun again within its boot before its
    /// summary ended the one before it.
    Unended {
        /// Whose round.
        speaker: Speaker,
        /// The answers the line carried of the round no summary ended.
        answers: usize,
    },
    /// Lines the daemon's writer left out of its line while it said a
    /// round no summary ended: one begun again, one a new boot cut short,
    /// or one still open where what was said ends.
    Unsummed {
        /// Whose round.
        speaker: Speaker,
        /// The answers the line carried of it.
        answers: usize,
        /// How many lines were left out.
        unsent: usize,
    },
    /// Lines the daemon's writer left out of its line outside every round.
    Unrounded {
        /// How many.
        unsent: usize,
    },
}

impl fmt::Display for Difference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count {
                summary,
                counted,
                summed,
                received,
            } => {
                let word = counted.word();
                let apart = if received < summed {
                    format!("{} missing", summed - received)
                } else {
                    format!("{} more than it counted", received - summed)
                };
                write!(
                    formatter,
                    "`{summary}` counts {summed} {word}, and its line carried {received}: {apart}"
                )
            }
            Self::Unsent { summary, unsent } => write!(
                formatter,
                "the round of `{summary}` is {unsent} line(s) short: the daemon's writer left \
                 them out of its line, which nobody read until what it still had to write \
                 outgrew its bound"
            ),
            Self::Unended { speaker, answers } => write!(
                formatter,
                "`{prefix}round` began again {answers} answer(s) into a round no \
                 `{prefix}summary` ended: the daemon started again within its boot, and what \
                 the round counted is unknown",
                prefix = speaker.prefix()
            ),
            Self::Unsummed {
                speaker,
                answers,
                unsent,
            } => write!(
                formatter,
                "the round no `{prefix}summary` ended, {answers} answer(s) into it, is \
                 {unsent} line(s) short: the daemon's writer left them out of its line, which \
                 nobody read until what it still had to write outgrew its bound",
                prefix = speaker.prefix()
            ),
            Self::Unrounded { unsent } => write!(
                formatter,
                "{unsent} line(s) are missing outside every round: the daemon's writer left \
                 them out of its line, which nobody read until what it still had to write \
                 outgrew its bound"
            ),
        }
    }
}

/// Each way what a test daemon said a line each, `said` -- its lines each
/// ended by a line feed, as [`crate::record::Reading::said`] gives them --
/// fails the rounds it summed up: each count of a round's summary its
/// answers do not add up to, the lines its writer left out of its line --
/// in a round no summary ended too -- and each round begun again within its
/// boot before its summary. Nothing where every round holds whole; a round
/// still open at the end of `said`, or where a new boot began, is no
/// difference where no line of it was left out.
#[must_use]
pub fn differences(said: &str) -> Vec<Difference> {
    // Whose round is open, the machine's and the prober's; the run's,
    // which begins none, never is.
    let mut open: [Option<Round>; 3] = [None, None, None];
    let index = |speaker: Speaker| match speaker {
        Speaker::Machine => 0,
        Speaker::Prober => 1,
        Speaker::Run => 2,
    };
    let mut boot: Option<&str> = None;
    let mut found = Vec::new();
    for line in said.lines() {
        if let Some(id) = line.strip_prefix(BOOTED) {
            // A new boot cuts every round open short, a difference where
            // lines of it were left out; the daemon started again within
            // its boot does not ([`crate::answer::boots`]).
            if boot != Some(id) {
                for (speaker, round) in [Speaker::Machine, Speaker::Prober]
                    .into_iter()
                    .zip(&mut open)
                {
                    found.extend(round.take().and_then(|cut| cut.unsummed(speaker)));
                }
            }
            boot = Some(id);
        } else if let Some(speaker) = begins(line) {
            if let Some(cut) = open[index(speaker)].replace(Round::begun()) {
                found.push(Difference::Unended {
                    speaker,
                    answers: cut.verdicts.len(),
                });
                found.extend(cut.unsummed(speaker));
            }
        } else if let Some(summary) = Summary::read(line) {
            let round = open[index(summary.speaker())]
                .take()
                .unwrap_or_else(Round::begun);
            found.extend(round.held_to(&summary));
        } else if let Some(answer) = Answer::read(line) {
            if suite_of(&answer.id).is_none()
                && let Some(round) = &mut open[index(answer.speaker)]
            {
                round.verdicts.push(answer.verdict);
            }
        } else if unreadable(line) {
            if let Some(round) = &mut open[index(Speaker::Machine)] {
                round.unreadable += 1;
            }
        } else if let Some(unsent) = left_out(line) {
            if open.iter().all(Option::is_none) {
                found.push(Difference::Unrounded { unsent });
            }
            for round in open.iter_mut().flatten() {
                round.unsent = round.unsent.saturating_add(unsent);
            }
        }
    }
    for (speaker, round) in [Speaker::Machine, Speaker::Prober].into_iter().zip(open) {
        found.extend(round.and_then(|open| open.unsummed(speaker)));
    }
    found
}

/// The speaker whose round `line` begins: `TESTD round <n>`, `TESTD probed
/// round <n>`.
fn begins(line: &str) -> Option<Speaker> {
    [Speaker::Prober, Speaker::Machine]
        .into_iter()
        .find(|speaker| {
            line.strip_prefix(speaker.prefix())
                .and_then(|rest| rest.strip_prefix("round "))
                .is_some_and(digits)
        })
}

/// Whether `line` says a line of the claims file could not be read:
/// `TESTD failed <line <n>>`, and why after a tab.
fn unreadable(line: &str) -> bool {
    line.strip_prefix(UNREADABLE)
        .and_then(|rest| rest.split_once(">\t"))
        .is_some_and(|(number, _)| digits(number))
}

/// How many lines `line` says the daemon's writer left out: `TESTD unsent
/// <n>`.
fn left_out(line: &str) -> Option<usize> {
    line.strip_prefix(UNSENT)
        .filter(|count| digits(count))
        .and_then(|count| count.parse().ok())
}

/// Whether `text` is a whole number in decimal digits alone.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The line that begins round `number` of `speaker`'s: `TESTD round 2`,
/// `TESTD probed round 1`.
#[must_use]
pub fn begun(speaker: Speaker, number: u32) -> String {
    format!("{}round {number}", speaker.prefix())
}

/// The line that says the daemon's writer left `count` lines in a row out
/// of its line: `TESTD unsent 3`.
#[must_use]
pub fn unsent(count: usize) -> String {
    format!("{UNSENT}{count}")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Counted, Difference, Summary, begun, differences, unsent};
    use crate::answer::{Answer, Speaker, Verdict, case};

    /// The summary lines of the specification, `docs/boot/testd.md`, each
    /// as it is written there.
    fn specified() -> Vec<&'static str> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| Summary::read(line).is_some())
            .collect()
    }

    /// An answer of `speaker`'s with `verdict` to the claim `id`.
    fn answered(speaker: Speaker, verdict: Verdict, id: &str) -> String {
        Answer::new(speaker, verdict, id, "a:1").written()
    }

    /// `lines`, each ended by a line feed.
    fn said(lines: &[String]) -> String {
        lines.iter().fold(String::new(), |mut said, line| {
            said.push_str(line);
            said.push('\n');
            said
        })
    }

    /// Technique: partition (the run's answers of every verdict, inside the
    /// machine's round and outside every round). Oracle: specification --
    /// the run says its answers in no round and no summary counts them, so
    /// a round held to its summary is the same with them or without.
    #[test]
    fn the_run_s_answers_are_in_no_round_and_counted_by_no_summary() {
        assert_eq!(Counted::of(Speaker::Run), &[] as &[Counted]);
        for verdict in [
            Verdict::Ok,
            Verdict::Failed,
            Verdict::Elsewhere,
            Verdict::Unbuilt,
            Verdict::Unjudged,
            Verdict::Skipped,
        ] {
            assert_eq!(Counted::verdict(Speaker::Run, verdict), None);
        }
        let run = answered(Speaker::Run, Verdict::Failed, "image:handed");
        let lines = [
            run.clone(),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "system:hostname/live"),
            run,
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged".to_owned(),
        ];
        assert_eq!(differences(&said(&lines)), Vec::new());
    }

    /// Verifies: REQ-TEST-844. Technique: syntax. Oracle: specification (the document's own summaries).
    #[test]
    fn every_summary_the_specification_shows_reads_back_as_it_is_written() {
        let shown = specified();
        assert!(
            shown.iter().any(|line| line.starts_with("TESTD summary "))
                && shown
                    .iter()
                    .any(|line| line.starts_with("TESTD probed summary ")),
            "{shown:?}"
        );
        for line in shown {
            let summary = Summary::read(line).unwrap_or_else(|| panic!("{line:?} reads"));
            assert_eq!(summary.written(), line);
        }
    }

    /// Verifies: REQ-TEST-844. Technique: syntax, partition. Oracle: specification (the summary's grammar).
    #[test]
    fn a_summary_cut_short_garbled_or_of_other_counts_is_none() {
        assert_eq!(
            Summary::read("TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged")
                .and_then(|summary| summary.count(Counted::Elsewhere)),
            Some(2)
        );
        // In all, every kind together -- and no more than a number holds.
        let total = |line: &str| Summary::read(line).map(|summary| summary.total());
        assert_eq!(
            total("TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 1 unjudged"),
            Some(8)
        );
        assert_eq!(
            total(&format!(
                "TESTD probed summary {} answered, 1 failed",
                usize::MAX
            )),
            Some(usize::MAX)
        );
        for line in [
            "TESTD summary 72",
            "TESTD summary 4 answered, 1 failed, 2 elsewhere",
            "TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt",
            "TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged\r",
            "TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged, 1 more",
            "TESTD summary 4 failed, 1 answered, 2 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary four answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary +4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary 04 answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary  4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary 4answered, 1 failed, 2 elsewhere, 0 unbuilt, 0 unjudged",
            "TESTD summary 99999999999999999999999 answered, 1 failed, 2 elsewhere, 0 unbuilt, \
             0 unjudged",
            "TESTD probed summary 2 answered, 1 failed, 0 elsewhere, 0 unbuilt",
            "TESTD probed summary 2 answered, 1 failed, 0 unjudged",
            "TESTD probed summary 2 answered",
            "[  1.0] atomos-testd[4]: TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, \
             0 unjudged",
            "TESTD broken summary 61 failed as they should, 2 did not, 30 without a breaker",
            "TESTD ok system:hostname/live [hostname:4]",
        ] {
            assert_eq!(Summary::read(line), None, "{line:?}");
        }
        assert_eq!(
            Summary::new(Speaker::Prober, &[(Counted::Answered, 1)]),
            None,
            "the prober counts the failed too"
        );
        assert_eq!(
            Summary::read("TESTD probed summary 2 answered, 1 failed")
                .map(|summary| summary.count(Counted::Unbuilt)),
            Some(None),
            "the prober counts nothing unbuilt apart"
        );
    }

    /// Verifies: REQ-TEST-844. Technique: scenario. Oracle: specification (a round from its line to its summary, each speaker's apart).
    #[test]
    fn each_speaker_s_rounds_are_its_answers_from_its_round_s_line_to_its_summary() {
        let machine = |verdict, id| answered(Speaker::Machine, verdict, id);
        let prober = |verdict, id| answered(Speaker::Prober, verdict, id);
        let whole = said(&[
            "TESTD booted one".to_owned(),
            // A line of the claims file said outside a round: in none.
            "TESTD failed <line 2>\tno tab".to_owned(),
            begun(Speaker::Machine, 1),
            machine(Verdict::Ok, "a:ok"),
            "TESTD failed <line 7>\tno tab".to_owned(),
            // Not an unreadable line: no number.
            "TESTD failed <line x>\tno number".to_owned(),
            machine(Verdict::Elsewhere, "a:there"),
            machine(Verdict::Unjudged, "a:unmade"),
            machine(Verdict::Skipped, "tests:suite"),
            machine(Verdict::Ok, &case("tests:suite", "a case", 1)),
            machine(Verdict::Failed, &case("tests:suite", "another", 1)),
            "TESTD summary 1 answered, 1 failed, 1 elsewhere, 0 unbuilt, 1 unjudged".to_owned(),
            // One claim asked on the line, in no round.
            machine(Verdict::Failed, "a:asked"),
            "TESTD probing: on every wire, waiting for the machine".to_owned(),
            begun(Speaker::Prober, 1),
            prober(Verdict::Ok, "p:ok"),
            // The machine's second round, said while the prober's runs.
            begun(Speaker::Machine, 2),
            prober(Verdict::Failed, "p:failed"),
            prober(Verdict::Elsewhere, "p:there"),
            machine(Verdict::Unbuilt, "a:later"),
            "TESTD probed summary 2 answered, 1 failed".to_owned(),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 1 unbuilt, 0 unjudged".to_owned(),
        ]);
        assert_eq!(differences(&whole), Vec::new());
    }

    /// Verifies: REQ-TEST-844. Technique: fault-injection. Oracle: specification (both numbers, and how many are missing).
    #[test]
    fn an_answer_lost_on_the_way_is_a_difference_saying_how_many_are_missing() {
        // The console's way of losing one (flakemends, 2026-12-25): a
        // summary of 224 answered over 216 lines heard.
        let summary = "TESTD summary 2 answered, 2 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
        let short = said(&[
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            answered(Speaker::Machine, Verdict::Ok, "a:two"),
            answered(Speaker::Machine, Verdict::Failed, "a:three"),
            summary.to_owned(),
        ]);
        let found = differences(&short);
        assert_eq!(
            found,
            [Difference::Count {
                summary: summary.to_owned(),
                counted: Counted::Failed,
                summed: 2,
                received: 1
            }]
        );
        assert_eq!(
            found[0].to_string(),
            format!("`{summary}` counts 2 failed, and its line carried 1: 1 missing")
        );
        // One more than it counted: said, and not counted.
        let more = Difference::Count {
            summary: summary.to_owned(),
            counted: Counted::Answered,
            summed: 2,
            received: 5,
        };
        assert!(
            more.to_string()
                .ends_with("carried 5: 3 more than it counted"),
            "{more}"
        );
        // A summary with no round's line before it: a round of none.
        assert_eq!(differences(&format!("{summary}\n")).len(), 2);
    }

    /// Verifies: REQ-TEST-843. Technique: fault-injection, boundary. Oracle: specification (a round said meanwhile fails, and none other; no overflow).
    #[test]
    fn lines_the_daemon_s_writer_left_out_fail_every_round_said_meanwhile() {
        let first = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
        let lines = said(&[
            unsent(2),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            begun(Speaker::Prober, 1),
            unsent(3),
            "TESTD probed summary 0 answered, 0 failed".to_owned(),
            first.to_owned(),
            begun(Speaker::Machine, 2),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged".to_owned(),
            // No number: no such line.
            "TESTD unsent x".to_owned(),
        ]);
        assert_eq!(
            differences(&lines),
            [
                Difference::Unrounded { unsent: 2 },
                Difference::Unsent {
                    summary: "TESTD probed summary 0 answered, 0 failed".to_owned(),
                    unsent: 3
                },
                Difference::Unsent {
                    summary: first.to_owned(),
                    unsent: 3
                },
            ]
        );
        assert_eq!(
            Difference::Unrounded { unsent: 2 }.to_string(),
            "2 line(s) are missing outside every round: the daemon's writer left them out of \
             its line, which nobody read until what it still had to write outgrew its bound"
        );
        assert!(
            differences(&lines)[1]
                .to_string()
                .starts_with("the round of `TESTD probed summary 0 answered, 0 failed` is 3"),
        );
        // Counts past what a number holds, as only a forged line says them:
        // the round short by the most there is, and no overflow.
        let forged = said(&[
            begun(Speaker::Machine, 1),
            unsent(usize::MAX),
            unsent(1),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged".to_owned(),
        ]);
        assert_eq!(
            differences(&forged),
            [Difference::Unsent {
                summary: "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"
                    .to_owned(),
                unsent: usize::MAX
            }]
        );
    }

    /// Verifies: REQ-TEST-844. Technique: state-transition. Oracle: specification (begun again within its boot, or cut short by a new boot).
    #[test]
    fn a_round_begun_again_within_its_boot_is_a_difference_and_one_a_new_boot_cut_is_none() {
        let lines = said(&[
            "TESTD booted one".to_owned(),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            answered(Speaker::Machine, Verdict::Failed, "a:two"),
            // The daemon started again within its boot.
            "TESTD booted one".to_owned(),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            // A new boot: the round open is no difference.
            "TESTD booted two".to_owned(),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged".to_owned(),
            // The prober's round still open at the end: no difference yet.
            begun(Speaker::Prober, 1),
        ]);
        let found = differences(&lines);
        assert_eq!(
            found,
            [Difference::Unended {
                speaker: Speaker::Machine,
                answers: 2
            }]
        );
        assert_eq!(
            found[0].to_string(),
            "`TESTD round` began again 2 answer(s) into a round no `TESTD summary` ended: the \
             daemon started again within its boot, and what the round counted is unknown"
        );
    }

    /// Verifies: REQ-TEST-843, REQ-TEST-844. Technique: fault-injection, state-transition. Oracle: specification (lines left out fail a round however it ends).
    #[test]
    fn lines_left_out_of_a_round_no_summary_ended_are_a_difference_however_it_ends() {
        let lines = said(&[
            "TESTD booted one".to_owned(),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            unsent(40),
            // A new boot cuts the round its writer left lines out of.
            "TESTD booted two".to_owned(),
            begun(Speaker::Machine, 1),
            unsent(2),
            // Begun again within its boot, lines of it left out.
            "TESTD booted two".to_owned(),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged".to_owned(),
            // Still open where what was said ends.
            begun(Speaker::Prober, 1),
            answered(Speaker::Prober, Verdict::Ok, "b:one"),
            answered(Speaker::Prober, Verdict::Failed, "b:two"),
            unsent(5),
        ]);
        let found = differences(&lines);
        assert_eq!(
            found,
            [
                Difference::Unsummed {
                    speaker: Speaker::Machine,
                    answers: 1,
                    unsent: 40
                },
                Difference::Unended {
                    speaker: Speaker::Machine,
                    answers: 0
                },
                Difference::Unsummed {
                    speaker: Speaker::Machine,
                    answers: 0,
                    unsent: 2
                },
                Difference::Unsummed {
                    speaker: Speaker::Prober,
                    answers: 2,
                    unsent: 5
                },
            ]
        );
        assert_eq!(
            found[3].to_string(),
            "the round no `TESTD probed summary` ended, 2 answer(s) into it, is 5 line(s) \
             short: the daemon's writer left them out of its line, which nobody read until \
             what it still had to write outgrew its bound"
        );
    }

    /// A verdict, drawn.
    fn verdict() -> impl Strategy<Value = Verdict> {
        prop::sample::select(Verdict::ALL.to_vec())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-844. Technique: property. Oracle: inverse (written, then read).
        #[test]
        fn a_summary_written_reads_back_as_itself(
            prober in any::<bool>(),
            counts in prop::collection::vec(0usize..100_000, 5),
        ) {
            let speaker = if prober { Speaker::Prober } else { Speaker::Machine };
            let counted: Vec<(Counted, usize)> = Counted::of(speaker)
                .iter()
                .copied()
                .zip(counts)
                .collect();
            let summary = Summary::new(speaker, &counted).expect("its speaker's counts");
            prop_assert_eq!(Summary::read(&summary.written()), Some(summary));
        }

        /// Verifies: REQ-TEST-844. Technique: property, fault-injection. Oracle: specification (each answer counted by its verdict; one lost is one missing).
        #[test]
        fn a_round_adds_up_to_the_summary_of_its_answers_and_one_lost_is_one_missing(
            prober in any::<bool>(),
            verdicts in prop::collection::vec(verdict(), 1..40),
            lost in any::<prop::sample::Index>(),
        ) {
            let speaker = if prober { Speaker::Prober } else { Speaker::Machine };
            let lines: Vec<String> = verdicts
                .iter()
                .enumerate()
                .map(|(n, verdict)| answered(speaker, *verdict, &format!("a:{n}")))
                .collect();
            let summary = Summary::of(speaker, verdicts.iter().copied(), 0).written();
            let round = |lines: &[String]| {
                let mut round = vec![begun(speaker, 1)];
                round.extend(lines.iter().cloned());
                round.push(summary.clone());
                said(&round)
            };
            prop_assert_eq!(differences(&round(&lines)), Vec::new());
            let gone = lost.index(lines.len());
            let mut short = lines.clone();
            short.remove(gone);
            let found = differences(&round(&short));
            match (super::Counted::verdict(speaker, verdicts[gone]), found.as_slice()) {
                // The daemon's `skipped` is counted in none: its loss
                // changes no count.
                (None, []) => {}
                (Some(counted), [Difference::Count { counted: which, summed, received, .. }]) => {
                    prop_assert_eq!(*which, counted);
                    prop_assert_eq!(*summed, *received + 1);
                }
                (_, other) => prop_assert!(false, "{other:?}"),
            }
        }
    }
}
