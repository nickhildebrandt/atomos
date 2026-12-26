// SPDX-License-Identifier: Apache-2.0

//! The summary a test daemon ends a round of its answers with
//! (`docs/boot/testd.md`, "What it says"), and the round held to it: what
//! the summary counts, by each verdict, against the answers received.
//!
//! ```text
//! TESTD round 1
//! TESTD ok system:hostname/live [hostname:4]
//! TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]<TAB>nothing matched
//! TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt
//! TESTD probed round 1
//! TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]
//! TESTD probed summary 1 answered, 0 failed
//! ```
//!
//! (each `<TAB>` a tab)
//!
//! A round of the daemon inside the machine begins with `TESTD round <n>`,
//! the prober's with `TESTD probed round <n>`, each numbered from one on
//! every start; each claim of a round is answered once, on the line said as
//! its answer is final, and a line of the claims file the daemon could not
//! read is a failure of its own, `TESTD failed <line 7>` and why. Its
//! summary counts what was said: the daemon's the answers `ok` -- "answered"
//! -- `failed`, `elsewhere` and `unbuilt`; the prober's every answer that
//! did not fail as "answered", and those that did. An answer said outside a
//! round -- one claim asked on the daemon's line, `ask <id>` -- is in none.
//!
//! A round whose answers do not add up to its summary lost answers on the
//! way, or said some it did not count: either way its record is not the
//! daemon's, and each count that differs is a [`Difference`] that says both
//! numbers. A round begun again before its summary -- the daemon ended or
//! the machine started again in the middle of it -- has no summary to hold
//! it to, and lines the daemon could not send were lost wherever they were
//! said: both are differences as well. The daemon writes its summary by
//! [`Summary::written`] and every reader reads it by [`Summary::read`] and
//! holds what was said to it by [`differences`] (§5d rule 28).

use std::fmt;

use crate::answer::{Answer, Speaker, Verdict};

/// What a line the daemon could not send says, beginning with
/// [`crate::answer::PREFIX`]: `TESTD unsent <n>`, the number of lines it had to leave out
/// there, where its port's other end read nothing for so long that what it
/// still had to write outgrew its bound (`docs/boot/testd.md`, "Its
/// answers on a port of their own").
pub const UNSENT: &str = "TESTD unsent ";

/// What a summary counts: each a word of its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Counted {
    /// `answered`: of the daemon inside the machine, the answers `ok`; of
    /// the prober, every answer that did not fail.
    Answered,
    /// `failed`: the answers `failed`, and of the daemon inside the
    /// machine each line of the claims file it could not read.
    Failed,
    /// `elsewhere`: the answers `elsewhere`, which the prober does not
    /// count apart.
    Elsewhere,
    /// `unbuilt`: the answers `unbuilt`, which the prober does not count
    /// apart.
    Unbuilt,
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
        }
    }

    /// What a summary of `speaker`'s counts, in the order it says them.
    #[must_use]
    pub const fn of(speaker: Speaker) -> &'static [Self] {
        match speaker {
            Speaker::Machine => &[Self::Answered, Self::Failed, Self::Elsewhere, Self::Unbuilt],
            Speaker::Prober => &[Self::Answered, Self::Failed],
        }
    }

    /// What an answer of `speaker`'s with `verdict` is counted as.
    #[must_use]
    pub const fn verdict(speaker: Speaker, verdict: Verdict) -> Self {
        match (speaker, verdict) {
            (_, Verdict::Failed) => Self::Failed,
            (Speaker::Machine, Verdict::Elsewhere) => Self::Elsewhere,
            (Speaker::Machine, Verdict::Unbuilt) => Self::Unbuilt,
            (Speaker::Machine, Verdict::Ok)
            | (Speaker::Prober, Verdict::Ok | Verdict::Elsewhere | Verdict::Unbuilt) => {
                Self::Answered
            }
        }
    }
}

/// A round's summary: who said it, and each count in the order its line
/// says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Who said it.
    speaker: Speaker,
    /// Its counts, each of [`Counted::of`] its speaker in that order.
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

    /// The summary of `speaker`'s of `answers` and of `unreadable` lines of
    /// the claims file: each answer counted as [`Counted::verdict`] says,
    /// and each such line a failure.
    #[must_use]
    pub fn of(
        speaker: Speaker,
        answers: impl IntoIterator<Item = Verdict>,
        unreadable: usize,
    ) -> Self {
        let counted: Vec<Counted> = answers
            .into_iter()
            .map(|verdict| Counted::verdict(speaker, verdict))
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

    /// The line that says it, without its newline: `TESTD summary 41
    /// answered, 1 failed, 45 elsewhere, 1 unbuilt`, `TESTD probed summary
    /// 2 answered, 1 failed`.
    #[must_use]
    pub fn written(&self) -> String {
        let counts: Vec<String> = self
            .counts
            .iter()
            .map(|(counted, count)| format!("{count} {}", counted.word()))
            .collect();
        format!("{}summary {}", self.speaker.prefix(), counts.join(", "))
    }

    /// The summary `line` says, where it says one whole: from its
    /// beginning, a carriage return at its end let be. None for any other
    /// line, a summary cut short among them.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let line = line.trim_end_matches('\r');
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
pub struct Round {
    /// Its answers, in the order they were said.
    pub answers: Vec<Answer>,
    /// The lines of the claims file the daemon said it could not read.
    pub unreadable: usize,
    /// The lines it said it could not send while the round was said
    /// ([`UNSENT`]).
    pub unsent: usize,
    /// Its summary.
    pub summary: Summary,
}

impl Round {
    /// The summary its answers add up to.
    #[must_use]
    pub fn received(&self) -> Summary {
        Summary::of(
            self.summary.speaker(),
            self.answers.iter().map(|answer| answer.verdict),
            self.unreadable,
        )
    }

    /// Each count its summary says that its answers received do not add up
    /// to, with both numbers; and the lines the daemon could not send, where
    /// it said so. None where it holds whole.
    #[must_use]
    pub fn differences(&self) -> Vec<Difference> {
        let received = self.received();
        let mut differences: Vec<Difference> = Counted::of(self.summary.speaker())
            .iter()
            .filter_map(|counted| {
                let summed = self.summary.count(*counted)?;
                let got = received.count(*counted)?;
                (summed != got).then(|| Difference::Count {
                    summary: self.summary.written(),
                    counted: *counted,
                    summed,
                    received: got,
                })
            })
            .collect();
        if self.unsent > 0 {
            differences.push(Difference::Unsent {
                summary: self.summary.written(),
                unsent: self.unsent,
            });
        }
        differences
    }
}

/// How a round's answers fail its summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// A count of its summary's that its answers do not add up to.
    Count {
        /// The summary, as its line says it.
        summary: String,
        /// What it counts.
        counted: Counted,
        /// How many it says.
        summed: usize,
        /// How many such answers were received.
        received: usize,
    },
    /// Lines the daemon said it could not send while it said the round.
    Unsent {
        /// The summary, as its line says it.
        summary: String,
        /// How many.
        unsent: usize,
    },
    /// A round begun again before its summary ended the round before it.
    Unended {
        /// Whose round.
        speaker: Speaker,
        /// The answers received of the round no summary ended.
        answers: usize,
    },
    /// Lines the daemon said it could not send outside every round.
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
            } => write!(
                formatter,
                "`{summary}` counts {summed} {word}, and {received} such answers were received",
                word = counted.word()
            ),
            Self::Unsent { summary, unsent } => write!(
                formatter,
                "the round of `{summary}` left {unsent} line(s) unsent: its port's other end \
                 read nothing until they outgrew the daemon's bound"
            ),
            Self::Unended { speaker, answers } => write!(
                formatter,
                "`{prefix}round` began again {answers} answer(s) into a round no `{prefix}summary` \
                 ended: what the round counted is unknown",
                prefix = speaker.prefix()
            ),
            Self::Unrounded { unsent } => write!(
                formatter,
                "{unsent} line(s) were left unsent outside every round: its port's other end \
                 read nothing until they outgrew the daemon's bound"
            ),
        }
    }
}

/// Every round in `said`, the answers a test daemon said a line each, that
/// its summary ended, in the order they ended: of each speaker, the answers
/// from the line that begins its round to its summary. A summary with no
/// such line before it ends a round of no answers -- which its counts, where
/// any is not nought, then fail.
#[must_use]
pub fn rounds(said: &str) -> Vec<Round> {
    read(said).0
}

/// Each way what a test daemon said a line each, `said`, fails the rounds
/// it ended: each count of a round's summary its answers do not add up to,
/// the lines it could not send, and each round begun again before its
/// summary. Nothing where every round holds whole; a round still open at the
/// end of `said` is no difference yet.
#[must_use]
pub fn differences(said: &str) -> Vec<Difference> {
    let (ended, mut differences) = read(said);
    let mut held: Vec<Difference> = ended.iter().flat_map(Round::differences).collect();
    held.append(&mut differences);
    held
}

/// The rounds `said` ended ([`rounds`]), and the differences no round
/// ended holds: rounds begun again before their summaries, and lines left
/// unsent outside every round.
fn read(said: &str) -> (Vec<Round>, Vec<Difference>) {
    let mut open: [Option<Round>; 2] = [None, None];
    let mut outside = Vec::new();
    let index = |speaker: Speaker| match speaker {
        Speaker::Machine => 0,
        Speaker::Prober => 1,
    };
    let begun = |speaker: Speaker| Round {
        answers: Vec::new(),
        unreadable: 0,
        unsent: 0,
        summary: Summary::of(speaker, [], 0),
    };
    let mut ended = Vec::new();
    for line in said.lines().map(|line| line.trim_end_matches('\r')) {
        if let Some(speaker) = begins(line) {
            if let Some(cut) = open[index(speaker)].replace(begun(speaker)) {
                outside.push(Difference::Unended {
                    speaker,
                    answers: cut.answers.len(),
                });
            }
        } else if let Some(summary) = Summary::read(line) {
            let speaker = summary.speaker();
            let round = open[index(speaker)]
                .take()
                .unwrap_or_else(|| begun(speaker));
            ended.push(Round { summary, ..round });
        } else if let Some(answer) = Answer::read(line) {
            if let Some(round) = &mut open[index(answer.speaker)] {
                round.answers.push(answer);
            }
        } else if line.starts_with("TESTD failed <line ") {
            if let Some(round) = &mut open[index(Speaker::Machine)] {
                round.unreadable += 1;
            }
        } else if let Some(count) = line.strip_prefix(UNSENT) {
            let unsent: usize = count.parse().unwrap_or(1);
            if open.iter().all(Option::is_none) {
                outside.push(Difference::Unrounded { unsent });
            }
            for round in open.iter_mut().flatten() {
                round.unsent += unsent;
            }
        }
    }
    (ended, outside)
}

/// The speaker whose round `line` begins: `TESTD round <n>`, `TESTD probed
/// round <n>`.
fn begins(line: &str) -> Option<Speaker> {
    [Speaker::Prober, Speaker::Machine]
        .into_iter()
        .find(|speaker| {
            line.strip_prefix(speaker.prefix())
                .and_then(|rest| rest.strip_prefix("round "))
                .is_some_and(|number| {
                    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                })
        })
}

/// The line that begins round `number` of `speaker`'s.
#[must_use]
pub fn begun(speaker: Speaker, number: u32) -> String {
    format!("{}round {number}", speaker.prefix())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Counted, Difference, Round, Summary, begun, differences, rounds};
    use crate::answer::{Answer, Speaker, Verdict};

    /// The summary lines of the specification, `docs/boot/testd.md`, each
    /// as it is written there.
    fn specified() -> Vec<&'static str> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| Summary::read(line).is_some())
            .collect()
    }

    /// Verifies: REQ-TEST-844. Technique: syntax. Oracle: specification.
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

    /// Verifies: REQ-TEST-844. Technique: syntax, partition. Oracle:
    /// specification.
    #[test]
    fn a_summary_cut_short_garbled_or_of_other_counts_is_none() {
        assert_eq!(
            Summary::read("TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt\r")
                .and_then(|summary| summary.count(Counted::Elsewhere)),
            Some(2),
            "ended as a terminal ends it"
        );
        for line in [
            "TESTD summary 72",
            "TESTD summary 4 answered, 1 failed, 2 elsewhere",
            "TESTD summary 4 answered, 1 failed, 2 elsewhere, 0 unbuilt, 1 more",
            "TESTD summary 4 failed, 1 answered, 2 elsewhere, 0 unbuilt",
            "TESTD summary four answered, 1 failed, 2 elsewhere, 0 unbuilt",
            "TESTD summary +4 answered, 1 failed, 2 elsewhere, 0 unbuilt",
            "TESTD summary  4 answered, 1 failed, 2 elsewhere, 0 unbuilt",
            "TESTD probed summary 2 answered, 1 failed, 0 elsewhere, 0 unbuilt",
            "TESTD probed summary 2 answered",
            "[  1.0] atomos-testd[4]: TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt",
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

    /// An answer of `speaker`'s with `verdict` to the claim `id`.
    fn answered(speaker: Speaker, verdict: Verdict, id: &str) -> String {
        Answer::new(speaker, verdict, id, "a:1").written()
    }

    /// Verifies: REQ-TEST-844. Technique: scenario. Oracle: specification.
    #[test]
    fn each_speaker_s_rounds_are_its_answers_from_its_round_s_line_to_its_summary() {
        let machine = |verdict, id| answered(Speaker::Machine, verdict, id);
        let prober = |verdict, id| answered(Speaker::Prober, verdict, id);
        let said = [
            // A line of the claims file it could not read, said outside a
            // round: in none.
            "TESTD failed <line 2>\tno tab".to_owned(),
            begun(Speaker::Machine, 1),
            machine(Verdict::Ok, "a:ok"),
            "TESTD failed <line 7>\tno tab".to_owned(),
            machine(Verdict::Elsewhere, "a:there"),
            "TESTD summary 1 answered, 1 failed, 1 elsewhere, 0 unbuilt".to_owned(),
            // One claim asked on the line, in no round.
            machine(Verdict::Failed, "a:asked"),
            "TESTD probing: on every wire, waiting for the machine".to_owned(),
            begun(Speaker::Prober, 1),
            prober(Verdict::Ok, "p:ok"),
            // The machine's second round, said while the prober's runs.
            begun(Speaker::Machine, 2),
            prober(Verdict::Failed, "p:failed"),
            machine(Verdict::Unbuilt, "a:later"),
            "TESTD probed summary 1 answered, 1 failed".to_owned(),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 1 unbuilt\r".to_owned(),
        ]
        .join("\n");
        let ended = rounds(&said);
        let ids = |round: &Round| -> Vec<String> {
            round
                .answers
                .iter()
                .map(|answer| answer.id.clone())
                .collect()
        };
        assert_eq!(ended.len(), 3);
        assert_eq!(ids(&ended[0]), ["a:ok", "a:there"]);
        assert_eq!(ended[0].unreadable, 1);
        assert_eq!(ids(&ended[1]), ["p:ok", "p:failed"]);
        assert_eq!(ended[1].summary.speaker(), Speaker::Prober);
        assert_eq!(ids(&ended[2]), ["a:later"]);
        for round in &ended {
            assert_eq!(round.differences(), Vec::new(), "{round:?}");
            assert_eq!(round.received(), round.summary);
        }
    }

    /// Verifies: REQ-TEST-844. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn a_failed_answer_lost_on_the_way_is_a_difference_naming_both_numbers() {
        // The console's way of losing one (flakemends, 2026-12-25): a
        // summary of 224 answered over 216 lines heard.
        let summary = "TESTD summary 2 answered, 2 failed, 0 elsewhere, 0 unbuilt";
        let said = [
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            answered(Speaker::Machine, Verdict::Ok, "a:two"),
            answered(Speaker::Machine, Verdict::Failed, "a:three"),
            summary.to_owned(),
        ]
        .join("\n");
        let differences: Vec<String> = rounds(&said)
            .iter()
            .flat_map(Round::differences)
            .map(|difference| difference.to_string())
            .collect();
        assert_eq!(
            differences,
            [format!(
                "`{summary}` counts 2 failed, and 1 such answers were received"
            )]
        );
        // A summary with no round's line before it: a round of none.
        let alone = rounds(summary);
        assert_eq!(alone.len(), 1);
        assert_eq!(alone[0].differences().len(), 2);
    }

    /// Verifies: REQ-TEST-843. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn lines_the_daemon_could_not_send_fail_every_round_said_meanwhile() {
        let said = [
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            "TESTD unsent 3".to_owned(),
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
            begun(Speaker::Machine, 2),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
        ]
        .join("\n");
        let ended = rounds(&said);
        assert_eq!(
            ended[0].differences(),
            [Difference::Unsent {
                summary: "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
                unsent: 3
            }]
        );
        assert!(
            ended[0].differences()[0]
                .to_string()
                .contains("left 3 line(s) unsent"),
            "{}",
            ended[0].differences()[0]
        );
        assert_eq!(ended[1].differences(), Vec::new(), "said after it");
        assert_eq!(
            differences(&format!("TESTD unsent 2\n{said}")),
            [
                Difference::Unsent {
                    summary: "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt"
                        .to_owned(),
                    unsent: 3
                },
                Difference::Unrounded { unsent: 2 },
            ],
            "the lines left out before every round as much"
        );
        assert_eq!(
            Difference::Unrounded { unsent: 2 }.to_string(),
            "2 line(s) were left unsent outside every round: its port's other end read \
             nothing until they outgrew the daemon's bound"
        );
    }

    /// Verifies: REQ-TEST-844. Technique: fault-injection, state-transition.
    /// Oracle: specification.
    #[test]
    fn a_round_begun_again_before_its_summary_is_a_difference() {
        // The daemon ended, or the machine started again, in the middle of
        // its first round: the round's failed answer is all that came of it.
        let said = [
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            answered(Speaker::Machine, Verdict::Failed, "a:two"),
            begun(Speaker::Machine, 1),
            answered(Speaker::Machine, Verdict::Ok, "a:one"),
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
            // The prober's round still open at the end: no difference yet.
            begun(Speaker::Prober, 1),
        ]
        .join("\n");
        assert_eq!(rounds(&said).len(), 1);
        let found = differences(&said);
        assert_eq!(
            found,
            [Difference::Unended {
                speaker: Speaker::Machine,
                answers: 2
            }]
        );
        assert_eq!(
            found[0].to_string(),
            "`TESTD round` began again 2 answer(s) into a round no `TESTD summary` ended: what \
             the round counted is unknown"
        );
        let whole = [
            begun(Speaker::Machine, 1),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
            begun(Speaker::Machine, 1),
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
        ]
        .join("\n");
        assert_eq!(
            differences(&whole),
            Vec::new(),
            "a round begun again after its summary"
        );
    }

    /// A verdict, drawn.
    fn verdict() -> impl Strategy<Value = Verdict> {
        prop::sample::select(Verdict::ALL.to_vec())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-844. Technique: property. Oracle: inverse
        /// (written, then read).
        #[test]
        fn a_summary_written_reads_back_as_itself(
            prober in any::<bool>(),
            counts in prop::collection::vec(0usize..100_000, 4),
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

        /// Verifies: REQ-TEST-844. Technique: property, fault-injection.
        /// Oracle: specification (each answer counted by its verdict).
        #[test]
        fn a_round_adds_up_to_the_summary_of_its_answers_and_one_lost_breaks_one_count(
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
            let said = |lines: &[String]| {
                let mut said = vec![begun(speaker, 1)];
                said.extend(lines.iter().cloned());
                said.push(summary.clone());
                said.join("\n")
            };
            let whole = rounds(&said(&lines));
            prop_assert_eq!(whole.len(), 1);
            prop_assert_eq!(whole[0].differences(), Vec::new());
            let gone = lost.index(lines.len());
            let mut short = lines.clone();
            short.remove(gone);
            let differences = rounds(&said(&short))[0].differences();
            let counted = Counted::verdict(speaker, verdicts[gone]);
            match differences.as_slice() {
                [Difference::Count { counted: which, summed, received, .. }] => {
                    prop_assert_eq!(*which, counted);
                    prop_assert_eq!(*summed, *received + 1);
                }
                other => prop_assert!(false, "{other:?}"),
            }
        }
    }
}
