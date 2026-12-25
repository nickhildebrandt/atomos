// SPDX-License-Identifier: Apache-2.0

//! A round of the test daemon's answers, held to its summary
//! (`docs/boot/testd.md`, "What it says"): the daemon inside a machine says a
//! line for each claim it answers and then a summary that counts them, and a
//! reader counts the lines it was given against that summary.
//!
//! ```text
//! TESTD round 2
//! TESTD ok system:hostname/live [hostname:4]
//! TESTD failed networks:up/private [networks.address:32]<TAB>nothing in the output matched "LOWER_UP"
//! TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt
//! ```
//!
//! A serial console is no channel that keeps every line: a terminal reset --
//! systemd's `TTYReset=` on a unit that uses the console, a getty starting --
//! flushes what the line had not sent yet (`tcflush(TCIOFLUSH)`), and the
//! lines in it are gone without a trace. A round whose lines are fewer than
//! its summary counts lost some ([`Tally::lost`]); the reader says so as
//! [`LOST`], never that a claim was not answered, and asks the daemon on its
//! line for the round again, which the daemon holds and says there whole
//! (`said`, "Asked on its line").
//!
//! The daemon writes the round's own lines by this one definition, and
//! every reader -- `atomos test` and the acceptance tests -- counts them by
//! it (§5d rule 28).

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};

use crate::answer::{Answer, PREFIX, Speaker, Verdict};

/// What a reader says where a round's lines are fewer than its summary
/// counts.
pub const LOST: &str = "lines were lost on the console";

/// What a reader asks the daemon on its line with for its last round again
/// ([`again`]).
pub const SAID: &str = "said";

/// The word after [`PREFIX`] that begins a round's summary.
const SUMMARY: &str = "summary ";

/// The word after [`PREFIX`] that begins the line numbering a round from
/// two.
const ROUND: &str = "round ";

/// What begins the line of a claims file's line the daemon could not read,
/// after [`PREFIX`]: `failed <line 7>`, a tab and why.
const UNREADABLE: &str = "failed <line ";

/// The most digits a summary's count has: a claims file of a billion claims
/// is none, and the four counts added stay far below `usize::MAX`.
const DIGITS: usize = 9;

/// What a round's summary says: how many of its claims came out each way --
/// `answered` those that held, `failed` those that did not and the lines of
/// the claims file the daemon could not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    /// The claims that held: `ok`.
    pub answered: usize,
    /// The claims that did not, and the claims file's lines that could not
    /// be read: `failed`.
    pub failed: usize,
    /// The claims asked elsewhere: `elsewhere`.
    pub elsewhere: usize,
    /// The claims about what is not built yet: `unbuilt`.
    pub unbuilt: usize,
}

impl Summary {
    /// The summary's line, as the daemon writes it.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{PREFIX}{SUMMARY}{self}")
    }

    /// The summary a line says, found anywhere on it from the last
    /// `TESTD summary ` -- a console that cut a line short goes on with the
    /// next on the same line -- and ended where a console ends a line: none
    /// where it says less than all four counts, as a summary still being
    /// written does, or anything after them, or a count of more than nine
    /// digits, more claims than a claims file holds.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let line = line.trim_end_matches('\r');
        let begins = format!("{PREFIX}{SUMMARY}");
        let rest = &line[line.rfind(&begins)? + begins.len()..];
        let mut counts = rest.split(", ");
        let mut count = |word: &str| -> Option<usize> {
            let (number, said) = counts.next()?.split_once(' ')?;
            if said != word
                || number.len() > DIGITS
                || !number.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            number.parse().ok()
        };
        let summary = Self {
            answered: count("answered")?,
            failed: count("failed")?,
            elsewhere: count("elsewhere")?,
            unbuilt: count("unbuilt")?,
        };
        counts.next().is_none().then_some(summary)
    }

    /// How many of its claims came out as `verdict`.
    #[must_use]
    pub const fn of(&self, verdict: Verdict) -> usize {
        match verdict {
            Verdict::Ok => self.answered,
            Verdict::Failed => self.failed,
            Verdict::Elsewhere => self.elsewhere,
            Verdict::Unbuilt => self.unbuilt,
        }
    }

    /// How many lines it counts.
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.answered + self.failed + self.elsewhere + self.unbuilt
    }
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} answered, {} failed, {} elsewhere, {} unbuilt",
            self.answered, self.failed, self.elsewhere, self.unbuilt
        )
    }
}

/// The line that numbers a round from two, as the daemon writes it:
/// `TESTD round 2`.
#[must_use]
pub fn numbered(round: usize) -> String {
    format!("{PREFIX}{ROUND}{round}")
}

/// The line of a claims file's line the daemon could not read, as it
/// writes it: `TESTD failed <line 7>`, a tab and why.
#[must_use]
pub fn unreadable(line: usize, why: &str) -> String {
    format!("{PREFIX}{UNREADABLE}{line}>\t{why}")
}

/// A round's lines held to its summary: what the summary counts, and what
/// of it the lines that reached the reader say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// The round's number: its numbering line's, or 1 where none numbers
    /// it -- a daemon's first round, which its console says unnumbered, or
    /// a later one whose numbering line the console lost, which no round
    /// said again then passes for.
    pub round: usize,
    /// What the round's summary counts.
    pub summary: Summary,
    /// What its lines say, each claim once.
    pub heard: Summary,
}

impl Tally {
    /// Whether its lines are what its summary counts, no more and no fewer.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.heard == self.summary
    }

    /// How many of the lines its summary counts did not reach the reader.
    #[must_use]
    pub fn lost(&self) -> usize {
        Verdict::ALL
            .into_iter()
            .map(|verdict| {
                self.summary
                    .of(verdict)
                    .saturating_sub(self.heard.of(verdict))
            })
            .sum()
    }
}

impl fmt::Display for Tally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "its round's summary counts {}, and {} of its {} lines reached it: {}",
            self.summary,
            self.summary.lines() - self.lost(),
            self.summary.lines(),
            self.heard
        )
    }
}

/// The last round in what a daemon `said` that ended in its summary, held
/// to it: the lines after the one before it that ended a round or numbered
/// one, to its summary. The machine's own lines only -- never the prober's,
/// `TESTD probed`, nor the breaking run's, `TESTD broken` -- each claim
/// counted once, as the journal may say a line again; a line of the claims
/// file the daemon could not read counted among the failed, as the summary
/// counts it. None where no round in it has ended.
#[must_use]
pub fn last(said: &str) -> Option<Tally> {
    ended(said).map(|(_, tally)| tally)
}

/// The last round in `said` that ended, as [`last`] holds it, and where in
/// `said` it is: from the line that numbers it -- or its first line, where
/// none does -- to the end of its summary's line.
fn ended(said: &str) -> Option<(std::ops::Range<usize>, Tally)> {
    let mut lines = Vec::new();
    let mut at = 0;
    for line in said.split_inclusive('\n') {
        lines.push((at..at + line.len(), line.trim_end_matches('\n')));
        at += line.len();
    }
    let (end, summary) = lines
        .iter()
        .enumerate()
        .rev()
        .find_map(|(at, (_, line))| Summary::read(line).map(|summary| (at, summary)))?;
    let ends = format!("{PREFIX}{SUMMARY}");
    let opening = lines[..end]
        .iter()
        .rposition(|(_, line)| line.contains(&ends) || number(line).is_some());
    let (first, round) = match opening.map(|at| (at, number(lines[at].1))) {
        Some((at, Some(round))) => (at, round),
        Some((at, None)) => (at + 1, 1),
        None => (0, 1),
    };
    let from = opening.map_or(0, |at| at + 1);
    let mut answered = BTreeSet::new();
    let mut unread = BTreeSet::new();
    for (_, line) in &lines[from..end] {
        match Answer::read(line) {
            Some(answer) if answer.speaker == Speaker::Machine => {
                answered.insert((answer.verdict, answer.id));
            }
            Some(_) => {}
            None => {
                if let Some(at) = line.find(&format!("{PREFIX}{UNREADABLE}")) {
                    unread.insert(line[at..].trim_end_matches('\r'));
                }
            }
        }
    }
    let count = |verdict: Verdict| answered.iter().filter(|(said, _)| *said == verdict).count();
    Some((
        lines[first].0.start..lines[end].0.end,
        Tally {
            round,
            summary,
            heard: Summary {
                answered: count(Verdict::Ok),
                failed: count(Verdict::Failed) + unread.len(),
                elsewhere: count(Verdict::Elsewhere),
                unbuilt: count(Verdict::Unbuilt),
            },
        },
    ))
}

/// The number a line that numbers a round gives it, read where the line
/// says it, after [`PREFIX`] and `round `: none where no number of at most
/// nine digits follows.
fn number(line: &str) -> Option<usize> {
    let begins = format!("{PREFIX}{ROUND}");
    let rest = &line[line.rfind(&begins)? + begins.len()..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > DIGITS {
        return None;
    }
    rest[..digits].parse().ok()
}

/// A round its daemon said again on its line, asked with [`SAID`]
/// ([`again`]): what it said, from the line that numbers it to its
/// summary's, and the round held to its summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replay {
    /// What it said of the round, its numbering line first.
    pub said: String,
    /// The round held to its summary, whole.
    pub tally: Tally,
}

/// Why a daemon did not say a round again whole on its line ([`again`]).
#[derive(Debug, thiserror::Error)]
pub enum Unsaid {
    /// The line ended first.
    #[error("its line ended before it said round {round} again")]
    Ended {
        /// The round asked for.
        round: usize,
        /// What it said on the line before it ended.
        heard: String,
    },
    /// The line could not be written or read -- its deadline passed among
    /// the reasons, `TimedOut`.
    #[error("its line failed before it said round {round} again")]
    Line {
        /// The round asked for.
        round: usize,
        /// What it said on the line before it failed.
        heard: String,
        /// The line's own error.
        #[source]
        source: std::io::Error,
    },
    /// It said the round again, but fewer lines of it than its summary
    /// counts, or more.
    #[error("it said round {round} again on its line, and {tally}")]
    Short {
        /// The round asked for.
        round: usize,
        /// What it said of the round.
        said: String,
        /// The round held to its summary.
        tally: Tally,
    },
}

impl Unsaid {
    /// What it said on the line, for whoever says why it failed.
    #[must_use]
    pub fn heard(&self) -> &str {
        match self {
            Self::Ended { heard, .. } | Self::Line { heard, .. } => heard,
            Self::Short { said, .. } => said,
        }
    }
}

/// Round `round` asked again of a daemon on its `line` (`said`,
/// `docs/boot/testd.md`, "Asked on its line") and read there until it
/// ended in its summary -- a round said before it, by a `said` asked
/// earlier and answered late, passed over by its number -- held to its
/// summary. The caller gives the line its deadline: a read past it fails.
///
/// # Errors
///
/// The line ended or failed before the round was said again
/// ([`Unsaid::Ended`], [`Unsaid::Line`]), or the round said there is not
/// whole ([`Unsaid::Short`]).
pub fn again(line: &mut (impl Read + Write), round: usize) -> Result<Replay, Unsaid> {
    if let Err(source) = line.write_all(format!("{SAID}\n").as_bytes()) {
        return Err(Unsaid::Line {
            round,
            heard: String::new(),
            source,
        });
    }
    let mut heard = Vec::new();
    // Where the lines of `heard` not yet looked at for a summary begin: each
    // line is looked at once, and the whole held to the round only once a
    // summary came -- the last line too, where the line ended.
    let mut looked = 0;
    let mut read = [0; 4096];
    loop {
        let count = match line.read(&mut read) {
            Ok(count) => count,
            Err(source) => {
                return Err(Unsaid::Line {
                    round,
                    heard: String::from_utf8_lossy(&heard).into_owned(),
                    source,
                });
            }
        };
        heard.extend_from_slice(&read[..count]);
        let to = if count == 0 {
            heard.len()
        } else {
            read[..count]
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(looked, |at| heard.len() - count + at + 1)
        };
        let summed = heard[looked..to]
            .split(|byte| *byte == b'\n')
            .any(|line| Summary::read(&String::from_utf8_lossy(line)).is_some());
        looked = to;
        if summed {
            let text = String::from_utf8_lossy(&heard);
            if let Some((at, tally)) = ended(&text).filter(|(_, tally)| tally.round == round) {
                let said = text[at].to_owned();
                return if tally.whole() {
                    Ok(Replay { said, tally })
                } else {
                    Err(Unsaid::Short { round, said, tally })
                };
            }
        }
        if count == 0 {
            return Err(Unsaid::Ended {
                round,
                heard: String::from_utf8_lossy(&heard).into_owned(),
            });
        }
    }
}

/// The number of the last round `said` numbers: its last line that numbers
/// one, or 1 where none does -- the round a console that lost its summary
/// was saying.
#[must_use]
pub fn numbered_last(said: &str) -> usize {
    said.lines().rev().find_map(number).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LOST, Summary, Tally, Unsaid, again, last, numbered, numbered_last, unreadable};

    /// The capture of 2026-12-25 (shellinimage, d2d7d0a0f4), the round's
    /// end as the serial line kept it: six answers in a row gone where a
    /// getty's start reset the line -- the text breaks off in a line's
    /// first word and goes on behind systemd's reset sequence.
    const CUT: &str = "[   11.523865] atomos-testd[670]: TESTD ok desktop:manual/desktop/files.html \
        [desktop:34:3]\t/usr/share/doc/atomos/html/desktop/files.html is there\ttook=1\r\n\
        [   11.526677] atomos-testd[6[   11.590323] atomos-testd[670]: TESTD ok desktop:no-kiosk \
        [desktop:34:3]\t\ttook=64\r\n\
        \x1b[!p\x1b]104\x07\x1b[?7h\x1b[6n\x1b[32766;32766H\x1b[6n[   11.600678] \
        atomos-testd[670]: TESTD ok desktop:screen/console [desktop:34:3]\t\ttook=10\r\n\
        [   11.600766] atomos-testd[670]: TESTD elsewhere ssh:reachable/lan \
        [ssh.reachable_from:17]\ta port is approached from a network\ttook=0\r\n\
        [   22.792802] atomos-testd[670]: TESTD summary 9 answered, 0 failed, 1 elsewhere, 0 \
        unbuilt\r\n";

    #[test]
    fn a_round_whose_lines_a_reset_console_threw_away_counts_them_lost() {
        // Technique: a captured failure, as the serial line kept it. Oracle:
        // the summary's own counts against the lines that reached the file.
        let tally = last(CUT).expect("a round that ended");
        assert_eq!(
            tally,
            Tally {
                round: 1,
                summary: Summary {
                    answered: 9,
                    elsewhere: 1,
                    ..Summary::default()
                },
                heard: Summary {
                    answered: 3,
                    elsewhere: 1,
                    ..Summary::default()
                },
            }
        );
        assert!(!tally.whole());
        assert_eq!(tally.lost(), 6);
        assert_eq!(
            format!("{LOST}: {tally}"),
            "lines were lost on the console: its round's summary counts 9 answered, 0 failed, 1 \
             elsewhere, 0 unbuilt, and 4 of its 10 lines reached it: 3 answered, 0 failed, 1 \
             elsewhere, 0 unbuilt"
        );
    }

    #[test]
    fn the_last_round_is_counted_from_the_line_that_numbers_it() {
        // Technique: example-based over the specification's round. Oracle:
        // the counts written by hand, the first round's lines and an answer
        // asked once between the rounds left out.
        let said = "TESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n\
            TESTD ok a:one [a:1]\n\
            TESTD round 2\n\
            TESTD ok a:one [a:1]\n\
            TESTD failed a:two [a:2]\tno\n\
            TESTD failed <line 7>\tnot a claim\n\
            TESTD unbuilt a:three [a:3]\tthe pool\n\
            TESTD probed ok a:four [a:4]\n\
            TESTD broken failed a:one [a:1]\n\
            TESTD summary 1 answered, 2 failed, 0 elsewhere, 1 unbuilt\n\
            TESTD ok a:one [a:1]\n";
        let tally = last(said).expect("a round that ended");
        assert!(tally.whole(), "{tally}");
        assert_eq!(tally.lost(), 0);
        assert_eq!(tally.round, 2);
        assert_eq!(
            tally.summary,
            Summary {
                answered: 1,
                failed: 2,
                elsewhere: 0,
                unbuilt: 1
            }
        );
    }

    #[test]
    fn a_line_the_journal_says_again_is_one_claim() {
        // Technique: example-based. Oracle: the one claim counted once.
        let said = "TESTD ok a:one [a:1]\n[ 1.0] atomos-testd[9]: TESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        assert!(last(said).is_some_and(|tally| tally.whole()));
    }

    #[test]
    fn a_round_its_reader_has_more_of_than_its_summary_counts_is_not_whole_and_lost_nothing() {
        // Technique: example-based: the line that numbers the round gone, an
        // answer asked once before it counted in. Oracle: the counts.
        let said = "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n\
            TESTD ok a:one [a:1]\n\
            TESTD ok a:two [a:2]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        let tally = last(said).expect("a round that ended");
        assert!(!tally.whole());
        assert_eq!(tally.lost(), 0);
    }

    #[test]
    fn what_ended_no_round_is_no_tally() {
        // Technique: example-based over the summaries a log holds while it
        // is written, and the other speakers'. Oracle: none of them is a
        // round's end.
        for said in [
            "",
            "TESTD ok a:one [a:1]\n",
            "TESTD ok a:one [a:1]\nTESTD summary 1 answered, 0 failed",
            "TESTD summary 72",
            "TESTD probed summary 1 answered, 0 failed\n",
            "TESTD broken summary 1 failed as they should, 0 did not\n",
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 3 more\n",
            "TESTD summary one answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
            "TESTD summary +1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
            "TESTD summary 1 held, 0 failed, 0 elsewhere, 0 unbuilt\n",
            "TESTD summary 1answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
            "TESTD summary 1234567890 answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
        ] {
            assert_eq!(last(said), None, "{said:?}");
        }
    }

    #[test]
    fn a_summary_behind_a_line_the_console_cut_short_is_read() {
        // Technique: example-based, the cut of the capture of 2026-12-25 with
        // the summary going on behind it. Oracle: the summary's counts, and
        // the cut line no answer.
        let said = "TESTD ok a:one [a:1]\n\
            [ 1.5] atomos-testd[9]: TESTD ok a:t[ 2.0] atomos-testd[9]: TESTD summary 2 answered, \
            0 failed, 0 elsewhere, 0 unbuilt\r\n";
        let tally = last(said).expect("a round that ended");
        assert_eq!(tally.summary.answered, 2);
        assert_eq!(tally.lost(), 1);
        assert_eq!(
            Summary::read("TESTD summary 999999999 answered, 0 failed, 0 elsewhere, 0 unbuilt")
                .map(|summary| summary.answered),
            Some(999_999_999)
        );
    }

    #[test]
    fn the_daemon_s_own_lines_are_written_as_the_specification_shows_them() {
        // Technique: specification-based. Oracle: the lines of
        // docs/boot/testd.md, character for character.
        let specified = include_str!("../../../docs/boot/testd.md");
        let summary = Summary {
            answered: 40,
            failed: 1,
            elsewhere: 45,
            unbuilt: 1,
        };
        for line in [summary.written(), numbered(2), unreadable(7, "why")] {
            let shown = line.replace("\twhy", "");
            assert!(specified.contains(&shown), "{shown}");
        }
        assert_eq!(
            Summary::read(&format!("[ 2.0] atomos-testd[9]: {}\r", summary.written())),
            Some(summary)
        );
    }

    /// A daemon's line as a test stands it in: what it was told, and what
    /// it says -- a part at a time, as a socket gives it -- then the line's
    /// end or `failure`.
    struct Line {
        told: Vec<u8>,
        says: std::collections::VecDeque<Vec<u8>>,
        failure: Option<std::io::ErrorKind>,
    }

    impl Line {
        fn saying(parts: &[&str], failure: Option<std::io::ErrorKind>) -> Self {
            Self {
                told: Vec::new(),
                says: parts.iter().map(|part| part.as_bytes().to_vec()).collect(),
                failure,
            }
        }
    }

    impl std::io::Read for Line {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match (self.says.pop_front(), self.failure) {
                (Some(part), _) => {
                    buffer[..part.len()].copy_from_slice(&part);
                    Ok(part.len())
                }
                (None, Some(kind)) => Err(kind.into()),
                (None, None) => Ok(0),
            }
        }
    }

    impl std::io::Write for Line {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.failure == Some(std::io::ErrorKind::BrokenPipe) {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.told.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Round 2 as its daemon says it again: its number first.
    const SECOND: &str = "TESTD round 2\nTESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\n\
        TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";

    #[test]
    fn a_round_asked_again_is_read_from_its_number_to_its_summary_and_held_to_it() {
        // Requirement: no answer of a machine under test is lost on its
        // console. Technique: interface test over a stand-in line saying the
        // round in parts cut mid-line. Oracle: the word told, and the round
        // as written by hand, whole by its summary.
        let mut line = Line::saying(&[&SECOND[..20], &SECOND[20..]], None);
        let replay = again(&mut line, 2).expect("said again");
        assert_eq!(line.told, b"said\n");
        assert_eq!(replay.said, SECOND);
        assert_eq!(replay.tally.round, 2);
        assert!(replay.tally.whole(), "{}", replay.tally);
    }

    #[test]
    fn a_round_said_again_before_the_one_asked_for_is_passed_over() {
        // Technique: fault injection, a `said` asked of round 1 that was
        // answered late, after round 2 was held: its round 1 on the line
        // first. Oracle: round 2's lines only, by its number, the stale
        // round never taken for it; and a round said with no line numbering
        // it taken as the first.
        let first = "TESTD round 1\nTESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        let mut line = Line::saying(&[first, SECOND], None);
        let replay = again(&mut line, 2).expect("said again");
        assert_eq!(replay.said, SECOND);
        let mut stale_only = Line::saying(&[first], None);
        let Err(Unsaid::Ended { round: 2, heard }) = again(&mut stale_only, 2) else {
            panic!("round 2 is never said");
        };
        assert_eq!(heard, first);
        let unnumbered = "TESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        let mut line = Line::saying(&[unnumbered], None);
        assert_eq!(again(&mut line, 1).expect("round 1").tally.round, 1);
    }

    #[test]
    fn a_round_said_again_short_is_no_replay() {
        // Technique: fault injection, round 2 said again without one of its
        // answers. Oracle: the error's words, and what it said kept in it.
        let short = SECOND.replace("TESTD ok a:two [a:2]\n", "");
        let mut line = Line::saying(&[&short], None);
        let unsaid = again(&mut line, 2).expect_err("short");
        assert_eq!(
            unsaid.to_string(),
            "it said round 2 again on its line, and its round's summary counts 2 answered, 0 \
             failed, 0 elsewhere, 0 unbuilt, and 1 of its 2 lines reached it: 1 answered, 0 \
             failed, 0 elsewhere, 0 unbuilt"
        );
        assert_eq!(unsaid.heard(), short);
    }

    #[test]
    fn a_line_that_ends_or_fails_before_the_round_is_said_again_says_so() {
        // Technique: fault injection, a line that ends, one past its deadline
        // and one that cannot be written. Oracle: the error's kind and
        // words, and what was heard before.
        let mut ended = Line::saying(&["TESTD round 2\n"], None);
        let unsaid = again(&mut ended, 2).expect_err("ended");
        assert_eq!(
            unsaid.to_string(),
            "its line ended before it said round 2 again"
        );
        assert_eq!(unsaid.heard(), "TESTD round 2\n");
        let mut late = Line::saying(&["TESTD round 2\n"], Some(std::io::ErrorKind::TimedOut));
        let Err(Unsaid::Line { heard, source, .. }) = again(&mut late, 2) else {
            panic!("its deadline passed");
        };
        assert_eq!(heard, "TESTD round 2\n");
        assert_eq!(source.kind(), std::io::ErrorKind::TimedOut);
        let mut gone = Line::saying(&[], Some(std::io::ErrorKind::BrokenPipe));
        let unsaid = again(&mut gone, 2).expect_err("gone");
        assert_eq!(
            unsaid.to_string(),
            "its line failed before it said round 2 again"
        );
        assert_eq!(unsaid.heard(), "");
        assert_eq!(gone.told, b"", "nothing was told");
    }

    #[test]
    fn a_round_s_number_is_its_numbering_line_s_or_one() {
        // Technique: example-based over the lines that open a round.
        // Oracle: the numbers written by hand; a line with no number, or one
        // of more than nine digits, numbers nothing.
        let summary = "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        for (opening, round) in [
            ("", 1),
            ("TESTD round 7\n", 7),
            ("[ 1.0] atomos-testd[9]: TESTD round 12\r\n", 12),
            ("TESTD round 3[ 1.1] cut\n", 3),
            ("TESTD round x\n", 1),
            ("TESTD round 1234567890\n", 1),
            (
                "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
                1,
            ),
        ] {
            let said = format!("{opening}{summary}");
            assert_eq!(
                last(&said).map(|tally| tally.round),
                Some(round),
                "{said:?}"
            );
        }
    }

    #[test]
    fn the_last_round_numbered_is_the_one_a_console_without_its_summary_was_saying() {
        // Technique: example-based. Oracle: the numbers written by hand.
        assert_eq!(numbered_last(""), 1);
        assert_eq!(
            numbered_last("TESTD ok a:one [a:1]\nTESTD summary 1 answ"),
            1
        );
        assert_eq!(
            numbered_last("TESTD round 2\nTESTD summary 0\n[ 1.0] x: TESTD round 3\r\nTESTD ok"),
            3
        );
    }

    #[test]
    fn a_round_whose_summary_ends_the_line_unended_is_read_and_one_cut_short_is_not() {
        // Technique: example-based, a line that ends right after the
        // summary's last count, and one that ends in the middle of it.
        // Oracle: the round taken, and the line's end said.
        let unended = SECOND.trim_end_matches('\n');
        let mut line = Line::saying(&[unended], None);
        assert_eq!(again(&mut line, 2).expect("said again").said, unended);
        let cut = &SECOND[..SECOND.len() - 9];
        let mut line = Line::saying(&[cut], None);
        let Err(Unsaid::Ended { heard, .. }) = again(&mut line, 2) else {
            panic!("its summary is cut short");
        };
        assert_eq!(heard, cut);
    }

    fn a_summary() -> impl Strategy<Value = Summary> {
        (0..40_usize, 0..40_usize, 0..40_usize, 0..40_usize).prop_map(
            |(answered, failed, elsewhere, unbuilt)| Summary {
                answered,
                failed,
                elsewhere,
                unbuilt,
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property-based, over rounds the daemon could say and
        /// lines a console could throw away. Oracle: the lines the property
        /// itself took away, each one claim's.
        #[test]
        fn every_line_taken_away_is_counted_lost_and_none_other(
            summary in a_summary(),
            kept in proptest::collection::vec(any::<bool>(), 160),
        ) {
            let mut lines = Vec::new();
            let mut index = 0;
            for (word, count) in [
                ("ok", summary.answered),
                ("failed", summary.failed),
                ("elsewhere", summary.elsewhere),
                ("unbuilt", summary.unbuilt),
            ] {
                for _ in 0..count {
                    lines.push(format!("TESTD {word} c:{index} [c:{index}]\twhy"));
                    index += 1;
                }
            }
            let gone = lines
                .iter()
                .zip(&kept)
                .filter(|(_, kept)| !**kept)
                .count();
            let mut said = String::new();
            for (line, _) in lines.iter().zip(&kept).filter(|(_, kept)| **kept) {
                said.push_str("[ 1.0] atomos-testd[9]: ");
                said.push_str(line);
                said.push_str("\r\n");
            }
            said.push_str(&summary.written());
            said.push('\n');
            let tally = last(&said).expect("a round that ended");
            prop_assert_eq!(tally.summary, summary);
            prop_assert_eq!(tally.lost(), gone);
            prop_assert_eq!(tally.whole(), gone == 0);
        }

        /// Technique: property-based. Oracle: a summary written is read back
        /// as itself.
        #[test]
        fn a_summary_written_is_read_back(summary in a_summary()) {
            prop_assert_eq!(Summary::read(&summary.written()), Some(summary));
        }
    }
}
