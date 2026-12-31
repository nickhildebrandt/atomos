// SPDX-License-Identifier: Apache-2.0

//! A machine the test ended on purpose, told from one whose daemon stopped
//! by itself (docs/boot/testd.md, "Its transcript"): every start of the
//! test daemon answers a round of claims and sums it up ([`SUMMARY`]), and
//! each round asked on its line again begins with its own line
//! ([`ROUND`]). A transcript whose daemon's last start stops before the
//! summary of its round -- its first, or one asked again -- holds fewer
//! answers than the round's, and none says which are missing: a judge
//! counts it red ([`stopped`]).
//!
//! Unless the test stopped it there. A harness that ends a machine itself
//! on purpose -- presses its reset or power button, tells its QEMU to quit,
//! cuts its power -- says so as it does (a machine merely dropped gets no
//! word: one nobody meant would hide a daemon that died), a word a line in
//! the file beside the machine's transcript ([`ENDED`],
//! [`ended_by_the_test`]): how many lines
//! the transcript held then and the round open on it then ([`Ended`]). A
//! transcript that stops within a round is the test's own end where a word
//! says the very lines it holds and the very round: the daemon said nothing
//! after the harness ended its machine. Any other -- a machine that ended
//! by itself, a daemon that died, a start after the word that stopped in
//! its round -- stays red.
//!
//! A test's record keeps every word of its machines in its `ended` file, a
//! line each, numbered by the transcript's number in the record
//! ([`numbered`], [`read_numbered`]): one writer and one reader of the
//! form, for the record that keeps it and the claims job that judges it.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::transcript;

/// What the daemon says as it begins a round asked on its line: `TESTD
/// round <n>`, the round's number since it started. A start's first round
/// begins at the start, without one.
pub const ROUND: &str = "TESTD round ";

/// What the daemon's summary of a round begins with: `TESTD summary <n>
/// answered, ...`, said once it answered every claim of the round -- and at
/// once, of a round of nothing, by a start that asks none. The prober's own
/// (`TESTD probed summary`) is none of its.
pub const SUMMARY: &str = "TESTD summary ";

/// What each answer `atomos test` itself says of a run begins with (the
/// answer line's [`crate::answer::RUN`] speaker): no line of a daemon's.
pub const RUN_SAID: &str = "TESTD run ";

/// How the file a harness says it ended a machine in is named: its
/// transcript's name and this, `<transcript>.ended` ([`ended_beside`]).
pub const ENDED: &str = ".ended";

/// What a word leaves out of an [`Ended`] line -- no round open -- is
/// written as.
const NONE_OPEN: &str = "-";

/// A round of a daemon's start begun and not summed up: its [`ROUND`] line,
/// where it was asked on the daemon's line, or none, the start's first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open<'a> {
    /// Its [`ROUND`] line, where it has one.
    pub round: Option<&'a str>,
}

/// The round the lines of a daemon's start, `lines`, stop within, where
/// they do: their last [`ROUND`] line with no [`SUMMARY`] after it, or --
/// where they hold no summary at all -- the start's first round. Lines
/// that say nothing stop within none: a machine without a daemon, or one
/// ended before its daemon began, has nothing to judge -- nor do the run's
/// own answers (`TESTD run ...`, [`RUN_SAID`]), which `atomos test` writes
/// into a transcript of its own and no daemon says.
#[must_use]
pub fn unended<'a>(lines: impl IntoIterator<Item = &'a str>) -> Option<Open<'a>> {
    let (mut said, mut summed, mut round) = (false, false, None);
    for line in lines {
        if line.starts_with(RUN_SAID) {
            continue;
        }
        said = true;
        if line.starts_with(SUMMARY) {
            summed = true;
            round = None;
        } else if line.starts_with(ROUND) {
            round = Some(line);
        }
    }
    (round.is_some() || (said && !summed)).then_some(Open { round })
}

/// A harness's word that it ended a machine itself, written as it does
/// ([`ended_by_the_test`]): the lines the machine's transcript held whole
/// then, and the round open in its daemon's last start then, where one was
/// ([`unended`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// The transcript's whole lines, every start's.
    pub lines: usize,
    /// The open round's line, where it has one; none where no round was
    /// open or the open one was a start's first.
    pub round: Option<String>,
    /// Whether a round was open.
    pub open: bool,
}

impl Ended {
    /// The word for a transcript of `lines` whole lines, `open` open.
    #[must_use]
    pub fn of(lines: usize, open: Option<Open<'_>>) -> Self {
        Self {
            lines,
            round: open.and_then(|open| open.round).map(str::to_owned),
            open: open.is_some(),
        }
    }

    /// The word for the transcript `bytes` as QEMU wrote them so far --
    /// its whole records, a record begun not among them --, none where it
    /// is torn: a torn transcript is red whatever a harness says.
    #[must_use]
    pub fn of_transcript(bytes: &[u8]) -> Option<Self> {
        let read = transcript::read(bytes).ok()?;
        Some(Self::of(
            transcript::lines(read.said()).count(),
            unended(transcript::lines(read.last_start())),
        ))
    }

    /// Its line, without a line feed: `<lines><TAB><open>`, `<open>` the
    /// open round's line, `1` for a start's first round, `-` where none was
    /// open.
    #[must_use]
    pub fn written(&self) -> String {
        let open = match (&self.round, self.open) {
            (Some(round), _) => round.as_str(),
            (None, true) => "1",
            (None, false) => NONE_OPEN,
        };
        format!("{}\t{open}", self.lines)
    }

    /// The word `line` says ([`Self::written`]), where it is one.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (lines, open) = line.split_once('\t')?;
        if open.contains('\t')
            || lines.is_empty()
            || !lines.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let lines = lines.parse().ok()?;
        match open {
            NONE_OPEN => Some(Self::of(lines, None)),
            "1" => Some(Self::of(lines, Some(Open { round: None }))),
            round if round.starts_with(ROUND) => {
                Some(Self::of(lines, Some(Open { round: Some(round) })))
            }
            _ => None,
        }
    }

    /// Whether it accounts for a transcript of `lines` whole lines that
    /// stops within `open`: the harness ended the machine there, and its
    /// daemon said nothing after.
    #[must_use]
    pub fn accounts_for(&self, lines: usize, open: Open<'_>) -> bool {
        self.open && self.lines == lines && self.round.as_deref() == open.round
    }
}

/// A transcript that stops within a round no harness's word accounts for
/// ([`stopped`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unended {
    /// Within its daemon's last start's first round: no summary of it.
    #[error(
        "its daemon's last start holds no summary ({SUMMARY:?}): it stops before its first \
         round was answered whole, and no harness said it ended the machine there"
    )]
    Unsummed,
    /// Within a round asked on the daemon's line.
    #[error(
        "it stops within {round:?}, before its summary ({SUMMARY:?}): its answers are fewer \
         than the round's, and no harness said it ended the machine there"
    )]
    WithinRound {
        /// The round's line.
        round: String,
    },
}

/// Whether a transcript of `lines` whole lines, its daemon's last start's
/// `last`, ends whole -- summed up -- or where a harness's word of `words`
/// says it ended the machine.
///
/// # Errors
///
/// [`Unended`]: the round it stops within, no word accounting for it.
pub fn stopped<'a, 'w>(
    lines: usize,
    last: impl IntoIterator<Item = &'a str>,
    mut words: impl Iterator<Item = &'w Ended>,
) -> Result<(), Unended> {
    let Some(open) = unended(last) else {
        return Ok(());
    };
    if words.any(|word| word.accounts_for(lines, open)) {
        return Ok(());
    }
    Err(open
        .round
        .map_or(Unended::Unsummed, |round| Unended::WithinRound {
            round: round.to_owned(),
        }))
}

/// The file beside the transcript at `transcript` a harness says it ended
/// the machine in ([`ENDED`]).
#[must_use]
pub fn ended_beside(transcript: &Path) -> PathBuf {
    let mut named = transcript.as_os_str().to_owned();
    named.push(ENDED);
    PathBuf::from(named)
}

/// The words beside the transcript at `transcript` ([`ended_beside`]),
/// those that read: none where there is no file.
///
/// # Errors
///
/// The file that could not be read.
pub fn words_beside(transcript: &Path) -> Result<Vec<Ended>, std::io::Error> {
    match std::fs::read_to_string(ended_beside(transcript)) {
        Ok(said) => Ok(said.lines().filter_map(Ended::read).collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// The test ended the machine whose transcript is at `transcript`: its
/// word ([`Ended::of_transcript`]) added to the file beside it
/// ([`ended_beside`]). A transcript not written yet holds no line; a torn
/// one gets no word.
///
/// # Errors
///
/// The transcript or the file beside it that could not be read or written.
#[expect(
    clippy::disallowed_methods,
    reason = "a test harness's word beside a test's transcript, a line appended at a time: no state of a machine (§5d rule 52)"
)]
pub fn ended_by_the_test(transcript: &Path) -> Result<(), std::io::Error> {
    let bytes = match std::fs::read(transcript) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    let Some(word) = Ended::of_transcript(&bytes) else {
        return Ok(());
    };
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ended_beside(transcript))?
        .write_all(format!("{}\n", word.written()).as_bytes())
}

/// A line of a record's `ended` file: the number of the transcript the word
/// is of, as the record numbers it, a tab, and the word ([`Ended::written`]).
#[must_use]
pub fn numbered(number: usize, word: &Ended) -> String {
    format!("{number}\t{}", word.written())
}

/// A line of a record's `ended` file that is none ([`numbered`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "line {line} is no harness's word that it ended a machine: the transcript's number, a tab, \
     the lines it held, a tab, and the round then open"
)]
pub struct Unread {
    /// The line's number, from 1.
    pub line: usize,
}

/// The words a record's `ended` file `said` holds, each with its
/// transcript's number ([`numbered`]).
///
/// # Errors
///
/// [`Unread`]: the first line that is no word, by its number.
pub fn read_numbered(said: &str) -> Result<Vec<(usize, Ended)>, Unread> {
    said.lines()
        .enumerate()
        .map(|(index, line)| {
            line.split_once('\t')
                .filter(|(number, _)| {
                    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|(number, word)| Some((number.parse().ok()?, Ended::read(word)?)))
                .ok_or(Unread { line: index + 1 })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Ended, Open, Unended, Unread, numbered, read_numbered, stopped, unended};
    use crate::transcript::record;

    /// A summary as the daemon says it.
    const SUMMED: &str = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";

    /// An answer.
    const ANSWER: &str = "TESTD ok a:b [x:1]";

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification
    /// (a start's lines stop within its first round where they hold no
    /// summary, within a round asked on the line where its line has none
    /// after it, and within none where they end summed up or say nothing).
    #[test]
    fn lines_that_stop_within_a_round_say_which_and_whole_ones_do_not() {
        let first = Some(Open { round: None });
        for (lines, found) in [
            (vec![ANSWER], first),
            (vec!["TESTD deferred until asked"], first),
            (
                vec!["TESTD deferred until asked", "TESTD round 1", ANSWER],
                {
                    Some(Open {
                        round: Some("TESTD round 1"),
                    })
                },
            ),
            (vec![ANSWER, SUMMED, "TESTD round 2", ANSWER], {
                Some(Open {
                    round: Some("TESTD round 2"),
                })
            }),
            (
                vec![ANSWER, "TESTD probed summary 1 answered, 0 failed"],
                first,
            ),
            (vec![ANSWER, SUMMED], None),
            (vec!["TESTD run ok uki:built [-]"], None),
            (vec!["TESTD run ok uki:built [-]", ANSWER], first),
            (vec![ANSWER, SUMMED, ANSWER, "TESTD rebooting"], None),
            (vec![ANSWER, SUMMED, "TESTD round 2", ANSWER, SUMMED], None),
            (vec![], None),
        ] {
            assert_eq!(unended(lines.iter().copied()), found, "{lines:?}");
        }
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification
    /// (a word reads back as itself, and accounts for the very lines and
    /// round it was written at, never for more lines, another round or a
    /// transcript that ended whole).
    #[test]
    fn a_harness_s_word_accounts_for_the_round_open_as_it_ended_the_machine_alone() {
        let round = Open {
            round: Some("TESTD round 2"),
        };
        let word = Ended::of(5, Some(round));
        assert_eq!(word.written(), "5\tTESTD round 2");
        assert_eq!(Ended::read(&word.written()), Some(word.clone()));
        assert!(word.accounts_for(5, round));
        assert!(!word.accounts_for(6, round), "lines said after it");
        let other = Open {
            round: Some("TESTD round 3"),
        };
        assert!(!word.accounts_for(5, other), "another round");
        let first = Ended::of(2, Some(Open { round: None }));
        assert_eq!(first.written(), "2\t1");
        assert_eq!(Ended::read("2\t1"), Some(first.clone()));
        assert!(first.accounts_for(2, Open { round: None }));
        let whole = Ended::of(3, None);
        assert_eq!(whole.written(), "3\t-");
        assert_eq!(Ended::read("3\t-"), Some(whole.clone()));
        assert!(!whole.accounts_for(3, Open { round: None }));
        for line in [
            "",
            "x\t-",
            "1",
            "1\t-\t-",
            "-1\t-",
            "1\tTESTD ok a:b [x]",
            "\t-",
        ] {
            assert_eq!(Ended::read(line), None, "{line:?}");
        }
    }

    /// Verifies: REQ-TEST-3. Technique: decision table. Oracle:
    /// specification (an ended round is accepted with the harness's word
    /// and refused once the word is taken away; a transcript without its
    /// summary is red; one summed up needs no word).
    #[test]
    fn a_round_left_open_is_the_test_s_end_only_where_its_harness_said_so() {
        let open = [ANSWER, SUMMED, "TESTD round 2", ANSWER];
        let word = Ended::of(4, unended(open));
        assert_eq!(stopped(4, open, [&word].into_iter()), Ok(()));
        assert_eq!(
            stopped(4, open, std::iter::empty()),
            Err(Unended::WithinRound {
                round: "TESTD round 2".to_owned()
            })
        );
        // The daemon said a line after the word: it went on, and stopped by
        // itself.
        let on = [ANSWER, SUMMED, "TESTD round 2", ANSWER, ANSWER];
        assert!(stopped(5, on, [&word].into_iter()).is_err());
        assert_eq!(
            stopped(1, [ANSWER], std::iter::empty()),
            Err(Unended::Unsummed)
        );
        let first = Ended::of(1, unended([ANSWER]));
        assert_eq!(stopped(1, [ANSWER], [&first].into_iter()), Ok(()));
        assert_eq!(stopped(2, [ANSWER, SUMMED], std::iter::empty()), Ok(()));
    }

    /// Verifies: REQ-TEST-3. Technique: example. Oracle: specification (a
    /// transcript's word counts every start's whole lines, judges its last
    /// start's round alone, leaves a record begun out, and a torn
    /// transcript gets none).
    #[test]
    fn a_transcript_s_word_counts_its_whole_lines_and_judges_its_last_start() {
        let two = record(1, ANSWER) + &record(2, SUMMED) + &record(1, ANSWER);
        let word = Ended::of_transcript(two.as_bytes()).expect("read");
        assert_eq!(word, Ended::of(3, Some(Open { round: None })));
        let begun = format!("{two}2 9 TESTD");
        assert_eq!(Ended::of_transcript(begun.as_bytes()), Some(word));
        let summed = record(1, ANSWER) + &record(2, SUMMED);
        assert_eq!(
            Ended::of_transcript(summed.as_bytes()),
            Some(Ended::of(2, None))
        );
        assert_eq!(Ended::of_transcript(b"x"), None);
        assert_eq!(Ended::of_transcript(b""), Some(Ended::of(0, None)));
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a
    /// record's words read back with their transcripts' numbers; a line
    /// that is none is refused by its number, never quoted).
    #[test]
    fn a_record_s_words_read_back_and_a_line_that_is_none_is_named_by_its_number() {
        let word = Ended::of(4, Some(Open { round: None }));
        let said = format!(
            "{}\n{}\n",
            numbered(1, &word),
            numbered(3, &Ended::of(0, None))
        );
        assert_eq!(
            read_numbered(&said),
            Ok(vec![(1, word), (3, Ended::of(0, None))])
        );
        for (said, line) in [
            ("1\t4\t1\nsecret\n", 2),
            ("x\t4\t1\n", 1),
            ("1\t4\n", 1),
            ("\t4\t1\n", 1),
        ] {
            let refused = read_numbered(said).expect_err(said);
            assert_eq!(refused, Unread { line }, "{said:?}");
            // The refusal holds the number alone: nothing of the line.
        }
        assert_eq!(read_numbered(""), Ok(Vec::new()));
    }
}
