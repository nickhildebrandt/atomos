// SPDX-License-Identifier: Apache-2.0

//! The test daemon's transcript: every line the daemon says for whoever
//! judges the machine, on a port of its own (docs/boot/testd.md, "Its
//! transcript"), each line a record, numbered and framed -- the one channel
//! its judge reads, never the serial console.
//!
//! A serial console is shared: the kernel prints where it comes, in the
//! middle of a line of the daemon's as well, so that a summary once read
//! `0 unjudged[   32.244018] clocksource: Long readout interval, ...` and a
//! test called it false (QA, 2026-12-29). The console stays the people's;
//! the transcript is a virtio-serial port the daemon alone writes -- the
//! guest's driver lets one process hold a port open at a time, and the
//! daemon opens it once and never hands it to a child -- which QEMU appends
//! to a file of the machine's own.
//!
//! ## A record
//!
//! ```text
//! 1 70 TESTD summary 3 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged
//! ```
//!
//! -- its number, a space, the length of its line in bytes, a space, the
//! line, and a line feed. The daemon numbers its records from 1 at each of
//! its starts (`record`); a reboot's daemon begins at 1 again in the same
//! file, which QEMU appends to from every start of the machine.
//!
//! ## What is checked
//!
//! The port carries bytes in order and loses none while the machine runs:
//! what can still go wrong is a record cut short where the machine or QEMU
//! ended in the middle of it, a record missing between two, and bytes that
//! are no record at all. [`read`] names each: a record whose line is not
//! followed by its line feed where its length says, a number that is
//! neither the one after the last nor 1, a head that does not read. A
//! record begun and not yet whole is what a reader of a running machine
//! meets as QEMU writes it, and waits for ([`Transcript::begun`]); once the
//! machine has ended it is a record cut ([`Transcript::ended`]). No digest:
//! nothing on the way from the daemon's write to QEMU's file alters a byte,
//! and the length and the line feed already tell a record cut from one
//! whole. A reader never forgives: a torn transcript is a failure with its
//! own words, never a line skipped.

use std::fmt;

/// The longest number or length a head holds: the digits of `u64::MAX`.
const DIGITS: usize = 20;

/// The record numbered `number` that carries `line`, as the daemon writes
/// it: `<number> <length> <line>\n`.
///
/// # Panics
///
/// Where `line` holds a line feed: a record is one line, which the
/// daemon's writer splits a text into first ([`lines`]).
#[must_use]
pub fn record(number: u64, line: &str) -> String {
    assert!(
        !line.contains('\n'),
        "a record carries one line, without its end: {line:?}"
    );
    format!("{number} {} {line}\n", line.len())
}

/// The lines of `text`, as the daemon says them each as a record: every
/// line without its line feed, and a text that ends without one ends with
/// its last line all the same. An empty text is no line.
pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator('\n')
}

/// A transcript read: its lines, in order, each ended by a line feed --
/// every start's of the daemon, one after the other, as they were written
/// -- and where a record is begun and not yet whole, which one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transcript {
    /// Every line of every whole record, each followed by a line feed.
    said: String,
    /// Where in `said` each start of the daemon's lines begins: at each
    /// record numbered 1.
    started: Vec<usize>,
    /// Where each whole record begins in the transcript, in bytes, and
    /// where its line begins in `said`, in order.
    records: Vec<(usize, usize)>,
    /// The record begun after them and not yet whole, where one is.
    begun: Option<Begun>,
}

/// A record begun and not whole: what QEMU has written of one so far, or
/// where the machine ended, all it ever will.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Begun {
    /// Where in the transcript it begins, in bytes.
    pub at: usize,
    /// How many of its bytes are there, its head among them.
    pub there: usize,
}

impl Transcript {
    /// Every line of the transcript's whole records, each followed by a line
    /// feed: what the daemon has said, as far as it has been written.
    #[must_use]
    pub fn said(&self) -> &str {
        &self.said
    }

    /// The lines of each start of the daemon's, in order, each followed by
    /// a line feed: [`Self::said`] parted where a record numbered 1 begins
    /// a start of its own ([`record`]) -- the daemon of a boot of the
    /// machine's, one after the other.
    #[must_use]
    pub fn starts(&self) -> Vec<&str> {
        let ends = self
            .started
            .iter()
            .skip(1)
            .copied()
            .chain([self.said.len()]);
        self.started
            .iter()
            .zip(ends)
            .map(|(&from, to)| self.said.get(from..to).unwrap_or_default())
            .collect()
    }

    /// Where in the transcript, in bytes, each start of the daemon begins,
    /// in order: each whole record numbered 1 ([`Self::starts`]).
    #[must_use]
    pub fn starts_at(&self) -> Vec<usize> {
        self.records
            .iter()
            .filter(|(_, line)| self.started.binary_search(line).is_ok())
            .map(|(at, _)| *at)
            .collect()
    }

    /// The lines of [`Self::said`] parted at the places `at` of the
    /// transcript, in bytes, as QEMU wrote it: the lines of the records
    /// that begin before `at`'s first place, then for each place those that
    /// begin at it or after it and before the next -- `at.len() + 1` parts,
    /// each a line feed after each line, together all of `said`. A
    /// place before the one ahead of it parts nothing off between them.
    ///
    /// Where the places are the transcript's length as each start of its
    /// machine began -- QEMU appends to it from every start -- each part
    /// after the first is what the machine's daemon said in one start: the
    /// test kit's record keeps its claims so, start by start.
    #[must_use]
    pub fn parted(&self, at: &[usize]) -> Vec<&str> {
        let mut ends = Vec::with_capacity(at.len() + 2);
        ends.push(0);
        let mut place = 0;
        for &from in at {
            place = place.max(from);
            let first = self.records.partition_point(|(begins, _)| *begins < place);
            ends.push(
                self.records
                    .get(first)
                    .map_or(self.said.len(), |(_, line)| *line),
            );
        }
        ends.push(self.said.len());
        ends.windows(2)
            .map(|pair| self.said.get(pair[0]..pair[1]).unwrap_or_default())
            .collect()
    }

    /// The record begun and not yet whole, where one is: on a machine that
    /// runs, the one QEMU is writing.
    #[must_use]
    pub const fn begun(&self) -> Option<Begun> {
        self.begun
    }

    /// Every line of the transcript of a machine that has ended -- QEMU
    /// gone, nothing more coming.
    ///
    /// # Errors
    ///
    /// [`Torn::Cut`], where a record is begun and not whole: the machine or
    /// QEMU ended in the middle of it.
    pub fn ended(self) -> Result<String, Torn> {
        match self.begun {
            None => Ok(self.said),
            Some(Begun { at, there }) => Err(Torn::Cut { at, there }),
        }
    }
}

/// How a transcript is torn: why what a judge reads of it is not what the
/// daemon said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Torn {
    /// Bytes where a record's head is to begin that are none: no number, a
    /// space and a length, each in decimal digits without a leading zero.
    #[error(
        "the transcript holds no record at byte {at}: a record begins with its number, a space, \
         its length and a space"
    )]
    Unframed {
        /// Where, in bytes.
        at: usize,
    },
    /// A record whose line is not followed by a line feed where its length
    /// says: cut short, and the next bytes another's.
    #[error(
        "the transcript's record {number} at byte {at} says its line is {length} bytes, and no \
         line feed follows them: the record is cut"
    )]
    Overrun {
        /// Its number.
        number: u64,
        /// Where it begins, in bytes.
        at: usize,
        /// The length its head says.
        length: usize,
    },
    /// A record that is not the one after the last, nor the first of a new
    /// start of the daemon: those between were lost.
    #[error(
        "the transcript's record {number} at byte {at} follows record {after}: the records \
         between them are lost"
    )]
    Lost {
        /// The number of the record before it, 0 where it is the first.
        after: u64,
        /// Its own number.
        number: u64,
        /// Where it begins, in bytes.
        at: usize,
    },
    /// A record whose line is not text, UTF-8, or holds a line feed its
    /// length counted in: no line the daemon says. A carriage return is a
    /// character of a line like any other (docs/boot/testd.md, "Its
    /// transcript").
    #[error("the transcript's record {number} at byte {at} holds no line of text")]
    Untext {
        /// Its number.
        number: u64,
        /// Where it begins, in bytes.
        at: usize,
    },
    /// A record begun that the transcript of a machine that ended does
    /// not hold whole: the machine or QEMU ended in the middle of it.
    #[error(
        "the transcript ends inside the record that begins at byte {at}, {there} bytes of it \
         there: the record is cut"
    )]
    Cut {
        /// Where it begins, in bytes.
        at: usize,
        /// How many of its bytes are there.
        there: usize,
    },
}

/// The transcript `bytes`, as QEMU wrote it, read record by record: its
/// lines, and the record begun after them where it is not whole yet.
///
/// # Errors
///
/// [`Torn`]: a record that does not read, is cut short with another's bytes
/// after it, holds no line of text, or follows a record it is not the next
/// of -- each by where it is.
pub fn read(bytes: &[u8]) -> Result<Transcript, Torn> {
    let mut said = String::new();
    let mut started = Vec::new();
    let mut records = Vec::new();
    let mut last = 0_u64;
    let mut at = 0_usize;
    while at < bytes.len() {
        let rest = bytes.get(at..).unwrap_or_default();
        let Some((number, length, head)) = head(rest).map_err(|()| Torn::Unframed { at })? else {
            return Ok(Transcript {
                said,
                started,
                records,
                begun: Some(Begun {
                    at,
                    there: rest.len(),
                }),
            });
        };
        if number != last.saturating_add(1) && number != 1 {
            return Err(Torn::Lost {
                after: last,
                number,
                at,
            });
        }
        let Some(end) = head.checked_add(length) else {
            return Err(Torn::Unframed { at });
        };
        match rest.get(end) {
            None => {
                return Ok(Transcript {
                    said,
                    started,
                    records,
                    begun: Some(Begun {
                        at,
                        there: rest.len(),
                    }),
                });
            }
            Some(b'\n') => {}
            Some(_) => return Err(Torn::Overrun { number, at, length }),
        }
        let line = rest
            .get(head..end)
            .and_then(|line| std::str::from_utf8(line).ok())
            .filter(|line| !line.contains('\n'))
            .ok_or(Torn::Untext { number, at })?;
        if number == 1 {
            started.push(said.len());
        }
        records.push((at, said.len()));
        said.push_str(line);
        said.push('\n');
        last = number;
        at += end + 1;
    }
    Ok(Transcript {
        said,
        started,
        records,
        begun: None,
    })
}

/// The head of the record `rest` begins with: its number, its length, and
/// how many bytes the head takes, the space after the length among them --
/// none where `rest` ends inside it, a head not yet whole.
///
/// # Errors
///
/// Where `rest` begins with bytes no head begins with.
fn head(rest: &[u8]) -> Result<Option<(u64, usize, usize)>, ()> {
    let Some((number, after_number)) = decimal::<u64>(rest, 0, false)? else {
        return Ok(None);
    };
    let Some((length, after_length)) = decimal::<usize>(rest, after_number, true)? else {
        return Ok(None);
    };
    Ok(Some((number, length, after_length)))
}

/// The decimal number in `rest` from `from` up to the space that ends it,
/// and where the bytes after that space begin -- none where `rest` ends
/// before the space. A number is one digit at least, without a leading
/// zero, and at most [`DIGITS`] long and within `T`; it is never 0 but
/// where `zero` allows it, a length.
///
/// # Errors
///
/// Where the bytes are no such number followed by a space.
fn decimal<T: std::str::FromStr + Default + PartialEq>(
    rest: &[u8],
    from: usize,
    zero: bool,
) -> Result<Option<(T, usize)>, ()> {
    let digits = rest.get(from..).unwrap_or_default();
    let count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if count > DIGITS {
        return Err(());
    }
    let Some(&after) = digits.get(count) else {
        return Ok(None);
    };
    if after != b' ' || count == 0 {
        return Err(());
    }
    let number = std::str::from_utf8(digits.get(..count).unwrap_or_default())
        .ok()
        .and_then(|text| text.parse::<T>().ok())
        .ok_or(())?;
    let leading_zero = count > 1 && digits.first() == Some(&b'0');
    if leading_zero || (number == T::default() && !zero) {
        return Err(());
    }
    Ok(Some((number, from + count + 1)))
}

impl fmt::Display for Begun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a record begun at byte {} and not yet whole, {} bytes of it there",
            self.at, self.there
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Begun, Torn, lines, read, record};

    /// The specification's example, docs/boot/testd.md "Its transcript".
    const SUMMARY: &str = "TESTD summary 3 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";

    /// The records of `said`, numbered from `first`.
    fn transcribed(first: u64, said: &[&str]) -> String {
        said.iter()
            .zip(first..)
            .map(|(line, number)| record(number, line))
            .collect()
    }

    #[test]
    fn a_record_is_its_number_its_length_and_its_line_as_the_specification_shows_it() {
        // Oracle: the specification's record, docs/boot/testd.md.
        assert_eq!(
            record(1, SUMMARY),
            format!("1 70 {SUMMARY}\n"),
            "the length in bytes, then the line"
        );
        assert_eq!(record(7, ""), "7 0 \n", "an empty line is a record too");
    }

    #[test]
    #[should_panic(expected = "a record carries one line, without its end")]
    fn a_record_of_two_lines_is_never_written() {
        // The breaker: a line feed inside, which would end the record early.
        let _ = record(1, "TESTD ok a:b [x]\nTESTD summary");
    }

    #[test]
    fn a_text_is_said_a_line_a_record() {
        // Technique: equivalence partitioning of how a text ends. Oracle:
        // one record a line, the line feed no line's.
        assert_eq!(lines("a\nb\n").collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(lines("a\nb").collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(lines("").count(), 0);
        assert_eq!(lines("\n").collect::<Vec<_>>(), [""]);
    }

    #[test]
    fn a_kernel_line_printed_into_the_console_s_summary_leaves_the_transcript_s_whole() {
        // The red of 2026-12-29 (open-reds, desktop_session): the kernel
        // wrote into the summary's line on the console. The transcript has
        // no other writer; its summary is read whole beside it.
        let transcript = transcribed(1, &["TESTD ok a:b [x]\t\ttook=1", SUMMARY]);
        let read = read(transcript.as_bytes()).expect("whole");
        assert_eq!(
            read.said(),
            format!("TESTD ok a:b [x]\t\ttook=1\n{SUMMARY}\n")
        );
        assert_eq!(read.begun(), None);
        assert_eq!(
            read.ended().expect("ended whole"),
            format!("TESTD ok a:b [x]\t\ttook=1\n{SUMMARY}\n")
        );
    }

    #[test]
    fn a_new_start_of_the_daemon_numbers_its_records_from_one_again() {
        // A reboot's daemon, appended to the same file. Oracle: both starts'
        // lines, in order, and each start's alone, parted where its first
        // record is -- in bytes, at the file's beginning and its length
        // as the first start left it.
        let first = transcribed(1, &["TESTD round 1", SUMMARY]);
        let transcript = first.clone() + &transcribed(1, &["TESTD rebooted"]);
        let read = read(transcript.as_bytes()).expect("whole");
        assert_eq!(read.starts_at(), [0, first.len()]);
        assert_eq!(
            read.said(),
            format!("TESTD round 1\n{SUMMARY}\nTESTD rebooted\n")
        );
        assert_eq!(
            read.starts(),
            vec![
                format!("TESTD round 1\n{SUMMARY}\n").as_str(),
                "TESTD rebooted\n"
            ]
        );
    }

    #[test]
    fn a_record_lost_between_two_is_named_by_both_numbers() {
        // The breaker: the second of three taken out.
        let transcript = record(1, "TESTD round 1") + &record(3, SUMMARY);
        assert_eq!(
            read(transcript.as_bytes()),
            Err(Torn::Lost {
                after: 1,
                number: 3,
                at: 19
            })
        );
        assert!(
            Torn::Lost {
                after: 1,
                number: 3,
                at: 19
            }
            .to_string()
            .contains("record 3 at byte 19 follows record 1"),
        );
        // A transcript's first record is 1: one that begins later lost its
        // beginning.
        assert_eq!(
            read(record(2, SUMMARY).as_bytes()),
            Err(Torn::Lost {
                after: 0,
                number: 2,
                at: 0
            })
        );
    }

    #[test]
    fn a_summary_cut_short_is_a_record_begun_while_the_machine_runs_and_cut_once_it_ended() {
        // A breaker of each kind of cut: the last record without its line
        // feed, without part of its line, and without part of its head.
        let whole = transcribed(1, &["TESTD round 1", SUMMARY]);
        let first = record(1, "TESTD round 1").len();
        for there in [1, 2, 5, 20, record(2, SUMMARY).len() - 1] {
            let cut = &whole.as_bytes()[..first + there];
            let read = read(cut).expect("a record begun is read");
            assert_eq!(read.said(), "TESTD round 1\n", "{there}");
            assert_eq!(read.begun(), Some(Begun { at: first, there }));
            assert_eq!(
                read.clone().ended(),
                Err(Torn::Cut { at: first, there }),
                "{there}"
            );
            assert!(
                read.ended()
                    .expect_err("cut")
                    .to_string()
                    .ends_with("the record is cut"),
            );
        }
    }

    #[test]
    fn a_record_cut_and_followed_by_another_s_bytes_is_cut_where_its_length_ends() {
        // A summary cut after its first 20 bytes, and the next start's first
        // record right after it: no line feed where the summary's length
        // says.
        let cut = record(2, SUMMARY);
        let transcript = record(1, "TESTD round 1")
            + &cut[..20]
            + &transcribed(1, &["TESTD round 1", SUMMARY, SUMMARY]);
        assert_eq!(
            read(transcript.as_bytes()),
            Err(Torn::Overrun {
                number: 2,
                at: 19,
                length: SUMMARY.len()
            })
        );
    }

    #[test]
    fn bytes_that_are_no_record_s_head_are_named_where_they_are() {
        // Technique: equivalence partitioning of a head: each part missing
        // or not decimal, a leading zero, a number 0, a number past u64,
        // the console's own form of a line.
        for (bytes, at) in [
            (b"TESTD summary 1 answered\n".as_slice(), 0),
            (b" 1 a\n", 0),
            (b"1  a\n", 0),
            (b"1 x a\n", 0),
            (b"01 1 a\n", 0),
            (b"1 01 a\n", 0),
            (b"0 1 a\n", 0),
            (b"1\t1 a\n", 0),
            (b"184467440737095516160 1 a\n", 0),
            (b"18446744073709551616 1 a\n", 0),
            (b"1 1 a\n2 1 b\n[ 32.2] clocksource\n", 12),
        ] {
            assert_eq!(read(bytes), Err(Torn::Unframed { at }), "{bytes:?}");
        }
        assert!(
            Torn::Unframed { at: 12 }
                .to_string()
                .starts_with("the transcript holds no record at byte 12"),
        );
    }

    #[test]
    fn a_record_whose_line_is_no_line_of_text_is_named() {
        // Technique: equivalence partitioning: bytes not UTF-8, a line feed
        // counted into the line -- and a carriage return, which is a
        // character of a line.
        assert_eq!(read(b"1 2 a\r\n").expect("whole").said(), "a\r\n");
        for bytes in [b"1 2 \xff\xfe\n".as_slice(), b"1 3 a\nb\n"] {
            assert_eq!(
                read(bytes),
                Err(Torn::Untext { number: 1, at: 0 }),
                "{bytes:?}"
            );
        }
        // A length of 0 is an empty line, not a head that ends early.
        assert_eq!(read(b"1 0 \n").expect("whole").said(), "\n");
    }

    #[test]
    fn a_length_past_what_the_transcript_holds_is_a_record_begun() {
        // A head that says more than has come: begun, never refused while
        // the machine runs, and cut once it ended.
        let read = read(b"1 4000000000 TESTD").expect("begun");
        assert_eq!(read.begun(), Some(Begun { at: 0, there: 18 }));
        assert_eq!(
            Begun { at: 0, there: 18 }.to_string(),
            "a record begun at byte 0 and not yet whole, 18 bytes of it there"
        );
        // One whose end is past what any address holds is no record.
        assert_eq!(
            super::read(format!("1 {} a\n", u64::MAX).as_bytes()),
            Err(Torn::Unframed { at: 0 })
        );
    }

    #[test]
    fn a_verdict_with_a_letter_doubled_or_lost_on_its_way_is_torn() {
        // The evidence of 2026-12-30 (folds3p3's desktop_session): a serial
        // line doubled the r of "weather.html" in a held answer, no other
        // writer's text in it. On the transcript its length tells it.
        let line = "TESTD ok desktop:manual/desktop/weather.html";
        let written = record(1, line);
        let doubled = written.replacen("weather", "weatherr", 1);
        assert_eq!(
            read(doubled.as_bytes()).and_then(super::Transcript::ended),
            Err(Torn::Overrun {
                number: 1,
                at: 0,
                length: line.len(),
            })
        );
        let lost = written.replacen("weather", "weathr", 1);
        assert_eq!(
            read(lost.as_bytes()).and_then(super::Transcript::ended),
            Err(Torn::Cut {
                at: 0,
                there: lost.len(),
            })
        );
    }

    #[test]
    fn a_transcript_is_parted_where_each_start_of_its_machine_began() {
        // Technique: example of a machine started three times on one
        // transcript, the second start saying nothing, and a place inside a
        // record. Oracle: the places are lengths of the file as QEMU wrote
        // it; a record that begins at a place is the next part's, one that
        // begins before it the part's before.
        let first = transcribed(1, &["TESTD round 1", SUMMARY]);
        let third = transcribed(1, &["TESTD rebooted"]);
        let transcript = format!("{first}{third}");
        let read = read(transcript.as_bytes()).expect("whole");
        let at = [0, first.len(), first.len(), first.len() + 3];
        assert_eq!(
            read.parted(&at),
            [
                "",
                format!("TESTD round 1\n{SUMMARY}\n").as_str(),
                "",
                "TESTD rebooted\n",
                "",
            ],
            "a start that said nothing is an empty part, and a place inside a record parts \
             after it"
        );
        assert_eq!(read.parted(&[]), [read.said()], "no place: one part");
        assert_eq!(
            read.parted(&[first.len(), 0]),
            [
                format!("TESTD round 1\n{SUMMARY}\n").as_str(),
                "",
                "TESTD rebooted\n"
            ],
            "a place before the one ahead of it parts nothing off"
        );
    }

    #[test]
    fn an_empty_transcript_says_nothing_and_is_whole() {
        let read = read(b"").expect("whole");
        assert_eq!(read.said(), "");
        assert_eq!(read.starts(), Vec::<&str>::new(), "no start");
        assert_eq!(read.starts_at(), Vec::<usize>::new(), "no start begins");
        assert_eq!(read.ended(), Ok(String::new()));
    }

    fn a_line() -> impl Strategy<Value = String> {
        // Any text of one line: no line feed and no carriage return.
        "[^\\n\\r]{0,64}"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property over generated transcripts of several starts.
        /// Oracle: what was written is what is read, line for line, and
        /// each start that said a line is a start of its own.
        #[test]
        fn every_transcript_reads_back_as_the_lines_it_was_written_from(
            starts in proptest::collection::vec(proptest::collection::vec(a_line(), 0..6), 0..4)
        ) {
            let transcript: String = starts
                .iter()
                .map(|start| transcribed(1, &start.iter().map(String::as_str).collect::<Vec<_>>()))
                .collect();
            let expected: String = starts.iter().flatten().flat_map(|line| [line.as_str(), "\n"]).collect();
            let parted: Vec<String> = starts
                .iter()
                .filter(|start| !start.is_empty())
                .map(|start| start.iter().flat_map(|line| [line.as_str(), "\n"]).collect())
                .collect();
            let read_back = read(transcript.as_bytes()).expect("whole");
            prop_assert_eq!(read_back.starts(), parted.iter().map(String::as_str).collect::<Vec<_>>());
            prop_assert_eq!(read_back.ended(), Ok(expected));
        }

        /// Technique: property over generated transcripts of several starts,
        /// parted at the length the file had as each began. Oracle: each
        /// part is the lines of one start, in order, and together they are
        /// what was said; each start that said a line begins at that length.
        #[test]
        fn a_transcript_parted_where_its_starts_began_holds_each_start_s_lines(
            starts in proptest::collection::vec(proptest::collection::vec(a_line(), 0..6), 0..4)
        ) {
            let mut transcript = String::new();
            let mut at = Vec::new();
            for start in &starts {
                at.push(transcript.len());
                transcript.push_str(&transcribed(1, &start.iter().map(String::as_str).collect::<Vec<_>>()));
            }
            let read_back = read(transcript.as_bytes()).expect("whole");
            let begun: Vec<usize> = starts
                .iter()
                .zip(&at)
                .filter(|(start, _)| !start.is_empty())
                .map(|(_, &place)| place)
                .collect();
            prop_assert_eq!(read_back.starts_at(), begun);
            let each: Vec<String> = starts
                .iter()
                .map(|start| start.iter().flat_map(|line| [line.as_str(), "\n"]).collect())
                .collect();
            let mut expected = vec![""];
            expected.extend(each.iter().map(String::as_str));
            prop_assert_eq!(read_back.parted(&at), expected);
        }

        /// Technique: fault injection, property: one byte of a generated
        /// transcript doubled, or taken out, anywhere -- as a serial line
        /// doubled a letter of a verdict (2026-12-30). Oracle: the
        /// transcript is torn, or reads as exactly the lines written -- a
        /// fault in a record's number that still numbers it shows in no
        /// line --, never a line the daemon did not say.
        #[test]
        fn a_byte_doubled_or_taken_out_anywhere_is_torn_or_changes_no_line(
            said in proptest::collection::vec(a_line(), 1..6),
            at in any::<prop::sample::Index>(),
            doubled in any::<bool>(),
        ) {
            let lines: Vec<&str> = said.iter().map(String::as_str).collect();
            let mut faulty = transcribed(1, &lines).into_bytes();
            let at = at.index(faulty.len());
            if doubled {
                let byte = *faulty.get(at).expect("within");
                faulty.insert(at, byte);
            } else {
                faulty.remove(at);
            }
            let expected: String = lines.iter().flat_map(|line| [*line, "\n"]).collect();
            let read = read(&faulty).and_then(super::Transcript::ended);
            prop_assert!(read.is_err() || read.as_ref().ok() == Some(&expected), "{read:?}");
        }

        /// Technique: property over every cut of a generated transcript.
        /// Oracle: a transcript cut anywhere reads as the records before the
        /// cut and, where the cut is inside one, that one begun -- never a
        /// line it did not hold whole.
        #[test]
        fn a_transcript_cut_anywhere_holds_its_whole_records_and_one_begun(
            said in proptest::collection::vec(a_line(), 1..6),
            cut in any::<prop::sample::Index>(),
        ) {
            let records: Vec<String> = said
                .iter()
                .zip(1..)
                .map(|(line, number)| record(number, line))
                .collect();
            let transcript = records.concat();
            let at = cut.index(transcript.len() + 1);
            let read = read(&transcript.as_bytes()[..at]).expect("a prefix reads");
            let mut end = 0;
            let mut whole = String::new();
            for (written, line) in records.iter().zip(&said) {
                if end + written.len() > at {
                    break;
                }
                end += written.len();
                whole.push_str(line);
                whole.push('\n');
            }
            prop_assert_eq!(read.said(), whole.as_str());
            prop_assert_eq!(
                read.begun(),
                (at > end).then_some(Begun { at: end, there: at - end })
            );
        }
    }
}
