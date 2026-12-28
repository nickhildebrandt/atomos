// SPDX-License-Identifier: Apache-2.0

//! What the machine took to come up, as the test daemon of the machine under
//! test says it just before its first round's summary (docs/boot/testd.md,
//! "What coming up took"; roadmap M0.44), a line each reading:
//!
//! ```text
//! TESTD measured started 9104882051 4180000000
//! TESTD measured ready 14203117530 9870000000
//! TESTD measured units 2
//! TESTD measured memory atomos-network.service 6815744
//! TESTD measured memory user@1000.service 214958080
//! ```
//!
//! -- or, in place of all of them, `TESTD measured nothing`, a tab and why
//! the machine measured nothing, escaped as a field is (`atomos_tsv::escape`).
//! Each moment is the kernel's monotonic clock and the processor time the
//! machine had spent by then, in nanoseconds; `units` counts the `memory`
//! lines, each a unit's proportional set size in bytes.
//!
//! Each line is one the daemon said on its own line, read whole as its
//! transcript carries it (roadmap M0.648, [`crate::transcript`]): it begins
//! with [`PREFIX`], and no other writer's words stand before it or in it.
//! Any text after a last value, a carriage return among it, and the line
//! does not read. A line of the readings that does not read is told
//! from a line that is none of theirs ([`Garbled`]), with the reading its
//! first word names, so that a reader refuses what that line held and no
//! more. The daemon writes the lines, and `cargo xtask scenario verify`
//! reads them from the daemon's transcript `atomos test` keeps, by this one
//! definition (§5d rule 28).

use crate::answer::decimal;

/// What every line of the readings begins with.
pub const PREFIX: &str = "TESTD measured ";

/// One moment of coming up, in nanoseconds since the kernel's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// The kernel's monotonic clock: a wall clock's, said and never judged.
    pub clock: u64,
    /// The processor time the machine had spent, its daemon's own taken
    /// out.
    pub processor: u64,
}

/// The word a line of the readings says after [`PREFIX`]: which reading it
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Word {
    /// `started`: as the daemon started, before it read its claims.
    Started,
    /// `ready`: as every claim had been answered.
    Ready,
    /// `units`: how many `memory` lines follow.
    Units,
    /// `memory`: a unit's proportional set size.
    Memory,
    /// `nothing`: why the machine measured nothing.
    Nothing,
}

impl Word {
    /// Every word, in the order the daemon says the readings.
    pub const ALL: [Self; 5] = [
        Self::Started,
        Self::Ready,
        Self::Units,
        Self::Memory,
        Self::Nothing,
    ];

    /// The word the line says.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Ready => "ready",
            Self::Units => "units",
            Self::Memory => "memory",
            Self::Nothing => "nothing",
        }
    }

    /// The reading `word` names, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|named| named.word() == word)
    }
}

/// One line of the readings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Measured {
    /// `started <clock> <processor>`: as the daemon started -- the boot to
    /// `multi-user.target`.
    Started(Moment),
    /// `ready <clock> <processor>`: as every claim had been answered.
    Ready(Moment),
    /// `units <count>`: how many `memory` lines follow.
    Units(u64),
    /// `memory <unit> <bytes>`: a unit's proportional set size.
    Memory {
        /// The unit's name, as systemd writes one: no space and no
        /// control character.
        unit: String,
        /// Its proportional set size, in bytes.
        bytes: u64,
    },
    /// `nothing<TAB><why>`: why the machine measured nothing, in place of
    /// every other line.
    Nothing(String),
}

/// A line of the readings that does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Garbled {
    /// What the line says after [`PREFIX`].
    pub text: String,
    /// The reading its first word -- up to a space or a tab -- names, where
    /// it names one.
    pub word: Option<Word>,
}

impl Measured {
    /// The line that says it, without its newline: the word, then a space
    /// before each value -- or, for [`Measured::Nothing`], a tab before why,
    /// escaped.
    ///
    /// A unit's name must hold no space or control character, as no name
    /// systemd writes does: one that does is written all the same and
    /// does not read back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        let (word, rest) = match self {
            Self::Started(moment) => (Word::Started, spoken(*moment)),
            Self::Ready(moment) => (Word::Ready, spoken(*moment)),
            Self::Units(count) => (Word::Units, format!(" {count}")),
            Self::Memory { unit, bytes } => (Word::Memory, format!(" {unit} {bytes}")),
            Self::Nothing(why) => (Word::Nothing, format!("\t{}", atomos_tsv::escape(why))),
        };
        format!("{PREFIX}{}{rest}", word.word())
    }

    /// The reading `line`, a line the daemon said on its own line, says:
    /// none where it is no line of the readings -- one that does not begin
    /// with [`PREFIX`] -- and [`Garbled`] where it is one and does not read:
    /// a word of no reading, a value that is no whole number, a value
    /// missing, one too many, a tab in why beside the one before it, or any
    /// text after a last value.
    #[must_use]
    pub fn read(line: &str) -> Option<Result<Self, Garbled>> {
        let text = line.strip_prefix(PREFIX)?;
        Some(Self::said(text).ok_or_else(|| Garbled {
            text: text.to_owned(),
            word: text.split([' ', '\t']).next().and_then(Word::named),
        }))
    }

    /// The reading `text`, a line after its [`PREFIX`], says, where it says
    /// one whole.
    fn said(text: &str) -> Option<Self> {
        if let Some(why) = text
            .strip_prefix(Word::Nothing.word())
            .and_then(|rest| rest.strip_prefix('\t'))
        {
            return (!why.contains('\t'))
                .then_some(why)
                .and_then(|why| atomos_tsv::unescape(why).ok())
                .map(|why| Self::Nothing(why.into_owned()));
        }
        let (word, rest) = text.split_once(' ')?;
        match Word::named(word)? {
            Word::Started => Some(Self::Started(moment(rest)?)),
            Word::Ready => Some(Self::Ready(moment(rest)?)),
            Word::Units => Some(Self::Units(decimal(rest)?)),
            Word::Memory => {
                let (name, bytes) = rest.split_once(' ')?;
                Some(Self::Memory {
                    unit: unit(name)?.to_owned(),
                    bytes: decimal(bytes)?,
                })
            }
            Word::Nothing => None,
        }
    }
}

/// A moment's values as its line says them: a space before each.
fn spoken(moment: Moment) -> String {
    format!(" {} {}", moment.clock, moment.processor)
}

/// A moment, `<clock> <processor>`.
fn moment(text: &str) -> Option<Moment> {
    let (clock, processor) = text.split_once(' ')?;
    Some(Moment {
        clock: decimal(clock)?,
        processor: decimal(processor)?,
    })
}

/// A unit's name as systemd writes one: no space and no control character.
fn unit(text: &str) -> Option<&str> {
    let named = !text.is_empty()
        && text
            .chars()
            .all(|character| !character.is_control() && character != ' ');
    named.then_some(text)
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{Garbled, Measured, Moment, PREFIX, Word};
    use crate::answer::decimal;

    /// A moment.
    const fn at(clock: u64, processor: u64) -> Moment {
        Moment { clock, processor }
    }

    /// `line` read as a reading that reads.
    fn read(line: &str) -> Option<Measured> {
        Measured::read(line).and_then(Result::ok)
    }

    /// `line` read as a line of the readings that does not.
    fn garbled(line: &str) -> Option<Garbled> {
        Measured::read(line)?.err()
    }

    /// Verifies: REQ-CI-802. Technique: syntax. Oracle: specification.
    #[test]
    fn every_reading_the_specification_shows_reads_as_it_says_and_writes_back_as_written() {
        // Oracle: docs/boot/testd.md's example, each line read as the
        // readings the page's table names, and written back character for
        // character.
        let page: Vec<&str> = include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with(PREFIX))
            .collect();
        let readings: Vec<Measured> = page.iter().filter_map(|line| read(line)).collect();
        assert_eq!(
            readings,
            [
                Measured::Started(at(9_104_882_051, 4_180_000_000)),
                Measured::Ready(at(14_203_117_530, 9_870_000_000)),
                Measured::Units(3),
                Measured::Memory {
                    unit: "atomos-network.service".to_owned(),
                    bytes: 6_815_744
                },
                Measured::Memory {
                    unit: "init.scope".to_owned(),
                    bytes: 9_437_184
                },
                Measured::Memory {
                    unit: "user@1000.service".to_owned(),
                    bytes: 214_958_080
                },
            ]
        );
        let written: Vec<String> = readings.iter().map(Measured::written).collect();
        assert_eq!(written, page);
    }

    /// Verifies: REQ-CI-802. Technique: partition. Oracle: specification.
    #[test]
    fn each_word_reads_its_values_on_a_line_of_its_own() {
        // Technique: partition over the five words, each on a line the
        // daemon said on its own line. Oracle: the page's grammar.
        for (line, reading) in [
            (
                "TESTD measured started 1000000000 500000000",
                Measured::Started(at(1_000_000_000, 500_000_000)),
            ),
            (
                "TESTD measured ready 2000000000 1000000000",
                Measured::Ready(at(2_000_000_000, 1_000_000_000)),
            ),
            ("TESTD measured units 0", Measured::Units(0)),
            (
                "TESTD measured memory a.service 4096",
                Measured::Memory {
                    unit: "a.service".to_owned(),
                    bytes: 4096,
                },
            ),
            (
                "TESTD measured nothing\t/proc/stat could not be read",
                Measured::Nothing("/proc/stat could not be read".to_owned()),
            ),
            ("TESTD measured nothing\t", Measured::Nothing(String::new())),
            (
                "TESTD measured units 18446744073709551615",
                Measured::Units(u64::MAX),
            ),
        ] {
            assert_eq!(read(line), Some(reading), "{line:?}");
        }
        for word in Word::ALL {
            assert_eq!(Word::named(word.word()), Some(word));
        }
    }

    /// Verifies: REQ-CI-802. Technique: boundary, partition. Oracle:
    /// specification.
    #[test]
    fn a_line_of_the_readings_that_does_not_read_is_garbled_with_the_word_it_names() {
        // Technique: boundary -- the prefix alone, each word with a value
        // missing, one too many, a value past u64, a sign, a value with
        // text after it, another writer's or a console's carriage return,
        // a unit broken into -- and partition of the first
        // word: a reading's, none, another writer's. Oracle: the page's
        // grammar, and the module's rule that the first word names what a
        // line was part of.
        let named = |text: &str, word: Option<Word>| {
            Some(Garbled {
                text: text.to_owned(),
                word,
            })
        };
        for (line, expected) in [
            ("TESTD measured ", named("", None)),
            (
                "TESTD measured started",
                named("started", Some(Word::Started)),
            ),
            (
                "TESTD measured started 1",
                named("started 1", Some(Word::Started)),
            ),
            (
                "TESTD measured started 1 1 s",
                named("started 1 1 s", Some(Word::Started)),
            ),
            (
                "TESTD measured started 1 1 1",
                named("started 1 1 1", Some(Word::Started)),
            ),
            (
                "TESTD measured started[  116.5] loop0",
                named("started[  116.5] loop0", None),
            ),
            (
                "TESTD measured ready +1 1",
                named("ready +1 1", Some(Word::Ready)),
            ),
            (
                "TESTD measured ready 1 x",
                named("ready 1 x", Some(Word::Ready)),
            ),
            (
                "TESTD measured units -1",
                named("units -1", Some(Word::Units)),
            ),
            (
                "TESTD measured units 18446744073709551616",
                named("units 18446744073709551616", Some(Word::Units)),
            ),
            ("TESTD measured units ", named("units ", Some(Word::Units))),
            (
                "TESTD measured units 1 2",
                named("units 1 2", Some(Word::Units)),
            ),
            (
                "TESTD measured memory a.service",
                named("memory a.service", Some(Word::Memory)),
            ),
            (
                "TESTD measured memory  1",
                named("memory  1", Some(Word::Memory)),
            ),
            (
                "TESTD measured memory a.service x",
                named("memory a.service x", Some(Word::Memory)),
            ),
            (
                "TESTD measured memory a.ser[ 1.0] vice 1",
                named("memory a.ser[ 1.0] vice 1", Some(Word::Memory)),
            ),
            (
                "TESTD measured memory a\u{1b}b 1",
                named("memory a\u{1b}b 1", Some(Word::Memory)),
            ),
            (
                "TESTD measured nothing",
                named("nothing", Some(Word::Nothing)),
            ),
            (
                "TESTD measured nothing why",
                named("nothing why", Some(Word::Nothing)),
            ),
            (
                "TESTD measured nothing\ta\tb",
                named("nothing\ta\tb", Some(Word::Nothing)),
            ),
            (
                "TESTD measured started\t1 1",
                named("started\t1 1", Some(Word::Started)),
            ),
            ("TESTD measured speed 1", named("speed 1", None)),
            (
                "TESTD measured [  116.5] loop0: detected",
                named("[  116.5] loop0: detected", None),
            ),
        ] {
            assert_eq!(garbled(line), expected, "{line:?}");
        }
    }

    /// Verifies: REQ-CI-802. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_with_a_console_s_carriage_return_or_another_writer_s_words_is_garbled() {
        // Technique: boundary -- a last value with the carriage return a
        // console adds, and with the kernel's line after it as a console
        // glued them. Oracle: the module's rule -- a line read whole as the
        // daemon said it on its own line (roadmap M0.648): any text after
        // a value, and the line does not read, never as the digits before.
        for (line, text, word) in [
            (
                "TESTD measured ready 2000000000 1000000000\r",
                "ready 2000000000 1000000000\r",
                Word::Ready,
            ),
            (
                "TESTD measured memory a.service 4096[  116.5] loop0: detected",
                "memory a.service 4096[  116.5] loop0: detected",
                Word::Memory,
            ),
        ] {
            let expected = Garbled {
                text: text.to_owned(),
                word: Some(word),
            };
            assert_eq!(garbled(line), Some(expected), "{line:?}");
        }
    }

    /// Verifies: REQ-CI-802. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_that_is_none_of_the_readings_is_read_as_none() {
        // Technique: partition of the lines that are not the readings':
        // nothing, the mark without its space, another kind's line, and a
        // reading after other words: another line's `TESTD `, the
        // journal's prefix, a login prompt. Oracle: the module's rule -- a
        // line the daemon said on its own line, read whole (roadmap M0.648).
        for none in [
            "",
            "login: TESTD measured started 1000000000 500000000",
            "[    5.0] atomos-testd[431]: TESTD measured units 0",
            "TESTD measured",
            "TESTD measuredstarted 1 1",
            "TESTD ok system:hostname/live [hostname:4]",
            "TESTD summary 41 answered, 1 failed",
            "TESTD ok a:b [x] TESTD measured units 1",
            "[    3.1] kernel: a line of its own",
        ] {
            assert_eq!(Measured::read(none), None, "{none:?}");
        }
        assert_eq!(decimal::<u64>(""), None);
        assert_eq!(decimal::<u64>("0"), Some(0));
    }

    /// Verifies: REQ-CI-802. Technique: boundary. Oracle: round trip.
    #[test]
    fn why_nothing_was_measured_holds_any_text_on_one_line() {
        // Technique: boundary -- why holding the four characters a field
        // escapes. Oracle: the page's grammar: one line, a tab before why,
        // why escaped as a field is and read back as it was.
        let nothing = Measured::Nothing("a\tb\nc\\d\re".to_owned());
        let line = nothing.written();
        assert_eq!(line, "TESTD measured nothing\ta\\tb\\nc\\\\d\\re");
        assert_eq!(read(&line), Some(nothing));
    }

    /// Any reading, a unit's name as systemd writes one.
    pub(crate) fn a_reading() -> impl Strategy<Value = Measured> {
        let moment = any::<(u64, u64)>().prop_map(|(clock, processor)| at(clock, processor));
        prop_oneof![
            moment.clone().prop_map(Measured::Started),
            moment.prop_map(Measured::Ready),
            any::<u64>().prop_map(Measured::Units),
            ("[^ \\[\\p{Cc}]{1,24}", any::<u64>())
                .prop_map(|(unit, bytes)| Measured::Memory { unit, bytes }),
            "(?s).{0,32}".prop_map(Measured::Nothing),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-802. Technique: property. Oracle: round trip.
        #[test]
        fn every_reading_is_one_line_that_reads_back_as_itself(reading in a_reading()) {
            let line = reading.written();
            prop_assert!(!line.contains('\n'));
            prop_assert_eq!(read(&line), Some(reading));
        }

        /// Verifies: REQ-CI-802. Technique: property. Oracle: round trip.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_writes_back_the_same(
            line in "(TESTD measured )?\\PC*\t?\\PC*",
        ) {
            if let Some(reading) = read(&line) {
                prop_assert_eq!(read(&reading.written()), Some(reading));
            }
        }
    }
}
