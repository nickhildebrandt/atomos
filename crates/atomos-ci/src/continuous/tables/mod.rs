// SPDX-License-Identifier: Apache-2.0

//! The tables the router's finds are returned in, tracked in `ci/`
//! (decision 0059: "results are mirrored back continuously and shown in
//! the dashboard; a new find counts as loudly as a red test"):
//!
//! - [`survivors`], `ci/mutants-survived.tsv`: the mutants no test told
//!   from the code, a row per file and mutation; a row the table did not
//!   list is the find, and each row a task -- no count of them is a figure
//!   (CONTRIBUTING §7), as parts of the code tested at different revisions
//!   count one mutation's instances more than once;
//! - [`crashes`], `ci/fuzz-crashes.tsv`: each input that crashes a fuzz
//!   target on the revision imported at, kept among the router's results
//!   until its fix moves it into the target's corpus, the regression
//!   stage 2 replays, or a unit test holds it;
//! - [`jobs`], `ci/continuous-jobs.tsv`: each job's last good run and its
//!   newest, so that a reader of the tables can say a job that stopped
//!   working, not merely one that found nothing;
//! - [`scores`], `ci/mutation-scores.tsv`: each crate's mutation score
//!   from its newest complete pass, which only ever rises -- a fall is a
//!   find;
//! - [`modules`], `ci/mutation-module-scores.tsv`: the score of each
//!   module the specification levels apart from its crate, held to its
//!   level -- a major module's only ever rises;
//! - [`regressions`], `ci/fuzz-regressions.tsv`: each input whose
//!   regression is a unit test, and that test -- the one of the five a
//!   person writes; [`super::import`] writes the other four alone;
//! - [`sanitizers`], `ci/sanitizer-finds.tsv`: each report of the
//!   sanitizers' newest runs, a row of Rust's code a task, one of a C
//!   library's said with no verdict.
//!
//! Each says in its header what it is, its kind and its columns, then a
//! row a line, a tab between two columns. They are the interface: what
//! reads them reads this form, and no other. The watch reads [`jobs`]
//! ([`super::watch`]); two readers are to come: the dashboard (the
//! coordinator's `gen.py`) and a release's `outstanding` (01-cirust7).

pub mod crashes;
pub mod jobs;
pub mod modules;
pub mod regressions;
pub mod sanitizers;
pub mod scores;
pub mod survivors;

use std::fmt;
use std::time::SystemTime;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use jiff::tz::Offset;

/// A row out of its table's form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct Misread {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// The rows of a table's `text` in its `form`, each its line's number and
/// its `N` fields; a line beginning `#` and a blank line are none.
///
/// # Errors
///
/// The first row out of its form -- a column missing, empty or one too
/// many -- or with a control character or one beyond ASCII.
fn rows<'t, const N: usize>(
    form: &atomos_tsv::Form<N>,
    text: &'t str,
) -> Result<Vec<(usize, [&'t str; N])>, Misread> {
    let mut rows = Vec::new();
    for row in form.rows(text) {
        let row = row.map_err(|refused| Misread {
            line: refused.line,
            why: atomos_error::said(&refused.misfit),
        })?;
        if row.values.iter().any(|field| {
            field
                .chars()
                .any(|character| character.is_control() || !character.is_ascii())
        }) {
            return Err(Misread {
                line: row.line,
                why: "a control character or one beyond ASCII, which no field holds".to_owned(),
            });
        }
        rows.push((row.line, row.values));
    }
    Ok(rows)
}

/// `values` as a line of a table in its `form`, its end included, which
/// [`rows`] reads back as they are.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a field no row may hold.
fn line<const N: usize>(
    form: &atomos_tsv::Form<N>,
    values: [&str; N],
) -> Result<String, atomos_tsv::Unwritable> {
    let mut line = form.write(values)?;
    line.push('\n');
    Ok(line)
}

/// `text` as one field of a row: every control character, a tab and a
/// line's end among them, a space; every character beyond ASCII written
/// as its escape, `\u{e4}`, as every text of the repository is ASCII
/// (CONTRIBUTING §1); and no more than `most` characters.
#[must_use]
pub fn field(text: &str, most: usize) -> String {
    let said: String = text
        .chars()
        .flat_map(|character| {
            let written: String = if character.is_control() {
                " ".to_owned()
            } else if character.is_ascii() {
                character.to_string()
            } else {
                character.escape_unicode().to_string()
            };
            written.chars().collect::<Vec<char>>()
        })
        .take(most)
        .collect();
    let said = said.trim();
    if said.is_empty() {
        "-".to_owned()
    } else {
        said.to_owned()
    }
}

/// A day as the tables write it, `YYYY-MM-DD`, and in no other spelling.
fn day(text: &str, line: usize) -> Result<Date, Misread> {
    text.parse::<Date>()
        .ok()
        .filter(|day| day.to_string() == text)
        .ok_or_else(|| Misread {
            line,
            why: format!("{text:?} is no day written YYYY-MM-DD"),
        })
}

/// A time as the tables write it, a [`Second`].
fn time(text: &str, line: usize) -> Result<Second, Misread> {
    Second::read(text).ok_or_else(|| Misread {
        line,
        why: format!("{text:?} is no time written YYYY-MM-DDTHH:MM:SSZ, a whole second of UTC"),
    })
}

/// A second of UTC: an instant to the whole second, the one precision a
/// time of the tables and of the campaigns' record holds
/// ([`super::campaigns`]), and of the CI's other records of when a thing
/// happened -- a hardware run's end in its machine's trend, a release
/// build's start and end in its provenance. Written as jiff writes an
/// instant to the second, RFC 3339's `YYYY-MM-DDTHH:MM:SSZ`, and read only
/// as it is written -- a fraction, an offset or another of ISO 8601's forms
/// is refused, never rounded. A time that comes finer, cargo-mutants' end
/// of a run or the clock's, becomes a second where it enters
/// ([`Second::containing`]), so that a row holds what its line says and
/// reads back as itself. Its years are jiff's, -9999 to 9999; one before
/// 0000, which no table holds and RFC 3339 has no form for, is written and
/// read as jiff writes it, with its sign and six digits
/// (`-000001-06-01T00:00:00Z`), the one exception REQ-CI-6082 and docs/ci.md
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Second(Timestamp);

/// The first moment RFC 3339 writes, the year 0000's first: four digits of
/// a year write none before it.
const FIRST_OF_RFC_3339: DateTime = jiff::civil::date(0, 1, 1).at(0, 0, 0, 0);

impl Second {
    /// The second `instant` falls in: its fraction dropped, toward the
    /// past.
    #[must_use]
    pub fn containing(instant: Timestamp) -> Self {
        let whole = instant.as_second() - i64::from(instant.subsec_nanosecond() < 0);
        // jiff's earliest instant begins a second, so that the second of
        // every instant it holds is one it holds too: the earliest, itself
        // a whole second, is never taken.
        Self(Timestamp::from_second(whole).unwrap_or(Timestamp::MIN))
    }

    /// The second the system's clock is in now ([`Second::of_clock`]).
    #[must_use]
    pub fn now() -> Self {
        Self::of_clock(SystemTime::now())
    }

    /// The second a reading `clock` of the system's clock falls in, held
    /// within the seconds RFC 3339 writes, from 0000-01-01T00:00:00Z to
    /// jiff's last instant, 9999-12-30T22:00:00Z: a reading before the first
    /// is held at the first, and one after the last at the last. So a record
    /// of when a thing happened -- a release's provenance, a hardware run's
    /// end, a campaign's -- is written in RFC 3339's four digits of a year
    /// whatever the clock says, never the panic jiff's own `Timestamp::now`
    /// answers a clock beyond its instants with.
    #[must_use]
    pub fn of_clock(clock: SystemTime) -> Self {
        // The year 0000 is one of jiff's instants: the fallback is never taken.
        let first = Offset::UTC
            .to_timestamp(FIRST_OF_RFC_3339)
            .unwrap_or(Timestamp::MIN);
        let beyond = if clock < SystemTime::UNIX_EPOCH {
            first
        } else {
            Timestamp::MAX
        };
        let instant = Timestamp::try_from(clock).unwrap_or(beyond);
        Self::containing(instant.clamp(first, Timestamp::MAX))
    }

    /// The second `text` is, where it is written as a second is written
    /// and in no other spelling; or none. Read by jiff's reader of an
    /// instant, the writer's own grammar, and held to the very text the
    /// writer writes of what it read.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let second = Self::containing(text.parse().ok()?);
        (second.to_string() == text).then_some(second)
    }

    /// The instant it begins at.
    #[must_use]
    pub fn instant(self) -> Timestamp {
        self.0
    }
}

impl fmt::Display for Second {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // jiff's instant to the precision of a second: no fraction.
        write!(formatter, "{:.0}", self.0)
    }
}

/// A revision: seven to forty hexadecimal digits, as Git abbreviates a
/// commit's name.
fn revision(text: &str, line: usize) -> Result<String, Misread> {
    if super::is_revision(text) {
        Ok(text.to_owned())
    } else {
        Err(Misread {
            line,
            why: format!("{text:?} is no revision of seven to forty hexadecimal digits"),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{Second, day, field, line, revision, rows, time};

    fn at(text: &str) -> Timestamp {
        text.parse().expect("a time")
    }

    /// Partition of a table's lines: comments and empty lines none, a row
    /// of its columns, a row of more or fewer or with an empty one refused.
    #[test]
    fn a_table_s_rows_are_its_lines_of_its_columns() {
        const FORM: atomos_tsv::Form<2> = atomos_tsv::Form::new(["one", "two"]);
        let text = "# a header\n\na\tb\n# more\nc\td\n";
        let read = rows(&FORM, text).expect("read");
        assert_eq!(read, vec![(3, ["a", "b"]), (5, ["c", "d"])]);
        assert_eq!(
            rows(&FORM, "a\tb\tc\n").expect_err("three").why,
            "has more columns than its 2, from `c` on"
        );
        assert_eq!(
            rows(&FORM, "a\t\n").expect_err("empty").why,
            "has the column `two` empty: every row writes every column"
        );
        assert_eq!(
            rows(&FORM, "a\tb\rc").expect_err("a carriage return").why,
            "has a carriage return in the column `two`: a column holds no line's end"
        );
        for refused in ["a\u{e4}\tb", "a\tb\u{7}"] {
            assert!(
                rows(&FORM, refused)
                    .expect_err(refused)
                    .why
                    .starts_with("a control character"),
                "{refused:?}"
            );
        }
        assert_eq!(line(&FORM, ["a", "b c"]), Ok("a\tb c\n".to_owned()));
        assert_eq!(
            line(&FORM, ["a", ""]),
            Err(atomos_tsv::Unwritable::Empty("two"))
        );
    }

    /// Boundaries of a field: control characters become spaces, the text
    /// is cut at its bound, and nothing at all is `-`.
    #[test]
    fn a_field_is_one_line_of_at_most_its_bound() {
        assert_eq!(field("a\tb\nc", 10), "a b c");
        assert_eq!(field("abcdef", 3), "abc");
        assert_eq!(field(" \n ", 5), "-");
        assert_eq!(field("Gr\u{fc}\u{df}e", 40), "Gr\\u{fc}\\u{df}e");
        assert_eq!(field("\u{fc}", 3), "\\u{");
    }

    /// Verifies: REQ-CI-6082. Technique: partition. Oracle: specification.
    /// The days, times and revisions the tables write read as written; a
    /// day, a time or a revision out of its form is refused.
    #[test]
    fn days_times_and_revisions_are_read_as_written() {
        assert_eq!(
            day("2026-12-22", 1).expect("a day").to_string(),
            "2026-12-22"
        );
        assert!(day("2026-12-2", 1).is_err());
        assert!(day("2026-13-22", 1).is_err());
        let when = time("2026-12-22T11:03:59Z", 1).expect("a time");
        assert_eq!(when.to_string(), "2026-12-22T11:03:59Z");
        assert_eq!(when.instant(), at("2026-12-22T11:03:59Z"));
        assert!(time("2026-12-22T11:03:59+00:00", 1).is_err());
        assert!(time("2026-12-22T25:03:59Z", 1).is_err());
        assert_eq!(revision("73472ece", 1).expect("a revision"), "73472ece");
        assert!(revision("73472", 1).is_err());
        assert!(
            revision("73472ecX", 4)
                .expect_err("not hex")
                .why
                .contains("73472ecX")
        );
    }

    /// Verifies: REQ-CI-6082. Technique: partition. Oracle: specification.
    /// Each class of a time spelt otherwise than the tables write it is
    /// refused at its line, its text named: a fraction of a second in ISO
    /// 8601's basic form, as long as the tables' own spelling, with a comma
    /// or a point (the finds of `read_continuous_tables`, roadmap M0.439), and
    /// in the extended form; the basic form whole; a lower-case designator,
    /// a space; an expanded year; a leap second; no seconds; an annotation;
    /// a civil time beyond jiff's last or before its first instant. A day
    /// in another spelling likewise.
    #[test]
    fn a_time_with_a_fraction_or_in_another_spelling_is_refused_at_its_line() {
        for refused in [
            "2156-12-22T023142,1Z",
            "2046-12-25T055027.1Z",
            "9046-02-22T074024,1Z",
            "2026-12-22T11:03:59.1Z",
            "2026-12-22T11:03:59,000Z",
            "2026-12-22T11:03:59.139611141Z",
            "20261222T110359Z",
            "2026-12-22t11:03:59Z",
            "2026-12-22T11:03:59z",
            "2026-12-22 11:03:59Z",
            "+002026-12-22T11:03:59Z",
            "2026-12-22T11:03:60Z",
            "2026-12-22T11:03Z",
            "2026-12-22T11:03:59Z[UTC]",
            "9999-12-31T00:00:00Z",
            "-9999-01-01T00:00:00Z",
        ] {
            let misread = time(refused, 7).expect_err(refused);
            assert_eq!(misread.line, 7, "{refused}");
            assert_eq!(
                misread.why,
                format!(
                    "{refused:?} is no time written YYYY-MM-DDTHH:MM:SSZ, \
                     a whole second of UTC"
                )
            );
        }
        for refused in ["20261222", "+002026-12-22", "2026-12-22T00", "2026-12-22Z"] {
            let misread = day(refused, 3).expect_err(refused);
            assert_eq!(
                (misread.line, misread.why),
                (3, format!("{refused:?} is no day written YYYY-MM-DD"))
            );
        }
    }

    /// Verifies: REQ-CI-6082. Technique: boundary. Oracle: specification.
    /// A time finer than a second becomes the second it falls in: at a
    /// second's start and its last nanosecond, toward the past on both sides
    /// of 1970, and at the first and the last instant jiff holds -- each
    /// second written as it reads, the first with its year's sign.
    #[test]
    fn an_instant_is_taken_to_the_second_it_falls_in() {
        let second = |text: &str| Second::containing(at(text)).to_string();
        assert_eq!(
            second("2026-12-09T06:06:29.139611141Z"),
            "2026-12-09T06:06:29Z"
        );
        assert_eq!(
            second("2026-12-09T06:06:29.999999999Z"),
            "2026-12-09T06:06:29Z"
        );
        assert_eq!(second("2026-12-09T06:06:29Z"), "2026-12-09T06:06:29Z");
        assert_eq!(second("1969-12-31T23:59:59.5Z"), "1969-12-31T23:59:59Z");
        let first = Second::containing(Timestamp::MIN);
        assert_eq!(first.instant(), Timestamp::MIN);
        assert_eq!(first.to_string(), "-009999-01-02T01:59:59Z");
        assert_eq!(Second::read(&first.to_string()), Some(first));
        let last = Second::containing(Timestamp::MAX);
        assert_eq!(last.to_string(), "9999-12-30T22:00:00Z");
        assert_eq!(last.instant().as_second(), Timestamp::MAX.as_second());
        assert_eq!(Second::read(&last.to_string()), Some(last));
    }

    /// Verifies: REQ-CI-6082. Technique: boundary. Oracle: specification.
    /// A year before 0000, the one exception the requirement names, is
    /// written and read with its sign as jiff writes it -- a time and a day
    /// in the year 1 BCE, each year six digits wide after its sign -- and
    /// nothing else of it reads: neither three nor four digits after the
    /// sign.
    #[test]
    fn a_year_before_0000_is_written_and_read_with_its_sign() {
        let second = time("-000001-06-01T00:00:00Z", 1).expect("a signed year");
        assert_eq!(second.to_string(), "-000001-06-01T00:00:00Z");
        assert_eq!(second.instant(), at("-000001-06-01T00:00:00Z"));
        assert!(time("-001-06-01T00:00:00Z", 1).is_err());
        assert!(time("-0001-06-01T00:00:00Z", 1).is_err());
        assert_eq!(
            day("-000001-06-01", 1).expect("a signed year").to_string(),
            "-000001-06-01"
        );
        assert!(day("-0001-06-01", 1).is_err());
    }

    /// The first second of the year 0, the first four digits of a year
    /// write.
    const FIRST: i64 = -62_167_219_200;

    /// The last second a [`Timestamp`] holds: 9999-12-30T22:00:00Z.
    const LAST: i64 = 253_402_207_200;

    /// The second `seconds` after the epoch.
    fn second_at(seconds: i64) -> Second {
        Second::containing(Timestamp::from_second(seconds).expect("a moment jiff holds"))
    }

    /// The seconds since 1970 RFC 3339's text `text` names in UTC, read by
    /// jiff's parser of RFC 3339 (its Temporal grammar, of which RFC 3339
    /// is a part) into its date, its time and its offset and counted from
    /// the civil epoch -- not through the instant the writer writes; none
    /// for a text it refuses, or one whose offset is not `Z`.
    fn rfc_3339(text: &str) -> Option<i64> {
        let pieces = jiff::fmt::temporal::Pieces::parse(text).ok()?;
        if !matches!(
            pieces.offset(),
            Some(jiff::fmt::temporal::PiecesOffset::Zulu)
        ) {
            return None;
        }
        let civil = pieces.date().to_datetime(pieces.time()?);
        let epoch = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
        Some(civil.duration_since(epoch).as_secs())
    }

    /// Verifies: REQ-CI-6090. Technique: boundary. Oracle: specification
    /// (RFC 3339's years, 0000 to 9999, of which jiff's instants hold all
    /// but the last day's last hours; the clock's epoch). A reading of the
    /// clock is the second it is in; one beyond jiff's instants on either
    /// side, and one of jiff's before the year 0000, is held at the nearer
    /// end RFC 3339 writes; and the clock read now is a second between the
    /// readings around it.
    #[test]
    fn a_clock_is_held_within_the_seconds_rfc_3339_writes() {
        let epoch = SystemTime::UNIX_EPOCH;
        let far = std::time::Duration::MAX / 4;
        let held = |clock: SystemTime| Second::of_clock(clock).to_string();
        let clock = |instant: Timestamp| SystemTime::try_from(instant).expect("a clock's reading");
        assert_eq!(held(epoch), "1970-01-01T00:00:00Z");
        assert_eq!(
            held(epoch.checked_add(far).expect("a clock far ahead")),
            "9999-12-30T22:00:00Z"
        );
        assert_eq!(
            held(epoch.checked_sub(far).expect("a clock far behind")),
            "0000-01-01T00:00:00Z"
        );
        assert_eq!(held(clock(Timestamp::MIN)), "0000-01-01T00:00:00Z");
        let first = at("0000-01-01T00:00:00Z");
        assert_eq!(held(clock(first)), "0000-01-01T00:00:00Z");
        assert_eq!(
            held(clock(first - jiff::SignedDuration::from_nanos(1))),
            "0000-01-01T00:00:00Z"
        );
        assert_eq!(held(clock(Timestamp::MAX)), "9999-12-30T22:00:00Z");
        let before = Second::containing(Timestamp::now());
        let now = Second::now();
        let after = Second::containing(Timestamp::now());
        assert!(before <= now && now <= after, "{now}");
    }

    /// Verifies: REQ-CI-6090. Technique: boundary. Oracle: specification
    /// (RFC 3339's form, which writes four digits of a year and a second
    /// without its fraction where none is asked; POSIX time: the epoch, the
    /// leap days of the rules of 4 and 400 and the day a century's rule of
    /// 100 ends February on, the last second a signed 32-bit count holds
    /// and the one after, the turn of a year, the first second four digits
    /// of a year write, and the last second a `Timestamp` holds; `date -u
    /// -d @<seconds>`). What the hardware trend and a release's provenance
    /// write.
    #[test]
    fn the_calendar_s_edges_are_written_as_rfc_3339_names_them() {
        for (seconds, text) in [
            (FIRST, "0000-01-01T00:00:00Z"),
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (1_709_208_000, "2024-02-29T12:00:00Z"),
            (1_797_914_383, "2026-12-22T04:39:43Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (1_798_761_600, "2027-01-01T00:00:00Z"),
            (2_147_483_647, "2038-01-19T03:14:07Z"),
            (2_147_483_648, "2038-01-19T03:14:08Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (LAST, "9999-12-30T22:00:00Z"),
        ] {
            assert_eq!(second_at(seconds).to_string(), text, "{seconds}");
            assert_eq!(rfc_3339(text), Some(seconds), "{text}");
        }
        // A second is written whole, its fraction left out.
        assert_eq!(
            Second::containing(Timestamp::new(0, 999_999_999).expect("a moment")).to_string(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(Timestamp::MAX.as_second(), LAST);
        // The oracle reads UTC alone.
        assert_eq!(rfc_3339("1970-01-01T01:00:00+01:00"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6082. Technique: property. Oracle: relation
        /// (round trip). Any instant jiff holds becomes a second no later
        /// than it and less than a second before it, whose text reads as
        /// that second.
        #[test]
        fn every_instant_s_second_reads_as_written(
            nanosecond in Timestamp::MIN.as_nanosecond()..=Timestamp::MAX.as_nanosecond(),
        ) {
            let instant = Timestamp::from_nanosecond(nanosecond).expect("in range");
            let second = Second::containing(instant);
            prop_assert_eq!(second.instant().subsec_nanosecond(), 0);
            prop_assert!(second.instant() <= instant);
            prop_assert!(
                instant.as_nanosecond() - second.instant().as_nanosecond() < 1_000_000_000
            );
            prop_assert_eq!(Second::read(&second.to_string()), Some(second));
        }

        /// Verifies: REQ-CI-6082. Technique: differential. Oracle: reference
        /// (jiff's reader of RFC 3339, which the tables' spelling is a form
        /// of). The second of any instant of RFC 3339's years, 0000 to 9999,
        /// is written as text that RFC 3339's reader reads as that very
        /// second.
        #[test]
        fn a_second_s_spelling_is_rfc_3339_of_the_same_instant(
            nanosecond in at("0000-01-01T00:00:00Z").as_nanosecond()
                ..=Timestamp::MAX.as_nanosecond(),
        ) {
            let second =
                Second::containing(Timestamp::from_nanosecond(nanosecond).expect("in range"));
            prop_assert_eq!(second.to_string().parse::<Timestamp>().ok(), Some(second.instant()));
        }

        /// Verifies: REQ-CI-6082. Technique: property. Oracle: specification.
        /// A second spelt every way ISO 8601 and RFC 3339 allow and a few
        /// they do not -- the basic form, a lower-case designator or a
        /// space, a fraction with a point or a comma, an offset or none, an
        /// expanded year, a leap second -- reads only where it is spelt as
        /// the tables write it, and then as that very text.
        #[test]
        fn a_second_reads_only_in_its_one_spelling(
            year in 0i16..=9999,
            month in 1u8..=12,
            day_of_month in 1u8..=28,
            hour in 0u8..=23,
            minute in 0u8..=59,
            second in 0u8..=60,
            extended_date: bool,
            extended_time: bool,
            designator in prop::sample::select(vec!["T", "t", " "]),
            fraction in prop::option::of("[.,][0-9]{1,9}"),
            zone in prop::sample::select(vec!["Z", "z", "+00:00", "+0000", "-00:00", "+01:00", ""]),
            sign in prop::sample::select(vec!["", "+00"]),
        ) {
            let date_separator = if extended_date { "-" } else { "" };
            let time_separator = if extended_time { ":" } else { "" };
            let fraction = fraction.unwrap_or_default();
            let text = format!(
                "{sign}{year:04}{date_separator}{month:02}{date_separator}{day_of_month:02}\
                 {designator}{hour:02}{time_separator}{minute:02}{time_separator}{second:02}\
                 {fraction}{zone}"
            );
            let spelt_as_written = extended_date
                && extended_time
                && designator == "T"
                && fraction.is_empty()
                && zone == "Z"
                && sign.is_empty()
                && second < 60;
            prop_assert_eq!(
                time(&text, 1).map(|read| read.to_string()).ok(),
                spelt_as_written.then(|| text.clone())
            );
        }

        /// Verifies: REQ-CI-6082. Technique: property. Oracle: specification.
        /// A day reads only where it is spelt `YYYY-MM-DD`, and then as that
        /// very text: not in the basic form, with an expanded year, or with a
        /// time or a zone after it.
        #[test]
        fn a_day_reads_only_in_its_one_spelling(
            year in 0i16..=9999,
            month in 1u8..=12,
            day_of_month in 1u8..=28,
            extended: bool,
            sign in prop::sample::select(vec!["", "+00"]),
            after in prop::sample::select(vec!["", "T00", "T00:00:00", "Z"]),
        ) {
            let separator = if extended { "-" } else { "" };
            let text = format!(
                "{sign}{year:04}{separator}{month:02}{separator}{day_of_month:02}{after}"
            );
            let spelt_as_written = extended && sign.is_empty() && after.is_empty();
            prop_assert_eq!(
                day(&text, 1).map(|read| read.to_string()).ok(),
                spelt_as_written.then(|| text.clone())
            );
        }

        /// Verifies: REQ-CI-6090. Technique: property, metamorphic. Oracle:
        /// specification (RFC 3339: the text written is read by jiff's
        /// parser of RFC 3339 as the very second, counted from the civil
        /// epoch, over every second from the year 0 to the last a
        /// `Timestamp` holds; each in the one width, its seconds the
        /// instant's) and relation (the next second, the same day's next or
        /// the next day's first, is written after it).
        #[test]
        fn every_second_written_is_read_by_rfc_3339_as_itself(seconds in FIRST..LAST) {
            let written = second_at(seconds).to_string();
            prop_assert_eq!(written.len(), 20);
            prop_assert_eq!(&written[17..19], format!("{:02}", seconds.rem_euclid(60)));
            prop_assert_eq!(rfc_3339(&written), Some(seconds));
            prop_assert!(written < second_at(seconds + 1).to_string());
        }
    }
}
