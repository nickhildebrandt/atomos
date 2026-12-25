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
//! - [`regressions`], `ci/fuzz-regressions.tsv`: each input whose
//!   regression is a unit test, and that test -- the one of the five a
//!   person writes; [`super::import`] writes the other four alone;
//! - [`sanitizers`], `ci/sanitizer-finds.tsv`: each report of the
//!   sanitizers' newest runs, a row of Rust's code a task, one of a C
//!   library's said with no verdict.
//!
//! Each says in its header what it is, its kind and its columns, then a
//! row a line, a tab between two columns. They are the interface: what
//! reads them reads this form, and no other. Two readers are to come, and
//! neither reads them yet: the dashboard (the coordinator's `gen.py`) and
//! a release's `outstanding` (01-cirust7); and the rule that holds every
//! list of `ci/` to such a header (01-standardsdebt's C-LISTS-2) has not
//! landed either.

pub mod crashes;
pub mod jobs;
pub mod regressions;
pub mod sanitizers;
pub mod survivors;

use jiff::Timestamp;
use jiff::civil::Date;

/// A row out of its table's form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct Misread {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// The rows of a table's `text`, each its line's number and its `N`
/// fields; a line beginning `#` and an empty line are none.
///
/// # Errors
///
/// The first row with another number of fields, or an empty one.
fn rows<const N: usize>(text: &str) -> Result<Vec<(usize, [&str; N])>, Misread> {
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let wrong = |why: String| Misread {
            line: index + 1,
            why,
        };
        let row = <[&str; N]>::try_from(fields.as_slice())
            .map_err(|_| wrong(format!("{} fields, where a row has {N}", fields.len())))?;
        if row.iter().any(|field| field.is_empty()) {
            return Err(wrong("an empty field".to_owned()));
        }
        if row.iter().any(|field| {
            field
                .chars()
                .any(|character| character.is_control() || !character.is_ascii())
        }) {
            return Err(wrong(
                "a control character or one beyond ASCII, which no field holds".to_owned(),
            ));
        }
        rows.push((index + 1, row));
    }
    Ok(rows)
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

/// A day as the tables write it, `YYYY-MM-DD`.
fn day(text: &str, line: usize) -> Result<Date, Misread> {
    (text.len() == 10)
        .then(|| text.parse::<Date>().ok())
        .flatten()
        .ok_or_else(|| Misread {
            line,
            why: format!("{text:?} is no day written YYYY-MM-DD"),
        })
}

/// A time as the tables write it, `YYYY-MM-DDTHH:MM:SSZ`.
fn time(text: &str, line: usize) -> Result<Timestamp, Misread> {
    (text.len() == 20 && text.ends_with('Z'))
        .then(|| text.parse::<Timestamp>().ok())
        .flatten()
        .ok_or_else(|| Misread {
            line,
            why: format!("{text:?} is no time written YYYY-MM-DDTHH:MM:SSZ"),
        })
}

/// `time` as the tables write it.
#[must_use]
pub fn written(time: Timestamp) -> String {
    time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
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
    use super::{day, field, revision, rows, time, written};

    /// Partition of a table's lines: comments and empty lines none, a row
    /// of its columns, a row of more or fewer or with an empty one refused.
    #[test]
    fn a_table_s_rows_are_its_lines_of_its_columns() {
        let text = "# a header\n\na\tb\n# more\nc\td\n";
        let read = rows::<2>(text).expect("read");
        assert_eq!(read, vec![(3, ["a", "b"]), (5, ["c", "d"])]);
        assert_eq!(
            rows::<2>("a\tb\tc\n").expect_err("three").why,
            "3 fields, where a row has 2"
        );
        assert_eq!(rows::<2>("a\t\n").expect_err("empty").why, "an empty field");
        for refused in ["a\tb\rc", "a\u{e4}\tb", "a\tb\u{7}"] {
            assert!(
                rows::<2>(refused)
                    .expect_err(refused)
                    .why
                    .starts_with("a control character"),
                "{refused:?}"
            );
        }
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

    /// Specification of the days, times and revisions the tables write.
    #[test]
    fn days_times_and_revisions_are_read_as_written() {
        assert_eq!(
            day("2026-12-22", 1).expect("a day").to_string(),
            "2026-12-22"
        );
        assert!(day("2026-12-2", 1).is_err());
        assert!(day("2026-13-22", 1).is_err());
        let when = time("2026-12-22T11:03:59Z", 1).expect("a time");
        assert_eq!(written(when), "2026-12-22T11:03:59Z");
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
}
