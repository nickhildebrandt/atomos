// SPDX-License-Identifier: Apache-2.0

//! `ci/mutants-survived.tsv`: the mutants no test told from the code, a
//! row per file and mutation ([`crate::continuous::mutants::Mutant::key`]).
//! A row says how many mutants of that kind survived in the file, where
//! they stood when the run that found them ran -- `<line>:<column>`, a
//! space between two -- the day the row entered the table, and the
//! revision of that run, which the places are true at.
//!
//! It has no figure a rule sums (the coordinator, 2026-12-22): each part
//! of the mutants runs at its own revision as the code moves among the
//! parts, so that a count may rise with no new survivor. What holds it
//! instead is the lists' rules (CONTRIBUTING §10; decision 0259 §6;
//! archreview-r41 R41-3): a crate's rows the tree before held only leave,
//! a row new to the table entering as the import's find, seen on the day it
//! enters; and each crate and integrity level of the rows is carried by an
//! open roadmap row, named once in `ci/mutants-carriers.tsv`, so that no
//! carrier is marked built while its rows stand (CONTRIBUTING §7, "A mutant
//! that survives is a missing test"; roadmap M0.10). Critical code is the
//! exception (section 7a rule 11; roadmap M0.133): there a row's survivors
//! are counted by their distinct places, which two parts testing one place
//! at one revision do not raise, and a row of more distinct places than it
//! had is a find too, by the places it lacked. A survivor whose place the
//! code moved between two parts' revisions reads at both places, and so as
//! one more: a false find, which the next pass at one revision clears --
//! the cost accepted for critical code, where a survivor lost is worse.

use jiff::civil::Date;

use super::{Misread, day, line, revision, rows};

/// The table's path in the repository.
pub const PATH: &str = "ci/mutants-survived.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# The mutants of the workspace that survived its tests on the router's VM
# (decision 0059; CONTRIBUTING.md 7, \"A mutant that survives is a missing
# test\"), a row per file and mutation: the file; the mutation, as
# cargo-mutants names it; how many of it survived; where they stood, each
# <line>:<column>, at the revision of the run that found them; the day the
# row entered; and that revision. Written by `cargo xtask __continuous
# import` alone, from each part's newest run whose baseline passed and each
# block's scoped run: a mutant no newer run tested keeps its row. Each row
# is a task of the roadmap row ci/mutants-carriers.tsv names for its crate
# and integrity level: a test that tells the mutant from the code, or an
# entry in .cargo/mutants.toml saying why no test can. The rows the tree
# before held only leave; a row new to the table is a find, seen the day
# it enters (C-LISTS-2). The counts are no figure, as the parts of the
# mutants run at their own revisions and the code moves among them.
# kind: exceptions
# columns:\tpath\tmutation\tmutants\tat\tseen\trevision
# subjects:\tpath: path\tmutation: mutation in path
";

/// A row: the survivors of one mutation of one file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Survivor {
    /// The file.
    pub path: String,
    /// The mutation.
    pub mutation: String,
    /// How many survived.
    pub count: u32,
    /// Where each stood, line and column, at `revision`.
    pub at: Vec<(u32, u32)>,
    /// The day the row entered the table.
    pub seen: Date,
    /// The revision of the run that found them.
    pub revision: String,
}

impl Survivor {
    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        let at: Vec<String> = self
            .at
            .iter()
            .map(|(line, column)| format!("{line}:{column}"))
            .collect();
        line(
            &SURVIVORS_FORM,
            [
                &self.path,
                &self.mutation,
                &self.count.to_string(),
                &at.join(" "),
                &self.seen.to_string(),
                &self.revision,
            ],
        )
    }
}

/// The columns of a row, as [`HEADER`] declares them.
const SURVIVORS_FORM: atomos_tsv::Form<6> =
    atomos_tsv::Form::new(["path", "mutation", "mutants", "at", "seen", "revision"]);

/// The table `rows` make: its header, then each row, in order of file and
/// mutation.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a row's column no row may hold.
pub fn write(rows: &[Survivor]) -> Result<String, atomos_tsv::Unwritable> {
    let mut sorted = rows.to_vec();
    sorted.sort();
    let mut text = HEADER.to_owned();
    for row in &sorted {
        text.push_str(&row.line()?);
    }
    Ok(text)
}

/// A place, `<line>:<column>`, each a whole number from one.
fn place(text: &str) -> Option<(u32, u32)> {
    let (line, column) = text.split_once(':')?;
    let number = |digits: &str| {
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse::<u32>().ok())
            .flatten()
            .filter(|value| *value > 0)
    };
    Some((number(line)?, number(column)?))
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not six columns, a count that is no
/// whole number from one, places not that many, a day or a revision out
/// of its form.
pub fn read(text: &str) -> Result<Vec<Survivor>, Misread> {
    let mut survivors = Vec::new();
    for (line, [path, mutation, count, at, seen, run]) in rows(&SURVIVORS_FORM, text)? {
        let wrong = |why: &str| Misread {
            line,
            why: why.to_owned(),
        };
        let count = count
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| count.parse::<u32>().ok())
            .flatten()
            .filter(|count| *count > 0)
            .ok_or_else(|| wrong("a count that is no whole number from one"))?;
        let at: Vec<(u32, u32)> = at
            .split(' ')
            .map(place)
            .collect::<Option<_>>()
            .ok_or_else(|| wrong("a place that is not <line>:<column>"))?;
        if at.len() != count as usize {
            return Err(wrong("not a place for each survivor"));
        }
        survivors.push(Survivor {
            path: path.to_owned(),
            mutation: mutation.to_owned(),
            count,
            at,
            seen: day(seen, line)?,
            revision: revision(run, line)?,
        });
    }
    Ok(survivors)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{HEADER, Survivor, read, write};

    fn survivor(path: &str, count: u32) -> Survivor {
        Survivor {
            path: path.to_owned(),
            mutation: "replace < with <= in f".to_owned(),
            count,
            at: (1..=count).map(|line| (line, 5)).collect(),
            seen: "2026-12-09".parse().expect("a day"),
            revision: "d3e45266".to_owned(),
        }
    }

    /// Specification: the table written is its header and its rows in
    /// order, and reads as those rows.
    #[test]
    fn the_table_is_written_in_order_and_reads_as_its_rows() {
        let rows = vec![
            survivor("crates/b/src/x.rs", 2),
            survivor("crates/a/src/x.rs", 1),
        ];
        let text = write(&rows).expect("written");
        assert!(text.starts_with(HEADER));
        assert!(text.contains("# kind: exceptions\n"));
        // A row no line may hold is refused, never written.
        let mut tabbed = survivor("crates/c/src/x.rs", 1);
        tabbed.mutation = "replace\twith".to_owned();
        assert_eq!(
            write(&[tabbed]),
            Err(atomos_tsv::Unwritable::Separator("mutation"))
        );
        // The count is no figure a rule of the lists sums (`#` names one).
        assert!(text.contains("# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n"));
        assert!(!text.contains("\t#"));
        assert!(text.ends_with(
            "crates/b/src/x.rs\treplace < with <= in f\t2\t1:5 2:5\t2026-12-09\td3e45266\n"
        ));
        let mut sorted = rows;
        sorted.sort();
        assert_eq!(read(&text), Ok(sorted));
    }

    /// Partition of the rows out of form.
    #[test]
    fn a_row_out_of_form_is_named_with_why() {
        let why = |row: &str| read(row).expect_err(row).why;
        assert_eq!(
            why("a\tm\t0\t1:1\t2026-12-09\td3e45266"),
            "a count that is no whole number from one"
        );
        assert_eq!(
            why("a\tm\t+1\t1:1\t2026-12-09\td3e45266"),
            "a count that is no whole number from one"
        );
        assert_eq!(
            why("a\tm\t1\t1-1\t2026-12-09\td3e45266"),
            "a place that is not <line>:<column>"
        );
        assert_eq!(
            why("a\tm\t1\t0:1\t2026-12-09\td3e45266"),
            "a place that is not <line>:<column>"
        );
        assert_eq!(
            why("a\tm\t1\t1:x\t2026-12-09\td3e45266"),
            "a place that is not <line>:<column>"
        );
        assert_eq!(
            why("a\tm\t2\t1:1\t2026-12-09\td3e45266"),
            "not a place for each survivor"
        );
        assert!(why("a\tm\t1\t1:1\t2026-12-9\td3e45266").contains("no day"));
        assert!(why("a\tm\t1\t1:1\t2026-12-09\td3e4").contains("no revision"));
        assert_eq!(
            why("a\tm\t1"),
            "has no column `at`: write it, a tab before it"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): any rows, written, read as themselves.
        #[test]
        fn any_rows_written_read_as_themselves(
            rows in proptest::collection::vec(
                ("crates/[a-z]{1,8}/src/[a-z]{1,8}\\.rs", "[ -~]{1,40}", 1u32..5, 1u32..9999),
                0..12,
            ),
        ) {
            prop_assume!(rows.iter().all(|(_, mutation, _, _)| mutation.trim() == mutation.as_str()));
            let rows: Vec<Survivor> = rows
                .into_iter()
                .map(|(path, mutation, count, line)| Survivor {
                    path,
                    mutation,
                    count,
                    at: (0..count).map(|offset| (line + offset, 1)).collect(),
                    seen: "2026-12-22".parse().expect("a day"),
                    revision: "73472ece".to_owned(),
                })
                .collect();
            let mut sorted = rows.clone();
            sorted.sort();
            prop_assert_eq!(read(&write(&rows).expect("written")), Ok(sorted));
        }
    }
}
