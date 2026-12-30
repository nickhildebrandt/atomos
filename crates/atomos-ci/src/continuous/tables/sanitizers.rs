// SPDX-License-Identifier: Apache-2.0

//! `ci/sanitizer-finds.tsv`: each report a sanitizer's newest run made
//! ([`crate::sanitizers`]) -- the sanitizer; what it reports, as the
//! runtime names it (`heap-use-after-free`, `data race`); where, the
//! culprit's `<file>:<line>` or its library; whose code that is, `rust` --
//! atomos's or a Rust crate's, a find -- or `foreign`, a C library's, which
//! the sanitizer does not see into and which gets no verdict (decision 0259
//! §10); the unit whose programs reported it, a crate or `fuzz/<target>`;
//! the day it was first imported; the revision it was last reported at;
//! and the runtime's summary. A row of `rust` code is a task, as a fuzz
//! crash is (decision 0059): its fix brings an entry of the escape ledger
//! (`docs/escapes.md`) and a regression test at its class, named in
//! `ci/sanitizer-regressions.tsv` ([`Regression`]); a run that no longer
//! reports it takes the row off only once that test is there -- a race
//! that did not happen in one run, or a find whose line moved, is not
//! fixed. A row of `foreign` code goes once a run reports it no more.
//!
//! The same form is the run's own `finds.tsv`, which the job writes among
//! the results once it judged its reports, `seen` the day the run ended:
//! one form, one reader, from the job to the repository.

use jiff::civil::Date;

use super::{Misread, day, line, regressions, revision, rows};
use crate::sanitizers::selection::Sanitizer;

/// The table's path in the repository.
pub const PATH: &str = "ci/sanitizer-finds.tsv";

/// The path of the list of the finds' regression tests, written by
/// whoever writes the test.
pub const REGRESSIONS: &str = "ci/sanitizer-regressions.tsv";

/// The file a run's directory holds its judged reports in, in the table's
/// form.
pub const FINDS: &str = "finds.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# The reports of the sanitizers' newest runs on the router's VM (decision
# 0259 10; CONTRIBUTING.md 2): the sanitizer, address or thread; what it
# reports, as its runtime names it; where, the culprit's <file>:<line> or
# its library; whose code that is, rust -- atomos's or a Rust crate's, a
# find -- or foreign, a C library's, said with no verdict; the unit whose
# programs reported it, a crate or fuzz/<target>; the day it was first
# imported; the revision it was last reported at; and the runtime's
# summary. Written by `cargo xtask __continuous import` alone. Each rust
# row is a task: its fix brings an entry of docs/escapes.md and a
# regression test at its class, named in ci/sanitizer-regressions.tsv; a
# run that reports it no more takes the row off once that test is there.
# kind: exceptions
# columns:\tsanitizer\tkind\tplace\tcode\tunit\tseen\trevision\tsays
";

/// The most characters of a kind, a place or a unit a row keeps.
pub const NAME: usize = 200;

/// The most characters of a summary a row keeps.
pub const SAYS: usize = 300;

/// Whose code a report's culprit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Code {
    /// atomos's or a Rust crate's: a find.
    Rust,
    /// A C library's, which the sanitizer does not see into: no verdict.
    Foreign,
}

impl Code {
    /// The word the table writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Foreign => "foreign",
        }
    }
}

/// A row: a report of a sanitizer's run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Find {
    /// The sanitizer.
    pub sanitizer: Sanitizer,
    /// What it reports, as the runtime names it.
    pub kind: String,
    /// Where: the culprit's `<file>:<line>`, or its library.
    pub place: String,
    /// Whose code that is.
    pub code: Code,
    /// The unit whose programs reported it.
    pub unit: String,
    /// The day it was first imported -- in a run's own file, the day the
    /// run ended.
    pub seen: Date,
    /// The revision it was last reported at.
    pub revision: String,
    /// The runtime's summary.
    pub says: String,
}

impl Find {
    /// What names the report across runs: its sanitizer, kind, place and
    /// unit.
    #[must_use]
    pub fn key(&self) -> (Sanitizer, &str, &str, &str) {
        (self.sanitizer, &self.kind, &self.place, &self.unit)
    }

    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        line(
            &FINDS_FORM,
            [
                self.sanitizer.word(),
                &self.kind,
                &self.place,
                self.code.word(),
                &self.unit,
                &self.seen.to_string(),
                &self.revision,
                &self.says,
            ],
        )
    }
}

/// The columns of a find's row, as [`HEADER`] declares them.
const FINDS_FORM: atomos_tsv::Form<8> = atomos_tsv::Form::new([
    "sanitizer",
    "kind",
    "place",
    "code",
    "unit",
    "seen",
    "revision",
    "says",
]);

/// The columns of a regression's row, as [`REGRESSIONS`]' header declares
/// them.
const REGRESSIONS_FORM: atomos_tsv::Form<6> =
    atomos_tsv::Form::new(["sanitizer", "kind", "place", "unit", "test", "why"]);

/// The table `rows` make: its header, then each row, in order of
/// sanitizer, kind, place and unit.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a row's column no row may hold.
pub fn write(rows: &[Find]) -> Result<String, atomos_tsv::Unwritable> {
    let mut sorted = rows.to_vec();
    sorted.sort();
    let mut text = HEADER.to_owned();
    for row in &sorted {
        text.push_str(&row.line()?);
    }
    Ok(text)
}

/// Why a row's sanitizer is refused.
const NO_SANITIZER: &str = "a sanitizer neither address nor thread";

/// The sanitizer `word` names.
fn sanitizer_of(word: &str) -> Option<Sanitizer> {
    Sanitizer::ALL
        .into_iter()
        .find(|known| known.word() == word)
}

/// A row of `ci/sanitizer-regressions.tsv`: a find of Rust's code, by its
/// key ([`Find::key`]), and the test that holds its regression.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Regression {
    /// The find's sanitizer.
    pub sanitizer: Sanitizer,
    /// Its kind.
    pub kind: String,
    /// Its place.
    pub place: String,
    /// Its unit.
    pub unit: String,
    /// The test's file, from the repository's root.
    pub file: String,
    /// The test's function.
    pub function: String,
    /// What the find was, and how the test holds it.
    pub why: String,
}

impl Regression {
    /// The key of the find it holds.
    #[must_use]
    pub fn key(&self) -> (Sanitizer, &str, &str, &str) {
        (self.sanitizer, &self.kind, &self.place, &self.unit)
    }

    /// The test, as the list names it: `<file>::<function>`.
    #[must_use]
    pub fn test(&self) -> String {
        format!("{}::{}", self.file, self.function)
    }
}

/// The rows the list `text` holds, in its order.
///
/// # Errors
///
/// The first row out of the form: not six columns, a sanitizer neither
/// `address` nor `thread`, a test that is no `<file>::<function>` of a Rust
/// file within the repository.
pub fn read_regressions(text: &str) -> Result<Vec<Regression>, Misread> {
    let mut held = Vec::new();
    for (line, [sanitizer, kind, place, unit, test, why]) in rows(&REGRESSIONS_FORM, text)? {
        let wrong = |why: &str| Misread {
            line,
            why: why.to_owned(),
        };
        let sanitizer = sanitizer_of(sanitizer).ok_or_else(|| wrong(NO_SANITIZER))?;
        let (file, function) = regressions::test_of(test).ok_or_else(|| {
            wrong("a test that is no <file>::<function> of a Rust file of the repository")
        })?;
        held.push(Regression {
            sanitizer,
            kind: kind.to_owned(),
            place: place.to_owned(),
            unit: unit.to_owned(),
            file: file.to_owned(),
            function: function.to_owned(),
            why: why.to_owned(),
        });
    }
    Ok(held)
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not eight columns, a sanitizer neither
/// `address` nor `thread`, code neither `rust` nor `foreign`, a day or a
/// revision out of its form.
pub fn read(text: &str) -> Result<Vec<Find>, Misread> {
    let mut finds = Vec::new();
    for (line, [sanitizer, kind, place, code, unit, seen, run, says]) in rows(&FINDS_FORM, text)? {
        let wrong = |why: &str| Misread {
            line,
            why: why.to_owned(),
        };
        let sanitizer = sanitizer_of(sanitizer).ok_or_else(|| wrong(NO_SANITIZER))?;
        let code = [Code::Rust, Code::Foreign]
            .into_iter()
            .find(|known| known.word() == code)
            .ok_or_else(|| wrong("code neither rust nor foreign"))?;
        finds.push(Find {
            sanitizer,
            kind: kind.to_owned(),
            place: place.to_owned(),
            code,
            unit: unit.to_owned(),
            seen: day(seen, line)?,
            revision: revision(run, line)?,
            says: says.to_owned(),
        });
    }
    Ok(finds)
}

#[cfg(test)]
mod tests {
    use super::{Code, Find, HEADER, read, read_regressions, write};
    use crate::sanitizers::selection::Sanitizer;

    fn find(sanitizer: Sanitizer, place: &str, code: Code) -> Find {
        Find {
            sanitizer,
            kind: "heap-use-after-free".to_owned(),
            place: place.to_owned(),
            code,
            unit: "atomos-syscall".to_owned(),
            seen: "2026-12-25".parse().expect("a day"),
            revision: "46b25c9926".to_owned(),
            says: "heap-use-after-free crates/atomos-syscall/src/lib.rs:1:1 in f".to_owned(),
        }
    }

    /// Verifies: REQ-CI-792. Technique: specification (the module's
    /// table). Oracle: the table written reads as its rows, in order.
    #[test]
    fn the_table_reads_as_its_rows_in_order() {
        let rows = vec![
            find(Sanitizer::Thread, "libcrypto.so.3", Code::Foreign),
            find(
                Sanitizer::Address,
                "crates/atomos-syscall/src/lib.rs:1",
                Code::Rust,
            ),
        ];
        let text = write(&rows).expect("written");
        assert!(text.starts_with(HEADER));
        let read = read(&text).expect("read");
        assert_eq!(read, vec![rows[1].clone(), rows[0].clone()]);
        assert_eq!(
            read[0].key(),
            (
                Sanitizer::Address,
                "heap-use-after-free",
                "crates/atomos-syscall/src/lib.rs:1",
                "atomos-syscall"
            )
        );
    }

    /// Verifies: REQ-CI-792. Technique: equivalence partitioning of the
    /// rows out of form. Oracle: each refused, and why.
    #[test]
    fn a_row_out_of_form_is_refused() {
        let good = [
            "address",
            "kind",
            "place",
            "rust",
            "unit",
            "2026-12-25",
            "46b25c99",
            "says",
        ];
        let with = |index: usize, field: &str| {
            let mut fields = good;
            fields[index] = field;
            read(&fields.join("\t"))
        };
        assert!(with(0, "address").is_ok());
        assert!(with(3, "foreign").is_ok());
        assert_eq!(
            with(0, "memory").expect_err("a sanitizer").why,
            "a sanitizer neither address nor thread"
        );
        assert_eq!(
            with(3, "c").expect_err("code").why,
            "code neither rust nor foreign"
        );
        assert!(with(5, "2026-12").is_err());
        assert!(with(6, "46b2").is_err());
        assert!(read("address\tkind").is_err());
    }

    /// Verifies: REQ-CI-792. Technique: equivalence partitioning of the
    /// regressions list's rows -- one of form, a sanitizer of none, a test
    /// that is no `<file>::<function>`, too few columns. Oracle: the
    /// module's form of the list: a row names a find by its key and the
    /// test that holds it.
    #[test]
    fn a_regression_names_a_find_by_its_key_and_its_test() {
        let row = "thread\tdata race\tcrates/atomos-a/src/b.rs:7\tatomos-a\t\
                   crates/atomos-a/src/b.rs::two_writers_take_turns\ta race of two writers";
        let held = read_regressions(&format!("# kind: data\n{row}\n")).expect("read");
        assert_eq!(held.len(), 1);
        assert_eq!(
            held[0].key(),
            (
                Sanitizer::Thread,
                "data race",
                "crates/atomos-a/src/b.rs:7",
                "atomos-a"
            )
        );
        assert_eq!(
            held[0].test(),
            "crates/atomos-a/src/b.rs::two_writers_take_turns"
        );
        assert_eq!(
            read_regressions(&row.replacen("thread", "memory", 1))
                .expect_err("a sanitizer")
                .why,
            "a sanitizer neither address nor thread"
        );
        assert_eq!(
            read_regressions(&row.replace("::two_writers_take_turns", ""))
                .expect_err("a test")
                .why,
            "a test that is no <file>::<function> of a Rust file of the repository"
        );
        assert!(read_regressions("thread\tdata race").is_err());
    }
}
