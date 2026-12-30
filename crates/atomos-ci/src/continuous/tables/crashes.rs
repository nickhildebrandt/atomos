// SPDX-License-Identifier: Apache-2.0

//! `ci/fuzz-crashes.tsv`: each input that crashes a fuzz target on the
//! revision it was last tried at -- the target; the input's file among the
//! router's results, `crashes/<target>/<name>` where a campaign saved it as
//! a crash, `corpus/<target>/<name>` where its corpus holds it; the day it
//! was first imported; that revision; and what the target said as it
//! crashed, the line of its panic. A row is a task (decision 0059: "every
//! crash becomes a regression test and the next task"): once its fix is
//! in, the next import finds the input passing, adds it to the target's
//! corpus, `fuzz/corpus/<target>/`, where stage 2 replays it as a
//! regression for good (CONTRIBUTING §7), and takes the row off. An input
//! no file of the repository may hold -- a text beyond ASCII, or one past
//! a seed's budget -- is held by a unit test instead, which
//! `ci/fuzz-regressions.tsv` names: its row goes once that test is there.
//! Until then the input stays with the router's results, as a test that
//! fails is no regression test.

use jiff::civil::Date;

use super::{Misread, day, line, revision, rows};
use crate::continuous::{is_input_name, is_name};

/// The table's path in the repository.
pub const PATH: &str = "ci/fuzz-crashes.tsv";

/// The table's header: what it is, its kind and its columns.
pub const HEADER: &str = "\
# The inputs that crash a fuzz target (decision 0059: every crash becomes
# a regression test and the next task; CONTRIBUTING.md 7), each found on
# the router's VM and crashing the target still at the revision it was
# last tried at, or passing now but held by no test yet: the target; the
# input's file among the router's results, crashes/<target>/<name> or
# corpus/<target>/<name>; the day it was first imported; that revision;
# and what the target said as it crashed -- or that it hung, or why the
# input cannot join the corpus and which test is to hold it. Written by
# `cargo xtask __continuous import` alone. Each row is a task: once it is
# fixed, the next import adds the input to fuzz/corpus/<target>/, which
# stage 2 replays, or finds the test ci/fuzz-regressions.tsv names for
# it, and takes the row off.
# kind: exceptions
# columns:\ttarget\tinput\tseen\trevision\tsays
";

/// The most characters of a panic's first line a row keeps.
pub const SAYS: usize = 200;

/// A row: an input that crashes its target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Crash {
    /// The target.
    pub target: String,
    /// The input's file among the router's results:
    /// `crashes/<target>/<name>` or `corpus/<target>/<name>`.
    pub input: String,
    /// The day it was first imported.
    pub seen: Date,
    /// The revision it last crashed the target at.
    pub revision: String,
    /// What the target said as it crashed.
    pub says: String,
}

impl Crash {
    /// The input's name, the last part of its file.
    #[must_use]
    pub fn name(&self) -> &str {
        self.input.rsplit('/').next().unwrap_or_default()
    }

    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        line(
            &CRASHES_FORM,
            [
                &self.target,
                &self.input,
                &self.seen.to_string(),
                &self.revision,
                &self.says,
            ],
        )
    }
}

/// The columns of a row, as [`HEADER`] declares them.
const CRASHES_FORM: atomos_tsv::Form<5> =
    atomos_tsv::Form::new(["target", "input", "seen", "revision", "says"]);

/// The table `rows` make: its header, then each row, in order of target
/// and input.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a row's column no row may hold.
pub fn write(rows: &[Crash]) -> Result<String, atomos_tsv::Unwritable> {
    let mut sorted = rows.to_vec();
    sorted.sort();
    let mut text = HEADER.to_owned();
    for row in &sorted {
        text.push_str(&row.line()?);
    }
    Ok(text)
}

/// The rows the table `text` holds.
///
/// # Errors
///
/// The first row out of the form: not five columns, a target that is no
/// file's name, an input that is no file of the target among the results,
/// a day or a revision out of its form.
pub fn read(text: &str) -> Result<Vec<Crash>, Misread> {
    let mut crashes = Vec::new();
    for (line, [target, input, seen, run, says]) in rows(&CRASHES_FORM, text)? {
        if !is_name(target) || !is_input(target, input) {
            return Err(Misread {
                line,
                why: "a target that is no file's name, or an input that is no file of it among \
                      the results"
                    .to_owned(),
            });
        }
        crashes.push(Crash {
            target: target.to_owned(),
            input: input.to_owned(),
            seen: day(seen, line)?,
            revision: revision(run, line)?,
            says: says.to_owned(),
        });
    }
    Ok(crashes)
}

/// Whether `input` is a file of `target` among the router's results:
/// `crashes/<target>/<name>`, the name a file's name, or
/// `corpus/<target>/<name>`, the name an input's of a corpus
/// ([`is_input_name`]).
#[must_use]
pub fn is_input(target: &str, input: &str) -> bool {
    let mut parts = input.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("crashes"), Some(of), Some(name), None) => of == target && is_name(name),
        (Some("corpus"), Some(of), Some(name), None) => of == target && is_input_name(name),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Crash, HEADER, is_input, read, write};

    fn crash(target: &str, input: &str) -> Crash {
        Crash {
            target: target.to_owned(),
            input: format!("crashes/{target}/{input}"),
            seen: "2026-12-22".parse().expect("a day"),
            revision: "73472ece".to_owned(),
            says: "panicked at targets/edit.rs:277:13: the editor read its own result".to_owned(),
        }
    }

    /// Specification: the table written reads as its rows, in order, and
    /// each row names its input.
    #[test]
    fn the_table_reads_as_its_rows_and_names_each_input_s_file() {
        let rows = vec![crash("relay_push", "b"), crash("edit", "171632ed0d035c99")];
        let text = write(&rows).expect("written");
        assert!(text.starts_with(HEADER));
        let read = read(&text).expect("read");
        assert_eq!(read[0], rows[1]);
        assert_eq!(read[1], rows[0]);
        assert_eq!(read[0].name(), "171632ed0d035c99");
        // A row no line may hold is refused, never written.
        let mut silent = crash("edit", "a1");
        silent.says = String::new();
        assert_eq!(write(&[silent]), Err(atomos_tsv::Unwritable::Empty("says")));
    }

    /// Partition of the inputs: a crash's or a corpus's file of its
    /// target, and each way out of that form.
    #[test]
    fn an_input_is_a_file_of_its_target_among_the_results() {
        assert!(is_input("edit", "crashes/edit/a1"));
        assert!(is_input("edit", "corpus/edit/a1"));
        assert!(is_input("edit", "corpus/edit/id:000001,src:000000"));
        for refused in [
            "a1",
            "crashes/edit",
            "crashes/read_tar/a1",
            "queue/edit/a1",
            "crashes/edit/../a1",
            "crashes/edit/a1/b",
            "crashes/edit/.a1",
            "crashes/edit/id:000001",
            "corpus/edit/a b",
        ] {
            assert!(!is_input("edit", refused), "{refused}");
        }
    }

    /// Partition of the rows out of form: a path for a name, a short
    /// revision, a day out of form.
    #[test]
    fn a_row_out_of_form_is_refused() {
        assert!(
            read("../x\tcrashes/../x/a\t2026-12-22\t73472ece\tsays")
                .expect_err("a path")
                .why
                .starts_with("a target that is no file's name")
        );
        assert!(read("x\ta\t2026-12-22\t73472ece\tsays").is_err());
        assert!(read("x\tcrashes/x/a\t2026-12-22\t7347\tsays").is_err());
        assert!(read("x\tcrashes/x/a\t2026-12\t73472ece\tsays").is_err());
    }
}
