// SPDX-License-Identifier: Apache-2.0

//! The tests bound to the machine (`ci/machine-bound.tsv`, CONTRIBUTING §5d
//! rule 33 and §10, measurement 0154): those that cannot run in a network
//! of their own, because a user namespace -- which an unprivileged process
//! needs to make one -- makes the machine's other users nobody, a
//! set-user-ID program no one's, and the machine's interfaces absent. A
//! whole program listed (`*`) runs the network's row on the machine's
//! network; a test listed is left out of the program's run in that row
//! (`--skip`), and runs in every other.
//!
//! The list is read here for the flakes stage and by the gate's runner of
//! test programs (`ci/test-programs.py`, its `machine_bound`) until that
//! runner is ported (decision 0200's slice CI-6, roadmap M0.87): two
//! readers of one form, the second going with the script.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The list, from the repository's root.
pub const LIST: &str = "ci/machine-bound.tsv";

/// What of a program is bound to the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    /// The whole program.
    Whole,
    /// These tests of it, by libtest's names.
    Tests(Vec<String>),
}

/// The list read: each program -- its crate and its target as cargo names
/// it, `<kind>/<name>` -- with what of it is bound.
pub type Listed = BTreeMap<(String, String), Bound>;

/// A row of the list out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{LIST}:{line}: {why}")]
pub struct Unformed {
    /// Its line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

/// The list's `text` read.
///
/// # Errors
///
/// [`Unformed`], the first row out of its form, by its line: fewer than
/// four columns, or an empty column -- every row says why its test needs
/// the machine.
pub fn read(text: &str) -> Result<Listed, Unformed> {
    let mut listed = Listed::new();
    for (index, row) in text.lines().enumerate() {
        if row.starts_with('#') || row.trim().is_empty() {
            continue;
        }
        let columns: Vec<&str> = row.splitn(4, '\t').collect();
        let [krate, program, named, why] = columns[..] else {
            return Err(Unformed {
                line: index + 1,
                why: "a row is <crate>, <target>, <test or *> and why, a tab between each",
            });
        };
        if [krate, program, named, why]
            .iter()
            .any(|column| column.trim().is_empty())
        {
            return Err(Unformed {
                line: index + 1,
                why: "a column is empty; every row names its test and says why",
            });
        }
        let key = (krate.to_owned(), program.to_owned());
        if named == "*" {
            listed.insert(key, Bound::Whole);
        } else if let Bound::Tests(tests) = listed
            .entry(key)
            .or_insert_with(|| Bound::Tests(Vec::new()))
        {
            tests.push(named.to_owned());
        }
    }
    Ok(listed)
}

/// The machine-bound list at `root`, held to every program of the crates
/// built, `every`, each program's tests as `listed` lists them, before the
/// scope's programs, and a run's alone, are chosen from them: the list, or
/// the stage failed by each row the programs do not bear out, said to
/// `say`.
///
/// # Errors
///
/// The list could not be read, or is out of its form.
pub(super) fn held(
    root: &Path,
    every: &[super::rounds::Unit],
    listed: &mut dyn FnMut(&super::rounds::Unit) -> Result<BTreeSet<String>, String>,
    say: &mut dyn FnMut(&str),
) -> Result<Result<Listed, crate::run::Outcome>, super::Error> {
    let list = root.join(LIST);
    let text = std::fs::read_to_string(&list)
        .map_err(|source| super::Error::Read { path: list, source })?;
    let machine_bound = read(&text)?;
    let findings = super::stale(every, &machine_bound, listed);
    if findings.is_empty() {
        return Ok(Ok(machine_bound));
    }
    for finding in &findings {
        say(&format!("  FAIL  flakes: {finding}"));
    }
    Ok(Err(crate::run::Outcome::Failed(format!(
        "flakes: {} row(s) of {LIST} the programs do not bear out",
        findings.len()
    ))))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Bound, held, read};

    /// Verifies: REQ-CI-660. Technique: error guessing, a checkout without
    /// the list. Oracle: the error names the list's path.
    #[test]
    fn a_checkout_without_the_list_is_an_error_naming_it() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let mut quiet = |_: &str| {};
        match held(root.path(), &[], &mut |_| Ok(BTreeSet::new()), &mut quiet) {
            Err(crate::flakes::Error::Read { path, .. }) => {
                assert_eq!(path, root.path().join(super::LIST));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-CI-660. Technique: partition over a row's forms.
    /// Oracle: specification -- a whole program, tests gathered by their
    /// program, a whole program's row outranking a test's, comments and
    /// blank lines passed over, a row out of form refused by its line.
    #[test]
    fn the_list_is_read_by_program_whole_or_by_test() {
        let listed = read(
            "# a comment\n\n\
             atomos-a\ttest/sandbox\t*\tmaps the subordinate IDs\n\
             atomos-b\tlib/atomos_b\tone\treads root's mounts\n\
             atomos-b\tlib/atomos_b\ttwo\treads root's mounts\n\
             atomos-c\ttest/x\tone\twhy\n\
             atomos-c\ttest/x\t*\twhy\n\
             atomos-c\ttest/x\tthree\twhy\n",
        )
        .expect("read");
        assert_eq!(
            listed.get(&("atomos-a".to_owned(), "test/sandbox".to_owned())),
            Some(&Bound::Whole)
        );
        assert_eq!(
            listed.get(&("atomos-b".to_owned(), "lib/atomos_b".to_owned())),
            Some(&Bound::Tests(vec!["one".to_owned(), "two".to_owned()]))
        );
        assert_eq!(
            listed.get(&("atomos-c".to_owned(), "test/x".to_owned())),
            Some(&Bound::Whole)
        );
        assert_eq!(listed.len(), 3);
        assert_eq!(
            read("atomos-a\ttest/x\tone\n").map_err(|error| atomos_error::said(&error)),
            Err(
                "ci/machine-bound.tsv:1: a row is <crate>, <target>, <test or *> and why, a tab between each"
                    .to_owned()
            )
        );
        assert_eq!(
            read("#\natomos-a\ttest/x\tone\t \n").map_err(|error| atomos_error::said(&error)),
            Err(
                "ci/machine-bound.tsv:2: a column is empty; every row names its test and says why"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-CI-659. Technique: consistency check of the list the
    /// repository holds. Oracle: it is read without a refusal, and holds
    /// the build sandbox's programs whole.
    #[test]
    fn the_repository_s_list_is_read() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/machine-bound.tsv"
        ))
        .expect("the list read");
        let listed = read(&text).expect("in its form");
        assert_eq!(
            listed.get(&("atomos-engine".to_owned(), "test/sandbox".to_owned())),
            Some(&Bound::Whole)
        );
    }
}
