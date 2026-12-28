// SPDX-License-Identifier: Apache-2.0

//! The slowdowns the bench accepts: `ci/bench-accepted.tsv` (roadmap
//! M15.49, docs/ci.md). A candidate that is to be slower on purpose -- an
//! example grown, a feature that costs time -- names the scenario, the
//! factor of processor time it accepts, the commit of the base the line
//! is written against -- the release before, `main`, or where no release
//! is the base `ci/bench-base.tsv` pins ([`super::base`]) -- why, and the
//! roadmap row that makes it slower. The line holds for that base alone:
//! once the base moves, it is spent, and the bench refuses to run until it
//! is taken out, so that nothing is accepted for good.

use std::path::{Path, PathBuf};

use atomos_conformance::accepted::lines;

use super::scenario;

/// One accepted slowdown.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The scenario.
    pub scenario: String,
    /// The factor of its processor time accepted: above 1.
    pub factor: f64,
    /// Why.
    pub reason: String,
    /// The roadmap row that makes it slower.
    pub row: String,
}

/// Why the list does not read, or holds a line that is spent.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read.
    #[error("{} could not be read", .0.display())]
    Unread(PathBuf, #[source] std::io::Error),
    /// A line that is not as the file's head says.
    #[error("{}:{line}: {why}", path.display())]
    Line {
        /// The file.
        path: PathBuf,
        /// Its line, from 1.
        line: usize,
        /// What is wrong with it.
        why: String,
    },
    /// A line written against a base that is no longer the bench's.
    #[error(
        "{}:{line} accepts a slowdown against {written}, and the base is now {base}: it was for \
         that base alone, and is spent -- take it out",
        path.display()
    )]
    Spent {
        /// The file.
        path: PathBuf,
        /// Its line, from 1.
        line: usize,
        /// The base it was written against.
        written: String,
        /// The base now.
        base: String,
    },
}

/// The accepted slowdowns of the file at `path`, for the base `base`, a
/// commit in full: its lines read as the repository's rule reads
/// them (`atomos_conformance::accepted`), each then held to `base`.
///
/// # Errors
///
/// [`Error`]: the file unread, a line not as its head says, or one spent.
pub fn read(path: &Path, base: &str) -> Result<Vec<Accepted>, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|error| Error::Unread(path.to_owned(), error))?;
    let mut accepted = Vec::new();
    for line in lines(&text, &|name| scenario::named(name).is_some()) {
        let line = line.map_err(|wrong| Error::Line {
            path: path.to_owned(),
            line: wrong.number,
            why: wrong.why,
        })?;
        if !line.base.eq_ignore_ascii_case(base) {
            return Err(Error::Spent {
                path: path.to_owned(),
                line: line.number,
                written: line.base.to_owned(),
                base: base.to_owned(),
            });
        }
        accepted.push(Accepted {
            scenario: line.scenario.to_owned(),
            factor: line.factor,
            reason: line.reason.to_owned(),
            row: line.row.to_owned(),
        });
    }
    Ok(accepted)
}

#[cfg(test)]
mod tests {
    use super::{Error, read};

    /// A commit named in full, as `git rev-parse` names `main`.
    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The list `lines` say, read for [`BASE`].
    fn listed(lines: &str) -> Result<Vec<super::Accepted>, Error> {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("bench-accepted.tsv");
        std::fs::write(&path, format!("# the head\n\n{lines}")).expect("written");
        read(&path, BASE)
    }

    #[test]
    fn a_line_for_this_release_is_accepted_and_one_for_another_is_spent() {
        // Technique: state transition of `main` -- the base a line was
        // written against, and a later one. Oracle: the list's rule, a
        // line holds for its release alone (docs/ci.md).
        let line = format!("office-cold\t1.15\t{BASE}\tthe office grows a machine\tM15.70\n");
        let accepted = listed(&line).expect("read");
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].scenario, "office-cold");
        assert!((accepted[0].factor - 1.15).abs() < f64::EPSILON);
        assert_eq!(accepted[0].row, "M15.70");
        assert_eq!(accepted[0].reason, "the office grows a machine");
        let spent = listed(&line.replace(BASE, &"f".repeat(40))).expect_err("spent");
        let said = atomos_error::said(&spent);
        assert!(
            said.contains(":3 accepts a slowdown against ffff"),
            "{said}"
        );
        assert!(said.contains("take it out"), "{said}");
        assert_eq!(listed("").expect("an empty list"), []);
    }

    #[test]
    fn a_line_not_as_the_head_says_is_refused_with_its_place() {
        // Technique: one wrong line of each place the form is held --
        // the scenario, which only the bench knows, and a field's form --
        // and a file that is not there. Oracle: §6a, each refusal naming
        // the file, its line and its fault; the form's every class is the
        // parser's own test (atomos_conformance::accepted).
        for (line, fault) in [
            (
                format!("nowhere\t1.15\t{BASE}\twhy\tM15.70\n"),
                "nowhere is no scenario",
            ),
            (
                format!("office-cold\t1\t{BASE}\twhy\tM15.70\n"),
                "1 is no factor above 1",
            ),
        ] {
            let said = atomos_error::said(&listed(&line).expect_err(fault));
            assert!(said.contains("bench-accepted.tsv:3: "), "{said}");
            assert!(said.contains(fault), "{fault}: {said}");
        }
        let missing = read(
            std::path::Path::new("/nonexistent/bench-accepted.tsv"),
            BASE,
        )
        .expect_err("unread");
        assert!(atomos_error::said(&missing).contains("could not be read"));
    }
}
