// SPDX-License-Identifier: Apache-2.0

//! The times a machine's runs took: a line a run of a stage, a step, a test
//! program or an acceptance test -- when, the tier it is kept under, the
//! commit, the seconds, how it came out, what it was -- tab-separated, as
//! the pipeline has always kept them (round 14, A1).
//!
//! They are kept outside the build directory (decision 0200, defect D10 of
//! the CI research): `$XDG_STATE_HOME/atomos/ci/<machine>/`, the state the
//! XDG Base Directory Specification gives a user's programs -- a build
//! VM's disk of its own, which outlives the eviction that empties its work
//! directory, and a `cargo clean` that empties `target/`. Every worktree of
//! a machine adds to the same files, so that a test is judged by every run
//! it had there. A line is appended whole in one write, as `O_APPEND`
//! keeps it whole beside another run's.

use std::io::Write as _;
use std::path::{Path, PathBuf};

/// One run of something timed.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// When it ended, in seconds since the epoch, as written.
    pub when: String,
    /// The tier it is kept under: `commit`, `feature`, `release`, or `none`.
    pub tier: String,
    /// The commit the run was on, short.
    pub commit: String,
    /// What it took.
    pub seconds: f64,
    /// How it came out: `ok`, `failed`, `hung`, and the judge's words.
    pub result: String,
    /// What it was: a stage, a step, a test.
    pub name: String,
}

impl Row {
    /// The row as a line of its file, its end included.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{:.1}\t{}\t{}\n",
            self.when, self.tier, self.commit, self.seconds, self.result, self.name
        )
    }
}

/// The rows of a history's text, in order. A line that is not six fields,
/// or whose seconds are no number, says nothing of how long anything takes:
/// it is passed over, not read as a run. Lines end as Python's universal
/// newlines end them, as the judge the pipeline had read them.
#[must_use]
pub fn rows(text: &str) -> Vec<Row> {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [when, tier, commit, seconds, result, name] = fields.as_slice() else {
                return None;
            };
            let seconds: f64 = seconds.trim().parse().ok()?;
            Some(Row {
                when: (*when).to_owned(),
                tier: (*tier).to_owned(),
                commit: (*commit).to_owned(),
                seconds,
                result: (*result).to_owned(),
                name: (*name).to_owned(),
            })
        })
        .collect()
}

/// The rows of the history in `path`: none where there is none yet.
///
/// # Errors
///
/// A file that is there and cannot be read.
pub fn read_file(path: &Path) -> Result<Vec<Row>, Error> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(rows(&String::from_utf8_lossy(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Error::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// `row` appended to the history in `path`, the directory made where it is
/// not yet.
///
/// # Errors
///
/// A directory or file that cannot be made or written.
pub fn append(path: &Path, row: &Row) -> Result<(), Error> {
    let written = |source| Error::Write {
        path: path.to_owned(),
        source,
    };
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory).map_err(written)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(row.line().as_bytes()))
        .map_err(written)
}

/// Where a history is kept, from what the environment says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Places {
    /// `ATOMOS_CI_HISTORY`: the directory itself, as a test or a person
    /// names it.
    pub named: Option<PathBuf>,
    /// `XDG_STATE_HOME`, where it is absolute, as the specification asks.
    pub state: Option<PathBuf>,
    /// `HOME`.
    pub home: Option<PathBuf>,
}

impl Places {
    /// What the environment says.
    #[must_use]
    pub fn from_environment() -> Self {
        let path = |name| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            named: path("ATOMOS_CI_HISTORY"),
            state: path("XDG_STATE_HOME"),
            home: path("HOME"),
        }
    }

    /// The directory of the machine keyed `key`'s history.
    ///
    /// # Errors
    ///
    /// [`Error::Homeless`] where nothing says where a user's state is.
    pub fn directory(&self, key: &str) -> Result<PathBuf, Error> {
        if let Some(named) = &self.named {
            return Ok(named.clone());
        }
        let state = self
            .state
            .clone()
            .filter(|state| state.is_absolute())
            .or_else(|| self.home.as_ref().map(|home| home.join(".local/state")))
            .ok_or(Error::Homeless)?;
        Ok(state.join("atomos/ci").join(key))
    }
}

/// Why a history could not be read or kept.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file is there and could not be read.
    #[error("the history {} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file could not be written.
    #[error("the history {} could not be written", path.display())]
    Write {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Neither `XDG_STATE_HOME` nor `HOME` is set.
    #[error(
        "no place for the history: neither ATOMOS_CI_HISTORY, an absolute XDG_STATE_HOME nor HOME is set"
    )]
    Homeless,
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{Error, Places, Row, append, read_file, rows};

    fn row(seconds: f64, name: &str) -> Row {
        Row {
            when: "1766000000".to_owned(),
            tier: "feature".to_owned(),
            commit: "6fa85eb5".to_owned(),
            seconds,
            result: "ok".to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn a_row_is_a_line_of_six_fields_and_reads_back() {
        let line = row(12.34, "coverage").line();
        assert_eq!(line, "1766000000\tfeature\t6fa85eb5\t12.3\tok\tcoverage\n");
        assert_eq!(rows(&line), [row(12.3, "coverage")]);
    }

    #[test]
    fn a_line_that_says_no_time_is_passed_over() {
        let text = "1\tcommit\ta\t\tok\tlint\n\
                    2\tcommit\ta\t1.5\tok\n\
                    3\tcommit\ta\tlong\tok\tlint\n\
                    4\tcommit\ta\t 2.5 \tok\tlint\r\n\
                    5\tcommit\ta\t3\tok\tdocs\r\
                    6\tcommit\ta\t1e1\tok\tdocs";
        let read = rows(text);
        let said: Vec<(&str, f64)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.seconds))
            .collect();
        assert_eq!(said, [("4", 2.5), ("5", 3.0), ("6", 10.0)]);
    }

    #[test]
    fn a_history_is_appended_to_and_read_back() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("machine/stages.tsv");
        assert_eq!(read_file(&path).expect("none yet"), []);
        append(&path, &row(1.0, "lint")).expect("kept");
        append(&path, &row(2.0, "docs")).expect("kept");
        assert_eq!(
            read_file(&path).expect("read"),
            [row(1.0, "lint"), row(2.0, "docs")]
        );
        // A directory where the file should be is neither read nor written.
        let blocked = directory.path().join("machine");
        assert!(matches!(read_file(&blocked), Err(Error::Read { .. })));
        let error = append(&blocked, &row(1.0, "lint")).expect_err("a directory");
        let said = atomos_error::said(&error);
        assert!(said.starts_with("the history "), "{said}");
        // No directory at all to make: nothing to write to either.
        assert!(matches!(
            append(Path::new(""), &row(1.0, "lint")),
            Err(Error::Write { .. })
        ));
        let under_a_file = path.join("x.tsv");
        assert!(matches!(
            append(&under_a_file, &row(1.0, "lint")),
            Err(Error::Write { .. })
        ));
    }

    #[test]
    fn the_history_is_the_user_s_state_unless_named() {
        let places = Places {
            named: None,
            state: Some(PathBuf::from("/var/state")),
            home: Some(PathBuf::from("/home/u")),
        };
        assert_eq!(
            places.directory("abc").ok(),
            Some(PathBuf::from("/var/state/atomos/ci/abc"))
        );
        let relative = Places {
            state: Some(PathBuf::from("state")),
            ..places.clone()
        };
        assert_eq!(
            relative.directory("abc").ok(),
            Some(PathBuf::from("/home/u/.local/state/atomos/ci/abc")),
            "a relative XDG_STATE_HOME is ignored, as the specification says"
        );
        let named = Places {
            named: Some(PathBuf::from("/h")),
            ..places
        };
        assert_eq!(named.directory("abc").ok(), Some(PathBuf::from("/h")));
        assert_eq!(
            Places::default()
                .directory("abc")
                .map_err(|error| error.to_string()),
            Err(Error::Homeless.to_string())
        );
        let _ = Places::from_environment();
    }

    proptest! {
        #[test]
        fn any_text_reads_without_a_panic_and_every_row_has_a_time(text in "[\\PC\t\n\r]{0,300}") {
            for row in rows(&text) {
                prop_assert!(!row.name.contains('\n'));
                prop_assert!(!row.seconds.is_nan() || text.to_lowercase().contains("nan"));
            }
        }
    }
}
