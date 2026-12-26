// SPDX-License-Identifier: Apache-2.0

//! The times a machine's runs took: a line a run of a stage, a step, a test
//! program or an acceptance test -- when, the tier it is kept under, the
//! commit, the seconds, how it came out, what it was -- tab-separated, as
//! the pipeline has always kept them (round 14, A1); and, where what ran
//! was measured so, a seventh field after them: the seconds it spent of the
//! processor, which the driver keeps for each stage beside the clock's
//! (CONTRIBUTING §5d rule 45). A line of six says the clock's alone: a
//! test program's, an acceptance test's, which the shell script keeps.
//!
//! An acceptance test that picks its case as it runs -- one of the pairwise
//! variants a day -- is kept under its name and its case's,
//! `<test>[<case>]` (`atomos_testkit::case`): its time is judged by its
//! case's runs alone ([`crate::judge`]), while how long it may run is drawn
//! from every case's ([`without_case`]), since which it picks is not known
//! before it starts.
//!
//! They are kept outside the build directory (decision 0200, defect D10 of
//! the CI research): `$XDG_STATE_HOME/atomos-ci/<machine>/`, the state the
//! XDG Base Directory Specification gives a user's programs -- a build
//! VM's disk of its own, which outlives the eviction that empties its work
//! directory, and a `cargo clean` that empties `target/`. Every worktree of
//! a machine adds to the same files, so that a test is judged by every run
//! it had there. A line is appended whole in one write, as `O_APPEND`
//! keeps it whole beside another run's.
//!
//! The directory is the CI's own, beside atomos's and never in it:
//! `$XDG_STATE_HOME/atomos/` is the state of `atomos` itself, which holds
//! the key it seals its journals under there and refuses a directory of
//! any mode but `0700` (decision 0101). The CI made that directory first on
//! a fresh machine, at `0755`, and every `atomos admin init` there failed
//! (roadmap M0.125). Two programs whose state asks different protection
//! share no directory, and a directory the CI makes is made at `0700`, as
//! the specification asks of one made under the state directory.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

/// The CI's own directory under the user's state directory: never
/// `atomos`, which is the product's (decision 0101).
const DIRECTORY: &str = "atomos-ci";

/// One run of something timed.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// When it ended, in seconds since the epoch, as written.
    pub when: String,
    /// The tier it is kept under: `commit`, `feature`, `release`, or `none`.
    pub tier: String,
    /// The commit the run was on, short.
    pub commit: String,
    /// What it took of the clock.
    pub seconds: f64,
    /// How it came out: `ok`, `failed`, `hung`, and the judge's words.
    pub result: String,
    /// What it was: a stage, a step, a test.
    pub name: String,
    /// What it spent of the processor, where it was measured so: none in a
    /// line of six fields.
    pub processor: Option<f64>,
}

impl Row {
    /// The row as a line of its file, its end included: of seven fields
    /// where it says its processor time, of six where it does not.
    #[must_use]
    pub fn line(&self) -> String {
        let processor = self
            .processor
            .map_or_else(String::new, |processor| format!("\t{processor:.1}"));
        format!(
            "{}\t{}\t{}\t{:.1}\t{}\t{}{processor}\n",
            self.when, self.tier, self.commit, self.seconds, self.result, self.name
        )
    }
}

/// A row of a history as its bytes were written: each field but its
/// seconds as it stands, so that a name is the same bytes it was kept with,
/// whatever they are -- as the shell script's awk compared them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Fields<'a> {
    /// When it ended.
    pub when: &'a [u8],
    /// The tier it is kept under.
    pub tier: &'a [u8],
    /// The commit the run was on.
    pub commit: &'a [u8],
    /// What it took of the clock.
    pub seconds: f64,
    /// How it came out.
    pub result: &'a [u8],
    /// What it was.
    pub name: &'a [u8],
    /// What it spent of the processor, where its line says it.
    pub processor: Option<f64>,
}

impl Fields<'_> {
    /// The row as text, each byte that is no UTF-8 the replacement
    /// character.
    #[must_use]
    pub fn row(&self) -> Row {
        let text = |field: &[u8]| String::from_utf8_lossy(field).into_owned();
        Row {
            when: text(self.when),
            tier: text(self.tier),
            commit: text(self.commit),
            seconds: self.seconds,
            result: text(self.result),
            name: text(self.name),
            processor: self.processor,
        }
    }
}

impl Row {
    /// The row's fields, as [`fields`] reads them from its [`Row::line`].
    #[must_use]
    pub fn fields(&self) -> Fields<'_> {
        Fields {
            when: self.when.as_bytes(),
            tier: self.tier.as_bytes(),
            commit: self.commit.as_bytes(),
            seconds: self.seconds,
            result: self.result.as_bytes(),
            name: self.name.as_bytes(),
            processor: self.processor,
        }
    }
}

/// The rows of a history's bytes, in order, as written. A line that is
/// neither six fields nor seven, or whose seconds -- of the clock, or of
/// the processor where it has a seventh field -- are no number, says
/// nothing of how long anything takes: it is passed over, not read as a
/// run. A line ends at a line feed, a carriage return before it taken off
/// with it.
#[must_use]
pub fn fields(bytes: &[u8]) -> Vec<Fields<'_>> {
    let number =
        |field: &[u8]| -> Option<f64> { std::str::from_utf8(field).ok()?.trim().parse().ok() };
    bytes
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter_map(|line| {
            let fields: Vec<&[u8]> = line.split(|byte| *byte == b'\t').collect();
            let (when, tier, commit, seconds, result, name, processor) = match fields.as_slice() {
                [when, tier, commit, seconds, result, name] => {
                    (when, tier, commit, seconds, result, name, None)
                }
                [when, tier, commit, seconds, result, name, processor] => (
                    when,
                    tier,
                    commit,
                    seconds,
                    result,
                    name,
                    Some(number(processor)?),
                ),
                _ => return None,
            };
            Some(Fields {
                when,
                tier,
                commit,
                seconds: number(seconds)?,
                result,
                name,
                processor,
            })
        })
        .collect()
}

/// What a row's `name` is a run of, whichever case it ran: the name, less
/// the case a test names after it in brackets, `<test>[<case>]`.
#[must_use]
pub fn without_case(name: &[u8]) -> &[u8] {
    name.strip_suffix(b"]")
        .and_then(|opened| {
            let bracket = opened.iter().rposition(|byte| *byte == b'[')?;
            let case = &opened[bracket + 1..];
            (!case.is_empty() && !case.contains(&b']')).then_some(&name[..bracket])
        })
        .unwrap_or(name)
}

/// One run of a test program as `ci/test-programs.py` keeps it in a
/// `programs.tsv` (decision 0144, point 3): when, the tier, the commit, the
/// seconds, how it came out (`ok`, `failed` or `hung`), the cores it kept
/// busy, and the program's key -- its package, build directory, file and
/// arguments, which no tier changes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProgramRun<'a> {
    /// The line it was read from, its end taken off: what tells one run
    /// kept in two histories (a tree's and its machine's) from two runs.
    pub line: &'a [u8],
    /// The tier it is kept under.
    pub tier: &'a [u8],
    /// What it took of the clock.
    pub seconds: f64,
    /// How it came out.
    pub result: &'a [u8],
    /// The program it was a run of: its key.
    pub program: &'a [u8],
}

/// The runs of test programs in a `programs.tsv`'s bytes, in order. A line
/// that is not seven fields, or whose seconds or cores are no number, says
/// nothing of how long anything takes and is passed over.
#[must_use]
pub fn program_runs(bytes: &[u8]) -> Vec<ProgramRun<'_>> {
    let number =
        |field: &[u8]| -> Option<f64> { std::str::from_utf8(field).ok()?.trim().parse().ok() };
    bytes
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter_map(|line| {
            let fields: Vec<&[u8]> = line.split(|byte| *byte == b'\t').collect();
            let [_, tier, _, seconds, result, cores, program] = fields.as_slice() else {
                return None;
            };
            number(cores)?;
            Some(ProgramRun {
                line,
                tier,
                seconds: number(seconds)?,
                result,
                program,
            })
        })
        .collect()
}

/// The rows of a history's text, in order: its [`fields`].
#[must_use]
pub fn rows(text: &str) -> Vec<Row> {
    fields(text.as_bytes()).iter().map(Fields::row).collect()
}

/// The bytes of the history in `path`: none where there is none yet.
///
/// # Errors
///
/// A file that is there and cannot be read.
pub fn read(path: &Path) -> Result<Vec<u8>, Error> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Error::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// The rows of the history in `path` ([`read`]), each byte that is no
/// UTF-8 the replacement character: none where there is none yet.
///
/// # Errors
///
/// A file that is there and cannot be read.
pub fn read_file(path: &Path) -> Result<Vec<Row>, Error> {
    read(path).map(|bytes| fields(&bytes).iter().map(Fields::row).collect())
}

/// The history's directory `directory`, made where it is not yet -- each
/// directory made at `0700`, as the XDG Base Directory Specification asks
/// of one made for a user's state; one already there is left as it is. The
/// driver makes it before any job runs, so that a stage's own writer of
/// times (`ci/legacy.sh`, `ci/test-programs.py`) finds it made rather than
/// make it at the mask the jobs run with.
///
/// # Errors
///
/// A directory that cannot be made.
pub fn made(directory: &Path) -> Result<(), Error> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|source| Error::Write {
            path: directory.to_owned(),
            source,
        })
}

/// `row` appended to the history in `path`, its directory [`made`] where
/// it is not yet.
///
/// # Errors
///
/// A directory or file that cannot be made or written.
pub fn append(path: &Path, row: &Row) -> Result<(), Error> {
    if let Some(directory) = path.parent() {
        made(directory)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(row.line().as_bytes()))
        .map_err(|source| Error::Write {
            path: path.to_owned(),
            source,
        })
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
        Ok(state.join(DIRECTORY).join(key))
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

    use super::{
        Error, Places, ProgramRun, Row, append, fields, program_runs, read, read_file, rows,
        without_case,
    };

    fn row(seconds: f64, name: &str) -> Row {
        Row {
            when: "1766000000".to_owned(),
            tier: "feature".to_owned(),
            commit: "6fa85eb5".to_owned(),
            seconds,
            result: "ok".to_owned(),
            name: name.to_owned(),
            processor: None,
        }
    }

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_without_its_case_is_the_test_it_is_a_run_of() {
        for (name, test) in [
            (&b"t[v1]"[..], &b"t"[..]),
            (b"tests::t[a-sealed-router]", b"tests::t"),
            (b"t", b"t"),
            (b"t[]", b"t[]"),
            (b"t[v1]x", b"t[v1]x"),
            (b"t[a]b]", b"t[a]b]"),
            (b"]", b"]"),
            (b"[v1]", b""),
            (b"", b""),
        ] {
            assert_eq!(
                without_case(name),
                test,
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn a_row_is_a_line_of_six_fields_and_reads_back() {
        let line = row(12.34, "coverage").line();
        assert_eq!(line, "1766000000\tfeature\t6fa85eb5\t12.3\tok\tcoverage\n");
        assert_eq!(rows(&line), [row(12.3, "coverage")]);
    }

    // Requirement: a stage's processor time is kept beside its wall time
    // (CONTRIBUTING §5d rule 45, decision 0279 section 4), and the lines
    // that say the clock's alone -- the shell script's, the runs before --
    // still read. Technique: partition by the number of fields (six, seven,
    // five, eight) and of the seventh's value (a number, none, a word).
    // Oracle: the format this module states, and a row's line reading back
    // as the row (a round trip).
    #[test]
    fn a_row_with_its_processor_time_is_a_line_of_seven_fields_and_reads_back() {
        let measured = Row {
            processor: Some(41.96),
            ..row(23.04, "lint")
        };
        let line = measured.line();
        assert_eq!(
            line,
            "1766000000\tfeature\t6fa85eb5\t23.0\tok\tlint\t42.0\n"
        );
        assert_eq!(
            rows(&line),
            [Row {
                processor: Some(42.0),
                ..row(23.0, "lint")
            }]
        );
        let read = rows(
            "1\tcommit\ta\t2\tok\tlint\n\
             2\tcommit\ta\t2\tok\tlint\t3.5\n\
             3\tcommit\ta\t2\tok\tlint\t\n\
             4\tcommit\ta\t2\tok\tlint\tmany\n\
             5\tcommit\ta\t2\tok\n\
             6\tcommit\ta\t2\tok\tlint\t3\t4\n",
        );
        let said: Vec<(&str, Option<f64>)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.processor))
            .collect();
        assert_eq!(said, [("1", None), ("2", Some(3.5))]);
    }

    #[test]
    fn a_line_that_says_no_time_is_passed_over() {
        let text = "1\tcommit\ta\t\tok\tlint\n\
                    2\tcommit\ta\t1.5\tok\n\
                    3\tcommit\ta\tlong\tok\tlint\n\
                    4\tcommit\ta\t 2.5 \tok\tlint\r\n\
                    5\tcommit\ta\t3\tok\tdocs\r\n\
                    6\tcommit\ta\t1e1\tok\tdocs\r\
                    7\tcommit\ta\t1\tok\tdocs\n\
                    8\tcommit\ta\t4\tok\tdocs";
        let read = rows(text);
        let said: Vec<(&str, f64)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.seconds))
            .collect();
        // A carriage return alone ends no line: rows 6 and 7 are one line
        // of eleven fields, passed over.
        assert_eq!(said, [("4", 2.5), ("5", 3.0), ("8", 4.0)]);
        assert_eq!(read[1].name, "docs");
    }

    // Requirement: a name is the bytes it was kept with, whatever they are
    // (the shell script's awk compared bytes), and two names that are no
    // UTF-8 stay two. Technique: partition (bytes that are UTF-8, bytes
    // that are not). Oracle: the bytes written.
    #[test]
    fn a_row_s_fields_are_the_bytes_written() {
        let bytes = b"1\tfeature\ta\t2.5\tok\tt\xff\n2\tfeature\ta\t3\tok\tt\xfe\n";
        let read = fields(bytes);
        let names: Vec<&[u8]> = read.iter().map(|fields| fields.name).collect();
        assert_eq!(names, [&b"t\xff"[..], &b"t\xfe"[..]]);
        assert_eq!(read[0].tier, b"feature");
        assert_eq!(read[1].seconds, 3.0);
        // As text, each is the replacement character, the two the same.
        assert_eq!(read[0].row().name, "t\u{fffd}");
        assert_eq!(read[0].row().name, read[1].row().name);
        // A row's fields are what its line reads back as, with its
        // processor time or without.
        let kept = row(1.5, "lint");
        assert_eq!(fields(kept.line().as_bytes()), [kept.fields()]);
        let measured = Row {
            processor: Some(2.5),
            ..kept
        };
        assert_eq!(fields(measured.line().as_bytes()), [measured.fields()]);
    }

    #[test]
    fn a_history_is_appended_to_and_read_back() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("machine/stages.tsv");
        assert_eq!(read_file(&path).expect("none yet"), []);
        assert_eq!(read(&path).expect("none yet"), b"");
        append(&path, &row(1.0, "lint")).expect("kept");
        append(&path, &row(2.0, "docs")).expect("kept");
        assert_eq!(
            read_file(&path).expect("read"),
            [row(1.0, "lint"), row(2.0, "docs")]
        );
        // A directory where the file should be is neither read nor written.
        let blocked = directory.path().join("machine");
        assert!(matches!(read_file(&blocked), Err(Error::Read { .. })));
        assert!(matches!(read(&blocked), Err(Error::Read { .. })));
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
    fn the_history_s_directories_are_made_the_user_s_alone_beside_atomos_s() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir().expect("a home of the test's own");
        let places = Places {
            named: None,
            state: None,
            home: Some(home.path().to_owned()),
        };
        let directory = places.directory("machine").expect("a place");
        append(&directory.join("stages.tsv"), &row(1.0, "lint")).expect("kept");
        let mode = |path: &Path| {
            std::fs::symlink_metadata(path)
                .expect("there")
                .permissions()
                .mode()
                & 0o7777
        };
        let state = home.path().join(".local/state");
        for made in [
            home.path().join(".local"),
            state.clone(),
            state.join("atomos-ci"),
            directory.clone(),
        ] {
            assert_eq!(mode(&made), 0o700, "{}", made.display());
        }
        // atomos's own directory is not the CI's to make (decision 0101).
        assert_eq!(
            std::fs::read_dir(&state)
                .expect("read")
                .map(|entry| entry.expect("an entry").file_name())
                .collect::<Vec<_>>(),
            ["atomos-ci"]
        );
        // A directory already there keeps the mode it has.
        let open = home.path().join("open");
        std::fs::create_dir(&open).expect("made");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).expect("set");
        append(&open.join("machine/stages.tsv"), &row(1.0, "lint")).expect("kept");
        assert_eq!(mode(&open), 0o755);
        assert_eq!(mode(&open.join("machine")), 0o700);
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
            Some(PathBuf::from("/var/state/atomos-ci/abc"))
        );
        let relative = Places {
            state: Some(PathBuf::from("state")),
            ..places.clone()
        };
        assert_eq!(
            relative.directory("abc").ok(),
            Some(PathBuf::from("/home/u/.local/state/atomos-ci/abc")),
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
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_reads_without_a_panic_and_every_row_has_a_time(text in "[\\PC\t\n\r]{0,300}") {
            for row in rows(&text) {
                prop_assert!(!row.name.contains('\n'));
                prop_assert!(!row.seconds.is_nan() || text.to_lowercase().contains("nan"));
                prop_assert!(
                    row.processor.is_none_or(|processor| !processor.is_nan())
                        || text.to_lowercase().contains("nan")
                );
            }
        }
    }

    // Requirement: decision 0144 point 3's line of a test program's run --
    // when, tier, commit, seconds, result, cores, key -- read as the
    // runner writes it. Technique: partition (a run, a carriage return, a
    // line of six fields, of eight, seconds or cores that are no number).
    // Oracle: the decision's form, worked by hand.
    #[test]
    fn a_test_program_s_runs_are_read_as_the_runner_keeps_them() {
        let bytes = b"1\tfeature\tc1\t64.0\tok\t1.50\tatomos-cli target atomos_cli 0123456789ab\n\
            2\tcommit\tc2\t1800.0\thung\t0.10\tkey\r\n\
            3\tcommit\tc3\t1.0\tok\tkey\n\
            4\tcommit\tc4\t1.0\tok\t0.10\tkey\textra\n\
            5\tcommit\tc5\tlong\tok\t0.10\tkey\n\
            6\tcommit\tc6\t1.0\tok\tmany\tkey\n\
            7\tcommit\tc7\t2.5\tfailed\t0.10\tkey";
        assert_eq!(
            program_runs(bytes),
            [
                ProgramRun {
                    line:
                        b"1\tfeature\tc1\t64.0\tok\t1.50\tatomos-cli target atomos_cli 0123456789ab",
                    tier: b"feature",
                    seconds: 64.0,
                    result: b"ok",
                    program: b"atomos-cli target atomos_cli 0123456789ab",
                },
                ProgramRun {
                    line: b"2\tcommit\tc2\t1800.0\thung\t0.10\tkey",
                    tier: b"commit",
                    seconds: 1800.0,
                    result: b"hung",
                    program: b"key",
                },
                ProgramRun {
                    line: b"7\tcommit\tc7\t2.5\tfailed\t0.10\tkey",
                    tier: b"commit",
                    seconds: 2.5,
                    result: b"failed",
                    program: b"key",
                },
            ]
        );
    }
}
