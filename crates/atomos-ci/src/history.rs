// SPDX-License-Identifier: Apache-2.0

//! The times a machine's runs took: a line a run of a stage, a step, a test
//! program or an acceptance test -- when, the tier it is kept under, the
//! tree it ran on, the seconds, how it came out, what it was --
//! tab-separated, as the pipeline has always kept them (round 14, A1); the
//! tree by its name ([`crate::repository::tree_name`]), so that two runs of
//! one tree are known as such whatever their commits (decision 0358); and,
//! where what ran
//! was measured so, a seventh field after them: the seconds it spent of the
//! processor, which the driver keeps for each stage beside the clock's
//! (CONTRIBUTING §5d rule 45). A line of six says the clock's alone: a
//! test program's, an acceptance test's, which the shell script keeps. A
//! stage whose work is the change's size ([`crate::model::Stage::counted`])
//! says how much it did in an eighth: the whole number of its units -- the
//! commits judged, the files and versions read -- which its time is judged
//! for ([`crate::judge::counted`], roadmap M0.440); its seventh is then `-`
//! where no processor time was measured, so that every row reads back as
//! it was kept. A whole run's line has two more after its processor time,
//! nine in all: the machine's [`Load`] a core at the run's start and at
//! its end, which its processor time rises with on a loaded machine -- the
//! start's what the machine carried before the run, the end's the run's
//! own jobs among it -- said beside the figure stage 1's bound is stepped
//! by (`cargo xtask stage-one`, [`crate::times::stage_one`]). A whole run
//! counts no work, so that a line of eight is a stage's work and one of
//! nine a whole run's load.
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

use atomos_directories::{Base, Directories};

/// The CI's own directory under the user's state directory: never
/// `atomos`, which is the product's (decision 0101). Its histories are
/// kept in it, and the hardware's trends and captures
/// (`crate::hardware::record::machine_state`).
pub(crate) const DIRECTORY: &str = "atomos-ci";

/// One run of something timed.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// When it ended, in seconds since the epoch, as written.
    pub when: String,
    /// The tier it is kept under: `commit`, `feature`, `release`, or `none`.
    pub tier: String,
    /// The tree the run was on, by its name
    /// ([`crate::repository::tree_name`]): `-` where none was known.
    pub tree: String,
    /// What it took of the clock.
    pub seconds: f64,
    /// How it came out: `ok`, `failed`, `hung`, and the judge's words.
    pub result: String,
    /// What it was: a stage, a step, a test.
    pub name: String,
    /// What it spent of the processor, where it was measured so: none in a
    /// line of six fields, or of eight whose seventh is `-`.
    pub processor: Option<f64>,
    /// How many units of its work it did, where its stage counts them
    /// ([`crate::model::Stage::counted`]): none in a line of six, seven or
    /// nine fields.
    pub work: Option<u64>,
    /// The machine's load it was made under, where it was measured so: a
    /// whole run's, and only beside its processor time.
    pub load: Option<Load>,
}

/// The machine's load a run was made under, a core's share at its start
/// and at its end: the one-minute load average of `/proc/loadavg` -- the
/// threads running or ready to run, and those in an uninterruptible wait,
/// the whole machine's, as proc(5) counts them -- over the machine's
/// processors online, `/proc/stat`'s. One a core is every core busy; above
/// it threads wait for one. The end's counts the run's own jobs too.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Load {
    /// A core's share of the load as the run started.
    pub start: f64,
    /// A core's share of the load as it ended.
    pub end: f64,
}

impl Load {
    /// The load a core carries, as the load average `loadavg`,
    /// `/proc/loadavg`'s text, says it over the processors online that
    /// `stat`, `/proc/stat`'s text, counts -- a `cpu<n>` line each: none
    /// where either text is out of the kernel's form, or counts no
    /// processor.
    #[must_use]
    pub fn per_core(loadavg: &str, stat: &str) -> Option<f64> {
        let load = crate::bench::host::load_of(loadavg)?;
        let online = stat
            .lines()
            .filter(|line| {
                line.strip_prefix("cpu")
                    .is_some_and(|rest| rest.starts_with(|first: char| first.is_ascii_digit()))
            })
            .count();
        let cores = u32::try_from(online).ok().filter(|cores| *cores > 0)?;
        Some(load / f64::from(cores))
    }
}

/// What an eighth field's line writes in its seventh where no processor
/// time was measured.
const UNMEASURED: &str = "-";

impl Row {
    /// The row as a line of its file, its end included: of eight fields
    /// where it says its work, of nine where it says the load beside its
    /// processor time, of seven where it says its processor time alone, of
    /// six where it says neither. A load without a processor time, or
    /// beside work, is not written: only a whole run measures it, and a
    /// whole run counts no work.
    #[must_use]
    pub fn line(&self) -> String {
        let processor = |processor: Option<f64>| {
            processor.map_or_else(
                || UNMEASURED.to_owned(),
                |processor| format!("{processor:.1}"),
            )
        };
        let measured = match (self.processor, self.work, self.load) {
            (None, None, _) => String::new(),
            (Some(spent), None, None) => format!("\t{}", processor(Some(spent))),
            (Some(spent), None, Some(load)) => format!(
                "\t{}\t{:.2}\t{:.2}",
                processor(Some(spent)),
                load.start,
                load.end
            ),
            (spent, Some(work), _) => format!("\t{}\t{work}", processor(spent)),
        };
        format!(
            "{}\t{}\t{}\t{:.1}\t{}\t{}{measured}\n",
            self.when, self.tier, self.tree, self.seconds, self.result, self.name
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
    /// The tree the run was on.
    pub tree: &'a [u8],
    /// What it took of the clock.
    pub seconds: f64,
    /// How it came out.
    pub result: &'a [u8],
    /// What it was.
    pub name: &'a [u8],
    /// What it spent of the processor, where its line says it.
    pub processor: Option<f64>,
    /// How many units of its work it did, where its line says it.
    pub work: Option<u64>,
    /// The machine's load it was made under, where its line says it.
    pub load: Option<Load>,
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
            tree: text(self.tree),
            seconds: self.seconds,
            result: text(self.result),
            name: text(self.name),
            processor: self.processor,
            work: self.work,
            load: self.load,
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
            tree: self.tree.as_bytes(),
            seconds: self.seconds,
            result: self.result.as_bytes(),
            name: self.name.as_bytes(),
            processor: self.processor,
            work: self.work,
            load: self.load,
        }
    }
}

/// The rows of a history's bytes, in order, as written. A line that is
/// not six fields, seven, eight or nine, whose seconds -- of the clock, or
/// of the processor where it has a seventh field and that is not `-` of a
/// line of eight -- are no number, whose eighth is no whole number of
/// units in a line of eight, or whose core's load is no number in a line
/// of nine, says nothing of how long anything takes: it is passed over,
/// not read as a run. A line ends at a line feed, a carriage return before
/// it taken off with it.
#[must_use]
pub fn fields(bytes: &[u8]) -> Vec<Fields<'_>> {
    let number =
        |field: &[u8]| -> Option<f64> { std::str::from_utf8(field).ok()?.trim().parse().ok() };
    let count =
        |field: &[u8]| -> Option<u64> { std::str::from_utf8(field).ok()?.trim().parse().ok() };
    bytes
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter_map(|line| {
            let fields: Vec<&[u8]> = line.split(|byte| *byte == b'\t').collect();
            let [when, tier, tree, seconds, result, name, measured @ ..] = fields.as_slice() else {
                return None;
            };
            let (processor, work, load) = match measured {
                [] => (None, None, None),
                [processor] => (Some(number(processor)?), None, None),
                [processor, work] => (
                    if *processor == UNMEASURED.as_bytes() {
                        None
                    } else {
                        Some(number(processor)?)
                    },
                    Some(count(work)?),
                    None,
                ),
                [processor, start, end] => (
                    Some(number(processor)?),
                    None,
                    Some(Load {
                        start: number(start)?,
                        end: number(end)?,
                    }),
                ),
                _ => return None,
            };
            Some(Fields {
                when,
                tier,
                tree,
                seconds: number(seconds)?,
                result,
                name,
                processor,
                work,
                load,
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
/// times (`ci/legacy.sh`, [`crate::programs`]) finds it made rather than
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// `ATOMOS_CI_HISTORY`: the directory itself, as a test or a person
    /// names it.
    pub named: Option<PathBuf>,
    /// The user's directories, the state directory among them, by the one
    /// reading of them (`atomos_directories`).
    pub directories: Directories,
}

impl Places {
    /// What the environment says.
    #[must_use]
    pub fn from_environment() -> Self {
        Self {
            named: std::env::var_os("ATOMOS_CI_HISTORY")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            directories: Directories::of_this_process(),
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
            .directories
            .base(Base::State)
            .map_err(Error::Homeless)?;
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
    /// `ATOMOS_CI_HISTORY` is not set, and no state directory of the
    /// user's is known.
    #[error("no place for the history: ATOMOS_CI_HISTORY is not set")]
    Homeless(#[source] atomos_directories::Error),
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_directories::{Directories, Variable};
    use proptest::prelude::*;

    use super::{Error, Load, Places, Row, append, fields, read, read_file, rows, without_case};

    /// The places of an environment that holds `named` as
    /// `ATOMOS_CI_HISTORY`, `state` as `XDG_STATE_HOME` and `home` as
    /// `HOME`, each unset where none.
    fn places(named: Option<&str>, state: Option<&str>, home: Option<&Path>) -> Places {
        Places {
            named: named.map(PathBuf::from),
            directories: Directories::of(|variable| match variable {
                Variable::StateHome => state.map(Into::into),
                Variable::Home => home.map(|home| home.as_os_str().to_owned()),
                _ => None,
            }),
        }
    }

    fn row(seconds: f64, name: &str) -> Row {
        Row {
            when: "1766000000".to_owned(),
            tier: "feature".to_owned(),
            tree: "6fa85eb5".to_owned(),
            seconds,
            result: "ok".to_owned(),
            name: name.to_owned(),
            processor: None,
            work: None,
            load: None,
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
    // five, ten) and of the seventh's value (a number, none, a word).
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
             6\tcommit\ta\t2\tok\tlint\t3\t4\t5\t6\n",
        );
        let said: Vec<(&str, Option<f64>)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.processor))
            .collect();
        assert_eq!(said, [("1", None), ("2", Some(3.5))]);
    }

    // Requirement: a stage whose work is the change's size keeps how much
    // it did beside its times, so that its time is judged for that work
    // (roadmap M0.440), and every row reads back as it was kept -- its
    // work without a processor time too. Technique: partition by what a
    // row says (work and processor time, work alone), and of the eighth
    // field's value (a whole number, a fraction, a negative, a word,
    // empty) and the seventh's beside it (a number, `-`, a word). Oracle:
    // the format this module states, and a round trip.
    #[test]
    fn a_row_with_its_work_is_a_line_of_eight_fields_and_reads_back() {
        let counted = Row {
            processor: Some(0.84),
            work: Some(118),
            ..row(1.26, "commit")
        };
        let line = counted.line();
        assert_eq!(
            line,
            "1766000000\tfeature\t6fa85eb5\t1.3\tok\tcommit\t0.8\t118\n"
        );
        assert_eq!(
            rows(&line),
            [Row {
                processor: Some(0.8),
                work: Some(118),
                ..row(1.3, "commit")
            }]
        );
        assert_eq!(fields(line.as_bytes()), [rows(&line)[0].fields()]);
        let unmeasured = Row {
            work: Some(0),
            ..row(0.1, "commit")
        };
        assert_eq!(
            unmeasured.line(),
            "1766000000\tfeature\t6fa85eb5\t0.1\tok\tcommit\t-\t0\n"
        );
        assert_eq!(rows(&unmeasured.line()), [unmeasured]);
        let read = rows(
            "1\tcommit\ta\t2\tok\tcommit\t0.5\t40\n\
             2\tcommit\ta\t2\tok\tcommit\t-\t3\n\
             3\tcommit\ta\t2\tok\tcommit\t0.5\t1.5\n\
             4\tcommit\ta\t2\tok\tcommit\t0.5\t-1\n\
             5\tcommit\ta\t2\tok\tcommit\t0.5\tmany\n\
             6\tcommit\ta\t2\tok\tcommit\t0.5\t\n\
             7\tcommit\ta\t2\tok\tcommit\tsome\t4\n\
             8\tcommit\ta\t2\tok\tcommit\t\t4\n",
        );
        let said: Vec<(&str, Option<f64>, Option<u64>)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.processor, row.work))
            .collect();
        assert_eq!(said, [("1", Some(0.5), Some(40)), ("2", None, Some(3))]);
    }

    // Requirement: a whole run keeps the machine's load a core at its
    // start and end in its history row (the coordinator's ruling 2 of the
    // rulescost review, 2026-12-27), and the lines before it still read.
    // Technique: partition by the number of fields (seven, eight, nine,
    // ten) and of the load's values (numbers, a word, a load without a
    // processor time, a load beside work); boundary values of the cores counted (none, one,
    // several). Oracle: the format this module states, a row's line
    // reading back as the row (a round trip), and proc(5)'s loadavg.
    #[test]
    fn a_whole_run_s_row_keeps_the_load_a_core_beside_its_processor_time() {
        let loaded = Row {
            processor: Some(130.04),
            load: Some(Load {
                start: 0.254,
                end: 1.5,
            }),
            ..row(60.0, "the commit tier")
        };
        let line = loaded.line();
        assert_eq!(
            line,
            "1766000000\tfeature\t6fa85eb5\t60.0\tok\tthe commit tier\t130.0\t0.25\t1.50\n"
        );
        assert_eq!(
            rows(&line),
            [Row {
                processor: Some(130.0),
                load: Some(Load {
                    start: 0.25,
                    end: 1.5
                }),
                ..row(60.0, "the commit tier")
            }]
        );
        assert_eq!(fields(line.as_bytes())[0].load, rows(&line)[0].load);
        // A load beside work, which a whole run never counts, is not
        // written: the line is a stage's of eight.
        let counted = Row {
            work: Some(7),
            ..loaded.clone()
        };
        assert_eq!(
            rows(&counted.line()),
            [Row {
                processor: Some(130.0),
                work: Some(7),
                ..row(60.0, "the commit tier")
            }]
        );
        // A load without a processor time is not written: the line is six.
        let unmeasured = Row {
            processor: None,
            ..loaded
        };
        assert_eq!(rows(&unmeasured.line()), [row(60.0, "the commit tier")]);
        let read = rows(
            "1\tcommit\ta\t2\tok\tw\t3\t0.5\t0.75\n\
             2\tcommit\ta\t2\tok\tw\t3\t0.5\n\
             3\tcommit\ta\t2\tok\tw\t3\tlow\t0.75\n\
             4\tcommit\ta\t2\tok\tw\t3\t0.5\thigh\n\
             5\tcommit\ta\t2\tok\tw\tmany\t0.5\t0.75\n\
             6\tcommit\ta\t2\tok\tw\t3\t0.5\t0.75\t1\n",
        );
        let said: Vec<(&str, Option<Load>)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.load))
            .collect();
        assert_eq!(
            said,
            [(
                "1",
                Some(Load {
                    start: 0.5,
                    end: 0.75
                })
            )]
        );
        // A core's share of the one-minute load average, over the
        // processors online: a `cpu<n>` line each, the sum's `cpu` none.
        let loadavg = "6.00 5.10 4.00 3/912 40211\n";
        let stat = |cores: usize| -> String {
            let each = (0..cores)
                .map(|core| format!("cpu{core} 1 2 3\n"))
                .collect::<Vec<_>>()
                .concat();
            format!("cpu 4 5 6\n{each}cpufreq 1\nintr 7\n")
        };
        assert_eq!(Load::per_core(loadavg, &stat(4)), Some(1.5));
        assert_eq!(Load::per_core(loadavg, &stat(1)), Some(6.0));
        assert_eq!(Load::per_core(loadavg, &stat(0)), None);
        assert_eq!(Load::per_core("", &stat(4)), None);
        assert_eq!(Load::per_core("-1 0 0 1/1 1", &stat(4)), None);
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
        let places = places(None, None, Some(home.path()));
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
        let home = Some(Path::new("/home/u"));
        assert_eq!(
            places(None, Some("/var/state"), home).directory("abc").ok(),
            Some(PathBuf::from("/var/state/atomos-ci/abc"))
        );
        let relative = places(None, Some("state"), home);
        assert_eq!(
            relative.directory("abc").ok(),
            Some(PathBuf::from("/home/u/.local/state/atomos-ci/abc")),
            "a relative XDG_STATE_HOME is ignored, as the specification says"
        );
        let named = places(Some("/h"), Some("/var/state"), home);
        assert_eq!(named.directory("abc").ok(), Some(PathBuf::from("/h")));
        assert_eq!(
            places(None, None, None)
                .directory("abc")
                .map_err(|error| atomos_error::said(&error)),
            Err(
                "no place for the history: ATOMOS_CI_HISTORY is not set: neither XDG_STATE_HOME \
                 nor HOME names an absolute path"
                    .to_owned()
            )
        );
        // A relative HOME is no home, as the specification says of every
        // place it names (the one reading, atomos_directories).
        let relative_home = places(None, None, Some(Path::new("home/u")));
        assert!(matches!(
            relative_home.directory("abc"),
            Err(Error::Homeless(_))
        ));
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

        // Requirement: every row the driver keeps reads back as it was
        // kept, its processor time and work among them (roadmap M0.440).
        // Technique: property over rows of any times, work or none.
        // Oracle: a round trip, times to the tenth a line writes.
        #[test]
        fn every_row_reads_back_from_its_line(
            seconds in 0u32..100_000,
            processor in proptest::option::of(0u32..100_000),
            work in proptest::option::of(any::<u64>()),
        ) {
            let kept = Row {
                processor: processor.map(|tenths| f64::from(tenths) / 10.0),
                work,
                ..row(f64::from(seconds) / 10.0, "commit")
            };
            prop_assert_eq!(rows(&kept.line()), [kept]);
        }
    }
}
