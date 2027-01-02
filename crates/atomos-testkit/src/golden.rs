// SPDX-License-Identifier: Apache-2.0

//! A test's output held to its golden file, or written as it: the one
//! compare-or-bless of the workspace (CONTRIBUTING §5d rule 32). Every test
//! that holds an output to a golden file hands it to [`held`] -- or to
//! [`held_by`], where the test judges two outputs alike that are not the
//! same bytes: a picture within its slack, a set written in another order
//! -- and keeps no reading, writing or difference message of its own.
//!
//! A golden is blessed only by `ATOMOS_BLESS=1`; any other value, an empty
//! one among them, and none at all compare ([`Mode`]). A run that blesses
//! holds each output to its golden as a run that does not, and says what it
//! found; it then writes every output that does not hold to its golden --
//! one that differs, or has none -- and leaves a golden that holds as it
//! is, its time too: one that is the output byte for byte, and one the test
//! judges alike, by its own full judgement of what the golden records, so
//! that what compiles it in is not built again and blessing twice writes
//! nothing. An output made anew each run -- the reference's administrators,
//! whose keys are made at random; the bus's transcripts, which hold the
//! recording process's number -- keeps the golden one run wrote for as long
//! as the test judges the next alike: `cargo xtask build generated` run twice
//! writes nothing the second time, and two trees that each generate agree.
//! A golden that is not there is refused unless the run blesses. A
//! difference is shown as `diff -u` shows it, the golden the old text and
//! the output the new, where both are text; otherwise by the first byte
//! that differs.
//!
//! Every golden a test holds an output to is recorded, where the run names
//! a record ([`RECORD`]): its path, a file each, in the directory the
//! variable names. [`COMMAND`] names one, and so learns which goldens its
//! run read: a golden no test of its crate reads in a blessing run of
//! every test is no test's, and goes (CONTRIBUTING §5d rule 32).

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The variable a person sets to bless: `ATOMOS_BLESS`.
pub const VARIABLE: &str = "ATOMOS_BLESS";

/// The variable that names the directory a run records each golden it holds
/// an output to in, a file each: `ATOMOS_GOLDEN_RECORD`, which
/// [`COMMAND`] sets.
pub const RECORD: &str = "ATOMOS_GOLDEN_RECORD";

/// The command that writes golden files: one spelling for every mark a
/// generated file opens with and for [`REMEDY`], which the driver's test
/// holds to its grammar (`atomos-ci`'s `task::tests`), so that a change to
/// the command line changes every mark with it.
pub const COMMAND: &str = "cargo xtask build golden";

/// What a failure says to do where a change is meant; it names
/// [`COMMAND`], as the driver's test holds.
pub const REMEDY: &str = "if the change is meant, ATOMOS_BLESS=1 writes it -- cargo xtask build \
                          golden [--ignored] --package <package> --test <test> [<filter>] -- for \
                          its diff to be read before it is committed";

/// How many lines of a difference are shown; the rest are counted.
const SHOWN: usize = 400;

/// The lines of context around each change of a difference, as `diff -u`
/// gives.
const CONTEXT: usize = 3;

/// The field a golden file written is said with: its path.
const GOLDEN: atomos_journal::entry::FieldName =
    atomos_journal::entry::FieldName::new("ATOMOS_GOLDEN");

/// What a run does with its golden files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Each output is held to its golden file, which is only read.
    Compare,
    /// Each output is written as its golden file where it does not hold to
    /// it -- differs, or has none: `ATOMOS_BLESS=1`.
    Bless,
}

impl Mode {
    /// The mode this run was asked for, by [`VARIABLE`] in its environment.
    #[must_use]
    pub fn asked() -> Self {
        Self::of(std::env::var_os(VARIABLE).as_deref())
    }

    /// The mode a value of [`VARIABLE`] asks for: [`Mode::Bless`] for `1`
    /// alone, [`Mode::Compare`] for every other value and for none.
    #[must_use]
    pub fn of(value: Option<&OsStr>) -> Self {
        if value == Some(OsStr::new("1")) {
            Self::Bless
        } else {
            Self::Compare
        }
    }

    /// Whether the run writes its golden files.
    #[must_use]
    pub const fn blesses(self) -> bool {
        matches!(self, Self::Bless)
    }
}

/// How a test judges an output that is not its golden byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// The output holds to the golden all the same; what differs.
    Alike(String),
    /// The output does not hold to the golden; what differs.
    Differs(String),
}

/// What holding an output to its golden found, as a run that blesses and
/// one that does not both find it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The golden is the output byte for byte.
    Same,
    /// The output is not the golden's bytes, and the test judges it alike;
    /// what differs.
    Alike(String),
    /// The output does not hold to the golden; what differs.
    Differs(String),
    /// There is no golden.
    Missing,
}

/// What holding an output to its golden did, where it held or the run
/// blessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// What the comparison found.
    pub found: Found,
    /// Whether the output was written as the golden: blessing, where it
    /// differed from the golden or there was none.
    pub written: bool,
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let found = match &self.found {
            Found::Same => return f.write_str("the same as its golden"),
            Found::Alike(what) => format!("alike its golden, though not its bytes: {what}"),
            Found::Differs(what) => format!("other than its golden: {what}"),
            Found::Missing => "without a golden".to_owned(),
        };
        if self.written {
            write!(f, "written as its golden, to be read; it was {found}")
        } else {
            f.write_str(&found)
        }
    }
}

/// Why an output did not hold to its golden, or a golden could not be
/// read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// There is no golden, and the run does not bless.
    #[error("{} is not there; {REMEDY}", path.display())]
    Missing {
        /// Where it is looked for.
        path: PathBuf,
    },
    /// The output does not hold to its golden.
    #[error("the output is other than {}; {REMEDY}\n{difference}", path.display())]
    Differs {
        /// The golden.
        path: PathBuf,
        /// What differs.
        difference: String,
    },
    /// The golden could not be read.
    #[error("{} could not be read", path.display())]
    Unreadable {
        /// The golden.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The golden could not be written.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// The golden.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The golden read could not be recorded in the run's record.
    #[error("{} could not be recorded in {}", path.display(), record.display())]
    Unrecorded {
        /// The golden.
        path: PathBuf,
        /// The record [`RECORD`] names.
        record: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// `made` held to the golden file at `path` byte for byte, in the mode the
/// run was asked for ([`Mode::asked`]); what it found, said in the
/// test's log where it was written (`cargo xtask build golden` lists the files).
///
/// # Panics
///
/// Where `made` is not the golden and the run does not bless, there is no
/// golden, or it cannot be read or written: with what differs and the
/// remedy.
#[track_caller]
pub fn held(path: impl AsRef<Path>, made: impl AsRef<[u8]>) -> Held {
    held_by(path, made, |_| None)
}

/// `made` held to the golden file at `path` as [`held`] holds it, but for
/// an output whose bytes are not the golden's: `judged`, given the golden's
/// bytes, says how the two differ where the test takes them as alike
/// ([`Judged::Alike`]) or not ([`Judged::Differs`]); where it says nothing,
/// they differ as text or bytes do.
///
/// # Panics
///
/// As [`held`].
#[track_caller]
pub fn held_by(
    path: impl AsRef<Path>,
    made: impl AsRef<[u8]>,
    judged: impl FnOnce(&[u8]) -> Option<Judged>,
) -> Held {
    held_in(Mode::asked(), path.as_ref(), made.as_ref(), judged)
}

/// `made` held to the golden file at `path` as [`held`] holds it, its
/// refusal returned rather than raised: for a test that holds many outputs
/// to their goldens -- every page whose transcripts it runs -- and names
/// each that does not hold, not only the first.
///
/// # Errors
///
/// As [`compared`] says, in the mode the run was asked for.
pub fn checked(path: impl AsRef<Path>, made: impl AsRef<[u8]>) -> Result<Held, Error> {
    said_where_written(Mode::asked(), path.as_ref(), made.as_ref(), |_| None)
}

/// [`held_by`], in `mode`.
#[track_caller]
fn held_in(
    mode: Mode,
    path: &Path,
    output: &[u8],
    judged: impl FnOnce(&[u8]) -> Option<Judged>,
) -> Held {
    said_where_written(mode, path, output, judged)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// [`compared`], and a golden written said in the test's log.
fn said_where_written(
    mode: Mode,
    path: &Path,
    output: &[u8],
    judged: impl FnOnce(&[u8]) -> Option<Judged>,
) -> Result<Held, Error> {
    let held = compared(mode, path, output, judged)?;
    if held.written {
        atomos_journal::event!(
            Info,
            &atomos_journal::message::test_kit::GOLDEN_WRITTEN,
            fields = &[(GOLDEN, &path.display().to_string())],
            "{held}"
        );
    }
    Ok(held)
}

/// `output` held to the golden file at `path` in `mode`: the same bytes, or
/// alike as `judged` judges the two ([`held_by`]). Blessing, an output
/// that differs from the golden, or has none, is written as it, its
/// directory made where there is none, and what the comparison found is
/// said all the same; a golden that holds -- the same bytes, or alike -- is
/// left as it is. The golden is recorded first, where the run names a
/// record ([`RECORD`]).
///
/// # Errors
///
/// Not blessing, [`Error::Differs`] where the output does not hold,
/// [`Error::Missing`] where there is no golden; [`Error::Unreadable`]
/// where it cannot be read, and blessing, [`Error::Unwritten`] where it
/// cannot be written; [`Error::Unrecorded`] where the record cannot be
/// written.
pub fn compared(
    mode: Mode,
    path: &Path,
    output: &[u8],
    judged: impl FnOnce(&[u8]) -> Option<Judged>,
) -> Result<Held, Error> {
    let record = std::env::var_os(RECORD).map(PathBuf::from);
    recorded(record.as_deref(), path)?;
    let found = match std::fs::read(path) {
        Ok(golden) if golden == output => Found::Same,
        Ok(golden) => match judged(&golden) {
            Some(Judged::Alike(what)) => Found::Alike(what),
            Some(Judged::Differs(what)) => Found::Differs(what),
            None => Found::Differs(difference(path, &golden, output)),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Found::Missing,
        Err(source) => {
            return Err(Error::Unreadable {
                path: path.to_owned(),
                source,
            });
        }
    };
    match (mode, found) {
        (_, found @ (Found::Same | Found::Alike(_))) => Ok(Held {
            found,
            written: false,
        }),
        (Mode::Compare, Found::Differs(difference)) => Err(Error::Differs {
            path: path.to_owned(),
            difference,
        }),
        (Mode::Compare, Found::Missing) => Err(Error::Missing {
            path: path.to_owned(),
        }),
        (Mode::Bless, found @ (Found::Differs(_) | Found::Missing)) => {
            written(path, output)?;
            Ok(Held {
                found,
                written: true,
            })
        }
    }
}

/// How many goldens this process has recorded: each record's own name,
/// beside the process's number, so that the tests of a program running at
/// once, and the test programs of a run, never write one file.
static RECORDED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The golden at `path` recorded in the directory `record`, where the run
/// names one: its whole path, its directory read through its links and
/// without a `.` or `..` where it is there -- the file itself, which may
/// not be there yet, keeps its name; a directory not there yet is kept as
/// written, which the bless reads through its links again after the run --
/// a file of its own, named by the process and its count, written whole.
fn recorded(record: Option<&Path>, path: &Path) -> Result<(), Error> {
    let Some(record) = record else {
        return Ok(());
    };
    let unrecorded = |source: std::io::Error| Error::Unrecorded {
        path: path.to_owned(),
        record: record.to_owned(),
        source,
    };
    let whole = std::path::absolute(path).map_err(unrecorded)?;
    let directory = whole.parent().unwrap_or(&whole);
    let named = match (std::fs::canonicalize(directory), whole.file_name()) {
        (Ok(directory), Some(name)) => directory.join(name),
        _ => whole.clone(),
    };
    let count = RECORDED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let file = record.join(format!("{}-{count}", std::process::id()));
    std::fs::write(file, named.into_os_string().into_encoded_bytes()).map_err(unrecorded)
}

/// `made` written as the golden at `path`, its directory made where there
/// is none.
fn written(path: &Path, made: &[u8]) -> Result<(), Error> {
    let unwritten = |source| Error::Unwritten {
        path: path.to_owned(),
        source,
    };
    // A file's name alone has the current directory, "", as its parent.
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    if !directory.as_os_str().is_empty() {
        std::fs::create_dir_all(directory).map_err(unwritten)?;
    }
    std::fs::write(path, made).map_err(unwritten)
}

/// How `made` differs from `golden`, the golden file at `path`: as `diff
/// -u` shows it where both are UTF-8, at most 400 lines of it and the
/// rest counted; otherwise the first byte that differs and both lengths.
#[must_use]
pub fn difference(path: &Path, golden: &[u8], made: &[u8]) -> String {
    if let (Ok(golden), Ok(made)) = (std::str::from_utf8(golden), std::str::from_utf8(made)) {
        let label = path.display().to_string();
        let shown = atomos_diff::unified(
            golden,
            made,
            atomos_diff::Labels {
                old: &label,
                new: "the output",
            },
            CONTEXT,
        );
        let lines = shown.lines().count();
        if lines <= SHOWN {
            return shown;
        }
        let mut cut: String = shown.split_inclusive('\n').take(SHOWN).collect();
        let _ = write!(
            cut,
            "... and {} more line(s) of the difference",
            lines - SHOWN
        );
        return cut;
    }
    let first = golden
        .iter()
        .zip(made)
        .position(|(golden, made)| golden != made)
        .unwrap_or_else(|| golden.len().min(made.len()));
    format!(
        "the first byte that differs is at offset {first}; the golden has {} bytes, the output {}",
        golden.len(),
        made.len()
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fmt::Write as _;
    use std::path::Path;

    use super::{
        Error, Found, Held, Judged, Mode, REMEDY, checked, compared, difference, held_in, recorded,
        said_where_written,
    };

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_written_output_is_said_and_a_refused_one_panics_with_the_remedy() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("case.txt");
        let log = crate::heard::listen();
        let written = held_in(Mode::Bless, &path, b"one\n", |_| None);
        assert_eq!(
            written.to_string(),
            "written as its golden, to be read; it was without a golden"
        );
        assert_eq!(
            log.said(),
            [crate::heard::Line {
                priority: atomos_journal::Priority::Info,
                identity: Some(&atomos_journal::message::test_kit::GOLDEN_WRITTEN),
                text: written.to_string(),
                fields: vec![("ATOMOS_GOLDEN".to_owned(), path.display().to_string())],
                module: module_path!().trim_end_matches("::tests"),
            }]
        );
        let differed = Held {
            found: Found::Differs("-one\n+two\n".to_owned()),
            written: true,
        };
        assert_eq!(
            differed.to_string(),
            "written as its golden, to be read; it was other than its golden: -one\n+two\n"
        );
        let refused =
            std::panic::catch_unwind(|| held_in(Mode::Compare, &path, b"two\n", |_| None))
                .expect_err("refused");
        let said = refused
            .downcast_ref::<String>()
            .expect("said as text")
            .clone();
        assert!(said.contains(REMEDY), "{said}");
        assert!(said.contains("-one\n+two\n"), "{said}");
    }

    /// Verifies: REQ-CI-796, REQ-CI-6250. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_refusal_is_returned_to_a_test_that_names_every_one() {
        // Partitions of what a test holding many outputs is handed: the
        // same bytes held, other bytes refused with their difference and
        // nothing raised; blessing, written and said.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("page.md");
        std::fs::write(&path, "a\n").expect("a golden");
        assert_eq!(
            checked(&path, "a\n").expect("held").found,
            Found::Same,
            "the same bytes hold in either mode"
        );
        let refused =
            said_where_written(Mode::Compare, &path, b"b\n", |_| None).expect_err("other bytes");
        assert!(
            matches!(&refused, Error::Differs { difference, .. } if difference.contains("-a\n+b\n")),
            "{}",
            atomos_error::said(&refused)
        );
        let log = crate::heard::listen();
        let written = said_where_written(Mode::Bless, &path, b"b\n", |_| None).expect("written");
        assert!(written.written);
        assert_eq!(log.said().len(), 1, "the golden written is said");
        assert_eq!(std::fs::read(&path).expect("read"), b"b\n");
    }

    /// Verifies: REQ-CI-6261. Technique: partition over what is recorded
    /// -- nothing where no record is named, a golden there, one not there
    /// yet, a path through `..`, two at once -- and a record that cannot be
    /// written. Oracle: specification.
    #[test]
    fn each_golden_read_is_recorded_by_its_whole_path_where_a_record_is_named() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = std::fs::canonicalize(directory.path()).expect("its whole path");
        let record = root.join("read");
        std::fs::create_dir(&record).expect("the record's directory");
        let golden = root.join("golden/a.txt");
        std::fs::create_dir(root.join("golden")).expect("a golden directory");
        std::fs::write(&golden, "a\n").expect("a golden");
        recorded(None, &golden).expect("nothing to record");
        assert_eq!(
            std::fs::read_dir(&record).expect("read").count(),
            0,
            "no record named, none written"
        );
        recorded(Some(&record), &golden).expect("recorded");
        recorded(Some(&record), &golden).expect("recorded again");
        recorded(Some(&record), &root.join("golden/../golden/new.txt")).expect("recorded");
        recorded(Some(&record), &root.join("nowhere/../b.txt")).expect("recorded");
        let held = compared(Mode::Compare, &golden, b"a\n", |_| None).expect("held");
        assert_eq!(held.found, Found::Same);
        let mut read: Vec<String> = std::fs::read_dir(&record)
            .expect("read")
            .map(|entry| std::fs::read_to_string(entry.expect("an entry").path()).expect("read"))
            .collect();
        read.sort();
        assert_eq!(
            read,
            [
                golden.display().to_string(),
                golden.display().to_string(),
                root.join("golden/new.txt").display().to_string(),
                root.join("nowhere/../b.txt").display().to_string(),
            ],
            "each read a file of its own, a directory that is not there as written"
        );
        let unwritten = recorded(Some(&root.join("nowhere")), &golden)
            .expect_err("no directory for the record");
        assert!(
            unwritten.to_string().ends_with(&format!(
                "could not be recorded in {}",
                root.join("nowhere").display()
            )),
            "{}",
            atomos_error::said(&unwritten)
        );
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_value_one_blesses() {
        // Partitions of the variable's values: `1`, another value, the
        // empty value and none (rule 32's specification).
        assert_eq!(Mode::of(Some(OsStr::new("1"))), Mode::Bless);
        assert!(Mode::of(Some(OsStr::new("1"))).blesses());
        for other in ["0", "", "yes", "11", " 1"] {
            let mode = Mode::of(Some(OsStr::new(other)));
            assert_eq!(mode, Mode::Compare, "{other:?}");
            assert!(!mode.blesses(), "{other:?}");
        }
        assert_eq!(Mode::of(None), Mode::Compare);
    }

    /// The modification time of `path`.
    fn time(path: &Path) -> std::time::SystemTime {
        std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .expect("a time")
    }

    /// Verifies: REQ-CI-796, REQ-CI-798. Technique: partition. Oracle: specification.
    #[test]
    fn a_comparison_holds_the_same_bytes_and_refuses_others_and_a_missing_golden() {
        // Partitions of what a run that does not bless finds: the same
        // bytes, other bytes, no golden; and it writes nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("case.txt");
        std::fs::write(&path, "a\nb\n").expect("a golden");
        let held = compared(Mode::Compare, &path, b"a\nb\n", |_| None).expect("held");
        assert_eq!(
            held,
            Held {
                found: Found::Same,
                written: false
            }
        );
        assert_eq!(held.to_string(), "the same as its golden");
        let error = compared(Mode::Compare, &path, b"a\nc\n", |_| None).expect_err("differs");
        let said = atomos_error::said(&error);
        assert!(
            said.contains(&format!("the output is other than {}", path.display())),
            "{said}"
        );
        assert!(said.contains("ATOMOS_BLESS=1 writes it"), "{said}");
        assert!(said.contains("@@ -1,2 +1,2 @@\n a\n-b\n+c\n"), "{said}");
        assert_eq!(std::fs::read(&path).expect("read"), b"a\nb\n");
        let missing = directory.path().join("none/case.txt");
        let error = compared(Mode::Compare, &missing, b"a\n", |_| None).expect_err("missing");
        assert!(
            matches!(error, Error::Missing { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).contains("is not there; if the change is meant"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(!missing.exists());
    }

    /// Verifies: REQ-CI-796. Technique: state transition. Oracle: specification.
    #[test]
    fn blessing_writes_what_differs_or_is_missing_and_leaves_the_same_untouched() {
        // State transitions of a golden under blessing: missing -> written,
        // other -> written, the same -> left, its time too.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("deep/case.txt");
        let held = compared(Mode::Bless, &path, b"one\n", |_| None).expect("written");
        assert_eq!(
            held,
            Held {
                found: Found::Missing,
                written: true
            }
        );
        assert_eq!(
            held.to_string(),
            "written as its golden, to be read; it was without a golden"
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"one\n");
        let held = compared(Mode::Bless, &path, b"two\n", |_| None).expect("written");
        assert!(held.written);
        assert!(
            matches!(&held.found, Found::Differs(what) if what.contains("-one\n+two\n")),
            "{held:?}"
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"two\n");
        let before = dated(&path);
        let held = compared(Mode::Bless, &path, b"two\n", |_| None).expect("the same");
        assert_eq!(held.found, Found::Same);
        assert!(!held.written);
        assert_eq!(time(&path), before);
    }

    /// Dates the golden at `path` to the epoch, which a write would date
    /// now: what shows it left untouched.
    fn dated(path: &Path) -> std::time::SystemTime {
        let before = std::time::SystemTime::UNIX_EPOCH;
        std::fs::File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(before))
            .expect("dated");
        before
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_judged_output_holds_when_alike_and_blessing_leaves_its_golden() {
        // Partitions of a test's judgement of other bytes: alike holds,
        // and blessing leaves the golden as it is, its time too; differing
        // fails with the test's own words.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("set.txt");
        std::fs::write(&path, "b\na\n").expect("a golden");
        let alike = |golden: &[u8]| {
            assert_eq!(golden, b"b\na\n");
            Some(Judged::Alike("the order".to_owned()))
        };
        let held = compared(Mode::Compare, &path, b"a\nb\n", alike).expect("alike");
        assert_eq!(held.found, Found::Alike("the order".to_owned()));
        assert!(!held.written);
        assert_eq!(
            held.to_string(),
            "alike its golden, though not its bytes: the order"
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"b\na\n");
        let differs = |_: &[u8]| Some(Judged::Differs("c is new".to_owned()));
        let error = compared(Mode::Compare, &path, b"a\nb\nc\n", differs).expect_err("differs");
        assert!(
            atomos_error::said(&error).ends_with("\nc is new"),
            "{}",
            atomos_error::said(&error)
        );
        let before = dated(&path);
        let held = compared(Mode::Bless, &path, b"a\nb\n", alike).expect("left");
        assert_eq!(
            held,
            Held {
                found: Found::Alike("the order".to_owned()),
                written: false
            }
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"b\na\n");
        assert_eq!(time(&path), before);
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_golden_its_test_judges_other_is_refused_by_a_comparison_and_written_by_blessing() {
        // The breaker of the alike golden kept: where the test's judgement
        // finds the golden other -- in what it records, not in the bytes
        // drawn anew -- a comparison is red and blessing writes the output,
        // after which it is the golden byte for byte.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("set.txt");
        std::fs::write(&path, "b\na\n").expect("a golden");
        let differs = |golden: &[u8]| {
            assert_eq!(golden, b"b\na\n");
            Some(Judged::Differs("c is new".to_owned()))
        };
        let error = compared(Mode::Compare, &path, b"a\nb\nc\n", differs).expect_err("red");
        assert!(
            matches!(&error, Error::Differs { difference, .. } if difference == "c is new"),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"b\na\n");
        let held = compared(Mode::Bless, &path, b"a\nb\nc\n", differs).expect("written");
        assert_eq!(
            held,
            Held {
                found: Found::Differs("c is new".to_owned()),
                written: true
            }
        );
        assert_eq!(
            held.to_string(),
            "written as its golden, to be read; it was other than its golden: c is new"
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"a\nb\nc\n");
        let held = compared(Mode::Compare, &path, b"a\nb\nc\n", differs).expect("the same");
        assert_eq!(held.found, Found::Same);
    }

    /// The output of a run that draws its key anew: `key: <drawn>`.
    fn drawn(key: &str) -> Vec<u8> {
        format!("name: ada\nkey: {key}\n").into_bytes()
    }

    /// A test's judgement of [`drawn`] outputs: alike where all but the
    /// key is the same.
    fn but_the_key(made: &[u8]) -> impl Fn(&[u8]) -> Option<Judged> {
        let shape = |text: &[u8]| -> Vec<u8> {
            String::from_utf8_lossy(text)
                .lines()
                .filter(|line| !line.starts_with("key: "))
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes()
        };
        let made = shape(made);
        move |golden| {
            Some(if shape(golden) == made {
                Judged::Alike("the key, drawn anew".to_owned())
            } else {
                Judged::Differs("other than the key".to_owned())
            })
        }
    }

    /// Verifies: REQ-CI-796. Technique: state transition. Oracle: specification.
    #[test]
    fn blessing_twice_writes_a_drawn_output_once_where_its_test_judges_it_alike() {
        // Missing -> written by the first blessing; a second run draws
        // another key, which its test judges alike -> left: blessing twice
        // writes nothing the second time.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("drawn.txt");
        let first = drawn("AAAAone");
        let held = compared(Mode::Bless, &path, &first, but_the_key(&first)).expect("written");
        assert!(held.written);
        let before = dated(&path);
        let second = drawn("AAAAtwo");
        let held = compared(Mode::Bless, &path, &second, but_the_key(&second)).expect("left");
        assert_eq!(held.found, Found::Alike("the key, drawn anew".to_owned()));
        assert!(!held.written);
        assert_eq!(std::fs::read(&path).expect("read"), first);
        assert_eq!(time(&path), before);
        // Another name beside the drawn key: other in what the golden
        // records, red under compare.
        let renamed = drawn("AAAAtwo")
            .into_iter()
            .chain(b"name: bert\n".iter().copied())
            .collect::<Vec<_>>();
        let error = compared(Mode::Compare, &path, &renamed, but_the_key(&renamed))
            .expect_err("other than the key");
        assert!(
            matches!(&error, Error::Differs { difference, .. } if difference == "other than the key"),
            "{}",
            atomos_error::said(&error)
        );
        // The breaker: one drawn key judged by its bytes alone is written
        // by every blessing.
        let held = compared(Mode::Bless, &path, &second, |_| None).expect("written");
        assert!(held.written);
        assert!(
            matches!(&held.found, Found::Differs(what) if what.contains("-key: AAAAone\n+key: AAAAtwo")),
            "{held:?}"
        );
        assert_eq!(std::fs::read(&path).expect("read"), second);
    }

    /// Verifies: REQ-CI-796. Technique: boundary. Oracle: specification.
    #[test]
    fn a_golden_that_cannot_be_read_or_written_is_said_with_its_path() {
        // Boundary: a directory where the golden should be is neither read
        // nor written, in either mode.
        let directory = tempfile::tempdir().expect("a directory");
        for mode in [Mode::Compare, Mode::Bless] {
            let error = compared(mode, directory.path(), b"x", |_| None).expect_err("refused");
            assert!(
                matches!(error, Error::Unreadable { .. }),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("{} could not be read", directory.path().display())),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A link to a place in a directory that is not there: no golden to
        // read, and none to be written through it.
        let link = directory.path().join("golden");
        std::os::unix::fs::symlink(directory.path().join("nowhere/golden"), &link).expect("a link");
        let error = compared(Mode::Bless, &link, b"x", |_| None).expect_err("unwritten");
        assert!(
            matches!(error, Error::Unwritten { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error
                .to_string()
                .starts_with(&format!("{} could not be written", link.display())),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-798. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_difference_is_a_unified_diff_of_text_and_an_offset_of_bytes() {
        // Partitions of what differs: text, shown as `diff -u` shows it;
        // bytes that are no UTF-8, shown by the first offset; and a text
        // longer than is shown, cut and counted.
        let path = Path::new("tests/golden/case/out.txt");
        assert_eq!(
            difference(path, b"a\n", b"b\n"),
            "--- tests/golden/case/out.txt\n+++ the output\n@@ -1 +1 @@\n-a\n+b\n"
        );
        assert_eq!(
            difference(path, &[0xff, 1, 2], &[0xff, 1, 3, 4]),
            "the first byte that differs is at offset 2; the golden has 3 bytes, the output 4"
        );
        assert_eq!(
            difference(path, &[0xff, 1], &[0xff, 1, 3]),
            "the first byte that differs is at offset 2; the golden has 2 bytes, the output 3"
        );
        let many = (0..1000).fold(String::new(), |mut many, line| {
            let _ = writeln!(many, "{line}");
            many
        });
        let shown = difference(path, b"", many.as_bytes());
        assert_eq!(shown.lines().count(), 401);
        assert!(
            shown.ends_with("... and 603 more line(s) of the difference"),
            "{}",
            &shown[shown.len() - 80..]
        );
    }
}
