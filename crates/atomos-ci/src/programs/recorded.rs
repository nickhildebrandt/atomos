// SPDX-License-Identifier: Apache-2.0

//! How cargo starts a step's test programs, as the driver noted it while it
//! stood in as cargo's runner (decision 0144, point 1): each program's file,
//! its arguments, the directory and the whole environment cargo started it
//! in, which build of each binary of its crate its tests start it was
//! recorded beside, and the target of its crate cargo built it from, as
//! cargo's artifact messages said it once the step's build had ended
//! ([`super::targets`]). What cargo hands a test program is so taken from
//! cargo itself, never rebuilt beside it.
//!
//! A step's recording is a file of one JSON object a line, a program each,
//! in the order cargo started them ([`Recording`], its one reader and
//! writer). Three things are asked of it:
//!
//! - [`noted`]: a program appended, as cargo hands it to its runner;
//! - [`stale`]: whether a binary its programs start was built again since,
//!   by another build -- cargo links every build of a crate's binary,
//!   whatever its features, to one path (`CARGO_BIN_EXE_<name>`);
//! - [`Recorded::rebuilt`]: whether the program itself was built again
//!   since -- a later build of its target writes the same path -- so that
//!   a test run again long after its run (`cargo xtask rerun`) never runs
//!   another build than the one that failed. Apart from [`stale`]'s: within
//!   a run no other build writes a test program's path, whose name carries
//!   its build's hash, features and profile included, while every build of a
//!   crate's binary writes the one path its tests start; only a later run's
//!   build of the same target replaces the program itself;
//! - [`again`]: its programs as cargo starts them handed other arguments,
//!   so that the groups of a crate that name their tests are asked of cargo
//!   once.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_conformance::lists::identity::{Target, TestIdentity};
use atomos_json::Value;
use serde::{Deserialize, Deserializer};

/// The variable cargo names the package a program is built of in.
const PACKAGE: &str = "CARGO_PKG_NAME";

/// The beginning of the name of each variable cargo names a binary of the
/// crate in, which the crate's tests start.
const BINARY: &str = "CARGO_BIN_EXE_";

/// A program as cargo starts it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Recorded {
    /// Its file.
    pub program: String,
    /// What cargo handed it.
    pub arguments: Vec<String>,
    /// The directory cargo started it in: its package's.
    pub directory: String,
    /// The whole environment cargo started it with.
    pub environment: BTreeMap<String, String>,
    /// Which file each binary its tests start was as it was recorded
    /// ([`built`]), by the binary's path.
    #[serde(default)]
    pub built: BTreeMap<String, String>,
    /// Which file the program itself was as it was recorded ([`built`]):
    /// none only in a recording written by hand.
    #[serde(default)]
    pub program_built: Option<String>,
    /// The target of its crate cargo built it from, written `<lib|bin|
    /// test>/<name>` as the lists' one identity of a test names it
    /// ([`Target`]): none until cargo's artifact messages have said it
    /// ([`super::targets`]), which a step's recording waits for.
    #[serde(default, deserialize_with = "target_of")]
    pub target: Option<Target>,
}

/// The target a recording's `target` field writes, `<lib|bin|test>/<name>`:
/// any other text is no program's fields.
fn target_of<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Target>, D::Error> {
    let written = Option::<String>::deserialize(deserializer)?;
    written
        .map(|written| {
            Target::of(&written).ok_or_else(|| {
                serde::de::Error::custom(format!("{written:?} names no target of a crate"))
            })
        })
        .transpose()
}

/// Why a recording could not be made or read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read or written.
    #[error("{} could not be {what}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Read or written.
        what: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line of a recording is no program: why, said as JSON's reader
    /// classes it and where, never by the text it read.
    #[error("line {line} of {} is no recorded program: {why}, at its column {column}", path.display())]
    Line {
        /// The recording.
        path: PathBuf,
        /// The line's number, from 1.
        line: usize,
        /// What kind of fault, as `atomos_json::Error::fault` says it.
        why: &'static str,
        /// Where in the line.
        column: usize,
    },
    /// What cargo handed is no text: a recording holds text alone.
    #[error("{what} is no UTF-8 text, and a recording holds text")]
    Unicode {
        /// What it is.
        what: String,
    },
    /// A file of the arguments a step's command handed holds none as the
    /// step writes them.
    #[error("{} holds no arguments as a step's command hands them", path.display())]
    Handed {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: Unhanded,
    },
}

/// Why a recording's text is no recording: the line that is no program,
/// why -- as JSON's reader classes it, or cut short where no line end ends
/// it -- and where, never by the text it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line} is no recorded program: {why}, at its column {column}")]
pub struct Unread {
    /// The line's number, from 1.
    pub line: usize,
    /// What kind of fault, as `atomos_json::Error::fault` says it.
    pub why: &'static str,
    /// Where in the line, in characters, from 1.
    pub column: usize,
}

impl Unread {
    /// The same fault, said of the line numbered `line`.
    fn at(self, line: usize) -> Self {
        Self { line, ..self }
    }
}

/// Why a file of the arguments a step's command handed holds none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unhanded {
    /// An argument is no UTF-8 text.
    #[error("its argument {argument} is no UTF-8 text")]
    Unicode {
        /// Which, from 1.
        argument: usize,
    },
    /// What follows the last zero byte is an argument cut short: no zero
    /// byte ends it.
    #[error("its last argument is cut short: no zero byte ends it")]
    Unended,
}

/// What a line not ended by a line end is, as [`Unread::why`] says it: the
/// words JSON's reader says a document cut short in.
const UNENDED: &str = "it ends before it is whole";

/// A step's recording as its file holds it: each program's line
/// ([`Recorded::line`]), in the order cargo started them, each ended by a
/// line end. The driver alone writes it, standing in as cargo's runner, in
/// the run's directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recording {
    /// Its programs, in the order cargo started them.
    pub programs: Vec<Recorded>,
}

impl Recording {
    /// The recording `text` is: each line a program, and each ended by a
    /// line end, so that a recording cut short -- a line written in part
    /// when its writer ended -- is refused, and one cut at a line's end
    /// reads as the programs of its whole lines.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a line that is no program, or that no line end ends.
    pub fn read(text: &str) -> Result<Self, Unread> {
        Self::read_lines(text)
            .map(|(line, read)| read.map_err(|unread| unread.at(line)))
            .collect::<Result<_, _>>()
            .map(|programs| Self { programs })
    }

    /// Each line of `text` by its number, from 1, read as a program or not:
    /// the one reader of a recording's lines, which [`Recording::read`]
    /// holds whole and a reader that passes a line over takes one by one.
    pub fn read_lines(text: &str) -> impl Iterator<Item = (usize, Result<Recorded, Unread>)> + '_ {
        text.split_inclusive('\n')
            .enumerate()
            .map(|(index, written)| {
                let read = match written.strip_suffix('\n') {
                    None => Err(Unread {
                        line: 0,
                        why: UNENDED,
                        column: written.chars().count() + 1,
                    }),
                    Some(written) => atomos_json::from_str(written).map_err(|error| Unread {
                        line: 0,
                        why: error.fault(),
                        column: error.column(),
                    }),
                };
                (index + 1, read)
            })
    }

    /// Its text: each program's line, in its order.
    #[must_use]
    pub fn written(&self) -> String {
        lines(&self.programs)
    }
}

/// The arguments a step's command handed its programs, as its file holds
/// them: each ended by a zero byte, as `ci/legacy.sh` writes them with the
/// shell's `printf '%s\0'`. An argument holds no zero byte: a shell's word
/// cannot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Handed {
    /// The arguments, in their order.
    pub arguments: Vec<String>,
}

impl Handed {
    /// The arguments `bytes` hold: each UTF-8 text ended by a zero byte, so
    /// that what reads is written again as the very bytes, and a file cut
    /// short within an argument is refused.
    ///
    /// # Errors
    ///
    /// [`Unhanded::Unicode`] for an argument that is no text, and
    /// [`Unhanded::Unended`] for bytes after the last zero byte.
    pub fn read(bytes: &[u8]) -> Result<Self, Unhanded> {
        let mut words: Vec<&[u8]> = bytes.split(|byte| *byte == 0).collect();
        // What follows the last zero byte -- nothing, where it is the last
        // byte -- ends no argument.
        if words.pop().is_some_and(|unended| !unended.is_empty()) {
            return Err(Unhanded::Unended);
        }
        let arguments = words
            .into_iter()
            .enumerate()
            .map(|(at, word)| {
                std::str::from_utf8(word)
                    .map(str::to_owned)
                    .map_err(|_| Unhanded::Unicode { argument: at + 1 })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { arguments })
    }

    /// Its bytes: each argument and a zero byte.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for argument in &self.arguments {
            bytes.extend_from_slice(argument.as_bytes());
            bytes.push(0);
        }
        bytes
    }
}

/// The text of `recorded`: each program's line, in its order.
fn lines(recorded: &[Recorded]) -> String {
    recorded.iter().map(Recorded::line).collect()
}

/// Which file `path` is now: its device, its inode and when it was last
/// written, to the nanosecond, `-` where there is none. The time beside
/// the inode, since a file system gives a new file the number of one just
/// removed -- as a linker's output replaces the build before it -- and the
/// pair alone would then say the same file.
#[must_use]
pub fn built(path: &Path) -> String {
    std::fs::metadata(path).map_or_else(
        |_| "-".to_owned(),
        |metadata| {
            format!(
                "{}:{}:{}.{:09}",
                metadata.dev(),
                metadata.ino(),
                metadata.mtime(),
                metadata.mtime_nsec()
            )
        },
    )
}

impl Recorded {
    /// `program`, handed `arguments` in `directory` with `environment`, as
    /// cargo starts it, and which file each binary of its crate its tests
    /// start is now.
    #[must_use]
    pub fn new(
        program: String,
        arguments: Vec<String>,
        directory: String,
        environment: BTreeMap<String, String>,
    ) -> Self {
        let built_now = environment
            .iter()
            .filter(|(name, _)| name.starts_with(BINARY))
            .map(|(_, binary)| (binary.clone(), built(Path::new(binary))))
            .collect();
        let program_built = Some(built(&Path::new(&directory).join(&program)));
        Self {
            program,
            arguments,
            directory,
            environment,
            built: built_now,
            program_built,
            target: None,
        }
    }

    /// Its program's file: as cargo named it, from the directory it
    /// started it in.
    #[must_use]
    pub fn file(&self) -> PathBuf {
        Path::new(&self.directory).join(&self.program)
    }

    /// Whether its program was built again since it was recorded, by
    /// another build that wrote its path -- or removed -- as
    /// [`Self::program_built`] says; never for a recording that says not.
    #[must_use]
    pub fn rebuilt(&self) -> bool {
        self.program_built
            .as_ref()
            .is_some_and(|then| built(&self.file()) != *then)
    }

    /// Its line of a recording: one JSON object, its fields by their names.
    #[must_use]
    pub fn line(&self) -> String {
        let text = |text: &String| Value::String(text.clone());
        let map = |pairs: &BTreeMap<String, String>| {
            Value::Object(
                pairs
                    .iter()
                    .map(|(name, value)| (name.clone(), text(value)))
                    .collect(),
            )
        };
        let fields = [
            ("program", text(&self.program)),
            (
                "arguments",
                Value::Array(self.arguments.iter().map(text).collect()),
            ),
            ("directory", text(&self.directory)),
            ("environment", map(&self.environment)),
            ("built", map(&self.built)),
        ];
        let program_built = self
            .program_built
            .as_ref()
            .map(|built| ("program_built", text(built)));
        let target = self
            .target
            .as_ref()
            .map(|target| ("target", Value::String(target.to_string())));
        let mut line = Value::Object(
            fields
                .into_iter()
                .chain(program_built)
                .chain(target)
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
        .to_string();
        line.push('\n');
        line
    }

    /// The package cargo built it of, as cargo named it to the program
    /// (`CARGO_PKG_NAME`); none where the environment recorded has not it.
    #[must_use]
    pub fn package(&self) -> Option<&str> {
        self.environment.get(PACKAGE).map(String::as_str)
    }

    /// Its test `name` by the lists' one identity: its package and its
    /// target as cargo said them, its full name as libtest says it; none
    /// where the recording holds no package or no target.
    #[must_use]
    pub fn identity(&self, name: &str) -> Option<TestIdentity> {
        Some(TestIdentity {
            crate_name: self.package()?.to_owned(),
            target: self.target.clone()?,
            test: name.to_owned(),
        })
    }

    /// The binaries its tests start that another build has replaced since
    /// it was recorded.
    #[must_use]
    pub fn replaced(&self) -> Vec<&str> {
        self.built
            .iter()
            .filter(|(binary, then)| built(Path::new(binary)) != **then)
            .map(|(binary, _)| binary.as_str())
            .collect()
    }
}

/// What this process was started with, as cargo's runner: `program` and
/// its `arguments`, its directory and its whole environment, as text.
///
/// # Errors
///
/// [`Error::Unicode`] for a word, a directory or a variable that is no
/// text; [`Error::File`] where the directory cannot be said.
pub fn of_this_process(program: String, arguments: Vec<String>) -> Result<Recorded, Error> {
    let directory = std::env::current_dir().map_err(|source| Error::File {
        path: PathBuf::from("."),
        what: "named as the directory cargo started its runner in",
        source,
    })?;
    let directory = directory
        .to_str()
        .ok_or_else(|| Error::Unicode {
            what: format!("the directory {}", directory.display()),
        })?
        .to_owned();
    let environment = std::env::vars_os()
        .map(|(name, value)| match (name.to_str(), value.to_str()) {
            (Some(name), Some(value)) => Ok((name.to_owned(), value.to_owned())),
            _ => Err(Error::Unicode {
                what: format!("the variable {}", name.to_string_lossy()),
            }),
        })
        .collect::<Result<_, _>>()?;
    Ok(Recorded::new(program, arguments, directory, environment))
}

/// `recorded` appended to the recording at `path`, as one line.
///
/// # Errors
///
/// [`Error::File`] where it could not be written.
pub fn noted(path: &Path, recorded: &Recorded) -> Result<(), Error> {
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .and_then(|mut file| file.write_all(recorded.line().as_bytes()))
        .map_err(|source| Error::File {
            path: path.to_owned(),
            what: "written",
            source,
        })
}

/// The programs of the recording at `path`, in the order cargo started
/// them ([`Recording::read`]).
///
/// # Errors
///
/// [`Error::File`] where it cannot be read, [`Error::Line`] for a line that
/// is no program or that no line end ends.
pub fn read(path: &Path) -> Result<Vec<Recorded>, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })?;
    Recording::read(&text)
        .map(|recording| recording.programs)
        .map_err(|error| Error::Line {
            path: path.to_owned(),
            line: error.line,
            why: error.why,
            column: error.column,
        })
}

/// Of the recordings `paths`, those with a program whose binaries another
/// build has replaced since ([`Recorded::replaced`]).
///
/// # Errors
///
/// Where one cannot be read ([`read`]).
pub fn stale(paths: &[PathBuf]) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    for path in paths {
        if read(path)?
            .iter()
            .any(|recorded| !recorded.replaced().is_empty())
        {
            found.push(path.clone());
        }
    }
    Ok(found)
}

/// The arguments a step's command handed its programs, from the file at
/// `path`: each ended by a zero byte, as the shell writes them
/// ([`Handed::read`]).
///
/// # Errors
///
/// [`Error::File`] where it cannot be read, [`Error::Handed`] for an
/// argument that is no text or that no zero byte ends.
pub fn handed(path: &Path) -> Result<Vec<String>, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })?;
    Handed::read(&bytes)
        .map(|handed| handed.arguments)
        .map_err(|source| Error::Handed {
            path: path.to_owned(),
            source,
        })
}

/// The programs of `recorded`, which cargo started handed `before` --
/// those after `--` of the step's command -- as cargo starts them handed
/// `after` instead, any arguments before them kept and the rest of how each
/// is started the same; none where a program's arguments do not end with
/// `before` -- cargo hands them as given, and adds `--quiet` after them for
/// `cargo test -q` -- or a binary it starts was built again since.
#[must_use]
pub fn again(recorded: &[Recorded], before: &[String], after: &[String]) -> Option<Vec<Recorded>> {
    recorded
        .iter()
        .map(|program| {
            if !program.replaced().is_empty() {
                return None;
            }
            let kept = program.arguments.len().checked_sub(before.len())?;
            if program.arguments[kept..] != *before {
                return None;
            }
            let mut taken = program.clone();
            taken.arguments.truncate(kept);
            taken.arguments.extend(after.iter().cloned());
            Some(taken)
        })
        .collect()
}

/// `recorded` written to `path`, a program a line.
///
/// # Errors
///
/// [`Error::File`] where it could not be written.
pub fn write(path: &Path, recorded: &[Recorded]) -> Result<(), Error> {
    std::fs::write(path, lines(recorded)).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "written",
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_conformance::lists::identity::Target;
    use atomos_testkit::golden;
    use proptest::prelude::*;

    use super::{
        Error, Handed, Recorded, Recording, Unhanded, Unread, again, built, handed, noted, read,
        stale, write,
    };

    fn program(arguments: &[&str]) -> Recorded {
        Recorded::new(
            "/planted/program-0123abcd".to_owned(),
            arguments.iter().map(|word| (*word).to_owned()).collect(),
            "/planted".to_owned(),
            BTreeMap::from([("PLANTED".to_owned(), "1".to_owned())]),
        )
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-610. Technique: partition. Oracle: specification.
    /// Arguments before the handed ones, none, `--quiet` after them, too few:
    /// the rule as 0144 point 1 states it.
    #[test]
    fn again_hands_the_programs_other_arguments_only_where_they_were_handed_the_step_s() {
        let shaped = vec![program(&["--planted-before", "first", "x"])];
        let taken =
            again(&shaped, &words(&["first", "x"]), &words(&["named_test"])).unwrap_or_default();
        assert_eq!(taken.len(), 1);
        assert_eq!(
            taken[0].arguments,
            words(&["--planted-before", "named_test"])
        );
        assert_eq!(taken[0].environment, shaped[0].environment);
        assert_eq!(
            again(&[program(&["first"])], &words(&["other"]), &[]),
            None,
            "a program not handed the step's arguments"
        );
        assert_eq!(
            again(&[program(&["first", "--quiet"])], &words(&["first"]), &[]),
            None,
            "cargo test -q adds --quiet after what the step handed"
        );
        assert_eq!(
            again(&[program(&[])], &words(&["first"]), &[]),
            None,
            "fewer arguments than the step handed"
        );
        assert_eq!(
            again(&[program(&[])], &[], &words(&["a"])).map(|taken| taken[0].arguments.clone()),
            Some(words(&["a"]))
        );
    }

    /// Verifies: REQ-CI-610. Technique: state-transition. Oracle: observation.
    /// Recorded, untouched, replaced: the file's device and inode.
    #[test]
    fn a_binary_built_again_since_makes_its_recording_stale_and_not_taken_again() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let binary = directory.path().join("binary");
        std::fs::write(&binary, "the first build\n").expect("the test's own files");
        let mut environment = BTreeMap::new();
        environment.insert(
            "CARGO_BIN_EXE_binary".to_owned(),
            binary.display().to_string(),
        );
        let linked = Recorded::new(
            "/bin/true".to_owned(),
            Vec::new(),
            "/".to_owned(),
            environment,
        );
        let path = directory.path().join("linked");
        noted(&path, &linked).expect("the test's own files");
        assert_eq!(
            stale(std::slice::from_ref(&path)).expect("the test's own files"),
            Vec::<std::path::PathBuf>::new()
        );
        let next = directory.path().join("binary.next");
        std::fs::write(&next, "another build\n").expect("the test's own files");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&next),
            atomos_syscall_process::replacement::Name::path(&binary),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .expect("the test's own files");
        assert_eq!(
            stale(std::slice::from_ref(&path)).expect("the test's own files"),
            vec![path.clone()]
        );
        let read_back = read(&path).expect("the test's own files");
        assert_eq!(read_back[0].replaced(), vec![binary.display().to_string()]);
        assert_eq!(again(&read_back, &[], &[]), None);
        assert_eq!(built(&directory.path().join("none")), "-");
    }

    /// Verifies: REQ-CI-6134. Technique: state-transition -- a program
    /// recorded, untouched, built again at its path, removed; and one whose
    /// recording says not which file it was. Oracle: observation -- the
    /// file's device, inode and time of its last write, read back from the
    /// recording.
    #[test]
    fn a_program_built_again_at_its_path_since_it_was_recorded_is_said_rebuilt() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let file = directory.path().join("window-01");
        std::fs::write(&file, "the run's build\n").expect("the test's own files");
        let recorded = Recorded::new(
            "window-01".to_owned(),
            Vec::new(),
            directory.path().display().to_string(),
            BTreeMap::new(),
        );
        assert_eq!(recorded.file(), file);
        assert_eq!(recorded.program_built, Some(built(&file)));
        let path = directory.path().join("recorded");
        noted(&path, &recorded).expect("the test's own files");
        let read_back = read(&path).expect("the test's own files");
        assert_eq!(read_back, std::slice::from_ref(&recorded));
        assert!(!read_back[0].rebuilt());
        let next = directory.path().join("window-01.next");
        std::fs::write(&next, "a later build\n").expect("the test's own files");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&next),
            atomos_syscall_process::replacement::Name::path(&file),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .expect("the test's own files");
        assert!(read_back[0].rebuilt());
        std::fs::remove_file(&file).expect("the test's own files");
        assert!(read_back[0].rebuilt());
        let unsaid = Recorded {
            program_built: None,
            ..recorded
        };
        assert!(!unsaid.rebuilt());
    }

    /// Verifies: REQ-CI-610. Technique: boundary. Oracle: specification.
    /// None, one, an empty one, bytes after the last end, an argument that
    /// is no text: the shell's `printf '%s\0'`, which ends every argument it
    /// writes, so that bytes after the last end are an argument cut short.
    #[test]
    fn the_handed_arguments_are_each_ended_by_a_zero_byte() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let path = directory.path().join("handed");
        for (bytes, expected) in [
            (&b""[..], vec![]),
            (b"first\0", words(&["first"])),
            (b"first\0\0second\0", words(&["first", "", "second"])),
        ] {
            std::fs::write(&path, bytes).expect("the test's own files");
            assert_eq!(handed(&path).expect("the test's own files"), expected);
            assert_eq!(
                Handed::read(bytes).map(|handed| handed.written()),
                Ok(bytes.to_vec()),
                "written again as read"
            );
        }
        for (bytes, refused) in [
            (&b"first\0unended"[..], Unhanded::Unended),
            (b"\xff\0", Unhanded::Unicode { argument: 1 }),
            (b"first\0\xff\0", Unhanded::Unicode { argument: 2 }),
        ] {
            std::fs::write(&path, bytes).expect("the test's own files");
            assert!(
                matches!(handed(&path), Err(Error::Handed { source, .. }) if source == refused),
                "{bytes:?}"
            );
            assert_eq!(Handed::read(bytes), Err(refused));
        }
        assert!(matches!(
            handed(&directory.path().join("none")),
            Err(Error::File { what: "read", .. })
        ));
    }

    /// Verifies: REQ-CI-610. Technique: boundary. Oracle: specification.
    /// A recording's text: none, whole lines, a line no line end ends --
    /// alone and after a whole one --, an empty line, and a line of no
    /// program after a whole one, each refused by its line and column.
    #[test]
    fn a_recording_s_text_is_whole_lines_each_ended() {
        let programs = vec![program(&["a"]), program(&[])];
        let recording = Recording {
            programs: programs.clone(),
        };
        let text = recording.written();
        assert_eq!(text.matches('\n').count(), 2);
        assert_eq!(Recording::read(&text), Ok(recording));
        assert_eq!(Recording::read(""), Ok(Recording::default()));
        let first = programs[0].line();
        let unended = first.trim_end_matches('\n');
        let cut = |line| Unread {
            line,
            why: "it ends before it is whole",
            column: unended.chars().count() + 1,
        };
        assert_eq!(Recording::read(unended), Err(cut(1)));
        assert_eq!(Recording::read(&format!("{first}{unended}")), Err(cut(2)));
        assert!(
            matches!(
                Recording::read(&format!("{first}\n")),
                Err(Unread { line: 2, .. })
            ),
            "an empty line"
        );
        assert_eq!(
            Recording::read(&format!("{first}{{\"program\": 1}}\n")),
            Err(Unread {
                line: 2,
                why: "a value is not what the document holds there",
                column: 13,
            })
        );
    }

    /// Verifies: REQ-CI-610. Technique: golden file. Oracle: the recording's own writers.
    /// The seeds of the fuzz target `read_runner_recording`
    /// (`fuzz/corpus/read_runner_recording`), each written by
    /// [`Recording::written`] or [`Handed::written`] and held byte for byte
    /// to what they write now -- `ATOMOS_BLESS=1 cargo test -p atomos-ci
    /// --lib programs::recorded` writes them again: a recording of one
    /// program; one of two, the second with its target and a binary its
    /// tests start; one of words JSON escapes; the one of two cut within its
    /// last line, which is refused; the arguments a step handed, an empty
    /// one among them; and those cut within the last.
    #[test]
    fn the_fuzz_target_s_seeds_are_written_by_the_recording_s_writers() {
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_runner_recording");
        let plain = Recording {
            programs: vec![program(&["--exact", "tests::a"])],
        };
        let mut targeted = program(&[]);
        targeted.target = Target::of("test/window");
        targeted
            .built
            .insert("/planted/binary".to_owned(), "64769:1234".to_owned());
        let two = Recording {
            programs: vec![program(&["a"]), targeted],
        };
        let escaped = Recording {
            programs: vec![Recorded {
                program: "/planted/control\u{1}character".to_owned(),
                arguments: words(&["", "a b", "tab\there", "line\nend", "quote\"back\\slash"]),
                directory: "/".to_owned(),
                environment: BTreeMap::new(),
                built: BTreeMap::new(),
                program_built: None,
                target: None,
            }],
        };
        let whole = two.written();
        let cut = &whole[..whole.len() - 5];
        let arguments = Handed {
            arguments: words(&["--exact", "tests::a", ""]),
        };
        let handed_bytes = arguments.written();
        let handed_cut = &handed_bytes[..15];
        for (file, seed) in [
            ("plain", plain.written().into_bytes()),
            ("two-programs", whole.clone().into_bytes()),
            ("escaped-words", escaped.written().into_bytes()),
            ("cut", cut.as_bytes().to_vec()),
            ("handed", handed_bytes.clone()),
            ("handed-cut", handed_cut.to_vec()),
        ] {
            golden::held(corpus.join(file), seed);
        }
        for recording in [&plain, &two, &escaped] {
            assert_eq!(
                Recording::read(&recording.written()).as_ref(),
                Ok(recording)
            );
        }
        assert!(matches!(
            Recording::read(cut),
            Err(Unread {
                line: 2,
                why: "it ends before it is whole",
                ..
            })
        ));
        assert_eq!(Handed::read(&handed_bytes), Ok(arguments));
        assert_eq!(Handed::read(handed_cut), Err(Unhanded::Unended));
    }

    /// Any text a program's field may hold, a line end and a quote among
    /// its characters.
    fn field_text() -> impl Strategy<Value = String> {
        "(?s).{0,8}"
    }

    /// Any program as cargo's runner records it.
    fn any_program() -> impl Strategy<Value = Recorded> {
        let pairs = || proptest::collection::btree_map(field_text(), field_text(), 0..3);
        let target = prop_oneof![
            Just(None),
            proptest::sample::select(vec!["lib/atomos_ci", "bin/atomos", "test/window"])
                .prop_map(Target::of),
        ];
        (
            field_text(),
            proptest::collection::vec(field_text(), 0..3),
            field_text(),
            pairs(),
            pairs(),
            proptest::option::of(field_text()),
            target,
        )
            .prop_map(
                |(program, arguments, directory, environment, built, program_built, target)| {
                    Recorded {
                        program,
                        arguments,
                        directory,
                        environment,
                        built,
                        program_built,
                        target,
                    }
                },
            )
    }

    /// Any arguments a shell's `printf '%s\0'` writes: no zero byte in one.
    fn any_arguments() -> impl Strategy<Value = Vec<String>> {
        proptest::collection::vec("[^\\x00]{0,6}", 0..4)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-610. Technique: property. Oracle: invariant.
        /// Any recording reads back from its text as itself, and any
        /// arguments a step handed from their bytes.
        #[test]
        fn any_recording_reads_back_as_itself(
            programs in proptest::collection::vec(any_program(), 0..3),
            arguments in any_arguments(),
        ) {
            let recording = Recording { programs };
            prop_assert_eq!(Recording::read(&recording.written()), Ok(recording.clone()));
            let handed = Handed { arguments };
            prop_assert_eq!(Handed::read(&handed.written()), Ok(handed.clone()));
        }

        /// Verifies: REQ-CI-610. Technique: property, boundary. Oracle: invariant.
        /// A recording cut at every character short of whole reads, where
        /// the cut is at a line's end, as the programs of its whole lines,
        /// and is refused anywhere else; the arguments a step handed, cut at
        /// every byte short of whole, read at an argument's end as the whole
        /// arguments before it, and are refused anywhere else.
        #[test]
        fn a_recording_cut_short_reads_as_its_whole_lines_or_is_refused(
            programs in proptest::collection::vec(any_program(), 0..3),
            arguments in any_arguments(),
        ) {
            let text = Recording { programs: programs.clone() }.written();
            for at in (0..text.len()).filter(|at| text.is_char_boundary(*at)) {
                let read = Recording::read(&text[..at]);
                if at == 0 || text.as_bytes()[at - 1] == b'\n' {
                    let whole = text[..at].matches('\n').count();
                    prop_assert_eq!(read, Ok(Recording { programs: programs[..whole].to_vec() }));
                } else {
                    prop_assert!(read.is_err());
                }
            }
            let bytes = Handed { arguments: arguments.clone() }.written();
            for at in 0..bytes.len() {
                let read = Handed::read(&bytes[..at]);
                if at == 0 || bytes[at - 1] == 0 {
                    let whole = bytes[..at].split(|byte| *byte == 0).count() - 1;
                    prop_assert_eq!(read, Ok(Handed { arguments: arguments[..whole].to_vec() }));
                } else {
                    prop_assert!(read.is_err());
                }
            }
        }
    }

    /// Verifies: REQ-CI-610, REQ-CI-673. Technique: partition. Oracle: relation.
    /// A recording read back as written, its target where it has one, and
    /// each kind of broken line refused by its number and column.
    #[test]
    fn a_recording_reads_back_as_written_and_a_line_of_no_program_is_named() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let path = directory.path().join("recorded");
        let mut targeted = program(&["b", "--exact"]);
        targeted.target = Target::of("test/window");
        // A test of it by the one identity: its package and its target as
        // cargo said them; none without the one or the other.
        assert_eq!(program(&[]).identity("closes"), None);
        assert_eq!(targeted.identity("closes"), None);
        targeted
            .environment
            .insert("CARGO_PKG_NAME".to_owned(), "atomos-files".to_owned());
        assert_eq!(targeted.package(), Some("atomos-files"));
        assert_eq!(
            targeted.identity("closes").map(|test| test.to_string()),
            Some("atomos-files/test/window/closes".to_owned())
        );
        let programs = vec![program(&["a"]), targeted];
        write(&path, &programs).expect("the test's own files");
        assert_eq!(read(&path).expect("the test's own files"), programs);
        // A target that is none of a crate's is no program's fields.
        std::fs::write(
            &path,
            programs[1]
                .line()
                .replace("\"test/window\"", "\"bench/window\""),
        )
        .expect("the test's own files");
        assert!(matches!(
            read(&path),
            Err(Error::Line {
                line: 1,
                why: "a value is not what the document holds there",
                ..
            })
        ));
        std::fs::write(&path, "{\"program\": 1}\n").expect("the test's own files");
        let error = read(&path).err().map(|error| error.to_string());
        assert_eq!(
            error,
            Some(format!(
                "line 1 of {} is no recorded program: a value is not what the document holds \
                 there, at its column 13",
                path.display()
            ))
        );
        for (line, why) in [
            ("{\"program\"", "it ends before it is whole"),
            ("program", "it is no JSON"),
        ] {
            std::fs::write(&path, format!("{line}\n")).expect("the test's own files");
            assert!(
                matches!(read(&path), Err(Error::Line { line: 1, why: said, .. }) if said == why),
                "{line}"
            );
        }
        assert!(matches!(
            write(Path::new("/proc/no-such/recorded"), &programs),
            Err(Error::File {
                what: "written",
                ..
            })
        ));
        assert!(matches!(
            noted(Path::new("/proc/no-such/recorded"), &programs[0]),
            Err(Error::File {
                what: "written",
                ..
            })
        ));
        assert!(matches!(
            stale(&[directory.path().join("none")]),
            Err(Error::File { what: "read", .. })
        ));
    }
}
