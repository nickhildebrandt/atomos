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
//! in the order cargo started them. Three things are asked of it:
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
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own record, appended a line at a time on the build host: no state of a machine, in no image (§5d rule 52)"
)]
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
/// them.
///
/// # Errors
///
/// [`Error::File`] where it cannot be read, [`Error::Line`] for a line that
/// is no program.
pub fn read(path: &Path) -> Result<Vec<Recorded>, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })?;
    text.lines()
        .enumerate()
        .map(|(index, line)| {
            atomos_json::from_str(line).map_err(|error| Error::Line {
                path: path.to_owned(),
                line: index + 1,
                why: error.fault(),
                column: error.column(),
            })
        })
        .collect()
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
/// `path`: each ended by a zero byte, as the shell writes them.
///
/// # Errors
///
/// [`Error::File`] where it cannot be read, [`Error::Unicode`] for an
/// argument that is no text.
pub fn handed(path: &Path) -> Result<Vec<String>, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })?;
    let mut words: Vec<&[u8]> = bytes.split(|byte| *byte == 0).collect();
    // What follows the last zero byte ends no argument.
    words.pop();
    words
        .into_iter()
        .map(|word| {
            String::from_utf8(word.to_vec()).map_err(|_| Error::Unicode {
                what: format!("an argument of {}", path.display()),
            })
        })
        .collect()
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
    let text: String = recorded.iter().map(Recorded::line).collect();
    std::fs::write(path, text).map_err(|source| Error::File {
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

    use super::{Error, Recorded, again, built, handed, noted, read, stale, write};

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
    /// None, one, an empty one, bytes after the last end: the shell's
    /// `printf '%s\0'`.
    #[test]
    fn the_handed_arguments_are_read_up_to_their_last_zero_byte() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let path = directory.path().join("handed");
        for (bytes, expected) in [
            (&b""[..], vec![]),
            (b"first\0", words(&["first"])),
            (b"first\0\0second\0", words(&["first", "", "second"])),
            (b"first\0unended", words(&["first"])),
        ] {
            std::fs::write(&path, bytes).expect("the test's own files");
            assert_eq!(handed(&path).expect("the test's own files"), expected);
        }
        std::fs::write(&path, b"\xff\0").expect("the test's own files");
        assert!(matches!(handed(&path), Err(Error::Unicode { .. })));
        assert!(matches!(
            handed(&directory.path().join("none")),
            Err(Error::File { what: "read", .. })
        ));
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
