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
//! - [`again`]: its programs as cargo starts them handed other arguments,
//!   so that the groups of a crate that name their tests are asked of cargo
//!   once.
//!
//! A recording is made by cargo's runner: [`runner`] writes the
//! configuration that makes the driver's own program ([`own_program`])
//! the runner of the host `rustc` names ([`host`]) -- for a stage's one
//! build of its test programs ([`crate::test_steps::built`]), the first
//! answer ([`crate::first_answer`]) and the one build of the tests that
//! write files ([`crate::bless::built`]).

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_conformance::lists::identity::{Target, TestIdentity};
use atomos_json::Value;
use serde::{Deserialize, Deserializer};

/// The variable cargo names the package a program is built of in.
const PACKAGE: &str = "CARGO_PKG_NAME";

/// The beginning of the name of each variable cargo names a binary of the
/// crate in, which the crate's tests start.
pub const BINARY: &str = "CARGO_BIN_EXE_";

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
    /// The target of its crate cargo built it from, written `<lib|bin|
    /// test>/<name>` as the lists' one identity of a test names it
    /// ([`Target`]): none until cargo's artifact messages have said it
    /// ([`super::targets`]), which a step's recording waits for.
    #[serde(default, deserialize_with = "target_of")]
    pub target: Option<Target>,
    /// The features of its crate cargo built it with, as the same artifact
    /// message said them: none until it has, or where it built it with
    /// none.
    #[serde(default)]
    pub features: Vec<String>,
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

atomos_error::error! {
    /// Why a recording could not be made or read.
    #[derive(Debug)]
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
}

/// Which file `path` is now: its device and inode, `-` where there is none.
#[must_use]
pub fn built(path: &Path) -> String {
    std::fs::metadata(path).map_or_else(
        |_| "-".to_owned(),
        |metadata| format!("{}:{}", metadata.dev(), metadata.ino()),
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
        let built = environment
            .iter()
            .filter(|(name, _)| name.starts_with(BINARY))
            .map(|(_, binary)| (binary.clone(), built(Path::new(binary))))
            .collect();
        Self {
            program,
            arguments,
            directory,
            environment,
            built,
            target: None,
            features: Vec::new(),
        }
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
        let target = self
            .target
            .as_ref()
            .map(|target| ("target", Value::String(target.to_string())));
        let features = (!self.features.is_empty()).then(|| {
            (
                "features",
                Value::Array(self.features.iter().map(text).collect()),
            )
        });
        let mut line = Value::Object(
            fields
                .into_iter()
                .chain(target)
                .chain(features)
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

/// `text` as a basic string of TOML, its quotes and backslashes escaped.
fn toml_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The configuration that makes the driver's `__programs record` cargo's
/// runner of the host `host`, writing to `recording`, as a stage's
/// recording pass sets it (`ci/legacy.sh`, `test_step_record`): cargo then
/// starts none of the programs, and the runner learns how it would have.
/// Given on cargo's command line, it goes before a runner of the
/// environment or of a configuration file.
#[must_use]
pub fn runner(host: &str, driver: &Path, recording: &Path) -> String {
    let words = [
        driver.display().to_string(),
        "__programs".to_owned(),
        "record".to_owned(),
        recording.display().to_string(),
    ]
    .map(|word| toml_string(&word));
    format!("target.{host}.runner = [{}]", words.join(", "))
}

/// The driver's own program, which records the programs of a build as
/// cargo's runner ([`runner`]).
///
/// # Errors
///
/// [`Error::File`] where it cannot be named.
pub fn own_program() -> Result<PathBuf, Error> {
    std::env::current_exe().map_err(unread(Path::new("/proc/self/exe")))
}

/// What a file at `path` that could not be read is: [`Error::File`].
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File {
        path,
        what: "read",
        source,
    }
}

/// How long `rustc -vV` may take.
const ASKED_WITHIN: Duration = Duration::from_mins(1);

/// The host's target, as `rustc -vV` in `root` names it: the one whose
/// runner [`runner`] sets; none where it names none.
///
/// # Errors
///
/// `rustc` could not be started, or ran past its bound.
pub fn host(root: &Path) -> Result<Option<String>, atomos_syscall_process::supervision::Error> {
    let said =
        crate::process::Program::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("-vV")
            .current_dir(root)
            .output(ASKED_WITHIN)?;
    Ok(hosted(&String::from_utf8_lossy(&said.output)))
}

/// The host `rustc -vV` names in what it `said`.
fn hosted(said: &str) -> Option<String> {
    said.lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
}

/// `recorded` appended to the recording at `path`, as one line.
///
/// # Errors
///
/// [`Error::File`] where it could not be written.
pub fn noted(path: &Path, recorded: &Recorded) -> Result<(), Error> {
    crate::evidence::appended(path, crate::evidence::Absent::Made, &recorded.line()).map_err(
        |source| Error::File {
            path: path.to_owned(),
            what: "written",
            source,
        },
    )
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
    let bytes = std::fs::read(path).map_err(unread(path))?;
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

    use super::{
        Error, Recorded, again, built, handed, host, hosted, noted, own_program, read, runner,
        stale, write,
    };

    /// Verifies: REQ-CI-6128, REQ-CI-6272. Technique: syntax -- a path with
    /// a quote and a backslash. Oracle: specification -- TOML's basic
    /// string, as cargo reads `--config`.
    #[test]
    fn the_runner_is_written_as_toml_cargo_reads() {
        assert_eq!(
            runner(
                "x86_64-unknown-linux-gnu",
                Path::new("/t/atomos-xtask"),
                Path::new("/r/a\"b\\c.recorded")
            ),
            "target.x86_64-unknown-linux-gnu.runner = [\"/t/atomos-xtask\", \"__programs\", \
             \"record\", \"/r/a\\\"b\\\\c.recorded\"]"
        );
    }

    /// Verifies: REQ-CI-6128, REQ-CI-6272. Technique: partition -- the host
    /// `rustc -vV` names, none, and the compiler of the test's own build
    /// asked. Oracle: reference -- rustc's own output, and the target this
    /// test was built for.
    #[test]
    fn the_host_is_the_one_rustc_names() {
        assert_eq!(
            hosted("rustc 1.101.0\nhost: x86_64-unknown-linux-gnu\nrelease: 1.101.0\n"),
            Some("x86_64-unknown-linux-gnu".to_owned())
        );
        assert_eq!(hosted("rustc 1.101.0\n"), None);
        let asked = host(Path::new(env!("CARGO_MANIFEST_DIR"))).expect("rustc answered");
        assert!(
            asked
                .as_deref()
                .is_some_and(|host| host.starts_with(std::env::consts::ARCH)),
            "{asked:?}"
        );
        // The driver's own program: the one this test runs in.
        assert_eq!(
            own_program().ok(),
            std::env::current_exe().ok(),
            "the program that records is this one"
        );
    }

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
