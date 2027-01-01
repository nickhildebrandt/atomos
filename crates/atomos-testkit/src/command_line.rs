// SPDX-License-Identifier: Apache-2.0

//! A program's command line held to its tree in `atomos-arguments`' model
//! (the owner, 2026-12-23, D-20261223-0659-4: one way to read options in
//! all of atomos, GNU's), for every program of atomos:
//!
//! - a start line -- the words a unit, a D-Bus service file, a udev rule or
//!   another program starts it with -- read by the tree as a command to
//!   run, the invocation it reads given back for the test to look at
//!   ([`started`]): a start line the tree refuses is a program that does
//!   not start; a unit's command lines read as systemd reads them, by the
//!   one reader of unit files, `atomos-unit-file` ([`unit_commands`],
//!   [`unit_command`]) -- a D-Bus service file's `Exec=` too, one form
//!   with one reader (the coordinator's ruling of 2026-12-27) --, so that
//!   the words a test reads are the words the program receives;
//! - every start line of a program the modules write, read where their
//!   golden copies lie ([`shipped`]) and held to the program's tree by the
//!   program's own tests ([`unread_shipped`]), so that no other crate links
//!   a program's library to read its start lines (C-DEPS-3);
//! - every start of a program another crate's tests make -- a claim's
//!   script, a test image's unit, a controller's start -- held to that
//!   crate's golden ([`held_starts`]) and read by the program's tree in the
//!   program's own tests ([`unread_held`]), for the same rule;
//! - the program itself answering `--version`, `--help` and a word it does
//!   not know as every program of atomos answers them, before it does
//!   anything else ([`unanswered`]).
//!
//! Each says what breaks a rule in a sentence, so that a test asserts the
//! invocation or an empty list.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_arguments::{Asked, Environment, Invocation, Program, read};
use atomos_journal::Priority;
use atomos_unit_file::Statement;
use atomos_unit_file::specifier::{UNKNOWN, Unit};

use crate::run::Run;

atomos_error::error! {
    /// Why a start line is not read as the words its program receives.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// systemd does not read a unit's command line as written.
        #[error("{value:?} is not read by systemd as written: {cause}")]
        Unit {
            /// The command line.
            value: String,
            /// What systemd reads otherwise.
            cause: atomos_unit_file::command::Error,
        },
        /// systemd loads nothing of the unit file: a line of it it refuses.
        #[error("the unit file is not loaded by systemd: {refused}")]
        File {
            /// The line, and why.
            refused: atomos_unit_file::Refused,
        },
        /// A unit's command line holds a word only the machine fills in.
        #[error(
            "{value:?} holds a word only the machine fills in -- a variable, or a specifier of the \
             unit's name or of a person's directories --, so that its program receives another"
        )]
        FilledIn {
            /// The command line.
            value: String,
        },
    }
}

atomos_error::error! {
    /// Why words a program is started with start nothing.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unstarted {
        /// The program's tree refuses them.
        #[error("{program} {words:?} is refused by its tree: {refusal}")]
        Refused {
            /// The program, its tree's root's name.
            program: &'static str,
            /// The words, after the program's name.
            words: Vec<OsString>,
            /// The refusal, in the words the program would say it in.
            refusal: String,
        },
        /// They ask for its help or its version.
        #[error("{program} {words:?} asks for the help or the version, and starts nothing")]
        Asked {
            /// The program, its tree's root's name.
            program: &'static str,
            /// The words, after the program's name.
            words: Vec<OsString>,
        },
    }
}

/// The invocation `words`, a program's words after its name, start the
/// program of `line` with: what its tree reads them as, run as a unit or
/// another program runs it -- no variable of the environment standing for
/// a flag, and `POSIXLY_CORRECT` not set.
///
/// # Errors
///
/// Why the words start nothing: the tree refuses them, in the words the
/// program would say it in, or they ask for its help or its version.
pub fn started(line: &Program, words: &[impl AsRef<OsStr>]) -> Result<Invocation, Unstarted> {
    let words: Vec<OsString> = words
        .iter()
        .map(|word| word.as_ref().to_os_string())
        .collect();
    let program = line.root.name;
    match read(line, &words, &Environment::default()) {
        Ok(Asked::Run(invocation)) => Ok(invocation),
        Ok(Asked::Help(_) | Asked::Version) => Err(Unstarted::Asked { program, words }),
        Err(refused) => Err(Unstarted::Refused {
            program,
            refusal: String::from_utf8_lossy(&refused.refusal.text()).into_owned(),
            words,
        }),
    }
}

/// The commands of every command line `directive=value` of `text`, a unit
/// file's -- its statements read as systemd's parser reads them
/// (`atomos_unit_file::statements`), each value read as [`unit_command`]
/// reads it --, in order: each its prefixes, and the words its program
/// receives, the program first.
///
/// # Errors
///
/// A line systemd refuses the file for, or the first command line that is
/// not read as the words its program receives.
pub fn unit_commands(text: &str, directive: &str) -> Result<Vec<(String, Vec<String>)>, Error> {
    let mut commands = Vec::new();
    for statement in atomos_unit_file::statements(text) {
        match statement {
            Statement::Assigned(assignment) if assignment.key == directive => {
                commands.extend(unit_command(&assignment.value)?);
            }
            Statement::Refused(refused) => return Err(Error::File { refused }),
            _ => {}
        }
    }
    Ok(commands)
}

/// The commands of one command line of a unit's, `value`, as systemd reads
/// them (systemd.service(5) "Command lines": `atomos_unit_file::command`), one or
/// several parted by a lone `;`: each its prefixes and the words its
/// program receives, the program first -- for `@` without the process's
/// own name, which is no argument.
///
/// The unit is read as one whose name is not known, of a person's manager:
/// a specifier of the name or of a person's directories, which only the
/// machine resolves, is never guessed.
///
/// # Errors
///
/// What systemd reads otherwise than written -- an escape it does not
/// decode, a quote not closed, a specifier it does not know -- and a word
/// only the machine fills in: a variable, or a specifier of the unit's.
pub fn unit_command(value: &str) -> Result<Vec<(String, Vec<String>)>, Error> {
    let unknown = Unit {
        name: None,
        system: false,
    };
    let commands =
        atomos_unit_file::command::commands(value, &unknown).map_err(|cause| Error::Unit {
            value: value.to_owned(),
            cause,
        })?;
    commands
        .into_iter()
        .map(|command| {
            if command.words.iter().any(|word| word.contains(UNKNOWN)) {
                Err(Error::FilledIn {
                    value: value.to_owned(),
                })
            } else {
                Ok((command.prefixes, command.words))
            }
        })
        .collect()
}

atomos_error::error! {
    /// Why the golden copies or the goldens a program's starts are read from
    /// could not be read ([`shipped`], [`unread_shipped`], [`unread_held`]).
    #[derive(Debug)]
    pub enum Unfound {
        /// No folder above the asking crate's holds a workspace: a
        /// `Cargo.toml` beside `crates/`.
        #[error("no workspace holds {}", folder.display())]
        Workspace {
            /// The asking crate's folder.
            folder: PathBuf,
        },
        /// The workspace holds no crate atomos-modules.
        #[error("{} holds no crate atomos-modules", folder.display())]
        Modules {
            /// The asking crate's folder.
            folder: PathBuf,
        },
        /// A folder or a file could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The folder or the file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

/// A start line of a program of atomos's in what the modules write, as
/// their golden copies hold it ([`shipped`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shipped {
    /// Where it is: the golden copy, the file in it and the line.
    pub place: String,
    /// The file of the image that holds it, by its path there.
    pub file: String,
    /// The program it starts, by its path (`atomos_programs::PROGRAMS`).
    pub program: String,
    /// The words after the program, as systemd's reader gives them; or
    /// why that reader does not read the line as words.
    pub words: Result<Vec<String>, String>,
}

/// Every start line of a program of atomos's in what the modules write:
/// each `Exec*=` line of a unit's or a drop-in's and each `Exec=` of a
/// D-Bus service file, in every golden copy of atomos-modules' cases --
/// the copies its `tests/golden.rs` holds the modules to, read where they
/// lie, never copied -- whose program is one of the programs table's,
/// read as systemd reads a command line, by the one reader of the form
/// ([`unit_command`]). A line that reader does not read as words -- one
/// with a specifier no unit fills in -- is given with why, its program its
/// first word as written. `manifest` is the asking crate's folder
/// (`CARGO_MANIFEST_DIR`), from which the workspace's is found.
///
/// # Errors
///
/// The workspace or atomos-modules not found, or a folder or a golden copy
/// that could not be read ([`Unfound`]).
pub fn shipped(manifest: &Path) -> Result<Vec<Shipped>, Unfound> {
    let golden = modules_golden(manifest)?;
    let mut shipped = Vec::new();
    for copy in copies(&golden)? {
        let text = std::fs::read_to_string(&copy).map_err(|source| Unfound::Unread {
            path: copy.clone(),
            source,
        })?;
        for (path, file) in copied_files(&text) {
            let Some(unit) = commanding(&path) else {
                continue;
            };
            for (line, value) in start_lines(&file, unit) {
                let place = format!("{}: {path}: {line}", copy.display());
                match unit_command(&value) {
                    Ok(commands) => {
                        for (_, words) in commands {
                            if let Some((first, rest)) = words.split_first()
                                && of_atomos(first)
                            {
                                shipped.push(Shipped {
                                    place: place.clone(),
                                    file: path.clone(),
                                    program: first.clone(),
                                    words: Ok(rest.to_vec()),
                                });
                            }
                        }
                    }
                    Err(error) => {
                        let first = value
                            .trim_start_matches(['-', '+', '@', ':', '!', '|'])
                            .split([' ', '\t'])
                            .next()
                            .unwrap_or_default();
                        if of_atomos(first) {
                            shipped.push(Shipped {
                                place,
                                file: path.clone(),
                                program: first.to_owned(),
                                words: Err(atomos_error::said(&error)),
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(shipped)
}

/// The starts of a program that others write, read by its tree
/// ([`unread_shipped`], [`unread_held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadStarts {
    /// Where they are, sorted, each once: for the modules' start lines each
    /// file of the image that holds one, an instance's unit by its
    /// template's name; for another crate's words each golden, as
    /// `<crate>/<place>`.
    pub places: Vec<String>,
    /// What breaks, each in a sentence: a start the tree refuses, or reads
    /// as a question for the help or the version, said with where it is; a
    /// line systemd's reader does not read; or what could not be read.
    pub unread: Vec<String>,
}

/// Every start line the modules write of the program whose tree `line` is
/// ([`shipped`]), read by that tree as a command to run, and the files
/// that hold them. A program's own tests hold its start lines so, its
/// library linked by its own targets alone (C-DEPS-3); `manifest` is its
/// folder.
#[must_use]
pub fn unread_shipped(line: &Program, manifest: &Path) -> ReadStarts {
    let name = line.root.name;
    let mut read = ReadStarts {
        places: Vec::new(),
        unread: Vec::new(),
    };
    let Some(program) = atomos_programs::PROGRAMS
        .iter()
        .find(|program| program.name == name)
    else {
        read.unread
            .push(format!("{name} is no program of the programs table's"));
        return read;
    };
    let shipped = match shipped(manifest) {
        Ok(shipped) => shipped,
        Err(error) => {
            read.unread.push(atomos_error::said(&error));
            return read;
        }
    };
    for each in shipped.iter().filter(|each| each.program == program.path) {
        read.places.push(template_of(&each.file));
        match &each.words {
            Err(why) => read.unread.push(format!("{}: {why}", each.place)),
            Ok(words) => {
                if let Err(why) = started(line, words) {
                    read.unread.push(format!("{}: {why}", each.place));
                }
            }
        }
    }
    read.places.sort();
    read.places.dedup();
    read
}

/// The path of an instance's unit file by its template's name -- `a@b.service`
/// as `a@.service` --, any other path as it is.
fn template_of(path: &str) -> String {
    let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
    match (file.split_once('@'), file.rfind('.')) {
        (Some((unit, _)), Some(kind)) if kind > unit.len() => {
            let kind = &file[kind..];
            if folder.is_empty() {
                format!("{unit}@{kind}")
            } else {
                format!("{folder}/{unit}@{kind}")
            }
        }
        _ => path.to_owned(),
    }
}

/// Whether `path` is a program of atomos's, the programs table's.
fn of_atomos(path: &str) -> bool {
    atomos_programs::PROGRAMS
        .iter()
        .any(|program| program.path == path)
}

/// The starts of `program` -- by its name, the programs table's -- a test
/// of another crate's makes, each the words after the program's path, held
/// to that crate's golden `tests/golden/started/<program>.<place>.txt` by
/// the one compare-or-bless ([`crate::golden::held`]): a start a line, its
/// words apart by tabs. The program's own tests read them by its tree
/// ([`unread_held`]), so that the crate that writes the words links no
/// program's library (C-DEPS-3); `manifest` is the writing crate's folder
/// (`CARGO_MANIFEST_DIR`).
///
/// # Panics
///
/// As [`crate::golden::held`]; and where a word holds a tab or a line's
/// end, which a golden's line cannot hold.
#[track_caller]
pub fn held_starts(manifest: &Path, program: &str, place: &str, starts: &[Vec<String>]) {
    let mut text = String::new();
    for words in starts {
        if let Some(word) = words.iter().find(|word| word.contains(['\t', '\n'])) {
            panic!("{word:?} of a start of {program} holds a tab or a line's end");
        }
        text.push_str(&words.join("\t"));
        text.push('\n');
    }
    crate::golden::held(
        manifest.join(format!("tests/golden/started/{program}.{place}.txt")),
        text,
    );
}

/// Every start of the program whose tree `line` is that the workspace's
/// crates' tests hold ([`held_starts`]), read where their goldens lie,
/// never copied, by that tree as a command to run. A program's own tests
/// hold so the words other crates write for it -- a claim's script, a test
/// image's unit, a controller's start -- its library linked by its own
/// targets alone (C-DEPS-3); `manifest` is its folder.
#[must_use]
pub fn unread_held(line: &Program, manifest: &Path) -> ReadStarts {
    let name = line.root.name;
    let mut held = ReadStarts {
        places: Vec::new(),
        unread: Vec::new(),
    };
    let crates = match workspace_crates(manifest) {
        Ok(crates) => crates,
        Err(error) => {
            held.unread.push(atomos_error::said(&error));
            return held;
        }
    };
    let prefix = format!("{name}.");
    for folder in crates {
        let held_here = folder.join("tests/golden/started");
        if !held_here.is_dir() {
            continue;
        }
        let goldens = match copies(&held_here) {
            Ok(goldens) => goldens,
            Err(error) => {
                held.unread.push(atomos_error::said(&error));
                continue;
            }
        };
        for golden in goldens {
            let Some(place) = golden
                .file_name()
                .and_then(|file| file.to_str())
                .and_then(|file| file.strip_prefix(&prefix))
                .and_then(|file| file.strip_suffix(".txt"))
            else {
                continue;
            };
            let owner = folder.file_name().unwrap_or_default().to_string_lossy();
            held.places.push(format!("{owner}/{place}"));
            match std::fs::read_to_string(&golden) {
                Ok(text) => {
                    for (number, start) in text.lines().enumerate() {
                        let words: Vec<&str> = start.split('\t').collect();
                        if let Err(why) = started(line, &words) {
                            held.unread
                                .push(format!("{}:{}: {why}", golden.display(), number + 1));
                        }
                    }
                }
                Err(source) => held.unread.push(atomos_error::said(&Unfound::Unread {
                    path: golden.clone(),
                    source,
                })),
            }
        }
    }
    held.places.sort();
    held
}

/// The folders of the workspace's crates, found from the folder of the
/// crate `manifest`: the workspace's is the first above it holding a
/// `Cargo.toml` and `crates/`, its crates found there by the one walk of
/// them ([`crate::workspace::crate_directories`]).
fn workspace_crates(manifest: &Path) -> Result<Vec<PathBuf>, Unfound> {
    let root = manifest
        .ancestors()
        .find(|folder| folder.join("Cargo.toml").is_file() && folder.join("crates").is_dir())
        .ok_or_else(|| Unfound::Workspace {
            folder: manifest.to_owned(),
        })?;
    let crates = root.join("crates");
    crate::workspace::crate_directories(&crates).map_err(|source| Unfound::Unread {
        path: crates.clone(),
        source,
    })
}

/// The folder of atomos-modules' golden copies, among the workspace's
/// crates found from the folder of the crate `manifest`
/// ([`workspace_crates`]).
fn modules_golden(manifest: &Path) -> Result<PathBuf, Unfound> {
    workspace_crates(manifest)?
        .into_iter()
        .find(|folder| {
            folder
                .file_name()
                .is_some_and(|name| name == "atomos-modules")
        })
        .map(|folder| folder.join("tests/golden"))
        .ok_or_else(|| Unfound::Modules {
            folder: manifest.to_owned(),
        })
}

/// Every golden copy's file under `folder`, by path, in order.
fn copies(folder: &Path) -> Result<Vec<PathBuf>, Unfound> {
    let unread = |source| Unfound::Unread {
        path: folder.to_owned(),
        source,
    };
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(unread)? {
        entries.push(entry.map_err(unread)?.path());
    }
    entries.sort();
    let mut files = Vec::new();
    for path in entries {
        if path.is_dir() {
            files.extend(copies(&path)?);
        } else {
            files.push(path);
        }
    }
    Ok(files)
}

/// Each file of a golden copy's text, its path and its text: the lines
/// under each `== <path>  <kind>` header up to the next.
fn copied_files(text: &str) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(header) = line.strip_prefix("== ") {
            let path = header.split_once("  ").map_or(header, |(path, _)| path);
            files.push((path.to_owned(), String::new()));
        } else if let Some((_, file)) = files.last_mut() {
            file.push_str(line);
            file.push('\n');
        }
    }
    files
}

/// Whether the file at `path` holds command lines in systemd's form: a
/// unit's or a drop-in's, every `Exec*=` (`Some(true)`), and a D-Bus
/// service file's `Exec=` (`Some(false)`), which the bus starts as written.
fn commanding(path: &str) -> Option<bool> {
    if path.contains("/dbus-1/") && path.ends_with(".service") {
        Some(false)
    } else if path.contains("/systemd/")
        && [".service", ".socket", ".conf"]
            .iter()
            .any(|kind| path.ends_with(kind))
    {
        Some(true)
    } else {
        None
    }
}

/// Each start line of `text`, read as systemd's parser reads it -- its
/// continuations joined, its comments dropped (`atomos_unit_file::statements`):
/// the line, said `Key=value`, and its value -- every `Exec*=` of a unit's
/// (`unit`), the `Exec=` of a D-Bus service file's.
fn start_lines(text: &str, unit: bool) -> Vec<(String, String)> {
    atomos_unit_file::statements(text)
        .into_iter()
        .filter_map(|statement| {
            let Statement::Assigned(assignment) = statement else {
                return None;
            };
            let key = assignment.key.as_str();
            let starts = if unit {
                key.strip_prefix("Exec")
                    .is_some_and(|kind| kind.bytes().all(|byte| byte.is_ascii_alphabetic()))
            } else {
                key == "Exec"
            };
            starts.then(|| {
                (
                    format!("{}={}", assignment.key, assignment.value),
                    assignment.value,
                )
            })
        })
        .collect()
}

atomos_error::error! {
    /// Why a unit's start line does not start the program of a tree.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unrun {
        /// systemd does not read the unit's start lines as written.
        #[error(transparent)]
        Unread(#[from] Error),
        /// A start line names no program.
        #[error("a start line of the unit names no program")]
        NoProgram,
        /// A start line starts another program than the tree's.
        #[error("a start line starts {program}, not {name}")]
        Other {
            /// The program the line starts.
            program: String,
            /// The tree's root's name.
            name: &'static str,
        },
        /// The tree reads its words as no start.
        #[error(transparent)]
        Unstarted(#[from] Unstarted),
    }
}

/// The invocations every command line `directive=` of `unit`, a unit
/// file's text, starts the program of `line` with: each line's program the
/// tree's -- a path whose last part is its root's name --, and the words
/// after it read by the tree as [`started`] reads them.
///
/// # Errors
///
/// What systemd does not read as written ([`unit_commands`]), a line that
/// starts no program or another one, or words the tree starts nothing with.
pub fn unit_started(unit: &str, directive: &str, line: &Program) -> Result<Vec<Invocation>, Unrun> {
    let name = line.root.name;
    unit_commands(unit, directive)?
        .into_iter()
        .map(|(_, words)| {
            let (program, words) = words.split_first().ok_or(Unrun::NoProgram)?;
            if !program.ends_with(&format!("/{name}")) {
                return Err(Unrun::Other {
                    program: program.clone(),
                    name,
                });
            }
            Ok(started(line, words)?)
        })
        .collect()
}

/// What breaks the rule in how `binary`, the program of `line`, answers its
/// command line: `--version` its one line (decision 0068), `--help` the
/// tree's help of its root, each on standard output and with 0, and a word
/// it does not know refused on standard error in GNU's words with the
/// tree's usage status -- each before it does anything else, which the
/// test gives it nothing to do with: no display, no credentials, no
/// socket. One sentence each; empty where nothing does.
#[must_use]
pub fn unanswered(binary: &Path, line: &Program) -> Vec<String> {
    unanswered_at(binary, line, None)
}

/// [`unanswered`] for a program that says a refused command line at
/// `level`, a priority of the journal (`atomos_output::invoked_with_refusals` over
/// `atomos_journal::Lines`): each of GNU's two lines an entry of the
/// catalogue's `command-line-refused`, as the journal's writer says it on a
/// standard error that is not the journal's stream; plain where `level` is
/// none.
#[must_use]
pub fn unanswered_at(binary: &Path, line: &Program, level: Option<Priority>) -> Vec<String> {
    let name = line.root.name;
    let called = binary.display().to_string();
    let unknown = "--atomos-no-such-option";
    let refused = format!(
        "{called}: unrecognized option '{unknown}'\nTry '{called} --help' for more information.\n"
    );
    let asked: [(&str, i32, String, String); 3] = [
        (
            "--version",
            0,
            format!("{}\n", atomos_version::Identity::of(name)),
            String::new(),
        ),
        (
            "--help",
            0,
            atomos_arguments::help(line, &[line.root]),
            String::new(),
        ),
        (
            unknown,
            i32::from(line.usage),
            String::new(),
            level.map_or_else(|| refused.clone(), |level| journalled(&refused, level)),
        ),
    ];
    let mut found = Vec::new();
    for (word, status, out, error) in asked {
        let ran = Run::new(binary)
            .args([word])
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DISPLAY")
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_PID")
            .env_remove("JOURNAL_STREAM")
            .output();
        let said = match ran {
            Ok(said) => said,
            Err(error) => {
                found.push(format!(
                    "{name} {word} did not end: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        let got = (
            said.status.code(),
            String::from_utf8_lossy(&said.stdout).into_owned(),
            String::from_utf8_lossy(&said.stderr).into_owned(),
        );
        if got != (Some(status), out.clone(), error.clone()) {
            found.push(format!(
                "{name} {word} ended {:?} saying {:?} and {:?} on its two streams, and is to \
                 end {status} saying {out:?} and {error:?}",
                got.0, got.1, got.2
            ));
        }
    }
    found
}

/// `text` as a program says it through `atomos_journal::Lines` at `level`
/// on a standard error that is not the journal's stream: each line an
/// entry of the catalogue's `command-line-refused`, written by the
/// journal's own writer, so that the test's oracle is the program's form.
fn journalled(text: &str, level: Priority) -> String {
    let mut said: Vec<u8> = Vec::new();
    {
        let mut lines = atomos_journal::command_line_refusals(&mut said, level);
        let _written = lines.write_all(text.as_bytes());
    }
    String::from_utf8_lossy(&said).into_owned()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_arguments::{
        Argument, Arity, Command, FAILURE, Flag, Kind, Operand, Program, SUCCESS, USAGE,
    };

    use super::{Error, Unstarted, started, unanswered, unit_command, unit_commands};

    /// `--tab`.
    static TAB: Flag = Flag::long("tab", "open a tab");

    /// A program that takes `--tab` and files.
    static ROOT: Command = Command {
        flags: &[&TAB],
        operands: &[Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::Any,
            "a file to open",
        )],
        exits: &[&SUCCESS, &FAILURE, &USAGE],
        ..Command::named("atomos-opener", "open files")
    };

    static LINE: Program = Program {
        root: &ROOT,
        usage: USAGE.status,
        exits: &[&SUCCESS, &FAILURE, &USAGE],
    };

    /// Verifies: REQ-ARG-17. Technique: partition -- a start line the tree
    /// reads, one it refuses, one that asks for the help and one for the
    /// version. Oracle: specification (a start line runs the program only
    /// where its tree reads it as a command to run).
    #[test]
    fn a_start_line_gives_its_invocation_and_each_other_is_said() {
        let invocation = started(&LINE, &["--tab", "a", "b"]).unwrap_or_else(|why| panic!("{why}"));
        assert!(invocation.flag(&TAB));
        assert_eq!(invocation.operands, ["a", "b"]);
        assert_eq!(
            started(&LINE, &["--tub"]).err(),
            Some(Unstarted::Refused {
                program: "atomos-opener",
                words: vec!["--tub".into()],
                refusal: "unrecognized option '--tub'".to_owned(),
            })
        );
        assert_eq!(
            started(&LINE, &["--tub"])
                .map_err(|why| why.to_string())
                .err()
                .as_deref(),
            Some("atomos-opener [\"--tub\"] is refused by its tree: unrecognized option '--tub'")
        );
        for asked in ["--help", "--version"] {
            assert_eq!(
                started(&LINE, &[asked]).err(),
                Some(Unstarted::Asked {
                    program: "atomos-opener",
                    words: vec![asked.into()],
                })
            );
        }
    }

    /// The commands `pairs` name, each its prefixes and its words.
    fn commands(pairs: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
        pairs
            .iter()
            .map(|(prefixes, words)| {
                (
                    (*prefixes).to_owned(),
                    words.iter().map(|word| (*word).to_owned()).collect(),
                )
            })
            .collect()
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each prefix, `@` and
    /// the name it gives the process, a plain word, both quotes, quotes
    /// inside a word, each escape decoded, `%%` and `$$`, `:` and `$$`, a
    /// lone `;` and `\;`, a tab, a line continued and a comment, and each
    /// way a line is not what its program receives. Oracle: specification
    /// (systemd.service(5) "Command lines": `@` hands the second word as
    /// the process's name, never as an argument; systemd.syntax(7)).
    #[test]
    fn a_unit_s_command_line_is_read_as_systemd_reads_it() {
        let unit = "[Service]\nExecStart=-@/usr/lib/atomos/atomos-x take \"a b\" 'c' \
                    d\\\"e 100%% $$HOME x \\; a\"b c\"d\tz\n# ExecStart=/bin/false\n\
                    ExecStartPre=+:|/bin/true $$a\nExecStartPost=/bin/a x ; /bin/b \\\n  y\n\
                    ExecStop = /bin/c\n";
        assert_eq!(
            unit_commands(unit, "ExecStart"),
            Ok(commands(&[(
                "-@",
                &[
                    "/usr/lib/atomos/atomos-x",
                    "a b",
                    "c",
                    "d\"e",
                    "100%",
                    "$HOME",
                    "x",
                    ";",
                    "ab cd",
                    "z",
                ],
            )]))
        );
        assert_eq!(
            unit_commands(unit, "ExecStartPre"),
            Ok(commands(&[("+:|", &["/bin/true", "$$a"])]))
        );
        assert_eq!(
            unit_commands(unit, "ExecStartPost"),
            Ok(commands(&[("", &["/bin/a", "x"]), ("", &["/bin/b", "y"])]))
        );
        assert_eq!(
            unit_commands(unit, "ExecStop"),
            Ok(commands(&[("", &["/bin/c"])]))
        );
        assert_eq!(
            unit_command("a\\n\\tb \\x41 %T"),
            Ok(commands(&[("", &["a\n\tb", "A", "/tmp"])]))
        );
        for (line, why) in [
            ("a \"b", "a \" it opens is never closed"),
            ("a \\q", "\\q is no escape systemd decodes"),
            ("take %z", "\"%z\" holds a specifier systemd does not know"),
            ("%n", "only the machine determines the program \"%n\""),
        ] {
            assert_eq!(
                unit_command(line)
                    .map_err(|error| match error {
                        Error::Unit { cause, .. } => cause.to_string(),
                        other => other.to_string(),
                    })
                    .err()
                    .as_deref(),
                Some(why),
                "{line}"
            );
        }
        for line in [
            "take %i",
            "take %n",
            "take %t",
            "echo $HOME",
            "echo ${HOME}",
        ] {
            assert_eq!(
                unit_command(line),
                Err(Error::FilledIn {
                    value: line.to_owned()
                }),
                "{line}"
            );
        }
        assert!(matches!(
            unit_commands("[Service]\nExecStart=a \"b\n", "ExecStart"),
            Err(Error::Unit { .. })
        ));
        // systemd loads nothing of a file whose header it refuses.
        assert!(matches!(
            unit_commands("[Service\nExecStart=/bin/a\n", "ExecStart"),
            Err(Error::File { .. })
        ));
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- a program that
    /// answers nothing as it should, and one that cannot be started.
    /// Oracle: specification (the GNU Coding Standards, 4.8: `--version`
    /// and `--help` on standard output with 0, a usage error on standard
    /// error with the usage status). Every program holds the kept case.
    #[test]
    fn a_program_that_does_not_answer_as_its_tree_says_is_said_each_way() {
        let said = unanswered(Path::new("/bin/true"), &LINE);
        assert_eq!(said.len(), 3, "{said:?}");
        for (place, word) in ["--version", "--help", "--atomos-no-such-option"]
            .into_iter()
            .enumerate()
        {
            assert!(
                said[place].starts_with(&format!("atomos-opener {word} ended Some(0) saying")),
                "{said:?}"
            );
        }
        let gone = unanswered(Path::new("/nonexistent/atomos-opener"), &LINE);
        assert_eq!(gone.len(), 3, "{gone:?}");
        assert!(
            gone.iter().all(|line| line.contains(" did not end: ")),
            "{gone:?}"
        );
    }
}
