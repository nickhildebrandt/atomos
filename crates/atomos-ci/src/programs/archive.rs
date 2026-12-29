// SPDX-License-Identifier: Apache-2.0

//! The test programs built once (decision 0424 point 2, roadmap M0.606):
//! the programs a batch of test steps runs together, as cargo built and
//! recorded them, kept in an archive that another machine lays out and runs
//! without building anything -- the other parts of a run of parts, and a
//! red repeated elsewhere (`cargo xtask rerun --archive`).
//!
//! cargo-nextest's archive is the prior art (`cargo nextest archive`, its
//! `--archive-file` and `--workspace-remap`): the test binaries with a
//! metadata file of how each is started, the binaries the tests start
//! beside them, the build scripts' output directories, and a key of the
//! build. Taken from it: the programs as their runner starts them, the
//! binaries a test starts by `CARGO_BIN_EXE_<name>`, a workspace crate's
//! build-script output a test reads (`atomos-modules`' `caching` reads its
//! `OUT_DIR`), and a key the reader holds before it lays out anything. Not
//! taken: nextest remaps the workspace and the target directory to where
//! the reader holds them; compiled-in paths -- `env!("CARGO_MANIFEST_DIR")`,
//! `env!("CARGO_BIN_EXE_<name>")`, `env!("OUT_DIR")`, which atomos's tests
//! use throughout -- would then name the writer's places, a fault nextest
//! documents and leaves to the tests. Here the reader lays every file out
//! at the very path the writer read it from, and refuses an archive whose
//! workspace or target directory is not its own ([`Key`]): the build VMs
//! hold a tree at the same path as the machine that sent it, so that a
//! compiled-in path names the same file there.
//!
//! **The layout.** `<archive>/key`, the [`Key`] as rows of a name and its
//! value; `<archive>/<stage>/<batch>/`, a batch of steps as the runner was
//! handed it -- `steps`, its lines, each step's recording `<n>.recorded`
//! beside it -- and `files.tsv`, a row a file the batch's programs start or
//! read: its path, the name of its copy under `<archive>/files/`, and its
//! mode. A file is copied once however many batches hold it, named by the
//! device, the inode and the time it was last written, so that a file a
//! later build replaced is a copy of its own ([`std::fs::copy`] reflinks
//! where the file system can).
//!
//! **Laying out.** The reader holds the archive's key to its own first:
//! another tree, toolchain, workspace or target directory is refused, each
//! difference named, and nothing is laid out. Then each file is written to
//! its path -- a copy beside it, renamed over it, so that no program sees a
//! file half written -- and each step's recording is written with the
//! binaries its tests start as they now lie ([`super::recorded::built`]):
//! the runner refuses a program whose binary was built again since it was
//! recorded, and a binary laid out from the archive is the one recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Existing, Name, moved};

use super::recorded::{self, Recorded};
use super::schedule::StepLine;

/// The file of the archive's key, in its root.
pub const KEY: &str = "key";

/// The directory of the archive's copies, in its root.
pub const FILES: &str = "files";

/// The list of a batch's files, in its directory.
pub const LISTED: &str = "files.tsv";

/// The steps of a batch, as the runner was handed them, in its directory.
pub const STEPS: &str = "steps";

/// The environment of the job that wrote a batch, in its directory: a
/// variable `<name>=<value>` each, each ended by a NUL ([`rebased`]).
pub const ENVIRONMENT: &str = "environment";

/// cargo's messages of a build archived whole, in its directory
/// ([`built_archived`]).
pub const MESSAGES: &str = "messages.json";

/// The file of the archive's readers, in its root: each run that writes or
/// takes the archive holds a shared lock on it for as long as it runs
/// ([`read_held`]), and the archive goes only under a lock of its own
/// ([`unread_removed`]).
pub const HELD: &str = "held";

/// The variable a part that writes the archive names it by: the first
/// part of a run of parts.
pub const WRITTEN: &str = "ATOMOS_CI_ARCHIVED";

/// The variable a part that takes the archive names it by: every other
/// part, and a repetition elsewhere.
pub const TAKEN: &str = "ATOMOS_CI_ARCHIVE";

/// The variable a run hands every job naming the directory of its
/// stages' archives, `<archives>/<stage>`, empty where the run is no part
/// of the tier's whole run: the driver tells each job its stage's
/// ([`WRITTEN`] to an archive job, [`TAKEN`] to a stage's own).
pub const ARCHIVES: &str = "ATOMOS_CI_ARCHIVES";

/// What an archive was built for, and what a reader holds it to: the tree
/// by Git's name for it, the toolchain as `rustc -vV` says it (its release,
/// its commit and its host), and the absolute places of the workspace and
/// of its target directory, which the programs hold compiled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The tree, as Git names it (`ATOMOS_CI_TREE`).
    pub tree: String,
    /// The toolchain: `<release> <commit-hash> <host>`.
    pub toolchain: String,
    /// The workspace's root.
    pub root: String,
    /// The target directory the programs were built in.
    pub target: String,
}

/// The names of a key's rows, in their order.
const KEYED: [&str; 4] = ["tree", "toolchain", "root", "target"];

/// Why an archive could not be written or laid out.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory could not be read, written or made.
    #[error("{} could not be {what}", path.display())]
    File {
        /// It.
        path: PathBuf,
        /// What was asked of it.
        what: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A recording could not be read or written.
    #[error(transparent)]
    Recorded(#[from] recorded::Error),
    /// The archive's key is out of its form.
    #[error("{} is no key of an archive: {why}", path.display())]
    Unkeyed {
        /// The key's file.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// The archive was built for another tree, toolchain or place.
    #[error(
        "the archive {} was built for another run than this: {}; a part takes the archive of its \
         own tree, built by its own toolchain at its own places, and nothing is laid out",
        archive.display(),
        differences.join("; ")
    )]
    Foreign {
        /// The archive.
        archive: PathBuf,
        /// Each difference, said.
        differences: Vec<String>,
    },
    /// No archive lies there: a part after the first started before the
    /// first part's archive jobs ended, or before their archive was laid
    /// where it was named.
    #[error(
        "no archive lies at {}: a part after the first starts once the first part's archive \
         jobs have ended and their archive lies at the path it is handed",
        archive.display()
    )]
    Absent {
        /// Where it was looked for.
        archive: PathBuf,
    },
    /// The archive holds no batch of that name.
    #[error("the archive {} holds no batch {batch}: the part that wrote it ran other batches", archive.display())]
    Unbatched {
        /// The archive.
        archive: PathBuf,
        /// The batch, `<stage>/<number>`.
        batch: String,
    },
    /// A row of a batch's files is out of its form.
    #[error("line {line} of {} is no file of the archive: {text:?}", path.display())]
    Row {
        /// The list.
        path: PathBuf,
        /// The line's number.
        line: usize,
        /// The line.
        text: String,
    },
    /// A batch's steps are no steps.
    #[error(transparent)]
    Steps(#[from] super::schedule::Error),
}

impl Key {
    /// The key as its file holds it: a row a name, a tab, its value.
    #[must_use]
    pub fn written(&self) -> String {
        let values = [&self.tree, &self.toolchain, &self.root, &self.target];
        KEYED
            .iter()
            .zip(values)
            .fold(String::new(), |mut written, (name, value)| {
                let _ = writeln!(written, "{name}\t{value}");
                written
            })
    }

    /// The key `text` holds, read from its file at `path`.
    ///
    /// # Errors
    ///
    /// A row missing, twice, empty, unknown or out of its order.
    pub fn read(text: &str, path: &Path) -> Result<Self, Error> {
        let unkeyed = |why: String| Error::Unkeyed {
            path: path.to_owned(),
            why,
        };
        let rows: Vec<(&str, &str)> = text
            .lines()
            .map(|line| line.split_once('\t').unwrap_or((line, "")))
            .collect();
        let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
        if names != KEYED {
            return Err(unkeyed(format!(
                "its rows are {names:?}, where a key's are {KEYED:?}, in that order"
            )));
        }
        if let Some((name, _)) = rows.iter().find(|(_, value)| value.is_empty()) {
            return Err(unkeyed(format!("its {name} is empty")));
        }
        Ok(Self {
            tree: rows[0].1.to_owned(),
            toolchain: rows[1].1.to_owned(),
            root: rows[2].1.to_owned(),
            target: rows[3].1.to_owned(),
        })
    }

    /// Each way `self`, an archive's, differs from `own`, the reader's,
    /// said: none where the reader may take it.
    #[must_use]
    pub fn differences(&self, own: &Self) -> Vec<String> {
        let pairs = [
            ("the tree", &self.tree, &own.tree),
            ("the toolchain", &self.toolchain, &own.toolchain),
            ("the workspace", &self.root, &own.root),
            ("the target directory", &self.target, &own.target),
        ];
        pairs
            .into_iter()
            .filter(|(_, theirs, ours)| theirs != ours)
            .map(|(what, theirs, ours)| format!("{what} is {theirs}, where this run's is {ours}"))
            .collect()
    }
}

/// The toolchain as `rustc -vV` says it in `said`: its release, its commit
/// and its host, a space between; none where it says not all three.
#[must_use]
pub fn toolchain_of(said: &str) -> Option<String> {
    let field = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    Some(format!(
        "{} {} {}",
        field("release:")?,
        field("commit-hash:")?,
        field("host:")?
    ))
}

/// The files the programs of `recorded` start or read, beside the
/// programs themselves: each program, each binary its tests start
/// ([`Recorded::built`]), and of cargo's artifact messages `messages` of
/// their build every program it linked and every library a test may load
/// -- an executable, a `.so` -- and every build-script output directory of
/// a crate of the workspace, whose files a test may read by its
/// `OUT_DIR`. A message that is no JSON object is passed over: cargo's
/// messages hold its rendered diagnostics' lines too.
#[must_use]
pub fn files_of(recorded: &[Recorded], messages: &str) -> BTreeSet<PathBuf> {
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for program in recorded {
        files.insert(Path::new(&program.directory).join(&program.program));
        files.extend(program.built.keys().map(PathBuf::from));
    }
    for line in messages.lines() {
        let Ok(atomos_json::Value::Object(message)) =
            atomos_json::from_str::<atomos_json::Value>(line)
        else {
            continue;
        };
        let text = |name: &str| match message.get(name) {
            Some(atomos_json::Value::String(text)) => Some(text.clone()),
            _ => None,
        };
        match text("reason").as_deref() {
            Some("compiler-artifact") => {
                files.extend(text("executable").map(PathBuf::from));
                if let Some(atomos_json::Value::Array(names)) = message.get("filenames") {
                    files.extend(names.iter().filter_map(|name| {
                        match name {
                            atomos_json::Value::String(name)
                                if Path::new(name).extension().is_some_and(|extension| {
                                    extension.eq_ignore_ascii_case("so")
                                }) =>
                            {
                                Some(PathBuf::from(name))
                            }
                            _ => None,
                        }
                    }));
                }
            }
            Some("build-script-executed")
                if text("package_id").is_some_and(|id| id.starts_with("path+file://")) =>
            {
                files.extend(text("out_dir").map(PathBuf::from));
            }
            _ => {}
        }
    }
    files
}

/// `path`, and every file below it where it is a directory, in the order
/// of their paths: the regular files alone, each with its metadata.
fn regular_files(path: &Path) -> Result<Vec<(PathBuf, std::fs::Metadata)>, Error> {
    let unread = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::File {
            path,
            what: "read",
            source,
        }
    };
    let metadata = std::fs::metadata(path).map_err(unread(path))?;
    if !metadata.is_dir() {
        return Ok(if metadata.is_file() {
            vec![(path.to_owned(), metadata)]
        } else {
            Vec::new()
        });
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(unread(path))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()
        .map_err(unread(path))?;
    entries.sort();
    let mut found = Vec::new();
    for entry in entries {
        found.extend(regular_files(&entry)?);
    }
    Ok(found)
}

/// `steps`, a batch named `batch` (`<stage>/<set>-<number>`), written into
/// the archive at `archive`, built for `key`: its key where it has none
/// yet -- a key of another build refused -- each step's recording, its
/// steps as the runner was handed them, the writer's own `environment`
/// ([`ENVIRONMENT`]), and every file its programs start or read
/// ([`files_of`], cargo's messages of each step `<n>.messages` beside its
/// recording) and every file below `also`, each copied once into the
/// archive's files.
///
/// # Errors
///
/// A recording or a message that cannot be read, a file that cannot be
/// copied, or an archive of another key.
pub fn archived(
    archive: &Path,
    batch: &str,
    steps: &[StepLine],
    key: &Key,
    also: &[PathBuf],
    environment: &BTreeMap<String, String>,
) -> Result<(), Error> {
    keyed(archive, key, true)?;
    let directory = made(&archive.join(batch))?;
    let mut lines = String::new();
    let mut every: BTreeSet<PathBuf> = also.iter().cloned().collect();
    for step in steps {
        let programs = recorded::read(&step.recorded)?;
        let messages = step.recorded.with_extension("messages");
        let said = match std::fs::read_to_string(&messages) {
            Ok(said) => said,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => {
                return Err(Error::File {
                    path: messages,
                    what: "read",
                    source,
                });
            }
        };
        every.extend(files_of(&programs, &said));
        recorded::write(
            &directory.join(format!("{}.recorded", step.number)),
            &programs,
        )?;
        let _ = writeln!(
            lines,
            "{number}\t{}\t{number}.recorded\t{}",
            step.deadline.as_secs_f64(),
            step.network.word(),
            number = step.number,
        );
    }
    files_written(archive, &directory, &every)?;
    let environment = environment
        .iter()
        .fold(String::new(), |mut written, (name, value)| {
            let _ = write!(written, "{name}={value}\0");
            written
        });
    for (file, text) in [(STEPS, &lines), (ENVIRONMENT, &environment)] {
        written(&directory.join(file), text)?;
    }
    Ok(())
}

/// A build's programs, as cargo's artifact messages `messages` of it say
/// them, written into the archive at `archive` as `name`, built for `key`:
/// the messages themselves ([`MESSAGES`]) and every file they name
/// ([`files_of`]), each copied once -- the flakes stage's build, whose
/// rounds read the programs from the messages ([`built_laid`]).
///
/// # Errors
///
/// A file that cannot be copied, or an archive of another key.
pub fn built_archived(archive: &Path, name: &str, messages: &str, key: &Key) -> Result<(), Error> {
    keyed(archive, key, true)?;
    let directory = made(&archive.join(name))?;
    files_written(archive, &directory, &files_of(&[], messages))?;
    written(&directory.join(MESSAGES), messages)
}

/// The build `name` of the archive at `archive` ([`built_archived`]) laid
/// out for a run of `key` -- the key held to `key` first, another refused
/// and nothing laid out -- and cargo's messages of it, as the build said
/// them.
///
/// # Errors
///
/// An archive of another key or without the build, or a file that cannot
/// be laid out.
pub fn built_laid(archive: &Path, name: &str, key: &Key) -> Result<String, Error> {
    keyed(archive, key, false)?;
    let directory = archive.join(name);
    if !directory.join(MESSAGES).is_file() {
        return Err(Error::Unbatched {
            archive: archive.to_owned(),
            batch: name.to_owned(),
        });
    }
    files_laid(archive, &directory)?;
    read(&directory.join(MESSAGES))
}

/// The directory `path`, made with its parents.
fn made(path: &Path) -> Result<PathBuf, Error> {
    std::fs::create_dir_all(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "made",
        source,
    })?;
    Ok(path.to_owned())
}

/// `text` written to `path`.
fn written(path: &Path, text: &str) -> Result<(), Error> {
    std::fs::write(path, text).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "written",
        source,
    })
}

/// The text of the file at `path`.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })
}

/// Every regular file at or below the paths of `every` copied into the
/// archive at `archive` -- once, by its [`copy_name`] -- and listed in
/// `directory`'s [`LISTED`]: its path, its copy's name and its mode.
fn files_written(archive: &Path, directory: &Path, every: &BTreeSet<PathBuf>) -> Result<(), Error> {
    let files = made(&archive.join(FILES))?;
    let mut listed = String::new();
    for (path, metadata) in every
        .iter()
        .map(|path| regular_files(path))
        .collect::<Result<Vec<_>, _>>()?
        .concat()
    {
        let name = copy_name(&metadata);
        let copy = files.join(&name);
        if !copy.exists() {
            let partial = files.join(format!("{name}.partial"));
            std::fs::copy(&path, &partial)
                .and_then(|_| moved(Name::path(&partial), Name::path(&copy), Existing::Replaced))
                .map_err(|source| Error::File {
                    path: path.clone(),
                    what: "copied into the archive",
                    source,
                })?;
        }
        let _ = writeln!(
            listed,
            "{}\t{name}\t{:o}",
            path.display(),
            metadata.permissions().mode() & 0o7777
        );
    }
    written(&directory.join(LISTED), &listed)
}

/// Every file `directory`'s [`LISTED`] names laid out from the archive at
/// `archive` at its path, with its mode -- passed over where the very file
/// copied lies there still ([`copy_name`]): on the machine that wrote it,
/// unless a build replaced it since.
fn files_laid(archive: &Path, directory: &Path) -> Result<(), Error> {
    let listed = directory.join(LISTED);
    let list = read(&listed)?;
    for (index, line) in list.lines().enumerate() {
        let row = || Error::Row {
            path: listed.clone(),
            line: index + 1,
            text: line.to_owned(),
        };
        let fields: Vec<&str> = line.split('\t').collect();
        let [path, name, mode] = fields[..] else {
            return Err(row());
        };
        let mode = u32::from_str_radix(mode, 8).map_err(|_| row())?;
        if name.contains('/') || !Path::new(path).is_absolute() {
            return Err(row());
        }
        let path = PathBuf::from(path);
        let there = std::fs::metadata(&path)
            .ok()
            .map(|metadata| copy_name(&metadata));
        if there.as_deref() != Some(name) {
            lay(&archive.join(FILES).join(name), &path, mode)?;
        }
    }
    Ok(())
}

/// The batches of the set `set` of `stage`'s steps the archive at
/// `archive` holds, `<stage>/<set>-<batch>`, in the order they ran: by
/// their numbers. None where it holds none of them.
///
/// # Errors
///
/// The stage's directory could not be listed.
pub fn batches(archive: &Path, stage: &str, set: &str) -> Result<Vec<String>, Error> {
    let directory = archive.join(stage);
    // The directory and its entries read in one: an entry that cannot be
    // read is the directory that could not be listed.
    let entries = match std::fs::read_dir(&directory)
        .and_then(Iterator::collect::<std::io::Result<Vec<_>>>)
    {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(Error::File {
                path: directory,
                what: "listed",
                source,
            });
        }
    };
    let mut found: Vec<(u64, String)> = Vec::new();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(number) = name
            .strip_prefix(set)
            .and_then(|rest| rest.strip_prefix('-'))
            .and_then(|number| number.parse::<u64>().ok())
        {
            found.push((number, format!("{stage}/{name}")));
        }
    }
    found.sort();
    Ok(found.into_iter().map(|(_, batch)| batch).collect())
}

/// The name of a file's copy in the archive, by its `metadata`: its
/// device, its inode and when it was last written, in nanoseconds -- a
/// file a build replaced or wrote again is another copy.
fn copy_name(metadata: &std::fs::Metadata) -> String {
    format!(
        "{}-{}-{}",
        metadata.dev(),
        metadata.ino(),
        i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec())
    )
}

/// The archive at `archive` held to `key`: its key written where `write`
/// and it has none, and otherwise read and compared -- a difference, or a
/// key missing where it is read, refused.
fn keyed(archive: &Path, key: &Key, write: bool) -> Result<(), Error> {
    let path = archive.join(KEY);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let differences = Key::read(&text, &path)?.differences(key);
            if differences.is_empty() {
                Ok(())
            } else {
                Err(Error::Foreign {
                    archive: archive.to_owned(),
                    differences,
                })
            }
        }
        Err(error) if !write && error.kind() == std::io::ErrorKind::NotFound => {
            Err(Error::Absent {
                archive: archive.to_owned(),
            })
        }
        Err(error) if write && error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(archive)
                .and_then(|()| std::fs::write(&path, key.written()))
                .map_err(|source| Error::File {
                    path,
                    what: "written",
                    source,
                })
        }
        Err(source) => Err(Error::File {
            path,
            what: "read",
            source,
        }),
    }
}

/// The batch `batch` of the archive at `archive` laid out for a run of
/// `key`, its steps' recordings written into `results`: the key held to
/// `key` first -- another refused, nothing laid out -- then each file
/// written to its path, its mode as archived (`files_laid`), and each
/// recording written with its binaries as they now lie and with the
/// environment of the run that takes it ([`rebased`]), `environment`
/// that run's own. Returns the batch's steps as the runner takes them,
/// each recording in `results`.
///
/// # Errors
///
/// An archive of another key or without the batch, a file that cannot be
/// laid out, or a list out of its form.
pub fn laid(
    archive: &Path,
    batch: &str,
    results: &Path,
    key: &Key,
    environment: &BTreeMap<String, String>,
) -> Result<Vec<StepLine>, Error> {
    keyed(archive, key, false)?;
    let directory = archive.join(batch);
    if !directory.join(STEPS).is_file() {
        return Err(Error::Unbatched {
            archive: archive.to_owned(),
            batch: batch.to_owned(),
        });
    }
    files_laid(archive, &directory)?;
    let writer: BTreeMap<String, String> = read(&directory.join(ENVIRONMENT))?
        .split_terminator('\0')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let mut steps = super::schedule::steps(&read(&directory.join(STEPS))?)?;
    for step in &mut steps {
        let programs: Vec<Recorded> = recorded::read(&directory.join(&step.recorded))?
            .into_iter()
            .map(|mut program| {
                for (binary, identity) in &mut program.built {
                    *identity = recorded::built(Path::new(binary));
                }
                program.environment = rebased(&program.environment, &writer, environment);
                program
            })
            .collect();
        let into = results.join(format!("{}.recorded", step.number));
        recorded::write(&into, &programs)?;
        step.recorded = into;
    }
    Ok(steps)
}

/// Every batch of the archive at `archive` one of whose steps starts the
/// program `program`, laid out (`files_laid`) for a repetition of a run
/// of `key` -- its tree, toolchain and workspace; the target directory
/// the archive's own, at whose very paths the programs are laid out:
/// `cargo xtask rerun --archive` on a machine other than the one the
/// run's part ran on. Returns how many batches were laid out.
///
/// # Errors
///
/// An archive of another tree, toolchain or workspace, none of whose
/// batches starts the program, or a file that cannot be read or laid out.
pub fn program_laid(archive: &Path, program: &Path, key: &Key) -> Result<usize, Error> {
    let path = archive.join(KEY);
    let own = Key {
        target: Key::read(&read(&path)?, &path)?.target,
        ..key.clone()
    };
    keyed(archive, &own, false)?;
    let mut laid = 0;
    for stage in listed(archive)? {
        for batch in listed(&stage)? {
            if !batch.join(STEPS).is_file() {
                continue;
            }
            let steps = super::schedule::steps(&read(&batch.join(STEPS))?)?;
            let mut starts = false;
            for step in &steps {
                starts |= recorded::read(&batch.join(&step.recorded))?
                    .iter()
                    .any(|start| Path::new(&start.directory).join(&start.program) == program);
            }
            if starts {
                files_laid(archive, &batch)?;
                laid += 1;
            }
        }
    }
    if laid == 0 {
        return Err(Error::Unbatched {
            archive: archive.to_owned(),
            batch: program.display().to_string(),
        });
    }
    Ok(laid)
}

/// The directories in the directory `path`, in the order of their names.
fn listed(path: &Path) -> Result<Vec<PathBuf>, Error> {
    let unread = |source| Error::File {
        path: path.to_owned(),
        what: "listed",
        source,
    };
    // The directory, its entries and their types read in one: any of them
    // that cannot be read is the directory that could not be listed.
    let mut found: Vec<PathBuf> = std::fs::read_dir(path)
        .and_then(|entries| {
            entries
                .map(|entry| entry.and_then(|entry| Ok((entry.file_type()?, entry.path()))))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(unread)?
        .into_iter()
        .filter(|(kind, _)| kind.is_dir())
        .map(|(_, path)| path)
        .collect();
    found.sort();
    Ok(found)
}

/// The environment a program recorded with `recorded` by a job whose own
/// was `writer` starts with in a job whose own is `taker`: what cargo set
/// for the program -- each variable the writer's job did not hold so, its
/// manifest's directory, its package, its build-script output -- as
/// recorded, and every other variable the taker's: its directories, its
/// run, its places, never the writer's, which on another machine name
/// nothing.
#[must_use]
pub fn rebased(
    recorded: &BTreeMap<String, String>,
    writer: &BTreeMap<String, String>,
    taker: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let cargo_s: BTreeMap<String, String> = recorded
        .iter()
        .filter(|(name, value)| writer.get(*name) != Some(*value))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let mut rebased = cargo_s.clone();
    for (name, value) in taker {
        if !cargo_s.contains_key(name) {
            rebased.insert(name.clone(), value.clone());
        }
    }
    rebased
}

/// The archive's copy `copy` laid out at `path` with `mode`: linked beside
/// it where the archive lies on the same file system, and otherwise
/// copied there, then given its mode and renamed over it, its directories
/// made -- no program sees a file half written. A link shares the copy's
/// file: its mode is the one the copy was written with already, and a
/// build that later writes the path replaces the file -- cargo and the
/// linkers write a new one and rename it -- never writing into the copy.
fn lay(copy: &Path, path: &Path, mode: u32) -> Result<(), Error> {
    let failed = |what: &'static str| {
        let path = path.to_owned();
        move |source| Error::File { path, what, source }
    };
    let parent = path.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(parent).map_err(failed("given its directory"))?;
    let beside = parent.join(format!(
        ".{}.laid",
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    ));
    match std::fs::remove_file(&beside) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed("laid out from the archive")(error));
        }
        _ => {}
    }
    if std::fs::hard_link(copy, &beside).is_err() {
        std::fs::copy(copy, &beside).map_err(failed("laid out from the archive"))?;
    }
    std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(mode))
        .map_err(failed("given its mode"))?;
    moved(Name::path(&beside), Name::path(path), Existing::Replaced)
        .map_err(failed("laid out from the archive"))
}

/// The archive at `archive` held as read for as long as the lock answered
/// lives: a shared lock on its [`HELD`] file, made where it has none, which
/// keeps [`unread_removed`] off it. The archive's directory made first
/// where `make` -- the first part's, which its archive jobs write; none
/// where it is not there and not `make` -- a later part's, handed an
/// archive that is not there, which its jobs say.
///
/// # Errors
///
/// The directory or the file could not be made or opened, or the lock
/// could not be taken.
pub fn read_held(
    archive: &Path,
    make: bool,
) -> Result<Option<atomos_syscall_process::locked::Locked>, Error> {
    use atomos_syscall_process::locked::{Locked, opened};
    let failed = |path: &Path, what| {
        let path = path.to_owned();
        move |source| Error::File { path, what, source }
    };
    if make {
        std::fs::create_dir_all(archive).map_err(failed(archive, "made"))?;
    }
    let path = archive.join(HELD);
    match opened(&path, true) {
        Ok(file) => Locked::shared(file)
            .map(Some)
            .map_err(failed(&path, "locked")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed(&path, "opened")(error)),
    }
}

/// What [`unread_removed`] did with an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pruned {
    /// No archive lay there.
    Absent,
    /// It was removed.
    Removed,
    /// A run reads it ([`read_held`]): left as it is.
    Read,
}

/// The archive at `archive` removed where no run reads it: its [`HELD`]
/// file locked for the remover alone, at once, and the archive removed
/// under that lock; left where a run holds it read.
///
/// # Errors
///
/// What the file system answered, but an archive that is not there.
pub fn unread_removed(archive: &Path) -> Result<Pruned, std::io::Error> {
    use atomos_syscall_process::locked::{Locked, Untaken, opened};
    let file = match opened(&archive.join(HELD), true) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Pruned::Absent),
        Err(error) => return Err(error),
    };
    let _alone = match Locked::try_exclusive(file) {
        Err(Untaken::Held(_)) => return Ok(Pruned::Read),
        alone => alone.map_err(std::io::Error::from)?,
    };
    std::fs::remove_dir_all(archive).map(|()| Pruned::Removed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        Error, Key, archived, batches, built_archived, built_laid, files_of, laid, program_laid,
        toolchain_of,
    };
    use crate::programs::bound::Network;
    use crate::programs::recorded::{self, Recorded};
    use crate::programs::schedule::StepLine;

    /// The key of a run of the tree `t1` at `root`.
    fn key(root: &Path) -> Key {
        Key {
            tree: "t1".to_owned(),
            toolchain: "1.100.1 abc x86_64-unknown-linux-gnu".to_owned(),
            root: root.display().to_string(),
            target: root.join("target").display().to_string(),
        }
    }

    /// `text` written to `path`, its directories made, with `mode`.
    fn written(path: &Path, text: &str, mode: u32) {
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("its mode");
    }

    /// The text of the file laid out at `path`, and its mode.
    fn laid_as(path: &Path) -> (String, u32) {
        (
            std::fs::read_to_string(path).expect("laid"),
            std::fs::metadata(path).expect("laid").permissions().mode() & 0o777,
        )
    }

    /// A step numbered `number` whose recording is at `recorded`.
    fn step(number: usize, recorded: PathBuf) -> StepLine {
        StepLine {
            number: number.to_string(),
            deadline: Duration::from_secs(90),
            recorded,
            network: Network::Machine,
        }
    }

    // Requirement: REQ-CI-6166, an archive's key is its tree, toolchain,
    // workspace and target directory, written and read back, and a key out
    // of its form refused. Technique: round trip, and error guessing over
    // the rows. Oracle: the key's form.
    #[test]
    fn a_key_is_read_as_it_is_written_and_one_out_of_its_form_is_refused() {
        let own = key(Path::new("/w"));
        let path = Path::new("/a/key");
        assert_eq!(
            own.written(),
            "tree\tt1\ntoolchain\t1.100.1 abc x86_64-unknown-linux-gnu\nroot\t/w\ntarget\t/w/target\n"
        );
        assert_eq!(Key::read(&own.written(), path).expect("read"), own);
        for (text, why) in [
            (
                "tree\tt1\n",
                "its rows are [\"tree\"], where a key's are [\"tree\", \"toolchain\", \"root\", \"target\"], in that order",
            ),
            (
                "toolchain\tx\ntree\tt1\nroot\t/w\ntarget\t/t\n",
                "its rows are [\"toolchain\", \"tree\", \"root\", \"target\"], where a key's are [\"tree\", \"toolchain\", \"root\", \"target\"], in that order",
            ),
            (
                "tree\tt1\ntoolchain\t\nroot\t/w\ntarget\t/t\n",
                "its toolchain is empty",
            ),
        ] {
            match Key::read(text, path) {
                Err(Error::Unkeyed { why: said, .. }) => assert_eq!(said, why, "{text:?}"),
                other => panic!("{text:?}: {other:?}"),
            }
        }
        let other = Key {
            tree: "t2".to_owned(),
            target: "/elsewhere".to_owned(),
            ..own.clone()
        };
        assert_eq!(
            other.differences(&own),
            vec![
                "the tree is t2, where this run's is t1".to_owned(),
                "the target directory is /elsewhere, where this run's is /w/target".to_owned(),
            ]
        );
        assert_eq!(own.differences(&own), Vec::<String>::new());
    }

    // Requirement: REQ-CI-6166, the toolchain is its release, commit and
    // host as `rustc -vV` says them. Technique: partition, all three and
    // one missing. Oracle: rustc's output.
    #[test]
    fn the_toolchain_is_rustc_s_release_commit_and_host() {
        let said = "rustc 1.100.1 (abc 2026-12-01)\nbinary: rustc\ncommit-hash: abc\n\
                    commit-date: 2026-12-01\nhost: x86_64-unknown-linux-gnu\nrelease: 1.100.1\n\
                    LLVM version: 21.1.0\n";
        assert_eq!(
            toolchain_of(said).as_deref(),
            Some("1.100.1 abc x86_64-unknown-linux-gnu")
        );
        assert_eq!(toolchain_of("release: 1.100.1\nhost: x\n"), None);
    }

    // Requirement: REQ-CI-6166, the files a batch's programs start or read:
    // each program, the binaries its tests start, what cargo linked and the
    // libraries a test may load, and the build-script output of a crate of
    // the workspace -- not a crate of the registry's. Technique: partition
    // over cargo's messages. Oracle: the messages by hand.
    #[test]
    fn a_batch_s_files_are_its_programs_their_binaries_and_the_workspace_s_outputs() {
        let mut program = Recorded::new(
            "built/deps/a-1".to_owned(),
            Vec::new(),
            "/w".to_owned(),
            BTreeMap::from([("CARGO_BIN_EXE_a".to_owned(), "/w/built/a".to_owned())]),
        );
        program.built = BTreeMap::from([("/w/built/a".to_owned(), "-".to_owned())]);
        let messages = [
            r#"{"reason":"compiler-artifact","executable":"/w/built/b","filenames":["/w/built/b"]}"#,
            r#"{"reason":"compiler-artifact","executable":null,"filenames":["/w/built/libpam_a.so","/w/built/deps/liba.rlib"]}"#,
            r#"{"reason":"build-script-executed","package_id":"path+file:///w/crates/a#0.1.0","out_dir":"/w/built/build/a-1/out"}"#,
            r#"{"reason":"build-script-executed","package_id":"registry+https://github.com/rust-lang/crates.io-index#zstd-sys@2.0.0","out_dir":"/w/built/build/zstd-sys-1/out"}"#,
            "warning: a rendered diagnostic",
        ]
        .join("\n");
        let files: Vec<String> = files_of(&[program], &messages)
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        assert_eq!(
            files,
            vec![
                "/w/built/a",
                "/w/built/b",
                "/w/built/build/a-1/out",
                "/w/built/deps/a-1",
                "/w/built/libpam_a.so",
            ]
        );
    }

    // Requirement: REQ-CI-6166, a batch archived on one machine is laid
    // out on another at the very paths it was read from, each file as it
    // was when the batch was archived -- one a later build replaced is a
    // copy of its own -- its mode kept, and its recordings name the
    // binaries as they now lie, so that the runner starts them. Technique:
    // state, two batches and a machine whose files are gone. Oracle: the
    // files' contents and modes, and the runner's own test of a replaced
    // binary (`Recorded::replaced`).
    #[test]
    fn a_batch_archived_is_laid_out_elsewhere_as_it_was_built() {
        let place = tempfile::tempdir().expect("a directory of the test's own");
        let root = place.path().join("w");
        let archive = place.path().join("archive");
        let program = root.join("built/deps/a-1");
        let binary = root.join("built/a");
        let generated = root.join("built/build/a-1/out/epochs.rs");
        written(&program, "the test program", 0o755);
        written(&binary, "the binary, first", 0o755);
        written(&generated, "generated", 0o644);
        let results = place.path().join("steps");
        std::fs::create_dir_all(&results).expect("made");
        let recording = results.join("0.recorded");
        // A file of the run beside the programs, which the batch carries
        // too: a measurement's link to a program.
        let linked = root.join("built/run/links/1/a-1");
        written(&linked, "the test program, linked", 0o755);
        // The writer's job: its places, which no other machine holds.
        let writer = BTreeMap::from([("TMPDIR".to_owned(), "/run/1/tmp".to_owned())]);
        let recorded = Recorded::new(
            program.display().to_string(),
            vec!["--exact".to_owned()],
            root.display().to_string(),
            BTreeMap::from([
                ("CARGO_BIN_EXE_a".to_owned(), binary.display().to_string()),
                ("TMPDIR".to_owned(), "/run/1/tmp".to_owned()),
            ]),
        );
        let taker = BTreeMap::from([("TMPDIR".to_owned(), "/run/2/tmp".to_owned())]);
        recorded::write(&recording, std::slice::from_ref(&recorded)).expect("recorded");
        std::fs::write(
            results.join("0.messages"),
            format!(
                r#"{{"reason":"build-script-executed","package_id":"path+file://{}#0.1.0","out_dir":"{}"}}"#,
                root.display(),
                generated.parent().expect("its directory").display()
            ),
        )
        .expect("the messages");
        let own = key(&root);
        let also = [root.join("built/run")];
        let batch = |name: &str, also: &[PathBuf]| {
            archived(
                &archive,
                name,
                &[step(0, recording.clone())],
                &own,
                also,
                &writer,
            )
        };
        batch("affected/1-1", &also).expect("archived");
        // A later build replaces the binary: the second batch holds it as
        // it is then, the first as it was.
        std::fs::remove_file(&binary).expect("removed");
        written(&binary, "the binary, again", 0o755);
        batch("affected/1-2", &[]).expect("archived");
        // The other machine: none of the files.
        std::fs::remove_dir_all(&root).expect("removed");
        let elsewhere = place.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("made");
        let steps = laid(&archive, "affected/1-1", &elsewhere, &own, &taker).expect("laid out");
        for (path, text, mode) in [
            (&linked, "the test program, linked", 0o755),
            (&program, "the test program", 0o755),
            (&binary, "the binary, first", 0o755),
            (&generated, "generated", 0o644),
        ] {
            assert_eq!(laid_as(path), (text.to_owned(), mode), "{}", path.display());
        }
        assert_eq!(steps.len(), 1);
        assert_eq!(
            (steps[0].number.as_str(), steps[0].network),
            ("0", Network::Machine)
        );
        assert_eq!(steps[0].deadline, Duration::from_secs(90));
        assert_eq!(steps[0].recorded, elsewhere.join("0.recorded"));
        let read = recorded::read(&steps[0].recorded).expect("its recording");
        assert_eq!(read[0].arguments, recorded.arguments);
        assert_eq!(
            read[0].replaced(),
            Vec::<&str>::new(),
            "{:?}",
            read[0].built
        );
        // cargo's variables as recorded, the job's the taker's.
        assert_eq!(
            read[0].environment,
            BTreeMap::from([
                ("CARGO_BIN_EXE_a".to_owned(), binary.display().to_string()),
                ("TMPDIR".to_owned(), "/run/2/tmp".to_owned()),
            ])
        );
        laid(&archive, "affected/1-2", &elsewhere, &own, &taker).expect("laid out");
        assert_eq!(laid_as(&binary), ("the binary, again".to_owned(), 0o755));
    }

    // Requirement: REQ-CI-6166, a part refuses an archive of another tree,
    // toolchain or place, each difference named, and lays nothing out; an
    // archive without the batch asked is refused too, and a writer of
    // another key does not add to it. Technique: error guessing, a breaker
    // each. Oracle: the refusal's words, and the file never laid out.
    #[test]
    fn an_archive_of_another_run_is_refused_and_nothing_laid_out() {
        let place = tempfile::tempdir().expect("a directory of the test's own");
        let root = place.path().join("w");
        let archive = place.path().join("archive");
        let program = root.join("built/deps/a-1");
        written(&program, "the test program", 0o755);
        let recording = place.path().join("0.recorded");
        recorded::write(
            &recording,
            &[Recorded::new(
                program.display().to_string(),
                Vec::new(),
                root.display().to_string(),
                BTreeMap::new(),
            )],
        )
        .expect("recorded");
        let own = key(&root);
        let none = BTreeMap::new();
        archived(
            &archive,
            "affected/1-1",
            &[step(0, recording.clone())],
            &own,
            &[],
            &none,
        )
        .expect("archived");
        std::fs::remove_dir_all(&root).expect("removed");
        let another = Key {
            tree: "t2".to_owned(),
            toolchain: "1.101.0 def x86_64-unknown-linux-gnu".to_owned(),
            ..own.clone()
        };
        match laid(&archive, "affected/1-1", place.path(), &another, &none) {
            Err(error @ Error::Foreign { .. }) => assert_eq!(
                atomos_error::said(&error),
                format!(
                    "the archive {} was built for another run than this: the tree is t1, where \
                     this run's is t2; the toolchain is 1.100.1 abc x86_64-unknown-linux-gnu, \
                     where this run's is 1.101.0 def x86_64-unknown-linux-gnu; a part takes the \
                     archive of its own tree, built by its own toolchain at its own places, and \
                     nothing is laid out",
                    archive.display()
                )
            ),
            other => panic!("{other:?}"),
        }
        assert!(!program.exists(), "laid out from a foreign archive");
        assert!(matches!(
            built_laid(&archive, "flakes", &another),
            Err(Error::Foreign { .. })
        ));
        assert!(matches!(
            laid(&archive, "affected/1-9", place.path(), &own, &none),
            Err(Error::Unbatched { .. })
        ));
        assert!(matches!(
            built_laid(&archive, "flakes", &own),
            Err(Error::Unbatched { .. })
        ));
        assert!(matches!(
            archived(
                &archive,
                "affected/1-2",
                &[step(0, recording)],
                &another,
                &[],
                &none
            ),
            Err(Error::Foreign { .. })
        ));
        assert!(!archive.join("affected/1-2").exists());
    }

    // Requirement: REQ-CI-6166, a build archived whole -- the flakes
    // stage's -- is laid out elsewhere with every program its messages
    // name, and its messages read back as cargo said them. Technique:
    // state, a build whose files are gone. Oracle: the files' contents and
    // the messages.
    #[test]
    fn a_build_archived_whole_is_laid_out_with_its_messages() {
        let place = tempfile::tempdir().expect("a directory of the test's own");
        let root = place.path().join("w");
        let archive = place.path().join("archive");
        let program = root.join("built/flakes/a-1");
        written(&program, "the test program", 0o755);
        let messages = format!(
            "{{\"reason\":\"compiler-artifact\",\"executable\":\"{}\"}}\n",
            program.display()
        );
        let own = key(&root);
        built_archived(&archive, "flakes", &messages, &own).expect("archived");
        std::fs::remove_dir_all(&root).expect("removed");
        assert_eq!(
            built_laid(&archive, "flakes", &own).expect("laid out"),
            messages
        );
        assert_eq!(
            std::fs::read_to_string(&program).expect("laid"),
            "the test program"
        );
    }

    // Requirement: REQ-CI-6166, the batches of a set are listed in the
    // order they ran, by their numbers, and a stage the archive holds
    // nothing of has none. Technique: partition, a tenth batch beside a
    // second. Oracle: the order of the numbers.
    #[test]
    fn a_set_s_batches_are_listed_in_the_order_they_ran() {
        let place = tempfile::tempdir().expect("a directory of the test's own");
        for batch in ["1-10", "1-2", "2-1", "sets"] {
            std::fs::create_dir_all(place.path().join("affected").join(batch)).expect("made");
        }
        assert_eq!(
            batches(place.path(), "affected", "1").expect("listed"),
            ["affected/1-2", "affected/1-10"]
        );
        assert_eq!(
            batches(place.path(), "coverage", "1").expect("listed"),
            Vec::<String>::new()
        );
    }

    // Requirement: REQ-CI-6166, an archive a part cannot lay out is said,
    // never laid out in part: a list of files out of its form, row by row,
    // an archive that is not there, a stage that cannot be listed, and a
    // repetition whose program no batch starts. Technique: error guessing,
    // a breaker each. Oracle: the refusal named.
    #[test]
    fn an_archive_out_of_its_form_or_not_there_is_said() {
        let place = tempfile::tempdir().expect("a directory of the test's own");
        let root = place.path().join("w");
        let archive = place.path().join("archive");
        let program = root.join("built/a-1");
        written(&program, "the test program", 0o755);
        let recording = place.path().join("0.recorded");
        recorded::write(
            &recording,
            &[Recorded::new(
                program.display().to_string(),
                Vec::new(),
                root.display().to_string(),
                BTreeMap::new(),
            )],
        )
        .expect("recorded");
        let own = key(&root);
        let none = BTreeMap::new();
        assert!(matches!(
            laid(&archive, "affected/1-1", place.path(), &own, &none),
            Err(Error::Absent { .. })
        ));
        archived(
            &archive,
            "affected/1-1",
            &[step(0, recording)],
            &own,
            &[],
            &none,
        )
        .expect("archived");
        let listed = archive.join("affected/1-1").join(super::LISTED);
        for row in [
            "/w/a\tname\n",
            "/w/a\tname\t9z\n",
            "w/a\tname\t755\n",
            "/w/a\tfiles/name\t755\n",
        ] {
            std::fs::write(&listed, row).expect("written");
            assert!(
                matches!(
                    laid(&archive, "affected/1-1", place.path(), &own, &none),
                    Err(Error::Row { line: 1, .. })
                ),
                "{row:?}"
            );
        }
        // A repetition: a program no batch starts, and a stage that holds
        // a directory without steps beside its batches.
        std::fs::create_dir_all(archive.join("affected/sets/1")).expect("made");
        let other = root.join("built/b-2");
        assert!(matches!(
            program_laid(&archive, &other, &own),
            Err(Error::Unbatched { .. })
        ));
        // A stage that is no directory cannot be listed.
        std::fs::write(archive.join("coverage"), "no stage").expect("written");
        assert!(matches!(
            batches(&archive, "coverage", "1"),
            Err(Error::File { what: "listed", .. })
        ));
    }

    // Requirement: REQ-CI-6166, a program taken from the archive starts with
    // what cargo set for it as recorded, and with the taking job's own
    // variables in place of the writer's: its places, its run -- never the
    // writer's, which on another machine name nothing -- and none the
    // writer had that the taker has not. Technique: partition of the
    // variables -- cargo's own, cargo's over the job's, the job's alike, the
    // taker's alone, the writer's alone. Oracle: the rule by hand.
    #[test]
    fn a_taken_program_starts_with_cargo_s_variables_and_the_taker_s_own() {
        let map = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        let writer = map(&[
            ("TMPDIR", "/run/1/tmp"),
            ("HOME", "/run/1/home"),
            ("CARGO_MANIFEST_DIR", "/w/xtask"),
        ]);
        let recorded = map(&[
            ("CARGO_BIN_EXE_a", "/w/built/a"),
            ("CARGO_MANIFEST_DIR", "/w/a"),
            ("TMPDIR", "/run/1/tmp"),
            ("HOME", "/run/1/home"),
        ]);
        let taker = map(&[
            ("TMPDIR", "/run/2/tmp"),
            ("PATH", "/bin"),
            ("CARGO_MANIFEST_DIR", "/w/xtask"),
        ]);
        assert_eq!(
            super::rebased(&recorded, &writer, &taker),
            map(&[
                ("CARGO_BIN_EXE_a", "/w/built/a"),
                ("CARGO_MANIFEST_DIR", "/w/a"),
                ("PATH", "/bin"),
                ("TMPDIR", "/run/2/tmp"),
            ])
        );
    }

    /// The places an archive is written or laid out at that refuse it: a
    /// file where a directory is to be, a directory where a file is, a
    /// link to nothing, and what is neither a file nor a directory -- none
    /// of them needing a mode, so that a test run as root fails them too.
    mod refusals {
        use std::collections::BTreeMap;
        use std::path::Path;

        use super::super::{
            Error, archived, batches, copy_name, keyed, laid, lay, listed, made, read,
            regular_files, written,
        };
        use super::{key, step, written as planted};
        use crate::programs::recorded::{self, Recorded};

        /// `what` the refusal `result` says was asked of its file.
        fn asked<T: std::fmt::Debug>(result: Result<T, Error>) -> &'static str {
            match result {
                Err(Error::File { what, .. }) => what,
                other => panic!("no refusal of a file: {other:?}"),
            }
        }

        /// A recording at `place`'s `0.recorded` of the program `program`,
        /// started in `root`.
        fn recording(place: &Path, root: &Path, program: &Path) -> std::path::PathBuf {
            let path = place.join("0.recorded");
            recorded::write(
                &path,
                &[Recorded::new(
                    program.display().to_string(),
                    Vec::new(),
                    root.display().to_string(),
                    BTreeMap::new(),
                )],
            )
            .expect("recorded");
            path
        }

        // Requirement: REQ-CI-6166, each file the archive reads, writes or
        // makes that cannot be is said with what was asked of it, and a
        // path that is neither file nor directory holds no file to keep.
        // Technique: error guessing -- a directory where a file is read or
        // written, a file where a directory is made or listed, a path that
        // is not there, a device. Oracle: the word of what was asked.
        #[test]
        fn a_file_the_archive_cannot_read_write_or_make_is_said_by_what_was_asked() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            let file = place.path().join("a file");
            planted(&file, "a file", 0o644);
            let directory = place.path().join("a directory");
            std::fs::create_dir(&directory).expect("made");
            assert_eq!(asked(made(&file.join("below"))), "made");
            assert_eq!(asked(written(&directory, "text")), "written");
            assert_eq!(asked(read(&directory)), "read");
            assert_eq!(asked(listed(&file)), "listed");
            assert_eq!(asked(regular_files(&place.path().join("none"))), "read");
            assert!(
                regular_files(Path::new("/dev/null"))
                    .expect("a device")
                    .is_empty()
            );
            // A stage that is a file: its batches cannot be listed.
            planted(&place.path().join("archive/coverage"), "no stage", 0o644);
            assert_eq!(
                asked(batches(&place.path().join("archive"), "coverage", "1")),
                "listed"
            );
            // A key that is a directory cannot be read; an archive that is
            // a link to nothing can be given no key.
            let own = key(place.path());
            std::fs::create_dir_all(place.path().join("held/key")).expect("made");
            assert_eq!(asked(keyed(&place.path().join("held"), &own, true)), "read");
            let dangling = place.path().join("dangling");
            std::os::unix::fs::symlink(place.path().join("nowhere"), &dangling).expect("linked");
            assert_eq!(asked(keyed(&dangling, &own, true)), "written");
        }

        // Requirement: REQ-CI-6166, a batch that cannot be archived is said
        // and leaves no batch behind it to be taken: cargo's messages of a
        // step that cannot be read, a file to keep that is not there, a
        // batch where a file stands, and a copy that cannot be written.
        // Technique: error guessing over `archived`'s inputs. Oracle: the
        // word of what was asked.
        #[test]
        fn a_batch_that_cannot_be_archived_is_said_by_what_was_asked() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            let root = place.path().join("w");
            let program = root.join("built/a-1");
            planted(&program, "the test program", 0o755);
            let recorded = recording(place.path(), &root, &program);
            let own = key(&root);
            let none = BTreeMap::new();
            let steps = [step(0, recorded.clone())];
            let archive = place.path().join("archive");
            let into = |batch: &str, also: &[std::path::PathBuf]| {
                archived(&archive, batch, &steps, &own, also, &none)
            };
            // Cargo's messages of the step a directory.
            std::fs::create_dir(recorded.with_extension("messages")).expect("made");
            assert_eq!(asked(into("affected/1-1", &[])), "read");
            std::fs::remove_dir(recorded.with_extension("messages")).expect("removed");
            // A file to keep beside the programs that is not there.
            assert_eq!(asked(into("affected/1-2", &[root.join("none")])), "read");
            // A batch where a file stands.
            planted(&archive.join("mechanism"), "no stage", 0o644);
            assert_eq!(asked(into("mechanism/1-1", &[])), "made");
            // The copy of the program cannot be written: its place a
            // directory.
            let metadata = std::fs::metadata(&program).expect("the program");
            let partial = format!("{}.partial", copy_name(&metadata));
            std::fs::create_dir_all(archive.join(super::super::FILES).join(partial)).expect("made");
            assert_eq!(asked(into("affected/1-3", &[])), "copied into the archive");
        }

        // Requirement: REQ-CI-6166, a file that cannot be laid out at its
        // path is said and the batch is not taken: its directory a file,
        // the name beside it that the copy goes to a directory, and a copy
        // the archive no longer holds. Technique: error guessing over the
        // places `lay` writes. Oracle: the word of what was asked.
        #[test]
        fn a_file_that_cannot_be_laid_out_is_said_by_what_was_asked() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            let root = place.path().join("w");
            let program = root.join("built/a-1");
            planted(&program, "the test program", 0o755);
            let recorded = recording(place.path(), &root, &program);
            let own = key(&root);
            let none = BTreeMap::new();
            let archive = place.path().join("archive");
            archived(
                &archive,
                "affected/1-1",
                &[step(0, recorded)],
                &own,
                &[],
                &none,
            )
            .expect("archived");
            let results = place.path().join("results");
            std::fs::create_dir(&results).expect("made");
            // Its directory a file.
            std::fs::remove_dir_all(&root).expect("removed");
            planted(&root.join("built"), "no directory", 0o644);
            assert_eq!(
                asked(laid(&archive, "affected/1-1", &results, &own, &none)),
                "given its directory"
            );
            // The name beside it a directory.
            std::fs::remove_file(root.join("built")).expect("removed");
            std::fs::create_dir_all(root.join("built/.a-1.laid")).expect("made");
            assert_eq!(
                asked(laid(&archive, "affected/1-1", &results, &own, &none)),
                "laid out from the archive"
            );
            assert!(!program.exists(), "laid out in part");
            // A copy that is not there: neither linked nor copied.
            assert_eq!(
                asked(lay(
                    &place.path().join("gone"),
                    &place.path().join("laid"),
                    0o755
                )),
                "laid out from the archive"
            );
        }
    }

    // Requirement: REQ-CI-6169, the coordinator's ruling of 2026-12-29 on
    // the archive's keeping -- an archive goes as a later run starts, never
    // while a run reads it. Technique: state transition of one archive
    // (absent, read, unread) and error guessing (a link where the lock's
    // file lies, a directory where none can be made, a file that cannot be
    // removed). Oracle: the lock's rule -- shared for every reader, the
    // remover's alone and at once.
    mod keeping {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::programs::archive::{HELD, Pruned, read_held, unread_removed};

        #[test]
        fn an_archive_goes_only_where_no_run_reads_it() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            let archive = place.path().join("run").join("archive");
            assert_eq!(
                unread_removed(&archive).expect("nothing there"),
                Pruned::Absent
            );
            // A later part handed an archive that is not there holds none,
            // and makes nothing.
            assert!(read_held(&archive, false).expect("not there").is_none());
            assert!(!archive.exists(), "nothing made");
            // The first part's, made and held: read, two readers at once.
            let first = read_held(&archive, true).expect("made").expect("held");
            let second = read_held(&archive, false).expect("there").expect("held");
            std::fs::write(archive.join("key"), "tree\tt1\n").expect("written");
            assert_eq!(unread_removed(&archive).expect("asked"), Pruned::Read);
            drop(first);
            assert_eq!(unread_removed(&archive).expect("asked"), Pruned::Read);
            drop(second);
            assert_eq!(unread_removed(&archive).expect("asked"), Pruned::Removed);
            assert!(!archive.exists(), "removed whole");
            // An archive without the file of its readers -- one laid out
            // before there was one -- is read by nobody.
            std::fs::create_dir_all(&archive).expect("made");
            assert_eq!(unread_removed(&archive).expect("asked"), Pruned::Removed);
        }

        #[test]
        fn an_archive_that_cannot_be_held_or_removed_is_said() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            // Its directory below a file.
            let file = place.path().join("a file");
            std::fs::write(&file, "").expect("written");
            let refused = read_held(&file.join("archive"), true).expect_err("below a file");
            assert!(
                refused.to_string().ends_with("archive could not be made"),
                "{}",
                atomos_error::said(&refused)
            );
            // A link where the lock's file lies: never followed.
            let archive = place.path().join("archive");
            std::fs::create_dir_all(&archive).expect("made");
            std::os::unix::fs::symlink(&file, archive.join(HELD)).expect("linked");
            let refused = read_held(&archive, false).expect_err("a link");
            assert!(
                refused.to_string().ends_with("held could not be opened"),
                "{}",
                atomos_error::said(&refused)
            );
            assert_eq!(
                unread_removed(&archive).map_err(|error| error.kind()),
                Err(std::io::ErrorKind::InvalidInput)
            );
            // A file in a directory its owner may not write to.
            std::fs::remove_file(archive.join(HELD)).expect("removed");
            let shut = archive.join("affected");
            std::fs::create_dir_all(&shut).expect("made");
            std::fs::write(shut.join("steps"), "").expect("written");
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o500)).expect("set");
            let removed = unread_removed(&archive);
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).expect("set");
            assert_eq!(
                removed.map_err(|error| error.kind()),
                Err(std::io::ErrorKind::PermissionDenied)
            );
        }
    }
}
