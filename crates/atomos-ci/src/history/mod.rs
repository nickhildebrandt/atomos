// SPDX-License-Identifier: Apache-2.0

//! The times a kind of machine's runs took: a line a run of a stage, a step, a test
//! program or an acceptance test, tab-separated, as the pipeline has always
//! kept them (round 14, A1). Every line has the same ten fields, which the
//! file's first line names, its header ([`HEADER`]), as the repository's
//! tables name their columns:
//!
//! - `when` it ended, in seconds since the epoch; the `tier` it is kept
//!   under; the `tree` it ran on, by its name
//!   ([`crate::repository::tree_name`]), so that two runs of one tree are
//!   known as such whatever their commits (decision 0358); the `seconds` it
//!   took of the clock; how it came out, its `result`; and what it was, its
//!   `name`;
//! - the seconds it spent of the `processor`, which the driver keeps for
//!   each stage beside the clock's (CONTRIBUTING §5d rule 45);
//! - the `work` it did, where its stage's work is the change's size
//!   ([`crate::model::Stage::counted`]): the whole number of its units --
//!   the commits judged, the files and versions read -- which its time is
//!   judged for ([`crate::judge::counted`], roadmap M0.440);
//! - the machine's [`Load`] a core at the run's start and at its end,
//!   `load-start` and `load-end`, where a whole run measured it: its
//!   processor time rises with it on a loaded machine -- the start's what
//!   the machine carried before the run, the end's the run's own jobs among
//!   it -- said beside the figure stage 1's bound is stepped by (`cargo
//!   xtask stage-one`, [`crate::times::stage_one`]).
//!
//! A field that says nothing of a run -- a test's processor time, which
//! the shell script does not measure, a stage's load, a whole run's work --
//! is written [`UNSAID`], `-`. So every row is read the one way, whatever
//! it was a run of, and nothing is told apart by how many fields a line
//! has.
//!
//! **A file of an older form is left behind.** A file whose first line is
//! not the header -- one a machine kept before the header named its
//! columns, or under other columns -- is not read: its history begins
//! anew, read as none ([`Read::left_behind`]), and a run that judges by it
//! says so once per program, in words that hold "its level begins anew"
//! ([`begun_anew`]). Nothing reads two forms before 1.0 (decision 0082),
//! and the header names the columns, never a version (§13a, C-FORMATS-3).
//! The next row kept moves the file aside rather than add to it: to its
//! name and `.left-behind-` and its inode's number beside it, which no
//! other file of the directory holds, so that a file left behind before is
//! never replaced and nothing a machine kept is lost; and a new file takes
//! the name with the header and the row, given its name whole by
//! [`atomos_syscall_process::replacement`], so that a reader meets the
//! header first or no file. Two writers that find the old file at once
//! move it once: the second's move is refused, the name taken, and it adds
//! its row to the new file.
//!
//! An acceptance test that picks its case as it runs -- one of the pairwise
//! variants a day -- is kept under its name and its case's,
//! `<test>[<case>]` (`atomos_testkit::case`): its time is judged by its
//! case's runs alone ([`crate::judge`]), while how long it may run is drawn
//! from every case's ([`without_case`]), since which it picks is not known
//! before it starts.
//!
//! They are kept outside the build directory (decision 0200, defect D10 of
//! the CI research), one history a **kind of machine**
//! ([`crate::machine::Kind`], roadmap M0.235): `<store>/<kind>/`, where
//! `<store>` is the shared store a gate's carrier brought to the machine
//! ([`store`], `ATOMOS_CI_HISTORY_STORE`), or else
//! `$XDG_STATE_HOME/atomos-ci/<kind>/`, the state the XDG Base Directory
//! Specification gives a user's programs on a machine no carrier serves --
//! a person's own -- which a `cargo clean` that empties `target/` leaves.
//! Every worktree and every machine of the kind adds to the same files, so
//! that a test is judged by every run its kind had. A line is appended
//! whole in one write, as `O_APPEND` keeps it whole beside another run's;
//! the shell script's are kept by the driver too (`cargo xtask keep`), so
//! that every row is written here.
//!
//! The directory is the CI's own, beside atomos's and never in it:
//! `$XDG_STATE_HOME/atomos/` is the state of `atomos` itself, which holds
//! the key it seals its journals under there and refuses a directory of
//! any mode but `0700` (decision 0101). The CI made that directory first on
//! a fresh machine, at `0755`, and every `atomos admin init` there failed
//! (roadmap M0.125). Two programs whose state asks different protection
//! share no directory, and a directory the CI makes is made at `0700`, as
//! the specification asks of one made under the state directory.

pub mod store;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use atomos_directories::{Base, Directories};
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};

/// The CI's own directory under the user's state directory: never
/// `atomos`, which is the product's (decision 0101). Its histories are
/// kept in it, and the hardware's trends and captures
/// (`crate::hardware::record::machine_state`).
pub(crate) const DIRECTORY: &str = "atomos-ci";

/// A history's first line: its columns, by name, as the repository's
/// tables name theirs -- the one form of a row, which a file of another
/// first line is not read in (the module's words).
pub const HEADER: &str = "# columns:\twhen\ttier\ttree\tseconds\tresult\tname\tprocessor\twork\t\
                          load-start\tload-end";

/// What a row writes in a field that says nothing of its run -- and the
/// one word for a tree no run named, which is no tree's: two runs of it
/// are never one tree's (decision 0358), whoever wrote them.
pub const UNSAID: &str = "-";

/// What a file moved aside is named after: its own name, this, and its
/// inode's number.
const LEFT_BEHIND: &str = ".left-behind-";

/// How many times a row is tried where other writers move or make the file
/// in between, each time a step on: a file left behind, a file made.
const ATTEMPTS: usize = 8;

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
    /// What it spent of the processor, where it was measured so.
    pub processor: Option<f64>,
    /// How many units of its work it did, where its stage counts them
    /// ([`crate::model::Stage::counted`]).
    pub work: Option<u64>,
    /// The machine's load it was made under, where it was measured so: a
    /// whole run's.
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

impl Row {
    /// The row as a line of its file, its end included: the ten fields
    /// [`HEADER`] names, each that says nothing of its run [`UNSAID`].
    #[must_use]
    pub fn line(&self) -> String {
        let said = |field: Option<String>| field.unwrap_or_else(|| UNSAID.to_owned());
        let processor = said(self.processor.map(|spent| format!("{spent:.1}")));
        let work = said(self.work.map(|work| work.to_string()));
        let start = said(self.load.map(|load| format!("{:.2}", load.start)));
        let end = said(self.load.map(|load| format!("{:.2}", load.end)));
        format!(
            "{}\t{}\t{}\t{:.1}\t{}\t{}\t{processor}\t{work}\t{start}\t{end}\n",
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

/// The rows of a history's bytes, in order, as written: its lines of the
/// ten fields [`HEADER`] names. A line of any other number of fields --
/// the header among them, whose seconds are no number --, whose seconds
/// of the clock are no number, or whose processor time, work or load is
/// neither [`UNSAID`] nor a number of its kind -- the work a whole number,
/// the load's start and end both numbers or both unsaid -- says nothing of
/// how long anything takes: it is passed over, not read as a run. A line
/// ends at a line feed, a carriage return before it taken off with it.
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
            let [
                when,
                tier,
                tree,
                seconds,
                result,
                name,
                processor,
                work,
                start,
                end,
            ] = fields.as_slice()
            else {
                return None;
            };
            let load = match (
                unless_unsaid(start, number).ok()?,
                unless_unsaid(end, number).ok()?,
            ) {
                (Some(start), Some(end)) => Some(Load { start, end }),
                (None, None) => None,
                _ => return None,
            };
            Some(Fields {
                when,
                tier,
                tree,
                seconds: number(seconds)?,
                result,
                name,
                processor: unless_unsaid(processor, number).ok()?,
                work: unless_unsaid(work, count).ok()?,
                load,
            })
        })
        .collect()
}

/// A field that is neither [`UNSAID`] nor what its column holds: its line
/// is passed over.
#[derive(Debug, thiserror::Error)]
#[error("the field is neither unsaid nor of its column")]
struct Unread;

/// A field that may say nothing, `field`, as `read` reads it: none where it
/// is [`UNSAID`].
///
/// # Errors
///
/// [`Unread`] where it is neither unsaid nor read.
fn unless_unsaid<T>(field: &[u8], read: impl Fn(&[u8]) -> Option<T>) -> Result<Option<T>, Unread> {
    if field == UNSAID.as_bytes() {
        Ok(None)
    } else {
        read(field).map(Some).ok_or(Unread)
    }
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

/// `at` in whole seconds since the epoch, as a row's `when` says it:
/// nought for a moment before the epoch.
#[must_use]
pub fn seconds(at: std::time::SystemTime) -> u64 {
    at.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The `when` of a row of a run that ended at `at`: its [`seconds`], as
/// every row of every history writes it.
#[must_use]
pub fn when(at: std::time::SystemTime) -> String {
    seconds(at).to_string()
}

/// The rows of a history's text, in order: its [`fields`].
#[must_use]
pub fn rows(text: &str) -> Vec<Row> {
    fields(text.as_bytes()).iter().map(Fields::row).collect()
}

/// Whether `bytes`, a history's or the start of one, are of the one form:
/// none at all, or a first line that is the [`HEADER`].
#[must_use]
pub fn of_the_form(bytes: &[u8]) -> bool {
    let first = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    bytes.is_empty() || first.strip_suffix(b"\r").unwrap_or(first) == HEADER.as_bytes()
}

/// A history as it was read: what it holds of the one form, and whether
/// the file was of an older form, left behind.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Read<T> {
    /// What it holds: nothing where the file was left behind.
    pub kept: T,
    /// Whether the file was of an older form, not read: its history begins
    /// anew ([`begun_anew`]).
    pub left_behind: bool,
}

/// The bytes of the history in `path`, its header among them: none where
/// there is none yet, or where the file is of an older form, left behind
/// ([`of_the_form`]).
///
/// # Errors
///
/// A file that is there and cannot be read.
pub fn read(path: &Path) -> Result<Read<Vec<u8>>, Error> {
    match std::fs::read(path) {
        Ok(bytes) if of_the_form(&bytes) => Ok(Read {
            kept: bytes,
            left_behind: false,
        }),
        Ok(_) => Ok(Read {
            kept: Vec::new(),
            left_behind: true,
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Read::default()),
        Err(source) => Err(Error::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// The rows of the history in `path` ([`read`]), each byte that is no
/// UTF-8 the replacement character: none where there is none yet, or where
/// the file is of an older form, left behind.
///
/// # Errors
///
/// A file that is there and cannot be read.
pub fn read_file(path: &Path) -> Result<Read<Vec<Row>>, Error> {
    read(path).map(|read| Read {
        kept: fields(&read.kept).iter().map(Fields::row).collect(),
        left_behind: read.left_behind,
    })
}

/// What a run says, once per program, where the histories `left` it
/// judges by were of an older form and left behind: each named, and that
/// its level begins anew; none where none was.
#[must_use]
pub fn begun_anew(left: &[&Path]) -> Option<String> {
    let (first, rest) = left.split_first()?;
    let named = rest
        .iter()
        .fold(first.display().to_string(), |named, path| {
            format!("{named}, {}", path.display())
        });
    Some(format!(
        "a history kept in an older form is left behind, its rows not read ({named}): \
         its level begins anew"
    ))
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
/// it is not yet: to the file where it is of the one form, its line in one
/// write; in a new file of the header and the row where there is none, or
/// where the file there is of an older form, which is moved aside first
/// (the module's words).
///
/// # Errors
///
/// A directory or file that cannot be made, read, moved aside or written;
/// a file other writers moved or made at each of the eight times this one
/// tried.
pub fn append(path: &Path, row: &Row) -> Result<(), Error> {
    if let Some(directory) = path.parent() {
        made(directory)?;
    }
    let line = row.line();
    let unwritten = |source| Error::Write {
        path: path.to_owned(),
        source,
    };
    let taken = |error: &std::io::Error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::AlreadyExists
        )
    };
    for _ in 0..ATTEMPTS {
        match std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(path)
        {
            Ok(mut file) => {
                // The header and its line's end, read to tell its form.
                let first_line = u64::try_from(HEADER.len() + 2).unwrap_or(u64::MAX);
                let mut start = Vec::new();
                (&file)
                    .take(first_line)
                    .read_to_end(&mut start)
                    .map_err(unwritten)?;
                if !start.is_empty() && of_the_form(&start) {
                    return file.write_all(line.as_bytes()).map_err(unwritten);
                }
                let aside = left_behind_as(path, &file).map_err(unwritten)?;
                // Moved by this writer, or by another meanwhile, its name
                // gone or the aside's taken: either way the name is tried
                // again.
                if let Err(error) = moved(Name::path(path), Name::path(&aside), Existing::Refused)
                    && !taken(&error)
                {
                    return Err(unwritten(error));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match replace(
                    path,
                    Attributes::masked(0o666),
                    Existing::Refused,
                    |mut file| file.write_all(format!("{HEADER}\n{line}").as_bytes()),
                ) {
                    Ok(()) => return Ok(()),
                    // Another writer made it meanwhile: added to.
                    Err(error) if taken(&error) => {}
                    Err(error) => return Err(unwritten(error)),
                }
            }
            Err(error) => return Err(unwritten(error)),
        }
    }
    Err(unwritten(std::io::Error::other(format!(
        "other writers moved or made it {ATTEMPTS} times while a row was kept"
    ))))
}

/// The name the history `path`, open as `file`, is moved aside to where it
/// is left behind: its own, [`LEFT_BEHIND`] and its inode's number, which
/// no other file of its directory holds.
///
/// # Errors
///
/// What the kernel said where the file's inode could not be read.
pub(super) fn left_behind_as(path: &Path, file: &std::fs::File) -> Result<PathBuf, std::io::Error> {
    let inode = file.metadata()?.ino();
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!("{LEFT_BEHIND}{inode}"));
    Ok(path.with_file_name(name))
}

/// Where a history is kept, from what the environment says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// `ATOMOS_CI_HISTORY`: the directory itself, as a test or a person
    /// names it.
    pub named: Option<PathBuf>,
    /// `ATOMOS_CI_HISTORY_STORE`: the shared store of every kind's
    /// history, as a gate's carrier brought it to the machine
    /// ([`store::VARIABLE`]).
    pub store: Option<PathBuf>,
    /// The user's directories, the state directory among them, by the one
    /// reading of them (`atomos_directories`).
    pub directories: Directories,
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
            store: path(store::VARIABLE),
            directories: Directories::of_this_process(),
        }
    }

    /// The directory of the history of the kind of machine keyed `key`
    /// ([`crate::machine::Kind::key`]): the one named, or the kind's in the
    /// shared store, or else in the user's state.
    ///
    /// # Errors
    ///
    /// [`Error::Homeless`] where nothing says where a user's state is.
    pub fn directory(&self, key: &str) -> Result<PathBuf, Error> {
        if let Some(named) = &self.named {
            return Ok(named.clone());
        }
        if let Some(store) = &self.store {
            return Ok(store.join(key));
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
    #[error(
        "no place for the history: neither ATOMOS_CI_HISTORY nor ATOMOS_CI_HISTORY_STORE is set"
    )]
    Homeless(#[source] atomos_directories::Error),
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};

    use atomos_directories::{Directories, Variable};
    use proptest::prelude::*;

    use super::{
        ATTEMPTS, Error, HEADER, LEFT_BEHIND, Load, Places, Row, UNSAID, append, begun_anew,
        fields, of_the_form, read, read_file, rows, seconds, when, without_case,
    };

    /// The text of a history of the one form whose rows are `lines`: its
    /// header first.
    fn history(lines: &str) -> String {
        format!("{HEADER}\n{lines}")
    }

    /// The names of the files in `directory`, sorted.
    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The places of an environment that holds `named` as
    /// `ATOMOS_CI_HISTORY`, `state` as `XDG_STATE_HOME` and `home` as
    /// `HOME`, each unset where none.
    fn places(named: Option<&str>, state: Option<&str>, home: Option<&Path>) -> Places {
        Places {
            named: named.map(PathBuf::from),
            store: None,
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
    /// Technique: boundary -- a moment before the epoch, the epoch, a
    /// second after it, and a moment between two seconds. Oracle: the
    /// `when` every row writes, whole seconds since the epoch, nought
    /// before it.
    #[test]
    fn a_row_s_end_is_written_in_whole_seconds_since_the_epoch() {
        let epoch = std::time::UNIX_EPOCH;
        let second = std::time::Duration::from_secs(1);
        assert_eq!(seconds(epoch - second), 0);
        assert_eq!(seconds(epoch), 0);
        assert_eq!(when(epoch + second), "1");
        assert_eq!(when(epoch + second + second / 2), "1");
    }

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

    // Requirement: every row has the one form, the ten fields its header
    // names -- a stage's processor time beside its wall time (CONTRIBUTING
    // §5d rule 45), its work where it counts it (roadmap M0.440), a whole
    // run's load (the coordinator's ruling on rulescost's history rows,
    // 2026-12-27) -- and reads back as it was kept. Technique: partition
    // by what a row says (all of it, the clock's alone, work without a
    // processor time). Oracle: the header's columns, and a row's line
    // reading back as the row (a round trip).
    #[test]
    fn a_row_is_a_line_of_the_ten_fields_its_header_names_and_reads_back() {
        let columns: Vec<&str> = HEADER
            .strip_prefix("# columns:\t")
            .expect("the tables' columns")
            .split('\t')
            .collect();
        assert_eq!(
            columns,
            [
                "when",
                "tier",
                "tree",
                "seconds",
                "result",
                "name",
                "processor",
                "work",
                "load-start",
                "load-end"
            ]
        );
        let whole = Row {
            processor: Some(41.96),
            work: Some(118),
            load: Some(Load {
                start: 0.254,
                end: 1.5,
            }),
            ..row(23.04, "lint")
        };
        let line = whole.line();
        assert_eq!(
            line,
            "1766000000\tfeature\t6fa85eb5\t23.0\tok\tlint\t42.0\t118\t0.25\t1.50\n"
        );
        assert_eq!(line.split('\t').count(), columns.len());
        assert_eq!(
            rows(&history(&line)),
            [Row {
                processor: Some(42.0),
                load: Some(Load {
                    start: 0.25,
                    end: 1.5
                }),
                work: Some(118),
                ..row(23.0, "lint")
            }]
        );
        assert_eq!(fields(line.as_bytes()), [rows(&line)[0].fields()]);
        let clock = row(12.34, "coverage").line();
        assert_eq!(
            clock,
            "1766000000\tfeature\t6fa85eb5\t12.3\tok\tcoverage\t-\t-\t-\t-\n"
        );
        assert_eq!(rows(&clock), [row(12.3, "coverage")]);
        let counted = Row {
            work: Some(0),
            ..row(0.1, "commit")
        };
        assert_eq!(rows(&counted.line()), [counted]);
    }

    // Requirement: a field that says nothing of its run is the one
    // placeholder, read back as none, and a line of any other form is no
    // run (the coordinator's ruling: nothing told apart by the number of
    // fields). Technique: partition by each field that may say nothing
    // (unsaid, a number, a word, empty), the load's two (both unsaid, one
    // alone), and the number of fields (six to nine, eleven, the forms
    // kept before). Oracle: the form this module states.
    #[test]
    fn a_field_that_says_nothing_is_unsaid_and_reads_back_as_none() {
        // When a row ended, and what its three fields that may say nothing
        // said.
        type Said<'a> = (&'a str, Option<f64>, Option<u64>, Option<Load>);
        assert_eq!(UNSAID, "-");
        let read = rows(&history(
            "1\tcommit\ta\t2\tok\tw\t-\t-\t-\t-\n\
             2\tcommit\ta\t2\tok\tw\t3.5\t-\t-\t-\n\
             3\tcommit\ta\t2\tok\tw\t-\t40\t-\t-\n\
             4\tcommit\ta\t2\tok\tw\t-\t-\t0.5\t0.75\n\
             5\tcommit\ta\t2\tok\tw\t-\t-\t0.5\t-\n\
             6\tcommit\ta\t2\tok\tw\t-\t-\t-\t0.75\n\
             7\tcommit\ta\t2\tok\tw\tmany\t-\t-\t-\n\
             8\tcommit\ta\t2\tok\tw\t\t-\t-\t-\n\
             9\tcommit\ta\t2\tok\tw\t-\t1.5\t-\t-\n\
             10\tcommit\ta\t2\tok\tw\t-\t-1\t-\t-\n\
             11\tcommit\ta\t2\tok\tw\t-\t-\tlow\t0.75\n\
             12\tcommit\ta\t2\tok\tlint\n\
             13\tcommit\ta\t2\tok\tlint\t3.5\n\
             14\tcommit\ta\t2\tok\tcommit\t-\t3\n\
             15\tcommit\ta\t2\tok\tw\t3\t0.5\t0.75\n\
             16\tcommit\ta\t2\tok\tw\t-\t-\t-\t-\t-\n",
        ));
        let said: Vec<Said<'_>> = read
            .iter()
            .map(|row| (row.when.as_str(), row.processor, row.work, row.load))
            .collect();
        assert_eq!(
            said,
            [
                ("1", None, None, None),
                ("2", Some(3.5), None, None),
                ("3", None, Some(40), None),
                (
                    "4",
                    None,
                    None,
                    Some(Load {
                        start: 0.5,
                        end: 0.75
                    })
                ),
            ]
        );
    }

    // Requirement: a whole run keeps the machine's load a core at its
    // start and end in its history row (the coordinator's ruling 2 of the
    // rulescost review, 2026-12-27). Technique: boundary values of the
    // cores counted (none, one, several). Oracle: proc(5)'s loadavg and
    // stat.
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
            "1766000000\tfeature\t6fa85eb5\t60.0\tok\tthe commit tier\t130.0\t-\t0.25\t1.50\n"
        );
        assert_eq!(fields(line.as_bytes())[0].load, rows(&line)[0].load);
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
        let text = history(
            "1\tcommit\ta\t\tok\tlint\t-\t-\t-\t-\n\
             2\tcommit\ta\t1.5\tok\t-\t-\t-\t-\n\
             3\tcommit\ta\tlong\tok\tlint\t-\t-\t-\t-\n\
             4\tcommit\ta\t 2.5 \tok\tlint\t-\t-\t-\t-\r\n\
             5\tcommit\ta\t3\tok\tdocs\t-\t-\t-\t-\r\n\
             6\tcommit\ta\t1e1\tok\tdocs\t-\t-\t-\t-\r\
             7\tcommit\ta\t1\tok\tdocs\t-\t-\t-\t-\n\
             8\tcommit\ta\t4\tok\tdocs\t-\t-\t-\t-",
        );
        let read = rows(&text);
        let said: Vec<(&str, f64)> = read
            .iter()
            .map(|row| (row.when.as_str(), row.seconds))
            .collect();
        // The header is no run; a carriage return alone ends no line: rows
        // 6 and 7 are one line of nineteen fields, passed over.
        assert_eq!(said, [("4", 2.5), ("5", 3.0), ("8", 4.0)]);
        assert_eq!(read[1].name, "docs");
    }

    // Requirement: a name is the bytes it was kept with, whatever they are
    // (the shell script's awk compared bytes), and two names that are no
    // UTF-8 stay two. Technique: partition (bytes that are UTF-8, bytes
    // that are not). Oracle: the bytes written.
    #[test]
    fn a_row_s_fields_are_the_bytes_written() {
        let bytes = b"1\tfeature\ta\t2.5\tok\tt\xff\t-\t-\t-\t-\n\
                      2\tfeature\ta\t3\tok\tt\xfe\t-\t-\t-\t-\n";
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

    // Requirement: a history is made with its header, its rows appended
    // after it, each whole. Technique: state transition (none, made,
    // added to) and error guessing (a directory where the file should be,
    // no name, a file where a directory should be). Oracle: the bytes the
    // module's form says the file holds.
    #[test]
    fn a_history_is_appended_to_and_read_back() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("machine/stages.tsv");
        let none = read_file(&path).expect("none yet");
        assert_eq!((none.kept, none.left_behind), (Vec::new(), false));
        assert_eq!(read(&path).expect("none yet").kept, b"");
        append(&path, &row(1.0, "lint")).expect("kept");
        append(&path, &row(2.0, "docs")).expect("kept");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            history(&format!(
                "{}{}",
                row(1.0, "lint").line(),
                row(2.0, "docs").line()
            ))
        );
        let kept = read_file(&path).expect("read");
        assert_eq!(
            (kept.kept, kept.left_behind),
            (vec![row(1.0, "lint"), row(2.0, "docs")], false)
        );
        assert_eq!(names_in(&directory.path().join("machine")), ["stages.tsv"]);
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

    // Requirement: a history a machine kept in an older form -- no header,
    // or another one -- is not read and not added to: its history begins
    // anew, and the file is kept aside, never replaced (the coordinator's
    // ruling on rulescost's history rows, 2026-12-27; decision 0082: no
    // older form read before 1.0). Technique: partition by the file's
    // first line (rows of six fields, of eight, another header, the header
    // with a carriage return, empty) and state transition (left behind,
    // made anew, a second file left behind beside the first). Oracle: the
    // bytes kept aside, and the module's form.
    #[test]
    fn a_file_of_an_older_form_is_left_behind_and_its_history_begun_anew() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("stages.tsv");
        let older = "1\tcommit\ta\t2.0\tok\tlint\n2\tcommit\ta\t2.0\tok\tcommit\t-\t3\n";
        std::fs::write(&path, older).expect("written");
        let read = read_file(&path).expect("read");
        assert_eq!((read.kept, read.left_behind), (Vec::new(), true));
        assert!(
            read_file(&path).expect("read").left_behind,
            "read, not moved"
        );
        append(&path, &row(1.0, "lint")).expect("kept");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            history(&row(1.0, "lint").line())
        );
        let read = read_file(&path).expect("read");
        assert_eq!(
            (read.kept, read.left_behind),
            (vec![row(1.0, "lint")], false)
        );
        let names = names_in(directory.path());
        let [kept, aside] = names.as_slice() else {
            panic!("the history and the one left behind: {names:?}");
        };
        assert_eq!(kept, "stages.tsv");
        assert!(aside.starts_with("stages.tsv.left-behind-"), "{aside}");
        let first_aside = directory.path().join(aside);
        assert_eq!(
            std::fs::read_to_string(&first_aside).expect("kept aside"),
            older
        );
        // Under other columns, it is left behind too, beside the first.
        let other = "# columns:\twhen\ttier\ttree\tseconds\tresult\tname\n1\tcommit\ta\t2\tok\tw\n";
        std::fs::write(&path, other).expect("written");
        assert!(read_file(&path).expect("read").left_behind);
        append(&path, &row(2.0, "docs")).expect("kept");
        assert_eq!(names_in(directory.path()).len(), 3);
        assert_eq!(
            std::fs::read_to_string(&first_aside).expect("still kept"),
            older
        );
        assert_eq!(read_file(&path).expect("read").kept, [row(2.0, "docs")]);
        // The header's line ended by a carriage return is the header; an
        // empty file holds nothing, and is no older form.
        assert!(of_the_form(format!("{HEADER}\r\n").as_bytes()));
        assert!(of_the_form(HEADER.as_bytes()));
        assert!(of_the_form(b""));
        assert!(!of_the_form(format!("{HEADER}\t\n").as_bytes()));
        assert!(!of_the_form(format!(" {HEADER}\n").as_bytes()));
        assert!(!of_the_form(older.as_bytes()));
        let empty = directory.path().join("empty.tsv");
        std::fs::write(&empty, "").expect("written");
        assert!(!read_file(&empty).expect("read").left_behind);
    }

    // Requirement: a history of an older form its writer cannot move aside
    // -- its name with the aside's ending longer than a name may be -- is
    // neither added to nor replaced: the row is refused, the history kept
    // as it was. Technique: fault-injection. Oracle: the error; the bytes.
    #[test]
    fn a_history_that_cannot_be_moved_aside_refuses_the_row_and_stays_as_it_was() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // 250 bytes: a name a directory holds, but not with the ending.
        let path = directory.path().join("h".repeat(250));
        let older = "1\tcommit\ta\t2.0\tok\tlint\n";
        std::fs::write(&path, older).expect("written");
        let error = append(&path, &row(1.0, "lint")).expect_err("not moved aside");
        assert!(
            matches!(error, Error::Write { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), older);
        assert_eq!(names_in(directory.path()).len(), 1);
    }

    // Requirement: a writer that finds the history moved or made by others
    // at every attempt gives up after [`ATTEMPTS`] and says so, never
    // trying for good. Technique: fault-injection (the aside's name taken
    // before every move). Oracle: the error's words; the bytes of both.
    #[test]
    fn a_history_taken_from_its_writer_at_every_attempt_is_given_up_and_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("stages.tsv");
        let older = "1\tcommit\ta\t2.0\tok\tlint\n";
        std::fs::write(&path, older).expect("written");
        let inode = std::fs::metadata(&path).expect("its inode").ino();
        let aside = directory
            .path()
            .join(format!("stages.tsv{LEFT_BEHIND}{inode}"));
        std::fs::write(&aside, "another's").expect("taken");
        let error = append(&path, &row(1.0, "lint")).expect_err("given up");
        let said = atomos_error::said(&error);
        assert!(said.contains(&format!("{ATTEMPTS} times")), "{said}");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), older);
        assert_eq!(std::fs::read_to_string(&aside).expect("read"), "another's");
    }

    // Requirement: what a run says where a history it judges by was left
    // behind holds "its level begins anew" once per program, however many
    // histories were. Technique: partition (none, one, two). Oracle: the
    // words the coordinator's ruling asks.
    #[test]
    fn a_history_left_behind_is_said_to_begin_its_level_anew_once() {
        assert_eq!(begun_anew(&[]), None);
        let one = begun_anew(&[Path::new("/h/stages.tsv")]).expect("one");
        assert_eq!(
            one,
            "a history kept in an older form is left behind, its rows not read \
             (/h/stages.tsv): its level begins anew"
        );
        let two = begun_anew(&[Path::new("/h/a.tsv"), Path::new("/h/b.tsv")]).expect("two");
        assert!(two.contains("(/h/a.tsv, /h/b.tsv)"), "{two}");
        assert_eq!(two.matches("its level begins anew").count(), 1, "{two}");
    }

    // Requirement: writers that find an older file at once move it aside
    // once and keep every row whole in the one new file (the module's
    // words: every worktree of a machine adds to the same files). Technique:
    // a race, eight threads let go at once by a barrier. Oracle: every row
    // read back once, one file left behind with the older bytes.
    #[test]
    fn writers_at_once_leave_an_older_file_behind_once_and_keep_every_row() {
        const WRITERS: u32 = 8;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("steps.tsv");
        let older = "1\tcommit\ta\t2.0\tok\tlint\n";
        std::fs::write(&path, older).expect("written");
        let start = std::sync::Barrier::new(usize::try_from(WRITERS).expect("a few"));
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    start.wait();
                    append(path, &row(f64::from(writer), "t")).expect("kept");
                });
            }
        });
        let kept = read_file(&path).expect("read");
        assert!(!kept.left_behind);
        let mut seconds: Vec<f64> = kept.kept.iter().map(|row| row.seconds).collect();
        seconds.sort_by(f64::total_cmp);
        let all: Vec<f64> = (0..WRITERS).map(f64::from).collect();
        assert_eq!(seconds, all);
        let names = names_in(directory.path());
        assert_eq!(names.len(), 2, "{names:?}");
        assert_eq!(
            std::fs::read_to_string(directory.path().join(&names[1])).expect("kept aside"),
            older
        );
    }

    // Requirement: the shell script's readers of a history pass over a file
    // of an older form by the one header the driver writes (its awk reads
    // what the driver keeps for it, `cargo xtask keep`). Technique:
    // comparison of the two places the header is written. Oracle: this
    // module's constant.
    #[test]
    fn the_shell_script_reads_a_history_by_the_one_header() {
        let script = include_str!("../../../../ci/legacy.sh");
        let said = format!("HISTORY_HEADER=$'{}'", HEADER.replace('\t', "\\t"));
        assert_eq!(script.matches(&said).count(), 1, "{said}");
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

    /// Verifies: REQ-CI-389. Technique: partition -- named, a store, the
    /// user's state, nothing. Oracle: specification ([`Places::directory`]:
    /// the one named, else the kind's in the store, else the user's state).
    #[test]
    fn the_history_is_the_user_s_state_unless_named() {
        let home = Some(Path::new("/home/u"));
        let stored = Places {
            store: Some(PathBuf::from("/store")),
            ..places(None, Some("/var/state"), home)
        };
        assert_eq!(
            stored.directory("abc").ok(),
            Some(PathBuf::from("/store/abc")),
            "the kind's directory in the store"
        );
        let named_and_stored = Places {
            store: Some(PathBuf::from("/store")),
            ..places(Some("/h"), None, None)
        };
        assert_eq!(
            named_and_stored.directory("abc").ok(),
            Some(PathBuf::from("/h")),
            "the one named first"
        );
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
                "no place for the history: neither ATOMOS_CI_HISTORY nor ATOMOS_CI_HISTORY_STORE \
                 is set: neither XDG_STATE_HOME nor HOME names an absolute path"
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
        // kept in the one form, its processor time, work and load among
        // them, each said or unsaid (roadmap M0.440; the coordinator's
        // ruling on rulescost's history rows). Technique: property over
        // rows of any times, work and load, each or none. Oracle: a round
        // trip, times to the tenth and loads to the hundredth a line
        // writes.
        #[test]
        fn every_row_reads_back_from_its_line(
            seconds in 0u32..100_000,
            processor in proptest::option::of(0u32..100_000),
            work in proptest::option::of(any::<u64>()),
            load in proptest::option::of((0u32..10_000, 0u32..10_000)),
        ) {
            let kept = Row {
                processor: processor.map(|tenths| f64::from(tenths) / 10.0),
                work,
                load: load.map(|(start, end)| Load {
                    start: f64::from(start) / 100.0,
                    end: f64::from(end) / 100.0,
                }),
                ..row(f64::from(seconds) / 10.0, "commit")
            };
            prop_assert_eq!(rows(&history(&kept.line())), [kept]);
        }
    }
}
