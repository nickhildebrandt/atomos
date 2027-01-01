// SPDX-License-Identifier: Apache-2.0

//! Did anything that was there before become slower? The QEMU tests'
//! records of a run compared with the landed run's, test by test (roadmap
//! M0.518): each test's difference split into what is new, what was there
//! and became slower, what became quicker or went, and what no part of the
//! record explains.
//!
//! A test's record (`atomos_testkit::evidence`) holds its phases, a span
//! each, following one another so that they add up to its time; each
//! program it ran with that program's own timeline; where each start of
//! its machines began, and each answer of its machines' claims placed into
//! the start it was said in (`atomos_test_record::qemu::Kept`, their one
//! reader); where it ran and the load it met. Read, it is a set of
//! **parts** that add up to the test's time ([`parts`]): each span by what
//! it did -- a program by its command and what it built, a machine's start,
//! its shutdown -- and where the record places the machine's claims, the
//! time the test asked a machine, or an `atomos test` ran, broken into each
//! claim the test daemon answered there (its `took=`, by its id, the
//! machine and its start) and the rest beside them. A part is **named**
//! where the record says what it was, or the **rest** where it does not:
//! the test's own work, the time a machine was asked beside its claims,
//! what no span holds.
//!
//! Two records of a test are then split ([`split`]), every second of the
//! difference in exactly one of five places, which add up to it:
//!
//! - **new**: a named part the landed record does not have, all its
//!   seconds;
//! - **slower**: a named part of both that grew beyond its noise -- by a
//!   tenth of a second at least, the resolution a history keeps a time in,
//!   and by more than the spread the judge of times takes where a machine
//!   has not said its own ([`crate::judge::UNSAID_SPREAD`]) -- what it grew
//!   by;
//! - **quicker**: one that shrank as far, what it shrank by;
//! - **gone**: a named part only the landed record has, all its seconds;
//! - **unexplained**: the rest -- what the rests differ by, and what the
//!   named parts within their noise do.
//!
//! A part one side lacks is said by its name on the side that has it,
//! never matched to another by a guess; a test one side has no record of is
//! said, and not split. Beside each split, where each ran and what load it
//! met: the host, its processors, and how long the host's tasks and the
//! test's waited for a processor, the disks and memory, in parts of the
//! test's time.
//!
//! **The landed run's records are kept by commit** ([`keep`], `cargo xtask
//! records keep`): the records of the run that landed, copied into a store
//! of one landed run, `<store>/<commit>/<package>/<program>/<test>/`, the earlier
//! landed run's taken away in the same act and named, so that the next
//! landing finds its base. A reader finds a landed run at every moment:
//! the new run takes its place before the one it replaces goes, and of two
//! the one that names the other replaced is the landed one. A test program is named without the hash cargo
//! gives its file ([`program_named`]), which changes with every commit.
//! `cargo xtask records show [--only <test>] <landed> <run>` says the split
//! of each test, in full; the time judge says it in a line beside every
//! test it calls slow, high or moved, where its run names the store
//! ([`LANDED`]), and its verdict stays what it was.

pub mod parts;
pub mod split;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_arguments::Invocation;
use atomos_task_grammar::records::KEEP;
use atomos_test_record::qemu::{Evidence, RECORD, TIMELINE};

use crate::task::grammar::{COMMIT, ONLY};
use crate::task::{Misread, operand, optional, required};

/// What names the store of the landed run's records to a run: the effect
/// stage hands it to the time judge, which then names beside each test it
/// calls slow, high or moved how its time differs from the landed run's.
pub const LANDED: &str = "ATOMOS_CI_LANDED_RECORDS";

/// What a record of a failed case set aside beside the next is named by,
/// after its own name: no record of a run's to compare.
const FAILED_ASIDE: &str = ".failed";

/// The file of a landed run's records that names the landed run they
/// replaced.
pub const REPLACED: &str = "replaced";

/// What a store's landed run is copied into before it takes its place:
/// hidden, never a landed run, and taken away by the next keep where a keep
/// ended before it took its place.
const UNDER_WAY: char = '.';

/// A record found: the package and the test program it is of, the program
/// named without its hash, the test, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The package whose test it is, as its record says it
    /// ([`package_of`]): two packages' programs of one name are two.
    pub package: String,
    /// The test program, as [`program_named`] names it.
    pub program: String,
    /// The test, and its case where it named one: `<test>[<case>]`.
    pub test: String,
    /// The record's directory.
    pub path: PathBuf,
}

/// Why records could not be found, kept or compared.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory could not be read, made, copied or moved.
    #[error("{}", path.display())]
    File {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A commit is named by no hash of Git's.
    #[error("{commit:?} is no commit's hash: seven to forty hexadecimal digits, in lower case")]
    Commit {
        /// What was given.
        commit: String,
    },
    /// The run to keep holds no record.
    #[error("{} holds no QEMU test's record: no landed run is kept of it", from.display())]
    Empty {
        /// Where none was found.
        from: PathBuf,
    },
    /// The store lies inside the run to keep, whose records it would hold
    /// twice.
    #[error(
        "{} lies inside {}, whose records it would find again: a store is kept beside a run",
        store.display(),
        from.display()
    )]
    Inside {
        /// The store.
        store: PathBuf,
        /// The run.
        from: PathBuf,
    },
    /// The store keeps the commit's run already.
    #[error("{} keeps the landed run of {commit} already", store.display())]
    Kept {
        /// The store.
        store: PathBuf,
        /// The commit.
        commit: String,
    },
    /// A store holds no landed run, or more than one.
    #[error(
        "{} holds {count} landed runs' records, where it keeps one: `cargo xtask records keep` \
         keeps it",
        store.display()
    )]
    Store {
        /// The store.
        store: PathBuf,
        /// How many it holds.
        count: usize,
    },
}

/// Whether `text` is `lengths` long and lowercase hexadecimal digits alone:
/// a commit's hash, or the one cargo gives a program's file.
fn hexadecimal(text: &str, lengths: std::ops::RangeInclusive<usize>) -> bool {
    lengths.contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A failure at `path`, as an [`Error`].
fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    |source| Error::File {
        path: path.to_owned(),
        source,
    }
}

/// The test program `file` names, without the hash cargo gives its file --
/// a hyphen and sixteen hexadecimal digits, which change with what it is
/// built from: `qemu-5c117d2fc64f842c` is `qemu`.
#[must_use]
pub fn program_named(file: &str) -> &str {
    match file.rsplit_once('-') {
        Some((program, hash)) if hexadecimal(hash, 16..=16) => program,
        _ => file,
    }
}

/// Every record under `root`: each directory under it that holds a
/// `timeline.json`, its test its name and its program the directory above
/// it's -- a run's records (`target/ci/<run>/qemu/`), a gate's evidence
/// brought home, which holds a run's directory each, or a store's landed
/// run alike. A record of a failed case set aside is none, nor what a link
/// leads to. What cannot be taken is said in `notes`: a directory that
/// cannot be read, and two records of one test of one program -- two
/// runs' -- of which neither is taken, which of them is the run's no
/// reader can know.
///
/// # Errors
///
/// `root` cannot be read.
pub fn found(root: &Path, notes: &mut Vec<String>) -> Result<Vec<Found>, Error> {
    let mut found: Vec<Found> = Vec::new();
    let mut twice: Vec<Found> = Vec::new();
    let named = |path: &Path| {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    };
    let mut directories = vec![(root.to_owned(), named(root))];
    let mut first = true;
    while let Some((directory, program)) = directories.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if first => return Err(at(&directory)(error)),
            Err(error) => {
                notes.push(format!(
                    "{}: {}: no record in it is taken",
                    directory.display(),
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        first = false;
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let (path, test) = (entry.path(), named(&entry.path()));
            let timeline = std::fs::symlink_metadata(Evidence::in_directory(&path).timeline());
            if timeline.is_ok_and(|timeline| timeline.is_file()) && !test.ends_with(FAILED_ASIDE) {
                let record = Found {
                    package: package_of(&path),
                    program: program_named(&program).to_owned(),
                    test,
                    path: path.clone(),
                };
                match found.iter().position(|known| same_test(known, &record)) {
                    Some(known) => {
                        notes.push(format!(
                            "{}: a second record of the test, beside {}: neither is taken",
                            record.path.display(),
                            found[known].path.display()
                        ));
                        twice.push(record);
                    }
                    None => found.push(record),
                }
            }
            directories.push((path, named(&entry.path())));
        }
    }
    found.retain(|record| !twice.iter().any(|again| same_test(record, again)));
    found.sort_by(|one, other| {
        (&one.package, &one.program, &one.test).cmp(&(&other.package, &other.program, &other.test))
    });
    Ok(found)
}

/// Whether `one` and `other` are records of the same test: of one package,
/// one program and one name.
fn same_test(one: &Found, other: &Found) -> bool {
    (&one.package, &one.program, &one.test) == (&other.package, &other.program, &other.test)
}

/// The package the record in `record` says its test is of (the test kit's
/// `RECORD` fact, `package`): empty where it says none, its timeline cannot
/// be read, which its reading then says, or it says what no package is
/// named -- a name of letters, digits, `-` and `_` alone -- as the record
/// is kept under its package's name, and `..` or a `/` there would keep it
/// outside the store.
#[must_use]
pub fn package_of(record: &Path) -> String {
    std::fs::read_to_string(Evidence::in_directory(record).timeline())
        .ok()
        .and_then(|json| crate::bench::timeline::read_whole(&json).ok())
        .and_then(|whole| {
            whole
                .described
                .into_iter()
                .find(|fact| fact.name == RECORD)
                .and_then(|fact| fact.text("package").map(str::to_owned))
        })
        .filter(|package| {
            package
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or_default()
}

/// Where `path` lies, whether or not it is there yet: its nearest ancestor
/// that is, every link of it resolved, and the rest of it as written.
///
/// # Errors
///
/// The working directory a relative `path` lies in cannot be read.
fn resolved(path: &Path) -> Result<PathBuf, Error> {
    let absolute = std::path::absolute(path).map_err(at(path))?;
    Ok(absolute
        .components()
        .fold(PathBuf::new(), |resolved, component| {
            let joined = resolved.join(component);
            std::fs::canonicalize(&joined).unwrap_or(joined)
        }))
}

/// What [`keep`] kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// How many tests' records.
    pub tests: usize,
    /// The landed runs it replaced, by their commits; none where the store
    /// held none.
    pub replaced: Vec<String>,
    /// What finding them said ([`found`]).
    pub notes: Vec<String>,
}

/// The records under `from` kept in `store` as the landed run of `commit`,
/// `<store>/<commit>/<package>/<program>/<test>/`: copied whole beside the store's
/// landed run first, the commits of the runs the store holds written in its
/// [`REPLACED`], then put in its place, and those runs taken away after --
/// so that the store holds a landed run whole at every moment, the new one
/// once it is there ([`landed`]). What an earlier keep left under way is
/// taken away first.
///
/// # Errors
///
/// `commit` is no commit's hash, or the store keeps its run already; `from`
/// holds no record or cannot be read, or holds the store; a record cannot
/// be copied, or the store written.
pub fn keep(from: &Path, store: &Path, commit: &str) -> Result<Kept, Error> {
    if !hexadecimal(commit, 7..=40) {
        return Err(Error::Commit {
            commit: commit.to_owned(),
        });
    }
    // Judged before anything is made: a refused store leaves nothing.
    if resolved(store)?.starts_with(resolved(from)?) {
        return Err(Error::Inside {
            store: store.to_owned(),
            from: from.to_owned(),
        });
    }
    std::fs::create_dir_all(store).map_err(at(store))?;
    let mut notes = Vec::new();
    let records = found(from, &mut notes)?;
    if records.is_empty() {
        return Err(Error::Empty {
            from: from.to_owned(),
        });
    }
    let (replaced, under_way) = held_in(store)?;
    if replaced.iter().any(|run| run == commit) {
        return Err(Error::Kept {
            store: store.to_owned(),
            commit: commit.to_owned(),
        });
    }
    for left in under_way {
        removed(&store.join(left))?;
    }
    let arriving = store.join(format!("{UNDER_WAY}{commit}"));
    for record in &records {
        copied(
            &record.path,
            &arriving
                .join(&record.package)
                .join(&record.program)
                .join(&record.test),
            &mut notes,
        )?;
    }
    let mut said = String::new();
    for earlier in &replaced {
        let _ = writeln!(said, "{earlier}");
    }
    let file = arriving.join(REPLACED);
    std::fs::write(&file, said).map_err(at(&file))?;
    let place = store.join(commit);
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&arriving),
        atomos_syscall_process::replacement::Name::path(&place),
        atomos_syscall_process::replacement::Existing::Refused,
    )
    .map_err(at(&place))?;
    for earlier in &replaced {
        removed(&store.join(earlier))?;
    }
    Ok(Kept {
        tests: records.len(),
        replaced,
        notes,
    })
}

/// What `store` holds, by name, in order: its runs, and what is under way.
fn held_in(store: &Path) -> Result<(Vec<String>, Vec<String>), Error> {
    let (mut under_way, mut runs): (Vec<String>, Vec<String>) = std::fs::read_dir(store)
        .map_err(at(store))?
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .partition(|name| name.starts_with(UNDER_WAY));
    runs.sort();
    under_way.sort();
    Ok((runs, under_way))
}

/// The landed run `store` keeps: its commit and its records' directory --
/// its one run, or of several the one whose [`REPLACED`] names every other,
/// which a keep put in place before it took the others away.
///
/// # Errors
///
/// The store cannot be read, or holds no landed run, or several of which
/// none replaced the others.
pub fn landed(store: &Path) -> Result<(String, PathBuf), Error> {
    let (runs, _) = held_in(store)?;
    let replaced =
        |run: &String| std::fs::read_to_string(store.join(run).join(REPLACED)).unwrap_or_default();
    let newest = runs.iter().find(|run| {
        let replaced = replaced(run);
        runs.iter()
            .filter(|other| other != run)
            .all(|other| replaced.lines().any(|line| line == other.as_str()))
    });
    match newest {
        Some(commit) => Ok((commit.clone(), store.join(commit))),
        None => Err(Error::Store {
            store: store.to_owned(),
            count: runs.len(),
        }),
    }
}

/// The landed run a store keeps, its records found, as the time judge
/// compares a run's tests with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    /// Its commit.
    pub commit: String,
    /// Its records.
    pub found: Vec<Found>,
}

impl Landed {
    /// The landed run `store` keeps.
    ///
    /// # Errors
    ///
    /// The store cannot be read, holds no landed run or more than one, or
    /// its run's records cannot be read.
    pub fn kept_in(store: &Path) -> Result<Self, Error> {
        let (commit, root) = landed(store)?;
        let found = found(&root, &mut Vec::new())?;
        Ok(Self { commit, found })
    }

    /// What is said of `test`, its record among `records` -- the records of
    /// one test program of a run, named by its file -- against the landed
    /// run's record of the same program and test: its split's summary, or
    /// what kept it from being split, after the landed run's commit.
    #[must_use]
    pub fn against(&self, records: &Path, test: &str) -> String {
        let program = records.file_name().map_or_else(String::new, |name| {
            program_named(&name.to_string_lossy()).to_owned()
        });
        let record = records.join(test);
        let now = record.join(TIMELINE).is_file().then_some(record.as_path());
        // The landed record of the same package, program and test; where
        // this run kept none, the one of the program and test, where one
        // package alone has it.
        let package = now.map(package_of);
        let landed: Vec<&Found> = self
            .found
            .iter()
            .filter(|known| {
                known.program == program
                    && known.test == test
                    && package
                        .as_ref()
                        .is_none_or(|package| known.package == *package)
            })
            .collect();
        let before = match landed.as_slice() {
            [one] => Some(one.path.as_path()),
            _ => None,
        };
        let line = line_of(test, before, now, false);
        let line = line.strip_prefix(&format!("{test}: ")).unwrap_or(&line);
        format!("against the landed run of {}: {line}", self.commit)
    }
}

/// The directory `from` copied whole into `into`, made: its files and
/// directories; anything else -- a link -- passed over and said in `notes`.
fn copied(from: &Path, into: &Path, notes: &mut Vec<String>) -> Result<(), Error> {
    std::fs::create_dir_all(into).map_err(at(into))?;
    for entry in std::fs::read_dir(from).map_err(at(from))? {
        let entry = entry.map_err(at(from))?;
        let (path, target) = (entry.path(), into.join(entry.file_name()));
        let kind = entry.file_type().map_err(at(&path))?;
        if kind.is_dir() {
            copied(&path, &target, notes)?;
        } else if kind.is_file() {
            std::fs::copy(&path, &target).map_err(at(&path))?;
        } else {
            notes.push(format!(
                "{}: neither a file nor a directory, not kept",
                path.display()
            ));
        }
    }
    Ok(())
}

/// What is at `path` taken away, where anything is.
fn removed(path: &Path) -> Result<(), Error> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(at(path)(error)),
        _ => Ok(()),
    }
}

/// The records of `now` compared with those of `landed`, each a root
/// [`found`] reads: for each test of `tests` -- or of every test `now`
/// holds a record of, where none is named -- its split, said in full
/// ([`split::Split::said`]); a test one side has no record of, or whose
/// record cannot be read, said so. What finding the records said comes
/// first.
///
/// # Errors
///
/// A root cannot be read.
pub fn compared(landed: &Path, now: &Path, tests: &[String]) -> Result<String, Error> {
    let mut notes = Vec::new();
    let before = found(landed, &mut notes)?;
    let after = found(now, &mut notes)?;
    let mut said = String::new();
    for note in &notes {
        let _ = writeln!(said, "{note}");
    }
    let mut asked: Vec<(&str, &str, &str)> = Vec::new();
    if tests.is_empty() {
        asked.extend(after.iter().map(|record| {
            (
                record.package.as_str(),
                record.program.as_str(),
                record.test.as_str(),
            )
        }));
    }
    for test in tests {
        // Each package's program either run holds a record of the test in,
        // once.
        let before_asked = asked.len();
        for record in after.iter().chain(&before) {
            let key = (
                record.package.as_str(),
                record.program.as_str(),
                test.as_str(),
            );
            if record.test == *test && !asked[before_asked..].contains(&key) {
                asked.push(key);
            }
        }
        if asked.len() == before_asked {
            asked.push(("", "", test.as_str()));
        }
    }
    for (package, program, test) in asked {
        let of = |records: &[Found]| {
            records
                .iter()
                .find(|record| {
                    (
                        record.package.as_str(),
                        record.program.as_str(),
                        record.test.as_str(),
                    ) == (package, program, test)
                })
                .map(|record| record.path.clone())
        };
        let _ = writeln!(
            said,
            "{}",
            line_of(test, of(&before).as_deref(), of(&after).as_deref(), true)
        );
    }
    Ok(said)
}

/// `cargo xtask records keep --commit <COMMIT> <FROM> <TO>` -- the run's
/// records under `FROM` kept in the store `TO` as the landed run of the
/// commit ([`keep`]) -- and `cargo xtask records show [--only <TEST>] <FROM>
/// <TO>` -- each test's split of the run `TO` against the landed run `FROM`
/// ([`compared`]): 0 done, 1 a failure said; the tree refuses a misused
/// command line with 3.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for an argument.
pub(crate) fn run(
    invocation: &Invocation,
    output: &atomos_output::Output,
) -> Result<std::process::ExitCode, Misread> {
    let from = operand::<PathBuf>(invocation, 0)?;
    let to = operand::<PathBuf>(invocation, 1)?;
    let done = if std::ptr::eq(invocation.command(), &raw const KEEP) {
        let commit = required::<String>(invocation, &COMMIT)?;
        keep(&from, &to, &commit).map(|kept| {
            for note in &kept.notes {
                output.note(note);
            }
            let replaced = if kept.replaced.is_empty() {
                "the store held none".to_owned()
            } else {
                format!("replacing {}'s", kept.replaced.join(", "))
            };
            output.answer(&format!(
                "kept the records of {} tests as the landed run of {commit}, {replaced}",
                kept.tests
            ));
        })
    } else {
        let tests: Vec<String> = optional::<String>(invocation, &ONLY)?.into_iter().collect();
        compared(&from, &to, &tests).map(|said| output.answer(&said))
    };
    Ok(match done {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => crate::task::failed(output, &atomos_error::said(&error)),
    })
}

/// What is said of `test`, its landed record at `landed` and this run's at
/// `now` where each has one: its split -- `whole` its every part, else its
/// summary alone -- or what kept it from being split.
#[must_use]
pub fn line_of(test: &str, landed: Option<&Path>, now: Option<&Path>, whole: bool) -> String {
    let (landed, now) = match (landed, now) {
        (Some(landed), Some(now)) => (landed, now),
        (None, Some(_)) => return format!("{test}: the landed run kept no record of it"),
        (Some(_), None) => return format!("{test}: this run kept no record of it"),
        (None, None) => return format!("{test}: neither run kept a record of it"),
    };
    match (parts::read(landed), parts::read(now)) {
        (Ok(before), Ok(after)) => {
            let split = split::split(&before, &after);
            if whole {
                format!("{test}: {}", split.said())
            } else {
                format!("{test}: {}", split.summary())
            }
        }
        (Err(error), _) => format!(
            "{test}: its landed record cannot be read: {}",
            atomos_error::said(&error)
        ),
        (_, Err(error)) => format!(
            "{test}: its record cannot be read: {}",
            atomos_error::said(&error)
        ),
    }
}

#[cfg(test)]
mod tests {
    //! The records compared held to what they are for (roadmap M0.518): two
    //! records made with a known difference split into exactly that, every
    //! part one side lacks said by its name, the landed run's records kept by
    //! commit, and the names the test kit writes the records by read by the
    //! same names.

    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_output::StepOutcome;
    use atomos_output::timeline::{Described, Timed, Timeline};
    use atomos_test_record::qemu::{
        self, Began, Claim, Evidence, HOST_WAITED, Place, RECORD, Start, version_kept,
    };
    use atomos_testkit::floats;
    use proptest::prelude::{prop, prop_assert, proptest};

    use super::parts::{self, Part, Parts, Ran};
    use super::split::{self, Both};
    use super::{Error, Found, compared, found, keep, landed, line_of, program_named};

    /// `seconds` as a span's length.
    fn lasting(seconds: f64) -> Duration {
        Duration::from_secs_f64(seconds)
    }

    /// What a made record's machines said: each start of a machine, by
    /// its machine and which of its starts, numbered in the record in this
    /// order; and each answer, where the record places it.
    struct Said {
        starts: &'static [(&'static str, u32)],
        claims: &'static [(Place, &'static str)],
    }

    /// The starts and claims `said` written into the record in `directory`
    /// by their one writer, after its version.
    fn kept(directory: &Path, said: &Said) {
        let evidence = Evidence::in_directory(directory);
        std::fs::write(evidence.version(), version_kept()).expect("written");
        let starts = (1_u32..).zip(said.starts).fold(
            String::new(),
            |mut text, (number, (machine, start))| {
                let began = if *start == 1 {
                    Began::Launched
                } else {
                    Began::Restarted
                };
                let line = Start {
                    number,
                    machine: (*machine).to_owned(),
                    start: *start,
                    began,
                    at: 0,
                    console: 1,
                    transcript: Some(1),
                }
                .line()
                .expect("written");
                text.push_str(&line);
                text.push('\n');
                text
            },
        );
        std::fs::write(evidence.starts(), starts).expect("written");
        let claims = said
            .claims
            .iter()
            .fold(String::new(), |mut text, (place, answer)| {
                let line = Claim {
                    transcript: 1,
                    place: *place,
                    answer: (*answer).to_owned(),
                }
                .line();
                text.push_str(&line);
                text.push('\n');
                text
            });
        std::fs::write(evidence.claims(), claims).expect("written");
    }

    /// A record of the test `t` made in `directory` as the test kit makes one:
    /// its workspace `workspace`; its spans, each a phase, a name and its
    /// seconds, one after another; each program's timeline's one route, by its
    /// number; what its machines said; and how long the host's processors
    /// waited, in microseconds, at each reading.
    fn record(
        directory: &Path,
        workspace: &str,
        spans: &[(&'static str, &str, f64)],
        programs: &[(u64, &str)],
        said: &Said,
        waited: &[u64],
    ) -> PathBuf {
        std::fs::create_dir_all(directory.join("programs")).expect("made");
        kept(directory, said);
        let began = Instant::now();
        let timeline = Timeline::create(&directory.join("timeline.json"), began).expect("made");
        let (track, named) = timeline.track("t");
        named.expect("named");
        timeline
            .described(
                RECORD,
                &[
                    ("host", Described::Text("build21")),
                    ("package", Described::Text("atomos-cli")),
                    ("processors", Described::Count(64)),
                    ("workspace", Described::Text(workspace)),
                ],
            )
            .expect("written");
        let mut at = began;
        for (phase, name, seconds) in spans {
            timeline
                .step(
                    ("t", track),
                    (name, Timed::phase(phase)),
                    (at, lasting(*seconds)),
                    StepOutcome::Done,
                )
                .expect("written");
            at += lasting(*seconds);
        }
        for micros in waited {
            timeline
                .counter(HOST_WAITED, at, &[("processors", *micros)])
                .expect("written");
        }
        timeline
            .step(
                ("t", track),
                ("t", Timed::phase("route")),
                (began, at.saturating_duration_since(began)),
                StepOutcome::Done,
            )
            .expect("written");
        for (number, route) in programs {
            let program = Timeline::create(
                &directory.join("programs").join(format!("{number}.json")),
                began,
            )
            .expect("made");
            let (track, _) = program.track(route);
            program
                .route((route, track), (began, Duration::ZERO))
                .expect("written");
        }
        directory.to_owned()
    }

    /// The landed run's record of `t` of the comparison below, in `directory`.
    fn landed_record(directory: &Path) -> PathBuf {
        record(
            directory,
            "/ws/landed",
            &[
                ("build", "1 atomos build", 50.0),
                ("start", "start 1 of gw01", 20.0),
                ("asked-inside", "claims of start 1 of gw01", 30.0),
                ("other", "the test's own work", 5.0),
                ("shutdown", "shutdown of gw01", 4.0),
                ("program", "2 qemu-img", 1.0),
            ],
            &[(1, "Build /ws/landed/gw01.atomos.yaml")],
            &Said {
                starts: &[("gw01", 1), ("gw01", 2)],
                claims: &[
                    (Place::Start(1), "TESTD ok a:x [o:1]\t\ttook=10000"),
                    (Place::Start(1), "TESTD ok b:y [o:2]\t\ttook=5000"),
                    (
                        Place::Start(2),
                        "TESTD probed ok e:v [o:3]\t\tfrom=lan\ttook=0",
                    ),
                ],
            },
            &[1_000_000, 10_000_000],
        )
    }

    /// This run's record of `t`: the build within its noise, the start six
    /// seconds slower, a claim two seconds quicker and one new, the shutdown
    /// gone, an `atomos test` new with a claim of its own, the test's own work
    /// and the rests beside the claims longer.
    fn now_record(directory: &Path) -> PathBuf {
        record(
            directory,
            "/ws/now",
            &[
                ("build", "1 atomos build", 50.0625),
                ("start", "start 1 of gw01", 26.0),
                ("asked-inside", "claims of start 1 of gw01", 60.0),
                ("other", "the test's own work", 7.0),
                ("program", "2 qemu-img", 1.0),
                ("atomos-test", "3 atomos test", 20.0),
            ],
            &[
                (1, "Build /ws/now/gw01.atomos.yaml"),
                (3, "Test /ws/now/office"),
            ],
            &Said {
                starts: &[("gw01", 1), ("gw01", 2)],
                claims: &[
                    (Place::Start(1), "TESTD ok a:x [o:1]\t\ttook=10000"),
                    (Place::Start(1), "TESTD ok b:y [o:2]\t\ttook=3000"),
                    (
                        Place::Start(1),
                        "TESTD failed d:w [o:4]\tit waited\ttook=30000",
                    ),
                    (
                        Place::Start(2),
                        "TESTD probed ok e:v [o:3]\t\tfrom=lan\ttook=0",
                    ),
                    (Place::Program(3), "TESTD ok c:z [o:5]\t\ttook=8000"),
                ],
            },
            &[82_025_000],
        )
    }

    /// Whether `one` and `other` are the same seconds, but for the rounding of
    /// a sum.
    fn same(one: f64, other: f64) -> bool {
        (one - other).abs() < 1e-6
    }

    /// Verifies: REQ-CI-6105. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_is_its_parts_which_add_up_to_its_time() {
        // Partition of a span: a program by its timeline's route, the workspace
        // written as a word; a machine's asked time, one part, a holder broken
        // within into each claim by start and who answered it and the rest; a
        // part with no claims; the test's own work, a rest. Oracle: the
        // module's rules, and the parts adding up to the test whole.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let read = parts::read(&landed_record(directory.path())).expect("read");
        assert!(same(read.took, 110.0), "{read:?}");
        let expected = [
            part(
                "atomos build: Build <workspace>/gw01.atomos.yaml",
                50.0,
                true,
                &[],
            ),
            part("start 1 of gw01", 20.0, true, &[]),
            part(
                "asked of gw01",
                30.0,
                true,
                &[
                    part(
                        "claim a:x on gw01, start 1, in asked of gw01",
                        10.0,
                        true,
                        &[],
                    ),
                    part(
                        "claim b:y on gw01, start 1, in asked of gw01",
                        5.0,
                        true,
                        &[],
                    ),
                    part(
                        "claim e:v probed on gw01, start 2, in asked of gw01",
                        0.0,
                        true,
                        &[],
                    ),
                    part("asked of gw01, beside its claims", 15.0, false, &[]),
                ],
            ),
            part("the test's own work", 5.0, false, &[]),
            part("shutdown of gw01", 4.0, true, &[]),
            part("qemu-img", 1.0, true, &[]),
        ];
        alike(&read.parts, &expected);
        assert!(same(
            read.parts.iter().map(|part| part.seconds).sum(),
            read.took
        ));
        assert_eq!(read.ran.host.as_deref(), Some("build21"));
        assert_eq!(read.ran.processors, Some(64));
        assert!(same(read.ran.host_waited.processors.expect("read"), 11.0));
        assert_eq!(read.ran.host_waited.disks, None);
        assert_eq!(read.ran.test_waited, None);
        assert!(read.unread.is_empty(), "{:?}", read.unread);
    }

    /// Verifies: REQ-CI-6105. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_the_run_answered_is_named_for_the_run_in_its_holder() {
        // Partition of who answered a claim: the run, beside the machine's
        // daemon and the prober above. Oracle: the module's rule -- each
        // claim in its holder by start and who answered it.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let kept = record(
            directory.path(),
            "/ws/run",
            &[
                ("start", "start 1 of gw01", 2.0),
                ("asked-inside", "claims of start 1 of gw01", 3.0),
            ],
            &[],
            &Said {
                starts: &[("gw01", 1)],
                claims: &[(Place::Start(1), "TESTD run ok f:u [o:6]\t\ttook=1000")],
            },
            &[],
        );
        let read = parts::read(&kept).expect("read");
        alike(
            &read.parts,
            &[
                part("start 1 of gw01", 2.0, true, &[]),
                part(
                    "asked of gw01",
                    3.0,
                    true,
                    &[
                        part(
                            "claim f:u run on gw01, start 1, in asked of gw01",
                            1.0,
                            true,
                            &[],
                        ),
                        part("asked of gw01, beside its claims", 2.0, false, &[]),
                    ],
                ),
            ],
        );
        assert!(read.unread.is_empty(), "{:?}", read.unread);
    }

    /// A part as a test expects it.
    fn part(name: &str, seconds: f64, named: bool, within: &[Part]) -> Part {
        Part {
            name: name.to_owned(),
            seconds,
            named,
            within: within.to_vec(),
        }
    }

    /// `read` held to `expected`, part by part and within each, but for the
    /// rounding of a sum.
    fn alike(read: &[Part], expected: &[Part]) {
        assert_eq!(
            read.iter()
                .map(|part| (part.name.as_str(), part.named))
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|part| (part.name.as_str(), part.named))
                .collect::<Vec<_>>(),
            "{read:#?}"
        );
        for (part, expected) in read.iter().zip(expected) {
            assert!(same(part.seconds, expected.seconds), "{part:?}");
            alike(&part.within, &expected.within);
        }
    }

    /// A record written by hand in `record`, as the format has it, of the
    /// classes the test below holds it to.
    fn hand_made(record: &Path) {
        std::fs::create_dir_all(record.join("programs")).expect("made");
        std::fs::write(
            record.join("timeline.json"),
            "[\n\
             {\"args\":{\"host\":\"build21\",\"processors\":64,\"workspace\":\"/ws\"},\"name\":\"record\",\"ph\":\"M\",\"pid\":1},\n\
             {\"args\":{\"route\":\"t\"},\"cat\":\"other\",\"dur\":1000000,\"name\":\"own\",\"ph\":\"X\",\"ts\":0},\n\
             {\"args\":{\"route\":\"t\"},\"cat\":\"other\",\"dur\":2000000,\"name\":\"own\",\"ph\":\"X\",\"ts\":1000000},\n\
             {\"args\":{\"route\":\"t\"},\"cat\":\"program\",\"dur\":1000000,\"name\":\"qemu-img convert\",\"ph\":\"X\",\"ts\":3000000},\n\
             {\"args\":{\"route\":\"t\"},\"cat\":\"build\",\"dur\":2000000,\"name\":\"4 atomos build\",\"ph\":\"X\",\"ts\":4000000},\n\
             {\"args\":{\"route\":\"t\"},\"cat\":\"asked-inside\",\"dur\":5000000,\"name\":\"asked of gw01\",\"ph\":\"X\",\"ts\":6000000},\n\
             {\"args\":{\"disks\":1000000,\"else\":5,\"memory\":500000,\"processors\":2000000},\"name\":\"the host's tasks waited\",\"ph\":\"C\",\"ts\":11000000},\n\
             {\"args\":{\"memory\":-1,\"processors\":1000000},\"name\":\"the test's tasks waited\",\"ph\":\"C\",\"ts\":11000000},\n\
             {\"args\":{\"route\":\"t\"},\"cat\":\"route\",\"dur\":12000000,\"name\":\"t\",\"ph\":\"X\",\"ts\":0}",
        )
        .expect("written");
        std::fs::create_dir_all(record.join("programs/4.json")).expect("no file");
        std::fs::write(record.join("version"), "2\n").expect("written");
        std::fs::write(
            record.join("starts"),
            "{\"number\":1,\"machine\":\"gw01\",\"start\":1,\"began\":\"launched\",\"at\":1798732020479,\"console\":1,\"transcript\":1}\n\
             {\"number\":2,\"machine\":\"gw01\",\"start\":2,\"began\":\"reset\",\"at\":1798732030479,\"console\":2,\"transcript\":1}\n",
        )
        .expect("written");
        std::fs::write(
            record.join("claims"),
            "1\tstart 1\tTESTD ok a:x [o:1]\t\ttook=1000\n\
             1\tstart 1\tTESTD ok a:x [o:1]\t\ttook=1500\n\
             1\tstart 2\tTESTD ok b:y [o:2]\t\ttook=500\n\
             1\tstart 2\tTESTD ok c:z [o:3]\tno time said\n",
        )
        .expect("written");
    }

    /// Verifies: REQ-CI-6105. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_s_parts_are_each_counted_once_and_what_it_leaves_unread_is_said() {
        // Partition of the rest of a record's classes, a timeline written as the
        // format has it: a span of one name twice (one part), a claim answered
        // twice (one part), the answers of one machine's two starts (one time
        // they break), an answer that says no time (no part), a
        // program's span with no number (its name), a program whose timeline
        // cannot be read (its command, said), the test whole longer than its
        // spans (a rest of its own), a counter's value of no name the reader
        // knows (passed over) and one below nought (said), and the test's own
        // waits. Oracle: the module's rules; the parts adding
        // up to the test whole; the split of the record with itself saying the
        // loads as parts of the test's time and its first unread line.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let record = directory.path();
        hand_made(record);
        let read = parts::read(record).expect("read");
        alike(
            &read.parts,
            &[
                part("own", 3.0, false, &[]),
                part("qemu-img convert", 1.0, true, &[]),
                part("atomos build", 2.0, true, &[]),
                part(
                    "asked of gw01",
                    5.0,
                    true,
                    &[
                        part(
                            "claim a:x on gw01, start 1, in asked of gw01",
                            2.5,
                            true,
                            &[],
                        ),
                        part(
                            "claim b:y on gw01, start 2, in asked of gw01",
                            0.5,
                            true,
                            &[],
                        ),
                        part("asked of gw01, beside its claims", 2.0, false, &[]),
                    ],
                ),
                part("the test's time no span holds", 1.0, false, &[]),
            ],
        );
        assert!(same(
            read.parts.iter().map(|part| part.seconds).sum(),
            read.took
        ));
        assert_eq!(read.unread.len(), 2, "{:?}", read.unread);
        assert_eq!(
            read.unread[0],
            "the event \"the test's tasks waited\" holds \"memory\", which is no value of its kind: \
             left out"
        );
        assert!(
            read.unread[1].starts_with("programs/4.json: ")
                && read.unread[1].ends_with(", its program is named by its command alone"),
            "{:?}",
            read.unread
        );
        let split = split::split(&read, &read);
        assert!(
            split.summary().ends_with(&format!(
                "unexplained +0.0 s; unread: landed: {}, and 3 more",
                read.unread[0]
            )),
            "{}",
            split.summary()
        );
        let said = split.said();
        assert!(
            said.contains(
                "now on build21, 64 processors: its tasks waited for a processor 16.7 %, the disks \
                 8.3 %, memory 4.2 % of the test's time; the test's tasks waited for a processor \
                 8.3 %, the disks unread, memory unread\n"
            ),
            "{said}"
        );
        assert!(
            said.ends_with(&format!("\n  unread: now: {}", read.unread[1])),
            "{said}"
        );
        // One thing unread: said alone.
        let (mut alone, mut none) = (read.clone(), read.clone());
        alone.unread.truncate(1);
        none.unread.clear();
        assert!(split::split(&alone, &none).summary().ends_with(&format!(
            "unexplained +0.0 s; unread: landed: {}",
            read.unread[0]
        )));
    }

    /// Verifies: REQ-CI-6105. Technique: partition. Oracle: specification.
    #[test]
    fn two_records_with_a_known_difference_split_into_exactly_it() {
        // The two made records differ by +54.0625 s: the claim d:w (30 s) new
        // within gw01's asked time, which both broke into claims, and the
        // `atomos test` new whole (20 s, its claim c:z and its rest), the start
        // 6 s slower, b:y 2 s quicker, the shutdown's 4 s gone; the build
        // +0.0625 s, within its noise, the test's own work +2 s and the rest
        // beside gw01's claims +2 s, none named: unexplained.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let before = parts::read(&landed_record(&directory.path().join("landed"))).expect("read");
        let after = parts::read(&now_record(&directory.path().join("now"))).expect("read");
        let split = split::split(&before, &after);
        assert_eq!(
            split
                .new
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            [
                "claim d:w on gw01, start 1, in asked of gw01",
                "atomos test: Test <workspace>/office",
            ]
        );
        assert!(same(split.new_seconds(), 50.0));
        assert_eq!(
            split.slower,
            [Both {
                name: "start 1 of gw01".to_owned(),
                landed: 20.0,
                now: 26.0
            }]
        );
        assert_eq!(split.quicker.len(), 1);
        assert_eq!(
            split.quicker[0].name,
            "claim b:y on gw01, start 1, in asked of gw01"
        );
        assert_eq!(split.gone, [("shutdown of gw01".to_owned(), 4.0)]);
        assert!(same(split.spared_seconds(), 6.0));
        assert!(same(split.unexplained, 4.0625), "{split:?}");
        assert!(same(
            split.new_seconds() + split.slower_seconds() - split.spared_seconds()
                + split.unexplained,
            split.now - split.landed
        ));
        assert_eq!(
            split.summary(),
            "110.0 s landed, 164.1 s now, +54.1 s: new +50.0 s, slower +6.0 s, quicker or gone \
             -6.0 s, unexplained +4.1 s"
        );
        let said = split.said();
        for line in [
            "\n  new:\n    claim d:w on gw01, start 1, in asked of gw01: 30.0 s\n",
            "\n  slower:\n    start 1 of gw01: 20.0 s to 26.0 s, +6.0 s\n",
            "\n  gone:\n    shutdown of gw01: 4.0 s\n",
            "\n  where: landed on build21, 64 processors: its tasks waited for a processor 10.0 %, \
             the disks unread, memory unread of the test's time; the test in no run's groups; now \
             on build21, 64 processors: its tasks waited for a processor 50.0 %",
        ] {
            assert!(said.contains(line), "{line:?} in {said}");
        }
    }

    /// The record in `directory` of the test below: machines asked, each
    /// for its time, whose starts hold answers below it, at it and beyond
    /// it, and answers no span holds.
    fn held_record(directory: &Path) -> PathBuf {
        record(
            directory,
            "/ws",
            &[
                ("asked-inside", "asked of gw01", 3.0),
                ("asked-inside", "asked of gw02", 1.0),
                ("asked-inside", "asked of gw03", 2.0),
                ("atomos-test", "7 atomos test", 2.0),
                ("atomos-test", "8 atomos test", 2.0),
            ],
            &[],
            &Said {
                starts: &[
                    ("gw01", 1),
                    ("gw02", 1),
                    ("gw03", 1),
                    ("gw04", 1),
                    ("gw06", 1),
                ],
                claims: &[
                    (Place::Start(1), "TESTD ok a:x [o:1]\t\ttook=2000"),
                    (Place::Start(1), "TESTD ok b:y [o:2]\t\ttook=2500"),
                    (Place::Start(1), "TESTD ok c:z [o:3]\t\ttook=1"),
                    (Place::Start(3), "TESTD ok a:x [o:1]\t\ttook=2000"),
                    (Place::Start(4), "TESTD ok a:x [o:1]\t\ttook=1000"),
                    (Place::Program(9), "TESTD ok a:x [o:1]\t\ttook=500"),
                    (Place::Program(7), "TESTD ok a:x [o:1]\t\ttook=1000"),
                    (Place::Program(8), "TESTD ok b:y [o:2]\t\ttook=1500"),
                ],
            },
            &[],
        )
    }

    /// Verifies: REQ-CI-6105. Technique: boundary. Oracle: specification.
    #[test]
    fn a_holder_s_claims_are_held_to_its_time() {
        // Boundaries of a holder's claims against its time: below it (gw02,
        // none at all), at it, and beyond it (gw01: 4.5 s of answers in 3 s
        // asked; gw04 and a program, answers in no time the test held; gw06,
        // no answers and no time held, said nowhere); two programs of one
        // command, one part, which holds the claims of both.
        // Oracle: the claims taken in the order answered, the one the time
        // ends in cut and the rest nought, what they took beyond it said and
        // in no part -- the parts adding up to the test whole.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let made = held_record(directory.path());
        let read = parts::read(&made).expect("read");
        alike(
            &read.parts,
            &[
                part(
                    "asked of gw01",
                    3.0,
                    true,
                    &[
                        part(
                            "claim a:x on gw01, start 1, in asked of gw01",
                            2.0,
                            true,
                            &[],
                        ),
                        part(
                            "claim b:y on gw01, start 1, in asked of gw01",
                            1.0,
                            true,
                            &[],
                        ),
                        part(
                            "claim c:z on gw01, start 1, in asked of gw01",
                            0.0,
                            true,
                            &[],
                        ),
                        part("asked of gw01, beside its claims", 0.0, false, &[]),
                    ],
                ),
                part("asked of gw02", 1.0, true, &[]),
                part(
                    "asked of gw03",
                    2.0,
                    true,
                    &[
                        part(
                            "claim a:x on gw03, start 1, in asked of gw03",
                            2.0,
                            true,
                            &[],
                        ),
                        part("asked of gw03, beside its claims", 0.0, false, &[]),
                    ],
                ),
                part(
                    "atomos test",
                    4.0,
                    true,
                    &[
                        part("claim a:x, in atomos test", 1.0, true, &[]),
                        part("claim b:y, in atomos test", 1.5, true, &[]),
                        part("atomos test, beside its claims", 1.5, false, &[]),
                    ],
                ),
            ],
        );
        assert_eq!(
            read.unread,
            [
                "asked of gw04: its claims were answered in 1.0 s while no span of the test held \
                 it, which are in no part",
                "program 9: its claims were answered in 0.5 s while no span of the test held it, \
                 which are in no part",
                "asked of gw01: its claims were answered in 4.5 s, 1.5 s beyond its 3.0 s -- while \
                 the test did something else -- which are in no part",
            ]
        );
    }

    /// Verifies: REQ-CI-6105. Technique: error guessing. Oracle: specification.
    #[test]
    fn a_program_whose_timeline_is_no_timeline_is_its_command() {
        // A program's timeline that is there but no timeline the format
        // has. Oracle: the module's rules; the program named by its command,
        // and said once in what is left unread.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let made = record(
            directory.path(),
            "/ws",
            &[("build", "4 atomos build", 1.0)],
            &[],
            &Said {
                starts: &[],
                claims: &[],
            },
            &[],
        );
        std::fs::write(made.join("programs/4.json"), "no timeline").expect("written");
        let read = parts::read(&made).expect("read");
        alike(&read.parts, &[part("atomos build", 1.0, true, &[])]);
        assert_eq!(read.unread.len(), 1, "{:?}", read.unread);
        assert!(
            read.unread[0].starts_with("programs/4.json: ")
                && read.unread[0].ends_with(", its program is named by its command alone"),
            "{:?}",
            read.unread
        );
    }

    /// Verifies: REQ-CI-6105. Technique: boundary. Oracle: specification.
    #[test]
    fn a_part_is_slower_or_quicker_only_beyond_its_noise() {
        // Boundaries: a tenth of a second (below, at), and the spread of a
        // tenth in the logarithm (below, above), each way; a part of nought.
        let parts = |seconds: &[f64]| Parts {
            took: seconds.iter().sum(),
            parts: seconds
                .iter()
                .enumerate()
                .map(|(index, seconds)| part(&format!("part {index}"), *seconds, true, &[]))
                .collect(),
            ran: Ran::default(),
            unread: Vec::new(),
        };
        // 0.09 s more of 0.1; 0.1 s more of 10 (a hundredth); 1.2 s more of
        // 10 (above a tenth's spread); 0.2 s more of nought; and back.
        let before = parts(&[0.1, 10.0, 10.0, 0.0]);
        let after = parts(&[0.19, 10.1, 11.2, 0.2]);
        let split = split::split(&before, &after);
        assert_eq!(
            split
                .slower
                .iter()
                .map(|both| both.name.as_str())
                .collect::<Vec<_>>(),
            ["part 2", "part 3"]
        );
        assert!(same(split.unexplained, 0.19), "{split:?}");
        let split = split::split(&after, &before);
        assert_eq!(
            split
                .quicker
                .iter()
                .map(|both| both.name.as_str())
                .collect::<Vec<_>>(),
            ["part 2", "part 3"]
        );
        assert!(split.slower.is_empty() && split.new.is_empty() && split.gone.is_empty());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6105. Technique: property. Oracle: specification.
        #[test]
        fn every_second_of_a_difference_is_in_exactly_one_place(
            landed in prop::collection::vec((0_u8..8, any_named(), floats::within(0.0_f64..500.0)), 0..12),
            now in prop::collection::vec((0_u8..8, any_named(), floats::within(0.0_f64..500.0)), 0..12),
        ) {
            // Any two records' parts, names from a small set so that they
            // meet, named or rests: new, slower, quicker, gone and unexplained
            // add up to the difference, and each named part is in the place
            // the rules give it.
            let parts = |drawn: &[(u8, bool, f64)]| {
                let mut parts: Vec<Part> = Vec::new();
                for (name, named, seconds) in drawn {
                    let name = format!("{}part {name}", if *named { "" } else { "rest " });
                    if !parts.iter().any(|part| part.name == name) {
                        parts.push(part(&name, *seconds, *named, &[]));
                    }
                }
                Parts {
                    took: parts.iter().map(|part| part.seconds).sum(),
                    parts,
                    ran: Ran::default(),
                    unread: Vec::new(),
                }
            };
            let (before, after) = (parts(&landed), parts(&now));
            let split = split::split(&before, &after);
            assert!((split.new_seconds() + split.slower_seconds() - split.spared_seconds()
                + split.unexplained - (after.took - before.took)).abs() < 1e-6);
            for part in after.parts.iter().filter(|part| part.named) {
                let landed = before.parts.iter().find(|known| known.name == part.name);
                let new = split.new.iter().any(|(name, _)| *name == part.name);
                assert_eq!(new, landed.is_none(), "{part:?}");
                if let Some(landed) = landed {
                    let slower = split.slower.iter().any(|both| both.name == part.name);
                    let quicker = split.quicker.iter().any(|both| both.name == part.name);
                    assert!(!(slower && quicker));
                    assert!(!slower || part.seconds - landed.seconds >= split::NOTICED);
                    assert!(!quicker || landed.seconds - part.seconds >= split::NOTICED);
                }
            }
            for (name, _) in &split.gone {
                assert!(!after.parts.iter().any(|part| part.name == *name));
            }
            assert!(split.new.iter().chain(&split.gone).all(|(name, _)| !name.starts_with("rest ")));
        }
    }

    /// A record drawn for the property below: its spans, each a kind and
    /// its seconds; its machines' answers, each a machine, a claim and its
    /// milliseconds; whether each machine's start is in the record -- its
    /// answers placed into it, else into the workspace's own consoles --;
    /// and what the test whole took beyond its spans.
    type Drawn = (Vec<(u8, f64)>, Vec<(u8, u8, u64)>, (bool, bool), f64);

    /// Any record of the property below.
    fn any_record() -> impl proptest::strategy::Strategy<Value = Drawn> {
        (
            prop::collection::vec((0_u8..5, floats::within(0.0_f64..60.0)), 0..10),
            prop::collection::vec((0_u8..2, 0_u8..4, 0_u64..90_000), 0..12),
            (proptest::bool::ANY, proptest::bool::ANY),
            floats::within(0.0_f64..5.0),
        )
    }

    /// The record `drawn`, read into its parts as a record is: its
    /// timeline whole, and its starts and claims written into `directory`
    /// and read by their one reader.
    fn parts_of((spans, answers, started, beyond): &Drawn, directory: &Path) -> Parts {
        use crate::bench::timeline::Timed;
        let span = |phase: &str, name: &str, took: f64| Timed {
            route: "t".to_owned(),
            name: name.to_owned(),
            phase: phase.to_owned(),
            module: None,
            outcome: None,
            began: 0.0,
            took,
        };
        let mut timed: Vec<Timed> = spans
            .iter()
            .map(|(kind, seconds)| match kind {
                0 => span("other", "the test's own work", *seconds),
                1 => span("start", "start 1 of gw01", *seconds),
                2 => span("asked-inside", "asked of gw01", *seconds),
                3 => span("asked-inside", "claims of start 1 of gw02", *seconds),
                _ => span("build", "1 atomos build", *seconds),
            })
            .collect();
        let whole: f64 = spans.iter().map(|(_, seconds)| seconds).sum::<f64>() + beyond;
        timed.push(span("route", "t", whole));
        let (mut starts, mut claims) = (String::new(), String::new());
        for (machine, started) in [(0_u8, started.0), (1, started.1)] {
            let (place, transcript) = if started {
                let number = u32::try_from(starts.lines().count() + 1).expect("a few");
                let line = Start {
                    number,
                    machine: format!("gw0{}", machine + 1),
                    start: 1,
                    began: Began::Launched,
                    at: 0,
                    console: number,
                    transcript: Some(number),
                }
                .line()
                .expect("written");
                starts.push_str(&line);
                starts.push('\n');
                (Place::Start(number), number)
            } else {
                (Place::Workspace, 1)
            };
            for (_, claim, took) in answers
                .iter()
                .filter(|(answered, _, _)| *answered == machine)
            {
                let line = Claim {
                    transcript,
                    place,
                    answer: format!("TESTD ok c:{claim} [o:1]\t\ttook={took}"),
                }
                .line();
                claims.push_str(&line);
                claims.push('\n');
            }
        }
        std::fs::create_dir_all(directory).expect("made");
        let evidence = Evidence::in_directory(directory);
        std::fs::write(evidence.version(), version_kept()).expect("written");
        std::fs::write(evidence.starts(), starts).expect("written");
        std::fs::write(evidence.claims(), claims).expect("written");
        let kept = qemu::Kept::read(&evidence).expect("read");
        let whole = crate::bench::timeline::Whole {
            timed,
            counted: Vec::new(),
            described: Vec::new(),
            unread: Vec::new(),
        };
        parts::of(&whole, &kept, &|_| {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        })
        .expect("a test whole")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6105. Technique: property. Oracle: invariant.
        #[test]
        fn no_second_of_a_record_stands_in_two_parts(
            landed in any_record(),
            now in any_record(),
        ) {
            // Any spans of a test, machines asked and not, any answers --
            // within a machine's asked time and beyond it -- placed into
            // its start or into the workspace's consoles: the parts add up
            // to the test whole, each holder's claims and rest to the
            // holder, no part below nought and no name in two places;
            // split, the five places add up to the difference, and no part
            // is in two of them.
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let (before, after) = (
                parts_of(&landed, &directory.path().join("landed")),
                parts_of(&now, &directory.path().join("now")),
            );
            for read in [&before, &after] {
                let whole: f64 = read.parts.iter().map(|part| part.seconds).sum();
                prop_assert!((whole - read.took).abs() < 1e-6, "{read:#?}");
                let mut names = std::collections::BTreeSet::new();
                for part in &read.parts {
                    prop_assert!(part.seconds > -1e-9 && names.insert(part.name.clone()), "{read:#?}");
                    if !part.within.is_empty() {
                        let within: f64 = part.within.iter().map(|claim| claim.seconds).sum();
                        prop_assert!((within - part.seconds).abs() < 1e-6, "{part:#?}");
                    }
                    for claim in &part.within {
                        prop_assert!(claim.seconds > -1e-9 && names.insert(claim.name.clone()), "{part:#?}");
                    }
                }
            }
            let split = split::split(&before, &after);
            prop_assert!((split.new_seconds() + split.slower_seconds() - split.spared_seconds()
                + split.unexplained - (after.took - before.took)).abs() < 1e-6);
            let mut placed = std::collections::BTreeSet::new();
            for name in split
                .new
                .iter()
                .chain(&split.gone)
                .map(|(name, _)| name)
                .chain(split.slower.iter().chain(&split.quicker).map(|both| &both.name))
            {
                prop_assert!(placed.insert(name.clone()), "{name} in two places: {split:#?}");
            }
        }
    }

    /// Any part's being named or a rest.
    fn any_named() -> impl proptest::strategy::Strategy<Value = bool> {
        proptest::bool::ANY
    }

    /// Verifies: REQ-CI-6105. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_a_record_cannot_be_read_for_is_said() {
        // A record with no timeline, one that is no timeline, one whose test
        // did not end, one of the first form, which says no version, and
        // one whose claims its reader refuses; a start that names no
        // machine, answers of the workspace's own consoles, one with no
        // time said among them, and an answer that reads as none; and a
        // record that names no workspace, whose programs' routes are as
        // they said them.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let said = |path: &Path| atomos_error::said(&parts::read(path).expect_err("unread"));
        assert!(said(directory.path()).contains("timeline.json"));
        std::fs::write(directory.path().join("timeline.json"), "[\n{").expect("written");
        assert!(said(directory.path()).contains("timeline.json"));
        std::fs::write(
            directory.path().join("timeline.json"),
            "[\n{\"args\":{\"route\":\"t\"},\"cat\":\"start\",\"dur\":5,\"name\":\"start 1\",\"ph\":\"X\",\"ts\":0}",
        )
        .expect("written");
        kept(
            directory.path(),
            &Said {
                starts: &[],
                claims: &[],
            },
        );
        assert!(said(directory.path()).ends_with("says no test whole: its test did not end"));

        let made = record(
            &directory.path().join("left"),
            "",
            &[
                ("asked-inside", "asked of gw01", 3.0),
                ("build", "1 atomos build", 1.0),
            ],
            &[(1, "Build /ws/x")],
            &Said {
                starts: &[("gw01", 1), ("", 1)],
                claims: &[
                    (Place::Start(2), "TESTD ok a:x [o:1]\t\ttook=4000"),
                    (Place::Workspace, "TESTD ok a:x [o:1]\t\ttook=1000"),
                    (Place::Workspace, "TESTD ok b:y [o:2]\t\ttook=500"),
                    (Place::Workspace, "TESTD ok c:z [o:3]\tno time said"),
                    (Place::Start(1), "TESTD no answer"),
                ],
            },
            &[],
        );
        let read = parts::read(&made).expect("read");
        assert_eq!(
            read.unread,
            [
                "start 2 names no machine: its claims are in no part",
                "answers of 1.5 s, 2 of them, were placed into no start and no program -- said on \
                 the workspace's own consoles, or in a transcript whose starts could not be placed \
                 --, which are in no part",
                "an answer of transcript 1 reads as none: it is in no part",
            ]
        );
        assert_eq!(
            read.parts,
            [
                part("asked of gw01", 3.0, true, &[]),
                part("atomos build: Build /ws/x", 1.0, true, &[]),
            ]
        );

        // The first form, which says no version: refused, never read
        // (decision 0082); a claim its reader cannot read, refused alike.
        std::fs::remove_file(made.join("version")).expect("removed");
        assert!(
            said(&made).ends_with(
                "version is not there: the record is of the first form, which said no version and \
                 placed no claim into its start, and which no reader reads (decision 0082)"
            ),
            "{}",
            said(&made)
        );
        std::fs::write(made.join("version"), version_kept()).expect("written");
        std::fs::write(made.join("claims"), "1\tboot 1\tTESTD ok a:x [o:1]\n").expect("written");
        assert!(said(&made).contains("line 1 of "), "{}", said(&made));
    }

    /// Verifies: REQ-CI-6104. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_program_is_named_without_cargo_s_hash() {
        assert_eq!(program_named("qemu-5c117d2fc64f842c"), "qemu");
        assert_eq!(
            program_named("acceptance-tests-0123456789abcdef"),
            "acceptance-tests"
        );
        // Fifteen digits, seventeen, a letter beyond f, upper case, none.
        for kept in [
            "qemu-5c117d2fc64f842",
            "qemu-5c117d2fc64f842c0",
            "qemu-5c117d2fc64f842g",
            "qemu-5C117D2FC64F842C",
            "qemu",
        ] {
            assert_eq!(program_named(kept), kept);
        }
    }

    /// Verifies: REQ-CI-6104. Technique: partition. Oracle: specification.
    #[test]
    fn the_records_are_found_wherever_a_run_keeps_them() {
        // A gate's evidence of two runs, each `<run>/qemu/<program>/<test>/`:
        // a test in both (neither taken, both said), a test in one, a failed
        // case set aside (no record), a directory with no timeline, a case's
        // record, a directory that cannot be read (said), and two packages'
        // programs of one name, each with a test of one name (two tests).
        use std::os::unix::fs::DirBuilderExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let placed = |package: &str, run: &str, program: &str, test: &str| {
            let path = root.join(run).join("qemu").join(program).join(test);
            std::fs::create_dir_all(&path).expect("made");
            std::fs::write(
                path.join("timeline.json"),
                format!(
                    "[\n{{\"args\":{{\"package\":\"{package}\"}},\"name\":\"record\",\"ph\":\"M\",\"pid\":1}}"
                ),
            )
            .expect("written");
            path
        };
        let place = |run: &str, program: &str, test: &str| placed("atomos-cli", run, program, test);
        let earlier = place("1", "qemu-5c117d2fc64f842c", "t");
        let later = place("2", "qemu-0123456789abcdef", "t");
        let alone = place("1", "qemu-5c117d2fc64f842c", "u");
        place("2", "qemu-0123456789abcdef", "t.failed");
        place("2", "qemu-0123456789abcdef", "variant[v2]");
        let cli = place("1", "qemu-5c117d2fc64f842c", "w");
        let kit = placed("atomos-testkit", "1", "qemu-00000000000000aa", "w");
        // A name no package has: kept as of no package, never outside the store.
        let outside = placed("../../out", "1", "qemu-00000000000000bb", "x");
        std::fs::create_dir_all(root.join("2/qemu/qemu-0123456789abcdef/empty")).expect("made");
        // Made as no one may read it, and empty, so that it is taken away
        // as it is.
        let closed = root.join("3");
        std::fs::DirBuilder::new()
            .mode(0o000)
            .create(&closed)
            .expect("made, closed");
        let mut notes = Vec::new();
        let records = found(root, &mut notes);
        std::fs::remove_dir(&closed).expect("taken away");
        assert_eq!(
            records.expect("found"),
            [
                ("", "x", outside),
                ("atomos-cli", "u", alone),
                (
                    "atomos-cli",
                    "variant[v2]",
                    root.join("2/qemu/qemu-0123456789abcdef/variant[v2]")
                ),
                ("atomos-cli", "w", cli),
                ("atomos-testkit", "w", kit),
            ]
            .map(|(package, test, path)| Found {
                package: package.to_owned(),
                program: "qemu".to_owned(),
                test: test.to_owned(),
                path,
            })
        );
        assert_eq!(notes.len(), 2, "{notes:?}");
        let twice = notes
            .iter()
            .find(|note| note.ends_with(": neither is taken"))
            .expect("the test kept twice said");
        for path in [&earlier, &later] {
            assert!(twice.contains(&path.display().to_string()), "{twice}");
        }
        assert!(
            notes.contains(&format!(
                "{}: Permission denied (os error 13): no record in it is taken",
                closed.display()
            )),
            "{notes:?}"
        );
        let unread = found(&root.join("none"), &mut notes).expect_err("no root");
        assert!(matches!(unread, Error::File { .. }), "{unread:?}");
    }

    /// Verifies: REQ-CI-6104. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_landed_run_s_records_are_kept_by_commit_and_replace_the_one_before() {
        // Transitions: an empty store kept into, kept into again (the earlier
        // replaced and named, what an earlier keep left under way taken away);
        // a keep that ended after its run took its place and before the one it
        // replaced went (the new one read), and the next keep. A link in a
        // record passed over and said. The store's landed run read back.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let run = directory.path().join("run");
        let test = run.join("1798364462-657752/qemu/qemu-5c117d2fc64f842c/t");
        std::fs::create_dir_all(test.join("consoles")).expect("made");
        std::fs::write(test.join("timeline.json"), "[\n").expect("written");
        std::fs::write(test.join("consoles/1-serial.log.gz"), "packed").expect("written");
        std::os::unix::fs::symlink("timeline.json", test.join("linked")).expect("linked");
        let store = directory.path().join("landed");
        let refused = landed(&store).expect_err("no store yet");
        assert!(matches!(refused, Error::File { .. }), "{refused:?}");

        let kept = keep(&run, &store, "9cf6fc5").expect("kept");
        assert_eq!((kept.tests, kept.replaced.as_slice()), (1, &[][..]));
        assert_eq!(
            kept.notes,
            [format!(
                "{}: neither a file nor a directory, not kept",
                test.join("linked").display()
            )]
        );
        let (commit, records) = landed(&store).expect("one landed run");
        assert_eq!(commit, "9cf6fc5");
        assert_eq!(
            std::fs::read(records.join("qemu/t/consoles/1-serial.log.gz")).expect("copied"),
            b"packed"
        );
        assert!(!records.join("qemu/t/linked").exists());
        assert_eq!(
            std::fs::read_to_string(records.join(super::REPLACED)).expect("said"),
            ""
        );

        std::fs::create_dir_all(store.join(".fa6f2e527db/qemu")).expect("left under way");
        let kept = keep(&run, &store, "230b5c1ed47").expect("kept");
        assert_eq!(kept.replaced, ["9cf6fc5"]);
        let (commit, records) = landed(&store).expect("one landed run");
        assert_eq!(commit, "230b5c1ed47");
        assert_eq!(
            std::fs::read_to_string(records.join(super::REPLACED)).expect("said"),
            "9cf6fc5\n"
        );
        let mut held: Vec<String> = std::fs::read_dir(&store)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        held.sort();
        assert_eq!(
            held,
            ["230b5c1ed47"],
            "the earlier and what was under way gone"
        );

        // A keep ended between its run's taking its place and the earlier's
        // going: the new run is the landed one.
        std::fs::create_dir_all(store.join("80f8ca0/qemu")).expect("made");
        std::fs::write(store.join("80f8ca0").join(super::REPLACED), "230b5c1ed47\n")
            .expect("written");
        assert_eq!(landed(&store).expect("the newer").0, "80f8ca0");
        let kept = keep(&run, &store, "72f7c2a").expect("kept");
        assert_eq!(kept.replaced, ["230b5c1ed47", "80f8ca0"]);
        assert_eq!(landed(&store).expect("one").0, "72f7c2a");
    }

    /// Verifies: REQ-CI-6104. Technique: partition. Oracle: specification.
    #[test]
    fn a_keep_the_store_cannot_take_is_refused_and_said() {
        // Partition of what is refused: the same commit again, no commit's hash
        // (upper case, six digits, a path, none), a run with no records, a
        // store inside the run, what an earlier keep left under way that
        // cannot be taken away, and a store of two runs neither of which
        // replaced the other.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let run = directory.path().join("run");
        let test = run.join("qemu-5c117d2fc64f842c/t");
        std::fs::create_dir_all(&test).expect("made");
        std::fs::write(test.join("timeline.json"), "[\n").expect("written");
        let store = directory.path().join("landed");
        keep(&run, &store, "72f7c2a").expect("kept");
        let closed = store.join(".80f8ca0/qemu");
        std::fs::create_dir_all(closed.join("t")).expect("left under way");
        let shut = atomos_testkit::read_only::ReadOnly::of([closed.clone()]).expect("shut");
        let refused = keep(&run, &store, "80f8ca0");
        drop(shut);
        assert!(
            matches!(&refused, Err(Error::File { path, .. }) if *path == store.join(".80f8ca0")),
            "{refused:?}"
        );
        assert_eq!(landed(&store).expect("as it was").0, "72f7c2a");
        let refused = keep(&run, &store, "72f7c2a").expect_err("kept already");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} keeps the landed run of 72f7c2a already",
                store.display()
            )
        );
        for commit in ["9CF6FC58702", "9cf6fc", "../9cf6fc58702", ""] {
            let refused = keep(&run, &store, commit);
            assert!(
                matches!(refused, Err(Error::Commit { .. })),
                "{commit}: {refused:?}"
            );
        }
        let empty = directory.path().join("empty");
        std::fs::create_dir_all(&empty).expect("made");
        let refused = keep(&empty, &store, "fa6f2e527db").expect_err("nothing to keep");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} holds no QEMU test's record: no landed run is kept of it",
                empty.display()
            )
        );
        // A store inside the run, of a directory not there yet and of one
        // reached by a link: refused before anything is made.
        let linked = directory.path().join("linked");
        std::os::unix::fs::symlink(&run, &linked).expect("linked");
        for inside in [run.join("store/landed"), linked.join("store")] {
            let refused = keep(&run, &inside, "fa6f2e527db").expect_err("inside the run");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "{} lies inside {}, whose records it would find again: a store is kept beside \
                     a run",
                    inside.display(),
                    run.display()
                )
            );
            assert_eq!(
                std::fs::read_dir(&run).expect("listed").count(),
                1,
                "nothing made in the run"
            );
        }
        std::fs::create_dir_all(store.join("fa6f2e527db")).expect("a second");
        assert_eq!(
            atomos_error::said(&landed(&store).expect_err("two")),
            format!(
                "{} holds 2 landed runs' records, where it keeps one: `cargo xtask records keep` \
                 keeps it",
                store.display()
            )
        );
    }

    /// Verifies: REQ-CI-6105. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_one_run_kept_no_record_of_is_said_and_not_split() {
        // Partition of the two sides: both, the landed alone, this run alone,
        // neither, and a record that cannot be read on each side.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let before = landed_record(&directory.path().join("landed/qemu-5c117d2fc64f842c/t"));
        let after = now_record(&directory.path().join("now/qemu-0123456789abcdef/t"));
        assert_eq!(
            line_of("t", None, Some(&after), false),
            "t: the landed run kept no record of it"
        );
        assert_eq!(
            line_of("t", Some(&before), None, false),
            "t: this run kept no record of it"
        );
        assert_eq!(
            line_of("t", None, None, false),
            "t: neither run kept a record of it"
        );
        let broken = directory.path().join("broken");
        std::fs::create_dir_all(&broken).expect("made");
        assert!(
            line_of("t", Some(&broken), Some(&after), false)
                .starts_with("t: its landed record cannot be read: ")
        );
        assert!(
            line_of("t", Some(&before), Some(&broken), false)
                .starts_with("t: its record cannot be read: ")
        );
        assert!(line_of("t", Some(&before), Some(&after), false).starts_with("t: 110.0 s landed"));

        let said = compared(
            &directory.path().join("landed"),
            &directory.path().join("now"),
            &[],
        )
        .expect("compared");
        assert!(said.starts_with("t: 110.0 s landed, 164.1 s now"), "{said}");
        assert!(said.contains("\n  new:\n"), "in full: {said}");
        let said = compared(
            &directory.path().join("landed"),
            &directory.path().join("now"),
            &["t".to_owned(), "u".to_owned()],
        )
        .expect("compared");
        assert!(
            said.ends_with("u: neither run kept a record of it\n"),
            "{said}"
        );
        // What finding the records said comes first: here two records of
        // the test in this run, neither taken.
        now_record(&directory.path().join("again/qemu-0123456789abcdef/t"));
        now_record(
            &directory
                .path()
                .join("again/second/qemu-0123456789abcdef/t"),
        );
        let said = compared(
            &directory.path().join("landed"),
            &directory.path().join("again"),
            &[],
        )
        .expect("compared");
        assert!(
            said.ends_with(": neither is taken\n") && said.lines().count() == 1,
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6106. Technique: partition. Oracle: specification.
    #[test]
    fn the_judge_is_told_a_test_s_split_against_the_landed_run_s_record() {
        // Partition: a test both runs kept a record of, one the landed run
        // did not, one this run did not, one of another package; a store
        // that holds no landed run.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        landed_record(&directory.path().join("run/qemu-5c117d2fc64f842c/t"));
        let store = directory.path().join("store");
        let refused = super::Landed::kept_in(&store).expect_err("no landed run yet");
        assert!(matches!(refused, Error::File { .. }), "{refused:?}");
        keep(&directory.path().join("run"), &store, "9cf6fc58702").expect("kept");
        let landed = super::Landed::kept_in(&store).expect("the landed run");
        assert_eq!(landed.commit, "9cf6fc58702");
        let records = directory.path().join("now/qemu-0123456789abcdef");
        now_record(&records.join("t"));
        now_record(&records.join("u"));
        assert_eq!(
            landed.against(&records, "t"),
            "against the landed run of 9cf6fc58702: 110.0 s landed, 164.1 s now, +54.1 s: new \
             +50.0 s, slower +6.0 s, quicker or gone -6.0 s, unexplained +4.1 s"
        );
        // The same program and test of another package: no landed record
        // of it, never the other package's.
        let other = directory.path().join("other/qemu-0123456789abcdef");
        let timeline = now_record(&other.join("t")).join("timeline.json");
        let text = std::fs::read_to_string(&timeline).expect("read");
        std::fs::write(
            &timeline,
            text.replace(
                "\"package\":\"atomos-cli\"",
                "\"package\":\"atomos-testkit\"",
            ),
        )
        .expect("written");
        assert_eq!(
            landed.against(&other, "t"),
            "against the landed run of 9cf6fc58702: the landed run kept no record of it"
        );
        assert_eq!(
            landed.against(&records, "u"),
            "against the landed run of 9cf6fc58702: the landed run kept no record of it"
        );
        assert_eq!(
            landed.against(&records, "v"),
            "against the landed run of 9cf6fc58702: neither run kept a record of it"
        );
        assert_eq!(
            landed.against(&directory.path().join("now/qemu-5c117d2fc64f842c"), "t"),
            "against the landed run of 9cf6fc58702: this run kept no record of it"
        );
    }

    /// Verifies: REQ-CI-6104, REQ-CI-6105. Technique: partition. Oracle: specification.
    #[test]
    fn the_task_keeps_compares_and_refuses_what_it_cannot_do() {
        // Partition of the command lines, read by the tree: keep (what
        // finding and copying said noted), show with and without a test
        // named, a failure of each said, and no verb, a missing operand or
        // commit, or a verb the noun does not have a misused command line.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let kept = landed_record(&directory.path().join("run/qemu-5c117d2fc64f842c/t"));
        // A link in the record, said as the keep passes it over.
        std::os::unix::fs::symlink("timeline.json", kept.join("linked")).expect("linked");
        now_record(&directory.path().join("now/qemu-0123456789abcdef/t"));
        let path = |name: &str| directory.path().join(name).display().to_string();
        let (output, _kept) = atomos_output::Output::kept(false);
        let run = |words: &[&str]| {
            let mut line = vec![std::ffi::OsString::from("cargo xtask"), "records".into()];
            line.extend(words.iter().map(std::ffi::OsString::from));
            crate::task::dispatch(line, &output)
        };
        let (store, now, runs) = (path("store"), path("now"), path("run"));
        assert_eq!(
            run(&["keep", "--commit", "9cf6fc58702", &runs, &store]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            run(&["keep", "--commit", "230b5c1ed47", &runs, &store]),
            std::process::ExitCode::SUCCESS,
            "kept again, replacing the one before"
        );
        let landed_run = format!("{store}/230b5c1ed47");
        assert_eq!(
            run(&["show", &landed_run, &now]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            run(&["show", "--only", "t", &landed_run, &now]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            run(&["keep", "--commit", "no commit", &runs, &store]),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            run(&["show", &path("none"), &now]),
            std::process::ExitCode::FAILURE
        );
        for misused in [
            &[][..],
            &["keep", "a", "b"][..],
            &["keep", "--commit", "9cf6fc58702", "a"][..],
            &["show", "a"][..],
            &["compare", "a", "b"][..],
        ] {
            assert_eq!(
                run(misused),
                std::process::ExitCode::from(crate::task::USAGE),
                "{misused:?}"
            );
        }
    }
}
