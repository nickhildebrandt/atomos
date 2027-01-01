// SPDX-License-Identifier: Apache-2.0

//! The datasets of a pool whose mounts are held: each one the pool lost
//! ([`Given::Lost`]), and each not made below one ([`Given::Below`]). The act
//! that finds one so leaves a fact of it in [`DIRECTORY`], a file for each
//! dataset named by [`file_name`], and the act that finds the dataset there
//! again takes it away ([`laid`]). Two readers read the facts, neither of
//! them root:
//!
//! - systemd, as each dataset's mount asserts that its fact is not there
//!   (`AssertPathExists=!`, atomos-modules' mounts). A mount whose
//!   assertion fails is not started, and that fails its start job alone,
//!   never the unit (systemd.unit(5), "Note that hitting a configured
//!   assertion does not cause the unit to enter the failed state"): nothing
//!   that requires it starts, and the check of a boot's assessment, which
//!   counts the failed units (`systemd-boot-check-no-failures`), passes it
//!   over, while a mount that fails for any other reason fails it still;
//! - the pool's unit that says what it lost ([`said`]), a user of the
//!   moment, which says each lost dataset as the journal's catalogue's
//!   `dataset-missing`, the pool and the dataset named in its text: what an
//!   act of root's cannot, whose unit reaches no socket (§12b).
//!
//! A fact is one line, `lost` or `below <dataset>` -- the dataset the pool
//! lost that the held one would have been made in --, read by
//! [`Held::read`], which bounds and checks it. Each is everybody's to read
//! (`0644`, set past the act's `UMask=`): a pool's datasets' names are no
//! secret, and the readers run as other users. The directory is under
//! `/run`, gone at the next start, where the acts lay their facts anew.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    DATASET_HOLD_NOT_LAID, DATASET_HOLDS_NOT_READ, DATASET_NONE_LOST,
};
use atomos_syscall_process::bounded;

use super::{Given, LONGEST_NAME, of_the_pool};
use crate::acts::Told;

/// Where the facts are.
pub const DIRECTORY: &str = "/run/atomos-pools/held";

/// [`DIRECTORY`] as systemd's `RuntimeDirectory=` of each act's unit names
/// it, below `/run`; kept past each act (`RuntimeDirectoryPreserve=yes`),
/// as the acts of a pool share it.
pub const RUNTIME: &str = "atomos-pools/held";

/// How long a fact may be, in bytes: `below `, the longest name of a
/// dataset, and the line's end.
pub const LONGEST_FACT: usize = "below ".len() + LONGEST_NAME + 1;

/// What a file of a fact is everybody's to read with.
const READABLE: u32 = 0o644;

/// Why a dataset's mount is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// The pool lost it.
    Lost,
    /// It was not made, below the dataset named, which the pool lost.
    Below(String),
}

/// The name of the file of the fact of `dataset`: its name with each `/`
/// written as `+`, which no part of a dataset's name holds.
#[must_use]
pub fn file_name(dataset: &str) -> String {
    dataset.replace('/', "+")
}

/// Where the fact of `dataset` is: in [`DIRECTORY`], by [`file_name`] --
/// the path its mount's assertion names.
#[must_use]
pub fn path(dataset: &str) -> String {
    format!("{DIRECTORY}/{}", file_name(dataset))
}

atomos_error::error! {
    /// Why a file in [`DIRECTORY`] was not read as a fact of a pool's.
    #[error(
        "{file}, in the facts of the datasets held ({DIRECTORY}), is no fact of the pool {pool}'s: \
         {why}"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unreadable {
        /// The pool.
        pub pool: String,
        /// The file's name.
        pub file: String,
        /// What is wrong with it.
        pub why: String,
    }
}

impl Held {
    /// Why the mount of a dataset `given` so is held; none where it is
    /// not.
    #[must_use]
    pub fn of(given: &Given) -> Option<Self> {
        match given {
            Given::Lost => Some(Self::Lost),
            Given::Below(lost) => Some(Self::Below(lost.clone())),
            Given::There | Given::Made | Given::Absent => None,
        }
    }

    /// The fact as its file holds it.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Lost => "lost\n".to_owned(),
            Self::Below(lost) => format!("below {lost}\n"),
        }
    }

    /// The dataset of the pool `pool` that the file `file` holds the fact
    /// `text` of, and the fact: the file named by [`file_name`] after a
    /// dataset of the pool below its root, and the fact one line, `lost`
    /// or `below <dataset>`, that dataset of the pool above it.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] for anything else, saying what.
    pub fn read(pool: &str, file: &str, text: &str) -> Result<(String, Self), Unreadable> {
        let unreadable = |why: String| Unreadable {
            pool: pool.to_owned(),
            file: file.to_owned(),
            why,
        };
        let dataset = file.replace('+', "/");
        if file.contains('/')
            || dataset.contains("//")
            || !of_the_pool(pool, &dataset)
            || dataset == pool
        {
            return Err(unreadable(
                "its name is no dataset of the pool below its root".to_owned(),
            ));
        }
        let line = text
            .strip_suffix('\n')
            .filter(|line| !line.contains('\n'))
            .ok_or_else(|| unreadable(format!("{text:?} is not one line")))?;
        let held = match line.split_once(' ') {
            None if line == "lost" => Self::Lost,
            Some(("below", lost))
                if of_the_pool(pool, lost)
                    && dataset
                        .strip_prefix(lost)
                        .is_some_and(|rest| rest.starts_with('/')) =>
            {
                Self::Below(lost.to_owned())
            }
            _ => {
                return Err(unreadable(format!(
                    "{line:?} is neither lost nor below a dataset of the pool above it"
                )));
            }
        };
        Ok((dataset, held))
    }
}

/// Each of `named`, `given` so, laid in `directory`: the fact of each held
/// written, everybody's to read, and taken away for each there or made
/// now -- for each other, nothing changed. What could not be laid is said
/// in `told`, and the act failed: a mount whose loss has no fact would be
/// started, and fail.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: each fact just written in /run, given everybody's read"
)]
pub fn laid(directory: &Path, (named, given): (&[String], &[Given]), told: &mut Told) {
    for (dataset, given) in named.iter().zip(given) {
        let file = directory.join(file_name(dataset));
        let (done, result) = match (Held::of(given), given) {
            (Some(held), _) => (
                "written",
                std::fs::write(&file, held.written()).and_then(|()| {
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(READABLE))
                }),
            ),
            (None, Given::There | Given::Made) => (
                "taken away",
                std::fs::remove_file(&file).or_else(|why| match why.kind() {
                    std::io::ErrorKind::NotFound => Ok(()),
                    _ => Err(why),
                }),
            ),
            (None, _) => continue,
        };
        if let Err(why) = result {
            told.fail(
                &DATASET_HOLD_NOT_LAID,
                format!(
                    "the fact that {dataset} is held, {}, was not {done}: its mount is not held \
                 ({})",
                    file.display(),
                    atomos_error::said(&why)
                ),
            );
        }
    }
}

atomos_error::error! {
    /// Why the facts of a pool's datasets held were not read.
    #[derive(Debug)]
    pub enum Unread {
        /// The directory: the pool's import has systemd make it, so that one
        /// not there is an import that never ran, never a pool that lost
        /// nothing.
        #[error("the facts of the datasets held, {}, were not read", directory.display())]
        Directory {
            /// The directory.
            directory: PathBuf,
            /// The kernel's reason.
            #[source]
            source: std::io::Error,
        },
        /// An entry of it, or a file.
        #[error("the fact {} was not read", path.display())]
        File {
            /// The file, or the directory where the entry was not listed.
            path: PathBuf,
            /// The kernel's reason.
            #[source]
            source: std::io::Error,
        },
        /// A file that is no fact of the pool's.
        #[error(transparent)]
        Fact(#[from] Unreadable),
    }
}

/// The datasets of the pool `pool` held in `directory`, by their names,
/// each with why. Every file is read through the one bounded read, refused
/// past [`LONGEST_FACT`] bytes, and the files of other pools' datasets are
/// passed over.
///
/// # Errors
///
/// What could not be read, each [`Unread`], in the order of what they say.
pub fn held(directory: &Path, pool: &str) -> Result<Vec<(String, Held)>, Vec<Unread>> {
    let entries = std::fs::read_dir(directory).map_err(|source| {
        vec![Unread::Directory {
            directory: directory.to_owned(),
            source,
        }]
    })?;
    listed(
        directory,
        pool,
        entries.map(|entry| entry.map(|entry| (entry.file_name(), entry.path()))),
    )
}

/// The datasets of the pool `pool` held by `entries`, the files listed in
/// `directory`, each by its name and path, as [`held`] says them.
///
/// # Errors
///
/// What could not be read, each [`Unread`], in the order of what they say:
/// an entry not listed is [`Unread::File`] of `directory`.
fn listed(
    directory: &Path,
    pool: &str,
    entries: impl IntoIterator<Item = Result<(std::ffi::OsString, PathBuf), std::io::Error>>,
) -> Result<Vec<(String, Held)>, Vec<Unread>> {
    let (mut facts, mut wrong) = (Vec::new(), Vec::new());
    for entry in entries {
        match entry
            .map_err(|source| Unread::File {
                path: directory.to_owned(),
                source,
            })
            .and_then(|(file, path)| {
                let file = file.to_string_lossy().into_owned();
                let ours = file.split_once('+').is_some_and(|(owner, _)| owner == pool);
                if !ours && file != pool {
                    return Ok(None);
                }
                fact(pool, &path, &file).map(Some)
            }) {
            Ok(Some(fact)) => facts.push(fact),
            Ok(None) => {}
            Err(why) => wrong.push(why),
        }
    }
    if wrong.is_empty() {
        facts.sort_by(|one, other| one.0.cmp(&other.0));
        Ok(facts)
    } else {
        wrong.sort_by_cached_key(|why| atomos_error::said(why));
        Err(wrong)
    }
}

/// The fact in the file `file` at `path`, of the pool `pool`.
///
/// # Errors
///
/// [`Unread::File`] where it was not read, and [`Unread::Fact`] where it is
/// longer than a fact or [`Held::read`] refuses it. Read through the one
/// bounded read (`atomos_syscall_process::bounded`).
fn fact(pool: &str, path: &Path, file: &str) -> Result<(String, Held), Unread> {
    let most = u64::try_from(LONGEST_FACT).unwrap_or(u64::MAX);
    let text = bounded::read_file_text(path, most).map_err(|error| match error {
        bounded::Unreadable::Read(bounded::Error::Longer { .. }) => Unread::Fact(Unreadable {
            pool: pool.to_owned(),
            file: file.to_owned(),
            why: format!("it is longer than the {LONGEST_FACT} bytes a fact is at most"),
        }),
        error => Unread::File {
            path: path.to_owned(),
            source: error.into(),
        },
    })?;
    Ok(Held::read(pool, file, &text)?)
}

/// The act `lost <pool>`: each dataset of the pool `pool` its acts found
/// lost, as the facts in `directory` say, said in `told` as the journal's
/// catalogue's `dataset-missing` ([`Told::missing`]), the pool and the
/// dataset in its fields; a dataset held below one lost is said by the act
/// that held it, and here passed over. Where the facts could not be read,
/// each cause said, and the act failed.
pub fn said(directory: &Path, pool: &str, told: &mut Told) {
    match held(directory, pool) {
        Ok(facts) => {
            let lost: Vec<&str> = facts
                .iter()
                .filter(|(_, held)| *held == Held::Lost)
                .map(|(dataset, _)| dataset.as_str())
                .collect();
            if lost.is_empty() {
                told.say(
                    Priority::Info,
                    &DATASET_NONE_LOST,
                    format!("the pool {pool} lost none of the datasets it was given"),
                );
            }
            for dataset in lost {
                told.missing(pool, dataset);
            }
        }
        Err(wrong) => {
            for why in wrong {
                told.fail(&DATASET_HOLDS_NOT_READ, atomos_error::said(&why));
            }
        }
    }
}

#[cfg(test)]
mod tests;
