// SPDX-License-Identifier: Apache-2.0

//! The machine's runtime vault, where the keyring keeps what the machine makes
//! itself (Q-128, decision 0033): a file on the first pool, in a subvolume of
//! its own -- or, where that pool is not there, in memory for this boot
//! alone, which the keyring says.
//!
//! What it holds changes only by [`Kept::keep`], and only once the change is
//! written: the next state is a copy, written whole, and made the one held
//! after that. A write that fails leaves the held state and the file as
//! they were -- an entry it replaced among them.
//!
//! Beside it, for each entry it holds, an empty file in a directory of
//! marks: what a unit's condition asks before it makes something the vault
//! keeps -- so that the machine's SSH host key is made once, and never again
//! while the vault holds it. The marks follow what is written, never lead
//! it; they are there for Debian's `sshd-keygen.service` alone, and go
//! with it.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use atomos_journal::Priority;
use atomos_secret::SecretBox;
use atomos_syscall::fs::OFlags;
use atomos_vault::{Runtime, RuntimeKey, Vault};

/// The runtime vault's file, in its directory on the pool.
pub const FILE: &str = "vault";

/// Where an empty file says the runtime vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps.
pub const MARKS: &str = "/run/atomos-keyring/kept";

/// Where the runtime vault lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In this file, which a first boot makes.
    File(PathBuf),
    /// In memory, for this boot alone.
    Memory,
}

/// Why the runtime vault was not opened, or did not keep what it was given
/// -- or, for [`Failure::Unflushed`] and [`Failure::Unmarked`] after a keep,
/// kept it with something left undone ([`Failure::is_kept`]).
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// Its file could not be read or written.
    #[error("the runtime vault at {}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It did not open, or could not be made.
    #[error("the runtime vault at {}", path.display())]
    Vault {
        /// The file.
        path: PathBuf,
        /// What the vault said.
        #[source]
        source: atomos_vault::Error,
    },
    /// Its file is written -- holding what a keep was given, or made where
    /// it opens -- and the directory it is in could not be flushed to the
    /// disk: a crash before the system flushes it may undo the change. Where
    /// it opens, said beside the vault made rather than failing the open.
    #[error(
        "the runtime vault at {} is written, and its directory could not be flushed to the \
         disk: a crash before the system flushes it may undo that",
        path.display()
    )]
    Unflushed {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It holds the entry, and the entry's mark could not be made: a unit's
    /// condition is told it is not held until the keyring starts again.
    /// When it opens, it is not opened then.
    #[error("{name} is kept, and its mark at {} could not be made", path.display())]
    Unmarked {
        /// The entry.
        name: String,
        /// The mark.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// A name is in both halves, which one of them must give up.
    #[error(
        "{names} {verb} both in the vault this image was built with and in this machine's \
         runtime vault, and a name is in one half or the other (Q-128): take it out of the \
         vault the configuration is built with",
        names = names.join(", "),
        verb = if names.len() == 1 { "is" } else { "are" },
    )]
    BothHalves {
        /// The names.
        names: Vec<String>,
    },
}

impl Failure {
    /// Whether what [`Kept::keep`] was given is kept all the same: written
    /// and held, and only the directory's flush or a mark left undone.
    #[must_use]
    pub fn is_kept(&self) -> bool {
        matches!(self, Self::Unflushed { .. } | Self::Unmarked { .. })
    }
}

/// The runtime vault, open, and where it is written.
pub struct Kept {
    runtime: Runtime,
    place: Place,
    /// Where an empty file says each entry is held, if anywhere.
    marks: Option<PathBuf>,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Kept")
            .field("place", &self.place)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

impl Kept {
    /// Opens the runtime vault at `place` with `key` -- or makes it there
    /// where its file is not, as on a machine's first start -- and refuses
    /// it where a name in it is one `vault` holds. Marks each entry it holds
    /// in `marks`. What there is to say, for the journal with its priority:
    /// a runtime vault made, as a warning (below).
    ///
    /// Once its file is made, nothing fails the open: a directory that is not
    /// flushed is said beside it, and an empty vault has nothing to mark.
    ///
    /// A runtime vault made is said every time, as the keyring reads no fact
    /// today that tells a machine's first start from a later one whose file
    /// is gone: then what it kept is lost, and said so, never made good in
    /// silence (the owner, 2026-12-23 04:23: detect and warn).
    ///
    /// # Errors
    ///
    /// [`Failure`]: a file that cannot be read or written, a runtime vault
    /// another vault made or that was changed, a name in both halves.
    pub fn open(
        place: Place,
        key: RuntimeKey,
        vault: &Vault,
        marks: Option<PathBuf>,
    ) -> Result<(Self, Vec<(Priority, String)>), Failure> {
        let mut said = Vec::new();
        let runtime = match &place {
            Place::Memory => Runtime::create(key).map_err(|source| Failure::Vault {
                path: PathBuf::from("memory"),
                source,
            })?,
            Place::File(path) => match std::fs::read_to_string(path) {
                Ok(written) => Runtime::open(&written, key).map_err(|source| Failure::Vault {
                    path: path.clone(),
                    source,
                })?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let runtime = Runtime::create(key).map_err(|source| Failure::Vault {
                        path: path.clone(),
                        source,
                    })?;
                    replaced(path, &runtime)?;
                    // Made: said before anything else can fail, so that no
                    // later failure hides it.
                    said.push((Priority::Warning, made(path)));
                    flushed_or_said(path, &mut said);
                    runtime
                }
                Err(source) => {
                    return Err(Failure::File {
                        path: path.clone(),
                        source,
                    });
                }
            },
        };
        let both: Vec<String> = runtime
            .names()
            .filter(|name| vault.holds(name))
            .map(str::to_owned)
            .collect();
        if !both.is_empty() {
            return Err(Failure::BothHalves { names: both });
        }
        let kept = Self {
            runtime,
            place,
            marks,
        };
        for name in kept.runtime.names() {
            kept.mark(name)?;
        }
        Ok((kept, said))
    }

    /// Where it lives.
    #[must_use]
    pub fn place(&self) -> &Place {
        &self.place
    }

    /// How many entries it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.runtime.names().count()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.runtime.holds(name)
    }

    /// One entry.
    ///
    /// # Errors
    ///
    /// As [`Runtime::get`].
    pub fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, atomos_vault::Error> {
        self.runtime.get(name)
    }

    /// Keeps each of `entries`, a secret by its name -- a name it holds
    /// already as well, whose entry the secret replaces --, written to the
    /// pool before this answers: all of them in one next state, a copy,
    /// written whole and held only once it is.
    ///
    /// # Errors
    ///
    /// What putting one in or writing the file said: the held state and the
    /// file are then as they were, every entry it was to replace among them.
    /// [`Failure::Unflushed`] and [`Failure::Unmarked`] alone come after the
    /// file is replaced ([`Failure::is_kept`]): they are kept, written and
    /// held then, and only the directory's flush or a mark is left undone.
    pub fn keep<N: AsRef<str>>(
        &mut self,
        entries: &[(N, &SecretBox<Vec<u8>>)],
    ) -> Result<(), Failure> {
        let next = self
            .runtime
            .with_entries(entries.iter().map(|(name, secret)| (name, *secret)))
            .map_err(|source| Failure::Vault {
                path: match &self.place {
                    Place::File(path) => path.clone(),
                    Place::Memory => PathBuf::from("memory"),
                },
                source,
            })?;
        if let Place::File(path) = &self.place {
            replaced(path, &next)?;
        }
        // The file holds the next state: so does the keyring now, and the
        // state before goes, its keys wiped as they go.
        self.runtime = next;
        let flushed = match &self.place {
            Place::File(path) => flushed(path),
            Place::Memory => Ok(()),
        };
        let marked = entries
            .iter()
            .try_for_each(|(name, _)| self.mark(name.as_ref()));
        flushed.and(marked)
    }

    /// Marks `name` as held.
    fn mark(&self, name: &str) -> Result<(), Failure> {
        let Some(marks) = &self.marks else {
            return Ok(());
        };
        let path = marks.join(name);
        std::fs::create_dir_all(marks)
            .and_then(|()| std::fs::write(&path, b""))
            .map_err(|source| Failure::Unmarked {
                name: name.to_owned(),
                path,
                source,
            })
    }
}

/// What is said where the runtime vault at `path` was made: as planned on
/// a machine's first start (decision 0033), and, on one that has run
/// before, the loss of what it kept.
fn made(path: &Path) -> String {
    format!(
        "the runtime vault at {} was not there, and a new one is made, empty: on this \
         machine's first start that is as planned (decision 0033); a machine that has run \
         before has lost what it kept there -- its SSH host key, its router pair's certificates \
         -- and gets it back only by restoring that file from its backup",
        path.display()
    )
}

/// Where the runtime vault's next state is written, beside its file at
/// `path`, before it replaces that file.
#[must_use]
pub fn fresh(path: &Path) -> PathBuf {
    path.with_extension("new")
}

/// Writes `runtime` to `path` so that the file is whole or the old one: to a
/// file beside it ([`fresh`]), onto the disk, then over it. Root's alone.
/// Once this succeeds the file holds `runtime`; [`flushed`] puts the
/// directory onto the disk after.
fn replaced(path: &Path, runtime: &Runtime) -> Result<(), Failure> {
    let written = runtime.written().map_err(|source| Failure::Vault {
        path: path.to_owned(),
        source,
    })?;
    let fresh = fresh(path);
    let failed = |source| Failure::File {
        path: path.to_owned(),
        source,
    };
    // A link at its name is refused, never followed: nothing of root's is
    // written through it to where it points.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
        .open(&fresh)
        .map_err(failed)?;
    file.write_all(written.as_bytes()).map_err(failed)?;
    file.sync_all().map_err(failed)?;
    std::fs::rename(&fresh, path).map_err(failed)
}

/// [`flushed`] where the runtime vault at `path` was just made, empty: one
/// that is not is said, as a warning, in `said` -- a crash may undo the
/// file, and the next start makes it, and says so, again -- rather than
/// failing the start that has said it made it.
fn flushed_or_said(path: &Path, said: &mut Vec<(Priority, String)>) {
    if let Err(unflushed) = flushed(path) {
        said.push((Priority::Warning, atomos_error::said(&unflushed)));
    }
}

/// The directory of the runtime vault's file at `path` flushed to the disk,
/// so that the file [`replaced`] there stays after a crash.
fn flushed(path: &Path) -> Result<(), Failure> {
    let directory = path.parent().unwrap_or(Path::new("."));
    std::fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| Failure::Unflushed {
            path: path.to_owned(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Failure, flushed, flushed_or_said};

    #[test]
    fn a_directory_that_cannot_be_flushed_is_said_and_leaves_the_entry_kept() {
        // Partition of the failures after a keep's file is replaced, by
        // whether it is kept (decision 0033: written whole, the directory
        // onto the disk too): a directory not there is not flushed, said
        // naming the file, and what was given is kept; a file not written
        // keeps nothing.
        let path = Path::new("/nonexistent/atomos-keyring/vault");
        let failure = flushed(path).expect_err("no directory");
        assert!(
            matches!(&failure, Failure::Unflushed { path: said, .. } if said == path),
            "{failure:?}"
        );
        assert_eq!(
            failure.to_string(),
            "the runtime vault at /nonexistent/atomos-keyring/vault is written, and its \
             directory could not be flushed to the disk: a crash before the system flushes it \
             may undo that"
        );
        let unwritten = Failure::File {
            path: path.to_owned(),
            source: std::io::ErrorKind::StorageFull.into(),
        };
        assert_eq!([failure.is_kept(), unwritten.is_kept()], [true, false]);
    }

    #[test]
    fn a_vault_made_whose_directory_is_not_flushed_is_said_and_opens() {
        // State transition of an open that made the file (decision 0033;
        // the owner, 2026-12-23 04:23: detect and warn): the flush failing
        // after it is a warning beside what was said, never a failed start
        // that would leave the made vault unsaid.
        let path = Path::new("/nonexistent/atomos-keyring/vault");
        let mut said = vec![(atomos_journal::Priority::Warning, "made".to_owned())];
        flushed_or_said(path, &mut said);
        assert_eq!(
            said,
            [
                (atomos_journal::Priority::Warning, "made".to_owned()),
                (
                    atomos_journal::Priority::Warning,
                    atomos_error::said(&flushed(path).expect_err("no directory"))
                ),
            ]
        );
        assert!(said[1].1.starts_with(
            "the runtime vault at /nonexistent/atomos-keyring/vault is written, and its \
             directory could not be flushed to the disk"
        ));
    }
}
