// SPDX-License-Identifier: Apache-2.0

//! The device vault, where the keyring keeps what the machine makes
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
use std::path::{Path, PathBuf};

use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
};
use atomos_secret::Buffer;
use atomos_syscall_process::replacement::{Attributes, Existing, Unflushed, replace};
use atomos_vault::{DeviceVault, DeviceVaultKey, Vault};

/// The device vault's file, in its directory on the pool.
pub const FILE: &str = "vault";

/// Where an empty file says the device vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps.
pub const MARKS: &str = "/run/atomos-keyring/kept";

/// Where the device vault lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In this file, which a first boot makes.
    File(PathBuf),
    /// In memory, for this boot alone.
    Memory,
}

/// Why the device vault was not opened, or did not keep what it was given
/// -- or, for [`Failure::Unflushed`] and [`Failure::Unmarked`] after a keep,
/// kept it with something left undone ([`Failure::is_kept`]).
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// Its file could not be read or written.
    #[error("the device vault at {}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It did not open, or could not be made.
    #[error("the device vault at {}", path.display())]
    Vault {
        /// The file.
        path: PathBuf,
        /// What the vault said.
        #[source]
        source: atomos_vault::Error,
    },
    /// Its file is written -- holding what a keep was given, or made where
    /// it opens -- and the directory it is in could not be synced to the
    /// disk ([`Unflushed`], as the one writer says it): a crash before the
    /// system syncs it may undo the change. Where it opens, said beside the
    /// vault made rather than failing the open.
    #[error(
        "the device vault at {} is written, and its directory could not be flushed to the \
         disk: a crash before the system flushes it may undo that",
        path.display()
    )]
    Unflushed {
        /// The file.
        path: PathBuf,
        /// What the writer said.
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
         device vault, and a name is in one half or the other (Q-128): take it out of the \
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
    /// and held, and only the directory's sync or a mark left undone.
    #[must_use]
    pub fn is_kept(&self) -> bool {
        matches!(self, Self::Unflushed { .. } | Self::Unmarked { .. })
    }
}

/// The device vault, open, and where it is written.
pub struct Kept {
    device_vault: DeviceVault,
    place: Place,
    /// Where an empty file says each entry is held, if anywhere.
    marks: Option<PathBuf>,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Kept")
            .field("place", &self.place)
            .field("device_vault", &self.device_vault)
            .finish_non_exhaustive()
    }
}

impl Kept {
    /// Opens the device vault at `place` with `key` -- or makes it there
    /// where its file is not, as on a machine's first start -- and refuses
    /// it where a name in it is one `vault` holds. Marks each entry it holds
    /// in `marks`. What there is to say, for the journal with its priority
    /// and message: a device vault made, as a warning (below).
    ///
    /// Once its file is made, nothing fails the open: a directory that is not
    /// synced is said beside it, and an empty vault has nothing to mark.
    ///
    /// A device vault made is said every time, as the keyring reads no fact
    /// today that tells a machine's first start from a later one whose file
    /// is gone: then what it kept is lost, and said so, never made good in
    /// silence (the owner, 2026-12-23 04:23: detect and warn).
    ///
    /// # Errors
    ///
    /// [`Failure`]: a file that cannot be read or written, a device vault
    /// another vault made or that was changed, a name in both halves.
    pub fn open(
        place: Place,
        key: DeviceVaultKey,
        vault: &Vault,
        marks: Option<PathBuf>,
    ) -> Result<(Self, Vec<Deferred>), Failure> {
        let mut said = Vec::new();
        let device_vault = match &place {
            Place::Memory => DeviceVault::create(key).map_err(|source| Failure::Vault {
                path: PathBuf::from("memory"),
                source,
            })?,
            Place::File(path) => match std::fs::read_to_string(path) {
                Ok(written) => {
                    DeviceVault::open(&written, key).map_err(|source| Failure::Vault {
                        path: path.clone(),
                        source,
                    })?
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let device_vault =
                        DeviceVault::create(key).map_err(|source| Failure::Vault {
                            path: path.clone(),
                            source,
                        })?;
                    let written = match replaced(path, &device_vault) {
                        Err(failure) if !failure.is_kept() => return Err(failure),
                        written => written,
                    };
                    // Made: said before anything else can fail, so that no
                    // later failure hides it.
                    said.push(Deferred::new(
                        Priority::Warning,
                        &KEYRING_DEVICE_VAULT_MADE,
                        made(path),
                    ));
                    said_beside(written, &mut said);
                    device_vault
                }
                Err(source) => {
                    return Err(Failure::File {
                        path: path.clone(),
                        source,
                    });
                }
            },
        };
        let both: Vec<String> = device_vault
            .names()
            .filter(|name| vault.holds(name))
            .map(str::to_owned)
            .collect();
        if !both.is_empty() {
            return Err(Failure::BothHalves { names: both });
        }
        let kept = Self {
            device_vault,
            place,
            marks,
        };
        for name in kept.device_vault.names() {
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
        self.device_vault.names().count()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.device_vault.holds(name)
    }

    /// One entry.
    ///
    /// # Errors
    ///
    /// As [`DeviceVault::get`].
    pub fn get(&self, name: &str) -> Result<Buffer, atomos_vault::Error> {
        self.device_vault.get(name)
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
    /// held then, and only the directory's sync or a mark is left undone.
    pub fn keep<N: AsRef<str>>(&mut self, entries: &[(N, &Buffer)]) -> Result<(), Failure> {
        let next = self
            .device_vault
            .with_entries(entries.iter().map(|(name, secret)| (name, *secret)))
            .map_err(|source| Failure::Vault {
                path: match &self.place {
                    Place::File(path) => path.clone(),
                    Place::Memory => PathBuf::from("memory"),
                },
                source,
            })?;
        let written = match &self.place {
            Place::File(path) => replaced(path, &next),
            Place::Memory => Ok(()),
        };
        let written = match written {
            Err(failure) if !failure.is_kept() => return Err(failure),
            written => written,
        };
        // The file holds the next state: so does the keyring now, and the
        // state before goes, its keys wiped as they go.
        self.device_vault = next;
        let marked = entries
            .iter()
            .try_for_each(|(name, _)| self.mark(name.as_ref()));
        written.and(marked)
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

/// What is said where the device vault at `path` was made: as planned on
/// a machine's first start (decision 0033), and, on one that has run
/// before, the loss of what it kept.
fn made(path: &Path) -> String {
    format!(
        "the device vault at {} was not there, and a new one is made, empty: on this \
         machine's first start that is as planned (decision 0033); a machine that has run \
         before has lost what it kept there -- its SSH host key, its router pair's certificates \
         -- and gets it back only by restoring that file from its backup",
        path.display()
    )
}

/// Writes `device_vault` to `path` so that the file is whole or the old one, and
/// on the disk, its directory too, before this answers
/// ([`atomos_syscall_process::replacement::replace`]). Root's alone. Once
/// this succeeds the file holds `device_vault`; where it fails, the file is as it
/// was.
fn replaced(path: &Path, device_vault: &DeviceVault) -> Result<(), Failure> {
    let written = device_vault.written().map_err(|source| Failure::Vault {
        path: path.to_owned(),
        source,
    })?;
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(written.as_bytes()),
    )
    .map_err(|source| failed(path, source))
}

/// What the writer's `source` says of the device vault at `path`: written,
/// its directory not synced ([`Unflushed`]), or not written.
fn failed(path: &Path, source: std::io::Error) -> Failure {
    let path = path.to_owned();
    if Unflushed::is(&source) {
        Failure::Unflushed { path, source }
    } else {
        Failure::File { path, source }
    }
}

/// What a device vault made says beside it, where `written` was kept with
/// something left undone: said as a warning -- a crash may undo the file,
/// and the next start makes it, and says so, again -- rather than failing
/// the start that has said it made it.
fn said_beside(written: Result<(), Failure>, said: &mut Vec<Deferred>) {
    if let Err(undone) = written {
        said.push(Deferred::new(
            Priority::Warning,
            &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
            atomos_error::said(&undone),
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;
    use atomos_journal::entry::Deferred;
    use atomos_journal::message::keyring::{
        KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
    };
    use atomos_syscall_process::replacement::Unflushed;

    use super::{Failure, failed, said_beside};

    #[test]
    fn a_directory_not_synced_is_kept_and_said_and_any_other_failure_keeps_nothing() {
        // Partition of what the writer answers (decision 0033: written
        // whole, the directory onto the disk too): its directory not
        // synced after the name -- kept, said naming the file, a warning
        // beside a vault made -- and any other failure, not kept.
        let path = Path::new("/nonexistent/atomos-keyring/vault");
        let unflushed = failed(
            path,
            std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                Unflushed {
                    source: std::io::ErrorKind::StorageFull.into(),
                },
            ),
        );
        let unwritten = failed(path, std::io::ErrorKind::StorageFull.into());
        assert!(
            matches!(&unflushed, Failure::Unflushed { path: said, .. } if said == path),
            "{unflushed:?}"
        );
        assert!(matches!(&unwritten, Failure::File { .. }), "{unwritten:?}");
        assert_eq!([unflushed.is_kept(), unwritten.is_kept()], [true, false]);
        assert!(unflushed.to_string().starts_with(
            "the device vault at /nonexistent/atomos-keyring/vault is written, and its \
             directory could not be flushed to the disk"
        ));
        let mut said = vec![Deferred::new(
            Priority::Warning,
            &KEYRING_DEVICE_VAULT_MADE,
            "made",
        )];
        said_beside(Ok(()), &mut said);
        said_beside(Err(unflushed), &mut said);
        assert_eq!(said.len(), 2, "{said:?}");
        let (priority, message, text) = said[1].parts();
        assert_eq!(priority, Priority::Warning);
        assert_eq!(message, &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED);
        assert!(text.starts_with("the device vault at "), "{said:?}");
    }
}
