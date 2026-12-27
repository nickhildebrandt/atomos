// SPDX-License-Identifier: Apache-2.0

//! The device vault, where the keyring keeps what the machine makes
//! itself (Q-128, decision 0033): a file on the first pool, in a dataset of
//! its own -- or, on a machine with no pool, in memory for this boot alone
//! (Q-114).
//!
//! The file is made once, at the start that created its pool, and never
//! again (the owner's D-20261225-0413-3, decision 0033 as amended
//! 2026-12-27): what is missing is said and what hangs on it held, never
//! made anew empty. Where the file is not there as the keyring starts, the
//! device vault is [`Kept::is_undecided`] until the start says which it is:
//! the unit that makes it, started only where its pool was created at this
//! start, asks for it to be made ([`Kept::make`]); the device vault's gate
//! asks whether it is kept ([`Kept::decide`]), and a device vault nobody
//! made by then is a loss ([`Refusal::Lost`]): refused from then on, every
//! entry of it with it, and said. A directory configured for it that is not
//! on a pool is refused from the start ([`Refusal::Unpooled`]): it is never
//! kept in memory in its place.
//!
//! What it holds changes only by [`Kept::keep`], and only once the change is
//! written: the next state is a copy, written whole, and made the one held
//! after that. A write that fails leaves the held state and the file as
//! they were -- an entry it replaced among them.
//!
//! Beside it, for each entry it holds, an empty file in a directory of
//! marks: what a unit's condition asks before it makes something the vault
//! keeps -- so that the machine's SSH host key is made once, and never again
//! while the vault holds it. The directory is made where the device vault is
//! open, and never where it is not: what the device vault's gate looks at.
//! The marks follow what is written, never lead it; they are there for
//! Debian's `sshd-keygen.service` alone, and go with it.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_journal::Priority;
use atomos_secret::SecretBox;
use atomos_syscall_process::replacement::{Attributes, Existing, Unflushed, replace};
use atomos_vault::{DeviceVault, DeviceVaultKey, Vault};

/// The device vault's file, in its directory on the pool.
pub const FILE: &str = "vault";

/// Where an empty file says the device vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps. The directory
/// is there exactly where the device vault is open: what the device vault's
/// gate looks at.
pub const MARKS: &str = "/run/atomos-keyring/kept";

/// Where the device vault lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In this file, on a pool: opened where it is there, and where it is
    /// not, made only at the start that created its pool ([`Kept::make`]).
    File(PathBuf),
    /// In memory, for this boot alone: a machine with no pool (Q-114).
    Memory,
}

/// Why the device vault is refused at this start, every entry of it with
/// it: what is said, at the error level, and what each give and keep that
/// reaches it is refused with (D-20261225-0413-3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Its file is not there, and its pool was not created at this start:
    /// made at an earlier start, and lost.
    #[error(
        "the device vault at {} is not there, and its pool was not created at this start: \
         what it kept -- this machine's SSH host key, its router pair's certificates -- is \
         lost, and no new one is made in its place (D-20261225-0413-3). The SSH server and \
         what takes its keys from the device vault are held; everything else runs. Its backup \
         is on the site's backup hub, which `atomos restore` does not yet put back, and a \
         device vault is given up only by a person's act that says so: atomos has neither \
         yet",
        path.display()
    )]
    Lost {
        /// The file.
        path: PathBuf,
    },
    /// Its pool was created at this start, and its file could not be
    /// made: nothing makes it at a later start either.
    #[error(
        "the device vault at {} could not be made at the start that created its pool ({why}), \
         and no later start makes it (D-20261225-0413-3). The SSH server and what takes its \
         keys from the device vault are held; everything else runs. Nothing was ever kept in \
         it: the device vault is given up only by a person's act that says so, and none exists \
         yet",
        path.display()
    )]
    Unmade {
        /// The file.
        path: PathBuf,
        /// Why it was not made.
        why: String,
    },
    /// The directory configured for it is not on a pool -- the pool is
    /// not there, or its dataset not mounted: never kept in memory in its
    /// place.
    #[error(
        "the device vault's directory {} is not on its pool -- the pool is not imported, or \
         the dataset not mounted -- so nothing this machine keeps there can be read, and no \
         device vault is kept in memory in its place (D-20261225-0413-3). The SSH server and \
         what takes its keys from the device vault are held; everything else runs. Bring the \
         pool back and start the machine again",
        directory.display()
    )]
    Unpooled {
        /// The directory.
        directory: PathBuf,
    },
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
    /// Its file is written -- holding what a keep was given, or made at
    /// the start that created its pool -- and the directory it is in could
    /// not be synced to the disk ([`Unflushed`], as the one writer says
    /// it): a crash before the system syncs it may undo the change. Where it
    /// is made, said beside the vault made rather than failing it.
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
    /// Its file is not there, and the start has not yet said whether it
    /// created its pool: nothing is kept in it, nor given from it, before.
    #[error(
        "the device vault at {} is not there, and this start has not yet said whether it \
         created its pool, where alone it is made",
        path.display()
    )]
    Undecided {
        /// The file.
        path: PathBuf,
    },
    /// It is refused at this start.
    #[error(transparent)]
    Refused(#[from] Refusal),
}

impl Failure {
    /// Whether what [`Kept::keep`] was given is kept all the same: written
    /// and held, and only the directory's sync or a mark left undone.
    #[must_use]
    pub fn is_kept(&self) -> bool {
        matches!(self, Self::Unflushed { .. } | Self::Unmarked { .. })
    }
}

/// The device vault at this start: open, not there and yet to be told
/// apart, or refused.
enum Half {
    /// Open, and where it is written.
    Open {
        device_vault: DeviceVault,
        place: Place,
    },
    /// Its file is not there: made where its pool was created at this
    /// start ([`Kept::make`]), lost where it was not ([`Kept::decide`]).
    Undecided { path: PathBuf, key: DeviceVaultKey },
    /// Refused at this start.
    Refused(Refusal),
}

/// The device vault, and where it is written.
pub struct Kept {
    half: Half,
    /// Where an empty file says each entry is held, if anywhere.
    marks: Option<PathBuf>,
    /// Whether the start's verdict was asked ([`Kept::decide`]).
    decided: bool,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("Kept");
        match &self.half {
            Half::Open {
                device_vault,
                place,
            } => debug
                .field("place", place)
                .field("device_vault", device_vault),
            Half::Undecided { path, .. } => debug.field("undecided", path),
            Half::Refused(refusal) => debug.field("refused", refusal),
        };
        debug.finish_non_exhaustive()
    }
}

impl Kept {
    /// Opens the device vault at `place` with `key`, and refuses it where a
    /// name in it is one `vault` holds. Marks each entry it holds in
    /// `marks`, the directory made even where it holds none. Where its file
    /// is not there, it is neither opened nor made: [`Kept::is_undecided`]
    /// until the start says ([`Kept::make`], [`Kept::decide`]). In memory, it
    /// is made empty.
    ///
    /// Once it is open, nothing fails the open but its marks.
    ///
    /// # Errors
    ///
    /// [`Failure`]: a file that cannot be read, a device vault another
    /// vault made or that was changed, a name in both halves, a mark not
    /// made.
    pub fn open(
        place: Place,
        key: DeviceVaultKey,
        vault: &Vault,
        marks: Option<PathBuf>,
    ) -> Result<Self, Failure> {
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
                    return Ok(Self {
                        half: Half::Undecided {
                            path: path.clone(),
                            key,
                        },
                        marks,
                        decided: false,
                    });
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
            half: Half::Open {
                device_vault,
                place,
            },
            marks,
            decided: false,
        };
        kept.opened_marks()?;
        Ok(kept)
    }

    /// The device vault refused at this start for `refusal`: it holds
    /// nothing and keeps nothing, and leaves no marks.
    #[must_use]
    pub fn refused(refusal: Refusal, marks: Option<PathBuf>) -> Self {
        Self {
            half: Half::Refused(refusal),
            marks,
            decided: false,
        }
    }

    /// Makes the device vault, empty, where its file was not there as it
    /// was opened: what the start that created its pool asks for, once
    /// (decision 0033 as amended 2026-12-27). What there is to say, for the
    /// journal with its priority: the vault made, at info, and a directory
    /// that was not synced, as a warning; nothing where it is open already.
    ///
    /// # Errors
    ///
    /// [`Failure::Refused`] where it is refused -- a loss is never made
    /// good this way --, and what writing the file said: nothing made then.
    pub fn make(&mut self) -> Result<Vec<(Priority, String)>, Failure> {
        // Taken out and put back as it turns out: what stands in its place
        // meanwhile is never seen.
        let half = std::mem::replace(
            &mut self.half,
            Half::Refused(Refusal::Lost {
                path: PathBuf::new(),
            }),
        );
        let (half, made) = made_once(half);
        self.half = half;
        let said = made?;
        self.opened_marks()?;
        Ok(said)
    }

    /// The start's verdict, asked by the device vault's gate once the unit
    /// that makes it had its turn: open, or why it is refused -- a device
    /// vault still not there is lost from now on. Beside the refusal,
    /// whether this is the first time the verdict is asked, where the caller
    /// says it: once a start.
    ///
    /// # Errors
    ///
    /// The [`Refusal`], and whether it is asked the first time.
    pub fn decide(&mut self) -> Result<(), (Refusal, bool)> {
        let first = !std::mem::replace(&mut self.decided, true);
        match &self.half {
            Half::Open { .. } => Ok(()),
            Half::Refused(refusal) => Err((refusal.clone(), first)),
            Half::Undecided { path, .. } => {
                let refusal = Refusal::Lost { path: path.clone() };
                self.half = Half::Refused(refusal.clone());
                Err((refusal, first))
            }
        }
    }

    /// Where it lives, where it is open.
    #[must_use]
    pub fn place(&self) -> Option<&Place> {
        match &self.half {
            Half::Open { place, .. } => Some(place),
            Half::Undecided { .. } | Half::Refused(_) => None,
        }
    }

    /// Why it is refused, where it is.
    #[must_use]
    pub fn refusal(&self) -> Option<&Refusal> {
        match &self.half {
            Half::Refused(refusal) => Some(refusal),
            Half::Open { .. } | Half::Undecided { .. } => None,
        }
    }

    /// What the keyring's status says once the vault, holding `entries`, is
    /// open, and the device vault is as this is: the claim
    /// `vault:device_vault_kept` reads it.
    #[must_use]
    pub fn status(&self, entries: usize) -> String {
        match &self.half {
            Half::Open {
                place: Place::File(_),
                ..
            } => format!(
                "The vault is open, {entries} entries, and {} kept on this machine",
                self.len()
            ),
            Half::Open {
                place: Place::Memory,
                ..
            } => format!("The vault is open, {entries} entries"),
            Half::Refused(_) => format!(
                "The vault is open, {entries} entries; the device vault is refused at this start, \
                 and what takes from it is held"
            ),
            Half::Undecided { .. } => format!(
                "The vault is open, {entries} entries; the device vault is not there, and this \
                 start says whether it is made"
            ),
        }
    }

    /// Whether its file was not there and the start has not yet said
    /// whether it is made or lost.
    #[must_use]
    pub fn is_undecided(&self) -> bool {
        matches!(self.half, Half::Undecided { .. })
    }

    /// Why nothing is kept in it nor given from it, where it is not open:
    /// refused, or not yet told apart.
    #[must_use]
    pub fn shut(&self) -> Option<Failure> {
        match &self.half {
            Half::Open { .. } => None,
            Half::Undecided { path, .. } => Some(Failure::Undecided { path: path.clone() }),
            Half::Refused(refusal) => Some(Failure::Refused(refusal.clone())),
        }
    }

    /// How many entries it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names().count()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        match &self.half {
            Half::Open { device_vault, .. } => device_vault.holds(name),
            Half::Undecided { .. } | Half::Refused(_) => false,
        }
    }

    /// One entry.
    ///
    /// # Errors
    ///
    /// As [`DeviceVault::get`]; [`atomos_vault::Error::Missing`] where it is
    /// not open.
    pub fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, atomos_vault::Error> {
        match &self.half {
            Half::Open { device_vault, .. } => device_vault.get(name),
            Half::Undecided { .. } | Half::Refused(_) => Err(atomos_vault::Error::Missing {
                name: name.to_owned(),
            }),
        }
    }

    /// Keeps each of `entries`, a secret by its name -- a name it holds
    /// already as well, whose entry the secret replaces --, written to the
    /// pool before this answers: all of them in one next state, a copy,
    /// written whole and held only once it is.
    ///
    /// # Errors
    ///
    /// What putting one in or writing the file said: the held state and the
    /// file are then as they were, every entry it was to replace among them;
    /// [`Kept::shut`]'s failure where it is not open. [`Failure::Unflushed`]
    /// and [`Failure::Unmarked`] alone come after the file is replaced
    /// ([`Failure::is_kept`]): they are kept, written and held then, and
    /// only the directory's sync or a mark is left undone.
    pub fn keep<N: AsRef<str>>(
        &mut self,
        entries: &[(N, &SecretBox<Vec<u8>>)],
    ) -> Result<(), Failure> {
        let (device_vault, place) = match &mut self.half {
            Half::Open {
                device_vault,
                place,
            } => (device_vault, place),
            Half::Undecided { path, .. } => return Err(Failure::Undecided { path: path.clone() }),
            Half::Refused(refusal) => return Err(Failure::Refused(refusal.clone())),
        };
        let next = device_vault
            .with_entries(entries.iter().map(|(name, secret)| (name, *secret)))
            .map_err(|source| Failure::Vault {
                path: match &*place {
                    Place::File(path) => path.clone(),
                    Place::Memory => PathBuf::from("memory"),
                },
                source,
            })?;
        let written = match &*place {
            Place::File(path) => replaced(path, &next),
            Place::Memory => Ok(()),
        };
        let written = match written {
            Err(failure) if !failure.is_kept() => return Err(failure),
            written => written,
        };
        // The file holds the next state: so does the keyring now, and the
        // state before goes, its keys wiped as they go.
        *device_vault = next;
        let marked = entries
            .iter()
            .try_for_each(|(name, _)| self.mark(name.as_ref()));
        written.and(marked)
    }

    /// The names it holds; none where it is not open.
    fn names(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        match &self.half {
            Half::Open { device_vault, .. } => Box::new(device_vault.names()),
            Half::Undecided { .. } | Half::Refused(_) => Box::new(std::iter::empty()),
        }
    }

    /// The directory of marks made, and each entry it holds marked in it:
    /// what is done as it opens. The directory is there exactly where the
    /// device vault is open at this start: what the units that take from it,
    /// hand it something to keep, and the SSH server are conditioned on
    /// (`atomos_config::schema::vault::KEPT`), so that where it is refused
    /// they are skipped, never failed.
    fn opened_marks(&self) -> Result<(), Failure> {
        if let Some(marks) = &self.marks {
            std::fs::create_dir_all(marks).map_err(|source| Failure::Unmarked {
                name: String::new(),
                path: marks.clone(),
                source,
            })?;
        }
        self.names().try_for_each(|name| self.mark(name))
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

/// [`Kept::make`] of `half`: the half after it, and what there is to say
/// or why it was not made. A device vault that could not be made is
/// refused from then on, as one lost is: nothing makes it at a later start.
fn made_once(half: Half) -> (Half, Result<Vec<(Priority, String)>, Failure>) {
    let (path, key) = match half {
        Half::Undecided { path, key } => (path, key),
        Half::Refused(refusal) => return (Half::Refused(refusal.clone()), Err(refusal.into())),
        open @ Half::Open { .. } => return (open, Ok(Vec::new())),
    };
    let unmade = |path: PathBuf, failure: &Failure| {
        Half::Refused(Refusal::Unmade {
            path,
            why: atomos_error::said(failure),
        })
    };
    let device_vault = match DeviceVault::create(key) {
        Ok(device_vault) => device_vault,
        Err(source) => {
            let failure = Failure::Vault {
                path: path.clone(),
                source,
            };
            return (unmade(path, &failure), Err(failure));
        }
    };
    let written = replaced(&path, &device_vault);
    if let Err(failure) = &written
        && !failure.is_kept()
    {
        let refused = unmade(path, failure);
        return (refused, written.map(|()| Vec::new()));
    }
    let mut said = vec![(Priority::Info, made(&path))];
    said_beside(written, &mut said);
    (
        Half::Open {
            device_vault,
            place: Place::File(path),
        },
        Ok(said),
    )
}

/// What is said where the device vault at `path` was made: at the start
/// that created its pool, as planned (decision 0033 as amended
/// 2026-12-27).
fn made(path: &Path) -> String {
    format!(
        "the device vault at {} is made, empty: its pool was created at this start, the one \
         start that makes it (decision 0033)",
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
/// which the next start then finds lost -- rather than failing the start
/// that has said it made it.
fn said_beside(written: Result<(), Failure>, said: &mut Vec<(Priority, String)>) {
    if let Err(undone) = written {
        said.push((Priority::Warning, atomos_error::said(&undone)));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;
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
        let mut said = vec![(Priority::Warning, "made".to_owned())];
        said_beside(Ok(()), &mut said);
        said_beside(Err(unflushed), &mut said);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[1].0, Priority::Warning);
        assert!(said[1].1.starts_with("the device vault at "), "{said:?}");
    }
}
