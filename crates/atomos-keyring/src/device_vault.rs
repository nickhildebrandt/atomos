// SPDX-License-Identifier: Apache-2.0

//! The device vault, where the keyring keeps what the machine makes
//! itself (Q-128, decision 0033): a file on the first pool, in a dataset of
//! its own -- or, on a machine with no pool at all, in memory for this boot
//! alone (Q-114).
//!
//! The file is made once, and never again (the owner's D-20261225-0413-3,
//! decision 0033 as amended 2026-12-27): what is missing is said and what
//! hangs on it held, never made anew empty. Whether it was made before is
//! the record's to say -- the record of what its pool was given, which the
//! pool's root carries (`atomos_pools_model::datasets`), atomos's one
//! record of what was made: its entry for the device vault is planned at
//! the pool's creation, and recorded made once the keyring made it. Where
//! the file is not there as the keyring starts, the device vault is
//! [`Kept::is_undecided`] until the start says which it is: the unit that
//! reads the record tells the keyring -- `make` where it holds it planned
//! ([`Kept::make`], its one maker), `lost` where it holds it made or has no
//! entry of it ([`Kept::lost`]) -- and the device vault's gate then asks
//! whether it is kept ([`Kept::decide`]): one still not told apart is not
//! known ([`Refusal::NotKnown`]), never taken for lost, which needs the
//! record's word. Each refusal holds every entry of it, and is said. A
//! directory configured for it that is not on its pool at this start -- the
//! pool not imported, the dataset not mounted -- is refused, as not open
//! ([`Refusal::NotOpen`]): it is never kept in memory in its place.
//!
//! Where a pool keeps it, the keyring does not wait for that pool: it starts
//! with the device vault [`Kept::is_unplaced`], answering the vault the image
//! carries, and opens the device vault where it then is only once one of the
//! start's two units asks -- each ordered after the job of the device
//! vault's mount, which ends once its dataset is mounted or its pool's
//! import failed ([`Kept::placed`]; the coordinator's K3 of 2026-12-30,
//! roadmap M5.284). A pool slow to appear is waited for by what takes from
//! the device vault alone, and a pool that did not appear is refused as not
//! open: nothing the pool keeps is ever made anew in memory
//! (D-20261230-0055).
//!
//! What it holds changes only by [`Kept::keep`], and only once the change is
//! written: the next state is a copy, written whole, and made the one held
//! after that. A write that fails leaves the held state and the file as
//! they were -- an entry it replaced among them.
//!
//! **Held to its anchor in the TPM** (decision 0019, amended 2026-12-31;
//! attack-r21-3): each file carries, under the seal over every line, the
//! count its anchor -- the counter `NvIndex::DeviceVaultAnchor`, the
//! keyring its one writer (`atomos_tpm::anchor`) -- was asked to reach as it
//! was written: recorded one above the counter's before the write, and the
//! counter raised to it once the file is synced. A file the counter has gone
//! past -- a whole older copy put back, the TPM cleared, the counter raised
//! from another system -- is behind it, and refused at the start
//! ([`Refusal::Behind`]), never repaired; it is taken again only by an act
//! that names its cause ([`Kept::anew`]). One whose anchor cannot be read is
//! refused too ([`Refusal::Unanchored`]): no device vault is opened
//! unheld.
//!
//! Beside it, for each entry it holds, an empty file in a directory of
//! marks: what a unit's condition asks before it makes something the vault
//! keeps -- so that the machine's SSH host key is made once, and never again
//! while the vault holds it. The directory is made where the device vault is
//! open, and never where it is not: what the device vault's gate looks at.
//! The marks follow what is written, never lead it; they are there for
//! Debian's `sshd-keygen.service` alone, and go with it.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use atomos_catalogue::Entry;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_BEHIND, KEYRING_DEVICE_VAULT_KEPT_ANEW, KEYRING_DEVICE_VAULT_LOST,
    KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_NOT_KNOWN, KEYRING_DEVICE_VAULT_NOT_MADE,
    KEYRING_DEVICE_VAULT_NOT_OPEN, KEYRING_DEVICE_VAULT_UNANCHORED, KEYRING_DEVICE_VAULT_UNOPENED,
};
use atomos_journal::{Priority, Said};
use atomos_secret::Buffer;
use atomos_syscall_process::file::regular;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Unflushed, directory_of, directory_synced, replace,
};
use atomos_tpm::anchor::{Anew, Holder, Next, Unheld};
use atomos_vault::{DeviceVault, DeviceVaultKey, Vault};

/// The device vault's file, in its directory on the pool.
pub const FILE: &str = "vault";

/// The unit that reads the device vault's entry in its pool's record and
/// tells the keyring ([`crate::decided`]): named where nothing was told.
pub const RECORD_UNIT: &str = "atomos-device-vault-record.service";

/// Where an empty file says the device vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps. The directory
/// is there exactly where the device vault is open: what the device vault's
/// gate looks at.
pub const MARKS: &str = "/run/atomos-keyring/kept";

/// The file system a pool is, as the kernel calls it -- ZFS's,
/// `ZFS_SUPER_MAGIC` (decision 0054): a device vault's directory on anything
/// else is not on the pool.
const ZFS: i128 = 0x2FC1_2FC1;

/// Whether `directory` is on a pool -- a ZFS dataset, which the image's own
/// file system is not -- rather than the empty directory its mount would
/// cover: what [`Kept::placed`] asks as the device vault is placed.
#[must_use]
pub fn on_a_pool(directory: &Path) -> bool {
    atomos_syscall::fs::statfs(directory).is_ok_and(|found| i128::from(found.f_type) == ZFS)
}

/// Where the device vault lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In this file, on a pool: opened where it is there, and where it is
    /// not, made only where its pool's record holds it planned
    /// ([`Kept::make`]).
    File(PathBuf),
    /// In memory, for this boot alone: a machine with no pool at all
    /// (Q-114).
    Memory,
}

/// Why the device vault is refused at this start, every entry of it with
/// it: what is said, at the error level as its own catalogue message
/// ([`Refusal::message`]), and what each give and keep that reaches it is
/// refused with (D-20261225-0413-3). Each says the console is the way in
/// while the SSH server is held.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Its file is not there, and its pool's record does not hold it
    /// planned: made before, and lost. No backup puts it back: a device
    /// vault is never sent and never put back (D-20261230-0900), and what an
    /// earlier image sent of it is never restored. A new installation
    /// plans a new one on its new pool, and on the same TPM its making is
    /// refused as behind the earlier installation's anchor until installing
    /// renews the anchors under the TPM's owner authorization
    /// (REQ-VAULT-374; 06-tpmownerauth, roadmap M4.64).
    #[error(
        "the device vault at {} is not there, and its pool's record does not hold it planned: \
         made before, what it kept -- this machine's SSH host key, its router pair's \
         certificates -- is lost, and no new one is made in its place (D-20261225-0413-3). The \
         SSH server and what takes its keys from the device vault are held, everything else \
         runs, and the machine is reached at its console. No backup puts it back. A new \
         installation on this TPM is refused as behind while the earlier installation's \
         anchors stand: installing renews them only under the TPM's owner authorization, which \
         06-tpmownerauth (roadmap M4.64) brings and no installation holds yet",
        path.display()
    )]
    Lost {
        /// The file.
        path: PathBuf,
    },
    /// Its pool's record holds it planned, and its file could not be made
    /// at this start: the next start makes it, as the record still holds it
    /// planned.
    #[error(
        "the device vault at {} could not be made at this start ({why}): nothing was ever kept \
         in it, and its pool's record still holds it planned, so the next start makes it. The \
         SSH server and what takes its keys from the device vault are held, everything else \
         runs, and the machine is reached at its console",
        path.display()
    )]
    NotMade {
        /// The file.
        path: PathBuf,
        /// Why it was not made.
        why: String,
    },
    /// The directory configured for it is not on its pool at this start --
    /// the pool not imported, or its dataset not mounted: not open, and
    /// never kept in memory in its place. Nothing is lost by it.
    #[error(
        "the device vault's directory {} is not on its pool -- the pool is not imported, or \
         the dataset not mounted -- so the device vault is not open, and none is kept in \
         memory in its place (D-20261225-0413-3). The SSH server and what takes its keys from \
         the device vault are held, everything else runs, and the machine is reached at its \
         console. Bring the pool back and start the machine again",
        directory.display()
    )]
    NotOpen {
        /// The directory.
        directory: PathBuf,
    },
    /// Its file is not there, and nothing said what its pool's record
    /// holds of it by the time the gate asked: the unit that reads the
    /// record did not run, ran out of time, could not read it or could not
    /// reach the keyring. Never taken for lost, which only the record's
    /// word says: nothing is made, and nothing is given up.
    #[error(
        "the device vault at {} is not there, and this machine's storage gave no answer about \
         it: {RECORD_UNIT}, which reads its pool's record, told the keyring nothing -- its \
         journal says why. Nothing is made, and nothing is taken for lost. The SSH server and \
         what takes its keys from the device vault are held, everything else runs, and the \
         machine is reached at its console. Mend what that journal names and start the \
         machine again; restore nothing over the device vault before it is known",
        path.display()
    )]
    NotKnown {
        /// The file.
        path: PathBuf,
    },
    /// Its file is there, on its pool, and did not open as it was placed:
    /// another vault's, changed, unreadable, or holding a name the vault
    /// holds too. Nothing is made in its place.
    #[error(
        "the device vault at {} did not open ({why}): nothing is made in its place, and \
         nothing of it is lost. The SSH server and what takes its keys from the device vault \
         are held, everything else runs, and the machine is reached at its console",
        path.display()
    )]
    Unopened {
        /// The file.
        path: PathBuf,
        /// Why, said whole.
        why: String,
    },
    /// Its file is behind its anchor in the TPM -- a whole older copy put
    /// back, the TPM cleared, or the counter raised from another system --
    /// and is never repaired: taken again only by the recovery act that
    /// names its cause ([`Kept::anew`]); no act gives it up
    /// (D-20261231-1910-2). A new installation on the same TPM is refused so
    /// too -- its device vault made anew, behind the earlier installation's
    /// anchor --, until installing renews the anchors under the TPM's owner
    /// authorization (REQ-VAULT-374; 06-tpmownerauth, roadmap M4.64).
    #[error(
        "the device vault at {} is behind its anchor in the TPM ({why}), so nothing in it is \
         given or kept, and it is never repaired. The SSH server and what takes its keys from \
         the device vault are held, everything else runs, and the machine is reached at its \
         console. Find out who put the file back or cleared the TPM. The way back is the \
         machine's recovery under the administrator's key, whose act names the cause and takes \
         it again. A new installation on this TPM is refused the same way while the earlier \
         installation's anchors stand: installing renews them only under the TPM's owner \
         authorization, which 06-tpmownerauth (roadmap M4.64) brings and no installation holds \
         yet",
        path.display()
    )]
    Behind {
        /// The file.
        path: PathBuf,
        /// The count it carries and the counter's, as they were read.
        why: String,
    },
    /// Its anchor in the TPM could not be read, begun or raised -- an index
    /// missing, another's, or the TPM refusing --: no device vault is
    /// opened unheld by its anchor.
    #[error(
        "the device vault at {} is not held to its anchor in the TPM ({why}), so nothing in it \
         is given or kept. The SSH server and what takes its keys from the device vault are \
         held, everything else runs, and the machine is reached at its console. No start of \
         its own is a way back; the way back is the machine's recovery under the \
         administrator's key, which waits on the recovery's blocks. A new installation on this \
         TPM is refused the same way while any of the earlier installation's anchors stands: \
         installing renews them only under the TPM's owner authorization, which \
         06-tpmownerauth (roadmap M4.64) brings and no installation holds yet",
        path.display()
    )]
    Unanchored {
        /// The file.
        path: PathBuf,
        /// What the TPM, or the reading of it, said.
        why: String,
    },
}

impl Refusal {
    /// The device vault at `path` refused as its anchor's holder said:
    /// behind, or unheld.
    fn held(path: &Path, unheld: &Unheld) -> Self {
        let path = path.to_owned();
        let why = atomos_error::said(unheld);
        match unheld {
            Unheld::Behind { .. } | Unheld::Spent { .. } => Self::Behind { path, why },
            Unheld::Unanchored(_) => Self::Unanchored { path, why },
        }
    }

    /// The catalogue's message it is said as: one per refusal, so that the
    /// alert and the unit's status tell them apart by its name, never by a
    /// field (decision 0256).
    #[must_use]
    pub fn message(&self) -> &'static Entry {
        match self {
            Self::Lost { .. } => &KEYRING_DEVICE_VAULT_LOST,
            Self::NotMade { .. } => &KEYRING_DEVICE_VAULT_NOT_MADE,
            Self::NotOpen { .. } => &KEYRING_DEVICE_VAULT_NOT_OPEN,
            Self::NotKnown { .. } => &KEYRING_DEVICE_VAULT_NOT_KNOWN,
            Self::Unopened { .. } => &KEYRING_DEVICE_VAULT_UNOPENED,
            Self::Behind { .. } => &KEYRING_DEVICE_VAULT_BEHIND,
            Self::Unanchored { .. } => &KEYRING_DEVICE_VAULT_UNANCHORED,
        }
    }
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
    /// its pool's record planned it -- and the directory it is in could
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
    /// Its file is written -- holding what a keep was given, or made where
    /// its pool's record planned it -- and its anchor in the TPM could not
    /// be begun or raised to the count the file carries: kept all the same,
    /// and the next start or write does it.
    #[error(
        "the device vault at {} is written, and its anchor in the TPM could not be raised to \
         the count it carries: the next start or write raises it",
        path.display()
    )]
    Unraised {
        /// The file.
        path: PathBuf,
        /// What the TPM said, boxed: the TPM's errors are large, and a
        /// failure is passed back by every call that keeps.
        #[source]
        source: Box<atomos_tpm::anchor::Unanchored>,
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
    /// Its file is not there, and the start has not yet said whether its
    /// pool's record holds it planned: nothing is kept in it, nor given
    /// from it, before.
    #[error(
        "the device vault at {} is not there, and this start has not yet said whether its \
         pool's record holds it planned, where alone it is made",
        path.display()
    )]
    Undecided {
        /// The file.
        path: PathBuf,
    },
    /// Its pool's mount has not yet ended at this start, and it is not
    /// placed: nothing is kept in it, nor given from it, before.
    #[error(
        "the device vault in {} is not placed yet: it is opened once its pool's mount has \
         ended, and asked for after that",
        directory.display()
    )]
    Unplaced {
        /// The directory configured for it.
        directory: PathBuf,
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
        matches!(
            self,
            Self::Unflushed { .. } | Self::Unmarked { .. } | Self::Unraised { .. }
        )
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
    /// Its file is not there: made where its pool's record holds it
    /// planned ([`Kept::make`]), lost where it does not ([`Kept::decide`]).
    Undecided { path: PathBuf, key: DeviceVaultKey },
    /// Not opened yet: its pool's mount had not ended as the keyring
    /// started ([`Kept::placed`]).
    Unplaced {
        directory: PathBuf,
        key: DeviceVaultKey,
    },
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
    /// Its anchor in the TPM, the keyring its one writer: what a file is
    /// held to and raises.
    anchor: Box<dyn Holder>,
    /// The device vault refused as behind its anchor, as it was opened:
    /// what an act that names its cause takes again ([`Kept::anew`]).
    behind: Option<DeviceVault>,
    /// What the newest copy left undone, done before the next copy.
    owed: Owed,
}

/// What a copy written left undone, for the next copy to do first.
#[derive(Debug, Clone, Copy, Default)]
struct Owed {
    /// What a copy written whole asked of its anchor, and the TPM did not
    /// do: done before the next copy, so that a TPM that refused once
    /// leaves no copy refused while the keyring runs.
    raise: Option<Next>,
    /// Whether the newest copy's directory could not be synced
    /// ([`Failure::Unflushed`]): synced before the next copy's anchor is
    /// read, whose taking raises the counter to the count that copy
    /// carries -- or a power cut alone could leave the disk holding the
    /// copy before it, behind a counter raised past it.
    sync: bool,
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
            Half::Unplaced { directory, .. } => debug.field("unplaced", directory),
            Half::Refused(refusal) => debug.field("refused", refusal),
        };
        debug.finish_non_exhaustive()
    }
}

impl Kept {
    /// Opens the device vault at `place` with `key`, held to its anchor in
    /// the TPM, `anchor` -- a raise an earlier write left undone done --, and
    /// refuses it where a name in it is one `vault` holds. Marks each entry
    /// it holds in `marks`, the directory made even where it holds none.
    /// Where its file is not there, it is neither opened nor made:
    /// [`Kept::is_undecided`] until the start says ([`Kept::make`],
    /// [`Kept::decide`]). Where its file is behind its anchor, or the anchor
    /// does not read, it is refused for this start ([`Refusal::Behind`],
    /// [`Refusal::Unanchored`]). In memory, it is made empty, and nothing
    /// anchors it: nothing of it outlives the boot to be put back.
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
        mut anchor: Box<dyn Holder>,
    ) -> Result<Self, Failure> {
        let (half, behind) = Self::opening(place, key, vault, anchor.as_mut())?;
        let kept = Self {
            half,
            marks,
            decided: false,
            anchor,
            behind,
            owed: Owed::default(),
        };
        if matches!(kept.half, Half::Open { .. }) {
            kept.opened_marks()?;
        }
        Ok(kept)
    }

    /// The device vault at `place` opened with `key` and held to `anchor`,
    /// as [`Kept::open`] and [`Kept::placed`] open it alike -- the one way a
    /// file is opened, so that none is opened unheld by its anchor --: open,
    /// not there yet, or refused as its anchor says, beside the file
    /// refused as behind it.
    fn opening(
        place: Place,
        key: DeviceVaultKey,
        vault: &Vault,
        anchor: &mut dyn Holder,
    ) -> Result<(Half, Option<DeviceVault>), Failure> {
        let device_vault = match &place {
            Place::Memory => DeviceVault::create(key).map_err(|source| Failure::Vault {
                path: PathBuf::from("memory"),
                source,
            })?,
            Place::File(path) => match written(path) {
                Ok(written) => {
                    DeviceVault::open(&written, key).map_err(|source| Failure::Vault {
                        path: path.clone(),
                        source,
                    })?
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let half = Half::Undecided {
                        path: path.clone(),
                        key,
                    };
                    return Ok((half, None));
                }
                Err(source) => {
                    return Err(Failure::File {
                        path: path.clone(),
                        source,
                    });
                }
            },
        };
        if let Place::File(path) = &place
            && let Err(unheld) = atomos_tpm::anchor::taken(anchor, Some(device_vault.anchored()))
        {
            let refusal = Refusal::held(path, &unheld);
            let behind = matches!(refusal, Refusal::Behind { .. }).then_some(device_vault);
            return Ok((Half::Refused(refusal), behind));
        }
        let both: Vec<String> = device_vault
            .names()
            .filter(|name| vault.holds(name))
            .map(str::to_owned)
            .collect();
        if !both.is_empty() {
            return Err(Failure::BothHalves { names: both });
        }
        Ok((
            Half::Open {
                device_vault,
                place,
            },
            None,
        ))
    }

    /// The device vault refused at this start for `refusal`: it holds
    /// nothing and keeps nothing, and leaves no marks. Its anchor, `anchor`,
    /// is never asked.
    #[must_use]
    pub fn refused(refusal: Refusal, marks: Option<PathBuf>, anchor: Box<dyn Holder>) -> Self {
        Self {
            half: Half::Refused(refusal),
            marks,
            decided: false,
            anchor,
            behind: None,
            owed: Owed::default(),
        }
    }

    /// The device vault a pool keeps in `directory`, not opened yet: its
    /// pool's mount had not ended as the keyring started. It holds nothing,
    /// keeps nothing and leaves no marks until it is [`Kept::placed`], which
    /// opens it with `key`, held to `anchor` as [`Kept::open`] holds it.
    #[must_use]
    pub fn unplaced(
        directory: PathBuf,
        key: DeviceVaultKey,
        marks: Option<PathBuf>,
        anchor: Box<dyn Holder>,
    ) -> Self {
        Self {
            half: Half::Unplaced { directory, key },
            marks,
            decided: false,
            anchor,
            behind: None,
            owed: Owed::default(),
        }
    }

    /// Places the device vault where it is now, where it is not placed yet:
    /// opened in its directory where that is on its pool as `pooled` finds
    /// it -- or not there yet, to be told apart ([`Kept::is_undecided`]) --,
    /// held to its anchor as [`Kept::open`] holds it ([`Refusal::Behind`],
    /// [`Refusal::Unanchored`]) --, and refused where it is not: not open
    /// ([`Refusal::NotOpen`]) where the directory is not on its pool, never
    /// kept in memory in its place; unopened ([`Refusal::Unopened`]) where its file did not open, a name
    /// in both halves among the causes, checked against `vault`. Asked by
    /// the start's two units, each ordered after the job of the device
    /// vault's mount; one placed is never placed again. Whether it is placed
    /// by this call.
    pub fn placed(&mut self, pooled: impl Fn(&Path) -> bool, vault: &Vault) -> bool {
        let Half::Unplaced { directory, .. } = &self.half else {
            return false;
        };
        let directory = directory.clone();
        // Refused as not open, unless it opens on its pool: its key taken
        // out of the half it leaves.
        let refused = Half::Refused(Refusal::NotOpen {
            directory: directory.clone(),
        });
        if let Half::Unplaced { key, .. } = std::mem::replace(&mut self.half, refused)
            && pooled(&directory)
        {
            let path = directory.join(FILE);
            let opened = Self::opening(Place::File(path.clone()), key, vault, self.anchor.as_mut());
            let marked = opened.and_then(|(half, behind)| {
                self.half = half;
                self.behind = behind;
                match self.half {
                    Half::Open { .. } => self.opened_marks(),
                    _ => Ok(()),
                }
            });
            if let Err(failure) = marked {
                self.half = Half::Refused(Refusal::Unopened {
                    path,
                    why: atomos_error::said(&failure),
                });
            }
        }
        true
    }

    /// Makes the device vault, empty, where its file was not there as it
    /// was opened: what is asked where its pool's record holds it planned,
    /// once (decision 0033 as amended 2026-12-27). Its first file is
    /// written only where none is there: one that came since it was looked
    /// for is never written over, and the making refused. What there is to
    /// say, for the journal with its priority and message: the vault made,
    /// at info, and a directory that was not synced, as a warning; nothing
    /// where it is open already.
    ///
    /// # Errors
    ///
    /// [`Failure::Refused`] where it is refused -- a loss is never made
    /// good this way --, and what writing the file said: nothing made then,
    /// and refused for this start ([`Refusal::NotMade`]).
    pub fn make(&mut self) -> Result<Vec<Said>, Failure> {
        // Taken out and put back as it turns out: what stands in its place
        // meanwhile is never seen.
        let half = std::mem::replace(
            &mut self.half,
            Half::Refused(Refusal::Lost {
                path: PathBuf::new(),
            }),
        );
        let (half, made) = made_once(half, self.anchor.as_mut(), &mut self.owed);
        self.half = half;
        let said = made?;
        self.opened_marks()?;
        Ok(said)
    }

    /// What the pool's record says, where it holds the device vault made,
    /// or has no entry of it on a pool whose record is there: a device
    /// vault whose file is not there is lost from now on, refused
    /// ([`Refusal::Lost`]). Only one not yet told apart: one that is open
    /// stays open, and one refused stays refused for its own cause.
    /// Whether it is open now.
    pub fn lost(&mut self) -> bool {
        if let Half::Undecided { path, .. } = &self.half {
            self.half = Half::Refused(Refusal::Lost { path: path.clone() });
        }
        matches!(self.half, Half::Open { .. })
    }

    /// The start's verdict, asked by the device vault's gate once the unit
    /// that reads its pool's record had its turn: open, or why it is
    /// refused -- a device vault still not told apart then is not known
    /// ([`Refusal::NotKnown`]): never taken for lost, which only the
    /// record's word says ([`Kept::lost`]). Beside the refusal, whether this
    /// is the first time the verdict is asked, where the caller says it:
    /// once a start.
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
                let refusal = Refusal::NotKnown { path: path.clone() };
                self.half = Half::Refused(refusal.clone());
                Err((refusal, first))
            }
            // Never placed though the gate asked: the keyring places it at
            // the gate's question before it asks this, so only a caller
            // that did not is answered so -- not open, never in memory.
            Half::Unplaced { directory, .. } => {
                let refusal = Refusal::NotOpen {
                    directory: directory.clone(),
                };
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
            Half::Undecided { .. } | Half::Unplaced { .. } | Half::Refused(_) => None,
        }
    }

    /// Why it is refused, where it is.
    #[must_use]
    pub fn refusal(&self) -> Option<&Refusal> {
        match &self.half {
            Half::Refused(refusal) => Some(refusal),
            Half::Open { .. } | Half::Undecided { .. } | Half::Unplaced { .. } => None,
        }
    }

    /// What the keyring's status says once the vault, holding `entries`, is
    /// open, and the device vault is as this is: the claim
    /// `vault:device_vault_kept` reads it. A refusal is named by its
    /// message's name, as the journal says it.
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
            Half::Refused(refusal) => format!(
                "The vault is open, {entries} entries; the device vault is refused at this start \
                 [{}], and what takes from it is held",
                refusal.message().id
            ),
            Half::Undecided { .. } => format!(
                "The vault is open, {entries} entries; the device vault is not there, and this \
                 start says whether it is made"
            ),
            Half::Unplaced { .. } => format!(
                "The vault is open, {entries} entries, and the device vault waits for its pool"
            ),
        }
    }

    /// Whether its file was not there and the start has not yet said
    /// whether it is made or lost.
    #[must_use]
    pub fn is_undecided(&self) -> bool {
        matches!(self.half, Half::Undecided { .. })
    }

    /// Whether it waits for its pool's mount to end, not yet placed
    /// ([`Kept::placed`]).
    #[must_use]
    pub fn is_unplaced(&self) -> bool {
        matches!(self.half, Half::Unplaced { .. })
    }

    /// Why nothing is kept in it nor given from it, where it is not open:
    /// refused, or not yet told apart.
    #[must_use]
    pub fn shut(&self) -> Option<Failure> {
        match &self.half {
            Half::Open { .. } => None,
            Half::Undecided { path, .. } => Some(Failure::Undecided { path: path.clone() }),
            Half::Unplaced { directory, .. } => Some(Failure::Unplaced {
                directory: directory.clone(),
            }),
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
            Half::Undecided { .. } | Half::Unplaced { .. } | Half::Refused(_) => false,
        }
    }

    /// One entry.
    ///
    /// # Errors
    ///
    /// As [`DeviceVault::get`]; [`atomos_vault::Error::Missing`] where it is
    /// not open.
    pub fn get(&self, name: &str) -> Result<Buffer, atomos_vault::Error> {
        match &self.half {
            Half::Open { device_vault, .. } => device_vault.get(name),
            Half::Undecided { .. } | Half::Unplaced { .. } | Half::Refused(_) => {
                Err(atomos_vault::Error::Missing {
                    name: name.to_owned(),
                })
            }
        }
    }

    /// Keeps each of `entries`, a secret by its name -- a name it holds
    /// already as well, whose entry the secret replaces --, written to the
    /// pool before this answers: all of them in one next state, a copy,
    /// written whole and held only once it is.
    ///
    /// # Errors
    ///
    /// What putting one in or writing the file said -- among it
    /// [`Failure::File`] where the directory an earlier keep could not sync
    /// does not sync now, nothing asked of the anchor then: the held state
    /// and the file are then as they were, every entry it was to replace
    /// among them; [`Kept::shut`]'s failure where it is not open.
    /// [`Failure::Unflushed`]
    /// and [`Failure::Unmarked`] alone come after the file is replaced
    /// ([`Failure::is_kept`]): they are kept, written and held then, and
    /// only the directory's sync or a mark is left undone.
    pub fn keep<N: AsRef<str>>(&mut self, entries: &[(N, &Buffer)]) -> Result<(), Failure> {
        let (device_vault, place) = match &mut self.half {
            Half::Open {
                device_vault,
                place,
            } => (device_vault, place),
            Half::Undecided { path, .. } => return Err(Failure::Undecided { path: path.clone() }),
            Half::Unplaced { directory, .. } => {
                return Err(Failure::Unplaced {
                    directory: directory.clone(),
                });
            }
            Half::Refused(refusal) => return Err(Failure::Refused(refusal.clone())),
        };
        let path = match &*place {
            Place::File(path) => Some(path.clone()),
            Place::Memory => None,
        };
        let at = || path.clone().unwrap_or_else(|| PathBuf::from("memory"));
        let next = device_vault
            .with_entries(entries.iter().map(|(name, secret)| (name, *secret)))
            .map_err(|source| Failure::Vault { path: at(), source })?;
        // Anchored before it is written, one count above the counter's: a
        // file whose counter went past it since it was opened is behind,
        // refused from now on.
        if let (Some(path), true) = (&path, self.owed.sync) {
            directory_synced(Name::path(directory_of(path))).map_err(|source| Failure::File {
                path: path.clone(),
                source,
            })?;
            self.owed.sync = false;
        }
        if let (Some(path), Some(owed)) = (&path, self.owed.raise) {
            atomos_tpm::anchor::raised(self.anchor.as_mut(), owed).map_err(|unanchored| {
                Failure::Refused(Refusal::Unanchored {
                    path: path.clone(),
                    why: atomos_error::said(&unanchored),
                })
            })?;
            self.owed.raise = None;
        }
        let anchored = match &path {
            Some(path) => {
                match atomos_tpm::anchor::next(
                    self.anchor.as_mut(),
                    Some(device_vault.anchored()),
                    None,
                ) {
                    Ok(anchored) => Some(anchored),
                    Err(unheld) => {
                        let refusal = Refusal::held(path, &unheld);
                        if matches!(refusal, Refusal::Behind { .. })
                            && let Half::Open { device_vault, .. } =
                                std::mem::replace(&mut self.half, Half::Refused(refusal.clone()))
                        {
                            self.behind = Some(device_vault);
                        }
                        return Err(Failure::Refused(refusal));
                    }
                }
            }
            None => None,
        };
        let next = match anchored {
            Some(anchored) => next.anchored_at(anchored.count),
            None => next,
        };
        let written = match &path {
            Some(path) => replaced(path, &next, Existing::Replaced),
            None => Ok(()),
        };
        let written = match written {
            Err(failure) if !failure.is_kept() => return Err(failure),
            written => written,
        };
        // The file holds the next state: so does the keyring now, and the
        // state before goes, its keys wiped as they go.
        *device_vault = next;
        let raised = match (anchored, &path) {
            (Some(anchored), Some(path)) => raised_after(
                self.anchor.as_mut(),
                (path, &written),
                anchored,
                &mut self.owed,
            ),
            _ => Ok(()),
        };
        let marked = entries
            .iter()
            .try_for_each(|(name, _)| self.mark(name.as_ref()));
        written.and(raised).and(marked)
    }

    /// Takes the device vault refused as behind its anchor again, by the
    /// act `cause` names -- the machine recovered under the administrator's
    /// key that recovers it, never the reader's own finding --: its file
    /// written anew under the counter as it stands, recorded as the begin
    /// of a counter never begun ([`atomos_tpm::anchor::next`]), and opened.
    /// What there is to say: the device vault kept anew, by whose act, as a
    /// warning, and what was left undone beside it. Nothing where it is not
    /// refused as behind: a device vault open, or not placed yet, stays as
    /// it is, and one refused for another cause stays refused.
    ///
    /// # Errors
    ///
    /// [`Failure::Refused`] with its refusal where it is refused for
    /// another cause; what writing the file or reading the anchor said:
    /// it stays refused then.
    pub fn anew(&mut self, cause: &Anew) -> Result<Vec<Said>, Failure> {
        // Refused as behind, with the file it read: a refusal with no file
        // read has nothing to take again, and stays as it is.
        let (path, behind) = match (&self.half, self.behind.take()) {
            (Half::Refused(Refusal::Behind { path, .. }), Some(behind)) => (path.clone(), behind),
            (Half::Refused(refusal), _) => return Err(Failure::Refused(refusal.clone())),
            (Half::Open { .. } | Half::Undecided { .. } | Half::Unplaced { .. }, _) => {
                return Ok(Vec::new());
            }
        };
        let anchored = match atomos_tpm::anchor::next(
            self.anchor.as_mut(),
            Some(behind.anchored()),
            Some(cause),
        ) {
            Ok(anchored) => anchored,
            Err(unheld) => {
                self.behind = Some(behind);
                return Err(Failure::Refused(Refusal::held(&path, &unheld)));
            }
        };
        let next = behind.anchored_at(anchored.count);
        let written = replaced(&path, &next, Existing::Replaced);
        if let Err(failure) = &written
            && !failure.is_kept()
        {
            self.behind = Some(next);
            return written.map(|()| Vec::new());
        }
        let mut said = vec![(
            Priority::Warning,
            &KEYRING_DEVICE_VAULT_KEPT_ANEW,
            format!(
                "the device vault at {} was behind its anchor in the TPM, and is taken again by \
                 {cause}",
                path.display()
            ),
        )];
        let raised = raised_after(
            self.anchor.as_mut(),
            (&path, &written),
            anchored,
            &mut self.owed,
        );
        said_beside(written, &mut said);
        said_beside(raised, &mut said);
        self.half = Half::Open {
            device_vault: next,
            place: Place::File(path),
        };
        self.opened_marks()?;
        Ok(said)
    }

    /// The names it holds; none where it is not open.
    fn names(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        match &self.half {
            Half::Open { device_vault, .. } => Box::new(device_vault.names()),
            Half::Undecided { .. } | Half::Unplaced { .. } | Half::Refused(_) => {
                Box::new(std::iter::empty())
            }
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

/// What the copy at `path` asks of its anchor -- `anchored`, the count it
/// carries -- done once it is `written`: only where it was written whole,
/// its directory synced, so that no counter goes past a copy a power cut
/// could still take back. A copy whose directory's sync failed raises
/// nothing now, and is `owed` its sync: the next write syncs its directory
/// before it reads the anchor, and the next start that reads it raises as
/// it takes it. One the TPM did not raise for is `owed` its raise, done
/// before the next copy.
///
/// # Errors
///
/// [`Failure::Unraised`] where the TPM did not do it: the copy is kept all
/// the same.
fn raised_after(
    anchor: &mut dyn Holder,
    (path, written): (&Path, &Result<(), Failure>),
    anchored: Next,
    owed: &mut Owed,
) -> Result<(), Failure> {
    owed.sync = matches!(written, Err(Failure::Unflushed { .. }));
    written.as_ref().map_or(Ok(()), |&()| {
        atomos_tpm::anchor::raised(anchor, anchored).map_err(|source| {
            owed.raise = Some(anchored);
            Failure::Unraised {
                path: path.to_owned(),
                source: Box::new(source),
            }
        })
    })
}

/// [`Kept::make`] of `half`, its anchor in the TPM held by `anchor`: the
/// half after it, and what there is to say or why it was not made. Its
/// anchor is begun first, where it never was -- so that its first file
/// records a count of the counter's own, one above the begin, and never the
/// begin itself ([`atomos_tpm::anchor::next`]) -- and raised to that count
/// once the file is written. A device vault that could not be made is refused for the
/// rest of this start ([`Refusal::NotMade`]); its pool's record still holds
/// it planned, so the next start makes it. One whose anchor counted past a
/// file never made, or does not read, is refused as its anchor's holder
/// says ([`Refusal::Behind`], [`Refusal::Unanchored`]).
fn made_once(
    half: Half,
    anchor: &mut dyn Holder,
    owed: &mut Owed,
) -> (Half, Result<Vec<Said>, Failure>) {
    let (path, key) = match half {
        Half::Undecided { path, key } => (path, key),
        // Never made before it is placed: the record's word comes after.
        Half::Unplaced { directory, key } => {
            let failure = Failure::Unplaced {
                directory: directory.clone(),
            };
            return (Half::Unplaced { directory, key }, Err(failure));
        }
        Half::Refused(refusal) => return (Half::Refused(refusal.clone()), Err(refusal.into())),
        open @ Half::Open { .. } => return (open, Ok(Vec::new())),
    };
    let unmade = |path: PathBuf, failure: &Failure| {
        Half::Refused(Refusal::NotMade {
            path,
            why: atomos_error::said(failure),
        })
    };
    let anchored = match atomos_tpm::anchor::next(anchor, None, None) {
        Ok(anchored) => anchored,
        Err(unheld) => {
            let refusal = Refusal::held(&path, &unheld);
            return (Half::Refused(refusal.clone()), Err(refusal.into()));
        }
    };
    let device_vault = match DeviceVault::create(key) {
        Ok(device_vault) => device_vault.anchored_at(anchored.count),
        Err(source) => {
            let failure = Failure::Vault {
                path: path.clone(),
                source,
            };
            return (unmade(path, &failure), Err(failure));
        }
    };
    let written = replaced(&path, &device_vault, Existing::Refused);
    if let Err(failure) = &written
        && !failure.is_kept()
    {
        let refused = unmade(path, failure);
        return (refused, written.map(|()| Vec::new()));
    }
    let mut said = vec![(Priority::Info, &KEYRING_DEVICE_VAULT_MADE, made(&path))];
    let raised = raised_after(anchor, (&path, &written), anchored, owed);
    said_beside(written, &mut said);
    said_beside(raised, &mut said);
    (
        Half::Open {
            device_vault,
            place: Place::File(path),
        },
        Ok(said),
    )
}

/// What is said where the device vault at `path` was made: where its
/// pool's record planned it, as planned (decision 0033 as amended
/// 2026-12-27).
fn made(path: &Path) -> String {
    format!(
        "the device vault at {} is made, empty: its pool's record holds it planned and not yet \
         made, which the pool's creation records, so this is the one start that makes it \
         (decision 0033)",
        path.display()
    )
}

/// Writes `device_vault` to `path` so that the file is whole or the old one, and
/// on the disk, its directory too, before this answers
/// ([`atomos_syscall_process::replacement::replace`]). Root's alone. Once
/// this succeeds the file holds `device_vault`; where it fails, the file is as it
/// was. `existing` says what becomes of a file there: replaced by a keep,
/// and refused by the first making, which never writes over one.
fn replaced(path: &Path, device_vault: &DeviceVault, existing: Existing) -> Result<(), Failure> {
    let written = device_vault.written().map_err(|source| Failure::Vault {
        path: path.to_owned(),
        source,
    })?;
    replace(path, Attributes::mode(0o600), existing, |mut file| {
        file.write_all(written.as_bytes())
    })
    .map_err(|source| failed(path, source))
}

/// The device vault's file at `path`, read whole: opened as a vault's file
/// is, through no link at its name and without waiting, and held to being a
/// regular file ([`regular`]) -- a named pipe in its place is refused, never
/// waited on with the start.
fn written(path: &Path) -> Result<String, std::io::Error> {
    let mut written = String::new();
    regular(path)?.read_to_string(&mut written)?;
    Ok(written)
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
fn said_beside(written: Result<(), Failure>, said: &mut Vec<Said>) {
    if let Err(undone) = written {
        said.push(crate::journal::device_vault_write_unfinished(
            atomos_error::said(&undone),
        ));
    }
}

/// The keyring's status as systemd is told it (`STATUS=`): what the vault
/// and its device vault say ([`Kept::status`]), and after it, once the
/// NetworkManager agent said anything, what the agent says
/// (`crate::networkmanager`). Each part has its one writer -- the start's
/// word on the device vault (`crate::decided`) the first, the agent the
/// second -- and each change tells the whole, so that neither part covers
/// the other: `vault:device_vault_kept` reads the first,
/// `vault:known_to_networkmanager` the second, whichever was said last.
/// Kept here, beside [`Kept::status`], whose words are its first part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    vault: String,
    agent: Option<String>,
}

impl Status {
    /// What `vault` says, the agent nothing yet.
    #[must_use]
    pub fn new(vault: String) -> Self {
        Self { vault, agent: None }
    }

    /// The whole, as systemd is told it: the vault's part, and the agent's
    /// after a semicolon where it said anything.
    #[must_use]
    pub fn whole(&self) -> String {
        match &self.agent {
            Some(agent) => format!("{}; {agent}", self.vault),
            None => self.vault.clone(),
        }
    }

    /// The vault's part now `vault`: the whole, where that changed it, to
    /// be told.
    pub fn vault_says(&mut self, vault: String) -> Option<String> {
        (self.vault != vault).then(|| {
            self.vault = vault;
            self.whole()
        })
    }

    /// The agent's part now `agent`: the whole, to be told.
    pub fn agent_says(&mut self, agent: &str) -> String {
        self.agent = Some(agent.to_owned());
        self.whole()
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_journal::Priority;
    use atomos_journal::message::keyring::{
        KEYRING_DEVICE_VAULT_LOST, KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_NOT_KNOWN,
        KEYRING_DEVICE_VAULT_NOT_MADE, KEYRING_DEVICE_VAULT_NOT_OPEN,
        KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
    };
    use atomos_syscall_process::replacement::Unflushed;

    use super::{Failure, Refusal, Status, failed, said_beside};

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
        let mut said = vec![(
            Priority::Info,
            &KEYRING_DEVICE_VAULT_MADE,
            "made".to_owned(),
        )];
        said_beside(Ok(()), &mut said);
        said_beside(Err(unflushed), &mut said);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[1].0, Priority::Warning);
        assert_eq!(said[1].1, &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED);
        assert!(said[1].2.starts_with("the device vault at "), "{said:?}");
    }

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning
    /// over the refusals. Oracle: the coordinator's rulings of 2026-12-29
    /// to the port of vaultkept -- one catalogue message per refusal, told
    /// apart by its name and never by a field (decision 0256); a pool not
    /// open is not a loss, its remedy another; each refusal names the
    /// console as the way in while SSH is held.
    #[test]
    fn each_refusal_is_its_own_message_and_names_the_console() {
        let path = PathBuf::from("/var/lib/atomos-keyring/vault/vault");
        let refusals = [
            (
                Refusal::Lost { path: path.clone() },
                &KEYRING_DEVICE_VAULT_LOST,
                "is lost",
            ),
            (
                Refusal::NotMade {
                    path: path.clone(),
                    why: "the pool is full".to_owned(),
                },
                &KEYRING_DEVICE_VAULT_NOT_MADE,
                "the next start makes it",
            ),
            (
                Refusal::NotOpen {
                    directory: PathBuf::from("/var/lib/atomos-keyring/vault"),
                },
                &KEYRING_DEVICE_VAULT_NOT_OPEN,
                "Bring the pool back",
            ),
            (
                Refusal::NotKnown { path: path.clone() },
                &KEYRING_DEVICE_VAULT_NOT_KNOWN,
                "atomos-device-vault-record.service",
            ),
        ];
        for (refusal, message, says) in &refusals {
            assert_eq!(refusal.message(), *message, "{refusal:?}");
            let text = refusal.to_string();
            assert!(text.contains(says), "{text}");
            assert!(text.contains("reached at its console"), "{text}");
            assert!(text.contains("SSH server"), "{text}");
        }
        // Neither a pool not open nor a record not told is a loss.
        assert!(!refusals[2].0.to_string().contains("lost"));
        assert!(
            refusals[3]
                .0
                .to_string()
                .contains("nothing is taken for lost")
        );
    }

    /// Verifies: REQ-NET-19. Technique: state transition -- the vault's
    /// word and the agent's in either order. Oracle: decision 0032 (the
    /// keyring says NetworkManager took it) and the start's word on the
    /// device vault (D-20261225-0413-3), each said in the one status.
    #[test]
    fn the_status_says_the_vault_s_word_and_the_agent_s_whichever_came_last() {
        let mut status = Status::new("The vault is open, 4 entries".to_owned());
        assert_eq!(status.whole(), "The vault is open, 4 entries");
        let asked = "NetworkManager asks it for its networks' secrets";
        assert_eq!(
            status.agent_says(asked),
            "The vault is open, 4 entries; NetworkManager asks it for its networks' secrets"
        );
        // The device vault made after the agent spoke: the agent's word
        // kept after the vault's new one.
        let made = "The vault is open, 4 entries, and 0 kept on this machine";
        assert_eq!(
            status.vault_says(made.to_owned()),
            Some(format!("{made}; {asked}"))
        );
        // Nothing changed: nothing to tell.
        assert_eq!(status.vault_says(made.to_owned()), None);
        // The agent's next word replaces its last, the vault's kept.
        assert_eq!(
            status.agent_says("the bus ended its connection"),
            format!("{made}; the bus ended its connection")
        );
    }
}
