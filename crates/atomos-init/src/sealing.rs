// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a start made, put on the ESP once `systemd-creds` has
//! sealed it to the TPM (decision 0065): what the unit that seals it,
//! `atomos-ssh-host-key-seal.service`, does after the sealing -- one
//! process, `atomos-init` as a program of the started system
//! ([`crate::boot::KEEP_THE_SEALED_HOST_KEY`]), and the check before the
//! sealing ([`crate::boot::SEALING_ALLOWED`]).
//!
//! **Why one process.** systemd 257 may count a command of a unit with
//! `PrivatePIDs=yes` as done while its process still runs, and starts the
//! unit's next command beside it (roadmap M24.79 as amended 2026-12-28; the
//! study earlydone, rows D6 and D7). Steps that are commands of their own
//! -- the record written, the rename, a sync, the public half taken away
//! -- may then overtake one another: the sealed key before its record, the
//! sync after the rename. Here they are one process's, in one order, so no
//! step can start before the one before it ended. And the process proves
//! itself what it acts on, before it acts ([`proven`]): that PCR 12 still
//! holds noughts -- a PCR is only ever extended, so noughts now were
//! noughts when the key was sealed -- that PID 1 handed no sealed key on at
//! this start and none is on the ESP, whose place a key made at this start
//! never takes (roadmap M4.278, M4.276), that the installation's mark says
//! a key is to be made ([`atomos_init_interface::sealed_key::Kept::mark`]: a key is made at the
//! installation's first start alone, never where one was ever kept), that
//! the start is no version's on trial, and that the
//! credential the sealing left is there, whole, sealed as atomos
//! seals it to the image's PCR public key, as PID 1 holds a key to before
//! it hands it on at the next start ([`crate::sealed_key::held_to_the_policy`]).
//! A sealing counted done before it wrote leaves nothing to put: refused
//! and said, the sealed key on the ESP as it was. `systemd-creds encrypt`
//! writes its output under a name of its own and renames it into place
//! (systemd 257, `src/creds/creds.c`, `WRITE_STRING_FILE_ATOMIC`), so a
//! credential there is whole; and it writes it into the unit's own runtime
//! directory ([`SEALED_NOW`]), which systemd makes as the unit starts and
//! takes away as it stops, and `/run` is gone with every start: a
//! credential there is this start's.
//!
//! **Never over a sealed key.** A start puts a key on the ESP only where
//! none is there: the one replacement refuses a sealed key in its place
//! ([`Existing::Refused`]), whoever wrote it meanwhile, so that no start
//! replaces the machine's identity -- a key that does not open is said and
//! kept (roadmap M4.276, `crate::host_identity`). And never on a start
//! that is not settled ([`crate::esp::trial::Running::settled`]): a version
//! on trial, whose try may be rolled back, never changes what the machine
//! is.
//!
//! **The order** ([`Step::ORDER`]). Cut after any step -- a stop's
//! `SIGKILL`, a power cut -- the ESP keeps no sealed key and the
//! installation's mark, or the new key whole beside its record; a start
//! that finds no key and the mark makes one again, and no key was served
//! before it was sealed (`ssh.service` starts after the sealing,
//! `docs/modules/ssh.md`). A cut between the key put and the mark taken
//! away leaves both: the next start opens the key, and PID 1 takes the
//! mark away then ([`sealed_key::settled`]), so that no later loss of the
//! key reads as a first start. Before the first, what a cut left of a
//! write is taken away ([`swept`]): FAT has no `O_TMPFILE`, so the
//! replacement writes under a name of its own ([`STAGING_PREFIX`]) before
//! it renames, and a cut in between leaves that file.
//!
//! 1. [`Step::Recorded`]: the record of the key put beside its place
//!    ([`crate::host_identity::RECORD`]) -- its public half, PCR 7 and the
//!    storage root key it is sealed under -- first, so that the sealed key
//!    is never on the ESP without it;
//! 2. [`Step::Put`]: the new credential put at the sealed key's place by the
//!    one replacement (§5d rule 52), refused where a sealed key is there:
//!    written beside it, synced, renamed, synced again under its name --
//!    FAT fills a renamed file's entry only when the file is written back --
//!    and the directory synced; FAT renames nothing atomically, and a rename
//!    cut short finds the new file whole;
//! 3. [`Step::Made`]: the installation's mark taken away, and the
//!    directory synced: from here on no start makes a key on this ESP;
//! 4. [`Step::Marked`]: the public half Debian's unit left beside the key
//!    taken away, which the unit's condition asks: a key made at this
//!    start, not sealed yet.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use atomos_init_interface::policy;
use atomos_init_interface::sealed_key::{HOST_KEY, Refusal};
use atomos_syscall_process::replacement::{Attributes, Existing, STAGING_PREFIX, replace};

use crate::esp::trial::Running;
use crate::host_identity::{self, Record};
use crate::sealed_key;

/// PCR 12 as the kernel reads it: what configured this boot from outside
/// the image -- a signed add-on's command line, a credential from the ESP,
/// a command line where Secure Boot is off -- which the stub measured, and
/// noughts at an atomos boot, which measures nothing there.
pub const PCR_12: &str = "/sys/class/tpm/tpm0/pcr-sha256/12";

/// The runtime directory of the unit that seals the host key, below
/// `/run`: made by systemd as the unit starts, and taken away as it stops.
pub const RUNTIME_DIRECTORY: &str = "atomos-ssh-host-key-seal";

/// Where `systemd-creds` writes the credential it sealed at this start:
/// in [`RUNTIME_DIRECTORY`].
pub const SEALED_NOW: &str = "/run/atomos-ssh-host-key-seal/host.tpm";

/// The public half Debian's `sshd-keygen` writes beside a key it made.
pub const PUBLIC: &str = "/run/atomos-ssh-host-key/ssh_host_ed25519_key.pub";

/// The unit that seals a key made at the installation's first start, as
/// the ssh module writes it into an image whose vault keeps no host key,
/// below the root: PID 1 says that no key is made where none is on the ESP
/// only in an image that seals one.
pub const SEALING_UNIT: &str = "etc/systemd/system/atomos-ssh-host-key-seal.service";

/// The places the sealing's last act reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// PCR 12 as the kernel reads it ([`PCR_12`]).
    pub pcr_12: PathBuf,
    /// PCR 7 as the kernel reads it ([`host_identity::PCR_7`]), which the
    /// record says the key was sealed to.
    pub pcr_7: PathBuf,
    /// The TPM's storage root key's public area
    /// ([`host_identity::STORAGE_KEY`]), which the record says the key was
    /// sealed under.
    pub storage_key: PathBuf,
    /// The image's PCR public key, as `atomos-init` handed it on.
    pub policy_key: PathBuf,
    /// Where PID 1 hands on the sealed key it found on the ESP to be opened
    /// ([`atomos_init_interface::sealed_key::Kept::handed`]).
    pub handed: PathBuf,
    /// The credential the sealing left at this start ([`SEALED_NOW`]).
    pub sealed_now: PathBuf,
    /// The sealed key on the ESP, which PID 1 hands on at the next start.
    pub sealed: PathBuf,
    /// The record beside it ([`host_identity::RECORD`]).
    pub record: PathBuf,
    /// The installation's mark that a key is to be made
    /// ([`atomos_init_interface::sealed_key::Kept::mark`]).
    pub mark: PathBuf,
    /// The public half of the key made at this start ([`PUBLIC`]).
    pub public: PathBuf,
    /// What PID 1 left of the record beside a sealed key it handed on
    /// ([`host_identity::RECORDED`]).
    pub recorded: PathBuf,
    /// The root the boot is read under ([`Running::of`]): `/` on a
    /// machine.
    pub root: PathBuf,
}

impl Places {
    /// The host key under `/run` whose public half is [`Places::public`]:
    /// where an opened key, and one Debian's unit made, lies.
    #[must_use]
    pub fn key(&self) -> PathBuf {
        self.public.with_extension("")
    }

    /// The running machine's: its ESP mounted at
    /// [`crate::esp::RUNNING_AT`], the policy key where PID 1 handed it on.
    #[must_use]
    pub fn running() -> Self {
        let esp = Path::new(crate::esp::RUNNING_AT);
        Self {
            pcr_12: PathBuf::from(PCR_12),
            pcr_7: PathBuf::from(host_identity::PCR_7),
            storage_key: PathBuf::from(host_identity::STORAGE_KEY),
            policy_key: Path::new("/")
                .join(policy::TO)
                .join(atomos_image_names::policy::KEY),
            handed: Path::new("/").join(HOST_KEY.handed),
            sealed_now: PathBuf::from(SEALED_NOW),
            sealed: esp.join(HOST_KEY.sealed),
            record: esp.join(host_identity::RECORD),
            mark: esp.join(HOST_KEY.mark),
            public: PathBuf::from(PUBLIC),
            recorded: Path::new("/").join(host_identity::RECORDED),
            root: PathBuf::from("/"),
        }
    }

    /// What [`host_identity::Unopened::read`] reads of these.
    #[must_use]
    pub fn identity(&self) -> host_identity::Places {
        host_identity::Places {
            pcr_7: self.pcr_7.clone(),
            pcr_12: self.pcr_12.clone(),
            storage_key: self.storage_key.clone(),
            recorded: self.recorded.clone(),
        }
    }
}

atomos_error::error! {
    /// Why no host key is sealed at this boot, which the sealing's check says
    /// before the sealing and its last act again before it acts: the key made
    /// at this start is never served unsealed.
    #[derive(Debug)]
    pub enum Unsealable {
        /// PCR 12 is not there: the machine has no TPM.
        #[error(
            "this machine has no TPM to seal its SSH host key to: the key made at this start is not \
             sealed, and the machine offers no SSH"
        )]
        NoTpm {
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// PCR 12 is there and cannot be read.
        #[error(
            "PCR 12 cannot be read at {}, so the SSH host key made at this start is not sealed, and \
             the machine offers no SSH",
            pcr_12.display()
        )]
        Unread {
            /// Where it was read.
            pcr_12: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// PCR 12 holds anything but noughts: a key sealed to it would open
        /// only at a boot configured from outside the image as this one was.
        #[error(
            "PCR 12 holds {value}, not noughts: this boot configured the kernel from outside its \
             image, and the SSH host key is not sealed to it (decision 0065), so the machine offers \
             no SSH; a start without a command line, add-on or credential from outside its image \
             seals one"
        )]
        Configured {
            /// What PCR 12 holds, as the kernel says it.
            value: String,
        },
    }
}

/// Whether a host key may be sealed at this boot: PCR 12, read at
/// `pcr_12`, holds noughts alone.
///
/// # Errors
///
/// [`Unsealable::NoTpm`] where PCR 12 is not there,
/// [`Unsealable::Unread`] where it cannot be read, and
/// [`Unsealable::Configured`] where it holds anything but noughts.
pub fn allowed(pcr_12: &Path) -> Result<(), Unsealable> {
    let read = std::fs::read(pcr_12).map_err(|why| {
        if why.kind() == io::ErrorKind::NotFound {
            Unsealable::NoTpm { why }
        } else {
            Unsealable::Unread {
                pcr_12: pcr_12.to_owned(),
                why,
            }
        }
    })?;
    let value = read.strip_suffix(b"\n").unwrap_or(&read);
    if !value.is_empty() && value.iter().all(|digit| *digit == b'0') {
        Ok(())
    } else {
        Err(Unsealable::Configured {
            value: String::from_utf8_lossy(value).into_owned(),
        })
    }
}

atomos_error::error! {
    /// Why the sealing's last act put nothing on the ESP, or stopped on its
    /// way: each said with what stays as it was.
    #[derive(Debug)]
    pub enum Failure {
        /// The boot is one no key is sealed at.
        #[error(transparent)]
        Unsealable(#[from] Unsealable),
        /// PID 1 handed a sealed key on at this start: that one is the
        /// machine's, opened or not.
        #[error(
            "PID 1 handed the sealed key on at this start ({}): that key is the machine's, opened or \
             not, and stays as it was; the key made at this start is not sealed in its place", .0.display()
        )]
        Handed(PathBuf),
        /// Whether PID 1 handed a sealed key on cannot be told: not shown to be
        /// absent, so taken as there.
        #[error(
            "whether PID 1 handed the sealed key on at this start cannot be told at {}, so the key \
             made at this start is not sealed, and the sealed key stays as it was",
            path.display()
        )]
        HandedUnknown {
            /// Where PID 1 hands it on.
            path: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// A sealed key is on the ESP: the machine's, opened or not, which no
        /// start replaces.
        #[error(
            "a sealed key is on the ESP at {}: no start replaces it -- one that does not open is said \
             and kept -- and the key made at this start is not sealed", .0.display()
        )]
        Kept(PathBuf),
        /// Whether a sealed key is on the ESP cannot be told: not shown to be
        /// absent, so taken as there.
        #[error(
            "whether a sealed key is on the ESP cannot be told at {}, so the key made at this start \
             is not sealed",
            path.display()
        )]
        KeptUnknown {
            /// The sealed key's place.
            path: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// The start may not change what the machine is.
        #[error(
            "{0}, and such a start changes nothing of what the machine is: the key made at this start \
             is not sealed, and the machine offers no SSH until a start not on trial seals one"
        )]
        Unsettled(Running),
        /// The sealing left no credential: it has not finished, or it failed.
        #[error(
            "the sealing left no credential at {}: systemd-creds has not finished, or sealed \
             nothing, and the sealed key stays as it was", .0.display()
        )]
        NothingSealed(PathBuf),
        /// The credential the sealing left is none PID 1 would hand on.
        #[error(
            "the credential the sealing left at {} is refused, and the sealed key stays as it was",
            path.display()
        )]
        Refused {
            /// The credential.
            path: PathBuf,
            /// Why.
            #[source]
            refusal: Refusal,
        },
        /// What the record of the key says could not be read: the public half,
        /// or a PCR.
        #[error(
            "{} could not be read for the record of the key, so the key made at this start is not \
             sealed",
            path.display()
        )]
        Unread {
            /// What was read.
            path: PathBuf,
            /// What the kernel said, or what it held.
            #[source]
            why: io::Error,
        },
        /// What a cut left of a write could not be taken away.
        #[error(
            "what a sealing cut short left in {} could not be taken away, and the sealed key stays as \
             it was",
            directory.display()
        )]
        NotSwept {
            /// The sealed key's directory.
            directory: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// The record of the key could not be put beside its place.
        #[error(
            "the record of the key could not be put at {}, and the key made at this start is not \
             sealed",
            record.display()
        )]
        NotRecorded {
            /// The record's place.
            record: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// The new credential could not be put in place.
        #[error(
            "the new key could not be put at {}, and is not sealed",
            sealed.display()
        )]
        NotPut {
            /// The sealed key's place.
            sealed: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// The installation's mark is not on the ESP: a key is made at the
        /// installation's first start alone, never where one was ever kept.
        #[error(
            "the installation's mark that a key is to be made is not at {}: no start but the \
             installation's first makes a key, and the key made at this start is not sealed", .0.display()
        )]
        Unmarked(PathBuf),
        /// Whether the installation's mark is on the ESP cannot be told.
        #[error(
            "whether the installation's mark that a key is to be made is at {} cannot be told, so the \
             key made at this start is not sealed",
            path.display()
        )]
        UnmarkedUnknown {
            /// The mark's place.
            path: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// The installation's mark could not be taken away once the key was
        /// put.
        #[error(
            "the key is sealed at {}, and the installation's mark at {} could not be taken away: \
             the next start that opens the key takes it away",
            sealed.display(),
            mark.display()
        )]
        NotMade {
            /// The sealed key.
            sealed: PathBuf,
            /// The mark.
            mark: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
        /// A step stopped where a record lay without its sealed key: the key
        /// the record named is said with the failure, as the record may
        /// already name the key made at this start (D-20261227-1526-11).
        #[error(
            "the installation's mark and no sealed SSH host key were on the ESP at this start, and \
             the record left at {} {lost}",
            record.display()
        )]
        Lost {
            /// Where the record lay.
            record: PathBuf,
            /// What it said of the key it named.
            lost: Lost,
            /// Why the step stopped.
            #[source]
            failure: Box<Failure>,
        },
        /// The public half could not be taken away.
        #[error(
            "the key is sealed at {}, and its public half at {} could not be taken away",
            sealed.display(),
            public.display()
        )]
        NotMarked {
            /// The sealed key.
            sealed: PathBuf,
            /// The public half.
            public: PathBuf,
            /// What the kernel said.
            #[source]
            why: io::Error,
        },
    }
}

/// A credential the sealing left at this start, proven to be put on the
/// ESP ([`proven`]), with its record: what each [`Step`] is given, so that
/// no step acts on one unproven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// The credential as `systemd-creds` wrote it: sealed to the TPM, so
    /// no secret.
    written: Vec<u8>,
    /// Its record: its public half, and the state it is sealed in.
    record: Record,
}

/// The credential the sealing left at `places`, proven to be put on the
/// ESP: no sealed key handed on at this start, and a credential there --
/// both asked first, as each holds whatever the TPM and PCR 12: what a
/// sealing counted done before it wrote leaves is said as that on every
/// machine, the sealing unit's first command having said the rest --; no
/// sealed key on the ESP, the installation's mark there, and a start that
/// may change what the machine is ([`Running::settled`]); then PCR 12
/// noughts ([`allowed`]), the
/// credential sealed as atomos seals it to the image's PCR public key, and
/// its record read: the public half without its comment, PCR 7, and the
/// storage root key where systemd left it.
///
/// # Errors
///
/// [`Failure::Handed`] where PID 1 handed a sealed key on,
/// [`Failure::HandedUnknown`] where that cannot be told,
/// [`Failure::NothingSealed`] where no credential is there,
/// [`Failure::Kept`] where a sealed key is on the ESP,
/// [`Failure::KeptUnknown`] where that cannot be told,
/// [`Failure::Unmarked`] where the installation's mark is not there,
/// [`Failure::UnmarkedUnknown`] where that cannot be told,
/// [`Failure::Unsettled`] where the start is on trial, a counted one of
/// Setup's where the command line reads, or not
/// known, [`Failure::Unsealable`], [`Failure::Refused`] where the
/// credential cannot be read or is not sealed so, and [`Failure::Unread`]
/// where the public half or PCR 7 does not read.
pub fn proven(places: &Places) -> Result<Proven, Failure> {
    match std::fs::symlink_metadata(&places.handed) {
        Err(why) if why.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => return Err(Failure::Handed(places.handed.clone())),
        // Not shown to be absent: refused as though it were there.
        Err(why) => {
            return Err(Failure::HandedUnknown {
                path: places.handed.clone(),
                why,
            });
        }
    }
    let refused = |refusal| Failure::Refused {
        path: places.sealed_now.clone(),
        refusal,
    };
    let credential = sealed_key::read(&places.sealed_now)
        .map_err(refused)?
        .ok_or_else(|| Failure::NothingSealed(places.sealed_now.clone()))?;
    no_sealed_key(places)?;
    match std::fs::symlink_metadata(&places.mark) {
        Ok(_) => {}
        Err(why) if why.kind() == io::ErrorKind::NotFound => {
            return Err(Failure::Unmarked(places.mark.clone()));
        }
        Err(why) => {
            return Err(Failure::UnmarkedUnknown {
                path: places.mark.clone(),
                why,
            });
        }
    }
    let running = Running::of(&places.root);
    if !running.settled() {
        return Err(Failure::Unsettled(running));
    }
    allowed(&places.pcr_12)?;
    sealed_key::held_to_the_policy(&credential, &places.policy_key).map_err(refused)?;
    Ok(Proven {
        written: credential,
        record: recorded(places)?,
    })
}

/// That no sealed key is at `places`' sealed key's place.
///
/// # Errors
///
/// [`Failure::Kept`] where one is, [`Failure::KeptUnknown`] where that
/// cannot be told.
fn no_sealed_key(places: &Places) -> Result<(), Failure> {
    match std::fs::symlink_metadata(&places.sealed) {
        Err(why) if why.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Failure::Kept(places.sealed.clone())),
        Err(why) => Err(Failure::KeptUnknown {
            path: places.sealed.clone(),
            why,
        }),
    }
}

/// The record of the key made at this start, read at `places`.
fn recorded(places: &Places) -> Result<Record, Failure> {
    let unread = |path: &Path, why| Failure::Unread {
        path: path.to_owned(),
        why,
    };
    let invalid = |path: &Path, what: &str| {
        unread(
            path,
            io::Error::new(io::ErrorKind::InvalidData, format!("it holds no {what}")),
        )
    };
    let public =
        std::fs::read_to_string(&places.public).map_err(|why| unread(&places.public, why))?;
    // Its type and its key; the comment after them, `root@` and the name
    // of the start's moment, is no part of what it is.
    let key = public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let pcr_7 = std::fs::read_to_string(&places.pcr_7).map_err(|why| unread(&places.pcr_7, why))?;
    let pcr_7 = atomos_hexadecimal::decode_either_case::<[u8; 32]>(pcr_7.trim_end())
        .ok()
        .ok_or_else(|| invalid(&places.pcr_7, "SHA-256 digest"))?;
    let storage_key = match std::fs::read(&places.storage_key) {
        Ok(storage_key) => Some(storage_key),
        Err(why) if why.kind() == io::ErrorKind::NotFound => None,
        Err(why) => return Err(unread(&places.storage_key, why)),
    };
    let record = Record {
        key,
        pcr_7,
        storage_key,
    };
    // Held to the form a start reads it in, so that none is put that a
    // start would not read.
    Record::read(record.to_text().as_bytes()).map_err(|_| invalid(&places.public, "SSH public key"))
}

/// A step of the sealing's last act, in [`Step::ORDER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The record of the key put beside its place.
    Recorded,
    /// The new credential put at the sealed key's place.
    Put,
    /// The installation's mark taken away: no start makes a key here again.
    Made,
    /// The public half of the key made at this start taken away.
    Marked,
}

impl Step {
    /// The order the steps are taken in, the one [`keep`] takes.
    pub const ORDER: [Self; 4] = [Self::Recorded, Self::Put, Self::Made, Self::Marked];

    /// This step taken at `places` with `proven`: whether it changed
    /// anything -- the record put, the credential put, the mark or the
    /// public half taken away -- or found it done.
    ///
    /// # Errors
    ///
    /// [`Failure::NotRecorded`], [`Failure::NotPut`], [`Failure::NotMade`]
    /// or [`Failure::NotMarked`], by the step, where the file system refused,
    /// and [`Failure::Kept`] where a sealed key is in the new one's place.
    pub fn take(self, places: &Places, proven: &Proven) -> Result<bool, Failure> {
        match self {
            // A record a sealing cut short left, of a key never put, is
            // replaced: no sealed key is there to have it -- asked again
            // here, as one put there since the act looked keeps its record.
            Self::Recorded => no_sealed_key(places).and_then(|()| {
                replace(
                    &places.record,
                    Attributes::masked(0o600),
                    Existing::Replaced,
                    |mut file| file.write_all(proven.record.to_text().as_bytes()),
                )
                .map(|()| true)
                .map_err(|why| Failure::NotRecorded {
                    record: places.record.clone(),
                    why,
                })
            }),
            Self::Put => match replace(
                &places.sealed,
                Attributes::masked(0o600),
                Existing::Refused,
                |mut file| file.write_all(&proven.written),
            ) {
                Ok(()) => Ok(true),
                Err(why) if why.kind() == io::ErrorKind::AlreadyExists => {
                    Err(Failure::Kept(places.sealed.clone()))
                }
                Err(why) => Err(Failure::NotPut {
                    sealed: places.sealed.clone(),
                    why,
                }),
            },
            Self::Made => sealed_key::unmarked(&places.mark).map_err(|why| Failure::NotMade {
                sealed: places.sealed.clone(),
                mark: places.mark.clone(),
                why,
            }),
            Self::Marked => match std::fs::remove_file(&places.public) {
                Ok(()) => Ok(true),
                Err(why) if why.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(why) => Err(Failure::NotMarked {
                    sealed: places.sealed.clone(),
                    public: places.public.clone(),
                    why,
                }),
            },
        }
    }
}

/// What a write cut short left beside the sealed key at `places` taken
/// away: every file of the sealed key's directory whose name begins with
/// [`STAGING_PREFIX`], which no reader takes for a key; whether there was
/// one.
///
/// # Errors
///
/// [`Failure::NotSwept`] where the directory cannot be read or such a file
/// cannot be taken away.
pub fn swept(places: &Places) -> Result<bool, Failure> {
    let directory = places.sealed.parent().unwrap_or(Path::new("/"));
    let failed = |why| Failure::NotSwept {
        directory: directory.to_owned(),
        why,
    };
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        // No directory, nothing left in it: the put says why it fails.
        Err(why) if why.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(why) => return Err(failed(why)),
    };
    let mut any = false;
    for entry in entries {
        let entry = entry.map_err(failed)?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(STAGING_PREFIX.as_bytes())
        {
            std::fs::remove_file(entry.path()).map_err(failed)?;
            any = true;
        }
    }
    Ok(any)
}

/// What the sealing's last act did: the key sealed at this start kept,
/// its record beside it, said with its public half -- and, where a record
/// lay at its place without a sealed key, the key that record named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Where the key is sealed.
    pub sealed: PathBuf,
    /// Where its record is.
    pub record: PathBuf,
    /// The public half of the key sealed: its type and its key in base64.
    pub key: String,
    /// What a record left without its key said, where one lay there.
    pub lost: Option<Lost>,
}

/// A record found at its place with no sealed key beside it, where the
/// installation's mark says no key was kept yet: the record of a key a
/// first start's sealing never put, cut between its record and its key --
/// or, where someone who held the disk took the machine's key away and put
/// the mark back, the key the machine had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lost {
    /// The key the record names, its public half.
    Named(String),
    /// The record did not read: why.
    Unread(String),
}

impl std::fmt::Display for Lost {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Named(old) => write!(out, "names {old}"),
            Self::Unread(why) => write!(
                out,
                "does not read ({why}), so the key it named is not known"
            ),
        }
    }
}

impl std::fmt::Display for Kept {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (sealed, record, new) = (self.sealed.display(), self.record.display(), &self.key);
        match &self.lost {
            None => write!(
                out,
                "the SSH host key made at this start, {new}, is sealed at {sealed}, its record \
                 beside it at {record}"
            ),
            Some(old) => {
                write!(
                    out,
                    "the installation's mark and no sealed SSH host key were on the ESP at this \
                     start, and the record left at {record} {old}: the key made at this start, \
                     {new}, is sealed at {sealed}, its record beside it. Where the sealing of the \
                     machine's first start was cut before it put the key that record names, that \
                     key was never served; where it was not, someone who held the disk took the \
                     machine's key away and put the installation's mark back, and a client that \
                     knew this machine is shown another identity"
                )
            }
        }
    }
}

/// The sealing's last act at `places`: the credential [`proven`], a record
/// left without its key read, what a cut left [`swept`], then every
/// [`Step`] in [`Step::ORDER`], each after the one before ended.
///
/// # Errors
///
/// Those of [`proven`] and of [`swept`],
/// before the ESP changed, and of [`Step::take`], where a step stopped: the
/// ESP then keeps no sealed key, or the new one -- within
/// [`Failure::Lost`], naming the lost key, where a record lay without its
/// key.
pub fn keep(places: &Places) -> Result<Kept, Failure> {
    let proven = proven(places)?;
    let lost = match Record::at(&places.record) {
        Ok(None) => None,
        // The record of this very key: a keep of this start's cut after
        // its record, taken again -- nothing lost.
        Ok(Some(record)) if record.key == proven.record.key => None,
        Ok(Some(record)) => Some(Lost::Named(record.key)),
        Err(why) => Some(Lost::Unread(atomos_error::said(&why))),
    };
    swept(places)?;
    for step in Step::ORDER {
        step.take(places, &proven).map_err(|failure| match &lost {
            Some(lost) => Failure::Lost {
                record: places.record.clone(),
                lost: lost.clone(),
                failure: Box::new(failure),
            },
            None => failure,
        })?;
    }
    Ok(Kept {
        sealed: places.sealed.clone(),
        record: places.record.clone(),
        key: proven.record.key,
        lost,
    })
}

/// What a start did with the sealed host key PID 1 handed on, as the
/// unit that opened it says once it stopped: opened into its place under
/// `/run` -- the key there without the public half Debian's unit writes
/// beside one it makes -- or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opening {
    /// The key is in place: the machine serves it.
    Opened,
    /// No key is in place: the sealed key did not open at this start, or
    /// its opening was cut -- systemd 257 may count `systemd-creds` done
    /// while it still opens and stop the unit under it (roadmap M24.79) --
    /// and nothing made one in its place (roadmap M4.278): why is
    /// [`crate::host_identity::Unopened`]'s.
    NotOpened,
}

impl Opening {
    /// Whether the key is in place at `places` ([`Places::key`]).
    #[must_use]
    pub fn at(places: &Places) -> Self {
        if std::fs::symlink_metadata(places.key()).is_ok() {
            Self::Opened
        } else {
            Self::NotOpened
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{PCR_12, PUBLIC, Places, RUNTIME_DIRECTORY};

    #[test]
    fn the_running_machine_s_places_are_the_esp_s_and_the_handed_policy_s() {
        let places = Places::running();
        assert_eq!(places.sealed, Path::new("/efi/EFI/ATOMOS/ssh/host.tpm"));
        assert_eq!(places.record, Path::new("/efi/EFI/ATOMOS/ssh/host.rec"));
        assert_eq!(places.mark, Path::new("/efi/EFI/ATOMOS/ssh/host.new"));
        assert_eq!(places.pcr_7, Path::new("/sys/class/tpm/tpm0/pcr-sha256/7"));
        assert_eq!(
            places.storage_key,
            Path::new("/run/systemd/tpm2-srk-public-key.tpm2b_public")
        );
        assert_eq!(places.root, Path::new("/"));
        assert_eq!(
            places.policy_key,
            Path::new("/run/systemd/tpm2-pcr-public-key.pem")
        );
        assert_eq!(
            places.handed,
            Path::new("/run/atomos-init/ssh-host-key.tpm")
        );
        assert_eq!(
            places.sealed_now,
            Path::new("/run").join(RUNTIME_DIRECTORY).join("host.tpm")
        );
        assert_eq!(places.pcr_12, Path::new(PCR_12));
        assert_eq!(places.public, Path::new(PUBLIC));
    }
}
