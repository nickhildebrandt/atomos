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
//! -- a sync, the old key set aside, the rename, a sync, the public half
//! taken away -- may then overtake one another: the rename before the copy
//! that sets the old key aside, the sync after the rename. Here they are
//! one process's, in one order, so no step can start before the one before
//! it ended. And the process proves itself what it acts on, before it acts
//! ([`proven`]): that PCR 12 still holds noughts -- a PCR is only ever
//! extended, so noughts now were noughts when the key was sealed -- that
//! PID 1 handed no sealed key on at this start, whose place a key made at
//! this start never takes (roadmap M4.278: a start that did not open the
//! machine's key serves one of its own, never kept), and that the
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
//! **The order** ([`Step::ORDER`]). Cut after any step -- a stop's
//! `SIGKILL`, a power cut -- the ESP keeps the old sealed key or the new,
//! never none, and what is set aside is a whole key or nothing. Before the
//! first, what a cut left of a write is taken away ([`swept`]): FAT has no
//! `O_TMPFILE`, so the replacement writes under a name of its own
//! ([`STAGING_PREFIX`]) before it renames, and a cut in between leaves that
//! file.
//!
//! 1. [`Step::SetAside`]: the sealed key a new one replaces copied to
//!    [`REPLACED`] where nothing is set aside yet, never written over
//!    ([`Existing::Refused`]) -- the first key replaced is kept, so that
//!    opens that fail again and again keep the machine's first identity,
//!    and the administrator takes it away where the change was real;
//! 2. [`Step::Put`]: the new credential put at the sealed key's place by the
//!    one replacement (§5d rule 52): written beside it, synced, renamed
//!    over it, the directory synced -- FAT renames nothing atomically, and
//!    a rename cut short finds the new file whole;
//! 3. [`Step::Marked`]: the public half Debian's unit left beside the key
//!    taken away, which the unit's condition asks: a key made at this
//!    start, not sealed yet.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Attributes, Existing, STAGING_PREFIX, replace};

use crate::sealed_key::{self, Refusal};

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

/// Where the sealed key a new one replaced is set aside on the ESP, below
/// where the running machine mounts it: the first one replaced, an
/// eight-and-three name beside [`sealed_key::HOST_KEY`]'s.
pub const REPLACED: &str = "EFI/atomos/ssh/host.old";

/// The public half Debian's `sshd-keygen` writes beside a key it made.
pub const PUBLIC: &str = "/etc/ssh/ssh_host_ed25519_key.pub";

/// The places the sealing's last act reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// PCR 12 as the kernel reads it ([`PCR_12`]).
    pub pcr_12: PathBuf,
    /// The image's PCR public key, as `atomos-init` handed it on.
    pub policy_key: PathBuf,
    /// Where PID 1 hands on the sealed key it found on the ESP to be opened
    /// ([`sealed_key::Kept::handed`]).
    pub handed: PathBuf,
    /// The credential the sealing left at this start ([`SEALED_NOW`]).
    pub sealed_now: PathBuf,
    /// The sealed key on the ESP, which PID 1 hands on at the next start.
    pub sealed: PathBuf,
    /// Where the sealed key a new one replaced is set aside ([`REPLACED`]).
    pub replaced: PathBuf,
    /// The public half of the key made at this start ([`PUBLIC`]).
    pub public: PathBuf,
}

impl Places {
    /// The host key in `/etc/ssh` whose public half is [`Places::public`]:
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
            policy_key: Path::new("/")
                .join(crate::policy::TO)
                .join(crate::policy::FILES[1]),
            handed: Path::new("/").join(sealed_key::HOST_KEY.handed),
            sealed_now: PathBuf::from(SEALED_NOW),
            sealed: esp.join(sealed_key::HOST_KEY.sealed),
            replaced: esp.join(REPLACED),
            public: PathBuf::from(PUBLIC),
        }
    }
}

/// Why no host key is sealed at this boot, which the sealing's check says
/// before the sealing and its last act again before it acts: the key made
/// at this start lasts until the machine stops.
#[derive(Debug, thiserror::Error)]
pub enum Unsealable {
    /// PCR 12 is not there: the machine has no TPM.
    #[error("this machine has no TPM to seal its SSH host key to: the key lasts until it stops")]
    NoTpm {
        /// What the kernel said.
        #[source]
        why: io::Error,
    },
    /// PCR 12 is there and cannot be read.
    #[error(
        "PCR 12 cannot be read at {}, so the SSH host key is not sealed: it lasts until the \
         machine stops",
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
         image, and the SSH host key is not sealed to it (decision 0065): it lasts until the \
         machine stops"
    )]
    Configured {
        /// What PCR 12 holds, as the kernel says it.
        value: String,
    },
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

/// Why the sealing's last act put nothing on the ESP, or stopped on its
/// way: each said with what stays as it was.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The boot is one no key is sealed at.
    #[error(transparent)]
    Unsealable(#[from] Unsealable),
    /// PID 1 handed a sealed key on at this start: that one is the
    /// machine's, opened or not.
    #[error(
        "PID 1 handed the sealed key on at this start ({}): that key is the machine's, opened or \
         not, and stays as it was; the key made at this start is not sealed in its place",
        .0.display()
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
    /// The sealing left no credential: it has not finished, or it failed.
    #[error(
        "the sealing left no credential at {}: systemd-creds has not finished, or sealed \
         nothing, and the sealed key stays as it was",
        .0.display()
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
    /// The sealed key a new one replaces could not be set aside.
    #[error(
        "the sealed key at {} could not be set aside at {}; it stays as it was, and the new key is \
         not sealed",
        sealed.display(),
        replaced.display()
    )]
    NotSetAside {
        /// The sealed key.
        sealed: PathBuf,
        /// Where it was to be set aside.
        replaced: PathBuf,
        /// What the kernel said.
        #[source]
        why: io::Error,
    },
    /// The new credential could not be put in place.
    #[error(
        "the new key could not be put at {}, and the sealed key there stays as it was",
        sealed.display()
    )]
    NotPut {
        /// The sealed key's place.
        sealed: PathBuf,
        /// What the kernel said.
        #[source]
        why: io::Error,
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

/// A credential the sealing left at this start, proven to be put on the
/// ESP ([`proven`]): what each [`Step`] is given, so that no step acts on
/// one unproven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// The credential as `systemd-creds` wrote it: sealed to the TPM, so
    /// no secret.
    written: Vec<u8>,
}

/// The credential the sealing left at `places`, proven to be put on the
/// ESP: no sealed key handed on at this start, and a credential there --
/// both asked first, as each holds whatever the TPM and PCR 12: what a
/// sealing counted done before it wrote leaves is said as that on every
/// machine, the sealing unit's first command having said the rest --, then
/// PCR 12 noughts ([`allowed`]) and the credential sealed as atomos seals
/// it to the image's PCR public key.
///
/// # Errors
///
/// [`Failure::Unsealable`], [`Failure::Handed`] where PID 1 handed a sealed
/// key on, [`Failure::HandedUnknown`] where that cannot be told,
/// [`Failure::NothingSealed`] where no credential is there, and
/// [`Failure::Refused`] where it cannot be read or is not sealed so.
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
    allowed(&places.pcr_12)?;
    sealed_key::held_to_the_policy(&credential, &places.policy_key).map_err(refused)?;
    Ok(Proven {
        written: credential,
    })
}

/// A step of the sealing's last act, in [`Step::ORDER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The sealed key a new one replaces set aside, where nothing is yet.
    SetAside,
    /// The new credential put at the sealed key's place.
    Put,
    /// The public half of the key made at this start taken away.
    Marked,
}

impl Step {
    /// The order the steps are taken in, the one [`keep`] takes.
    pub const ORDER: [Self; 3] = [Self::SetAside, Self::Put, Self::Marked];

    /// This step taken at `places` with `proven`: whether it changed
    /// anything -- a key set aside, the credential put, the public half
    /// taken away -- or found it done.
    ///
    /// # Errors
    ///
    /// [`Failure::NotSetAside`], [`Failure::NotPut`] or
    /// [`Failure::NotMarked`], by the step, where the file system refused.
    pub fn take(self, places: &Places, proven: &Proven) -> Result<bool, Failure> {
        match self {
            Self::SetAside => set_aside(places),
            Self::Put => replace(
                &places.sealed,
                Attributes::masked(0o600),
                Existing::Replaced,
                |mut file| file.write_all(&proven.written),
            )
            .map(|()| true)
            .map_err(|why| Failure::NotPut {
                sealed: places.sealed.clone(),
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

/// [`Step::SetAside`]: the sealed key copied to [`Places::replaced`] where
/// there is one and nothing is set aside, never over a key set aside
/// before -- also not one set aside meanwhile -- and the sealed key left
/// in place, so that a cut leaves it where it was.
fn set_aside(places: &Places) -> Result<bool, Failure> {
    let failed = |why| Failure::NotSetAside {
        sealed: places.sealed.clone(),
        replaced: places.replaced.clone(),
        why,
    };
    let mut sealed = match File::open(&places.sealed) {
        Ok(sealed) => sealed,
        Err(why) if why.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(why) => return Err(failed(why)),
    };
    match std::fs::symlink_metadata(&places.replaced) {
        Ok(_) => return Ok(false),
        Err(why) if why.kind() == io::ErrorKind::NotFound => {}
        Err(why) => return Err(failed(why)),
    }
    match replace(
        &places.replaced,
        Attributes::masked(0o600),
        Existing::Refused,
        |mut file| io::copy(&mut sealed, &mut file).map(|_| ()),
    ) {
        Ok(()) => Ok(true),
        Err(why) if why.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(why) => Err(failed(why)),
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

/// What the sealing's last act did: the key sealed at this start kept, and
/// whether the sealed key it replaced was set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Where the key is sealed.
    pub sealed: PathBuf,
    /// Where the key it replaced was set aside, where it was.
    pub set_aside: Option<PathBuf>,
}

impl std::fmt::Display for Kept {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sealed = self.sealed.display();
        match &self.set_aside {
            Some(replaced) => write!(
                out,
                "the SSH host key made at this start is sealed at {sealed}, and the sealed key it \
                 replaced is set aside at {}",
                replaced.display()
            ),
            None => write!(
                out,
                "the SSH host key made at this start is sealed at {sealed}"
            ),
        }
    }
}

/// The sealing's last act at `places`: the credential [`proven`], what a
/// cut left [`swept`], then every [`Step`] in [`Step::ORDER`], each after
/// the one before ended.
///
/// # Errors
///
/// Those of [`proven`] and [`swept`], before the sealed key changed, and
/// of [`Step::take`], where a step stopped: the ESP's sealed key then the
/// old or the new.
pub fn keep(places: &Places) -> Result<Kept, Failure> {
    let proven = proven(places)?;
    swept(places)?;
    let mut set_aside = None;
    for step in Step::ORDER {
        if step.take(places, &proven)? && step == Step::SetAside {
            set_aside = Some(places.replaced.clone());
        }
    }
    Ok(Kept {
        sealed: places.sealed.clone(),
        set_aside,
    })
}

/// What a start did with the sealed host key PID 1 handed on, as the
/// unit that opened it says once it stopped: opened into `/etc/ssh` -- the
/// key there without the public half Debian's unit writes beside one it
/// makes -- or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opening {
    /// The key is in place: the machine serves it.
    Opened,
    /// No key is in place: the sealed key did not open at this start, or
    /// its opening was cut -- systemd 257 may count `systemd-creds` done
    /// while it still opens and stop the unit under it (roadmap M24.79) --
    /// and nothing made one in its place (roadmap M4.278).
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

impl std::fmt::Display for Opening {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Opened => write!(out, "the SSH host key sealed on the ESP is in place"),
            Self::NotOpened => write!(
                out,
                "the SSH host key sealed on the ESP did not open at this start, and is kept: no \
                 key is made in its place, and this start offers no SSH. Start the machine \
                 again: the start that opens the key serves it again. Where no start opens it, \
                 the machine's TPM or its Secure Boot state changed since the key was sealed"
            ),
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
        assert_eq!(places.sealed, Path::new("/efi/EFI/atomos/ssh/host.tpm"));
        assert_eq!(places.replaced, Path::new("/efi/EFI/atomos/ssh/host.old"));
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
