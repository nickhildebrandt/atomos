// SPDX-License-Identifier: Apache-2.0

//! A device's own unlock key, as its installation makes it
//! (D-20261224-0120; decision 0258 as amended by devicekey and
//! devicekeypassphrase): random, made on the device, its escrow and the
//! vault's master key wrapped under it put on every ESP of the boot set,
//! and kept last -- sealed by the TPM, or, where a passphrase opens the
//! vault, wrapped under the image's unlock key that passphrase gives.
//!
//! The one way atomos Setup installs a device's vault, and the one way
//! `atomos test`'s stand-in for it does (`atomos-test-setup`): there is no
//! second, and none per way.
//!
//! **Begun** ([`begin`]): the image's vault opened once with what opens it
//! -- the image's unlock key, which the administrators hand the
//! installation (Q-484) and which the device never keeps --; the device's
//! key made from the kernel's generator and the TPM's
//! ([`UnlockKey::combined`]), on every way alike; every seal and every key
//! wrap of an installation before taken away from every ESP, before
//! anything is written, so that a cut leaves no key of another
//! installation's anywhere; and, beside the place of the seal on each ESP,
//! the vault's master key wrapped under it ([`MASTER`]) and the key
//! escrowed to the project's recovery key ([`ESCROW`]), each put whole
//! before the next ([`vault::put`]). What the installation does with the
//! device's keys before it ends -- the pools Setup creates with them -- it
//! reads from the device's open vault ([`Begun::vault`]).
//!
//! **Ended** ([`Begun::end`]), the way the vault opens ([`Kept`]): where
//! the TPM opens it, the key sealed through the vault's one seal function
//! ([`vault::seal`]) for the moment of the next start; where a passphrase
//! opens it -- typed, or handed over by the hypervisor -- the key wrapped
//! under the image's unlock key ([`WRAPPED`], [`atomos_vault::KeyWrap`]),
//! made while the image's key was open and written now. Either goes on
//! those ESPs alone whose master wrap and escrow are whole, and is the
//! installation's last act and what makes it one: a start finds a seal or
//! a key wrap only beside a master wrap and an escrow of the same key, and
//! an installation cut short before it leaves neither -- nothing opens, and
//! Setup installs again, with a new key. A device sealed again -- a new
//! Secure Boot state, a recovery -- keeps its key: [`vault::seal`] of the
//! same key, never a new one.
//!
//! **And the machine record begun** (decision 0304 §3): once the key is
//! kept, the vault's files -- the seal or the key wrap, the master wrap and
//! the escrow -- put into the record on every ESP that keeps them, found
//! as a partition, and the record's counter begun ([`crate::record`]). A
//! record not written is said ([`Installed::record`]) and undoes nothing:
//! until the writers move the vault's files into the record, the ESP's
//! tree keeps them too, and the vault opens from there.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::Tpm;
use atomos_machine_record::entry::{Entry, File};
use atomos_secret::SecretBox;
use atomos_vault::administrator::PublicKey;
use atomos_vault::{Escrow, SOURCE, UnlockKey, Vault};

use crate::parent::StorageParent;
use crate::policy::Moment;
use crate::vault;

/// The name of the master wrap's file, beside the seal on each ESP.
pub const MASTER: &str = "master";

/// The name of the escrow's file, beside the seal on each ESP.
pub const ESCROW: &str = "escrow";

/// The name of the key wrap's file, beside the seal's place on each ESP:
/// where a passphrase opens the vault, what the installation ends with in
/// place of the seal (D-20261224-0120).
pub const WRAPPED: &str = "unlock";

/// How the installation keeps the device's key at its end, as the vault
/// opens: what makes the installation one.
#[derive(Debug)]
pub enum Kept {
    /// Sealed by the TPM for the moment of the next start: where the TPM
    /// opens the vault.
    Sealed(Moment),
    /// Wrapped under the image's unlock key, which the passphrase gives at
    /// every start: where a passphrase opens the vault, typed or handed
    /// over by the hypervisor. The image's key opens the wrap and nothing
    /// else the device uses.
    Wrapped,
}

/// What an installation begun ends with: the seal's moment, or the key
/// wrap's text, made while the image's key was open.
enum Ending {
    /// Sealed for this moment.
    Sealed(Moment),
    /// This key wrap written.
    Wrapped(String),
}

/// Why a device's key was not made, kept or sealed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The image's vault did not open with what the installation was
    /// handed, or the master wrap or the escrow could not be made.
    #[error(transparent)]
    Vault(#[from] atomos_vault::Error),
    /// The TPM refused, or the seal did not hold.
    #[error(transparent)]
    Tpm(#[from] crate::Error),
    /// The kernel's generator gave nothing.
    #[error("the kernel's random number generator gave nothing: {0}")]
    Kernel(String),
    /// The seal of an installation before could not be taken away from a
    /// place: nothing is written, so that no seal is ever left beside the
    /// files of another key.
    #[error(
        "the seal of an installation before could not be taken away from {}: {why} -- nothing \
         is installed, so that no seal of another key is left on the boot set",
        place.display()
    )]
    Unremoved {
        /// The seal's place.
        place: PathBuf,
        /// What the file system said.
        why: std::io::Error,
    },
    /// No ESP kept the master wrap and the escrow whole: nothing is sealed
    /// or wrapped. Each place of the seal, with what the file system said
    /// of the file of it that was not put.
    #[error(
        "the vault's master wrap and the key's escrow were written whole on none of the {count} \
         ESPs they were to be: the device's key is kept nowhere ({said})",
        count = .0.len(),
        said = each_said(.0)
    )]
    Nowhere(Vec<(PathBuf, std::io::Error)>),
    /// The seal or the key wrap was written on none of the ESPs whose
    /// master wrap and escrow were whole: the installation is not whole,
    /// and no start opens it. How it was to be kept, and each place of the
    /// seal with what the file system said of it.
    #[error(
        "the device's key was {how} on none of the {count} ESPs it was to be: the installation \
         is not whole ({said})",
        how = .0,
        count = .1.len(),
        said = each_said(.1)
    )]
    KeptNowhere(&'static str, Vec<(PathBuf, std::io::Error)>),
}

/// What the file system said of each place of `lacking`, whole, one after
/// the other: each names its file ([`vault::Unput`]); that none was given,
/// where none was.
fn each_said(lacking: &[(PathBuf, std::io::Error)]) -> String {
    if lacking.is_empty() {
        return "no ESP was given".to_owned();
    }
    lacking
        .iter()
        .map(|(_, why)| atomos_error::said(why))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The files of a device's key on the ESP whose seal is at `seal`: its
/// master wrap and its escrow, beside it.
#[must_use]
pub fn beside(seal: &Path) -> (PathBuf, PathBuf) {
    (seal.with_file_name(MASTER), seal.with_file_name(ESCROW))
}

/// The key wrap's place on the ESP whose seal's place is `seal`, beside
/// it.
#[must_use]
pub fn wrapped_beside(seal: &Path) -> PathBuf {
    seal.with_file_name(WRAPPED)
}

/// An installation begun: the device's key made, its master wrap and escrow
/// put, nothing sealed or wrapped yet.
pub struct Begun {
    /// The image's vault, open on the device with the device's key.
    vault: Vault,
    /// What it ends with.
    ending: Ending,
    /// The places of the seal whose master wrap and escrow are whole.
    whole: Vec<PathBuf>,
    /// The places that could not be written, and what the file system said.
    lacking: Vec<(PathBuf, std::io::Error)>,
    /// Whether the key is escrowed.
    escrowed: bool,
    /// The master wrap's text and the escrow's, as each ESP keeps them:
    /// what the machine record holds of the vault beside its seal.
    wraps: (String, Option<String>),
}

impl std::fmt::Debug for Begun {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Begun")
            .field("whole", &self.whole)
            .field("lacking", &self.lacking)
            .field("escrowed", &self.escrowed)
            .field(
                "ending",
                &match self.ending {
                    Ending::Sealed(_) => "sealed",
                    Ending::Wrapped(_) => "wrapped",
                },
            )
            .finish_non_exhaustive()
    }
}

/// What came of an installation ended.
#[derive(Debug)]
pub struct Installed {
    /// The fingerprint of the device's key: what names its escrow.
    pub fingerprint: String,
    /// Whether the key is escrowed: not where the image carries no
    /// recovery key.
    pub escrowed: bool,
    /// Each place of the seal, and what the file system said where the
    /// seal or the key wrap, or the master wrap and escrow beside it, were
    /// not written.
    pub places: Vec<(PathBuf, Result<(), std::io::Error>)>,
    /// The machine record begun on the ESPs that keep the key, the vault's
    /// files in it (decision 0304 §3), or why not.
    pub record: Result<crate::record::Written, Unrecorded>,
}

/// Why an installation wrote no machine record: said, and never a reason
/// to undo it -- until the writers move the vault's files into the record,
/// the ESP's tree keeps them, and the vault opens from there.
#[derive(Debug, thiserror::Error)]
pub enum Unrecorded {
    /// No ESP that keeps the key was found as a partition.
    #[error(
        "no ESP that keeps the device's key was found as a partition: {}",
        unfound(.0)
    )]
    Unfound(Vec<(PathBuf, atomos_init_interface::partition::Unfound)>),
    /// The record's key could not be derived.
    #[error("the machine record's key: {0}")]
    Key(atomos_vault::Error),
    /// The record was not written.
    #[error(transparent)]
    Unwritten(#[from] crate::record::Unwritten),
}

/// `unfound` said, each place with why.
fn unfound(unfound: &[(PathBuf, atomos_init_interface::partition::Unfound)]) -> String {
    unfound
        .iter()
        .map(|(place, why)| format!("{}: {}", place.display(), atomos_error::said(why)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The device's key made on `tpm` under `parent`, the image's vault
/// `written` opened with `image`, and beside each of `places` -- the seal's
/// place on each ESP of the boot set -- the vault's master key wrapped
/// under the device's key and the key escrowed to `recipients` -- the
/// project's recovery key the image carries; none where it carries none --,
/// each place whole before the next, once every seal and every key wrap of
/// an installation before is taken away from all of them; to be ended as
/// `kept` says, the key wrap made here where it is one, while the image's
/// key is open.
///
/// # Errors
///
/// [`Failure::Vault`] where `image` does not open `written` or nothing can
/// be wrapped; [`Failure::Kernel`] and [`Failure::Tpm`] where a generator
/// gave nothing; [`Failure::Unremoved`] where a seal or a key wrap before
/// stays; [`Failure::Nowhere`] where no place was written whole.
pub fn begin(
    tpm: &mut Tpm,
    parent: &StorageParent,
    (written, image): (&str, UnlockKey),
    recipients: &[PublicKey],
    (places, kept): (&[PathBuf], Kept),
) -> Result<Begun, Failure> {
    let opened = Vault::open_with(written, image)?;
    let device = made(tpm, parent)?;
    let master = opened.wrapped_for(&device)?.written();
    let ending = match kept {
        Kept::Sealed(moment) => Ending::Sealed(moment),
        Kept::Wrapped => Ending::Wrapped(opened.key_wrapped_for(&device)?.written()),
    };
    // No recipient is a project that gave its recovery key up, said so and
    // acknowledged by its validation: the key is escrowed nowhere then.
    let escrow = if recipients.is_empty() {
        None
    } else {
        Some(Escrow::sealed(&device, recipients)?.written())
    };
    // The image's key goes with the image's vault: the device keeps only
    // its own, and the key wrap made under the image's key.
    drop(opened);
    let master_wrap = atomos_vault::MasterWrap::read(&master)?;
    let vault = Vault::open_on_device(written, &master_wrap, device)?;
    // Every seal and every key wrap of an installation before taken away
    // before anything is written: a cut from here on leaves neither on any
    // ESP, and one that stays refuses the whole.
    for place in places
        .iter()
        .flat_map(|seal| [seal.clone(), wrapped_beside(seal)])
    {
        removed(&place).map_err(|why| Failure::Unremoved {
            place: place.clone(),
            why,
        })?;
    }
    let mut whole = Vec::new();
    let mut lacking = Vec::new();
    for place in places {
        match kept_beside(place, escrow.as_deref(), &master) {
            Ok(()) => whole.push(place.clone()),
            Err(why) => lacking.push((place.clone(), why)),
        }
    }
    if whole.is_empty() {
        return Err(Failure::Nowhere(lacking));
    }
    Ok(Begun {
        vault,
        ending,
        whole,
        lacking,
        escrowed: escrow.is_some(),
        wraps: (master, escrow),
    })
}

/// On the ESP whose seal is at `seal`, its seal taken away already: the
/// key's `escrow`, or none where there is none, then the vault's `master`
/// wrap, each whole before the next.
fn kept_beside(seal: &Path, escrow: Option<&str>, master: &str) -> Result<(), std::io::Error> {
    let (master_at, escrow_at) = beside(seal);
    match escrow {
        Some(escrow) => vault::put(&escrow_at, escrow.as_bytes())?,
        None => removed(&escrow_at).map_err(|why| vault::unput(&escrow_at, why))?,
    }
    vault::put(&master_at, master.as_bytes())
}

/// The file at `place` taken away, where it is there, and its directory
/// synced. No file is there where nothing is, where its directory is none,
/// or where a directory is in its place, which no reader takes for one.
fn removed(place: &Path) -> Result<(), std::io::Error> {
    use std::io::ErrorKind::{IsADirectory, NotADirectory, NotFound};
    match std::fs::remove_file(place) {
        Ok(()) => {
            let directory = place.parent().unwrap_or(Path::new("."));
            std::fs::File::open(directory)?.sync_all()
        }
        Err(why) if matches!(why.kind(), NotFound | NotADirectory | IsADirectory) => Ok(()),
        Err(why) => Err(why),
    }
}

/// The device's key, from the kernel's generator and `tpm`'s, combined.
fn made(tpm: &mut Tpm, parent: &StorageParent) -> Result<UnlockKey, Failure> {
    let mut drawn = Ok(());
    let kernel = SecretBox::init_with_mut(|kernel: &mut [u8; SOURCE]| {
        drawn = atomos_cryptography::random::private(kernel);
    });
    drawn.map_err(|why| Failure::Kernel(atomos_error::said(&why)))?;
    let ours = tpm.random(parent.handle()).map_err(crate::Error::from)?;
    Ok(UnlockKey::combined(&kernel, ours.expose_secret())?)
}

impl Begun {
    /// The image's vault, open on the device with the device's key: what
    /// the pools the installation creates are keyed by.
    #[must_use]
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// The installation ended, as [`begin`] was told: the device's key
    /// sealed by `tpm` under `parent` for the moment of the start after, or
    /// its key wrap written, on each place whose master wrap and escrow are
    /// whole -- the installation's last act.
    ///
    /// # Errors
    ///
    /// [`Failure::Tpm`] where the TPM refused or the seal did not hold;
    /// [`Failure::Vault`] where the key's fingerprint could not be derived;
    /// [`Failure::KeptNowhere`] where the seal or the key wrap was written
    /// on no place.
    pub fn end(self, tpm: &mut Tpm, parent: &StorageParent) -> Result<Installed, Failure> {
        let key = self.vault.unlock_key();
        let fingerprint = key.fingerprint()?;
        let (how, places, kept) = match &self.ending {
            Ending::Sealed(moment) => {
                let written = vault::seal(tpm, parent, moment, key.expose_secret(), &self.whole)?;
                (
                    "sealed",
                    written.places,
                    (File::VaultSeal, written.sealed.to_bytes()),
                )
            }
            Ending::Wrapped(wrap) => (
                "wrapped",
                self.whole
                    .iter()
                    .map(|place| {
                        let written = vault::put(&wrapped_beside(place), wrap.as_bytes());
                        (place.clone(), written)
                    })
                    .collect(),
                (File::VaultUnlock, wrap.as_bytes().to_vec()),
            ),
        };
        if !places.iter().any(|(_, result)| result.is_ok()) {
            let lacking = places
                .into_iter()
                .filter_map(|(place, result)| result.err().map(|why| (place, why)))
                .collect();
            return Err(Failure::KeptNowhere(how, lacking));
        }
        let keeping: Vec<&PathBuf> = places
            .iter()
            .filter(|(_, result)| result.is_ok())
            .map(|(place, _)| place)
            .collect();
        let (master, escrow) = &self.wraps;
        let mut files = vec![kept, (File::VaultMaster, master.as_bytes().to_vec())];
        files.extend(
            escrow
                .iter()
                .map(|escrow| (File::VaultEscrow, escrow.as_bytes().to_vec())),
        );
        let record = recorded((tpm, parent), &self.vault, &keeping, files);
        let places = self
            .lacking
            .into_iter()
            .map(|(place, why)| (place, Err(why)))
            .chain(places)
            .collect();
        Ok(Installed {
            fingerprint,
            escrowed: self.escrowed,
            places,
            record,
        })
    }
}

/// The machine record begun on the ESP of each of `places` -- the seal's
/// place on each ESP that keeps the device's key, found as a partition on
/// the running machine --, holding `files`, the vault's as those ESPs keep
/// them, under the record's key `vault` derives and its counter in `tpm`
/// begun (decision 0304 §3).
fn recorded(
    (tpm, parent): (&mut Tpm, &StorageParent),
    vault: &Vault,
    places: &[&PathBuf],
    files: Vec<(File, Vec<u8>)>,
) -> Result<crate::record::Written, Unrecorded> {
    let mut esps = Vec::new();
    let mut unfound = Vec::new();
    for place in places {
        let volume = place.parent().unwrap_or(place);
        match atomos_init_interface::partition::behind(volume, Path::new("/sys"), Path::new("/dev"))
        {
            Ok(behind) => esps.push(crate::record::Esp {
                name: behind.device.display().to_string(),
                medium: behind.file,
                partition: behind.guid,
                length: behind.length,
            }),
            Err(why) => unfound.push(((*place).clone(), why)),
        }
    }
    if esps.is_empty() {
        return Err(Unrecorded::Unfound(unfound));
    }
    let key = vault.machine_record_key().map_err(Unrecorded::Key)?;
    Ok(crate::record::written(
        (tpm, parent),
        &key,
        &esps,
        true,
        |record| {
            for (file, bytes) in files {
                record.put(Entry::File(file, bytes))?;
            }
            Ok(())
        },
    )?)
}
