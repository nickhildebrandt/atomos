// SPDX-License-Identifier: Apache-2.0

//! The vault's unlock key as the TPM keeps it (decision 0258 as amended
//! 2026-12-23 and by devicekey): the device's own 32 bytes, random, made at
//! its installation (D-20261224-0120), which the device's keys are derived
//! from by HKDF and the vault's master key, kept beside the seal, is
//! wrapped under; nothing derived from a passphrase on the boot
//! path (no Argon2id); sealed once, at installation, on every ESP of the boot set
//! (`atomos_tpm::vault`), and opened through the TPM by the early unit
//! alone, in the moment before `sysinit.target` and before any pool is read
//! (roadmap M4.60), which hands it to the keyring over its socket
//! (REQ-VAULT-117): the keyring only holds a seal to the moment, to say why
//! it was handed nothing ([`unhanded`]). No other program opens it, and the
//! secret crosses no file: it lives in the memory of the processes that
//! hold it, and nowhere else.
//!
//! The seal is held first to what atomos seals, by the policy the keyring
//! works out for this start (`atomos_tpm::vault::check`): a seal that does
//! not load under this TPM's storage parent, of another kind, other
//! attributes or another policy -- one planted on an ESP, which nothing
//! signs -- is refused and said, and the TPM decides the rest.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_machine_record::handed;
use atomos_syscall_process::bounded;
use atomos_tpm::policy::{Moment, PolicyKey, SignedPolicy};
use atomos_tpm::vault::{self, Lack};
use atomos_vault::{MasterWrap, UNLOCK_KEY, UnlockKey};

/// Where the running machine keeps the vault's seal, on the ESP it started
/// from: `atomos_config::schema::vault::SEALED`.
pub const SEALED: &str = "/efi/EFI/ATOMOS/vault/vault.tpm";

/// The image's PCR public key, as `atomos-init` hands it to systemd: the
/// key the seal's policy names for PCR 11 (decision 0065).
pub const POLICY_KEY: &str = "/run/systemd/tpm2-pcr-public-key.pem";

/// The image's signature of PCR 11 as the stub leaves it, which opens what
/// is sealed to [`POLICY_KEY`] until `sysinit`.
pub const POLICY_SIGNATURE: &str = "/run/systemd/tpm2-pcr-signature.json";

/// What a start that opened the vault with the device's own key says before
/// the key's fingerprint (D-20261224-0120): what names the installation --
/// its escrow says the same fingerprint -- and nothing of the key.
pub const DEVICE_KEY: &str = "the vault is opened with this device's own key, its fingerprint ";

/// The largest file read as the image's PCR public key: a PEM of an
/// RSA-2048 key is about 450 bytes.
const LARGEST_KEY: u64 = 16 << 10;

/// The device's unlock key as the TPM opened it, the vault's master key
/// wrapped under it beside the seal it was opened from, and the places of
/// the boot set that keep no seal which reads.
#[derive(Debug)]
pub struct Opened {
    /// The unlock key, as it was sealed.
    pub unlock: UnlockKey,
    /// The vault's master key, wrapped under the unlock key, read beside
    /// the seal it was opened from (D-20261224-0120).
    pub master: MasterWrap,
    /// The seal's place it was opened from.
    pub from: PathBuf,
    /// The places that keep no seal which reads, each with why: what a
    /// start says at the warning level, as one of them is the boot set's
    /// copy no longer kept.
    pub lacking: Vec<(PathBuf, Lack)>,
}

atomos_error::error! {
    /// Why the TPM opened no unlock key of the vault: each the keyring's state
    /// at this start, said as it stands.
    #[derive(Debug)]
    pub enum Unopened {
        /// No place of the boot set keeps a seal that reads.
        #[error("no ESP keeps a seal of the vault that reads: {}", said(.0))]
        NoSeal(Vec<(PathBuf, Lack)>),
        /// The image's PCR public key or its signature of PCR 11 could not be
        /// read or is unfit.
        #[error("the image's {what} at {path} cannot be used: {why}")]
        Image {
            /// Which of the two.
            what: &'static str,
            /// Where it was read.
            path: String,
            /// Why not.
            why: String,
        },
        /// The TPM could not be asked, or this start is not the moment the
        /// seal opens in -- PCR 12 configured from outside the image.
        #[error(transparent)]
        Tpm(#[from] atomos_tpm::Error),
        /// Each seal found was refused: not atomos's, sealed for another
        /// Secure Boot state, or refused by the TPM.
        #[error("each seal of the vault was refused: {}", refused(.0))]
        Refused(Vec<(PathBuf, atomos_tpm::Error)>),
        /// The secret the TPM opened is not an unlock key's length.
        #[error("what the TPM opened is {0} bytes, where the vault's unlock key is {UNLOCK_KEY}")]
        NotAKey(usize),
        /// The early unit handed the keyring no unlock key, and the seals at
        /// these places are this image's and this Secure Boot state's: the
        /// keyring never opens one itself (REQ-VAULT-117), so the cause stands
        /// in what the early unit said.
        #[error(
            "the early unit handed the keyring no unlock key, which opens the vault, and the keyring \
             never opens the seal itself; the seal at {} is this image's and this Secure Boot \
             state's: atomos-early-unlock.service says why it handed nothing", places(.0)
        )]
        Unhanded(Vec<PathBuf>),
        /// The seal opened, and the vault's master wrap beside it could not be
        /// read, or does not open with the key the seal opened to: an
        /// installation that wrote it is the one that seals, so this is a file
        /// taken away or changed since. The next place is tried first.
        #[error(
            "the seal at {} opened, and the vault's master wrap beside it does not read or open: \
             {why}",
            place.display()
        )]
        NoMasterWrap {
            /// The seal's place.
            place: PathBuf,
            /// Why it does not read.
            why: Unwrapped,
        },
    }
}

atomos_error::error! {
    /// Why a wrap a device keeps beside the seal's place -- its master wrap,
    /// or its key wrap -- does not read, or does not open.
    #[derive(Debug)]
    pub enum Unwrapped {
        /// The file could not be opened or read: what the file system said.
        #[error("{}", atomos_error::said(.0))]
        Unread(std::io::Error),
        /// Its bytes are not text.
        #[error("it is not text")]
        NotText,
        /// Its text is no such wrap: what is wrong with it.
        #[error(transparent)]
        Damaged(atomos_vault::Error),
        /// It reads, and does not open with the key the seal beside it opened
        /// to: changed since it was written, or another installation's.
        #[error(transparent)]
        Unopened(atomos_vault::Error),
    }
}

impl Unopened {
    /// Whether it is the one cause that is the machine's and never the
    /// version's (Q-499): every seal found was made for this image's key
    /// and reference under another PCR 7 -- the machine's measured Secure
    /// Boot state changed since it was sealed. Anything else -- one place's
    /// seal refused otherwise beside it among them -- is not.
    #[must_use]
    pub fn is_measured_state_changed(&self) -> bool {
        matches!(self, Self::Refused(refusals)
        if !refusals.is_empty()
            && refusals.iter().all(|(_, why)| {
                matches!(why, atomos_tpm::Error::AnotherSecureBootState { .. })
            }))
    }
}

/// `lacking` said, each place with why.
fn said(lacking: &[(PathBuf, Lack)]) -> String {
    lacking
        .iter()
        .map(|(place, lack)| format!("{} {lack}", place.display()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `places` said, one after another.
fn places(places: &[PathBuf]) -> String {
    places
        .iter()
        .map(|place| place.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `refusals` said, each place with why.
fn refused(refusals: &[(PathBuf, atomos_tpm::Error)]) -> String {
    refusals
        .iter()
        .map(|(place, why)| format!("{}: {why}", place.display()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Where the image's parts that open the seal are, and the places of the
/// boot set its seal is kept at.
#[derive(Debug, Clone)]
pub struct Places {
    /// The image's PCR public key ([`POLICY_KEY`]).
    pub key: PathBuf,
    /// The image's signature of PCR 11 ([`POLICY_SIGNATURE`]).
    pub signature: PathBuf,
    /// The seals' places, tried in their order: each set of the vault's
    /// files `atomos-init` handed on from the machine record of the boot
    /// set's ESPs, newest first, then [`SEALED`], the seal the tree of the
    /// ESP the machine started from keeps (decision 0304 §3).
    pub seals: Vec<PathBuf>,
}

impl Places {
    /// As the running machine has them.
    #[must_use]
    pub fn running() -> Self {
        Self {
            key: PathBuf::from(POLICY_KEY),
            signature: PathBuf::from(POLICY_SIGNATURE),
            seals: seals_below(Path::new("/")),
        }
    }
}

/// The seals' places below `root`: each set handed on, its seal at
/// [`handed::SEAL`] in the directory [`handed::set`] numbers from one --
/// up to the first that holds none, as `atomos-init` numbers them with
/// none skipped -- then [`SEALED`]. The wraps of each are beside it.
fn seals_below(root: &Path) -> Vec<PathBuf> {
    let under = |path: &str| root.join(path.trim_start_matches('/'));
    (1..=handed::MOST)
        .map(|number| under(&handed::set(number)).join(handed::SEAL))
        .take_while(|seal| seal.is_file())
        .chain(std::iter::once(under(SEALED)))
        .collect()
}

/// The vault's unlock key, opened by the TPM on `device` from the first seal
/// of `places` that opens, in the moment of this start: PCR 7 as it is,
/// PCR 12 at noughts, PCR 11 as the image signed it.
///
/// # Errors
///
/// The [`Unopened`] that stands: no seal, the image's parts unfit, a TPM
/// that does not answer or a start configured from outside the image, each
/// seal refused, or a secret that is no unlock key.
pub fn opened(device: Device, places: &Places) -> Result<Opened, Unopened> {
    let Asking {
        mut tpm,
        parent,
        moment,
        signed,
        found,
    } = asking(device, places)?;
    let mut refusals = Vec::new();
    let mut unfit = None;
    for (place, sealed) in found.sealed {
        match vault::open(&mut tpm, &parent, &sealed, &moment, &signed) {
            // One that opens to no unlock key's length, or beside no master
            // wrap that reads and opens with it, is none: the next is tried.
            Ok(secret) => match UnlockKey::unsealed(secret.expose_secret()) {
                Ok(unlock) => match master_beside(&place, &unlock) {
                    Ok(master) => {
                        return Ok(Opened {
                            unlock,
                            master,
                            from: place,
                            lacking: found.lacking,
                        });
                    }
                    Err(why) => unfit = Some(Unopened::NoMasterWrap { place, why }),
                },
                Err(_) => unfit = Some(Unopened::NotAKey(secret.expose_secret().len())),
            },
            Err(why) => refusals.push((place, why)),
        }
    }
    Err(match unfit {
        Some(unfit) if refusals.is_empty() => unfit,
        _ => Unopened::Refused(refusals),
    })
}

/// What the TPM was asked by, as [`opened`], [`asked`] and [`unhanded`] ask it: the TPM
/// itself, its storage parent, this start's moment under the image's key,
/// the image's signature of PCR 11, and the seals the boot set keeps.
struct Asking {
    /// The TPM, opened.
    tpm: Tpm,
    /// Its storage parent, which every seal is loaded under.
    parent: atomos_tpm::parent::StorageParent,
    /// This start's moment, under the image's PCR public key.
    moment: Moment,
    /// The image's signature of PCR 11.
    signed: SignedPolicy,
    /// The seals found at the places, and the places that keep none.
    found: vault::Found,
}

/// What the TPM on `device` is asked by, for the seals at `places`.
fn asking(device: Device, places: &Places) -> Result<Asking, Unopened> {
    let key = PolicyKey::read(&image_part("PCR public key", &places.key)?).map_err(|why| {
        Unopened::Image {
            what: "PCR public key",
            path: places.key.display().to_string(),
            why: why.to_string(),
        }
    })?;
    let found = vault::found(&places.seals);
    if found.sealed.is_empty() {
        return Err(Unopened::NoSeal(found.lacking));
    }
    let mut tpm = Tpm::open(device).map_err(atomos_tpm::Error::from)?;
    let parent = atomos_tpm::parent::take(&mut tpm)?;
    let moment = Moment::of(&mut tpm, key)?;
    let now = tpm.pcrs(&[11]).map_err(atomos_tpm::Error::from)?;
    let signed = SignedPolicy::read(
        &image_part("PCR signature", &places.signature)?,
        moment.key(),
        now.first(),
    )
    .map_err(|why| Unopened::Image {
        what: "PCR signature",
        path: places.signature.display().to_string(),
        why: why.to_string(),
    })?;
    Ok(Asking {
        tpm,
        parent,
        moment,
        signed,
        found,
    })
}

/// What the TPM answered where it was asked to open the vault's seal as the
/// keyring asks it ([`asked`]).
#[derive(Debug)]
pub enum Answered {
    /// Every seal found was refused for its policy and for no other cause:
    /// the TPM's -- PCR 11 no longer holds a value the image signed, nor do
    /// PCR 7 and 12 hold theirs: the moment its policy opens in is over
    /// (decision 0065; roadmap M4.60) -- or one made for another Secure Boot
    /// state, which no moment of this one opens: shut in this state of the
    /// machine's -- each place, with what was said.
    Shut(Vec<(PathBuf, atomos_tpm::Error)>),
    /// The TPM opened the seal at this place: whatever it held was dropped
    /// unread.
    Opened(PathBuf),
    /// The TPM was not asked, no seal was there to ask of, or a seal was
    /// refused for another cause than its policy -- a seal not atomos's, a
    /// TPM that does not answer: what stood.
    Unasked(Unopened),
}

/// What the TPM on `device` answers where the vault's seal at `places` is
/// asked to open as the early unit asks it, in this state of the machine's --
/// root asking, after the moment its policy opens in (roadmap M4.60): a
/// seal it opens is said by its place, and what it opened is dropped unread.
#[must_use]
pub fn asked(device: Device, places: &Places) -> Answered {
    let Asking {
        mut tpm,
        parent,
        moment,
        signed,
        found,
    } = match asking(device, places) {
        Ok(asking) => asking,
        Err(unasked) => return Answered::Unasked(unasked),
    };
    let mut refusals = Vec::new();
    for (place, sealed) in found.sealed {
        match vault::open(&mut tpm, &parent, &sealed, &moment, &signed) {
            Ok(_) => return Answered::Opened(place),
            Err(why) => refusals.push((place, why)),
        }
    }
    answered_by(refusals)
}

/// Why the vault's seal was not opened for the keyring, where the early
/// unit handed it no unlock key (roadmap M4.60): asked of the TPM on
/// `device` for the seals at `places` without opening any -- each loaded
/// and held to this start's moment ([`vault::check`]) -- so that the cause
/// said is the one that stands, the machine's measured state among them
/// ([`Unopened::is_measured_state_changed`]). The keyring never opens the
/// seal itself (REQ-VAULT-117), even in the moment, before `sysinit`, on a
/// machine without a pool.
#[must_use]
pub fn unhanded(device: Device, places: &Places) -> Unopened {
    let Asking {
        mut tpm,
        parent,
        moment,
        found,
        ..
    } = match asking(device, places) {
        Ok(asking) => asking,
        Err(unopened) => return unopened,
    };
    let mut refusals = Vec::new();
    let mut fit = Vec::new();
    for (place, sealed) in found.sealed {
        match vault::check(&mut tpm, &parent, &sealed, &moment) {
            Ok(()) => fit.push(place),
            Err(why) => refusals.push((place, why)),
        }
    }
    if fit.is_empty() {
        Unopened::Refused(refusals)
    } else {
        Unopened::Unhanded(fit)
    }
}

/// [`unhanded`] on this machine's TPM, at the places the running machine
/// has ([`Places::running`]).
#[must_use]
pub fn unhanded_on_this_machine() -> Unopened {
    unhanded(Device::Kernel, &Places::running())
}

/// What the `refusals` of every seal found answer: shut where each was
/// refused for its policy -- by the TPM, the moment over, or as made for
/// another Secure Boot state, which no moment of this one opens; any other
/// refusal -- a seal not atomos's, a TPM that does not answer -- says
/// nothing of whether it opens, nor does no seal at all.
fn answered_by(refusals: Vec<(PathBuf, atomos_tpm::Error)>) -> Answered {
    if !refusals.is_empty()
        && refusals.iter().all(|(_, why)| {
            matches!(
                why,
                atomos_tpm::Error::Tpm(atomos_cryptography::tpm::Error::PolicyRefused(_))
                    | atomos_tpm::Error::AnotherSecureBootState { .. }
            )
        })
    {
        Answered::Shut(refusals)
    } else {
        Answered::Unasked(Unopened::Refused(refusals))
    }
}

/// The vault's master wrap beside the seal at `seal`, read no further than
/// a master wrap is long, and held to opening with `unlock`, the key that
/// seal opened to.
fn master_beside(seal: &Path, unlock: &UnlockKey) -> Result<MasterWrap, Unwrapped> {
    let (place, _) = atomos_tpm::device::beside(seal);
    let text = text(&place, MasterWrap::LARGEST)?;
    let master = MasterWrap::read(&text).map_err(Unwrapped::Damaged)?;
    master.opens_with(unlock).map_err(Unwrapped::Unopened)?;
    Ok(master)
}

/// The vault's master wrap beside the first of `seals` -- the seal's place
/// on each ESP of the boot set -- that opens with `unlock`, the unlock key
/// the early unit opened from one of them and handed on (roadmap M4.60):
/// none where none does. The place is not said: the device's key came from
/// the seal, not from wraps of it.
#[must_use]
pub fn master_for(seals: &[PathBuf], unlock: &UnlockKey) -> Option<(MasterWrap, Option<PathBuf>)> {
    seals
        .iter()
        .find_map(|seal| master_beside(seal, unlock).ok())
        .map(|master| (master, None))
}

/// [`master_for`] at the places the running machine has
/// ([`Places::running`]).
#[must_use]
pub fn master_on_this_machine(unlock: &UnlockKey) -> Option<(MasterWrap, Option<PathBuf>)> {
    master_for(&Places::running().seals, unlock)
}

/// The text of a wrap a device keeps at `place`, read through the one
/// bounded read (`atomos_syscall_process::bounded`) no further than one
/// byte past `largest`, so that a file longer than any wrap is refused as
/// unread, saying the bound: the ESP is not signed, and whoever held the
/// disk wrote it. Opened as a vault's file is, and held to being a regular
/// file ([`atomos_syscall_process::file::regular`]).
pub(crate) fn text(place: &Path, largest: usize) -> Result<String, Unwrapped> {
    let file = atomos_syscall_process::file::regular(place).map_err(Unwrapped::Unread)?;
    bounded::read_text(file, largest as u64).map_err(|error| match error {
        bounded::Unreadable::NoText { .. } => Unwrapped::NotText,
        bounded::Unreadable::Read(error) => Unwrapped::Unread(error.at(place).into()),
    })
}

/// The vault's unlock key opened by this machine's TPM from its seal, at
/// the places the running machine has ([`Places::running`]).
///
/// # Errors
///
/// As [`opened`].
pub fn on_this_machine() -> Result<Opened, Unopened> {
    opened(Device::Kernel, &Places::running())
}

/// The image's part `what` at `path`, read whole through the one bounded
/// read (`atomos_syscall_process::bounded`) to a bound past which none is,
/// and refused past it.
fn image_part(what: &'static str, path: &Path) -> Result<Vec<u8>, Unopened> {
    bounded::read_file(
        path,
        LARGEST_KEY.max(atomos_tpm::policy::LARGEST_SIGNATURE as u64),
    )
    .map_err(|error| Unopened::Image {
        what,
        path: path.display().to_string(),
        why: atomos_error::said(&std::io::Error::from(error)),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_tpm::vault::Lack;

    use super::{Answered, POLICY_KEY, POLICY_SIGNATURE, Places, SEALED, Unopened, Unwrapped};

    /// Verifies: REQ-VAULT-113. Technique: decision table over what was
    /// said of each seal. Oracle: roadmap M4.60 -- the seal is shut exactly
    /// where every seal found was refused for its policy, by the TPM or as
    /// made for another Secure Boot state; a seal not atomos's beside them,
    /// or no seal at all, says nothing of whether it opens.
    #[test]
    fn the_seal_is_shut_only_where_every_seal_was_refused_for_its_policy() {
        let policy = |place: &str| {
            (
                PathBuf::from(place),
                atomos_tpm::Error::Tpm(atomos_cryptography::tpm::Error::PolicyRefused(
                    "TPM_RC_VALUE".to_owned(),
                )),
            )
        };
        let measured = || {
            (
                PathBuf::from("/efi/c"),
                atomos_tpm::Error::AnotherSecureBootState {
                    sealed: "07".repeat(32),
                    now: "09".repeat(32),
                },
            )
        };
        let planted = || {
            (
                PathBuf::from("/efi/d"),
                atomos_tpm::Error::NotTheSeal("its policy is".to_owned()),
            )
        };
        for shut in [
            vec![policy("/efi/a"), policy("/efi/b")],
            vec![policy("/efi/a"), measured()],
            vec![measured()],
        ] {
            let length = shut.len();
            assert!(
                matches!(
                    super::answered_by(shut),
                    Answered::Shut(refused) if refused.len() == length
                ),
                "{length}"
            );
        }
        for other in [
            vec![policy("/efi/a"), planted()],
            vec![planted()],
            Vec::new(),
        ] {
            let length = other.len();
            assert!(
                matches!(
                    super::answered_by(other),
                    Answered::Unasked(Unopened::Refused(refused)) if refused.len() == length
                ),
                "{length}"
            );
        }
    }

    /// Verifies: REQ-VAULT-113. Technique: partition. Oracle: specification.
    /// On a machine the image did not start, nothing is asked of the TPM:
    /// the image's PCR public key is named as missing, and no master wrap
    /// is found beside a seal the machine has not.
    #[test]
    fn on_a_machine_the_image_did_not_start_the_seal_is_not_asked() {
        match super::asked(super::Device::Kernel, &Places::running()) {
            Answered::Unasked(Unopened::Image { what, path, .. }) => {
                assert_eq!((what, path.as_str()), ("PCR public key", POLICY_KEY));
            }
            other => panic!("{other:?}"),
        }
        let unlock = atomos_vault::UnlockKey::unsealed(&[3; 32]).expect("32 bytes");
        assert!(super::master_on_this_machine(&unlock).is_none());
    }

    /// Verifies: REQ-VAULT-117. Technique: partition over the boot set's
    /// places. Oracle: decision 0258 as amended 2026-12-29 -- the master
    /// wrap the keyring opens the vault with, the early unit's key handed
    /// on, is the first beside a seal of the boot set that opens with that
    /// key; a place without one, or one the key does not open, is passed
    /// over, and a key none opens with finds none.
    #[test]
    fn the_master_wrap_found_is_the_first_beside_a_seal_that_opens_with_the_key() {
        use atomos_secret::SecretBox;
        let at = atomos_testkit::shallow::directory("keyring-sealed")
            .expect("a directory of the test's own");
        let vault = atomos_vault::Vault::create(
            &SecretBox::new("right".into()),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("a vault");
        let device = |seed: u8| {
            atomos_vault::UnlockKey::combined(
                &SecretBox::new(Box::new([seed; atomos_vault::SOURCE])),
                &[seed + 1; atomos_vault::SOURCE],
            )
            .expect("derived")
        };
        let seals: Vec<PathBuf> = ["lacking", "other", "own"]
            .iter()
            .map(|esp| {
                let directory = at.path().join(esp);
                std::fs::create_dir_all(&directory).expect("made");
                directory.join("vault.tpm")
            })
            .collect();
        for (seal, seed) in [(&seals[1], 7), (&seals[2], 5)] {
            let (master, _) = atomos_tpm::device::beside(seal);
            let wrapped = vault.wrapped_for(&device(seed)).expect("wrapped");
            std::fs::write(master, wrapped.written()).expect("written");
        }
        let (found, place) = super::master_for(&seals, &device(5)).expect("found");
        assert!(found.opens_with(&device(5)).is_ok());
        assert_eq!(place, None);
        assert!(super::master_for(&seals, &device(9)).is_none());
    }

    /// Verifies: REQ-TPM-18. Technique: decision table. Oracle:
    /// specification. The vault is shut by the machine's measured state
    /// exactly where every seal found was refused as made under another
    /// PCR 7 (Q-499): one refused otherwise beside it, a refusal of no seal,
    /// and every other state are not.
    #[test]
    fn the_measured_state_is_the_cause_only_where_every_seal_was_made_under_another_pcr_7() {
        let measured = || {
            (
                PathBuf::from("/efi/a"),
                atomos_tpm::Error::AnotherSecureBootState {
                    sealed: "07".repeat(32),
                    now: "09".repeat(32),
                },
            )
        };
        let planted = || {
            (
                PathBuf::from("/efi/b"),
                atomos_tpm::Error::NotTheSeal("its policy is".to_owned()),
            )
        };
        assert!(Unopened::Refused(vec![measured()]).is_measured_state_changed());
        assert!(Unopened::Refused(vec![measured(), measured()]).is_measured_state_changed());
        for other in [
            Unopened::Refused(vec![measured(), planted()]),
            Unopened::Refused(vec![planted()]),
            Unopened::Refused(Vec::new()),
            Unopened::NoSeal(vec![(PathBuf::from("/efi/a"), Lack::Absent)]),
            Unopened::Tpm(atomos_tpm::Error::Configured("01".to_owned())),
            Unopened::NotAKey(20),
            Unopened::Unhanded(vec![PathBuf::from("/efi/a")]),
            Unopened::Image {
                what: "PCR public key",
                path: POLICY_KEY.to_owned(),
                why: "missing".to_owned(),
            },
        ] {
            assert!(!other.is_measured_state_changed(), "{other}");
        }
    }

    /// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
    #[test]
    fn its_places_are_the_ones_the_image_lays() {
        use atomos_config::schema::vault;
        assert_eq!(SEALED, vault::SEALED);
        let running = Places::running();
        assert_eq!(running.seals, [PathBuf::from(vault::SEALED)]);
        assert_eq!(running.key, PathBuf::from(POLICY_KEY));
        assert_eq!(running.signature, PathBuf::from(POLICY_SIGNATURE));
    }

    /// Verifies: REQ-BOOT-249. Technique: partition (no set handed; two,
    /// and a third's directory without a seal). Oracle: specification
    /// (each set `atomos-init` handed, newest first, then the tree's seal;
    /// the numbering stops at the first without one).
    #[test]
    fn the_sets_handed_from_the_record_are_tried_newest_first_before_the_tree_s() {
        use atomos_machine_record::handed;
        let root = tempfile::tempdir().expect("a directory");
        let tree = root.path().join(SEALED.trim_start_matches('/'));
        assert_eq!(super::seals_below(root.path()), std::slice::from_ref(&tree));
        let set = |number| {
            root.path()
                .join(handed::set(number).trim_start_matches('/'))
        };
        for number in [1, 2, 3] {
            std::fs::create_dir_all(set(number)).expect("made");
        }
        for number in [1, 2] {
            std::fs::write(set(number).join(handed::SEAL), b"sealed").expect("written");
        }
        assert_eq!(
            super::seals_below(root.path()),
            [
                set(1).join("vault.tpm"),
                set(2).join("vault.tpm"),
                tree.clone()
            ]
        );
        // The wraps of a set are beside its seal, as on the ESP.
        assert_eq!(
            atomos_tpm::device::beside(&set(1).join(handed::SEAL)),
            (set(1).join(handed::MASTER), set(1).join(handed::ESCROW))
        );
        assert_eq!(
            atomos_tpm::device::wrapped_beside(&set(1).join(handed::SEAL)),
            set(1).join(handed::UNLOCK)
        );
    }

    /// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
    /// On a machine the image did not start -- the one the tests run on --
    /// the image's PCR public key is not where `atomos-init` hands it, and
    /// that is said before the ESP or the TPM is read.
    #[test]
    fn on_a_machine_the_image_did_not_start_its_key_is_named_as_missing() {
        assert!(
            !std::path::Path::new(POLICY_KEY).exists(),
            "the image's PCR public key at {POLICY_KEY} on the machine that runs the test"
        );
        match super::on_this_machine() {
            Err(Unopened::Image { what, path, .. }) => {
                assert_eq!((what, path.as_str()), ("PCR public key", POLICY_KEY));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
    /// An image's part that opens and cannot be read -- a directory in its
    /// place -- is named with what it is, where, and why.
    #[test]
    fn an_image_s_part_that_cannot_be_read_is_named_with_why() {
        match super::image_part("PCR public key", std::path::Path::new("/")) {
            Err(Unopened::Image { what, path, why }) => {
                assert_eq!((what, path.as_str()), ("PCR public key", "/"));
                assert!(why.contains("os error 21"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-FILE-11. Technique: boundary. Oracle: specification.
    /// An image's part one byte past the bound past which none is, and a
    /// wrap one byte past its own, are refused, saying the bound; a wrap
    /// at its bound reads, and one within it that is no text is said so.
    #[test]
    fn an_image_s_part_or_a_wrap_past_its_bound_is_refused_saying_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().join("part");
        let most = super::LARGEST_KEY.max(atomos_tpm::policy::LARGEST_SIGNATURE as u64);
        let longer = vec![b'a'; usize::try_from(most + 1).expect("small")];
        std::fs::write(&place, longer).expect("written");
        let bound = format!("more than the {most} bytes");
        let part = super::image_part("PCR signature", &place);
        assert!(matches!(&part, Err(Unopened::Image { why, .. }) if why.contains(&bound)));
        std::fs::write(&place, [b'a'; 17]).expect("written");
        let wrap = super::text(&place, 16);
        assert!(matches!(
            &wrap,
            Err(Unwrapped::Unread(why)) if atomos_error::said(why).contains("more than the 16 bytes")
        ));
        std::fs::write(&place, [b'a'; 16]).expect("written");
        assert_eq!(super::text(&place, 16).ok(), Some("a".repeat(16)));
        std::fs::write(&place, [0xff, 0xfe]).expect("written");
        assert!(matches!(super::text(&place, 16), Err(Unwrapped::NotText)));
    }

    /// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
    /// Each state the keyring is left in names what it found, place by
    /// place.
    #[test]
    fn each_state_without_an_unlock_key_says_what_it_found() {
        let lacking = vec![
            (PathBuf::from("/a"), Lack::Absent),
            (PathBuf::from("/b"), Lack::Large),
        ];
        assert_eq!(
            Unopened::NoSeal(lacking).to_string(),
            "no ESP keeps a seal of the vault that reads: /a it keeps no seal; /b its seal is \
             larger than 4132 bytes, which no seal is"
        );
        assert_eq!(
            Unopened::Refused(vec![(
                PathBuf::from("/a"),
                atomos_tpm::Error::NotTheSeal("planted".to_owned())
            )])
            .to_string(),
            "each seal of the vault was refused: /a: the object is not the vault's seal: planted"
        );
        assert_eq!(
            Unopened::NotAKey(64).to_string(),
            "what the TPM opened is 64 bytes, where the vault's unlock key is 32"
        );
        assert_eq!(
            Unopened::Unhanded(vec![PathBuf::from("/a"), PathBuf::from("/b")]).to_string(),
            "the early unit handed the keyring no unlock key, which opens the vault, and the \
             keyring never opens the seal itself; the seal at /a, /b is this image's and this \
             Secure Boot state's: atomos-early-unlock.service says why it handed nothing"
        );
    }

    /// Verifies: REQ-VAULT-117. Technique: partition. Oracle:
    /// specification. On a machine the image did not start, the keyring
    /// handed nothing names the image's PCR public key as missing, before
    /// the ESP or the TPM is read -- and never opens a seal.
    #[test]
    fn on_a_machine_the_image_did_not_start_the_unhanded_seal_names_its_key_as_missing() {
        match super::unhanded_on_this_machine() {
            Unopened::Image { what, path, .. } => {
                assert_eq!((what, path.as_str()), ("PCR public key", POLICY_KEY));
            }
            other => panic!("{other:?}"),
        }
    }
}
