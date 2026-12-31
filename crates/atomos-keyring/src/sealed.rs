// SPDX-License-Identifier: Apache-2.0

//! The vault's unlock key as the TPM keeps it (decision 0258 as amended
//! 2026-12-23 and by devicekey): the device's own 32 bytes, random, made at
//! its installation (D-20261224-0120), which the device's keys are derived
//! from by HKDF and the vault's master key, kept beside the seal, is
//! wrapped under; nothing derived from a passphrase on the boot
//! path (no Argon2id); sealed once, at installation, on every ESP of the boot set
//! (`atomos_tpm::vault`), and opened by the keyring itself -- the keyring's
//! unit and the early unit each, in its own unit, in the moment before
//! `sysinit.target` -- through the TPM. No other program opens it, and the
//! secret crosses no file: it lives in the memory of the process that
//! opened it, and nowhere else.
//!
//! The seal is held first to what atomos seals, by the policy the keyring
//! works out for this start (`atomos_tpm::vault::check`): a seal that does
//! not load under this TPM's storage parent, of another kind, other
//! attributes or another policy -- one planted on an ESP, which nothing
//! signs -- is refused and said, and the TPM decides the rest.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_machine_record::handed;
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

/// Why the TPM opened no unlock key of the vault: each the keyring's state
/// at this start, said as it stands.
#[derive(Debug, thiserror::Error)]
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
    /// The seal opened, and the vault's master wrap beside it could not be
    /// read, or does not open with the key the seal opened to: an
    /// installation that wrote it is the one that seals, so this is a file
    /// taken away or changed since. The next place is tried first.
    #[error(
        "the seal at {} opened, and the vault's master wrap beside it does not read or open: \
         {why}",
        .place.display()
    )]
    NoMasterWrap {
        /// The seal's place.
        place: PathBuf,
        /// Why it does not read.
        why: Unwrapped,
    },
}

/// Why a wrap a device keeps beside the seal's place -- its master wrap,
/// or its key wrap -- does not read, or does not open.
#[derive(Debug, thiserror::Error)]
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

/// The text of a wrap a device keeps at `place`, read no further than one
/// byte past `largest`, so that a file longer than any wrap is read as
/// none: the ESP is not signed, and whoever held the disk wrote it. Opened
/// as a vault's file is, and held to being a regular file
/// ([`atomos_syscall_process::file::regular`]).
pub(crate) fn text(place: &Path, largest: usize) -> Result<String, Unwrapped> {
    use std::io::Read as _;
    let file = atomos_syscall_process::file::regular(place).map_err(Unwrapped::Unread)?;
    let mut bytes = Vec::new();
    file.take(largest as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(Unwrapped::Unread)?;
    String::from_utf8(bytes).map_err(|_| Unwrapped::NotText)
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

/// The image's part `what` at `path`, read whole, a bound past which none
/// is.
fn image_part(what: &'static str, path: &Path) -> Result<Vec<u8>, Unopened> {
    use std::io::Read as _;
    let unfit = |why: String| Unopened::Image {
        what,
        path: path.display().to_string(),
        why,
    };
    let file = std::fs::File::open(path).map_err(|why| unfit(atomos_error::said(&why)))?;
    let mut bytes = Vec::new();
    file.take(LARGEST_KEY.max(atomos_tpm::policy::LARGEST_SIGNATURE as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|why| unfit(atomos_error::said(&why)))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_tpm::vault::Lack;

    use super::{POLICY_KEY, POLICY_SIGNATURE, Places, SEALED, Unopened};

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
    }
}
