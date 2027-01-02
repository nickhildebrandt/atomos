// SPDX-License-Identifier: Apache-2.0

//! The signed PCR policy (roadmap M8.13): what systemd's stub will measure of
//! a UKI into PCR 11, worked out from the file, and signed.
//!
//! A secret sealed to a TPM is bound to PCR values; bound to their values
//! today, it would not open after the next update. So a machine seals its
//! secrets to a **key** instead -- the public half the UKI carries in
//! `.pcrpkey` -- and to PCR 7 and PCR 12 by their values: the TPM opens them
//! where the Secure Boot state is as it was, where nothing configured the
//! kernel from outside the image, and where PCR 11 is a value the key
//! signed. Each build signs the PCR 11 its own image will have, in
//! `.pcrsig`, the one section the stub does not measure; an image another
//! key signed, or one changed by a byte, opens nothing (decision 0065).
//!
//! **What the stub measures** (systemd 257's `linuxx64.efi.stub`, the one
//! the build takes from Debian, and the only one it signs for, and atomos's
//! own stub alike): every section of the image it knows and that is not
//! empty loaded, in its own order -- the name with its terminating nought,
//! then the section as it is loaded -- each extended into PCR 11, which
//! starts as noughts, by the one model both read
//! ([`atomos_pe::uki::measured`]):
//!
//! ```text
//! PCR11 = SHA256(PCR11 || SHA256(".linux\0")), then SHA256(PCR11 || SHA256(kernel)), ...
//! ```
//!
//! **The moment the first key signs for**: PCR 11 as the stub leaves it. On
//! an atomos machine `atomos-init` is the initramfs, and measures nothing;
//! systemd, once it runs, extends `sysinit` into PCR 11 by
//! `systemd-pcrphase-sysinit.service`, after `sysinit.target` and before
//! `basic.target` -- before any unit with systemd's default dependencies
//! starts, which every daemon that listens on a network is. So what is sealed
//! to that key opens in the early boot alone, and never once anything
//! reachable from outside runs.
//!
//! **The `ready` phase, by a second key**: PCR 11 once `sysinit` and `ready`
//! are measured after it ([`Phase::Ready`]), signed by a key of its own,
//! which a person's wraps are sealed to and nothing else: neither key's
//! signature covers the other's phase, so the vault never opens after the
//! early boot and a person's data never opens in it.
//!
//! **The policy** is TPM2's `PolicyPCR` digest of PCR 11 in the SHA-256
//! bank, worked out by the one reckoner the machine's TPM objects take too
//! (`atomos_cryptography::tpm_policy`), signed -- by
//! `atomos_engine::pcr_policy`, which holds the key, as the engine signs
//! Authenticode over the ranges this crate names -- with RSA PKCS #1 v1.5
//! over SHA-256, the one scheme systemd 257 hands the TPM to check in
//! `PolicyAuthorize`. The JSON is systemd-measure's, which `systemd-creds`
//! and the service manager read, in the one type the machine reads it by
//! (`atomos_cryptography::tpm_policy::pcrsig`): the PCR, the key's
//! fingerprint, the policy and the signature. The digests are OpenSSL's
//! (§4); what is written here is the structure around them, held to
//! `systemd-measure` byte for byte, and to a software TPM that opens what is
//! sealed with it.

use std::collections::BTreeMap;

use atomos_cryptography::digest::{Standard, standard};
use atomos_cryptography::tpm_policy::pcrsig::{Measured, MeasuredPolicy};
use atomos_cryptography::tpm_policy::{self, Pcr};
use atomos_initramfs::{Content, Initramfs};

use crate::uki;

/// The PCR the stub measures the image into, and the signed policy binds:
/// systemd's `TPM2_PCR_KERNEL_BOOT`.
pub const KERNEL_BOOT_PCR: u8 = Pcr::KERNEL_BOOT.index();

/// The PCR the stub measures what configures the kernel from outside the
/// image into -- an add-on's command line, a credential or a configuration
/// extension from the ESP, a command line passed where Secure Boot is off --
/// and systemd-boot an edited command line: systemd's
/// `TPM2_PCR_KERNEL_CONFIG`. An atomos boot measures nothing into it, so a
/// secret is sealed to its value of noughts: a db-signed add-on with
/// `rdinit=` on its command line opens nothing.
pub const KERNEL_CONFIG_PCR: u8 = Pcr::KERNEL_CONFIG.index();

/// The PCR the Secure Boot state is measured into: the firmware's keys and
/// the db entry that let the boot loader in. A secret is sealed to its value
/// beside the signed policy: another db, a Secure Boot switched off, opens
/// nothing.
pub const SECURE_BOOT_PCR: u8 = Pcr::SECURE_BOOT.index();

/// The systemd whose stub's measurements this follows: its `UnifiedSection`
/// list and order, which another release may change (258 adds `.efifw`).
pub const STUB_RELEASE: u32 = 257;

/// The stub's section that names it, `#### LoaderInfo: systemd-stub <version>
/// ####`.
const MAGIC: &str = ".sdmagic";

/// What the magic says before the version.
const NAMED: &str = "systemd-stub ";

atomos_error::error! {
    /// What can go wrong working out or signing an image's policy.
    #[derive(Debug)]
    pub enum Error {
        /// The image is not one whose sections can be read.
        #[error(transparent)]
        Uki(#[from] uki::Error),
        /// A section is larger loaded than the file holds of it.
        #[error(
            "pcr: the section {word} is {loaded} bytes loaded and the file holds {stored} of it; the \
             stub would measure noughts nobody wrote, and an image of atomos's has no such section"
        )]
        Padded {
            /// The section's name.
            word: &'static str,
            /// Its size loaded.
            loaded: u32,
            /// What the file holds of it.
            stored: usize,
        },
        /// The stub is not systemd 257's, or does not say whose it is.
        #[error(
            "pcr: the image's stub is {found}, and what a stub measures is worked out for systemd \
             {STUB_RELEASE}'s: another release measures other sections, and a policy signed for the \
             wrong ones opens nothing"
        )]
        Stub {
            /// What its `.sdmagic` says, or that it has none.
            found: String,
        },
        /// `.pcrsig` could not be written: what the one JSON writer said.
        #[error("pcr: .pcrsig could not be written")]
        Written(#[source] atomos_json::Error),
    }
}

impl From<crate::pe::uki::Error> for Error {
    /// What the one model of a UKI's sections refused, as this module says
    /// it: a profile the image does not carry as the image's, a section
    /// padded as its own.
    fn from(error: crate::pe::uki::Error) -> Self {
        match error {
            crate::pe::uki::Error::NoProfile(missing) => Self::Uki(missing.into()),
            crate::pe::uki::Error::Padded {
                word,
                loaded,
                stored,
            } => Self::Padded {
                word,
                loaded,
                stored,
            },
        }
    }
}

/// `pcr` of the SHA-256 bank extended with `digest`: SHA-256 of the old
/// value followed by the digest, `PCRnew = H(PCRold || digest)`, as the TPM
/// 2.0 Library Specification (Part 1, version 185, clause 14.2, "Extend of
/// a PCR") defines the one way a PCR changes but its reset. The one extend
/// of atomos's: what the stub measures of a UKI into PCR 11 here, and what
/// `atomos-attestation` replays of a firmware's event log and predicts of
/// PCR 7.
#[must_use]
pub fn extend(pcr: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = atomos_cryptography::digest::Hashing::standard(
        atomos_cryptography::digest::Standard::TpmExtend,
    );
    hasher.update(pcr);
    hasher.update(digest);
    hasher.finish()
}

/// The version a stub's `.sdmagic` names, `257.13-1~deb13u1` of `#### LoaderInfo:
/// systemd-stub 257.13-1~deb13u1 ####`, where it names one.
fn stub_version(magic: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(magic).ok()?;
    let (_, rest) = text.split_once(NAMED)?;
    rest.split_whitespace().next()
}

/// The release `version` is of: its number before the first character
/// that is no digit, `257` of `257.13-1~deb13u1`.
fn release_of(version: &str) -> Option<u32> {
    let digits = version
        .find(|character: char| !character.is_ascii_digit())
        .map_or(version, |end| &version[..end]);
    digits.parse::<u32>().ok()
}

/// Whether `version` is a release of [`STUB_RELEASE`].
fn of_the_release(version: &str) -> bool {
    release_of(version) == Some(STUB_RELEASE)
}

/// The release of systemd whose stub `image` is -- a stub, or a UKI laid
/// out on one -- by what its own `.sdmagic` says, the one place a stub
/// names itself: `Some(257)` of `#### LoaderInfo: systemd-stub
/// 257.13-1~deb13u1 ####`; `None` where it carries no `.sdmagic`, or one
/// that names no systemd-stub of a release.
///
/// # Errors
///
/// [`uki::Error::Unreadable`] for a file that is no PE image.
pub fn stub_release(image: &[u8]) -> Result<Option<u32>, uki::Error> {
    let magic = uki::located(image, MAGIC, SYSTEM_PROFILE)?;
    Ok(magic
        .and_then(|magic| stub_version(magic.stored))
        .and_then(release_of))
}

/// The profile the system starts in, and the one profile whose PCR 11 an
/// image's policy is signed for: the first, the default of systemd-boot and
/// of the stub. Every other profile -- atomos Setup, [`SETUP_PROFILE`] --
/// measures another PCR 11 and so opens nothing sealed to the signed
/// policy.
pub const SYSTEM_PROFILE: u32 = 0;

/// The profile atomos Setup starts in (storage design §9.1, roadmap M8.24):
/// the image's own system with a command line of its own.
pub const SETUP_PROFILE: u32 = 1;

/// PCR 11 as systemd's stub leaves it once it has measured `image`, a whole
/// UKI, started in its profile `profile`: every section it measures, in its
/// order -- the profile's own where it carries one, its `.profile` among
/// them, and the base's others ([`uki::carried_in`]) -- the name with its
/// nought and then the section as it is loaded.
///
/// What systemd 257's stub measures of a profile into PCR 11. A profile
/// other than the first leaves PCR 12 apart too -- systemd-boot measures
/// the load options it hands the UKI, `@<n>`, and the stub the profile's
/// number (measured on OVMF, decision 0260) -- so two profiles of one image
/// are told apart twice.
///
/// # Errors
///
/// [`Error::Uki`] for a file whose sections cannot be read or that carries
/// no such profile, [`Error::Stub`] for one whose stub is not systemd
/// 257's, and [`Error::Padded`] for a measured section larger loaded than
/// stored.
pub fn measured(image: &[u8], profile: u32) -> Result<[u8; 32], Error> {
    let sections = crate::pe::read(image).map_err(uki::unreadable)?.sections;
    let magic = crate::pe::uki::located(&sections, MAGIC, profile).map_err(uki::Error::from)?;
    let version = magic.and_then(|magic| stub_version(magic.stored));
    if !version.is_some_and(of_the_release) {
        return Err(Error::Stub {
            found: match (magic, version) {
                (None, _) => format!("unnamed: it carries no {MAGIC}"),
                (Some(_), None) => format!("unnamed: its {MAGIC} names no systemd-stub"),
                (Some(_), Some(version)) => format!("systemd-stub {version}"),
            },
        });
    }
    let measurements = crate::pe::uki::measured(&sections, profile)?;
    let mut pcr = [0u8; 32];
    for measurement in measurements {
        for measured in [measurement.named.as_bytes(), measurement.data] {
            pcr = extend(
                &pcr,
                &atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::TcgPcClientEvent,
                    measured,
                ),
            );
        }
    }
    Ok(pcr)
}

/// TPM2's `PolicyPCR` digest of PCR 11 holding `value` in the SHA-256 bank,
/// from a policy of noughts, by the one reckoner of policy digests
/// ([`tpm_policy::pcr`]).
#[must_use]
pub fn policy(value: &[u8; 32]) -> [u8; 32] {
    tpm_policy::pcr(&[0u8; 32], &BTreeMap::from([(Pcr::KERNEL_BOOT, *value)]))
}

/// The phase words `systemd-pcrphase` measures into PCR 11 on an atomos
/// machine's way to the `ready` phase, in their order: `sysinit` by
/// `systemd-pcrphase-sysinit.service`, after `sysinit.target`, and `ready`
/// by `systemd-pcrphase.service`, before `systemd-user-sessions.service`.
/// `atomos-init` is the initramfs and measures none, so neither
/// `enter-initrd` nor `leave-initrd` is on it (decision 0065).
pub const READY_PATH: [&str; 2] = ["sysinit", "ready"];

/// [`READY_PATH`] on a machine whose barrier measures the phase word
/// `atomos-pools` into PCR 11 before any pool is read -- one that keeps its
/// device vault on a pool (decision 0065 as amended 2026-12-29, roadmap
/// M4.60): that word heads the path, before `sysinit` (decision 0065 as
/// amended 2026-12-30, laid by whichever of the two landed second).
pub const POOLS_READY_PATH: [&str; 3] = ["atomos-pools", "sysinit", "ready"];

/// A phase of the boot a `.pcrsig` signs PCR 11 for, each by a PCR policy
/// key of its own, so that what is sealed under the one key's policy opens
/// in its phase alone and never in the other's (decision 0065).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// PCR 11 as the stub leaves it, before any phase word: the initramfs
    /// and the units ordered before `sysinit.target`, where the vault's seal
    /// opens -- `systemd-measure`'s empty phase path.
    Moment,
    /// PCR 11 once `systemd-pcrphase` has measured [`READY_PATH`]: the
    /// running system that a person signs in to, where only a person's
    /// wraps open.
    Ready,
}

impl Phase {
    /// The phase words measured into PCR 11 after the stub, in their
    /// order: `systemd-measure`'s `--phase=`, its words split at `:`.
    ///
    /// ```
    /// use atomos_image::pcr::{Phase, READY_PATH};
    ///
    /// assert!(Phase::Moment.path().is_empty());
    /// assert_eq!(Phase::Ready.path(), READY_PATH);
    /// assert_eq!(Phase::Ready.path().join(":"), "sysinit:ready");
    /// ```
    #[must_use]
    pub const fn path(self) -> &'static [&'static str] {
        match self {
            Self::Moment => &[],
            Self::Ready => &READY_PATH,
        }
    }
}

/// The phase words measured into PCR 11 after the stub on a machine's way
/// to the `ready` phase: [`Phase::Ready`]'s path, headed by `atomos-pools`
/// where `pools` says the machine's barrier measures it
/// ([`POOLS_READY_PATH`]; decision 0065 as amended 2026-12-29, roadmap
/// M4.60).
///
/// ```
/// use atomos_image::pcr::{POOLS_READY_PATH, READY_PATH, ready_path};
///
/// assert_eq!(ready_path(false), READY_PATH);
/// assert_eq!(ready_path(true), POOLS_READY_PATH);
/// ```
#[must_use]
pub fn ready_path(pools: bool) -> &'static [&'static str] {
    if pools {
        &POOLS_READY_PATH
    } else {
        Phase::Ready.path()
    }
}

/// `value`, PCR 11 as the stub leaves it, once every word of `path` has
/// been measured into it as `systemd-pcrextend` measures a phase word: the
/// SHA-256 of the word, without a nought, extended ([`extend`]).
#[must_use]
pub fn after(value: &[u8; 32], path: &[&str]) -> [u8; 32] {
    path.iter().fold(*value, |pcr, word| {
        extend(&pcr, &standard(Standard::TcgPcClientEvent, word.as_bytes()))
    })
}

/// The policy `image`, a whole UKI, is to be signed for in `phase`: PCR
/// 11's as the stub leaves it in [`SYSTEM_PROFILE`], and in no other, with
/// the phase's words measured after it ([`after`]).
///
/// # Errors
///
/// As [`measured`].
pub fn policy_of(image: &[u8], phase: Phase) -> Result<[u8; 32], Error> {
    Ok(policy(&after(
        &measured(image, SYSTEM_PROFILE)?,
        phase.path(),
    )))
}

/// A policy and the signature over it, by the key whose fingerprint it
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// What systemd names the key by: SHA-256 of its public half as PKCS #1
    /// writes it.
    pub fingerprint: [u8; 32],
    /// The policy, as [`policy`] works it out.
    pub policy: [u8; 32],
    /// The signature over it, as the TPM checks it.
    pub signature: Vec<u8>,
}

/// What `.pcrsig` carries: every one of `signed`, in its order, each as
/// systemd-measure writes it in short JSON, in the one list of the SHA-256
/// bank -- what `systemd-measure` signs with one key and then with the
/// other, joined into one list as `ukify` joins them (its
/// `combine_signatures`), and written short -- in the one type the machine
/// reads it by ([`Measured`]), by the one JSON writer (decision 0007).
///
/// # Errors
///
/// [`Error::Written`] where the JSON writer refuses: never an empty
/// `.pcrsig`, which would ship an image whose sealed secrets no machine
/// opens, and nothing to say why.
pub fn written(signed: &[Signed]) -> Result<Vec<u8>, Error> {
    let measured = Measured {
        sha256: signed
            .iter()
            .map(|signed| MeasuredPolicy {
                pcrs: vec![KERNEL_BOOT_PCR],
                pkfp: atomos_hexadecimal::encode(signed.fingerprint),
                pol: atomos_hexadecimal::encode(signed.policy),
                sig: atomos_cryptography::base64::encode(&signed.signature),
            })
            .collect(),
    };
    atomos_json::to_vec(&measured).map_err(Error::Written)
}

/// The archive that carries `public`, the public half of a machine's
/// `ready` phase's PCR policy key, at [`atomos_image_names::READY_POLICY_KEY`],
/// read-only: the directory above it, the file, the trailer. What an image
/// signed for the `ready` phase ends its `.initrd` with, as systemd's stub
/// appends the archive of `.pcrpkey`'s key to the initramfs it hands the
/// kernel (decision 0065) -- laid by the build, and held to by the signer
/// that holds the key before it signs the phase's policy.
///
/// # Errors
///
/// [`atomos_initramfs::Error`] where the archive cannot be written.
pub fn laid(public: Vec<u8>) -> Result<Vec<u8>, atomos_initramfs::Error> {
    let mut archive = Initramfs::new();
    archive.add(
        atomos_image_names::READY_POLICY_KEY,
        0o444,
        Content::File(public),
    )?;
    let mut laid = Vec::new();
    archive.write(&mut laid)?;
    Ok(laid)
}

/// Where [`laid`]'s archive holds the file's header: after the directory
/// `atomos`, a header of 110 bytes and the name with its nought, padded to
/// a boundary of four.
const LAID_FILE: usize = 120;

/// Where the file's header holds its size: its seventh field, after the
/// six bytes of `070701` and six fields of eight hexadecimal digits.
const LAID_SIZE: usize = LAID_FILE + 6 + 6 * 8;

/// `initrd`, an image's initramfs, without the archive of a `ready` phase's
/// key that ends it -- whichever key's, as [`laid`] wrote it: what the image
/// was laid out with before it was given a policy. Where it ends with no
/// such archive, `initrd` whole. Taken away only where the archive found is
/// byte for byte the one its key's public half is laid in, so nothing else
/// of an initramfs ever is.
#[must_use]
pub fn unlaid(initrd: &[u8]) -> &[u8] {
    let opening = laid(Vec::new())
        .ok()
        .and_then(|empty| empty.get(..LAID_FILE).map(<[u8]>::to_vec))
        .unwrap_or_default();
    // The file's name with its nought, as the archive names it.
    let named = atomos_image_names::READY_POLICY_KEY
        .trim_start_matches('/')
        .len()
        + 1;
    initrd
        .windows(LAID_FILE)
        .rposition(|window| window == opening)
        .and_then(|start| {
            let (kept, archive) = initrd.split_at_checked(start)?;
            let size = std::str::from_utf8(archive.get(LAID_SIZE..LAID_SIZE + 8)?).ok()?;
            let size = usize::from_str_radix(size, 16).ok()?;
            let from = (LAID_FILE + 110 + named).next_multiple_of(4);
            let public = archive.get(from..from.checked_add(size)?)?.to_vec();
            (laid(public).ok()? == archive).then_some(kept)
        })
        .unwrap_or(initrd)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::digest::{Standard, standard};

    use super::{
        Error, KERNEL_BOOT_PCR, KERNEL_CONFIG_PCR, POOLS_READY_PATH, Phase, READY_PATH,
        SECURE_BOOT_PCR, Signed, after, extend, of_the_release, policy, ready_path, stub_version,
        written,
    };

    /// Verifies: REQ-BOOT-273. Technique: partition -- each refusal of the
    /// one model. Oracle: this module's errors -- a profile the image does
    /// not carry is the image's, a padded section this module's own.
    #[test]
    fn the_model_s_refusals_are_said_as_this_module_says_them() {
        let missing = atomos_pe::uki::NoProfile {
            asked: 3,
            carried: 2,
        };
        assert!(matches!(
            Error::from(atomos_pe::uki::Error::NoProfile(missing)),
            Error::Uki(crate::uki::Error::NoProfile {
                asked: 3,
                carried: 2
            })
        ));
        assert!(matches!(
            Error::from(atomos_pe::uki::Error::Padded {
                word: ".linux",
                loaded: 9,
                stored: 4
            }),
            Error::Padded {
                word: ".linux",
                loaded: 9,
                stored: 4
            }
        ));
    }

    #[test]
    fn the_ready_phase_s_path_is_headed_by_the_pools_word_where_the_barrier_measures_it() {
        // Partition (the machine's barrier measures `atomos-pools` or not);
        // oracle: decision 0065 as amended 2026-12-29 -- the words
        // systemd-pcrextend measures on a machine's way to `ready`, in that
        // order.
        assert_eq!(ready_path(false), Phase::Ready.path());
        assert_eq!(ready_path(false), READY_PATH);
        assert_eq!(ready_path(true), POOLS_READY_PATH);
        assert_eq!(ready_path(true), ["atomos-pools", "sysinit", "ready"]);
    }

    #[test]
    fn the_pcrs_named_here_are_the_reckoner_s() {
        // Oracle: the TCG PC Client Platform Firmware Profile's PCR 7 and
        // systemd's `TPM2_PCR_KERNEL_BOOT` and `TPM2_PCR_KERNEL_CONFIG`.
        assert_eq!(
            (SECURE_BOOT_PCR, KERNEL_BOOT_PCR, KERNEL_CONFIG_PCR),
            (7, 11, 12)
        );
    }

    #[test]
    fn the_stub_s_measurements_give_systemd_measure_s_value() {
        // What systemd-measure gave for PCR 11 of a kernel `kernel`, an
        // os-release `ID=atomos\n`, a command line `quiet` and an initrd
        // `initrd`: the oracle test holds the whole of this to it, and this
        // holds the arithmetic without it.
        let mut pcr = [0u8; 32];
        for (word, data) in [
            (".linux", b"kernel".as_slice()),
            (".osrel", b"ID=atomos\n"),
            (".cmdline", b"quiet"),
            (".initrd", b"initrd"),
        ] {
            pcr = extend(
                &pcr,
                &standard(Standard::TcgPcClientEvent, format!("{word}\0").as_bytes()),
            );
            pcr = extend(&pcr, &standard(Standard::TcgPcClientEvent, data));
        }
        assert_eq!(
            atomos_hexadecimal::encode(pcr),
            "f7ddd33a2c7fd621e8adac7df82c739c86316f5b21cd2a9cfdc23d08682253ea"
        );
    }

    #[test]
    fn the_policy_of_a_pcr_is_tpm2_s_policy_pcr_digest_of_it() {
        // systemd-measure's `pol` for PCR 11 holding this value -- the same
        // image with a `.pcrpkey` -- and the value a software TPM read back
        // after the same five sections were extended into it.
        let value: [u8; 32] = atomos_hexadecimal::decode(
            "7a8f7d9a8e98c8c2dbf82408f68be8998db25dff665de37933468419d8054bb1",
        )
        .expect("hexadecimal");
        assert_eq!(
            atomos_hexadecimal::encode(policy(&value)),
            "c80a2489c730e992534115ae4887f169625c5baef6e9dcaeba39124b3efd2920"
        );
        // A bit of the value changed is another policy.
        let mut other = value;
        other[31] ^= 1;
        assert_ne!(policy(&other), policy(&value));
        // PCR 11 of noughts: TPM2's part 3, 23.7, worked out with hashlib.
        assert_eq!(
            atomos_hexadecimal::encode(policy(&[0u8; 32])),
            "fd32fa22c52cfc8e1a0c29eb38519f87084cab0b04b0d8f020a4d38b2f4e223e"
        );
    }

    #[test]
    fn a_stub_is_known_by_the_release_its_magic_names() {
        // Debian's, as `strings` reads it off systemd-boot-efi 257.13.
        let debian = b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####\0\0";
        assert_eq!(stub_version(debian), Some("257.13-1~deb13u1"));
        assert!(of_the_release("257.13-1~deb13u1"));
        assert!(of_the_release("257"));
        // Upstream's own, a release candidate's, and the next release.
        assert_eq!(
            stub_version(b"#### LoaderInfo: systemd-stub 257~rc1 ####"),
            Some("257~rc1")
        );
        assert!(of_the_release("257~rc1"));
        assert!(!of_the_release("258.1-1"));
        assert!(!of_the_release("2571"));
        assert!(!of_the_release("25"));
        assert!(!of_the_release("v257"));
        // Magic of another program, none at all, or no text.
        assert_eq!(
            stub_version(b"#### LoaderInfo: systemd-boot 257.13 ####"),
            None
        );
        assert_eq!(stub_version(b"#### LoaderInfo: systemd-stub "), None);
        assert_eq!(stub_version(&[0xff, 0xfe]), None);
    }

    /// Verifies: REQ-BOOT-117, REQ-BOOT-262. Technique: partition. Oracle: specification.
    #[test]
    fn what_pcrsig_carries_is_systemd_measure_s_short_json() {
        let first = Signed {
            fingerprint: [0xab; 32],
            policy: [1; 32],
            signature: vec![0xff, 0x00],
        };
        let entry = |pkfp: &str, pol: &str, sig: &str| {
            format!("{{\"pcrs\":[11],\"pkfp\":\"{pkfp}\",\"pol\":\"{pol}\",\"sig\":\"{sig}\"}}")
        };
        let one = entry(&"ab".repeat(32), &"01".repeat(32), "/wA=");
        assert_eq!(
            String::from_utf8(written(std::slice::from_ref(&first)).expect("written"))
                .expect("text"),
            format!("{{\"sha256\":[{one}]}}")
        );
        // Two keys' policies: each key's entry in the order signed, in the
        // one list of the bank, as `systemd-measure`'s two lists joined.
        let second = Signed {
            fingerprint: [0xcd; 32],
            policy: [2; 32],
            signature: vec![0x00],
        };
        let two = entry(&"cd".repeat(32), &"02".repeat(32), "AA==");
        assert_eq!(
            String::from_utf8(written(&[first.clone(), second.clone()]).expect("written"))
                .expect("text"),
            format!("{{\"sha256\":[{one},{two}]}}")
        );
        assert_eq!(
            String::from_utf8(written(&[second, first]).expect("written")).expect("text"),
            format!("{{\"sha256\":[{two},{one}]}}")
        );
        assert_eq!(written(&[]).expect("written"), b"{\"sha256\":[]}");
    }

    /// Verifies: REQ-BOOT-262. Technique: partition. Oracle: reference.
    #[test]
    fn a_phase_s_words_are_measured_after_the_stub_as_systemd_pcrextend_measures_them() {
        // Oracle: PCR 11 from noughts and from the value the swtpm oracle
        // read after the five sections of `the_policy_of_a_pcr_is_...`,
        // each with SHA-256 of `sysinit` and then of `ready` extended,
        // worked out with Python's hashlib; systemd-measure's `calculate
        // --phase=sysinit:ready` holds the whole image's in the engine's
        // oracle tests.
        assert_eq!(Phase::Moment.path(), &[] as &[&str]);
        assert_eq!(Phase::Ready.path(), READY_PATH);
        assert_eq!(after(&[7u8; 32], Phase::Moment.path()), [7u8; 32]);
        assert_eq!(
            atomos_hexadecimal::encode(after(&[0u8; 32], Phase::Ready.path())),
            "e66bd49b696cd09712ca2a46dd23e03d735f30b7ecfafdfce60d259ed2712ce1"
        );
        let value: [u8; 32] = atomos_hexadecimal::decode(
            "7a8f7d9a8e98c8c2dbf82408f68be8998db25dff665de37933468419d8054bb1",
        )
        .expect("hexadecimal");
        assert_eq!(
            atomos_hexadecimal::encode(after(&value, &READY_PATH)),
            "87a0d19e760cca454fa4c93b4927635d8382206652cf627a49fd235efcb0caa5"
        );
        // One word at a time is the whole path, and the order counts.
        assert_eq!(
            after(&after(&value, &["sysinit"]), &["ready"]),
            after(&value, &READY_PATH)
        );
        assert_ne!(
            after(&value, &["ready", "sysinit"]),
            after(&value, &READY_PATH)
        );
    }

    /// Two public halves of the `ready` phase's key, for the archive's
    /// tests: what is laid is bytes to the archive, whatever key they are.
    const READY: &[u8] = b"-----BEGIN PUBLIC KEY-----\nthe ready key\n-----END PUBLIC KEY-----\n";
    const ANOTHER: &[u8] = b"-----BEGIN PUBLIC KEY-----\nanother\n-----END PUBLIC KEY-----\n";

    /// Verifies: REQ-BOOT-265. Technique: partition. Oracle: specification.
    #[test]
    fn the_ready_key_s_archive_carries_its_public_half_read_only_and_the_same_every_time() {
        // Oracle: the newc format the kernel unpacks (its
        // `Documentation/driver-api/early-userspace/buffer-format.rst`):
        // `070701`, the mode in the header's second field, the name, and the
        // file, then the trailer -- the directory above it, the file, and
        // nothing else.
        let laid = super::laid(READY.to_vec()).expect("laid");
        assert_eq!(laid, super::laid(READY.to_vec()).expect("laid again"));
        let mode = |header: &[u8]| {
            assert!(header.starts_with(b"070701"));
            std::str::from_utf8(&header[14..22])
                .expect("ASCII")
                .to_owned()
        };
        assert_eq!(&laid[110..117], b"atomos\0");
        assert_eq!(mode(&laid[..110]), "000041ED", "the directory, 0755");
        let name = b"atomos/tpm2-pcr-ready-public-key.pem\0";
        let at = laid
            .windows(name.len())
            .position(|window| window == name)
            .expect("the file");
        assert_eq!(
            mode(&laid[at - 110..at]),
            "00008124",
            "a regular file, 0444"
        );
        let at = (at + name.len()).next_multiple_of(4);
        assert_eq!(&laid[at..at + READY.len()], READY);
        assert!(
            laid.windows(10).any(|window| window == b"TRAILER!!!"),
            "the trailer"
        );
    }

    #[test]
    fn an_initramfs_loses_a_ready_key_s_archive_at_its_end_and_nothing_else() {
        // What a test image is made of, and what a policy is given over:
        // the archive of any key's from the end, byte for byte as it was
        // laid; an initramfs that does not end with one -- none, one
        // followed by more, one changed -- whole.
        use atomos_initramfs::{Content, Initramfs};
        let mut archive = Initramfs::new();
        archive
            .add("init", 0o755, Content::File(b"the init".to_vec()))
            .expect("added");
        let mut base = Vec::new();
        archive.write(&mut base).expect("written");
        assert_eq!(super::unlaid(&base), base.as_slice());
        assert_eq!(super::unlaid(b""), b"");
        let another = super::laid(ANOTHER.to_vec()).expect("laid");
        for public in [READY, ANOTHER] {
            let laid = [base.clone(), super::laid(public.to_vec()).expect("laid")].concat();
            assert_eq!(super::unlaid(&laid), base.as_slice());
            // Laid again by another key: the last archive alone.
            let again = [laid.clone(), another.clone()].concat();
            assert_eq!(super::unlaid(&again), laid.as_slice());
        }
        let laid = [base.clone(), super::laid(READY.to_vec()).expect("laid")].concat();
        let after = [laid.clone(), base.clone()].concat();
        assert_eq!(super::unlaid(&after), after.as_slice());
        // Its size no hexadecimal, or past the end; its trailer's padding
        // changed: no archive the key is laid in.
        let at = base.len() + super::LAID_SIZE;
        for (place, bytes) in [
            (at, b"Z".as_slice()),
            (at, b"FFFFFFFF"),
            (laid.len() - 1, &[1]),
        ] {
            let mut changed = laid.clone();
            changed[place..place + bytes.len()].copy_from_slice(bytes);
            assert_eq!(super::unlaid(&changed), changed.as_slice(), "{place}");
        }
    }
}
