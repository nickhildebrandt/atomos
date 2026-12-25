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
//! the build takes from Debian, and the only one it signs for): every
//! section of the image it knows and that is not empty loaded, in its own
//! order -- the name with its terminating nought, then the section as it is
//! loaded -- each extended into PCR 11, which starts as noughts:
//!
//! ```text
//! PCR11 = SHA256(PCR11 || SHA256(".linux\0")), then SHA256(PCR11 || SHA256(kernel)), ...
//! ```
//!
//! **The one moment it is signed for**: PCR 11 as the stub leaves it. On an
//! atomos machine `atomos-init` is the initramfs, and measures nothing;
//! systemd, once it runs, extends `sysinit` into PCR 11 by
//! `systemd-pcrphase-sysinit.service`, after `sysinit.target` and before
//! `basic.target` -- before any unit with systemd's default dependencies
//! starts, which every daemon that listens on a network is. So what is sealed
//! opens in the early boot alone, and never once anything reachable from
//! outside runs.
//!
//! **The policy** is TPM2's `PolicyPCR` digest of PCR 11 in the SHA-256 bank,
//! signed -- by `atomos_engine::pcr_policy`, which holds the key, as the
//! engine signs Authenticode over the ranges this crate names -- with RSA
//! PKCS #1 v1.5 over SHA-256, the one scheme systemd 257 hands the TPM to
//! check in `PolicyAuthorize`. The JSON is systemd-measure's, which
//! `systemd-creds` and the service manager read: the PCR, the key's
//! fingerprint, the policy and the signature. The digests are OpenSSL's
//! (§4); what is written here is the structure around them, held to
//! `systemd-measure` byte for byte, and to a software TPM that opens what is
//! sealed with it.

use std::collections::BTreeMap;

use atomos_cryptography::digest::{Hashing, Standard, standard};

use crate::uki;

/// The PCR the stub measures the image into, and the signed policy binds:
/// systemd's `TPM2_PCR_KERNEL_BOOT`.
pub const KERNEL_BOOT_PCR: u8 = 11;

/// The PCR the stub measures what configures the kernel from outside the
/// image into -- an add-on's command line, a credential or a configuration
/// extension from the ESP, a command line passed where Secure Boot is off --
/// and systemd-boot an edited command line: systemd's
/// `TPM2_PCR_KERNEL_CONFIG`. An atomos boot measures nothing into it, so a
/// secret is sealed to its value of noughts: a db-signed add-on with
/// `rdinit=` on its command line opens nothing.
pub const KERNEL_CONFIG_PCR: u8 = 12;

/// The PCR the Secure Boot state is measured into: the firmware's keys and
/// the db entry that let the boot loader in. A secret is sealed to its value
/// beside the signed policy: another db, a Secure Boot switched off, opens
/// nothing.
pub const SECURE_BOOT_PCR: u8 = 7;

/// The systemd whose stub's measurements this follows: its `UnifiedSection`
/// list and order, which another release may change (258 adds `.efifw`).
pub const STUB_RELEASE: u32 = 257;

/// The sections systemd 257's stub measures, in the order it measures them:
/// its own `UnifiedSection`, with `.pcrsig` left out -- the signature cannot
/// be part of what it signs. A section the image does not carry, or carries
/// empty loaded, is passed over, as the stub passes it over.
const MEASURED: [&str; 13] = [
    ".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat",
    ".pcrpkey", ".profile", ".dtbauto", ".hwids",
];

/// The stub's section that names it, `#### LoaderInfo: systemd-stub <version>
/// ####`.
const MAGIC: &str = ".sdmagic";

/// What the magic says before the version.
const NAMED: &str = "systemd-stub ";

/// `TPM2_CC_PolicyPCR`, as a policy digest names the command.
const POLICY_PCR: u32 = 0x0000_017F;

/// `TPM_ALG_SHA256`, as the TPM and a firmware's event log name the SHA-256
/// bank: the bank the policy reads, and the one `atomos-attestation`
/// replays.
pub const SHA256_BANK: u16 = 0x000B;

/// `TPM2_CC_PolicyAuthorize`, as a policy digest names the command.
const POLICY_AUTHORISE: u32 = 0x0000_016A;

/// How many PCRs a selection's bitmap names: the 24 of a PC's TPM (TCG PC
/// Client Platform TPM Profile), three bytes of eight.
pub const PCRS: u8 = 24;

/// A PCR a PC's TPM has: one below [`PCRS`], and no other, so that a
/// selection or a policy of PCRs binds every PCR it is asked to -- a PCR
/// past the bitmap is refused where it is named ([`Pcr::new`]), never left
/// out of a policy that would then bind fewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pcr(u8);

impl Pcr {
    /// [`SECURE_BOOT_PCR`].
    pub const SECURE_BOOT: Self = Self(SECURE_BOOT_PCR);
    /// [`KERNEL_BOOT_PCR`].
    pub const KERNEL_BOOT: Self = Self(KERNEL_BOOT_PCR);
    /// [`KERNEL_CONFIG_PCR`].
    pub const KERNEL_CONFIG: Self = Self(KERNEL_CONFIG_PCR);

    /// PCR `index`, or [`Error::Pcr`] where a PC's TPM has no such PCR.
    ///
    /// # Errors
    ///
    /// [`Error::Pcr`] where `index` is [`PCRS`] or above.
    pub const fn new(index: u8) -> Result<Self, Error> {
        if index < PCRS {
            Ok(Self(index))
        } else {
            Err(Error::Pcr { index })
        }
    }

    /// Its number.
    #[must_use]
    pub const fn index(self) -> u8 {
        self.0
    }
}

/// What can go wrong working out or signing an image's policy.
#[derive(Debug, thiserror::Error)]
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
    /// A PCR no PC's TPM has was named.
    #[error(
        "pcr: PCR {index} is none of the {PCRS} a PC's TPM has; a selection or a policy of it \
         would bind fewer PCRs than it was asked to"
    )]
    Pcr {
        /// The number named.
        index: u8,
    },
}

/// `pcr` of the SHA-256 bank extended with `digest`: SHA-256 of the old
/// value followed by the digest, `PCRnew = H(PCRold || digest)`, as the TPM
/// 2.0 Library Specification (Part 1, revision 1.83, clause 17.2, "Extend of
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
    let magic = uki::located(image, MAGIC, profile)?;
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
    let mut pcr = [0u8; 32];
    for word in MEASURED {
        // Empty loaded is not there: the stub's `PE_SECTION_VECTOR_IS_SET`.
        let Some(section) =
            uki::located(image, word, profile)?.filter(|section| section.loaded != 0)
        else {
            continue;
        };
        if usize::try_from(section.loaded).ok() != Some(section.stored.len()) {
            return Err(Error::Padded {
                word,
                loaded: section.loaded,
                stored: section.stored.len(),
            });
        }
        let mut named = word.as_bytes().to_vec();
        named.push(0);
        pcr = extend(
            &pcr,
            &atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::TcgPcClientEvent,
                &named,
            ),
        );
        pcr = extend(
            &pcr,
            &atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::TcgPcClientEvent,
                section.stored,
            ),
        );
    }
    Ok(pcr)
}

/// `TPML_PCR_SELECTION` of the SHA-256 bank selecting `pcrs`: one
/// selection, the bank, three bytes of bitmap, PCR `n` bit `n % 8` of byte
/// `n / 8` (TPM 2.0 Part 2, 10.6.1): a [`Pcr`] has its bit by
/// construction.
#[must_use]
pub fn selection(pcrs: impl IntoIterator<Item = Pcr>) -> [u8; 10] {
    let mut selection = [0u8; 10];
    selection[..4].copy_from_slice(&1u32.to_be_bytes());
    selection[4..6].copy_from_slice(&SHA256_BANK.to_be_bytes());
    selection[6] = 3;
    let bitmap = &mut selection[7..];
    for Pcr(pcr) in pcrs {
        bitmap[usize::from(pcr / 8)] |= 1 << (pcr % 8);
    }
    selection
}

/// TPM2's `PolicyPCR` digest after `old`, of the PCRs `values` names holding
/// their values in the SHA-256 bank: SHA-256 of `old`, the command, the
/// selection, and the SHA-256 of the values one after the other in the
/// order of their PCRs (TPM 2.0 Part 3, 23.7), which the map keeps by
/// construction.
#[must_use]
pub fn policy_pcrs(old: &[u8; 32], values: &BTreeMap<Pcr, [u8; 32]>) -> [u8; 32] {
    let concatenated: Vec<u8> = values.values().flatten().copied().collect();
    let mut hasher = Hashing::standard(Standard::TpmPolicy);
    hasher.update(old);
    hasher.update(&POLICY_PCR.to_be_bytes());
    hasher.update(&selection(values.keys().copied()));
    hasher.update(&standard(Standard::TpmPolicy, &concatenated));
    hasher.finish()
}

/// TPM2's `PolicyPCR` digest of PCR 11 holding `value` in the SHA-256 bank,
/// from a policy of noughts: [`policy_pcrs`] of PCR 11 alone.
#[must_use]
pub fn policy(value: &[u8; 32]) -> [u8; 32] {
    policy_pcrs(&[0u8; 32], &BTreeMap::from([(Pcr::KERNEL_BOOT, *value)]))
}

/// TPM2's `PolicyAuthorize` digest: whatever came before is replaced by
/// SHA-256 of noughts, the command and the Name of the key that approves,
/// and that by SHA-256 of itself and the reference the approval is made
/// under (TPM 2.0 Part 3, 23.16, its `PolicyUpdate`). A policy so
/// authorised opens by an approval the key signed under that reference
/// alone: an approval under another reference -- the empty one of a
/// `.pcrsig` -- makes another digest.
#[must_use]
pub fn policy_authorised(name: &[u8], reference: &[u8]) -> [u8; 32] {
    let first = standard(
        Standard::TpmPolicy,
        &[&[0u8; 32][..], &POLICY_AUTHORISE.to_be_bytes(), name].concat(),
    );
    standard(Standard::TpmPolicy, &[&first[..], reference].concat())
}

/// What a key signs to approve `approved` under `reference`, the TPM's
/// `aHash`: SHA-256 of the policy and the reference (TPM 2.0 Part 3,
/// 23.16). Under the empty reference it is the SHA-256 of the policy
/// alone, as systemd-measure signs a `.pcrsig`.
#[must_use]
pub fn approval(approved: &[u8; 32], reference: &[u8]) -> [u8; 32] {
    standard(
        Standard::TpmPolicy,
        &[approved.as_slice(), reference].concat(),
    )
}

/// The policy `image`, a whole UKI, is to be signed for: PCR 11's as the
/// stub leaves it in [`SYSTEM_PROFILE`], and in no other.
///
/// # Errors
///
/// As [`measured`].
pub fn policy_of(image: &[u8]) -> Result<[u8; 32], Error> {
    Ok(policy(&measured(image, SYSTEM_PROFILE)?))
}

/// The policy and the signature over it, by the key whose fingerprint
/// [`written`] names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The policy, as [`policy`] works it out.
    pub policy: [u8; 32],
    /// The signature over it, as the TPM checks it.
    pub signature: Vec<u8>,
}

/// What `.pcrsig` carries: `signed` under the key whose fingerprint is
/// `fingerprint` -- SHA-256 of its public half as PKCS #1 writes it -- as
/// systemd-measure writes it in short JSON.
#[must_use]
pub fn written(fingerprint: &[u8; 32], signed: &Signed) -> Vec<u8> {
    format!(
        "{{\"sha256\":[{{\"pcrs\":[{KERNEL_BOOT_PCR}],\"pkfp\":\"{}\",\"pol\":\"{}\",\"sig\":\"{}\"}}]}}",
        atomos_hexadecimal::encode(fingerprint),
        atomos_hexadecimal::encode(signed.policy),
        atomos_cryptography::base64::encode(&signed.signature)
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::digest::{Standard, standard};

    use super::{
        Error, PCRS, Pcr, Signed, approval, extend, of_the_release, policy, policy_authorised,
        policy_pcrs, selection, stub_version, written,
    };

    /// PCR `index`, one a PC has.
    fn pcr(index: u8) -> Pcr {
        Pcr::new(index).expect("a PCR of a PC")
    }

    /// `bytes` one after the other.
    fn joined(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn a_selection_names_each_pcr_by_its_bit_and_a_pcr_a_pc_lacks_is_refused() {
        // Partition and boundary; oracle: TPM 2.0 Part 2, 10.6.1 -- one
        // selection, SHA-256 (0x000B), three bytes, PCR n bit n % 8 of byte
        // n / 8. PCR 0 and PCR 23 are the bitmap's ends; 24 is past them,
        // and refused where it is named rather than left out of what binds.
        assert_eq!(
            selection([Pcr::SECURE_BOOT, Pcr::KERNEL_BOOT]),
            [0, 0, 0, 1, 0x00, 0x0b, 3, 0x80, 0x08, 0x00]
        );
        assert_eq!(
            selection([pcr(0), pcr(PCRS - 1)]),
            [0, 0, 0, 1, 0x00, 0x0b, 3, 0x01, 0x00, 0x80]
        );
        assert_eq!(
            [Pcr::SECURE_BOOT, Pcr::KERNEL_BOOT, Pcr::KERNEL_CONFIG].map(Pcr::index),
            [7, 11, 12]
        );
        for index in [PCRS, 200, u8::MAX] {
            assert!(
                matches!(Pcr::new(index), Err(Error::Pcr { index: named }) if named == index),
                "{index}"
            );
        }
        assert_eq!(
            atomos_error::said(&Pcr::new(PCRS).expect_err("past the bitmap")),
            "pcr: PCR 24 is none of the 24 a PC's TPM has; a selection or a policy of it would \
             bind fewer PCRs than it was asked to"
        );
    }

    #[test]
    fn a_policy_of_several_pcrs_hashes_their_values_in_the_order_of_the_pcrs() {
        // Oracle: TPM 2.0 Part 3, 23.7, written out byte by byte here; the
        // swtpm oracle of the hardware harness holds it to a TPM's own
        // `PolicyGetDigest`. Metamorphic: the order the values are given in
        // changes nothing, the map orders them by their PCR.
        let seven = [0x07u8; 32];
        let eleven = [0x0bu8; 32];
        let old = [0x5au8; 32];
        let expected = standard(
            Standard::TpmPolicy,
            &joined(&[
                &old,
                &0x0000_017Fu32.to_be_bytes(),
                &[0, 0, 0, 1, 0x00, 0x0b, 3, 0x80, 0x08, 0x00],
                &standard(Standard::TpmPolicy, &joined(&[&seven, &eleven])),
            ]),
        );
        let forward = BTreeMap::from([(pcr(7), seven), (pcr(11), eleven)]);
        let backward: BTreeMap<Pcr, [u8; 32]> =
            [(pcr(11), eleven), (pcr(7), seven)].into_iter().collect();
        assert_eq!(policy_pcrs(&old, &forward), expected);
        assert_eq!(policy_pcrs(&old, &backward), expected);
        // PCR 11 alone from noughts is the signed policy of decision 0065.
        assert_eq!(
            policy_pcrs(&[0u8; 32], &BTreeMap::from([(pcr(11), eleven)])),
            policy(&eleven)
        );
    }

    #[test]
    fn an_authorised_policy_names_the_key_and_the_reference_and_nothing_before_it() {
        // Oracle: TPM 2.0 Part 3, 23.16 and its PolicyUpdate, written out.
        // Partition: the empty reference of a `.pcrsig` and a named one give
        // two digests, so an approval under the one never opens the other.
        let name = joined(&[&[0x00, 0x0b], &[0x42; 32]]);
        let first = standard(
            Standard::TpmPolicy,
            &joined(&[&[0u8; 32], &0x0000_016Au32.to_be_bytes(), &name]),
        );
        assert_eq!(
            policy_authorised(&name, b""),
            standard(Standard::TpmPolicy, &joined(&[&first, b""]))
        );
        assert_eq!(
            policy_authorised(&name, b"atomos-floor"),
            standard(Standard::TpmPolicy, &joined(&[&first, b"atomos-floor"]))
        );
        assert_ne!(
            policy_authorised(&name, b""),
            policy_authorised(&name, b"atomos-floor")
        );
    }

    #[test]
    fn an_approval_is_the_policy_and_its_reference_hashed() {
        // Oracle: the TPM's aHash, TPM 2.0 Part 3, 23.16; under the empty
        // reference the SHA-256 of the policy alone, which systemd-measure
        // signs.
        let approved = [0x33u8; 32];
        assert_eq!(
            approval(&approved, b""),
            standard(Standard::TpmPolicy, &approved)
        );
        assert_eq!(
            approval(&approved, b"atomos-floor"),
            standard(Standard::TpmPolicy, &joined(&[&approved, b"atomos-floor"]))
        );
    }

    /// Verifies: REQ-BOOT-117. Technique: partition. Oracle: reference (the value
    /// `systemd-measure` gave).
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

    /// Verifies: REQ-SIGN-87. Technique: partition. Oracle: reference (`systemd-measure`'s `pol`
    /// and a software TPM's value).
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

    /// Verifies: REQ-SIGN-78, REQ-BOOT-118. Technique: partition, syntax. Oracle: specification
    /// (systemd 257's `.sdmagic`).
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

    /// Verifies: REQ-BOOT-117, REQ-SIGN-87. Technique: partition. Oracle: specification
    /// (`systemd-measure`'s short JSON).
    #[test]
    fn what_pcrsig_carries_is_systemd_measure_s_short_json() {
        let written = written(
            &[0xab; 32],
            &Signed {
                policy: [1; 32],
                signature: vec![0xff, 0x00],
            },
        );
        assert_eq!(
            String::from_utf8(written).expect("text"),
            format!(
                "{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{}\",\"pol\":\"{}\",\"sig\":\"/wA=\"}}]}}",
                "ab".repeat(32),
                "01".repeat(32),
            )
        );
    }
}
