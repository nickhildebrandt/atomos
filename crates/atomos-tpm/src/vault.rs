// SPDX-License-Identifier: Apache-2.0

//! The vault's seal (decision 0258 as amended 2026-12-23): the machine
//! vault's secret, sealed once by the TPM under the moment of the start
//! after -- not of the start that seals --, written on every ESP of the boot
//! set, and opened in that moment alone.
//!
//! **Sealed for the next start.** `TPM2_Create` evaluates no PCR: it takes
//! the object's `authPolicy` as a digest and binds it. So the program that
//! seals -- atomos Setup at installation, `atomos test`'s stand-in for it --
//! hands [`seal`] the moment the machine will start in ([`Moment`]: the
//! image's PCR-policy key for PCR 11, PCR 12 at noughts, PCR 7 as the next
//! start will hold it), whatever its own boot measured: Setup's start
//! leaves PCR 12 non-zero (UKI profile 1), and a seal bound to the PCRs
//! as they are while it runs would open in Setup alone. Before the secret
//! is sealed, the policy worked out here is held to the TPM's own reckoning
//! of the same steps in a trial session ([`atomos_cryptography::tpm::Tpm::trial`]):
//! a policy the TPM would work out otherwise is a seal that never opens,
//! and nothing is sealed to it ([`Error::Disagrees`]). Where the firmware
//! measured its debug mode into that PCR 7, the installation says so as a
//! warning before it seals, and seals all the same
//! ([`crate::device::firmware_debug_mode`]).
//!
//! **The object** ([`ATTRIBUTES`]): a sealed data object (`keyedHash`, no
//! scheme), `fixedTPM` and `fixedParent` -- it loads under this TPM's
//! storage parent alone --, `noDA` -- a machine that lost power without
//! `TPM2_Shutdown` counts a dictionary-attack failure at its next start, and
//! a TPM in lockout would keep the vault shut exactly then --,
//! `adminWithPolicy` -- no command of the ADMIN role, which the policy has
//! no step for, can be authorised -- and `userWithAuth` clear: its policy
//! alone opens it, never its empty authorization value.
//!
//! **On every ESP.** [`seal`] writes the object on each place it is given,
//! one after the other, each written under a name of its own, synced, given
//! the seal's name and its directory synced before the next is begun: a
//! start that lost power between two places finds the first whole, and
//! the other lacking or as it was ([`found`]).
//!
//! **Opened** ([`open`]) by the program that holds the vault, in its own
//! unit, in the moment: the object held first to what atomos seals -- it
//! loads under the storage parent, its kind, its attributes and its policy
//! the moment's -- and refused, named, where not; then the TPM decides,
//! walking a session through the moment's steps. The secret never leaves
//! the process that opened it.

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{KeyPair, Kind, ObjectPublic, Sealing, Tpm, attribute};
use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name};

use crate::Error;
use crate::key::{LARGEST_HALF, half};
use crate::parent::StorageParent;
use crate::policy::{Moment, SignedPolicy};

/// The vault's seal's `TPMA_OBJECT`: `fixedTPM`, `fixedParent`, `noDA` and
/// `adminWithPolicy`; nothing else.
pub const ATTRIBUTES: u32 = attribute::FIXED_TPM
    | attribute::FIXED_PARENT
    | attribute::NO_DA
    | attribute::ADMIN_WITH_POLICY;

/// The TCG's identifier of a `keyedHash` object, a sealed data object's
/// type (TPM 2.0 Part 2, §6.3, `TPM_ALG_KEYEDHASH`).
const KEYED_HASH: u16 = 0x0008;

/// The length of a PCR's value: SHA-256's.
const PCR: usize = 32;

/// The largest file read as a seal: two marshalled halves of
/// [`LARGEST_HALF`] bytes each, with their lengths, and PCR 7's value.
pub const LARGEST: usize = 2 * (2 + LARGEST_HALF) + PCR;

/// The vault's seal as an ESP keeps it: its `TPM2B_PUBLIC` followed by its
/// `TPM2B_PRIVATE`, each a two-byte big-endian length and its bytes -- the
/// framing of a kept key ([`crate::key::KeyBlob`]) -- and the 32 bytes of
/// PCR 7 it was sealed for (Q-499): what tells a machine whose Secure Boot
/// state changed from a seal made otherwise ([`check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The two halves.
    pair: KeyPair,
    /// PCR 7 as the moment it was sealed for held it. Nothing vouches for
    /// it: it says only which Secure Boot state to work the seal's policy
    /// out for, and the policy the TPM loaded is the proof.
    secure_boot: [u8; PCR],
}

impl Sealed {
    /// The seal as it is kept.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.pair.public.as_slice(),
            self.pair.wrapped.as_slice(),
            self.secure_boot.as_slice(),
        ]
        .concat()
    }

    /// The seal kept as `bytes`. Only its framing is read here: the TPM
    /// reads the structures as it loads them, and [`check`] holds them to
    /// the vault's seal. ESPs are not signed, so these are any bytes
    /// whoever held the disk wrote.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where `bytes` are not two marshalled halves of at
    /// most [`LARGEST_HALF`] bytes each followed by a PCR's 32 bytes, and
    /// nothing after them.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let (public, rest) = half(bytes).ok_or(Error::Unread("its public area"))?;
        let (private, rest) = half(rest).ok_or(Error::Unread("its private part"))?;
        let secure_boot = <[u8; PCR]>::try_from(rest)
            .map_err(|_| Error::Unread("the Secure Boot state it was sealed for"))?;
        Ok(Self {
            pair: KeyPair {
                public: public.to_vec(),
                wrapped: private.to_vec(),
            },
            secure_boot,
        })
    }
}

/// What the vault's seal is made to under `moment`.
#[must_use]
pub fn sealing(moment: &Moment) -> Sealing {
    Sealing {
        attributes: ATTRIBUTES,
        policy: moment.digest(),
    }
}

/// What came of a seal on each place it was to be written, in the order
/// they were written.
#[derive(Debug)]
pub struct Written {
    /// The seal.
    pub sealed: Sealed,
    /// Each place, and what the file system said where it was not written.
    pub places: Vec<(PathBuf, Result<(), std::io::Error>)>,
}

/// The one seal function: `secret` sealed by `tpm` under `parent` for
/// `moment` -- the moment of the start after, worked out by the caller --
/// and written on every place of `places`, each a seal's path on an ESP of
/// the boot set, one after the other, each synced before the next.
///
/// # Errors
///
/// [`Error::Disagrees`] where the TPM's trial digest of the moment's steps
/// is not [`Moment::digest`]; [`Error::Tpm`] where the TPM does not answer
/// or does not seal; [`Error::NotTheSeal`] where what it made does not hold
/// as the vault's seal. A place that could not be written is no error
/// here: it is said in [`Written::places`].
pub fn seal(
    tpm: &mut Tpm,
    parent: &StorageParent,
    moment: &Moment,
    secret: &[u8],
    places: &[PathBuf],
) -> Result<Written, Error> {
    agreed(
        moment.digest(),
        tpm.trial(parent.handle(), &moment.trial())?,
    )?;
    let pair = tpm.seal(parent.handle(), &sealing(moment), secret, None)?;
    let sealed = Sealed {
        pair,
        secure_boot: moment.secure_boot(),
    };
    check(tpm, parent, &sealed, moment)?;
    let bytes = sealed.to_bytes();
    let places = places
        .iter()
        .map(|place| (place.clone(), put(place, &bytes)))
        .collect();
    Ok(Written { sealed, places })
}

/// Whether `computed`, a policy worked out without a TPM, is `reckoned`, the
/// TPM's own for the same steps.
pub(crate) fn agreed(computed: [u8; 32], reckoned: [u8; 32]) -> Result<(), Error> {
    if computed == reckoned {
        return Ok(());
    }
    Err(Error::Disagrees {
        computed: atomos_hexadecimal::encode(computed),
        tpm: atomos_hexadecimal::encode(reckoned),
    })
}

/// `bytes` put at `place` by the one replacement (§5d rule 52): written
/// beside it under the ESP's one prefix (`kept::ESP_STAGING`), which PID 1
/// forgets where a stop left it, synced, given `place`'s name and the
/// directory synced -- FAT renames nothing atomically, so a rename cut
/// short finds the new file whole. No mode is given: FAT keeps none of a
/// file's own, its mount's masks say it. The one way a file of the vault's
/// is put on an ESP: the seal, and the device's master wrap and escrow
/// beside it (D-20261224-0120).
///
/// # Errors
///
/// What the file system said where the file or a directory above it could
/// not be made, written, synced or renamed, of its kind and naming the file
/// ([`Unput`]).
pub fn put(place: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    written(place, bytes).map_err(|why| unput(place, why))
}

atomos_error::error! {
    /// A file of the vault's that was not put whole at its place on an ESP:
    /// the file named, and what the file system said under it.
    #[error("{} was not put whole on its ESP", place.display())]
    #[derive(Debug)]
    pub struct Unput {
        /// The file's place.
        pub place: PathBuf,
        /// What the file system said.
        #[source]
        pub why: std::io::Error,
    }
}

/// `why`, the file system's answer at `place`, as an error of its kind that
/// names the file ([`Unput`]).
pub(crate) fn unput(place: &Path, why: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        why.kind(),
        Unput {
            place: place.to_owned(),
            why,
        },
    )
}

/// `bytes` put at `place` as [`put`] says, its error the file system's
/// alone.
fn written(place: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let directory = std::path::absolute(place.parent().unwrap_or(Path::new(".")))?;
    std::fs::create_dir_all(&directory)?;
    // Each directory above the file kept by its parent too, up to its file
    // system's root -- a name on FAT is an entry of the directory above it
    // -- made here or found: a directory found is no proof that it was
    // synced, as a put before this one may have made it and failed its
    // sync, and a sync answering none now proves nothing of that one; a
    // directory synced again with nothing to write costs no write
    // (assurance-r6-1).
    let mut below = directory.as_path();
    while let Some(parent) = below.parent() {
        if std::fs::metadata(parent)?.dev() != std::fs::metadata(below)?.dev() {
            break;
        }
        replacement::directory_synced(Name::path(parent))?;
        below = parent;
    }
    // Staged under the ESP's one prefix, which PID 1 forgets beneath
    // atomos's own directory before the volume is mounted (decision 0067).
    let replacement = replacement::Replacement::beside_with_prefix(
        place,
        Attributes::masked(0o600),
        Existing::Replaced,
        atomos_syscall_process::kept::ESP_STAGING,
    )?;
    replacement.file().write_all(bytes)?;
    replacement.commit()
}

atomos_error::error! {
    /// Why a place of the boot set lacks a seal that reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Lack {
        /// Nothing is there.
        #[error("it keeps no seal")]
        Absent,
        /// The file could not be read.
        #[error("its seal could not be read ({0})")]
        Unread(String),
        /// The file is larger than any seal.
        #[error("its seal is larger than {LARGEST} bytes, which no seal is")]
        Large,
        /// The file is not a seal's framing.
        #[error("its seal is damaged: {0}")]
        Damaged(String),
    }
}

/// What the places of the boot set keep: each seal that reads, in the
/// order of `places`, and each place that lacks one, with why.
#[derive(Debug, Default)]
pub struct Found {
    /// The seals that read, and where.
    pub sealed: Vec<(PathBuf, Sealed)>,
    /// The places that keep none that reads.
    pub lacking: Vec<(PathBuf, Lack)>,
}

/// What each of `places` keeps, read no further than [`LARGEST`].
#[must_use]
pub fn found(places: &[PathBuf]) -> Found {
    let mut found = Found::default();
    for place in places {
        match read(place) {
            Ok(sealed) => found.sealed.push((place.clone(), sealed)),
            Err(lack) => found.lacking.push((place.clone(), lack)),
        }
    }
    found
}

/// The seal at `place`, read through the one bounded read
/// (`atomos_syscall_process::bounded`), or why there is none that reads:
/// opened as a vault's file is, through no link at its name and without
/// waiting, and held to being a regular file, as its one writer ([`put`])
/// makes it.
fn read(place: &Path) -> Result<Sealed, Lack> {
    let file = match atomos_syscall_process::file::regular(place) {
        Ok(file) => file,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Err(Lack::Absent),
        Err(why) => return Err(Lack::Unread(atomos_error::said(&why))),
    };
    let bytes = match bounded::read(file, LARGEST as u64) {
        Ok(bytes) => bytes,
        Err(bounded::Error::Longer { .. }) => return Err(Lack::Large),
        Err(why) => {
            return Err(Lack::Unread(atomos_error::said(&std::io::Error::from(
                why.at(place),
            ))));
        }
    };
    Sealed::read(&bytes).map_err(|why| Lack::Damaged(why.to_string()))
}

/// `sealed` held to the vault's seal of `moment`: loaded under `parent` --
/// so made by this TPM under it --, a sealed data object, its attributes
/// exactly [`ATTRIBUTES`] and its policy `moment`'s.
///
/// # Errors
///
/// [`Error::Tpm`] where it does not load; [`Error::AnotherSecureBootState`]
/// where its policy is `moment`'s in all but PCR 7 -- the machine's
/// measured state changed since it was sealed; [`Error::NotTheSeal`] naming
/// what else differs.
pub fn check(
    tpm: &mut Tpm,
    parent: &StorageParent,
    sealed: &Sealed,
    moment: &Moment,
) -> Result<(), Error> {
    held(
        &tpm.loaded(parent.handle(), &sealed.pair)?,
        sealed.secure_boot,
        moment,
    )
}

/// `loaded`, the public area a seal loaded with, held to the vault's seal
/// of `moment` -- `sealed_for` the PCR 7 the seal says it was sealed for.
///
/// A policy other than the moment's is told apart by working it out again
/// under `sealed_for`: where that is the loaded policy, the seal was made
/// by this TPM for this image's PCR-policy key and reference, and PCR 7
/// alone moved -- the policy, a SHA-256 digest over all three, is the proof,
/// whatever the file says.
fn held(loaded: &ObjectPublic, sealed_for: [u8; PCR], moment: &Moment) -> Result<(), Error> {
    if loaded.kind != Kind::Other(KEYED_HASH) {
        return Err(Error::NotTheSeal(format!(
            "it is a {:?} object, not a sealed data object",
            loaded.kind
        )));
    }
    if loaded.attributes != ATTRIBUTES {
        return Err(Error::NotTheSeal(format!(
            "its attributes are {:#010x}, not {ATTRIBUTES:#010x}",
            loaded.attributes
        )));
    }
    if loaded.policy == moment.digest() {
        return Ok(());
    }
    if loaded.policy == moment.clone().in_secure_boot_state(sealed_for).digest() {
        return Err(Error::AnotherSecureBootState {
            sealed: atomos_hexadecimal::encode(sealed_for),
            now: atomos_hexadecimal::encode(moment.secure_boot()),
        });
    }
    Err(Error::NotTheSeal(format!(
        "its policy is {}, not this moment's {}, nor this moment's under the PCR 7 it says it was \
         sealed for: another image's PCR-policy key or another reference",
        atomos_hexadecimal::encode(&loaded.policy),
        atomos_hexadecimal::encode(moment.digest())
    )))
}

/// The secret `sealed` keeps, opened by `tpm` in `moment` as `signed` --
/// the image's signature of PCR 11 -- shows it, once the seal is held to
/// the vault's ([`check`]).
///
/// # Errors
///
/// [`Error::NotTheSeal`] for an object atomos does not seal so;
/// [`Error::AnotherSecureBootState`] for one sealed alike under another
/// PCR 7; [`Error::Tpm`] with `atomos_cryptography::tpm::Error::PolicyRefused`
/// where the TPM refuses the moment -- after `sysinit`, under another
/// PCR 7, with PCR 12 at anything but noughts, under an approval another
/// key or another reference signed --, and for any other refusal.
pub fn open(
    tpm: &mut Tpm,
    parent: &StorageParent,
    sealed: &Sealed,
    moment: &Moment,
    signed: &SignedPolicy,
) -> Result<atomos_secret::Bytes, Error> {
    check(tpm, parent, sealed, moment)?;
    Ok(tpm.unseal(parent.handle(), &sealed.pair, &moment.steps(signed), None)?)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tpm::{Kind, ObjectPublic, attribute};
    use proptest::prelude::*;

    use super::{ATTRIBUTES, LARGEST, LARGEST_HALF, Lack, PCR, Sealed, found, held, put};
    use crate::Error;
    use crate::policy::{Moment, PolicyKey};

    /// A PCR-policy key's public half, made once by `openssl genrsa 2048`.
    fn moment() -> Moment {
        Moment::new(
            PolicyKey::read(include_bytes!(
                "../tests/fixtures/policy-key/policy-key-one.pem"
            ))
            .expect("a key"),
            [7; 32],
        )
    }

    /// Two halves framed as a seal, without the PCR 7 it was sealed for.
    fn halves(public: &[u8], private: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for half in [public, private] {
            bytes.extend_from_slice(&u16::try_from(half.len()).expect("short").to_be_bytes());
            bytes.extend_from_slice(half);
        }
        bytes
    }

    /// Two halves framed as a seal, sealed for PCR 7 at sevens.
    fn framed(public: &[u8], private: &[u8]) -> Vec<u8> {
        [halves(public, private), vec![7; PCR]].concat()
    }

    /// Verifies: REQ-TPM-17. Technique: partition. Oracle: specification.
    /// A policy the TPM works out otherwise is refused, both named.
    #[test]
    fn nothing_is_sealed_to_a_policy_the_tpm_works_out_otherwise() {
        assert!(super::agreed([1; 32], [1; 32]).is_ok());
        assert_eq!(
            super::agreed([1; 32], [2; 32])
                .expect_err("refused")
                .to_string(),
            format!(
                "the policy worked out here, {}, is not the TPM's own for the same steps, {}: \
                 nothing is sealed to it",
                "01".repeat(32),
                "02".repeat(32)
            )
        );
    }

    /// Verifies: REQ-TPM-17. Technique: partition. Oracle: specification.
    #[test]
    fn the_seal_s_attributes_are_its_four_bits_of_tpm_2_0_part_2() {
        // fixedTPM 1, fixedParent 4, noDA 10, adminWithPolicy 7;
        // sensitiveDataOrigin 5, userWithAuth 6, restricted 16, decrypt 17
        // and sign 18 clear.
        assert_eq!(ATTRIBUTES, (1 << 1) | (1 << 4) | (1 << 7) | (1 << 10));
        for clear in [5, 6, 16, 17, 18] {
            assert_eq!(ATTRIBUTES & (1 << clear), 0, "bit {clear}");
        }
        assert_eq!(super::sealing(&moment()).attributes, ATTRIBUTES);
        assert_eq!(super::sealing(&moment()).policy, moment().digest());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-17. Technique: property. Oracle: relation.
        /// A seal reads back as the bytes it is kept as.
        #[test]
        fn a_seal_reads_back_as_it_was_kept(
            public in proptest::collection::vec(any::<u8>(), 1..=LARGEST_HALF),
            private in proptest::collection::vec(any::<u8>(), 1..=LARGEST_HALF),
        ) {
            let bytes = framed(&public, &private);
            prop_assert_eq!(Sealed::read(&bytes).expect("read").to_bytes(), bytes);
        }

        /// Verifies: REQ-TPM-17. Technique: property. Oracle: invariant.
        /// Any bytes are read as what they are, or refused.
        #[test]
        fn any_bytes_are_read_as_they_are_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            if let Ok(sealed) = Sealed::read(&bytes) {
                prop_assert_eq!(sealed.to_bytes(), bytes);
            }
        }
    }

    /// Verifies: REQ-TPM-17. Technique: boundary. Oracle: specification.
    #[test]
    fn a_seal_that_is_not_two_halves_is_refused_naming_what() {
        let refused = |bytes: &[u8], what: &str| matches!(Sealed::read(bytes), Err(Error::Unread(said)) if said == what);
        assert!(refused(&[], "its public area"));
        assert!(refused(
            &framed(&vec![1; LARGEST_HALF + 1], &[1]),
            "its public area"
        ));
        assert!(refused(&[0, 1, 1], "its private part"));
        // PCR 7 it was sealed for: none, one byte short, one byte over.
        let state = "the Secure Boot state it was sealed for";
        assert!(refused(&halves(&[1], &[2]), state));
        let framed_whole = framed(&[1], &[2]);
        assert!(refused(&framed_whole[..framed_whole.len() - 1], state));
        let mut trailing = framed_whole.clone();
        trailing.push(3);
        assert!(refused(&trailing, state));
        assert_eq!(
            LARGEST,
            framed(&[1; LARGEST_HALF], &[1; LARGEST_HALF]).len()
        );
    }

    /// A loaded public area of `kind` with `attributes` and `policy`.
    fn loaded(kind: Kind, attributes: u32, policy: [u8; 32]) -> ObjectPublic {
        ObjectPublic {
            kind,
            attributes,
            policy: policy.to_vec(),
            name: vec![0, 0x0b],
        }
    }

    /// Verifies: REQ-TPM-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_loaded_object_is_the_seal_only_as_a_sealed_data_object_of_its_attributes_and_policy() {
        let moment = moment();
        let sealed = Kind::Other(0x0008);
        let now = moment.secure_boot();
        assert_eq!(
            held(
                &loaded(sealed.clone(), ATTRIBUTES, moment.digest()),
                now,
                &moment
            ),
            Ok(())
        );
        let refused = |public: ObjectPublic| match held(&public, now, &moment) {
            Err(Error::NotTheSeal(why)) => why,
            other => panic!("refused as no seal: {other:?}"),
        };
        assert_eq!(
            refused(loaded(Kind::Rsa, ATTRIBUTES, moment.digest())),
            "it is a Rsa object, not a sealed data object"
        );
        let weaker = ATTRIBUTES | attribute::USER_WITH_AUTH;
        assert_eq!(
            refused(loaded(sealed.clone(), weaker, moment.digest())),
            format!("its attributes are {weaker:#010x}, not {ATTRIBUTES:#010x}")
        );
        assert!(
            refused(loaded(sealed.clone(), ATTRIBUTES, [0; 32]))
                .starts_with(&format!("its policy is {}, not", "00".repeat(32)))
        );
        // Sealed for the empty reference, held to another: another policy.
        let referenced = moment.clone().referenced(b"atomos-floor");
        assert!(matches!(
            held(
                &loaded(sealed, ATTRIBUTES, moment.digest()),
                now,
                &referenced
            ),
            Err(Error::NotTheSeal(_))
        ));
    }

    /// Verifies: REQ-TPM-17. Technique: decision table. Oracle:
    /// specification. One refusal alone is the machine's measured state
    /// (Q-499): the seal made for this image's PCR-policy key and reference
    /// under another PCR 7. A seal made for another key or reference -- the
    /// version's doing --, or one whose recorded PCR 7 is not what its
    /// policy was made for, is no seal of this moment, whatever PCR 7 it
    /// names: decided over what differs between the seal's moment and this
    /// one, and whether the recorded PCR 7 is the one sealed for.
    #[test]
    fn only_a_seal_made_alike_under_another_pcr_7_is_another_secure_boot_state() {
        let now = moment();
        let before = [9; 32];
        let other_key = Moment::new(
            PolicyKey::read(include_bytes!(
                "../tests/fixtures/policy-key/policy-key-other.pem"
            ))
            .expect("a key"),
            now.secure_boot(),
        );
        let sealed_under =
            |moment: &Moment| loaded(Kind::Other(0x0008), ATTRIBUTES, moment.digest());
        let measured = now.clone().in_secure_boot_state(before);
        assert_eq!(
            held(&sealed_under(&measured), before, &now),
            Err(Error::AnotherSecureBootState {
                sealed: "09".repeat(32),
                now: "07".repeat(32),
            })
        );
        let not_the_seal = |public: ObjectPublic, said: [u8; 32]| {
            matches!(held(&public, said, &now), Err(Error::NotTheSeal(_)))
        };
        // The PCR 7 it names is not the one its policy was made for.
        assert!(not_the_seal(sealed_under(&measured), [8; 32]));
        // Another key, another reference, under this PCR 7 or another.
        assert!(not_the_seal(sealed_under(&other_key), now.secure_boot()));
        assert!(not_the_seal(
            sealed_under(&other_key.clone().in_secure_boot_state(before)),
            before
        ));
        assert!(not_the_seal(
            sealed_under(&measured.clone().referenced(b"atomos-floor")),
            before
        ));
        assert!(
            Error::AnotherSecureBootState {
                sealed: "09".repeat(32),
                now: "07".repeat(32),
            }
            .to_string()
            .contains("made for another Secure Boot state of this machine")
        );
    }

    /// A test's directory of its own.
    fn directory() -> atomos_testkit::shallow::Directory {
        atomos_testkit::shallow::directory("tpm-vault").expect("a directory of its own")
    }

    /// Verifies: REQ-TPM-17. Technique: state transition. Oracle:
    /// specification. A seal put is read back whole; a place that lacks one
    /// is named with why, and the others' seals read in their order.
    #[test]
    fn each_place_keeps_the_seal_put_or_is_named_with_what_it_lacks() {
        let at = directory();
        let bytes = framed(&[1, 2, 3], &[4]);
        let place = |name: &str| at.path().join(name).join("vault.tpm");
        let (whole, absent, damaged, large, cut) = (
            place("whole"),
            place("absent"),
            place("damaged"),
            place("large"),
            place("cut"),
        );
        put(&whole, &bytes).expect("put");
        // What a put cut short before its rename left: a new file beside the
        // seal's place, under another name, and no seal.
        std::fs::create_dir_all(cut.parent().expect("a directory")).expect("made");
        std::fs::write(cut.with_extension("new"), &bytes).expect("written");
        std::fs::create_dir_all(damaged.parent().expect("a directory")).expect("made");
        std::fs::write(&damaged, [0, 5, 1]).expect("written");
        std::fs::create_dir_all(large.parent().expect("a directory")).expect("made");
        std::fs::write(&large, vec![0; LARGEST + 1]).expect("written");
        let found = found(&[
            absent.clone(),
            whole.clone(),
            damaged.clone(),
            large.clone(),
            cut.clone(),
        ]);
        assert_eq!(found.sealed.len(), 1);
        assert_eq!(found.sealed[0].0, whole);
        assert_eq!(found.sealed[0].1.to_bytes(), bytes);
        assert!(
            !whole.with_extension("new").exists(),
            "the new name is taken away"
        );
        assert_eq!(
            found.lacking,
            [
                (absent, Lack::Absent),
                (
                    damaged,
                    Lack::Damaged("the bytes are no kept key: its public area".to_owned())
                ),
                (large, Lack::Large),
                (cut, Lack::Absent),
            ]
        );
    }

    /// Verifies: REQ-TPM-17. Technique: partition, and fault injection
    /// through the replacement's seam. Oracle: specification. A place that
    /// cannot be written says why; one put again is replaced whole.
    #[test]
    fn a_place_that_cannot_be_written_says_why_and_one_put_again_is_replaced() {
        let at = directory();
        let blocked = at.path().join("file");
        std::fs::write(&blocked, "a file where a directory goes").expect("written");
        assert!(put(&blocked.join("vault.tpm"), &[1]).is_err());
        let place = at.path().join("esp").join("vault.tpm");
        put(&place, &framed(&[1], &[2])).expect("put");
        put(&place, &framed(&[3], &[4])).expect("put again");
        assert_eq!(std::fs::read(&place).expect("read"), framed(&[3], &[4]));
        // Staged under the ESP's one prefix: a stop before its name leaves
        // a file PID 1 forgets, never the replacement's default name.
        {
            let staging = atomos_syscall_process::replacement::injected::unnamed_files_refused();
            let crash = atomos_syscall_process::replacement::injected::crash_before(
                atomos_syscall_process::replacement::Step::Place,
            );
            assert!(put(&place, &framed(&[9], &[9])).is_err());
            drop((crash, staging));
            let left: Vec<String> = std::fs::read_dir(place.parent().expect("a directory"))
                .expect("listed")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|name| name != "vault.tpm")
                .collect();
            assert_eq!(left.len(), 1, "{left:?}");
            assert!(
                left.iter()
                    .all(|name| name.starts_with(atomos_syscall_process::kept::ESP_STAGING)),
                "{left:?}"
            );
            for name in left {
                std::fs::remove_file(place.with_file_name(name)).expect("taken away");
            }
        }
        // Its directories found, they are synced again: where that fails,
        // the put fails and the place holds what it held (assurance-r6-1).
        let failing = atomos_syscall_process::replacement::injected::syncs_failing(0, 1);
        assert!(put(&place, &framed(&[5], &[6])).is_err());
        drop(failing);
        assert_eq!(std::fs::read(&place).expect("read"), framed(&[3], &[4]));
        // A directory in the seal's place is no file to read, and a place
        // below a file cannot be opened: each unread, not absent.
        let unread = at.path().join("unread");
        std::fs::create_dir_all(unread.join("vault.tpm")).expect("made");
        let found = found(&[unread.join("vault.tpm"), blocked.join("vault.tpm")]);
        assert!(
            matches!(&found.lacking[0].1, Lack::Unread(said) if said == "it is a directory, not a regular file"),
            "{found:?}"
        );
        assert!(
            matches!(&found.lacking[1].1, Lack::Unread(said) if said.contains("os error 20")),
            "{found:?}"
        );
    }
}
