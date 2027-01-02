// SPDX-License-Identifier: Apache-2.0

//! An image admitted to be written: before atomos Setup writes the UKI that
//! started it onto a disk, and before the updater writes a version pushed
//! to it, the running system judges the UKI's signer and its version
//! (roadmap M8.51, decision 0078 as amended 2026-12-27) -- one check for
//! both, here.
//!
//! **The signer by the certificates the running image names**
//! ([`SIGNERS`]). The build lays the project's db certificate into every
//! image's `/usr` as data, which dm-verity holds to the root hash of the
//! UKI the firmware admitted: what the running system believes is what
//! Secure Boot and dm-verity proved it is. Nothing beside an image on a
//! medium or on the wire is believed -- whoever swaps an image swaps a key
//! beside it -- and a signature is believed as [`crate::signed_data::Vouching`]
//! believes it: the very `SignedData` the project's key makes of the
//! image's hash. The file names one certificate or more: a version signed
//! by the project's next key is admitted where the running image names it
//! beside the present one (item 5).
//!
//! **The version from the signed image itself** (D-20261223-0641-3, no
//! manifest): `IMAGE_VERSION` in the UKI's `.osrel`, which the signature
//! covers -- never a file's name. Setup admits no version older than the
//! one it runs ([`Admitted::not_older_than`]); the updater holds it to its
//! minimum and to the manifest signed for it, as before.
//!
//! **Judged on the bytes written** ([`admitted`] takes the UKI's bytes, which
//! the caller holds and writes): nothing can be swapped between the
//! judgement and the writing.

use std::path::Path;

use atomos_syscall_process::bounded;

use crate::signed_data::{self, Unvouched, Vouching};
use crate::uki::{self, Section};

/// Where an image keeps the certificates of the keys its project signs its
/// UKIs with, in PEM, one or more (Q-323): in `/usr`, which dm-verity
/// verifies, written by the build from the certificate of the key it signs
/// with.
pub const SIGNERS: &str = "/usr/lib/atomos/secure-boot-db.pem";

/// The most bytes the certificates are read to, through the one bounded
/// read (`atomos_syscall_process::bounded`): a few certificates in PEM are
/// a few kilobytes.
const LARGEST: u64 = 1 << 20;

atomos_error::error! {
    /// Why the certificates the running image names were not read.
    #[derive(Debug)]
    pub enum Unread {
        /// The file could not be read.
        #[error(
            "reading {path}, the certificates of the keys this system's project signs its images \
             with, which every image of atomos carries", path = path.display()
        )]
        Read {
            /// Where.
            path: std::path::PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The file is past a mebibyte: no list of certificates is.
        #[error("{path} is larger than {LARGEST} bytes, which no list of certificates is", path = path.display())]
        TooLarge {
            /// Where.
            path: std::path::PathBuf,
        },
        /// The file holds no certificate believed.
        #[error("{path} names no certificate a signature is believed by", path = path.display())]
        Unbelieved {
            /// Where.
            path: std::path::PathBuf,
            /// Why.
            #[source]
            source: signed_data::Error,
        },
    }
}

/// The certificates the image whose root is at `root` names ([`SIGNERS`]),
/// each believed.
///
/// # Errors
///
/// [`Unread`]: the file not read, past a mebibyte, or naming no
/// certificate believed.
pub fn signers(root: &Path) -> Result<Vouching, Unread> {
    let path = root.join(SIGNERS.trim_start_matches('/'));
    let text = bounded::read_file_text(&path, LARGEST).map_err(|error| match error {
        bounded::Unreadable::Read(bounded::Error::Longer { .. }) => {
            Unread::TooLarge { path: path.clone() }
        }
        bounded::Unreadable::Read(bounded::Error::Unread { .. })
        | bounded::Unreadable::NoText { .. } => Unread::Read {
            path: path.clone(),
            source: error.into(),
        },
    })?;
    Vouching::read_pem(&text).map_err(|source| Unread::Unbelieved { path, source })
}

atomos_error::error! {
    /// What an image is refused for (item 4): another project's, not signed,
    /// damaged, without a version, or older than the one that runs. Said as a
    /// person reads it -- in atomos Setup, on its console and in the journal,
    /// and back to the administrator who pushed it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// Signed by none of the keys the running image names.
        #[error(
            "the image is signed by another project's key, not by this project's ({believed}): a \
             machine of this project starts nothing another project signed, and it is not written"
        )]
        Foreign {
            /// The certificates believed, by their SHA-256.
            believed: String,
        },
        /// Not signed at all.
        #[error(
            "the image is not signed: a machine of this project starts no image its project did not \
             sign, and it is not written"
        )]
        Unsigned,
        /// Not the image its project's key signed, or no image.
        #[error("the image is damaged -- {0} -- and it is not written")]
        Damaged(String),
        /// Signed, and saying no version in its signed `.osrel`.
        #[error(
            "the image says no version in its signed os-release, as every build of atomos writes \
             one: an image is the version it says, and one that says none is not written"
        )]
        Unversioned,
        /// Older than the version that runs.
        #[error(
            "the image is version {version}, older than {own}, the version this system runs: \
             nothing older than what runs is written"
        )]
        Older {
            /// The image's version.
            version: String,
            /// The version that runs.
            own: String,
        },
    }
}

/// An image admitted: the version its signed `.osrel` says, and the
/// certificate whose key signed it, by its SHA-256 -- a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// The version, `IMAGE_VERSION` of the UKI's signed `.osrel`, written as
    /// a build writes one (`20261209t0130z`).
    pub version: String,
    /// The SHA-256 of the certificate whose key signed it.
    pub signer: [u8; 32],
}

impl Admitted {
    /// It, where its version is not older than `own`, the version that runs:
    /// atomos Setup's rule.
    ///
    /// # Errors
    ///
    /// [`Refusal::Older`].
    pub fn not_older_than(self, own: &str) -> Result<Self, Refusal> {
        // Versions are moments written alike, `YYYYMMDDTHHMMZ`: in the order
        // of their text.
        if self.version.as_str() < own {
            return Err(Refusal::Older {
                version: self.version,
                own: own.to_owned(),
            });
        }
        Ok(self)
    }
}

/// `uki`, admitted to be written by `signers`: signed by one of their keys
/// as atomos signs, and saying its version in its signed `.osrel`.
///
/// # Errors
///
/// [`Refusal`]: what it was found to be.
pub fn admitted(uki: &[u8], signers: &Vouching) -> Result<Admitted, Refusal> {
    let signer = signers
        .vouched(uki)
        .map_err(|unvouched| match unvouched {
            Unvouched::Unsigned => Refusal::Unsigned,
            Unvouched::Foreign { believed } => Refusal::Foreign { believed },
            damaged @ (Unvouched::NotAnImage(_)
            | Unvouched::Changed { .. }
            | Unvouched::Forged { .. }) => Refusal::Damaged(damaged.to_string()),
        })?
        .fingerprint();
    let version = uki::carried(uki, Section::OsRelease)
        .ok()
        .and_then(|release| std::str::from_utf8(release).ok())
        .and_then(|release| atomos_init::slot::field(release, atomos_init::slot::VERSION))
        .filter(|version| atomos_update_interface::is_version(version))
        .ok_or(Refusal::Unversioned)?;
    Ok(Admitted {
        version: version.to_owned(),
        signer,
    })
}
