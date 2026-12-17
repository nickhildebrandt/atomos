// SPDX-License-Identifier: Apache-2.0

//! The manifest that proves the version a build built (decision 0078): no
//! byte of a UKI says the version it is (Q-325), and its name on the ESP is
//! signed by nothing -- so a machine that takes updates believes the name
//! only where the manifest an administrator signed for that version lies
//! beside it. No UKI is laid without one: the build of such a machine is
//! handed a [`Prover`], which signs the version once the UKI is signed for
//! Secure Boot, and the manifest goes beside the UKI on every disk the build
//! writes ([`atomos_image::disk::System::proof`]) and beside the images,
//! for an installation to copy onto every disk it writes.
//!
//! The engine holds no administrator's key and knows no manifest's form:
//! the key is a person's, opened by the command line, and the form is
//! `atomos-update`'s, which reads it on the machine.

/// The version a build built, as its manifest describes it.
#[derive(Debug, Clone, Copy)]
pub struct Built<'a> {
    /// The version: `20261209T0130Z`.
    pub version: &'a str,
    /// The root hash the UKI's command line names.
    pub root_hash: [u8; 32],
    /// The system image, for slot A.
    pub system: &'a [u8],
    /// Its verity partition.
    pub verity: &'a [u8],
    /// The UKI, signed for Secure Boot: the bytes the firmware starts.
    pub uki: &'a [u8],
    /// What it needs of a machine's hardware, which the manifest signs.
    pub requirements: &'a atomos_hardware::requirements::Requirements,
}

/// Why a version could not be proven.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// What signs the manifest that proves a version: an administrator's key
/// the project admits, held by the command line.
pub trait Prover: Sync {
    /// The manifest that proves `built`, signed, as it lies on the ESP.
    ///
    /// # Errors
    ///
    /// Why it could not be signed: a key whose days do not meet the
    /// version's, or one that could not sign.
    fn proof(&self, built: &Built<'_>) -> Result<String, Error>;
}
