// SPDX-License-Identifier: Apache-2.0

//! The storage parent atomos makes its objects under, taken as the machine
//! keeps it: the persistent key at the TCG's storage root key handle,
//! `0x81000001` (TCG TPM v2.0 Provisioning Guidance §7.8), which on an
//! atomos image systemd's `systemd-tpm2-setup-early.service` and
//! `systemd-tpm2-setup.service` put there by systemd's own template (ECC
//! P-256), and which Windows persists by the TCG's (RSA-2048).
//!
//! It is read (`TPM2_ReadPublic`) and accepted where it is a storage key --
//! restricted, decrypting, `fixedTPM`, `fixedParent` and `noDA` --
//! whatever its algorithm or template. Nothing here creates, persists or
//! evicts a parent: who persists one at installation is decided with the
//! machine's identity (roadmap M4.64), not here.

use atomos_cryptography::tpm::{Tpm, attribute};

use crate::Error;

/// The TCG's storage root key handle.
pub const HANDLE: u32 = 0x8100_0001;

/// The attributes a storage parent holds, each named.
const STORAGE: [(u32, &str); 5] = [
    (attribute::RESTRICTED, "restricted"),
    (attribute::DECRYPT, "decrypt"),
    (attribute::FIXED_TPM, "fixedTPM"),
    (attribute::FIXED_PARENT, "fixedParent"),
    (attribute::NO_DA, "noDA"),
];

/// The storage parent, as it was read: its handle and its name, by which
/// whatever is made under it is bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageParent {
    /// Its persistent handle.
    handle: u32,
}

impl StorageParent {
    /// Its persistent handle.
    #[must_use]
    pub fn handle(&self) -> u32 {
        self.handle
    }
}

/// The storage parent kept at [`HANDLE`].
///
/// # Errors
///
/// [`Error::Tpm`] where nothing is kept there
/// (`atomos_cryptography::tpm::Error::Empty`) or the TPM does not answer;
/// [`Error::OwnerElsewhere`] where nothing is kept there and the owner
/// hierarchy holds an authorization, which nothing on the machine was
/// given;
/// [`Error::NoStorageKey`] where what is kept there lacks an attribute of a
/// storage key, each it lacks named.
pub fn take(tpm: &mut Tpm) -> Result<StorageParent, Error> {
    let handle = HANDLE;
    let public = match tpm.persistent(handle) {
        // None made, where nothing could make one: the owner's
        // authorization is another's. Where that does not read, the empty
        // handle is what is said.
        Err(atomos_cryptography::tpm::Error::Empty(_))
            if tpm.owner_authorization_set().unwrap_or(false) =>
        {
            return Err(Error::OwnerElsewhere { handle });
        }
        kept => kept?,
    };
    let lacking: Vec<&str> = STORAGE
        .iter()
        .filter(|(bit, _)| public.attributes & bit == 0)
        .map(|(_, name)| *name)
        .collect();
    if !lacking.is_empty() {
        return Err(Error::NoStorageKey {
            handle,
            what: format!(
                "its attributes are {:#010x}, without {}",
                public.attributes,
                lacking.join(", ")
            ),
        });
    }
    Ok(StorageParent { handle })
}

#[cfg(test)]
mod tests {
    use super::STORAGE;

    /// Verifies: REQ-TPM-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_storage_key_is_named_by_the_five_attributes_of_tpm_2_0_part_2() {
        let bits: u32 = STORAGE.iter().map(|(bit, _)| bit).sum();
        // restricted 16, decrypt 17, fixedTPM 1, fixedParent 4, noDA 10.
        assert_eq!(
            bits,
            (1 << 16) | (1 << 17) | (1 << 1) | (1 << 4) | (1 << 10)
        );
    }
}
