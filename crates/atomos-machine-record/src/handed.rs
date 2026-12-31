// SPDX-License-Identifier: Apache-2.0

//! What PID 1 hands on of the record before the vault opens (decision 0304
//! §3, REQ-BOOT-249): every distinct set of the vault's files among the
//! copies whose checksum holds, newest first, one directory a set below
//! [`VAULTS`], each file under the name it has on the ESP -- so that the
//! unit that opens the vault tries each set as it tries a seal on the ESP,
//! its wraps beside it -- and what was found of every copy, one line each,
//! at [`FINDINGS`]: distinct sets are a trace of tampering. PID 1 writes
//! them on `/run` before systemd starts; the keyring reads them. Both sides
//! take the paths from here.

use crate::record::Vault;

/// Where the sets are handed, on the running machine: `1` the newest.
pub const VAULTS: &str = "/run/atomos-init/vault";

/// Where what was found of the record is left, one line a finding.
pub const FINDINGS: &str = "/run/atomos-init/esp-findings";

/// The most sets handed: two copies on each of three ESPs, the most a
/// boot set holds (decision 0003: one to three disks), each a set of its
/// own only where every copy was written apart. What is past it is
/// another's planting, which the TPM would refuse one by one; its count is
/// said instead.
pub const MOST: usize = 6;

/// A set's seal, by the name it has on the ESP (`EFI/ATOMOS/vault/`).
pub const SEAL: &str = "vault.tpm";

/// A set's master wrap, beside its seal.
pub const MASTER: &str = "master";

/// A set's escrow, beside its seal.
pub const ESCROW: &str = "escrow";

/// A set's passphrase wrap, beside its seal.
pub const UNLOCK: &str = "unlock";

/// The directory of the set numbered `number`, from one, newest first.
#[must_use]
pub fn set(number: usize) -> String {
    format!("{VAULTS}/{number}")
}

/// The files of `vault` as they are handed: each its name and its bytes,
/// the seal first, a wrap where the copy holds it.
#[must_use]
pub fn files(vault: &Vault) -> Vec<(&'static str, &[u8])> {
    let wraps = [
        (MASTER, &vault.master),
        (ESCROW, &vault.escrow),
        (UNLOCK, &vault.unlock),
    ];
    std::iter::once((SEAL, vault.seal.as_slice()))
        .chain(
            wraps
                .into_iter()
                .filter_map(|(name, bytes)| Some((name, bytes.as_deref()?))),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{FINDINGS, MOST, VAULTS, files, set};
    use crate::record::Vault;

    /// Verifies: REQ-BOOT-249. Technique: partition (a set with every wrap,
    /// one with none). Oracle: specification (each file under its name on
    /// the ESP, which `atomos_tpm::device` gives a seal's wraps).
    #[test]
    fn a_set_is_handed_as_the_esp_holds_it_the_seal_first() {
        let whole = Vault {
            seal: vec![1],
            master: Some(vec![2]),
            escrow: Some(vec![3]),
            unlock: Some(vec![4]),
        };
        assert_eq!(
            files(&whole),
            [
                ("vault.tpm", &[1][..]),
                ("master", &[2][..]),
                ("escrow", &[3][..]),
                ("unlock", &[4][..])
            ]
        );
        let seal = Vault {
            seal: vec![1],
            master: None,
            escrow: None,
            unlock: None,
        };
        assert_eq!(files(&seal), [("vault.tpm", &[1][..])]);
        assert_eq!(set(1), "/run/atomos-init/vault/1");
        assert_eq!(set(MOST), "/run/atomos-init/vault/6");
        assert!(FINDINGS.starts_with("/run/atomos-init/") && VAULTS.starts_with("/run/"));
    }
}
