// SPDX-License-Identifier: Apache-2.0

//! Where the image's signed PCR policy is handed to systemd ([decision
//! 0065]).
//!
//! systemd's stub lays what the UKI carries in `.pcrsig` and `.pcrpkey` into
//! the initramfs, as `/.extra/tpm2-pcr-signature.json` and
//! `/.extra/tpm2-pcr-public-key.pem`. systemd reads them there only while it
//! runs in an initramfs -- which on an atomos machine it never does: the
//! initramfs is `atomos-init`'s. So PID 1 copies both from [`FROM`] into the
//! new root's [`TO`] before it hands over, where the service manager and
//! `systemd-creds` look for them once the system runs, and where the device
//! signer reads the key and the signature it signs by. How PID 1 hands them
//! on is its own (`atomos_init::policy`).
//!
//! [decision 0065]: ../../../docs/decisions/0065-the-signed-pcr-policy.md

/// Where systemd's stub lays them, in the initramfs.
pub const FROM: &str = "/.extra";

/// Where systemd looks for them once the system runs, under the new root.
pub const TO: &str = "run/systemd";

/// The two files, by the names systemd gives them in both places: the
/// signature, then its key.
pub const FILES: [&str; 2] = ["tpm2-pcr-signature.json", "tpm2-pcr-public-key.pem"];

/// The signature's file of [`FILES`].
pub const SIGNATURE: &str = FILES[0];

/// The key's file of [`FILES`].
pub const KEY: &str = FILES[1];

#[cfg(test)]
mod tests {
    use super::{FILES, FROM, KEY, SIGNATURE, TO};

    /// Verifies: decision 0065. Technique: example. Oracle: specification,
    /// the decision -- the names systemd's stub lays the policy under in
    /// the initramfs, and the directory systemd looks for them in once the
    /// system runs.
    #[test]
    fn the_policy_is_named_and_placed_as_systemd_names_and_reads_it() {
        assert_eq!(FROM, "/.extra");
        assert_eq!(TO, "run/systemd");
        assert_eq!(SIGNATURE, "tpm2-pcr-signature.json");
        assert_eq!(KEY, "tpm2-pcr-public-key.pem");
        assert_eq!(FILES, [SIGNATURE, KEY]);
    }
}
