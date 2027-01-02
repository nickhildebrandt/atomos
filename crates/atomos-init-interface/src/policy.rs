// SPDX-License-Identifier: Apache-2.0

//! Where the image's signed PCR policy is handed to systemd ([decision
//! 0065]).
//!
//! systemd's stub lays what the UKI carries in `.pcrsig` and `.pcrpkey` into
//! the initramfs, as `/.extra/tpm2-pcr-signature.json` and
//! `/.extra/tpm2-pcr-public-key.pem`. systemd reads them there only while it
//! runs in an initramfs -- which on an atomos machine it never does: the
//! initramfs is `atomos-init`'s. So PID 1 copies both from where the stub
//! lays them (`atomos_image_names::policy`) into the new root's [`TO`]
//! before it hands over, where the service manager and
//! `systemd-creds` look for them once the system runs, and where the device
//! signer reads the key and the signature it signs by. How PID 1 hands them
//! on is its own (`atomos_init::policy`).
//!
//! [decision 0065]: ../../../docs/decisions/0065-the-signed-pcr-policy.md

/// Where systemd looks for them once the system runs, under the new root.
pub const TO: &str = "run/systemd";

#[cfg(test)]
mod tests {
    use super::TO;

    /// Verifies: decision 0065. Technique: example. Oracle: specification,
    /// the decision -- the directory systemd looks for the policy in once
    /// the system runs.
    #[test]
    fn the_policy_is_placed_where_systemd_reads_it() {
        assert_eq!(TO, "run/systemd");
    }
}
