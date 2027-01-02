// SPDX-License-Identifier: Apache-2.0

//! Where the stub lays the image's signed PCR policy in the initramfs
//! ([decision 0065]): `.pcrsig` and `.pcrpkey`, each as a file of an
//! archive of its own after the image's, where `atomos-init` reads them and
//! hands them on to systemd (`atomos_init_interface::policy`, where
//! systemd reads them once the system runs). atomos's own stub writes them
//! here, and so did systemd's, under the names systemd gives them.
//!
//! [decision 0065]: ../../../docs/decisions/0065-the-signed-pcr-policy.md

/// Where the stub lays them, in the initramfs.
pub const FROM: &str = "/.extra";

/// The two files, by the names systemd gives them in both places: the
/// signature, then its key.
pub const FILES: [&str; 2] = ["tpm2-pcr-signature.json", "tpm2-pcr-public-key.pem"];

/// The signature's file of [`FILES`], `.pcrsig`'s bytes.
pub const SIGNATURE: &str = FILES[0];

/// The key's file of [`FILES`], `.pcrpkey`'s bytes.
pub const KEY: &str = FILES[1];

#[cfg(test)]
mod tests {
    use super::{FILES, FROM, KEY, SIGNATURE};

    /// Verifies: REQ-BOOT-89, REQ-BOOT-275. Technique: partition. Oracle:
    /// specification, decision 0065 -- the names systemd's stub lays the
    /// policy under in the initramfs, which atomos's own stub keeps.
    #[test]
    fn the_policy_is_named_and_placed_as_systemd_s_stub_lays_it() {
        assert_eq!(FROM, "/.extra");
        assert_eq!(SIGNATURE, "tpm2-pcr-signature.json");
        assert_eq!(KEY, "tpm2-pcr-public-key.pem");
        assert_eq!(FILES, [SIGNATURE, KEY]);
    }
}
