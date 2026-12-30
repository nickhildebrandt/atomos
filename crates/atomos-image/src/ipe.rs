// SPDX-License-Identifier: Apache-2.0

//! The policy of the kernel's Integrity Policy Enforcement (IPE) an image
//! loads where its machine's contents admit it (Q-578, roadmap M4.9): what
//! the image's own dm-verity volume holds is executed, loaded as a kernel
//! module or loaded as firmware, and nothing else is, whoever asks; every
//! other operation IPE knows -- a kexec image or initramfs, IMA's policy, a
//! certificate -- falls to the policy's default, which refuses
//! ([measurement 0555]).
//!
//! The policy names the image's root hash, so it is written once the image
//! is laid out, and it cannot lie in the volume it names: it travels beside
//! it. Its text is IPE's grammar
//! (`Documentation/admin-guide/LSM/ipe.rst@v7.3.10`): a header that names
//! the policy and its version, a default that refuses, and one rule a
//! permitted operation. Signed, it is what systemd's loader reads as
//! `<NAME>.p7b` from `/run/ipe`, taking the policy's name from the file's
//! (`src/core/ipe-setup.c@v257`).
//!
//! [measurement 0555]: ../../../docs/measurements/0555-ipe-on-the-line-s-kernel.md

use crate::verity::Verity;

/// What the policy is called: in its header, and the stem of the file
/// systemd's loader reads it from.
pub const NAME: &str = "atomos_verified";

/// The operations the policy permits from the image's volume, as IPE names
/// them.
pub const PERMITTED: [&str; 3] = ["EXECUTE", "KMODULE", "FIRMWARE"];

/// A policy's version as IPE reads it: three numbers of 16 bits, compared
/// in their order (`security/ipe/policy.c@v7.3.10`, `ver_to_u64`). A loaded
/// policy is activated only at a version no lower than the active one's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// The first number.
    pub major: u16,
    /// The second.
    pub minor: u16,
    /// The third.
    pub revision: u16,
}

/// The policy of the image whose volume `verity` holds, at `version`: its
/// text, unsigned. The volume's digests are SHA-256 ([`crate::verity`]),
/// and so is the root hash the policy names.
#[must_use]
pub fn text(verity: &Verity, version: Version) -> String {
    let root = verity.root_hash();
    let mut policy = format!(
        "policy_name={NAME} policy_version={}.{}.{}\nDEFAULT action=DENY\n",
        version.major, version.minor, version.revision
    );
    for operation in PERMITTED {
        policy.push_str("op=");
        policy.push_str(operation);
        policy.push_str(" dmverity_roothash=sha256:");
        policy.push_str(&root);
        policy.push_str(" action=ALLOW\n");
    }
    policy
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{NAME, PERMITTED, Version, text};
    use crate::verity::Verity;

    /// A volume of root hash `root`; the rest of its tree says nothing to
    /// the policy.
    fn volume(root: [u8; 32]) -> Verity {
        Verity {
            root,
            salt: [0; 32],
            data_blocks: 1,
            hash_blocks: 1,
            parity_blocks: 0,
        }
    }

    /// Requirement: Q-578 and roadmap M4.9 -- the policy permits execution,
    /// modules and firmware from the image's own volume alone and refuses
    /// everything else. Technique: example. Oracle: the text the line's
    /// kernel 7.3.10 took and systemd 257's loader activated in measurement
    /// 0555, for the volume of that root hash, byte for byte.
    #[test]
    fn the_policy_is_the_text_the_line_s_kernel_took() {
        let mut root = [0u8; 32];
        hex::decode_to_slice(
            "eaac96e5b89abc25356e05e9b7354e852b3392b25775245a1c098fbb8f8279d1",
            &mut root,
        )
        .expect("a root hash");
        let version = Version {
            major: 0,
            minor: 0,
            revision: 1,
        };
        assert_eq!(
            text(&volume(root), version),
            "policy_name=atomos_verified policy_version=0.0.1\n\
             DEFAULT action=DENY\n\
             op=EXECUTE dmverity_roothash=sha256:eaac96e5b89abc25356e05e9b7354e852b3392b25775245a1c098fbb8f8279d1 action=ALLOW\n\
             op=KMODULE dmverity_roothash=sha256:eaac96e5b89abc25356e05e9b7354e852b3392b25775245a1c098fbb8f8279d1 action=ALLOW\n\
             op=FIRMWARE dmverity_roothash=sha256:eaac96e5b89abc25356e05e9b7354e852b3392b25775245a1c098fbb8f8279d1 action=ALLOW\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: the same, for every image: its header names the
        /// policy and the version given, its default refuses, and each
        /// permitted operation is allowed from the volume of its root hash
        /// alone, nothing else said. Technique: property over every root
        /// hash and version. Oracle: IPE's grammar
        /// (`Documentation/admin-guide/LSM/ipe.rst@v7.3.10`: `policy_name`,
        /// `policy_version` of three numbers, `DEFAULT action=`, `op=`
        /// with `dmverity_roothash=sha256:<hexadecimal>`).
        #[test]
        fn every_image_s_policy_allows_its_own_volume_alone(
            root in any::<[u8; 32]>(),
            major in any::<u16>(),
            minor in any::<u16>(),
            revision in any::<u16>(),
        ) {
            let said = text(&volume(root), Version { major, minor, revision });
            let lines: Vec<&str> = said.lines().collect();
            prop_assert!(said.ends_with('\n') && said.is_ascii());
            prop_assert_eq!(
                lines[0],
                format!("policy_name={NAME} policy_version={major}.{minor}.{revision}")
            );
            prop_assert_eq!(lines[1], "DEFAULT action=DENY");
            prop_assert_eq!(lines.len(), 2 + PERMITTED.len());
            for (line, operation) in lines[2..].iter().zip(PERMITTED) {
                prop_assert_eq!(
                    *line,
                    format!("op={operation} dmverity_roothash=sha256:{} action=ALLOW", hex::encode(root))
                );
            }
        }

        /// Requirement: a policy replaces the active one only at a higher
        /// version, as the kernel compares them. Technique: property over
        /// pairs of versions. Oracle: the kernel's `ver_to_u64`
        /// (`security/ipe/policy.c@v7.3.10`): the three numbers as one of 48
        /// bits, the first highest.
        #[test]
        fn versions_are_ordered_as_the_kernel_orders_them(
            a in any::<(u16, u16, u16)>(),
            b in any::<(u16, u16, u16)>(),
        ) {
            let kernel = |(major, minor, revision): (u16, u16, u16)| {
                (u64::from(major) << 32) | (u64::from(minor) << 16) | u64::from(revision)
            };
            let version = |(major, minor, revision): (u16, u16, u16)| Version { major, minor, revision };
            prop_assert_eq!(version(a).cmp(&version(b)), kernel(a).cmp(&kernel(b)));
        }
    }
}
