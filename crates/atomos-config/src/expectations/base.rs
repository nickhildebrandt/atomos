// SPDX-License-Identifier: Apache-2.0

//! What every image carries for the hardware, whether or not anybody asked.
//!
//! Two things, and neither is a field (§12c, Q-068). **The processor's
//! microcode**, for both vendors, on every image: nearly every update is a
//! published vulnerability, so it is basic protection rather than a choice.
//! **The general firmware** on every real machine, in the spirit of rather more
//! compatibility than less. A virtual machine will not carry the firmware —
//! virtual hardware needs no blobs — and every target built today is real
//! hardware.
//!
//! ## What the revision claim can and cannot say
//!
//! The owner asked for a claim that reads the microcode revision out of
//! `/proc/cpuinfo`, and it is here: the kernel reports the revision the
//! processor is running, which is the number somebody compares against a
//! vendor advisory. What it cannot say on its own is that *our* update was the
//! one applied — in a virtual machine the hypervisor decides the revision and
//! refuses updates from the guest, so the test machine reports whatever it was
//! given. That the update reaches the kernel early is proved where it can be:
//! the delivery step's own test finds both files at the start of the initrd.

use super::{Check, Expectation, Level, Origin};

/// Every image, whatever it is for.
pub(super) fn derive() -> Vec<Expectation> {
    let installed = |facet: &str, package: &str| Expectation {
        id: format!("base:{facet}"),
        level: Level::Two,
        origin: Origin::defaulted("base"),
        check: Check::CommandOutputContains {
            argv: vec![
                "dpkg-query".to_owned(),
                "-W".to_owned(),
                "-f=${Status}".to_owned(),
                package.to_owned(),
            ],
            needle: "install ok installed".to_owned(),
        },
    };

    vec![
        installed("microcode/intel", "intel-microcode"),
        installed("microcode/amd", "amd64-microcode"),
        installed("firmware", "firmware-linux-nonfree"),
        Expectation {
            id: "base:microcode/revision".to_owned(),
            level: Level::Four,
            origin: Origin::defaulted("base"),
            check: Check::FileContains {
                path: "/proc/cpuinfo".to_owned(),
                // The field and the start of a hexadecimal number, so that a
                // kernel that stopped reporting the revision is a failure.
                needle: "microcode\t: 0x".to_owned(),
            },
        },
    ]
}
