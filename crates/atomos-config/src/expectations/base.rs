// SPDX-License-Identifier: Apache-2.0

//! What every image carries for the hardware, whether or not anybody asked.
//!
//! Two things, and neither is a field (§12c, Q-068). **The processor's
//! microcode**, for both vendors, on every image: nearly every update is a
//! published vulnerability, so it is basic protection rather than a choice.
//! **The general firmware** on every real machine, in the spirit of rather more
//! compatibility than less. A virtual machine does not carry the firmware —
//! virtual hardware needs no blobs — so the firmware claim is a real machine's
//! only; the booted virtual machine is what found it being made of every one.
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

use super::{Breaker, Check, Expectation, Level, Origin, Why};
use crate::schema::{Config, Target};

/// Every image, whatever it is for — and the firmware, for a real machine.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let installed = |facet: &str, package: &str| Expectation {
        breaker: super::in_dpkg(package, "deinstall ok config-files"),
        id: format!("base:{facet}"),
        level: Level::Two,
        origin: Origin::defaulted("base"),
        check: super::installed(package),
    };

    let mut out = vec![
        installed("microcode/intel", "intel-microcode"),
        installed("microcode/amd", "amd64-microcode"),
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Hardware,
                "the kernel's own report of what the processor runs, which nothing on a running \
                 machine changes",
            ),
            id: "base:microcode/revision".to_owned(),
            // What the kernel reports: adopted, in the sense that it is what
            // the processor runs; whether it is our update is said above.
            level: Level::Two,
            origin: Origin::defaulted("base"),
            check: Check::FileContains {
                path: "/proc/cpuinfo".to_owned(),
                // The field and the start of a hexadecimal number, so that a
                // kernel that stopped reporting the revision is a failure.
                needle: "microcode\t: 0x".to_owned(),
            },
        },
    ];
    if config.target_or_default() != Target::Vm {
        out.push(installed("firmware", "firmware-linux-nonfree"));
    }
    out
}
