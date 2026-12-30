// SPDX-License-Identifier: Apache-2.0

//! What a real machine carries for its hardware where its project consents.
//!
//! Two things, both the project's one consent for everything proprietary
//! (Q-521, amending Q-068; [`crate::proprietary`]): **the processor's
//! microcode**, for both vendors -- nearly every update is a published
//! vulnerability -- and **the general firmware**. Both on a real machine of
//! a project that writes `proprietary: true`, and neither on a virtual one:
//! the kernel loads no microcode under a hypervisor, and virtual hardware
//! needs no blobs. The revision the processor runs is claimed on every
//! machine, whoever applied it: it is what somebody compares against a
//! vendor's advisory, and more so where the project takes none.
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
use crate::expectations::subjects::Id;
use crate::schema::Config;

/// The revision on every machine -- and the microcode and the firmware on a
/// real machine of a project that consents.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    // Said at the project's consent, which is what takes them.
    let consent = Origin::in_the_project("proprietary", Some(config.proprietary.defined.line()));
    let installed = |facet: &str, package: &str| Expectation {
        breaker: super::off_the_list(package),
        id: Id::of(format!("base:{facet}")),
        level: Level::Two,
        origin: consent.clone(),
        check: super::installed(package),
    };

    let mut out = vec![Expectation {
        breaker: Breaker::Unbreakable(
            Why::Hardware,
            "the kernel's own report of what the processor runs, which nothing on a running \
                 machine changes",
        ),
        id: Id::of("base:microcode/revision"),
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
    }];
    if crate::proprietary::parts(config).microcode_and_firmware {
        out.extend([
            installed("microcode/intel", "intel-microcode"),
            installed("microcode/amd", "amd64-microcode"),
            installed("firmware", "firmware-linux-nonfree"),
        ]);
    }
    out
}
