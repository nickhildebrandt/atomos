// SPDX-License-Identifier: Apache-2.0

//! `io_uring` refused to every process of every image, by the kernel's own
//! switch (D-20261227-1555-9: "`io_uring` stays forbidden"): `io_uring`'s
//! operations run past every seccomp filter, and the kernel's exploits have
//! gone through it (decision 0139, which refuses it to every helper).
//!
//! The switch is `kernel.io_uring_disabled`, a row of the hardening's
//! table ([`super::ALWAYS`]) at 2, which the kernel documents as "`io_uring`
//! creation is disabled for all processes. `io_uring_setup()` always fails
//! with -EPERM" (`Documentation/admin-guide/sysctl/kernel.rst`, Linux
//! 6.12): root's too, which its value 1 would let through. It is the same
//! form as kexec's, `kernel.kexec_load_disabled`, on every image -- never by
//! a role (D-20261223-0828) and never by what the image holds.
//!
//! What the row is held to on a running machine is twofold: the value, as
//! every row of the table is (`hardening:io_uring`); and its effect, here --
//! that the kernel answers a process that asks for an instance `EPERM`,
//! root's holding every capability and the overflow user's holding none
//! (`atomos-testd io-uring`), each in a transient unit of its own, under no
//! seccomp filter, so that the refusal is the switch's and no filter's.
//! Broken by the switch set to 0, the kernel's default, under which both
//! are given an instance.

use super::super::{Argv, Breaker, Check, Expectation, Level, Origin, setting_written};

/// The kernel's switch, `kernel.io_uring_disabled`: its file under
/// `/proc/sys`, which a breaker writes.
const SWITCH_PATH: &str = "kernel/io_uring_disabled";

/// The switch's value that refuses `io_uring` to every process.
pub(super) const REFUSED: &str = "2";

/// The switch's value that refuses it to none, the kernel's default.
const GIVEN: &str = "0";

/// Each side the kernel is asked from, `atomos-testd io-uring`'s name for
/// it, and the properties of the transient unit that asks: root's, holding
/// every capability; and the overflow user's, 65534 (`nobody` and
/// `nogroup`, fixed on every image), holding none. A user by its number and
/// not `DynamicUser=`, which implies `RestrictSUIDSGID=`, a seccomp filter
/// of systemd's, under which no refusal would be the switch's alone.
const SIDES: [(&str, &[&str]); 2] = [
    ("privileged", &[]),
    ("unprivileged", &["--uid=65534", "--gid=65534"]),
];

/// That the kernel refuses `io_uring` to a process of each side, by its
/// switch.
///
/// Verifies: REQ-SEC-251. Class P: the kernel's answer to the one call that
/// makes an instance, read from the kernel by a process of each kind it
/// tells apart.
pub(super) fn io_uring_refused() -> Vec<Expectation> {
    SIDES
        .into_iter()
        .map(|(side, properties)| Expectation {
            breaker: Breaker::Commands {
                breaks: setting_written(SWITCH_PATH, GIVEN),
                mends: setting_written(SWITCH_PATH, REFUSED),
                outcome: atomos_test_answer::Outcome::Otherwise,
            },
            id: format!("hardening:io_uring/refused/{side}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "systemd-run".to_owned(),
                    ["--quiet", "--wait", "--pipe", "--collect"]
                        .into_iter()
                        .chain(properties.iter().copied())
                        .chain([super::super::reading::TESTD, "io-uring", side])
                        .map(str::to_owned)
                        .collect(),
                ),
            },
        })
        .collect()
}
