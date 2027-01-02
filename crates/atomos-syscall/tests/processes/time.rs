// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::time` in a process of its own: every write the time
//! service makes to the clock's discipline (`clock_adjtime`) refused
//! without `CAP_SYS_TIME` and to root of a user namespace of the child's.

use atomos_syscall::time::{Timespec, Timex, TimexModes, clock_adjtime};
use atomos_syscall_process::Errno;
use atomos_test_harness::Failed;

use crate::thread::{in_namespaces, without_capabilities};
use crate::{Part, Start, Test, check, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_write_without_the_capability_to_set_the_clock_is_refused",
        body: a_write_without_the_capability_to_set_the_clock_is_refused,
    },
    Test {
        name: "the_clock_is_the_initial_namespace_s_even_to_root_with_every_capability",
        body: the_clock_is_the_initial_namespace_s_even_to_root_with_every_capability,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "discipline_refused_without_capabilities",
        run: discipline_refused_without_capabilities,
    },
    Part {
        name: "discipline_refused_in_namespace",
        run: discipline_refused_in_namespace,
    },
];

/// Technique: partition (each write the time service makes, with no
/// capability); oracle: adjtimex(2) -- every write but a read is refused
/// `EPERM` without `CAP_SYS_TIME`, before it changes anything.
fn a_write_without_the_capability_to_set_the_clock_is_refused() -> Result<(), Failed> {
    // In a child of the test's with every capability dropped -- so that a
    // test run as root still sets nothing.
    ran("discipline_refused_without_capabilities", Start::bare())?.passed()
}

fn discipline_refused_without_capabilities() -> Result<(), String> {
    without_capabilities()?;
    for modes in [
        TimexModes::FREQUENCY,
        TimexModes::MAXERROR | TimexModes::ESTERROR | TimexModes::STATUS,
        TimexModes::SETOFFSET,
        TimexModes::OFFSET | TimexModes::STATUS,
    ] {
        let timex = Timex {
            modes,
            time: Timespec {
                tv_sec: 0,
                tv_nsec: -1,
            },
            ..Timex::READ
        };
        let written = clock_adjtime(&timex).map(drop);
        check(written == Err(Errno::PERM), || {
            format!("{modes:?}: {written:?}")
        })?;
    }
    Ok(())
}

/// Technique: state transition (root of a user namespace of its own);
/// oracle: `user_namespaces(7)` -- `CAP_SYS_TIME` held there governs no
/// clock, the wall clock not being the namespace's.
fn the_clock_is_the_initial_namespace_s_even_to_root_with_every_capability() -> Result<(), Failed> {
    ran("discipline_refused_in_namespace", Start::bare())?.passed()
}

fn discipline_refused_in_namespace() -> Result<(), String> {
    in_namespaces()?;
    let written = clock_adjtime(&Timex {
        modes: TimexModes::FREQUENCY,
        ..Timex::READ
    })
    .map(drop);
    check(written == Err(Errno::PERM), || format!("{written:?}"))
}
