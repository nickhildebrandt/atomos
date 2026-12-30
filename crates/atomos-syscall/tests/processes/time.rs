// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::time` in a process of its own: the wall clock, which
//! is the machine's, refused to root of a user namespace of the child's,
//! and every write the time service makes to the clock's discipline
//! (`clock_adjtime`) refused without `CAP_SYS_TIME` and in such a
//! namespace.

use atomos_error::said;
use atomos_syscall::thread::{CapabilitySet, capabilities};
use atomos_syscall::time::{
    ClockId, Timespec, Timex, TimexModes, clock_adjtime, clock_gettime, clock_settime,
};
use atomos_syscall_process::Errno;
use atomos_test_harness::Failed;

use crate::thread::{in_namespaces, without_capabilities};
use crate::{Part, Start, Test, check, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "only_the_wall_clock_is_set_and_only_by_the_initial_namespace",
        body: only_the_wall_clock_is_set_and_only_by_the_initial_namespace,
    },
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
        name: "clock_refused_in_namespace",
        run: clock_refused_in_namespace,
    },
    Part {
        name: "discipline_refused_without_capabilities",
        run: discipline_refused_without_capabilities,
    },
    Part {
        name: "discipline_refused_in_namespace",
        run: discipline_refused_in_namespace,
    },
];

/// Technique: partition (each clock; nanoseconds out of range; root of a
/// user namespace); oracle: `clock_settime(2)` -- `EINVAL` for a clock that
/// cannot be set and for nanoseconds of 10^9 or more, `EPERM` for a
/// process's processor time -- and `user_namespaces(7)`: a capability held in
/// a namespace other than the initial one governs no resource no namespace
/// holds, the system clock among them.
fn only_the_wall_clock_is_set_and_only_by_the_initial_namespace() -> Result<(), Failed> {
    let now = clock_gettime(ClockId::Realtime).map_err(|error| said(&error))?;
    for clock in [ClockId::Monotonic, ClockId::Boottime] {
        assert_eq!(clock_settime(clock, now), Err(Errno::INVAL));
    }
    let spent = clock_gettime(ClockId::ProcessProfiling).map_err(|error| said(&error))?;
    assert_eq!(
        clock_settime(ClockId::ProcessProfiling, spent),
        Err(Errno::PERM)
    );
    let wrong = Timespec {
        tv_sec: now.tv_sec,
        tv_nsec: 1_000_000_000,
    };
    assert_eq!(clock_settime(ClockId::Realtime, wrong), Err(Errno::INVAL));
    // Root of a user namespace of its own, with `CAP_SYS_TIME` there,
    // a process may still not set the machine's clock -- to the time it
    // already says, were it allowed.
    ran("clock_refused_in_namespace", Start::bare())?.passed()
}

fn clock_refused_in_namespace() -> Result<(), String> {
    in_namespaces()?;
    let held = capabilities().map_err(|error| format!("the capabilities: {}", said(&error)))?;
    check(held.effective.contains(CapabilitySet::SYS_TIME), || {
        format!("no CAP_SYS_TIME: {held:?}")
    })?;
    let now =
        clock_gettime(ClockId::Realtime).map_err(|error| format!("read: {}", said(&error)))?;
    let set = clock_settime(ClockId::Realtime, now);
    check(set == Err(Errno::PERM), || format!("{set:?}"))
}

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
