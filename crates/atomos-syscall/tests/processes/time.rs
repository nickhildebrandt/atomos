// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::time` in a process of its own: the wall clock, which
//! is the machine's, refused to root of a user namespace of the child's.

use atomos_error::said;
use atomos_syscall::thread::{CapabilitySet, capabilities};
use atomos_syscall::time::{ClockId, Timespec, clock_gettime, clock_settime};
use atomos_syscall_process::Errno;
use libtest_mimic::Failed;

use crate::thread::in_namespaces;
use crate::{Part, Start, Test, check, ran};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[Test {
    name: "only_the_wall_clock_is_set_and_only_by_the_initial_namespace",
    body: only_the_wall_clock_is_set_and_only_by_the_initial_namespace,
}];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[Part {
    name: "clock_refused_in_namespace",
    run: clock_refused_in_namespace,
}];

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
