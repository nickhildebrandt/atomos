// SPDX-License-Identifier: Apache-2.0

//! A test process's namespaces of its own, entered before its first
//! thread, and the harness that runs a target's tests once they are, each
//! a [`Test`]: the one way the `main` of a `harness = false` target enters
//! a user namespace -- with a network ([`crate::network_namespace::run`],
//! [`crate::network_namespace::administered`]), with a control group
//! namespace ([`crate::peers::run_rooted`]).
//!
//! The kernel makes a user namespace only for a process of one thread
//! (`unshare(2)`), and libtest's harness starts its threads before any test
//! runs: such a target is `harness = false`, and its `main` enters the
//! namespaces on the one thread there is, then hands its tests to the
//! harness of decision 0104. In the user namespace the process's user and
//! group are mapped to themselves (`/proc/self/uid_map`, with `setgroups`
//! denied, as `user_namespaces(7)` asks of an unprivileged process), so
//! that a program the test starts runs as the user it is.
//!
//! **One entry stands outside it:** [`crate::network_namespace::isolated`],
//! which runs a single test of a libtest target in a network of its own,
//! makes the namespaces around its binary run again, through `unshare(1)`,
//! since that binary's threads are started before the test runs.

use std::process::ExitCode;

use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};

/// One test of a `harness = false` target whose `main` enters its
/// namespaces first -- [`crate::network_namespace::run`],
/// [`crate::network_namespace::administered`],
/// [`crate::peers::run_rooted`] --: its name, as libtest lists it, and its
/// body, which panics where it fails.
#[derive(Debug, Clone, Copy)]
pub struct Test {
    /// Its name.
    pub name: &'static str,
    /// What it does.
    pub body: fn(),
}

/// A step of entering that failed: what was asked, and what the kernel
/// answered. Each entry's own error says which namespaces it is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    /// What was asked: the namespaces, a map of `/proc/self`, the
    /// capabilities given up, or a step of the entry's own.
    pub(crate) step: String,
    /// What the kernel answered.
    pub(crate) why: String,
}

/// What turns a failure of `step` into a [`Failure`].
pub(crate) fn failed<E: std::error::Error>(step: impl Into<String>) -> impl FnOnce(E) -> Failure {
    let step = step.into();
    move |error| Failure {
        step,
        why: atomos_error::said(&error),
    }
}

/// The calling process, which has no other thread yet, given a user
/// namespace and the namespaces `beside` of its own -- `named` the step's
/// word for them all --, its user and group mapped to themselves.
///
/// # Errors
///
/// [`Failure`] at the step that failed: the namespaces, for a process with
/// threads, before anything else is changed; the map of its user or group.
pub(crate) fn mapped(beside: UnshareFlags, named: &str) -> Result<(), Failure> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | beside)
        .map_err(failed(named))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        std::fs::write(file, written).map_err(failed(file))?;
    }
    Ok(())
}

/// Every capability of the calling thread given up -- what the user
/// namespace gave its creator --, so that a test's own process holds no
/// more than it would on the machine, and the threads it makes after hold
/// none either.
///
/// # Errors
///
/// [`Failure`] where the kernel refuses.
pub(crate) fn capabilities_given_up() -> Result<(), Failure> {
    let none = atomos_syscall::thread::CapabilitySet::empty();
    atomos_syscall::thread::set_capabilities(atomos_syscall::thread::CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .map_err(failed("its capabilities given up"))
}

/// libtest's arguments read, the process's namespaces `entered` -- unless
/// the tests are only listed -- and `tests` run by the harness of decision
/// 0104, each failing with the reason where they could not be entered,
/// never run outside them.
pub(crate) fn harnessed<E>(tests: &[Test], entered: impl FnOnce() -> Result<(), E>) -> ExitCode
where
    E: std::error::Error + Clone + Send + 'static,
{
    atomos_test_harness::main(Threads::Asked, |arguments| {
        let entered = if arguments.lists() { Ok(()) } else { entered() };
        tests
            .iter()
            .map(|test| {
                let (entered, body) = (entered.clone(), test.body);
                Trial::test(test.name, move || {
                    entered.map_err(|why| Failed::from(atomos_error::said(&why)))?;
                    body();
                    Ok(())
                })
            })
            .collect()
    })
}
