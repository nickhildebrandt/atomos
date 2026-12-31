// SPDX-License-Identifier: Apache-2.0

//! An instance confined as the map service confines itself for its caller
//! (`atomos_idmap::confinement::confine`), and what it can no longer do:
//! the security claim "once confined, an instance takes no id but its
//! caller's, changes no group list and no capability, makes no socket,
//! starts no program" (decision 0325
//! as amended 2026-12-30, point 7).
//!
//! The instance of these tests is this binary itself, started as the
//! probe: its `main` confines itself for the test's own user and group --
//! while it has one thread, as the service's `main` does -- and then makes
//! the call it is told. It ends with nought where the call succeeded, with
//! the call's error number where it was refused, and is ended by the
//! filter, `SIGSYS`, where the filter refuses it. Each breaker has its
//! control: the same probe taking the caller's own id, which the list lets
//! through, so that the end is the call's and not the probe's.

use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitCode;

use atomos_idmap::confinement::confine;
use atomos_idmap::judgement::Caller;
use atomos_syscall::net::{AddressFamily, SocketType, socket};
use atomos_syscall::process::{Gid, Uid, getgid, getuid, setfsgid, setfsuid, setresgid, setresuid};
use atomos_syscall::thread::{CapabilitySet, CapabilitySets, set_capabilities, setgroups};
use atomos_syscall_process::Errno;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::run::Run;

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The status of a probe that could not be confined.
const UNCONFINED: u8 = 100;

/// The signal the filter ends a process with: `SIGSYS`.
const ENDED_BY_THE_FILTER: i32 = 31;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        return probe(arguments.get(2).map_or("", String::as_str));
    }
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The tests, in their order.
fn trials() -> Vec<Trial> {
    vec![
        Trial::test(
            "the_caller_s_own_ids_are_taken_and_no_other",
            the_caller_s_own_ids_are_taken_and_no_other,
        ),
        Trial::test(
            "no_group_list_capability_socket_or_program_is_made",
            no_group_list_capability_socket_or_program_is_made,
        ),
    ]
}

/// The error's number as a status: what a refused call ends the probe
/// with.
fn refused(errno: Errno) -> ExitCode {
    ExitCode::from(u8::try_from(errno.raw_os_error()).unwrap_or(u8::MAX))
}

/// The status a call's outcome ends the probe with.
fn ended<T>(outcome: Result<T, Errno>) -> ExitCode {
    outcome.map_or_else(refused, |_| ExitCode::SUCCESS)
}

/// The probe: confined for the test's own user and group, then making
/// the call `attack` names.
fn probe(attack: &str) -> ExitCode {
    let (user, group) = (getuid(), getgid());
    // The service admits no caller of root's (`judgement::ADMISSION`): no
    // instance is confined for root, so no probe is.
    if user.is_root() {
        return ExitCode::from(UNCONFINED);
    }
    if confine(Caller::new(user.as_raw(), group.as_raw())).is_err() {
        return ExitCode::from(UNCONFINED);
    }
    match attack {
        "own" => ended(
            setresgid(None, Some(group), None).and_then(|()| setresuid(None, Some(user), None)),
        ),
        "root-user" => ended(setresuid(None, Some(Uid::ROOT), None)),
        "root-group" => ended(setresgid(None, Some(Gid::ROOT), None)),
        "real-user" => ended(setresuid(Some(user), None, None)),
        "saved-user" => ended(setresuid(None, None, Some(user))),
        // The file system's ids answer no error, only the one they were:
        // the call made at all is what the filter ends.
        "file-user" => {
            let _ = setfsuid(Uid::ROOT);
            ExitCode::SUCCESS
        }
        "file-group" => {
            let _ = setfsgid(Gid::ROOT);
            ExitCode::SUCCESS
        }
        "groups" => ended(setgroups(&[])),
        "capabilities" => ended(set_capabilities(CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        })),
        "socket" => ended(socket(AddressFamily::UNIX, SocketType::STREAM, None)),
        // Started as every test starts one: its first new thread or
        // process is the end of the probe.
        "program" => ended(Run::new("/bin/true").output().map_err(|_| Errno::IO)),
        _ => ExitCode::from(u8::MAX),
    }
}

/// How the probe told `attack` ended: its status, or the signal that
/// ended it.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    Status(i32),
    Signal(i32),
}

/// The probe run with `attack`.
fn run(attack: &str) -> Result<Ending, Failed> {
    let this = std::env::current_exe()
        .map_err(|error| format!("this binary: {}", atomos_error::said(&error)))?;
    let out = Run::new(this)
        .args([PROBE, attack])
        .output()
        .map_err(|error| format!("the probe: {}", atomos_error::said(&error)))?;
    match (out.status.code(), out.status.signal()) {
        (Some(status), _) => Ok(Ending::Status(status)),
        (None, Some(signal)) => Ok(Ending::Signal(signal)),
        (None, None) => Err(format!("the probe ended neither way: {:?}", out.status).into()),
    }
}

/// `attack` held to end as `expected`.
fn held(attack: &str, expected: &Ending) -> Result<(), Failed> {
    let ending = run(attack)?;
    if ending == Ending::Status(i32::from(UNCONFINED)) {
        return Err(format!("the probe of {attack} could not be confined").into());
    }
    if ending != *expected {
        return Err(format!("{attack} ended as {ending:?}, not as {expected:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-ENV-40. Technique: partition, fault-injection. Oracle:
/// observation.
///
/// The caller's own group and user taken as the effective ones succeed --
/// the control, and the argument conditions read as the kernel passes `-1`
/// (`0xFFFFFFFF`, zero-extended) -- and every other change of an id ends
/// the instance: the machine's root as the effective user and as the
/// effective group, the real user, the saved user (setresuid(2)), and the
/// file system's user and group (setfsuid(2), setfsgid(2)) -- the filter's
/// end, `SIGSYS`.
fn the_caller_s_own_ids_are_taken_and_no_other() -> Result<(), Failed> {
    held("own", &Ending::Status(0))?;
    for attack in [
        "root-user",
        "root-group",
        "real-user",
        "saved-user",
        "file-user",
        "file-group",
    ] {
        held(attack, &Ending::Signal(ENDED_BY_THE_FILTER))?;
    }
    Ok(())
}

/// Verifies: REQ-ENV-40. Technique: partition. Oracle: observation.
///
/// No group list set (`setgroups(2)`), no capability changed (`capset(2)`),
/// no socket made (`socket(2)`), and no program started (`clone(2)` and
/// `execve(2)`, which starting one begins with): each ends the instance.
fn no_group_list_capability_socket_or_program_is_made() -> Result<(), Failed> {
    for attack in ["groups", "capabilities", "socket", "program"] {
        held(attack, &Ending::Signal(ENDED_BY_THE_FILTER))?;
    }
    Ok(())
}
