// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::system` in a process of its own: a host name set in a
//! UTS namespace of the child's, and what only the machine's owner may do
//! -- load a module, end the machine -- refused to a child without a
//! capability, or ending no more than a PID namespace of its own.

use atomos_error::said;
use atomos_syscall::process::ChildStatus;
use atomos_syscall::system::{
    ModuleFlags, RebootCommand, finit_module, io_uring_creatable, nodename, reboot, setdomainname,
    sethostname,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::Failed;

use crate::thread::{in_namespaces, without_capabilities};
use crate::{Part, Start, Test, check, ran};

/// The variable a test names the command a child gives [`reboot`] by:
/// `restart` or `halt`.
const COMMAND: &str = "ATOMOS_SYSCALL_TEST_REBOOT";

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_host_name_of_its_own_is_set_in_a_namespace",
        body: a_host_name_of_its_own_is_set_in_a_namespace,
    },
    Test {
        name: "a_domain_name_is_set_in_a_namespace_of_its_own",
        body: a_domain_name_is_set_in_a_namespace_of_its_own,
    },
    Test {
        name: "a_module_is_loaded_only_with_the_right_to",
        body: a_module_is_loaded_only_with_the_right_to,
    },
    Test {
        name: "a_restart_and_a_halt_end_a_pid_namespace_of_their_own",
        body: a_restart_and_a_halt_end_a_pid_namespace_of_their_own,
    },
    Test {
        name: "a_process_without_capabilities_is_answered_as_the_kernel_s_switch_says",
        body: a_process_without_capabilities_is_answered_as_the_kernel_s_switch_says,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "host_name_set",
        run: host_name_set,
    },
    Part {
        name: "host_name_refused",
        run: host_name_refused,
    },
    Part {
        name: "domain_name_set",
        run: domain_name_set,
    },
    Part {
        name: "domain_name_refused",
        run: domain_name_refused,
    },
    Part {
        name: "module_refused",
        run: module_refused,
    },
    Part {
        name: "pid_namespace_ended",
        run: pid_namespace_ended,
    },
    Part {
        name: "rebooted",
        run: rebooted,
    },
    Part {
        name: "reboot_refused",
        run: reboot_refused,
    },
    Part {
        name: "io_uring_as_switched",
        run: io_uring_as_switched,
    },
];

/// Technique: state transition (a UTS namespace of its own, named) and
/// boundary (65 bytes, one past the most); oracle: sethostname(2) --
/// `EINVAL` past `HOST_NAME_MAX`, `EPERM` without `CAP_SYS_ADMIN` -- and
/// uname(2) and proc(5)'s `kernel/hostname`, which say the name set.
///
/// Verifies: SC-18
fn a_host_name_of_its_own_is_set_in_a_namespace() -> Result<(), Failed> {
    ran("host_name_set", Start::bare())?.passed()?;
    ran("host_name_refused", Start::bare())?.passed()
}

fn host_name_set() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWUTS).map_err(|error| format!("a UTS namespace: {}", said(&error)))?;
    sethostname(b"atomos-syscall").map_err(|error| format!("named: {}", said(&error)))?;
    let kept = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map_err(|error| format!("the host name: {}", said(&error)))?;
    check(kept == "atomos-syscall\n", || format!("kept {kept:?}"))?;
    let said = nodename();
    check(
        said.as_deref().ok() == Some(b"atomos-syscall".as_slice()),
        || format!("uname said {said:?}"),
    )?;
    let long = sethostname(&[b'x'; 65]);
    check(long == Err(Errno::INVAL), || format!("65 bytes: {long:?}"))
}

fn host_name_refused() -> Result<(), String> {
    without_capabilities()?;
    let refused = sethostname(b"x");
    check(refused == Err(Errno::PERM), || format!("{refused:?}"))
}

/// The domain name set in a UTS namespace of the caller's own is the one
/// the kernel keeps there; one too long, and one set where the caller may
/// not, are refused (oracle: setdomainname(2) -- `EINVAL` past 64 bytes,
/// `EPERM` without `CAP_SYS_ADMIN` -- and `/proc/sys/kernel/domainname`,
/// which shows the namespace's).
///
/// Verifies: SC-18
fn a_domain_name_is_set_in_a_namespace_of_its_own() -> Result<(), Failed> {
    ran("domain_name_set", Start::bare())?.passed()?;
    ran("domain_name_refused", Start::bare())?.passed()
}

fn domain_name_set() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWUTS).map_err(|error| format!("a UTS namespace: {}", said(&error)))?;
    let long = setdomainname(&[b'x'; 65]);
    check(long == Err(Errno::INVAL), || format!("65 bytes: {long:?}"))?;
    setdomainname(b"(none)").map_err(|error| format!("named: {}", said(&error)))?;
    let kept = std::fs::read_to_string("/proc/sys/kernel/domainname")
        .map_err(|error| format!("the domain name: {}", said(&error)))?;
    check(kept == "(none)\n", || format!("kept {kept:?}"))
}

fn domain_name_refused() -> Result<(), String> {
    without_capabilities()?;
    let refused = setdomainname(b"atomos");
    check(refused == Err(Errno::PERM), || format!("{refused:?}"))
}

/// Technique: partition (a process without `CAP_SYS_MODULE`); oracle:
/// `finit_module(2)` -- `EPERM` without the capability.
fn a_module_is_loaded_only_with_the_right_to() -> Result<(), Failed> {
    // No process here holds CAP_SYS_MODULE in the first user
    // namespace, which loading asks; PID 1's boot loads every module
    // an image needs, and the acceptance tests boot it.
    ran("module_refused", Start::bare())?.passed()
}

fn module_refused() -> Result<(), String> {
    let file =
        std::fs::File::open("/dev/null").map_err(|error| format!("/dev/null: {}", said(&error)))?;
    without_capabilities()?;
    let loaded = finit_module(&file, c"", ModuleFlags::COMPRESSED_FILE);
    check(loaded == Err(Errno::PERM), || format!("{loaded:?}"))
}

/// Technique: partition (a restart, a halt, each without `CAP_SYS_BOOT`);
/// oracle: reboot(2) and `pid_namespaces(7)` -- called by the first process
/// of a PID namespace other than the initial one, a restart kills it by
/// `SIGHUP` and a halt by `SIGINT`; `EPERM` without `CAP_SYS_BOOT`.
fn a_restart_and_a_halt_end_a_pid_namespace_of_their_own() -> Result<(), Failed> {
    // The first process of a PID namespace that asks for a restart is
    // killed by SIGHUP, and for a halt by SIGINT (pid_namespaces(7)):
    // the call's effect, measured where it ends nothing else. A child
    // enters the namespaces and starts that first process, the grandchild,
    // and judges how it ended.
    for command in ["restart", "halt"] {
        let start = Start::bare().set(COMMAND, command);
        ran("pid_namespace_ended", start)?.passed()?;
    }
    // Without CAP_SYS_BOOT, both are refused -- in a child that ends by
    // exiting, so that what it ran is counted.
    ran("reboot_refused", Start::bare())?.passed()
}

/// The command [`COMMAND`] names, and the signal it ends a PID namespace's
/// first process by.
fn command() -> Result<(RebootCommand, Signal), String> {
    match std::env::var(COMMAND).as_deref() {
        Ok("restart") => Ok((RebootCommand::Restart, Signal::HUP)),
        Ok("halt") => Ok((RebootCommand::Halt, Signal::INT)),
        named => Err(format!("no command: {named:?}")),
    }
}

fn pid_namespace_ended() -> Result<(), String> {
    let (command, signal) = command()?;
    in_namespaces()?;
    unshare(UnshareFlags::NEWPID).map_err(|error| format!("a PID namespace: {}", said(&error)))?;
    // The grandchild, the namespace's first process: given the command by
    // the environment this child passes on.
    let ended = ran("rebooted", Start::bare()).map_err(|failed| crate::why(&failed))?;
    check(ended.status == ChildStatus::Killed(signal), || {
        format!("{command:?} ended it {:?}: {}", ended.status, ended.said)
    })
}

fn rebooted() -> Result<(), String> {
    let (command, _) = command()?;
    let refused = reboot(command);
    Err(format!("{command:?} returned: {refused}"))
}

fn reboot_refused() -> Result<(), String> {
    without_capabilities()?;
    for command in [RebootCommand::Halt, RebootCommand::Restart] {
        let refused = reboot(command);
        check(refused == Errno::PERM, || format!("{command:?}: {refused}"))?;
    }
    Ok(())
}

/// Verifies: REQ-SEC-251, SC-5. Technique: decision-table. Oracle: observation.
///
/// The kernel's answer to a process that asks it for an `io_uring`
/// instance is the answer of its switch, and the instance it made,
/// where it made one, is closed: the switch's value as this kernel
/// holds it, for a process without a capability, which no value but 0
/// lets through but by its group. The other values are the rows of the
/// claims on a booted image (`hardening:io_uring/refused/*`), whose
/// breaker sets the switch: a test here does not change the machine's.
fn a_process_without_capabilities_is_answered_as_the_kernel_s_switch_says() -> Result<(), Failed> {
    ran("io_uring_as_switched", Start::bare())?.passed()
}

fn io_uring_as_switched() -> Result<(), String> {
    let before = std::fs::read_dir("/proc/self/fd").map(Iterator::count).ok();
    without_capabilities()?;
    let switch = switched()?;
    let answered = io_uring_creatable();
    check(answered == switch, || {
        format!("answered {answered:?}, the switch says {switch:?}")
    })?;
    // No descriptor left behind, whatever the answer.
    let after = std::fs::read_dir("/proc/self/fd").map(Iterator::count).ok();
    check(after == before, || {
        format!("descriptors before {before:?}, after {after:?}")
    })
}

/// What the kernel's switch says a process without a capability is
/// answered, read from procfs: `io_uring`'s sysctl, absent from a kernel
/// built without it, and the one group its value 1 lets through.
fn switched() -> Result<Result<(), Errno>, String> {
    let read = |name: &str| std::fs::read_to_string(format!("/proc/sys/kernel/{name}"));
    let disabled = match read("io_uring_disabled") {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Err(Errno::NOSYS));
        }
        Err(error) => return Err(format!("io_uring_disabled unread: {}", said(&error))),
    };
    match disabled.trim() {
        "0" => Ok(Ok(())),
        "1" => {
            // Let through by its group alone, which -1 is none of.
            let group = read("io_uring_group")
                .map_err(|error| format!("io_uring_group unread: {}", said(&error)))?;
            let status = std::fs::read_to_string("/proc/self/status")
                .map_err(|error| format!("the status unread: {}", said(&error)))?;
            // As `in_group_p` asks: the file-system group, the fourth
            // of `Gid:`, and the supplementary groups.
            let held = status
                .lines()
                .filter_map(|line| {
                    line.strip_prefix("Groups:").map(str::to_owned).or_else(|| {
                        line.strip_prefix("Gid:")
                            .and_then(|ids| ids.split_whitespace().nth(3))
                            .map(str::to_owned)
                    })
                })
                .any(|held| held.split_whitespace().any(|id| id == group.trim()));
            Ok(if held { Ok(()) } else { Err(Errno::PERM) })
        }
        "2" => Ok(Err(Errno::PERM)),
        other => Err(format!(
            "io_uring_disabled is {other}, which the kernel never holds"
        )),
    }
}
