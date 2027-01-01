// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::system` in a process of its own: a host name set in a
//! UTS namespace of the child's, and what only the machine's owner may do
//! -- load a module, end the machine -- refused to a child without a
//! capability, or ending no more than a PID namespace of its own; and a
//! memory file sealed against writing, mapped shared by another process
//! than its maker, refused a userfaultfd's registration.

use std::io::Write as _;
use std::os::fd::AsFd as _;

use atomos_error::said;
use atomos_syscall::fs::{self, MemfdFlags, SealFlags};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::system::{
    ModuleFlags, RebootCommand, disable_ctrl_alt_del, finit_module, io_uring_creatable, nodename,
    reboot, setdomainname, sethostname,
};
use atomos_syscall::userfaultfd::Userfaultfd;
use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Kind, ReadOnly, map};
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
        name: "ctrl_alt_del_is_switched_off_by_the_machine_s_first_process_alone",
        body: ctrl_alt_del_is_switched_off_by_the_machine_s_first_process_alone,
    },
    Test {
        name: "a_process_without_capabilities_is_answered_as_the_kernel_s_switch_says",
        body: a_process_without_capabilities_is_answered_as_the_kernel_s_switch_says,
    },
    Test {
        name: "a_sealed_memory_file_s_shared_mapping_is_refused_a_userfaultfd",
        body: a_sealed_memory_file_s_shared_mapping_is_refused_a_userfaultfd,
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
        name: "ctrl_alt_del_in_a_pid_namespace",
        run: ctrl_alt_del_in_a_pid_namespace,
    },
    Part {
        name: "ctrl_alt_del_asked_of_a_namespace",
        run: ctrl_alt_del_asked_of_a_namespace,
    },
    Part {
        name: "ctrl_alt_del_refused",
        run: ctrl_alt_del_refused,
    },
    Part {
        name: "io_uring_as_switched",
        run: io_uring_as_switched,
    },
    Part {
        name: "sealed_holes_unregistered",
        run: sealed_holes_unregistered,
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

/// Verifies: REQ-POWER-25, SC-16. Technique: partition. Oracle: specification.
///
/// The classes: the first process of a PID namespace of its own, holding
/// `CAP_SYS_BOOT` there; a process without it. The specification: reboot(2)
/// and Linux 6.12's `kernel/reboot.c`: the command
/// `LINUX_REBOOT_CMD_CAD_OFF` asked in any PID namespace but the first is
/// refused `EINVAL` by `reboot_pid_ns` -- and returns, where a restart or a
/// halt asked there ends the namespace -- and without `CAP_SYS_BOOT`
/// `EPERM`; the kernel's answer read as it gave it, never as the errno a
/// call before left. What it does where it is taken, on the machine's
/// first process, is atomos-init's claim in the initramfs
/// (`power::ctrl_alt_del_ends_no_run_in_the_initramfs_nor_at_the_console_once_or_in_a_burst`,
/// a QEMU test).
fn ctrl_alt_del_is_switched_off_by_the_machine_s_first_process_alone() -> Result<(), Failed> {
    ran("ctrl_alt_del_in_a_pid_namespace", Start::bare())?.passed()?;
    ran("ctrl_alt_del_refused", Start::bare())?.passed()
}

fn ctrl_alt_del_in_a_pid_namespace() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWPID).map_err(|error| format!("a PID namespace: {}", said(&error)))?;
    // The grandchild, the namespace's first process, holding every
    // capability of the user namespace that owns it: refused, and alive.
    ran("ctrl_alt_del_asked_of_a_namespace", Start::bare())
        .map_err(|failed| crate::why(&failed))?
        .passed()
        .map_err(|failed| crate::why(&failed))
}

fn ctrl_alt_del_asked_of_a_namespace() -> Result<(), String> {
    let asked = disable_ctrl_alt_del();
    check(asked == Err(Errno::INVAL), || {
        format!("asked in a PID namespace of its own: {asked:?}")
    })
}

fn ctrl_alt_del_refused() -> Result<(), String> {
    without_capabilities()?;
    let asked = disable_ctrl_alt_del();
    check(asked == Err(Errno::PERM), || format!("{asked:?}"))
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

/// The pages of each memory file the test hands its child.
const SEALED_PAGES: usize = 2;

/// A memory file of [`SEALED_PAGES`], its first page of sevens: where
/// `sealed`, the rest written as noughts and the whole sealed by the one
/// writer of a sealed memory file (`memfd_sealed`, against writing,
/// shrinking and growing); where not, the rest a hole and no seal.
fn holed_memory_file(sealed: bool) -> Result<std::fs::File, String> {
    let page = atomos_syscall_process::memory::page_size()
        .map_err(|error| format!("the page's size: {}", said(&error)))?;
    if sealed {
        let bytes = [vec![7; page], vec![0; (SEALED_PAGES - 1) * page]].concat();
        return fs::memfd_sealed("atomos-syscall-sealed-holes", &bytes)
            .map_err(|error| format!("a sealed memory file: {}", said(&error)));
    }
    let file = fs::memfd_create("atomos-syscall-sealed-holes", MemfdFlags::ALLOW_SEALING)
        .map_err(|error| format!("a memory file: {}", said(&error)))?;
    let mut written = std::fs::File::from(file);
    written
        .write_all(&vec![7; page])
        .map_err(|error| format!("its first page: {}", said(&error)))?;
    written
        .set_len(u64::try_from(SEALED_PAGES * page).map_err(|_| "a length".to_owned())?)
        .map_err(|error| format!("its hole: {}", said(&error)))?;
    Ok(written)
}

/// Technique: partition (a shared mapping of a memory file sealed against
/// writing and shrinking, in another process than the one that made and
/// sealed it, through a descriptor open for writing too, so that only the
/// seal can refuse; the controls, a shared mapping of a memory file of no
/// seal and a private mapping of the sealed one). Oracle: Linux 7.3's
/// `mm/userfaultfd.c`, `userfaultfd_register` -- a range whose mapping
/// lacks `VM_MAYWRITE` is refused, `EPERM` -- and `mm/memfd.c`,
/// `check_write_seal`, which refuses a writable shared mapping of a file
/// sealed against writing (`EPERM`) and takes `VM_MAYWRITE` from a
/// read-only one: no process fills the file's holes (`UFFDIO_COPY`) under
/// a mapping another process lends as a slice (atomos-syscall-process's
/// SC-20). The unsealed file's shared mapping is registered, and so is the
/// private mapping, whose filled pages are that process's own copies
/// (`mfill_atomic_pte_copy`).
///
/// Verifies: SC-20 (atomos-syscall-process)
fn a_sealed_memory_file_s_shared_mapping_is_refused_a_userfaultfd() -> Result<(), Failed> {
    let sealed = holed_memory_file(true)?;
    let unsealed = holed_memory_file(false)?;
    ran(
        "sealed_holes_unregistered",
        Start::bare()
            .with(sealed.as_fd(), 3)
            .with(unsealed.as_fd(), 4),
    )?
    .passed()
}

/// The memory file handed at `number`, opened again for reading and
/// writing, as its maker opened it.
fn reopened(number: i32) -> Result<std::fs::File, String> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/proc/self/fd/{number}"))
        .map_err(|error| format!("the memory file handed at {number}: {}", said(&error)))
}

fn sealed_holes_unregistered() -> Result<(), String> {
    let file = reopened(3)?;
    let unsealed = reopened(4)?;
    let seals =
        fs::fcntl_get_seals(&file).map_err(|error| format!("its seals: {}", said(&error)))?;
    check(seals.contains(SealFlags::WRITE | SealFlags::SHRINK), || {
        format!("sealed {seals:?}")
    })?;
    let page = atomos_syscall_process::memory::page_size()
        .map_err(|error| format!("the page's size: {}", said(&error)))?;
    let length = SEALED_PAGES * page;
    let shared = |file, writable| Kind::Shared {
        file,
        offset: 0,
        writable,
    };
    let writable = map(length, shared(file.as_fd(), true)).map(drop);
    check(writable == Err(Errno::PERM), || {
        format!("a writable shared mapping of the sealed file: {writable:?}")
    })?;
    let mapped = map(length, shared(file.as_fd(), false))
        .map_err(|error| format!("a shared mapping: {}", said(&error)))?;
    let open = map(length, shared(unsealed.as_fd(), false))
        .map_err(|error| format!("a shared mapping of the unsealed file: {}", said(&error)))?;
    let private = ReadOnly::of_memory_file(&file)
        .map_err(|error| format!("a private mapping: {}", said(&error)))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the userfaultfd that holds SC-20 to the build machine's kernel (ci/owners.tsv)"
    )]
    let faults = Userfaultfd::open().map_err(|error| format!("a userfaultfd: {}", said(&error)))?;
    let refused = faults.register_missing(mapped.address(), length);
    check(refused == Err(Errno::PERM), || {
        format!("the sealed file's shared mapping registered: {refused:?}")
    })?;
    let unsealed_registered = faults.register_missing(open.address(), length);
    check(unsealed_registered == Ok(()), || {
        format!("the unsealed file's shared mapping, a control: {unsealed_registered:?}")
    })?;
    let registered = faults.register_missing(private.as_ptr().addr(), private.len());
    check(registered == Ok(()), || {
        format!("the private mapping, a control: {registered:?}")
    })?;
    // The descriptor closed before anything of a registered mapping is
    // read, whose hole's fault would wait on it.
    drop(faults);
    check(private.first() == Some(&7), || {
        "the private mapping's first byte".to_owned()
    })
}
