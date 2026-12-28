// SPDX-License-Identifier: Apache-2.0
//
// `sethostname` follows rustix 1.1.6's `system` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); the rest is
// atomos's own: `nodename` written here, the others taken from atomos-init's
// system calls (decision 0125).

//! The machine: its name, its memory, the kernel's modules, the buffers
//! written out, and its end -- what PID 1, the build sandbox and the units
//! that size the kernel's tables by the memory ask of the kernel -- and
//! whether the kernel makes an `io_uring` instance, which the test daemon
//! asks for the claim that it makes none.

use std::ffi::CStr;
use std::os::fd::AsFd;

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;

bitflags! {
    /// `MODULE_INIT_*`: how [`finit_module`] reads the module.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ModuleFlags: u32 {
        /// `MODULE_INIT_COMPRESSED_FILE`: the file is compressed, and the
        /// kernel decompresses it (`CONFIG_MODULE_DECOMPRESS`); a kernel
        /// without that refuses the flag, rather than reading a compressed
        /// file as a corrupt module.
        const COMPRESSED_FILE = 4;
    }
}

/// What [`reboot`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RebootCommand {
    /// `RB_AUTOBOOT`: the machine started again.
    Restart,
    /// `RB_HALT_SYSTEM`: the processor stopped, the screen keeping what was
    /// last written to it.
    Halt,
}

/// `sethostname(2)`: the UTS namespace's host name.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN` in the
/// namespace's owner, [`Errno::INVAL`] for more than 64 bytes.
pub fn sethostname(name: &[u8]) -> Result<(), Errno> {
    raw::system::sethostname(name)
}

/// `setdomainname(2)`: the UTS namespace's NIS domain name, which a new
/// namespace takes from the one it was made in.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN` in the
/// namespace's owner, [`Errno::INVAL`] for more than 64 bytes.
pub fn setdomainname(name: &[u8]) -> Result<(), Errno> {
    raw::system::setdomainname(name)
}

/// What `uname(2)` names: the kernel and the machine, each its bytes
/// before their NUL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Names {
    /// The kernel's name, `Linux`.
    pub system: Vec<u8>,
    /// The UTS namespace's host name.
    pub node: Vec<u8>,
    /// The kernel's release.
    pub release: Vec<u8>,
    /// The kernel's version: its build's number, its options and its date.
    pub version: Vec<u8>,
    /// The machine's architecture.
    pub machine: Vec<u8>,
    /// The UTS namespace's NIS domain name.
    pub domain: Vec<u8>,
}

/// `uname(2)`: the kernel's and the machine's names, as the kernel -- or,
/// in the build sandbox, the description of the machine a build sees --
/// answers them.
///
/// # Errors
///
/// What the kernel answered, which for a buffer of its own is nothing.
pub fn uname() -> Result<Names, Errno> {
    let names = raw::system::uname()?;
    let field = |field: &[libc::c_char]| -> Vec<u8> {
        field
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|byte| u8::from_ne_bytes(byte.to_ne_bytes()))
            .collect()
    };
    Ok(Names {
        system: field(&names.sysname),
        node: field(&names.nodename),
        release: field(&names.release),
        version: field(&names.version),
        machine: field(&names.machine),
        domain: field(&names.domainname),
    })
}

/// `uname(2)`'s node name: the UTS namespace's host name, as
/// [`sethostname`] set it, its bytes before their NUL.
///
/// # Errors
///
/// What the kernel answered, which for a buffer of its own is nothing.
pub fn nodename() -> Result<Vec<u8>, Errno> {
    uname().map(|names| names.node)
}

/// The swap the machine has, in bytes, as `sysinfo(2)` counts it:
/// `SwapTotal` of `/proc/meminfo`.
///
/// # Errors
///
/// As [`total_memory`].
pub fn total_swap() -> Result<u64, Errno> {
    let info = raw::system::sysinfo()?;
    info.totalswap
        .checked_mul(u64::from(info.mem_unit))
        .ok_or(Errno::RANGE)
}

/// The memory the machine has, in bytes, as the kernel counts it: what
/// `sysinfo(2)` says of its RAM -- `MemTotal` of `/proc/meminfo`, the same
/// count of the same pages, for a program that `ProcSubset=pid` shows no
/// more of `/proc` than its own processes.
///
/// # Errors
///
/// What the kernel answered, which for a buffer of its own is nothing;
/// [`Errno::RANGE`] for a count a `u64` does not hold, which no machine
/// has.
pub fn total_memory() -> Result<u64, Errno> {
    let info = raw::system::sysinfo()?;
    info.totalram
        .checked_mul(u64::from(info.mem_unit))
        .ok_or(Errno::RANGE)
}

/// Whether the kernel holds its clock synchronised: `adjtimex(2)`, asked
/// and setting nothing, answers `TIME_ERROR` where it does not -- its
/// `STA_UNSYNC` set, as it is from boot until a time daemon (chrony,
/// systemd-timesyncd, ntpd) has disciplined the clock and said so.
///
/// # Errors
///
/// What the kernel answered, which for a `struct timex` of its own that
/// sets nothing is nothing.
pub fn clock_synchronised() -> Result<bool, Errno> {
    let (state, _) = raw::system::adjtimex()?;
    Ok(state != libc::TIME_ERROR)
}

/// What `sysinfo(2)` writes for a machine of `memory` bytes, `free` of
/// them free, with no swap, no load, no time up and `processes`
/// processes: the bytes of the kernel's `struct sysinfo`, each field at
/// the offset the C library's structure has it and its memory counted in
/// bytes (`mem_unit` 1) -- for a seccomp listener that answers the call
/// for a machine of its own.
#[must_use]
pub fn information_written(memory: u64, free: u64, processes: u16) -> Vec<u8> {
    use std::mem::{offset_of, size_of};

    let mut bytes = vec![0u8; size_of::<libc::sysinfo>()];
    let mut put = |offset: usize, value: &[u8]| {
        for (to, from) in bytes.iter_mut().skip(offset).zip(value) {
            *to = *from;
        }
    };
    put(offset_of!(libc::sysinfo, totalram), &memory.to_ne_bytes());
    put(offset_of!(libc::sysinfo, freeram), &free.to_ne_bytes());
    put(offset_of!(libc::sysinfo, procs), &processes.to_ne_bytes());
    put(offset_of!(libc::sysinfo, mem_unit), &1u32.to_ne_bytes());
    bytes
}

/// `finit_module(2)`: a kernel module loaded from an open file, with
/// `parameters` as `modprobe` would pass them, empty for none.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_MODULE`,
/// [`Errno::EXIST`] for one loaded already.
pub fn finit_module(module: impl AsFd, parameters: &CStr, flags: ModuleFlags) -> Result<(), Errno> {
    raw::system::finit_module(module.as_fd(), parameters, flags.bits().cast_signed())
}

/// `sysconf(_SC_PAGESIZE)`: the size of a page of memory, in bytes.
///
/// # Errors
///
/// [`Errno::INVAL`] where the C library says none, which Linux's never
/// does.
pub fn page_size() -> Result<usize, Errno> {
    raw::system::page_size()
}

/// `sync(2)`: everything written to any file system written out.
pub fn sync() {
    raw::system::sync();
}

/// `io_uring_setup(2)` asked for one entry with no flag, and the instance it
/// made, if it made one, closed at once: whether the kernel lets this
/// process create `io_uring` instances. Never an instance to use: atomos makes
/// no use of `io_uring`, whose operations run past every seccomp filter, and
/// refuses it to every process of every image by the kernel's own switch
/// (`kernel.io_uring_disabled`, D-20261227-1555-9) -- the question is the
/// one its claim on a running machine asks.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] where its switch refuses the
/// process -- `kernel.io_uring_disabled` 2 to every process, 1 to one that
/// holds no `CAP_SYS_ADMIN` and is not in `kernel.io_uring_group` --;
/// [`Errno::NOSYS`] for a kernel built without `io_uring`.
pub fn io_uring_creatable() -> Result<(), Errno> {
    let mut params = raw::system::IoUringParams::default();
    raw::system::io_uring_setup(1, &mut params).map(drop)
}

/// `reboot(2)`: the machine ended as `command` says -- or, called by the
/// first process of a PID namespace, the namespace, its first process
/// killed by `SIGHUP` for a restart and `SIGINT` for a halt. Returns only
/// where the kernel refused, with why.
#[must_use]
pub fn reboot(command: RebootCommand) -> Errno {
    raw::system::reboot(match command {
        RebootCommand::Restart => libc::RB_AUTOBOOT,
        RebootCommand::Halt => libc::RB_HALT_SYSTEM,
    })
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::thread::UnshareFlags;

    use super::{ModuleFlags, RebootCommand};
    use crate::raw::process::forked;

    #[test]
    fn the_page_size_is_the_one_getconf_says() {
        let said = atomos_testkit::run::command("getconf")
            .arg("PAGESIZE")
            .output()
            .expect("getconf ran");
        assert!(said.status.success(), "{said:?}");
        let said: usize = String::from_utf8(said.stdout)
            .expect("text")
            .trim()
            .parse()
            .expect("a number");
        let size = super::page_size().expect("a size");
        assert_eq!(size, said);
        assert!(size.is_power_of_two());
    }

    /// A host name set from a slice is the slice's bytes, read back whole,
    /// and one longer than the kernel takes is refused.
    ///
    /// Verifies: SC-18
    #[test]
    fn a_host_name_of_its_own_is_set_in_a_namespace() {
        let status = forked(|| {
            crate::thread::in_namespaces()
                && atomos_syscall_process::thread::unshare(UnshareFlags::NEWUTS).is_ok()
                && super::sethostname(b"atomos-syscall").is_ok()
                && std::fs::read_to_string("/proc/sys/kernel/hostname")
                    .is_ok_and(|name| name == "atomos-syscall\n")
                && super::nodename().is_ok_and(|name| name == b"atomos-syscall")
                && super::sethostname(&[b'x'; 65]) == Err(Errno::INVAL)
        });
        assert_eq!(status, 0);
        let status = forked(|| {
            crate::thread::without_capabilities() && super::sethostname(b"x") == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    /// The node name, read from the `struct utsname` that starts all zero once
    /// the kernel wrote it, is the host name the kernel keeps.
    ///
    /// Verifies: SC-4
    #[test]
    fn the_node_name_is_the_host_name_the_kernel_keeps() {
        let kept = std::fs::read("/proc/sys/kernel/hostname").expect("the host name");
        assert_eq!(
            super::nodename().expect("a name"),
            kept.strip_suffix(b"\n").expect("a line")
        );
    }

    /// Requirement: the build host's clock is judged by the kernel's own
    /// state (M15.54, `build.clock`). Technique: equivalence -- the answer
    /// and the status the same call wrote. Oracle: adjtimex(2): the state
    /// is `TIME_ERROR` exactly where `STA_UNSYNC` (or a PPS error, which no
    /// machine without a PPS source has) is set; and a call that sets
    /// nothing changes nothing, so asking twice answers the same.
    ///
    /// Verifies: SC-4
    #[test]
    fn the_clock_is_synchronised_exactly_where_the_kernel_s_status_says_so() {
        let (state, clock) = crate::raw::system::adjtimex().expect("asked");
        assert_eq!(
            state == libc::TIME_ERROR,
            clock.status & libc::STA_UNSYNC != 0,
            "state {state}, status {:#x}",
            clock.status
        );
        assert_eq!(
            super::clock_synchronised(),
            Ok(clock.status & libc::STA_UNSYNC == 0)
        );
        // Nothing set: `modes` read back as the zero it was.
        assert_eq!(clock.modes, 0);
    }

    /// Verifies: SC-4. Technique: partition. Oracle: reference.
    ///
    /// The `struct io_uring_params` `io_uring_setup` is handed is the
    /// kernel's layout, field for field, as its UAPI header declares it.
    #[test]
    fn io_uring_s_parameters_are_laid_out_as_the_kernel_reads_them() {
        use std::mem::{align_of, offset_of, size_of};

        use linux_raw_sys::io_uring as kernel;

        use crate::raw::system::{IoUringParams, RingOffsets};

        assert_eq!(
            size_of::<IoUringParams>(),
            size_of::<kernel::io_uring_params>()
        );
        assert_eq!(
            align_of::<IoUringParams>(),
            align_of::<kernel::io_uring_params>()
        );
        for (ours, theirs) in [
            (
                offset_of!(IoUringParams, sq_entries),
                offset_of!(kernel::io_uring_params, sq_entries),
            ),
            (
                offset_of!(IoUringParams, flags),
                offset_of!(kernel::io_uring_params, flags),
            ),
            (
                offset_of!(IoUringParams, wq_fd),
                offset_of!(kernel::io_uring_params, wq_fd),
            ),
            (
                offset_of!(IoUringParams, resv),
                offset_of!(kernel::io_uring_params, resv),
            ),
            (
                offset_of!(IoUringParams, sq_off),
                offset_of!(kernel::io_uring_params, sq_off),
            ),
            (
                offset_of!(IoUringParams, cq_off),
                offset_of!(kernel::io_uring_params, cq_off),
            ),
        ] {
            assert_eq!(ours, theirs);
        }
        for (size, user_addr) in [
            (
                size_of::<kernel::io_sqring_offsets>(),
                offset_of!(kernel::io_sqring_offsets, user_addr),
            ),
            (
                size_of::<kernel::io_cqring_offsets>(),
                offset_of!(kernel::io_cqring_offsets, user_addr),
            ),
        ] {
            assert_eq!(size_of::<RingOffsets>(), size);
            assert_eq!(offset_of!(RingOffsets, user_addr), user_addr);
        }
    }

    /// What the kernel's switch says a process without a capability is
    /// answered, read from procfs: `io_uring`'s sysctl, absent from a kernel
    /// built without it, and the one group its value 1 lets through.
    fn switched() -> Result<(), Errno> {
        let read = |name: &str| std::fs::read_to_string(format!("/proc/sys/kernel/{name}"));
        let disabled = match read("io_uring_disabled") {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Errno::NOSYS);
            }
            Err(error) => panic!("io_uring_disabled unread: {}", atomos_error::said(&error)),
        };
        match disabled.trim() {
            "0" => Ok(()),
            "1" => {
                // Let through by its group alone, which -1 is none of.
                let group = read("io_uring_group").expect("io_uring_group");
                let status = std::fs::read_to_string("/proc/self/status").expect("status");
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
                if held { Ok(()) } else { Err(Errno::PERM) }
            }
            "2" => Err(Errno::PERM),
            other => panic!("io_uring_disabled is {other}, which the kernel never holds"),
        }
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
    #[test]
    fn a_process_without_capabilities_is_answered_as_the_kernel_s_switch_says() {
        let status = forked(|| {
            let before = std::fs::read_dir("/proc/self/fd").map(Iterator::count);
            crate::thread::without_capabilities()
                && super::io_uring_creatable() == switched()
                // No descriptor left behind, whatever the answer.
                && std::fs::read_dir("/proc/self/fd").map(Iterator::count).ok() == before.ok()
        });
        assert_eq!(status, 0);
    }

    /// The domain name set in a UTS namespace of the caller's own is the
    /// one the kernel keeps there; one too long, and one set where the
    /// caller may not, are refused (oracle: setdomainname(2), and
    /// `/proc/sys/kernel/domainname`, which shows the namespace's).
    ///
    /// Verifies: SC-18
    #[test]
    fn a_domain_name_is_set_in_a_namespace_of_its_own() {
        // Out here, without CAP_SYS_ADMIN in the namespace's owner.
        assert_eq!(super::setdomainname(b"atomos"), Err(Errno::PERM));
        let status = forked(|| {
            crate::thread::in_namespaces()
                && atomos_syscall_process::thread::unshare(UnshareFlags::NEWUTS).is_ok()
                && super::setdomainname(&[b'x'; 65]) == Err(Errno::INVAL)
                && super::setdomainname(b"(none)") == Ok(())
                && std::fs::read("/proc/sys/kernel/domainname").ok().as_deref()
                    == Some(&b"(none)\n"[..])
        });
        assert_eq!(status, 0);
    }

    /// What a listener writes for `sysinfo` is the kernel's structure
    /// (oracle: `include/uapi/linux/sysinfo.h` on x86-64: 112 bytes,
    /// `totalram` at 32, `freeram` at 40, `procs` at 80, `mem_unit` at
    /// 104), and nothing else of it set.
    #[test]
    fn what_sysinfo_writes_is_laid_as_the_kernel_lays_it() {
        let written = super::information_written(32 << 30, 16 << 30, 1);
        assert_eq!(written.len(), 112);
        let mut wanted = vec![0u8; 112];
        wanted[32..40].copy_from_slice(&(32u64 << 30).to_le_bytes());
        wanted[40..48].copy_from_slice(&(16u64 << 30).to_le_bytes());
        wanted[80..82].copy_from_slice(&1u16.to_le_bytes());
        wanted[104..108].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(written, wanted);
    }

    /// Every name `uname` gives is the kernel's own, as procfs shows it
    /// (oracle: proc(5)'s `sys/kernel/` files, one line each).
    ///
    /// Verifies: SC-4
    #[test]
    fn the_names_are_the_kernel_s() {
        let names = super::uname().expect("named");
        let shown = |file: &str| {
            let mut read = std::fs::read(format!("/proc/sys/kernel/{file}")).expect(file);
            assert_eq!(read.pop(), Some(b'\n'));
            read
        };
        assert_eq!(names.system, shown("ostype"));
        assert_eq!(names.node, shown("hostname"));
        assert_eq!(names.release, shown("osrelease"));
        assert_eq!(names.version, shown("version"));
        assert_eq!(names.domain, shown("domainname"));
        assert_eq!(names.machine, b"x86_64");
    }

    /// The `struct utsname` `uname` writes is the kernel's layout: six names of
    /// 65 bytes, the node name the second.
    ///
    /// Verifies: SC-4
    #[test]
    fn uname_s_structure_is_the_kernel_s() {
        // `struct new_utsname` of Linux 6.12's `<linux/utsname.h>`, which
        // glibc's is: six names of `__NEW_UTS_LEN` + 1 = 65 bytes each, the
        // node name the second.
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(libc::utsname, nodename), 65);
        assert_eq!(size_of::<libc::utsname>(), 6 * 65);
    }

    #[test]
    fn a_module_is_loaded_only_with_the_right_to() {
        // No process here holds CAP_SYS_MODULE in the first user
        // namespace, which loading asks; PID 1's boot loads every module
        // an image needs, and the acceptance tests boot it.
        let status = forked(|| {
            let file = std::fs::File::open("/dev/null").expect("/dev/null");
            crate::thread::without_capabilities()
                && super::finit_module(&file, c"", ModuleFlags::COMPRESSED_FILE) == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_memory_is_what_meminfo_says_in_bytes() {
        // `MemTotal` of `/proc/meminfo`, in kB: the same pages the call
        // counts, times their size.
        let meminfo = std::fs::read_to_string("/proc/meminfo").expect("/proc/meminfo");
        let kilobytes: u64 = meminfo
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.trim().strip_suffix(" kB"))
            .and_then(|number| number.trim().parse().ok())
            .expect("MemTotal in kB");
        assert_eq!(super::total_memory(), Ok(kilobytes * 1024));
    }

    /// Verifies: Q-308. Technique: partition (this machine). Oracle: specification (`proc_meminfo(5)`).
    /// The swap, as `SwapTotal` of `/proc/meminfo` says it: the same pages.
    #[test]
    fn the_swap_is_what_meminfo_says_in_bytes() {
        let meminfo = std::fs::read_to_string("/proc/meminfo").expect("/proc/meminfo");
        let kilobytes: u64 = meminfo
            .lines()
            .find_map(|line| line.strip_prefix("SwapTotal:"))
            .and_then(|rest| rest.trim().strip_suffix(" kB"))
            .and_then(|number| number.trim().parse().ok())
            .expect("SwapTotal in kB");
        assert_eq!(super::total_swap(), Ok(kilobytes * 1024));
    }

    #[test]
    fn the_buffers_are_written_out() {
        super::sync();
    }

    #[test]
    fn a_restart_and_a_halt_end_a_pid_namespace_of_their_own() {
        // The first process of a PID namespace that asks for a restart is
        // killed by SIGHUP, and for a halt by SIGINT (pid_namespaces(7)):
        // the call's effect, measured where it ends nothing else.
        for (command, signal) in [
            (RebootCommand::Restart, libc::SIGHUP),
            (RebootCommand::Halt, libc::SIGINT),
        ] {
            let status = forked(|| {
                crate::thread::in_namespaces()
                    && atomos_syscall_process::thread::unshare(UnshareFlags::NEWPID).is_ok()
                    && crate::raw::process::forked(|| {
                        let _ = super::reboot(command);
                        false
                    }) == signal
            });
            assert_eq!(status, 0, "{command:?}");
        }
        // Without CAP_SYS_BOOT, both are refused -- in a child that ends by
        // exiting, so that what it ran is counted.
        let status = forked(|| {
            crate::thread::without_capabilities()
                && super::reboot(RebootCommand::Halt) == Errno::PERM
                && super::reboot(RebootCommand::Restart) == Errno::PERM
        });
        assert_eq!(status, 0);
    }

    /// Reads `/usr/include/linux/module.h`, which Debian's `linux-libc-dev`
    /// installs: a test-time dependency of the host it runs on, named here
    /// because nothing else of the crate needs it.
    #[test]
    fn the_flag_is_the_kernel_s() {
        // Neither libc nor linux-raw-sys declares it: the kernel's own
        // header, as Debian's linux-libc-dev installs it, is read instead.
        let header =
            std::fs::read_to_string("/usr/include/linux/module.h").expect("linux-libc-dev");
        let defined = header
            .lines()
            .find_map(|line| line.strip_prefix("#define MODULE_INIT_COMPRESSED_FILE"))
            .map(str::trim);
        assert_eq!(
            defined,
            Some(ModuleFlags::COMPRESSED_FILE.bits().to_string().as_str())
        );
    }
}
