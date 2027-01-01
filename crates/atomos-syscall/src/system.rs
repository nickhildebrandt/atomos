// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/system.rs`; the names read into one structure, the
//! memory, the swap, the clock's state and the question of `io_uring` are
//! atomos's own, and the module loaded, the buffers written out and the end
//! taken from atomos-init's system calls (decision 0125).
//!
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
/// where the kernel refused, with why: a return without an error, which
/// the kernel never gives an ending command, is [`Errno::IO`], as
/// [`Errno::last`] reads a failure that left no number.
#[must_use]
pub fn reboot(command: RebootCommand) -> Errno {
    raw::system::reboot(match command {
        RebootCommand::Restart => libc::RB_AUTOBOOT,
        RebootCommand::Halt => libc::RB_HALT_SYSTEM,
    })
    .err()
    .unwrap_or(Errno::IO)
}

/// `reboot(2)` with `RB_DISABLE_CAD` (the kernel's
/// `LINUX_REBOOT_CMD_CAD_OFF`): Ctrl-Alt-Del, which the kernel otherwise
/// answers by restarting the machine at once, without a sync, is handed
/// to the machine's first process as `SIGINT` instead -- which a first
/// process without a handler for it ignores (signal(7), the init's
/// exception), and systemd answers by starting `ctrl-alt-del.target`.
/// Asked by atomos-init as its first act, so that no key restarts a
/// machine while its initramfs runs (D-20261229-2358-3). Returns.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_BOOT` in
/// the user namespace that owns the caller's PID namespace;
/// [`Errno::INVAL`] in any PID namespace but the first -- Ctrl-Alt-Del
/// is the machine's, never a namespace's.
pub fn disable_ctrl_alt_del() -> Result<(), Errno> {
    raw::system::reboot(libc::RB_DISABLE_CAD)
}

#[cfg(test)]
mod tests {
    use super::ModuleFlags;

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
    fn the_memory_is_what_meminfo_says_in_bytes() {
        // `MemTotal` of `/proc/meminfo`, in kB: the same pages the call
        // counts, times their size.
        let meminfo = atomos_syscall_process::meminfo::read(
            &std::fs::read("/proc/meminfo").expect("/proc/meminfo"),
        )
        .expect("the kernel's own lines");
        assert_eq!(
            super::total_memory(),
            Ok(meminfo
                .total()
                .expect("MemTotal, which every kernel writes"))
        );
    }

    /// Verifies: Q-308. Technique: partition (this machine). Oracle: specification (`proc_meminfo(5)`).
    /// The swap, as `SwapTotal` of `/proc/meminfo` says it: the same pages.
    #[test]
    fn the_swap_is_what_meminfo_says_in_bytes() {
        // Read by the one parser of the file, as the memory's test reads it.
        let meminfo = atomos_syscall_process::meminfo::read(
            &std::fs::read("/proc/meminfo").expect("/proc/meminfo"),
        )
        .expect("the kernel's own lines");
        assert_eq!(
            super::total_swap(),
            Ok(meminfo
                .bytes("SwapTotal")
                .expect("SwapTotal in kB, which every kernel writes"))
        );
    }

    #[test]
    fn the_buffers_are_written_out() {
        super::sync();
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
