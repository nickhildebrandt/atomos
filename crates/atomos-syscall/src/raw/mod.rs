// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! The system calls, and the only module of atomos that may say `unsafe`
//! for the kernel: CONTRIBUTING §3's exception for `atomos-syscall`
//! (decision 0125).
//!
//! Every function here makes one call into the C library -- a system call's
//! wrapper, or `syscall(2)` where glibc has none -- with its arguments
//! converted, and turns what it returns into a value or the [`Errno`] it
//! failed with; nothing else. The decisions are in the safe modules beside
//! it. A few make two calls where a precondition is the pair's, and say so;
//! and a mapping (`mm`) is one value that owns what `mmap` made, lends its
//! bytes as a slice -- no call -- and unmaps it when dropped (SC-23).
//! No function here is `unsafe` to call: what a call needs is held by the
//! types it takes, and the preconditions are named once, here, so that each
//! `SAFETY:` comment names the ones it rests on. The tests of the module a
//! call serves hold each to it, against the running kernel.
//!
//! - **SC-1** A string the kernel reads is a [`CStr`](std::ffi::CStr)
//!   borrowed for the call: it ends with its NUL, holds no other, and
//!   outlives the call.
//! - **SC-2** A descriptor handed to the kernel is a
//!   [`BorrowedFd`](std::os::fd::BorrowedFd) for the call: open for its whole
//!   length, since nothing can close what is borrowed. A descriptor the
//!   kernel closes or replaces is an [`OwnedFd`](std::os::fd::OwnedFd) the
//!   call takes.
//! - **SC-3** A buffer the kernel writes is a mutable slice borrowed for the
//!   call, and the kernel is told its length, never more; a count the call
//!   returns is at most that length, which the code holds by `min` or by a
//!   check before it is used.
//! - **SC-4** A structure the kernel reads or writes is a value of the C
//!   type the call is declared with -- `libc`'s, for a call glibc wraps, the
//!   kernel's layout for one made through `syscall(2)` or for an `ioctl`
//!   whose structure glibc does not declare (DRM's, declared in `raw::drm`
//!   field for field and held to the kernel's header by `drm`'s tests;
//!   udmabuf's and the DMA-BUF's sync file's, in `raw::dmabuf`, held by
//!   `dmabuf`'s; a sync file's, in `raw::sync_file`, held by
//!   `sync_file`'s; usbfs's, in `raw::usb`, held by `usb`'s; `SG_IO`'s `sg_io_hdr` and
//!   `NVMe`'s `nvme_passthru_cmd`, in `raw::passthrough`, held by
//!   `passthrough`'s; PPP's `npioctl`
//!   and `ppp_idle64`, in `raw::ppp`, held by `ppp`'s; `io_uring_params`,
//!   in `raw::system`, held by `system`'s) --
//!   borrowed for the call; one the kernel only writes starts all zero,
//!   which is a valid value of every such type here (integers and arrays of
//!   them), and is read only after the call succeeded.
//! - **SC-5** A descriptor the kernel returns, or writes as an option's
//!   value (`SO_PEERPIDFD`), is owned by an
//!   [`OwnedFd`](std::os::fd::OwnedFd) from the moment it is checked
//!   non-negative, and by nothing else: the kernel made it for this call.
//! - **SC-6** An address the kernel reads is a byte slice in its wire form,
//!   and the kernel is told its length; one the kernel writes is a byte
//!   buffer it is told the length of, and what it says it wrote is clamped
//!   to that buffer. The bytes are read by safe code (`net`), never as a C
//!   structure.
//! - **SC-7** An `ioctl` is made only with a request this crate names, and
//!   handed the argument that request is defined with: a value of its type,
//!   or a buffer whose length the request's own header bounds, checked first.
//!   Where that type carries arrays by their address and a count beside it
//!   (DRM's), each address and its count are set from one slice, borrowed
//!   for the call -- mutably where the kernel writes it -- so that the kernel
//!   reads or writes no element past it.
//! - SC-8, that no call has an argument that would make another thread's
//!   memory or descriptors invalid, moved with `unshare`, the call it was
//!   named for, to atomos-syscall-process, which defines it (decision
//!   0200); no call here unmaps memory or closes a descriptor it does not
//!   own -- `munmap` unmaps only the mapping of the value that owns it
//!   (SC-23).
//! - **SC-9** A vector of pointers the C library reads (`execv`'s
//!   arguments) ends with a null pointer, and each pointer before it is a
//!   string of SC-1.
//! - **SC-10** A message's control data (`msg_control` of `sendmsg(2)` and
//!   `recvmsg(2)`) is a byte buffer in the kernel's layout of `cmsg(3)`,
//!   written and read by safe code (`net::message`), and the kernel is told
//!   its length; the kernel copies it to and from memory of its own, so the
//!   buffer's alignment is never read through. The descriptor numbers of an
//!   `SCM_RIGHTS` message sent are those of `BorrowedFd`s the call holds
//!   (SC-2); each number of one the kernel wrote into a receive's buffer is
//!   a descriptor it installed for that call -- a peek installs copies of
//!   its own -- and is owned by one `OwnedFd` from then on, and by
//!   nothing else (as SC-5). A number the buffer could not hold is no
//!   descriptor of the process: the kernel installs none it cannot write
//!   (`MSG_CTRUNC`).
//! - **SC-11** A descriptor the process was handed at its start -- by systemd
//!   (`sd_listen_fds(3)`: from 3 on, without `FD_CLOEXEC`) or by its parent,
//!   named by its number in a variable of the environment (a compositor's
//!   `WAYLAND_SOCKET`) -- is owned by one `OwnedFd` once `io::take_inherited`
//!   has found the process running its one thread, the environment naming the
//!   number, and the descriptor open and not close-on-exec, and has made its
//!   close-on-exec copy, which the caller keeps -- the number is owned to be
//!   closed; it takes once a process, under a static guard. A descriptor this
//!   crate or the standard library made is close-on-exec from its first moment,
//!   and with no second thread no other code of the process runs beside the
//!   call: so the number came in across the `execve` that started the program,
//!   and nothing of the process owns it; and the record of the program's start
//!   (SC-21) holds it, open on the same file, so that one made later without
//!   `FD_CLOEXEC`, by a constructor or in `main`, is refused.
//! - **SC-12** A seccomp filter is made of the instructions
//!   `seccomp::Instruction` makes, and of no other: loads of the call's
//!   number, its architecture and either half of any of its six arguments
//!   (decision 0139 as amended 2026-12-24: a call restricted by its
//!   descriptor and by the address it names, roadmap M21.6), an
//!   `and` with a constant, jumps on constants, and returns of the actions
//!   `seccomp::Action` names. No program returns a value it computed, nor
//!   an error of nought, which would make a call seem to succeed that
//!   never ran -- a `mmap` answered with address nought; a call the filter
//!   lets through runs, ends the process, or fails with `ENOSYS`, a fixed
//!   error that no caller takes for success (decision 0247 amends 0139 so,
//!   for `clone3`). A notified call is answered by letting it run, never
//!   with a value of ours.
//! - **SC-13** An object of the C library's that an `_init` function
//!   initialises (`posix_spawn_file_actions_t`, `posix_spawnattr_t`) is
//!   owned by one value from that call on, used only while it lives, and
//!   destroyed once, by its `Drop`; its error is the number the function
//!   returns, never `errno`.
//! - **SC-14** A list the C library allocates and hands over
//!   (`if_nameindex(3)`, `getaddrinfo(3)`) is checked non-null, then read
//!   entry by entry up to the one that ends it -- index nought or a null
//!   name, a null `ai_next` -- and never past it; each name in it is read
//!   as a NUL-ended string the library wrote, each address as the bytes
//!   its entry says it holds, no more than the largest address there is,
//!   and copied out while the list lives; and the list is freed once, by
//!   the function the library names for it (`if_freenameindex`,
//!   `freeaddrinfo`), after its last read and before the call returns. A
//!   string the library keeps for the process's life (`gai_strerror(3)`'s
//!   words) is checked non-null and copied out at once.
//! - **SC-15** No value handed to the kernel is an address of the
//!   process's memory for it to write, unless a slice of SC-3 or SC-7
//!   borrowed for the call gives it: an atomic commit of DRM, whose values
//!   are numbers but for a property named `*_PTR` -- `OUT_FENCE_PTR`, which
//!   the kernel writes through at once, and `WRITEBACK_OUT_FENCE_PTR` --,
//!   first asks each property's name on the same descriptor and refuses
//!   such a property with `EPERM`, the commit not made.
//! - **SC-16** A call whose arguments are integers alone -- or that takes
//!   none, or a null pointer where its definition gives null a meaning of
//!   its own -- hands the kernel or the C library no memory of the
//!   process: nothing of ours is read or written through it, so no borrow,
//!   length or layout is at stake. Each integer is the callee's to check,
//!   and one it does not take is answered with an error number, never
//!   acted on; a descriptor's number is looked up in the process's table,
//!   and one where nothing is open is answered `EBADF`. No integer is one
//!   the callee reads as an address -- `prctl(PR_SET_MM)`'s, `fcntl`'s
//!   `F_GETLK`, an `ioctl`'s argument take a pointer as an integer, and
//!   none of them is such a call: its safe function is typed so that no
//!   other value than one it names reaches the call. Such a call closes
//!   or replaces no descriptor, so no `OwnedFd` or `BorrowedFd` is made
//!   invalid by it: what it changes is state the kernel keeps -- the
//!   process's mask, session, limits or signals, a descriptor's flags, the
//!   machine's buffers -- and a descriptor it returns is owned as SC-5
//!   says.
//! - **SC-17** A function this crate declares by hand, in an `extern`
//!   block of its own where `libc` declares none -- glibc's
//!   `pidfd_spawn` -- is declared as its header declares it: each
//!   parameter and its result of the header's C type, a pointer `const`
//!   where the header's is. A declaration that differed would be a call
//!   with other arguments than the library reads, which the calls' own
//!   tests see fail against the library.
//! - **SC-18** A slice the kernel only reads -- a host name's bytes, a list
//!   of groups -- is borrowed for the call, and the kernel is told its
//!   length in the slice's own elements, never more; it reads no element
//!   past it and needs no NUL after it.
//! - **SC-19** A bpf(2) attribute (`raw::bpf`) carries an address only as
//!   its constructor sets it, from a borrow that lives as long as the
//!   attribute -- a lifetime the structure carries, so that the compiler
//!   holds every buffer alive across the call -- and, where the command
//!   takes a length, the borrow's own length beside it. Where the kernel
//!   takes the length from the map instead -- a map's key and value --
//!   each buffer is the map's own size, which `bpf::Map` knows from the
//!   kernel and holds every buffer to before it asks, and a map whose
//!   value the kernel reads or writes once for each processor is refused
//!   its elements; the kernel touches no such buffer of a descriptor that
//!   is no map.
//! - **SC-20** The environment is changed only where the calling thread is
//!   the process's one thread, as `/proc/self/status` said right before,
//!   and starts none before the change: no other thread's `getenv(3)` reads
//!   it as it changes, which makes `remove_var` unsafe (Rust 2024).
//! - **SC-21** The record of the program's start (`raw::start`) is written
//!   by an executable's `.preinit_array` initialiser, which glibc calls on
//!   the one thread before any library's constructor, with the `envp` it
//!   hands `main`: pointers to NUL-ended strings ended by a null pointer,
//!   walked to it and only read. It makes system calls alone -- no
//!   allocation, no panic -- and records each number with the device and
//!   inode `fstat(2)` gave; a shared object's array is never called.
//! - **SC-22** A file is mapped only where no process but one with root's
//!   rights can change its bytes while it is mapped, and it is mapped
//!   readable and private (`PROT_READ`, `MAP_PRIVATE`) alone -- constants
//!   of `raw::mm`, which takes no protection and no kind, and changes none
//!   after the call -- so the process does not write it either. The file is
//!   one of two kinds, judged by `mm` on the open descriptor before the call
//!   and handed over as an `mm::Unchanging`, which nothing else makes:
//!   - a memory file sealed against writing and shrinking (`F_SEAL_WRITE`,
//!     `F_SEAL_SHRINK`, read back by `F_GET_SEALS`; seals are never taken
//!     off, and the kernel grants the write seal only while no mapping that
//!     could write is left), whose bytes no process can change;
//!   - a regular file of the verified layer that root alone may write: its
//!     device, as `fstat(2)` says it through the overlay that `/` is, the
//!     one atomos-init recorded in `mm::VERIFIED_LAYER` (decision 0061,
//!     amended 2026-12-27) -- the image's squashfs under dm-verity
//!     (decision 0094), which the kernel cannot write -- its owner root, and
//!     its mode granting neither its group nor others writing, as `fstat(2)`
//!     says it of the same descriptor (an access control list that grants a
//!     named user or group writing shows in the group's bits, as its mask).
//!     The device alone is no proof: a file copied up out of that layer into
//!     the writable one keeps its device and inode (measured 2026-12-27), and
//!     who may write it is then its owner and mode; these keep out every
//!     file a lesser user can write or shorten. A machine without the
//!     record, or a process that cannot read it, maps no such file. Another
//!     squashfs is no such proof: one on a loop device of a file somebody
//!     may write is read again from that file whenever its pages leave the
//!     cache. Nor is a read-only mount: a bind of a writable file system
//!     says `ST_RDONLY` while the file is written through its other mounts.
//!
//!   **The one trust the mapping takes:** a process with root's rights may
//!   still change or shorten such a file in place while it is mapped, which
//!   faults the reader past the new end or changes bytes under a borrowed
//!   slice -- the trust the dynamic loader takes for every library it maps,
//!   and a process with those rights can change those libraries already.
//!   Every writer of atomos's own that puts files under the trees mapped
//!   replaces a file by rename, never in place. The length mapped is the
//!   file's size read after the judgement, which the seals keep from falling
//!   and, for a file of the verified layer, only that trust could lower, so
//!   no page mapped lies past the file's end.
//! - **SC-23** A mapping is owned by one value, `raw::mm::Region`, from the
//!   call that made it: its bytes are lent only as a slice whose lifetime is
//!   a borrow of that value, and it is unmapped once, by the value's `Drop`,
//!   with the address and length of the call that made it and no other.
//!   As the process never writes its bytes (SC-22), the value may be sent
//!   to and read from any thread.

// The one place the crate lifts the lint, and the reason §3 names this
// module.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §15.1: the system calls, and nothing beyond them.

use std::os::fd::{FromRawFd as _, OwnedFd};

use atomos_syscall_process::Errno;

pub(crate) mod bpf;
pub(crate) mod dmabuf;
pub(crate) mod drm;
pub(crate) mod evdev;
pub(crate) mod event;
pub(crate) mod fs;
pub(crate) mod io;
pub(crate) mod landlock;
pub(crate) mod mm;
pub(crate) mod mount;
pub(crate) mod net;
pub(crate) mod passthrough;
pub(crate) mod ppp;
pub(crate) mod process;
pub(crate) mod pseudo_terminal;
pub(crate) mod ptp;
pub(crate) mod seccomp;
pub(crate) mod signal;
pub(crate) mod spawn;
pub(crate) mod start;
pub(crate) mod sync_file;
pub(crate) mod system;
pub(crate) mod thread;
pub(crate) mod time;
pub(crate) mod uinput;
pub(crate) mod usb;

/// A call's `int` result: the value, or the error number it set.
fn checked(returned: libc::c_int) -> Result<libc::c_int, Errno> {
    if returned == -1 {
        return Err(Errno::last());
    }
    Ok(returned)
}

/// The result of a call that returns its error number rather than setting
/// errno -- the POSIX threads', `sigwait(3)`, `posix_fadvise(3)`, the
/// spawn's: zero, or the number; one no error has, which no such call
/// returns, is [`Errno::IO`], as [`Errno::last`] reads one.
fn returned(error: libc::c_int) -> Result<(), Errno> {
    if error == 0 {
        Ok(())
    } else {
        Err(Errno::new(error).unwrap_or(Errno::IO))
    }
}

/// A call's `ssize_t` result as a count: the count, or the error number.
fn counted(returned: isize) -> Result<usize, Errno> {
    usize::try_from(returned).map_err(|_| Errno::last())
}

/// A `syscall(2)`'s `long` result: the value, or the error number.
fn checked_long(returned: libc::c_long) -> Result<libc::c_long, Errno> {
    if returned == -1 {
        return Err(Errno::last());
    }
    Ok(returned)
}

/// A call's descriptor, owned (SC-5).
fn owned(returned: libc::c_int) -> Result<OwnedFd, Errno> {
    let descriptor = checked(returned)?;
    // SAFETY: SC-5 -- the kernel returned this descriptor for this call,
    // it is checked non-negative above, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

/// A descriptor `syscall(2)` returned, owned (SC-5).
fn owned_long(returned: libc::c_long) -> Result<OwnedFd, Errno> {
    let descriptor = checked_long(returned)?;
    owned(libc::c_int::try_from(descriptor).map_err(|_| Errno::INVAL)?)
}

/// A value the C library takes a pointer to and fills, all zero until
/// then (SC-4).
fn zeroed<T: Zeroable>() -> T {
    // SAFETY: SC-4 -- `Zeroable` is an unsafe trait, implemented only
    // here, each under its own SAFETY comment, for types all-zero bytes are
    // a value of.
    unsafe { std::mem::zeroed() }
}

/// A type all-zero bytes are a value of: a C structure of integers and
/// arrays of them, or an integer.
///
/// # Safety
///
/// An implementation promises that `std::mem::zeroed` makes a valid value
/// of the type: no reference, no `NonNull`, no `NonZero`, no enum without
/// a zero variant, no `bool` -- at any depth. It is unsafe to implement so
/// that the promise is made only where the `unsafe` stage reads it, under
/// `raw/`, never by a safe `impl` anywhere in the crate.
// SAFETY: SC-4 -- a declaration, no unsafe operation: it makes every
// implementation an `unsafe impl` that answers for the promise above.
pub(crate) unsafe trait Zeroable {}

// SAFETY: SC-4 -- each of these is a C structure of integers and arrays of
// integers alone (glibc's declarations, as `libc` mirrors them).
unsafe impl Zeroable for libc::stat {}
// SAFETY: SC-4 -- as above, integers, `statx_timestamp`s of integers, and
// padding arrays of integers.
unsafe impl Zeroable for libc::statx {}
// SAFETY: SC-4 -- as above, integers alone.
unsafe impl Zeroable for libc::statfs {}
// SAFETY: SC-4 -- as above, six arrays of `char`.
unsafe impl Zeroable for libc::utsname {}
// SAFETY: SC-4 -- as above, integers and an array of `char` padding.
unsafe impl Zeroable for libc::sysinfo {}
// SAFETY: SC-4 -- as above, integers alone.
unsafe impl Zeroable for libc::statvfs {}
// SAFETY: SC-4 -- as above, two integers.
unsafe impl Zeroable for libc::timespec {}
// SAFETY: SC-4 -- as above, two `timespec`.
unsafe impl Zeroable for libc::itimerspec {}
// SAFETY: SC-4 -- as above, integers and a union of integers and
// pointers, null when zero, read only after `waitid` wrote them.
unsafe impl Zeroable for libc::siginfo_t {}
// SAFETY: SC-4 -- as above, three integers.
unsafe impl Zeroable for libc::ucred {}
// SAFETY: SC-4 -- as above, two integers.
unsafe impl Zeroable for libc::timeval {}
// SAFETY: SC-4 -- as above, two integers.
unsafe impl Zeroable for libc::linger {}
// SAFETY: SC-4 -- as above, integers and pointers, null when zero, which
// `getaddrinfo(3)` reads as none given.
unsafe impl Zeroable for libc::addrinfo {}
// SAFETY: SC-4 -- as above, two `in_addr`s of an integer each, and an
// integer.
unsafe impl Zeroable for libc::ip_mreqn {}
// SAFETY: SC-4 -- as above, integers and raw pointers, which are null
// when zero; each pointer is set to a borrowed buffer before the call
// reads it.
unsafe impl Zeroable for libc::msghdr {}
// SAFETY: SC-4 -- as above, integers, a `seccomp_data` of integers and
// an array of them.
unsafe impl Zeroable for libc::seccomp_notif {}
// SAFETY: SC-4 -- as above, integers and an array of `u8` padding.
unsafe impl Zeroable for libc::signalfd_siginfo {}
// SAFETY: SC-4 -- as above, an array of integers.
unsafe impl Zeroable for libc::sigset_t {}
// SAFETY: SC-4 -- as above, integers, a `timeval` of integers, and
// padding integers.
unsafe impl Zeroable for libc::timex {}
// SAFETY: SC-4 -- as above, three `ptp_clock_time`s of integers and an
// array of integers.
unsafe impl Zeroable for libc::ptp_sys_offset_precise {}
// SAFETY: SC-4 -- as above, integers and an array of `ptp_clock_time`s.
unsafe impl Zeroable for libc::ptp_sys_offset {}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{checked, checked_long, counted, owned_long, returned};

    #[test]
    fn a_failed_result_is_the_errno_the_call_set() {
        // The number is read from the thread right after the call; here
        // a failed call sets it, and each conversion reads it -- the C
        // library's call, after which nothing runs: the standard library's
        // `metadata` asks the kernel whether `statx` is there, with null
        // pointers, after the first of its failures in a process, which
        // leaves EFAULT behind in the thread that met it (measurement 0154,
        // the flake hunt).
        let failed = || {
            let _ = super::fs::statfs(c"/nonexistent/atomos-syscall");
        };
        failed();
        assert_eq!(checked(-1), Err(Errno::NOENT));
        assert_eq!(checked(3), Ok(3));
        failed();
        assert_eq!(counted(-1), Err(Errno::NOENT));
        assert_eq!(counted(7), Ok(7));
        failed();
        assert_eq!(checked_long(-1), Err(Errno::NOENT));
        // A call that returns its error number returns it, or zero.
        assert_eq!(returned(0), Ok(()));
        assert_eq!(returned(libc::EINVAL), Err(Errno::INVAL));
        assert_eq!(returned(libc::ENOMEM), Err(Errno::NOMEM));
        // One no error has -- above the kernel's highest -- is an I/O error.
        assert_eq!(returned(Errno::MAX + 1), Err(Errno::IO));
        // A descriptor number no `int` holds is no descriptor.
        assert_eq!(
            owned_long(libc::c_long::from(i32::MAX) + 1).map(drop),
            Err(Errno::INVAL)
        );
    }
}
