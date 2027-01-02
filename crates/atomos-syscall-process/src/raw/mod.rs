// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/conv.rs`; `zeroed` and `Zeroable` are
//! atomos's own.
//!
//! The system calls of a process's own, and the second place of atomos
//! that may say `unsafe` for the kernel: CONTRIBUTING §3's exception for
//! `atomos-syscall`, moved in part to this crate beneath it (decision
//! 0200) -- the same calls and the same `unsafe`, in one more place.
//!
//! Every function here makes one call into the C library with its
//! arguments converted, and turns what it returns into a value or the
//! [`Errno`] it failed with; nothing else. The decisions are in the safe
//! modules beside it. The preconditions each `SAFETY:` comment names are
//! atomos-syscall's raw module's, by the same names; this module relies on
//! these of them, SC-8 defined here alone, as `unshare` moved here with
//! it, and SC-17 to SC-21 its own -- secret memory's and the one mapping's
//! --, which atomos-syscall's rules of the same numbers are not:
//!
//! - **SC-1** A string the kernel reads is a [`CStr`](std::ffi::CStr)
//!   borrowed for the call: it ends with its NUL, holds no other, and
//!   outlives the call.
//! - **SC-2** A descriptor handed to the kernel is a
//!   [`BorrowedFd`](std::os::fd::BorrowedFd) for the call: open for its whole
//!   length, since nothing can close what is borrowed.
//! - **SC-3** A buffer the kernel writes is a mutable slice borrowed for the
//!   call, and the kernel is told its length, never more; a count the call
//!   returns is at most that length, which the code holds by `min` or by a
//!   check before it is used.
//! - **SC-4** A structure the kernel reads or writes is a value of the C
//!   type the call is declared with -- `libc`'s, for a call glibc wraps --
//!   borrowed for the call; one the kernel only writes starts all zero,
//!   which is a valid value of every such type here (integers and arrays of
//!   them), and is read only after the call succeeded.
//! - **SC-5** A descriptor the kernel returns is owned by an
//!   [`OwnedFd`](std::os::fd::OwnedFd) from the moment it is checked
//!   non-negative, and by nothing else: the kernel made it for this call.
//! - **SC-7** An `ioctl` is made only with a request this crate names, and
//!   handed the argument that request is defined with: a value of its type.
//! - **SC-8** A call that would make another thread's memory or
//!   descriptors invalid has no argument that asks it: `unshare` cannot be
//!   told `CLONE_FILES`, and no call here unmaps memory or closes a
//!   descriptor it does not own.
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
//! - **SC-17** Secret memory is mapped only as the one mapping's secret
//!   kind (SC-19): `memfd_secret(2)`'s file, which the process made, gave
//!   its length before, and closes once it is mapped, so that nothing else
//!   maps or writes it, readable, writable and shared alone -- constants of
//!   `raw::mapping` -- and only over the middle of a reservation of address
//!   space the same `Mapping` made in the same call and owns, untouchable
//!   (`PROT_NONE`), one page wider on each side: `MAP_FIXED` replaces
//!   nothing but that reservation's own pages, and its pages are made --
//!   the kernel writes the first byte of each (`getrandom(2)`) -- before
//!   any part is cut of it. The reservation, with what lies over it, is
//!   unmapped once, by its `Mapping`'s `Drop`, with the address and length
//!   of the call that made it, when the last part cut of it is gone
//!   (SC-18); it is advised only by its own address and length.
//! - **SC-18** A region of secret memory is read and written only through
//!   the parts cut of it, and a part is cut only by the region's
//!   `raw::memory::Remainder`, which gives each part the next bytes no part
//!   was given -- its count only rises, and a part ends within the region
//!   -- or, where it alone holds the region and so no part of it lives, the
//!   region again from its start, so that no two living parts share a
//!   byte; a part lends its bytes -- as bytes, or as a plain integer
//!   (`memory::Plain`), every pattern of whose bits is a value, from a
//!   start `memory::cut` aligned for it -- only for
//!   the length of a borrow of it, shared or mutable, and keeps its region
//!   mapped while it lives.
//! - **SC-19** Memory is mapped by the one `mmap(2)` (`raw::mapping::map`),
//!   each use of it a kind (`mapping::Kind`): one entry there, one arm of
//!   the call, with its own safety sentence -- a reservation without
//!   access, secret memory inside one (SC-17), a run of a file shared with
//!   other processes, the first bytes of a file nothing can change
//!   (SC-20), and a run asked of the kernel, of what a confined program's
//!   filter refuses and of what write-xor-execute asks (decision 0139 as
//!   amended 2026-12-30) -- and a System V segment of the process's own
//!   attached by `shmat(2)`, each way of it a `mapping::Attach`, held as
//!   the shared kind's memory is where it is writable. Whatever the kind,
//!   what it maps is owned by one `Mapping` from the call on and unmapped
//!   once, by its `Drop`, with the address and
//!   length of the call that made it, and no other memory of the process is
//!   replaced: the kernel chooses the place, or -- `MAP_FIXED` -- it lies
//!   inside a reservation the same `Mapping` owns, made by the same call,
//!   so that memory mapped fixed into a reservation is unmapped only with
//!   the reservation, once, and no hole is left inside it for another
//!   mapping to take. What it maps is writable only as the shared kind, as
//!   secret memory or as a writable attach, or as the asked kind, which is
//!   never both writable and runnable; a reservation, the asked kind and an
//!   executable attach are reached by nothing: their bytes are never read,
//!   written or run. The shared kind's memory, and an attach's, is never
//!   handed out as a slice or a reference of a plain type, since another
//!   process may write it at any moment. Only the unchanging kind's bytes
//!   are lent as a slice (SC-21). **One access
//!   size per byte, by construction:** every other mapping is reached only
//!   through the areas `Mapping::split` makes of it -- a call that consumes
//!   the mapping, once, into disjoint parts, each within what its kind may
//!   reach and aligned to its access's size, checked first: an area of
//!   bytes (`Bytes`), read and written only as 64-bit relaxed atomics, a
//!   run's partial first and last word by a load or one atomic update of
//!   that word; an area of 32-bit words (`Words`) or of 64-bit words
//!   (`Longs`), lent only as atomics of that size, borrowed no longer than
//!   the area, which keeps the mapping mapped. No byte lies in two areas
//!   and no area type offers another's access (a compile-fail test of
//!   `mapping`'s), so every access of a byte has one size: the compiler
//!   neither invents, repeats nor tears an access of memory another process
//!   may write meanwhile (which is outside Rust's model whatever it uses),
//!   and a race with another thread of this process is one of atomics of
//!   one size, which the model defines. A foreign layout that keeps words
//!   and bytes in one block -- PipeWire's -- is split at its own offsets; a
//!   byte both sizes would reach is an area of one size alone. A read-only
//!   mapping gives an area of bytes alone, only loaded from, relaxed and 8
//!   bytes at a time, as the standard library allows of read-only memory;
//!   an area of words, which may be written, it refuses. Where a
//!   `MAP_FIXED` call fails, the kernel may have unmapped the
//!   reservation's pages it was to replace, and another
//!   thread may map memory there since: that reservation is left mapped,
//!   address space alone, never unmapped whole over what may be another's.
//!   What is asked of a mapping -- its pages locked (`mlock(2)`), which of
//!   them are in memory (`mincore(2)`) -- is asked of its own range, whole,
//!   by the value that owns it, which reads none of its bytes so.
//! - **SC-20** A file is mapped as the unchanging kind only where no
//!   process but one with root's rights can change its bytes while it is
//!   mapped, readable and private (`PROT_READ`, `MAP_PRIVATE`) alone --
//!   constants of its arm -- so the process does not write it either. The
//!   file is one of two kinds, judged by `mapping` on the open descriptor
//!   before the call and handed over as a `mapping::Unchanging`, which
//!   nothing else makes -- its fields private, and nothing public returns
//!   one:
//!   - a memory file sealed against writing and shrinking (`F_SEAL_WRITE`,
//!     `F_SEAL_SHRINK`, read back by `F_GET_SEALS`; seals are never taken
//!     off, and the kernel grants the write seal only while no mapping that
//!     could write is left), whose bytes no process can change;
//!   - a regular file of the verified layer that root alone may write: its
//!     device, as `fstat(2)` says it through the overlay that `/` is, the
//!     one atomos-init recorded in `mapping::VERIFIED_LAYER` (decision 0061,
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
//!   That process may be the one that maps it: a process with those rights
//!   writes no file it maps. Every writer of atomos's own that puts files
//!   under the trees mapped replaces a file by rename, never in place. Root
//!   is the user root is in the namespace of users the mapping process is
//!   in: in one of its own where another user is root, a file of that
//!   user's on the recorded device counts as root's -- one its own user
//!   may write, which is that process's own affair. The record is read only
//!   from a regular file root alone may write. A memory file's pages,
//!   holes among them, are filled by no other process: a shared mapping of
//!   a file sealed against writing lacks `VM_MAYWRITE` (Linux 7.3,
//!   `mm/memfd.c`, `check_write_seal`), and `userfaultfd(2)` registers no
//!   range whose mapping lacks it, `EPERM` (`mm/userfaultfd.c`,
//!   `userfaultfd_register`); a private mapping's hole it fills only with
//!   that process's own copy (`mm/userfaultfd.c`,
//!   `mfill_atomic_pte_copy`) -- 7.3 read, 6.12 run: read in the sources
//!   of Linux 7.3.10, the image's kernel; run by atomos-syscall's process
//!   test `a_sealed_memory_file_s_shared_mapping_is_refused_a_userfaultfd`
//!   on the build machines' Linux 6.12; to be asked on the image's own
//!   kernel by the QEMU claim `desktop:fonts/mapped` (atomos-testd's
//!   `mapping`), which does not ask it yet (the queued brief
//!   `fontsmappeduffd`). No program of an image opens a userfaultfd: the
//!   one way to one is a row of `ci/owners.tsv`, refused by Clippy in every
//!   file but those tests'.
//!   The length mapped is at most the file's size read after the
//!   judgement, which the seals keep from
//!   falling and, for a file of the verified layer, only that trust could
//!   lower, so no page mapped lies past the file's end.
//! - **SC-21** The unchanging kind's mapping is owned by one
//!   `raw::mapping::ReadOnly`, made of an `Unchanging` alone: its bytes are
//!   lent only as a slice whose lifetime is a borrow of that value, and it
//!   is unmapped once, by its mapping's `Drop`. As nothing writes its bytes
//!   (SC-20), the value may be sent to and read from any thread.

// The one place the crate lifts the lint, and the reason §3 names this
// module.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §15.1: the system calls, and nothing beyond them.

use std::os::fd::{FromRawFd as _, OwnedFd};

use crate::Errno;

pub(crate) mod event;
pub(crate) mod file;
pub(crate) mod mapping;
pub(crate) mod memory;
pub(crate) mod netdevice;
pub(crate) mod process;
pub(crate) mod random;
pub(crate) mod termios;
pub(crate) mod thread;

/// A call's `int` result: the value, or the error number it set.
fn checked(returned: libc::c_int) -> Result<libc::c_int, Errno> {
    if returned == -1 {
        return Err(Errno::last());
    }
    Ok(returned)
}

/// A descriptor `syscall(2)` returned, owned (SC-5).
fn owned_long(returned: libc::c_long) -> Result<OwnedFd, Errno> {
    if returned == -1 {
        return Err(Errno::last());
    }
    let descriptor = libc::c_int::try_from(returned).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-5 -- the kernel returned this descriptor for this call,
    // it is checked to be no error above and to fit a descriptor's number,
    // and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

/// A call's descriptor, owned (SC-5).
fn owned(returned: libc::c_int) -> Result<OwnedFd, Errno> {
    let descriptor = checked(returned)?;
    // SAFETY: SC-5 -- the kernel returned this descriptor for this call,
    // it is checked non-negative above, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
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

// SAFETY: SC-4 -- an array of unsigned integers (glibc's declaration, as
// `libc` mirrors it).
unsafe impl Zeroable for libc::sigset_t {}
// SAFETY: SC-4 -- as above, a set, integers and the handler as an
// integer, whose nought is `SIG_DFL`.
unsafe impl Zeroable for libc::sigaction {}
// SAFETY: SC-4 -- as above, integers and an array of `cc_t`: the kernel's
// `struct termios2`, as `libc` mirrors its header.
unsafe impl Zeroable for libc::termios2 {}
// SAFETY: SC-4 -- as above, four `unsigned short`.
unsafe impl Zeroable for libc::winsize {}
// SAFETY: SC-4 -- as above, integers and a union of integers and
// pointers, null when zero, read only after `waitid` wrote them.
unsafe impl Zeroable for libc::siginfo_t {}
// SAFETY: SC-4 -- as above, two `timeval`s of integers and fourteen
// `long`s, read only after `wait4` wrote them.
unsafe impl Zeroable for libc::rusage {}
// SAFETY: SC-4 -- as above, integers and an array of them, read only
// after `fstatfs` wrote them.
unsafe impl Zeroable for libc::statfs {}
// SAFETY: SC-4 -- as above, a name of bytes and a union of integers and
// pointers, null when zero, read only after the call that writes them.
unsafe impl Zeroable for libc::ifreq {}
// SAFETY: SC-4 -- as above, two integers, read only after `prlimit64`
// wrote them.
unsafe impl Zeroable for libc::rlimit64 {}

#[cfg(test)]
mod tests {
    use super::checked;
    use crate::Errno;

    #[test]
    fn a_number_no_descriptor_can_be_is_refused_before_it_is_owned() {
        assert_eq!(
            super::owned_long(libc::c_long::from(i32::MAX) + 1).map(drop),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_failed_result_is_the_errno_the_call_set() {
        // The number is read from the thread right after the call; here
        // a failed call sets it, and the conversion reads it -- the C
        // library's call, after which nothing runs: the signal 0 asked of a
        // process ID beyond the kernel's largest. Not the standard library's
        // `metadata`, which after its first failure in a process asks the
        // kernel whether `statx` is there and leaves EFAULT behind (the
        // flake hunt, 2026-12-21).
        let _ = super::process::kill(i32::MAX, 0);
        assert_eq!(checked(-1), Err(Errno::SRCH));
        assert_eq!(checked(3), Ok(3));
    }

    /// Whether `c` joins a word: a letter, a digit, an underscore -- or a
    /// quote, so that a word in a string is no keyword of the code.
    fn joins(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_' || c == '"'
    }

    /// The `unsafe` sites under `raw/` of the three crates the exception
    /// moved between: each keyword
    /// `unsafe` of the code, comments and strings left out.
    fn unsafe_sites() -> usize {
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
        let mut sites = 0;
        for module in [
            "atomos-syscall/src/raw",
            "atomos-syscall-process/src/raw",
            "atomos-pam/src/raw",
        ] {
            let mut files: Vec<_> = std::fs::read_dir(crates.join(module))
                .expect("the raw module")
                .map(|entry| entry.expect("an entry").path())
                .collect();
            files.sort();
            for file in files {
                let text = std::fs::read_to_string(&file).expect("a source file");
                sites += text
                    .lines()
                    .map(|line| line.split("//").next().unwrap_or_default())
                    .map(|code| {
                        code.match_indices("unsafe")
                            .filter(|(at, word)| {
                                !code[..*at].ends_with(joins)
                                    && !code[at + word.len()..].starts_with(joins)
                            })
                            .count()
                    })
                    .sum::<usize>();
            }
        }
        sites
    }

    /// The sites added since the move, each by name and the decision that
    /// added it.
    const SINCE: &[&str] = &[
        // the central search's (decision 0205): a file system's
        // identifier read as its two words, fanotify's group made and
        // marked, and a file's handle asked for;
        "fsid_words",
        "fanotify_init",
        "fanotify_mark",
        "name_to_handle_at",
        // `eventfd(2)`, the event loop's ping (decision 0149, its
        // amendment of 2026-12-21);
        "eventfd",
        // a descriptor the process inherits, once its own flags set
        // (decision 0215); since the syscallsound block, its
        // close-on-exec copy, made by a call of the same count;
        "fcntl_setfd",
        // and, where a take is refused, each handed number marked
        // close-on-exec, so that no child inherits it (SC-16; the
        // coordinator's ruling of 2026-12-27 on decision 0215);
        "fcntl_setfd_number",
        // `UDMABUF_CREATE`, a DMA-BUF of a memfd's pages, as a client
        // without a GPU of its own makes one (roadmap M22.5, decision
        // 0113's amendment of 2026-12-22).
        "udmabuf_create",
        // uinput's requests, the hardware harness's injector (decision
        // 0263): a capability's bit, the device's identity, an
        // absolute axis, its making and taking away, and its name in
        // sysfs;
        "UI_SET_*BIT",
        "UI_DEV_SETUP",
        "UI_ABS_SETUP",
        "UI_DEV_CREATE and UI_DEV_DESTROY",
        "UI_GET_SYSNAME",
        // `shutdown(2)` of a socket's reading, which bounds the broker's
        // read of a connection it lets go (decision 0228's amendment);
        "shutdown",
        // atomic kernel mode setting (decision 0157's amendment of
        // 2026-12-21): the client capabilities, the planes, every
        // object's properties, the blobs and the commit;
        "set_client_cap",
        "get_plane_resources",
        "get_plane",
        "get_object_properties",
        "get_property",
        "get_blob",
        "create_mode_blob",
        "destroy_blob",
        "atomic",
        // a blob of rectangles, the frame's `FB_DAMAGE_CLIPS` (roadmap
        // M22.9, rules R22.29);
        "create_rects_blob",
        // udev's monitor group heard through a socket filter (decision
        // 0112's amendment on hot plug);
        "attach_filter",
        // a connected pair of sockets, the archive reader's channel
        // (decision 0139, roadmap M12.26): the call, and its two
        // descriptors owned;
        "socketpair",
        "socketpair's descriptors",
        // evdev's `EVIOCGABS`, an event device's absolute axis, which
        // the hardware harness's input capture reads (decision 0263,
        // its capture of 2026-12-22).
        "EVIOCGABS",
        // a scanned-out buffer's writers' fences as a sync file, and what
        // a sync file's fences say: when the GPU finished a frame, which
        // the compositor's frame clock counts (roadmap M22.241, decision
        // 0157's atomic KMS).
        "export_sync_file",
        "file_info",
        // the virtual consoles put on the screen again where a boot
        // ends, on a machine whose kernel line keeps them off it
        // (decision 0269).
        "ioctl_fbioput_con2fbmap",
        // `DRM_IOCTL_MODE_CLOSEFB`, a session's handover frame left on
        // the screen for the next holder (decision 0294);
        "close_framebuffer",
        // usbfs's requests, the scan service's IPP over USB (roadmap
        // M22.95, decision 0305): an interface claimed and released,
        // its setting chosen, the kernel's driver let go of it, the
        // device reset, a bulk transfer in and out, and a control
        // transfer out.
        "USBDEVFS_RELEASEINTERFACE",
        "USBDEVFS_SETINTERFACE",
        "USBDEVFS_DISCONNECT_CLAIM",
        "USBDEVFS_RESET",
        "USBDEVFS_BULK in",
        "USBDEVFS_BULK out",
        "USBDEVFS_CONTROL out",
        // a rule of a file hierarchy added to a Landlock ruleset: where
        // a confined program may reach, by a directory it holds open
        // (decision 0310).
        "landlock_add_rule",
        // an inode's flags set, `FS_IOC_SETFLAGS`: the backup's moment
        // marker's directory made immutable (decision 0058, roadmap
        // M10.59); its reading is `ioctl_int`'s, a site already counted.
        "ioctl_setflags",
        // a thread's scheduling, set and read (decision 0253);
        "sched_setscheduler",
        "sched_getscheduler",
        "sched_getparam",
        // a thread's nice value and processors, the starvation
        // canary's (decision 0253);
        "setpriority",
        "sched_setaffinity",
        "sched_getaffinity",
        // `openat2(2)` moved beneath, with its `unsafe` unchanged, so
        // that the CI's fix opens each file beneath the repository's
        // root through no symbolic link (decision 0200, roadmap M0.83):
        // the descriptor it returns, owned here.
        "owned_long",
        // a child reaped with what it and what it waited for spent of
        // the processor, `wait4(2)`, and the `rusage` it writes: each
        // job's processor time, which stage 1's bound and the judge of
        // a stage's time count (decision 0279, section 4; CONTRIBUTING
        // §5d rule 45).
        "wait4",
        "Zeroable for rusage",
        // the Network Manager's calls (roadmap M21.7, decision 0125's
        // amendment of 2026-12-23): `send(2)` on a packet socket bound
        // to its card, a socket bound to a card by its name, and the
        // kernel's PPP -- a PPPoE channel's index, the ioctls of an int
        // given (attaching the channel, connecting it to its unit, the
        // MRU), a unit made, a network protocol's mode, the idle times.
        // The socket filter's attach is the one above, none besides.
        "send",
        "setsockopt_bytes",
        "PPPIOCGCHAN",
        "PPPIOCATTCHAN, PPPIOCCONNECT and PPPIOCSMRU",
        "PPPIOCNEWUNIT",
        "PPPIOCSNPMODE",
        "PPPIOCGIDLE64",
        // and a unit's number asked of a descriptor handed as a unit, so a
        // line's engine knows its unit is one (decision 0145's amendment
        // of 2026-12-30);
        "PPPIOCGUNIT",
        // the time service's (decision 0207): a datagram sent, by the
        // Network Manager's `send` above (a socket shut is the broker's
        // `shutdown` above); the ioctls
        // that read a structure the kernel writes, their trait, and the
        // test's own structure under it; the three structures zeroed for
        // the clock's discipline and the PTP clock's offsets, the two of
        // those the ioctls write, and the discipline itself,
        // `clock_adjtime`.
        "Written",
        "ioctl_written",
        "Written for the test's Waiting",
        "Zeroable for timex",
        "Zeroable for ptp_sys_offset_precise",
        "Zeroable for ptp_sys_offset",
        "Written for ptp_sys_offset_precise",
        "Written for ptp_sys_offset",
        "clock_adjtime",
        // the memory the kernel counts, `sysinfo(2)`, and the structure
        // it fills: a unit under `ProcSubset=pid` reads no
        // `/proc/meminfo` (decision 0067's amendment of 2026-12-23).
        "sysinfo",
        "Zeroable for sysinfo",
        // the kernel's mount interface, by which the document store
        // mounts each app's view in a user namespace of its own and an
        // app's sandbox helper attaches it (decision 0334): a file
        // system's context opened and configured, mounted detached, and
        // the mount moved into place.
        "fsopen",
        "fsconfig",
        "fsmount",
        "move_mount",
        // every inherited descriptor marked to close at the next
        // `execve(2)`, `close_range(2)`: the test programs' runner
        // hands them none of its starter's -- the CI's jobserver among
        // them -- as Python's runner did not (decision 0144's
        // amendment of 2026-12-24).
        "close_range",
        // the reactor's (decision 0381): a connection accepted with its
        // peer's address, an option read as bytes (the bind to a card by
        // its name above became any option set as bytes), a vectored
        // send that raises no signal,
        // datagrams received in batches with their control data, and a
        // reuseport group's steering program attached (their batched
        // send, `sendmmsg`, taken out again by the syscallbounds block:
        // no protocol sends by it yet);
        "accept4_from",
        "getsockopt_bytes",
        "sendmsg_vectored",
        "recvmmsg",
        "attach_reuseport_filter",
        // atomos's own XDP loader's `bpf(2)`, one site per call
        // (decision 0086's amendment of 2026-12-25, roadmap M5.159):
        // a map made, a program loaded, an element's four commands,
        // an object pinned and opened, a program run, an object's
        // information read and an XDP link made.
        "BPF_MAP_CREATE",
        "BPF_PROG_LOAD",
        "BPF_MAP_*_ELEM and BPF_MAP_GET_NEXT_KEY",
        "BPF_OBJ_PIN",
        "BPF_OBJ_GET",
        "BPF_PROG_TEST_RUN",
        "BPF_OBJ_GET_INFO_BY_FD",
        "BPF_LINK_CREATE",
        // a network card's flags set, `SIOCSIFFLAGS`, by which the CI's
        // driver brings up the loopback of a network namespace of its
        // tests' own (decision 0200); `unshare` and the card's index and
        // flags read moved beneath beside it, their `unsafe` unchanged.
        "set_interface_flags",
        // and its MTU read and set, `SIOCGIFMTU` and `SIOCSIFMTU`, by
        // which the Network Manager sets a PPP unit's MTU from its session
        // (decision 0145, item 3).
        "SIOCGIFMTU",
        "SIOCGIFMTU's answer read",
        "SIOCSIFMTU",
        // whether the kernel holds its clock synchronised, `adjtimex(2)`
        // asked with `modes` 0, which sets nothing: the build machine's
        // requirement `build.clock` (M15.54).
        "adjtimex",
        // the processor a thread runs on, `sched_getcpu(3)`: the
        // compositor's frame records' profile (decision 0256's
        // amendment of 2026-12-25, roadmap M22.401).
        "sched_getcpu",
        // a control group's device programs, as runc and KubeVirt's
        // virt-handler change them, for the test daemon's stand-in of
        // a hotplugged volume's grant (roadmap M11.22): a program
        // attached in the place of another, the group's programs asked
        // for, and one opened by its number.
        "BPF_PROG_ATTACH",
        "BPF_PROG_QUERY",
        "BPF_PROG_GET_FD_BY_ID",
        // a range of a file made to share another's blocks, by which a
        // system is laid into a disk's file without a byte copied
        // (roadmap M15.121, measurement 0370).
        "ioctl_ficlonerange",
        // a file's extents, by which a disk's file is seen to share its
        // system's blocks (roadmap M15.121).
        "ioctl_fiemap",
        // the one lookup of a name beyond atomos's own resolvers,
        // `getaddrinfo(3)` asked itself so that its failure keeps its code
        // (decision 0405): its hints zeroed, the call, each entry of its
        // list and the address it points at read, the list freed, and
        // the C library's words for a code and their read.
        "Zeroable for addrinfo",
        "getaddrinfo",
        "getaddrinfo's entry",
        "getaddrinfo's entry's address",
        "freeaddrinfo",
        "gai_strerror",
        "gai_strerror's words",
        // whether the kernel makes an `io_uring` instance, `io_uring_setup(2)`
        // asked for one entry and the instance closed at once: the test
        // daemon's claim that every image refuses it (D-20261227-1555-9,
        // REQ-SEC-251).
        "io_uring_setup",
        // the build sandbox's listener answering a call it did itself,
        // once the notification is found still valid, and the sandbox's
        // domain name set, which the `libc` crate declares for no Linux
        // target (decision 0139 as amended 2026-12-26, roadmap M24.72).
        "notify_answer",
        "notify_id_valid",
        "setdomainname",
        // a variable naming an inherited descriptor unset once the
        // descriptor is taken, on the process's one thread
        // (atomos-syscall's SC-20; the syscallsound block, 2026-12-23,
        // decision 0215's amendment).
        "remove_environment",
        // the record of what the process was handed at its start,
        // written before `main` by the program's first initialiser
        // (atomos-syscall's SC-21; the syscallsound block's first fix
        // round, 2026-12-23): its section, the walk of the environment's
        // vector -- made, read, stepped, its string read --, a
        // number's flags and status, and the two walks of the tests of
        // the walk.
        "preinit_array section",
        "the walk made",
        "Variables::new",
        "an element read",
        "the walk stepped",
        "a variable's string",
        "the number's flags",
        "the number's status",
        "a vector walked",
        "a null vector walked",
        // `sigismember(3)`, a set's signal read, which the mask the
        // event loop's signals change is said by (decision 0149's
        // amendment of 2026-12-23).
        "sigismember",
        // secret memory (the secretmemory block, decision 0156's
        // amendment of 2026-12-27; SC-17, SC-18): the call, the
        // reservation made and unmapped, the secret memory mapped over
        // it, its pages made and the whole withheld from a child, the
        // region's two promises to threads, and a part's slice, read and
        // written (an array or text is made of it in safe code).
        "memfd_secret",
        "the region's pages made",
        "madvise",
        "Send for Region",
        "Sync for Region",
        "a part's bytes",
        "a part's bytes written",
        // a watch of an inotify instance taken away: a thread's file
        // watches share one instance, and the last watch of a directory
        // takes the kernel's away (decision 0149's amendment of
        // 2026-12-27; the coordinator's grant on filewatch's review).
        "inotify_rm_watch",
        // the calls atomos's own commands make (roadmap M24.31, the
        // syscallcommands block; decision 0125's surface, the study
        // corecommands' list): a file's permission bits and owner changed
        // through a name or a descriptor, and its extended attributes
        // through a descriptor (the bytes moved between descriptors in
        // the kernel, `splice`, `tee` and `sendfile`, taken out again by
        // the syscallbounds block: no command calls them).
        "fchmodat2",
        "fchownat",
        "fgetxattr",
        "flistxattr",
        "fsetxattr",
        "fremovexattr",
        // the one mapping of atomos and its unmapping (SC-19; the
        // coordinator's rulings of 2026-12-27, 12:25, and 2026-12-29,
        // 12:25 S1, and of 2026-12-29 on its split): screencast2's call
        // with its shared kind, and the only reads and writes of memory it
        // maps -- an area of bytes as 64-bit atomics, an area of 32-bit
        // and one of 64-bit words --; secret
        // memory's reservation and the secret memory mapped fixed inside
        // it, moved onto it from the three calls of their own the
        // secretmemory block made; and a file nothing can change mapped
        // read-only (the uimmap block, decision 0393; SC-20, SC-21): the
        // call, the slice its bytes are lent as, and the two promises that
        // the value owning it may be sent to and shared between threads,
        // with the question for a memory file's seals it is judged by,
        // moved here from atomos-syscall's `fcntl`.
        "mmap of the shared kind",
        "mmap of the reservation kind",
        "mmap of the secret kind",
        "mmap of the unchanging kind",
        // and the run a confined program's breakers and the image's claim
        // ask the kernel, never reached (decision 0139 as amended
        // 2026-12-30; the coordinator's ruling of 2026-12-31 on
        // helpersnoexec's lay: a kind of the one mapping, no call of its
        // own).
        "mmap of the asked kind",
        "an area of bytes as 64-bit atomics",
        "an area of 32-bit words",
        "an area of 64-bit words",
        "munmap",
        // what is asked of a mapping's own range, whole: its pages locked
        // and which of them are in memory (SC-19; the way to sleep and back
        // held in memory, decision 0400).
        "mlock",
        "mincore",
        "Send for ReadOnly",
        "Sync for ReadOnly",
        "the unchanging bytes' slice",
        "fcntl F_GET_SEALS",
        // and the userfaultfd that holds SC-20's word of a sealed file's
        // holes to the kernel, in atomos-syscall's `raw/userfaultfd.rs`:
        // the descriptor made, its handshake, a range registered (the
        // coordinator's ruling of 2026-12-29).
        "userfaultfd",
        "UFFDIO_API",
        "UFFDIO_REGISTER",
        // and the act of write-xor-execute (archreview-r163 R163-3,
        // REQ-SEC-37; the mdwewalls block): a System V segment of the
        // process's own -- made, attached, and removed (SC-16, SC-19); a
        // file mapped executable is the asked kind's.
        "shmget",
        "shmat",
        "shmctl IPC_RMID",
        // the C library's allocator's threshold of what it maps on its
        // own, `mallopt(3)`, fixed by the compositor at its start, so that
        // a window's texture freed goes back to the kernel
        // (REQ-COMPOSITOR-10, roadmap M22.636).
        "mallopt",
        // the first noted signal told by one byte, `write(2)` in the
        // handler, so that a wait for a program polls it beside the
        // program's pidfd (decision 0200, roadmap M0.294). `ppoll` and
        // `pidfd_open` moved here from atomos-syscall's `raw/`, their one
        // wrapper beneath its typed front: counted where they lie now.
        "the noted signal's write",
        // a shell's job control and its commands' ends, written once for
        // the atomos Shell and atomos's own commands (roadmap M24.63,
        // D-20261230-0011): a terminal's size set, its foreground group
        // read and set, its session read, its queues flushed and drained;
        // a process put in a group and its group read, two ways; a
        // signal's disposition set and read, and a signal raised; and in
        // atomos-syscall a program become with an environment of its own,
        // and a pidfd's process's ID, by glibc's function declared by hand
        // and its call.
        "tcsetwinsize",
        "tcgetpgrp",
        "tcsetpgrp",
        "tcgetsid",
        "tcflush",
        "tcdrain",
        "setpgid",
        "getpgid",
        "getpgrp",
        "set_signal_action",
        "signal_action",
        "raise",
        "execve",
        "pidfd_getpid's declaration",
        "pidfd_getpid",
        // a console switched to another and a controlling terminal given
        // up: the test kit's console race, a process of the person's that
        // tries to take the console and to switch from it (decision 0293,
        // the coordinator's ruling R4 of 2026-12-27, roadmap M22.725; its
        // two blocks allowed by the ruling D-20261227-1526-33): the
        // attacker's, for crates/atomos-testkit/tests/console_race.rs alone.
        "ioctl_vt_activate",
        "ioctl_tiocnotty",
        // a whole file copied alike on both of its paths (ESC-118): the
        // read at the copy's own offset, and the tests' handler that
        // interrupts a call without restarting it.
        "pread64",
        "the copy's tests' sigaction",
        // a secret array's part lent as the array it is, to read and to
        // write, its length checked once as the part is made whole, in
        // place of an index of its one chunk a program could abort at
        // (the syscallbounds block, archreview-r104 R104-18 item 5).
        "Whole::lent",
        "Whole::lent_mut",
    ];

    #[test]
    fn the_move_kept_every_unsafe_site_and_added_only_the_named_ones() {
        // Decision 0200: the calls moved here from atomos-syscall with
        // their `unsafe` unchanged -- 211 sites under its `raw/` before the
        // move, counted at its base f5c315f82 -- and the move added these,
        // each by name:
        let added = [
            // this crate's own `zeroed`, and the `unsafe trait` it rests
            // on: the orphan rule keeps each crate's `Zeroable` its own;
            "zeroed",
            "Zeroable",
            // the structures this crate zeroes beyond the terminal's, which
            // moved: `sigaction`, and `sigset_t` and `siginfo_t`, which
            // atomos-syscall zeroes too, each crate under its own trait;
            "Zeroable for sigset_t",
            "Zeroable for sigaction",
            "Zeroable for siginfo_t",
            // the handler that notes a signal: its set emptied and the
            // action installed;
            "sigemptyset",
            "sigaction",
            // the ID `waitid` names, read from what it wrote;
            "waitid's si_pid",
            // the two calls of the driver's supervision.
            "set_child_subreaper",
            "set_parent_death_signal",
            // And the pointer on its own plane: the size a cursor plane
            // takes, and a CRTC's last vertical blank, which its commits
            // are timed by (the inputlatency block, 2026-12-22).
            "get_cap",
            "crtc_get_sequence",
        ];
        // And moved since, unchanged, from atomos-syscall's `raw/` to this
        // crate's, which the count over both does not see: the calls of the
        // one replacement -- `openat`, `mkdirat`, `linkat`, `unlinkat`,
        // `renameat2`, `fstatfs`, `syncfs` and `getrandom` (decision 0200's
        // amendment of 2026-12-24); with them this crate's own descriptor
        // taken and `statfs` zeroed, each crate under its own trait. And
        // `prlimit` with the `rlimit64` it writes, a process's limits, by
        // which the CI's driver sets the limit of descriptors its jobs
        // start with (decision 0200): both moved whole, none added.
        let moved_added = ["owned", "Zeroable for statfs"];
        // (`sysconf(_SC_PAGESIZE)` moved the same way, from atomos-syscall's
        // `raw::system`, with the secret memory that sizes its regions by
        // it: one site, counted in both crates alike.)
        // And gone since the move: the legacy mode set and page flip, which
        // the atomic commit replaced (decision 0157's amendment); the
        // console made the standard streams, `dup2` and `close`, whose one
        // user, the rescue shell, left the boot image (D-20261224-1352);
        let removed = [
            "set_crtc",
            "page_flip",
            "dup2_standard",
            "close_standard_streams",
            // the test helper `forked` -- its fork, its wait, and its kill
            // and wait of a child that hung -- which ran a test's child in a
            // fork of the multithreaded test binary, where a lock held at
            // the fork deadlocked it: replaced by a program of its own, the
            // `processes` target (the syscallsound block, 2026-12-23).
            "forked's fork",
            "forked's waitpid",
            "forked's kill and waitpid",
            // and the two helpers its children used to lay out what a
            // process inherits -- a file placed at a number, every
            // descriptor above the standard streams closed -- which the
            // `processes` target's parent now lays out through
            // pidfd_spawn's file actions.
            "place_inherited",
            "close_above_standard_streams",
            // and atomos-syscall's own wait by a pidfd and its read of what
            // the kernel wrote, which made a second wait beside this
            // crate's one: its pidfd waits wait by the one now
            // (processcallsshell, 2026-12-30).
            "waitid_pidfd's wait",
            "waitid_pidfd's read of the child's fields",
        ];
        // And Linux-PAM's binding, moved since from atomos-syscall's
        // `raw/pam.rs` into atomos-pam's `raw/`, which the login daemon
        // alone links, its 25 sites unchanged and counted there (decision
        // 0039, roadmap M4.131); its declarations, generated now, add one:
        // the conversation's function type, which bindgen writes `unsafe
        // extern "C" fn` -- the type of the callback Linux-PAM calls, no
        // call of ours.
        let generated = ["pam_conv's conversation function type"];
        // And tests' own since: in atomos-pam's, the property over the
        // answers handed to PAM reads each block its allocator made before
        // releasing it (PAM-4, the review of 2026-12-24); in atomos-syscall's
        // `raw/event.rs`, the probe that times an epoll wait that returns at
        // once through `syscall(2)` and glibc's `epoll_wait` beside the
        // crate's, run by hand
        // (archreview-r90 R90-11 item 2; the coordinator's ruling (a) on the
        // syscallbounds review's decision 5, 2027-01-01).
        let tested = [
            "the property's read of a released block",
            "the probe's bare epoll_pwait2",
            "the probe's epoll_wait of glibc",
        ];
        // And blocks split, no call added: each `unsafe` block holds one
        // unsafe operation, as Clippy's `multiple_unsafe_ops_per_block`
        // holds them at `deny` (decision 0422, section 9) -- the second
        // operation of each such block now a site of its own.
        let split = [
            "socketpair's second descriptor",
            "waitid's si_status",
            // the spawn's file actions, the terminal's foreground first
            // (processcallsshell); its attributes, the process group last;
            // the full set of signals no longer filled, its caller naming
            // those made the default.
            "posix_spawn_file_actions_adddup2",
            "posix_spawn_file_actions_addclose",
            "posix_spawn_file_actions_addclosefrom_np",
            "posix_spawnattr_setsigdefault",
            "posix_spawnattr_setflags",
            "posix_spawnattr_setpgroup",
            "openpty's terminal side owned",
            "a response written after its place",
            "a copied answer's end found after the copy",
            "the copied answer's NUL written after its end",
            "the test's response read after its place",
        ];
        // And glibc's `vsnprintf`, the one function of the C library's the
        // `libc` crate lacks that the bindings' log handlers need, generated
        // into atomos-syscall's `raw/ffi.rs` and called from its
        // `raw/format.rs` (decision 0422 sections 1.3 and 5.5, SC-22): the
        // declarations' block, the two `unsafe fn` and their three calls,
        // and its tests' variadic handler with its three blocks and the four
        // calls of it.
        let bound = [
            "glibc's generated declarations",
            "vsnprintf",
            "vsnprintf's first call",
            "vsnprintf's second call",
            "written",
            "written's call",
            "the tests' variadic handler",
            "the handler's format read",
            "the handler's vsnprintf",
            "the handler's answer written",
            "the conversions' first call",
            "the conversions' second call",
            "the long line's call",
            "the wide character's call",
        ];
        assert_eq!(
            unsafe_sites(),
            211 + added.len()
                + SINCE.len()
                + moved_added.len()
                + generated.len()
                + tested.len()
                + split.len()
                + bound.len()
                - removed.len()
        );
    }
}
