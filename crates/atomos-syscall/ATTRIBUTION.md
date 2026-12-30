# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rustix | crates.io | 1.1.6 | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

This crate, the kernel's interface as atomos calls it, is adopted code: the
part of **rustix** 1.1.6 (repository <https://github.com/bytecodealliance/rustix>,
crates.io's `rustix-1.1.6.crate`, SHA-256
`e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`) that
atomos calls, taken in, restructured and trimmed, on its libc backend alone,
as the owner's decision A-2 of 2026-12-18 and decision 0125 record. rustix
is named here as the origin only; the code is atomos's own, held to atomos's
whole standard, and compatible with nothing upstream. Upstream is watched:
the CI driver (`cargo xtask adopted`) fails the `deps` stage where an
advisory names the version followed, and a newer rustix release that
changes a file named below is a dated work item. The code follows rustix
1.1.7, read on 2026-12-22 (see [Releases read](#releases-read)). The
crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are hashed
in `ci/adopted/rustix.sha256`, and stage 1's conformance rule C-ORIGIN-1
holds the three equal.

## Releases read

**1.1.7** changes 15 of the files this crate and `crates/atomos-syscall-process`
follow -- 12 named below, 3 in that crate's list; none changes what either
crate took, so nothing was taken over:

- `MaybeUninit::uninit` made `zeroed` for `stat`, `statfs`, `statvfs` and
  `statx` (`src/backend/libc/fs/syscalls.rs`): this crate's `raw::fs` zeroes
  every buffer the kernel writes already (`raw::zeroed`, SC-4).
- `f_favail` read from `f_ffree` in the `statvfs` conversion: this crate's
  `StatVfs` keeps the four room counts alone (`fs::status`), each read from
  its own field, and no file count.
- A Unix socket's path that fills all of `sun_path`
  (`src/backend/libc/net/read_sockaddr.rs`): this crate decodes no Unix
  address the kernel writes; `SocketAddrUnix` is only made, never read back.
- `clock_getres`'s failure checked (`src/backend/libc/time/syscalls.rs`) and
  `futex`'s `val2` passed as a number on 32-bit targets
  (`src/backend/libc/thread/syscalls.rs`): this crate calls neither.
- `Errno::try_from_raw_os_error` (`src/backend/libc/io/errno.rs`, followed
  by atomos-syscall-process): a new constructor; atomos makes an `Errno`
  only from what the C library set.
- `target_os = "linux"` made `linux_kernel` for pidfd and `waitid`
  (`src/process/wait.rs`, `src/process/pidfd.rs`,
  `src/backend/libc/process/syscalls.rs`), and Redox, Apple, AIX, Fuchsia,
  musl and s390x conditions (`conv.rs`, `fs/types.rs`, `io/syscalls.rs`,
  `src/fs/at.rs`, `src/io/read_write.rs`, `src/termios/types.rs`,
  `src/time/clock.rs`): this crate is built for Linux with glibc alone.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links, and the GPL, version
2, takes in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4;
CONTRIBUTING §11, "A shared part offered under MIT as well"). Before the
offer, every file's origin was read, file by file (D-20261230-0011-3): each
is atomos's own, or follows rustix, or both, as [Files](#files) lists them;
no code of any other project is in it beyond rustix's and, through rustix,
the three passages of the Rust standard library below. What an interface
is -- a structure, a constant or a system call's number, as the kernel's
UAPI headers, `linux-raw-sys`, the manual pages and glibc's headers declare
it, or a format as its writer's documentation and code show it -- is
restated, never copied as code.

The tests' data is what programs wrote on the project's own machines, in
their interfaces' formats, and holds no work of another's: the three
`tests/fixtures/drm/*.blob` are the `IN_FORMATS` property the test laptop's
kernel (an HP EliteBook 650 G10, Raptor Lake's i915, Linux 6.12) answered,
taken from atomos's own `kms` capture of 2026-12-23 by
`tests/fixtures/drm/make-fixtures.sh`, which says how; and
`tests/fixtures/udev/misc-kvm-change.bin` is one event systemd's udev 257
sent on a build machine (Debian trixie) on 2026-12-23, `/dev/kvm`'s change
as a guest started. Neither carries a notice, and both are offered as the
crate is.

rustix is licensed "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", at
the recipient's option. atomos takes it under its **MIT licence and its
Apache License, Version 2.0**, and passes it on under either, as the
recipient chooses. Its copyright statement, word for word from `COPYRIGHT`
in that release:

    Copyrights in the `rustix` project are retained by their contributors.
    No copyright assignment is required to contribute to the `rustix`
    project.

    Some files include code derived from Rust's `libstd`; see the comments in
    the code for details.

Its MIT licence's permission notice, which must travel with every copy and
substantial portion under that licence, word for word from `LICENSE-MIT` in
that release:

    Permission is hereby granted, free of charge, to any
    person obtaining a copy of this software and associated
    documentation files (the "Software"), to deal in the
    Software without restriction, including without
    limitation the rights to use, copy, modify, merge,
    publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software
    is furnished to do so, subject to the following
    conditions:

    The above copyright notice and this permission notice
    shall be included in all copies or substantial portions
    of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
    ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
    TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
    PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
    SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
    IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

Its authors, as its manifest names them: Dan Gohman and Jakub Konka, with
the rustix contributors. Three of the files below carry in turn code of the
Rust standard library, licensed "Apache-2.0 OR MIT", as rustix records:
`src/backend/libc/io/syscalls.rs` (the limit of one read, from
`library/std/src/sys/unix/fd.rs`), `src/fs/seek_from.rs` (from
`library/std/src/io/mod.rs`) and `src/path/arg.rs` (its small-buffer
conversion, from `library/std/src/sys/common/small_c_string.rs`, which
`src/path.rs` here writes anew without its `unsafe`). The standard library's
copyright statement, word for word from `COPYRIGHT-library` of the Rust
toolchain this repository pins:

    Copyrights in the Rust Standard Library are retained by their
    contributors. No copyright assignment is required to contribute to the
    Rust project.

The tests named "ported" in their documentation (`src/fs/`, `src/net/`,
`tests/processes/adversarial.rs`) follow rustix's own tests in its
repository, under the same terms as its code.

What is atomos's own -- every file listed `own` below, and in every other
file what its header says is atomos's -- is the atomos authors', offered
under the same two licences:

    Copyright (c) The atomos authors

Every file was changed: each source file of this crate says in its header
which part of rustix it follows and what is atomos's own, as the Apache
License's section 4(b) asks.

## What was taken

The error number, a terminal's settings and a process's own calls -- its
ID, its signals, the groups and children it ends and waits for, its mask --
are in `crates/atomos-syscall-process` since decision 0200, which this
crate depends on and its callers name; that crate's ATTRIBUTION.md lists
the upstream files its code follows, and the two lists together are the
files `ci/adopted/rustix.sha256` hashes.

Where rustix's code reached the kernel through its own raw system calls,
this crate calls the C library instead, and every `unsafe` block of the
crate is in `raw`, each under a SAFETY comment that names its preconditions
(`SC-1` to `SC-21` in `raw/mod.rs`). The calls of atomos-init's former
system-call module -- `finit_module`, the device-mapper, `execv`, `dup2`,
`sync` and `reboot` -- came into `raw` beside rustix's, and are atomos's own.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `rustix:src/bitcast.rs` -- the macros rustix casts its own flag types with; the calls taken were rewritten over the C library without them
- `rustix:src/buffer.rs` -- the `Buffer` trait rustix's reading calls are generic over; the calls taken were rewritten without it
- `rustix:src/check_types.rs` -- the macros rustix checks its types' layouts against libc's with; the calls taken use the C library's own types
- `rustix:src/cstr.rs` -- the `cstr!` macro; a C string here is core's `CStr`
- `rustix:src/ffi.rs` -- re-exports of core's C types, kept by rustix for compatibility; core's are named directly
- `rustix:src/io_uring/` -- io_uring, refused: its operations run past the seccomp filter (atomos-confinement's table of system calls)
- `rustix:src/ioctl/` -- rustix's generic `ioctl` interface; each `ioctl` atomos makes is a typed call of its own in `raw`
- `rustix:src/kernel_sigset.rs` -- the kernel's signal set for rustix's raw system calls; this crate calls the C library, whose `sigset_t` its signal calls take
- `rustix:src/lib.rs` -- rustix's root; the crate's root is atomos's own
- `rustix:src/maybe_polyfill/` -- the standard library's items for builds without it; atomos builds with the standard library
- `rustix:src/mm/` -- memory maps, their protection and advice; nothing of atomos maps memory through this crate
- `rustix:src/msan.rs` -- MemorySanitizer's annotations of rustix's raw system calls; this crate calls the C library, which the sanitizer sees itself
- `rustix:src/not_implemented.rs` -- rustix's documentation of what it does not implement; no code
- `rustix:src/param/` -- `sysconf` and the auxiliary vector; the page size is a `sysconf` call of atomos's own, in atomos-syscall-process's `raw/memory.rs`
- `rustix:src/pipe.rs` -- pipes, `splice` and `tee`; a pipe atomos needs is the standard library's `std::io::pipe`
- `rustix:src/prctl.rs` -- rustix's `prctl` helpers; each `prctl` atomos makes is a call of its own, in `raw/thread.rs` here and `raw/process.rs` of atomos-syscall-process
- `rustix:src/runtime_5edd8d90a46b646a.rs` -- the interface for runtimes in place of a C library, such as Origin; atomos runs on the C library
- `rustix:src/shm.rs` -- POSIX shared memory; nothing of atomos opens it
- `rustix:src/types.rs` -- platform types rustix copied from libc; libc's own are named
- `rustix:src/utils.rs` -- rustix's internal helpers; the calls taken were rewritten over the C library without them
- `rustix:src/weak.rs` -- weak linkage to symbols an older C library lacks; atomos links one known C library

## Files

- `rustix:src/backend/libc/conv.rs` -> `src/raw/mod.rs` -- a call's return turned into a value or the `Errno` it failed with (`checked`, `owned`, `zeroed` and their kin); atomos-syscall-process's `src/raw/mod.rs` keeps the three its own calls need
- `rustix:src/backend/libc/event/epoll.rs` -> `src/event/epoll.rs`
- `rustix:src/backend/libc/event/poll_fd.rs` -> `src/event/mod.rs`
- `rustix:src/backend/libc/event/syscalls.rs` -> `src/raw/event.rs`
- `rustix:src/backend/libc/fs/inotify.rs` -> `src/fs/inotify.rs`
- `rustix:src/backend/libc/fs/syscalls.rs` -> `src/raw/fs.rs` -- on the C library's calls; `fanotify_init`, `fanotify_mark` and `name_to_handle_at` atomos's own; its `openat2` is atomos-syscall-process's `src/raw/file.rs`
- `rustix:src/backend/libc/fs/types.rs` -> `src/fs/flags.rs`
- `rustix:src/backend/libc/io/syscalls.rs` -> `src/raw/io.rs`
- `rustix:src/backend/libc/mount/syscalls.rs` -> `src/raw/mount.rs`
- `rustix:src/backend/libc/mount/types.rs` -> `src/mount.rs`
- `rustix:src/backend/libc/net/addr.rs` -> `src/net/address.rs`
- `rustix:src/backend/libc/net/read_sockaddr.rs` -> `src/net/address.rs`
- `rustix:src/backend/libc/net/send_recv.rs` -> `src/net/message.rs` -- `SendFlags`
- `rustix:src/backend/libc/net/send_recv.rs` -> `src/net/mod.rs` -- `RecvFlags`
- `rustix:src/backend/libc/net/sockopt.rs` -> `src/net/sockopt.rs`
- `rustix:src/backend/libc/net/syscalls.rs` -> `src/raw/net.rs`
- `rustix:src/backend/libc/net/write_sockaddr.rs` -> `src/net/address.rs`
- `rustix:src/backend/libc/process/syscalls.rs` -> `src/raw/fs.rs` -- `chdir` and `chroot`
- `rustix:src/backend/libc/process/syscalls.rs` -> `src/raw/process.rs` -- the pidfd calls, `pivot_root`, `setsid` and `setpriority`; its `kill`, `waitid`, `umask` and `prlimit` are atomos-syscall-process's `src/raw/process.rs`
- `rustix:src/backend/libc/system/syscalls.rs` -> `src/raw/system.rs` -- `sethostname`; `uname` written here, the others taken from atomos-init's system calls
- `rustix:src/backend/libc/thread/syscalls.rs` -> `src/raw/process.rs` -- `sched_setaffinity` and `sched_getaffinity`
- `rustix:src/backend/libc/thread/syscalls.rs` -> `src/raw/thread.rs`
- `rustix:src/backend/libc/time/syscalls.rs` -> `src/raw/time.rs`
- `rustix:src/backend/libc/time/types.rs` -> `src/time.rs` -- `TimerfdClockId`, `TimerfdFlags`, `TimerfdTimerFlags`
- `rustix:src/backend/linux_raw/fs/dir.rs` -> `src/fs/directory.rs` -- its getdents64 reader, on the C library's call; the parser of the kernel's entries fuzzed
- `rustix:src/backend/linux_raw/pty/syscalls.rs` -> `src/raw/pseudo_terminal.rs` -- `TIOCSPTLCK` and `TIOCGPTN` as linux_raw's `unlockpt` and `ptsname` make them; the libc backend calls the C library's
- `rustix:src/clockid.rs` -> `src/time.rs` -- `clock_adjtime`, the wall clock steered: atomos's own
- `rustix:src/event/epoll.rs` -> `src/event/epoll.rs` -- the instance always close-on-exec; the wait by `epoll_pwait2(2)`, its timeout to the nanosecond, atomos's own
- `rustix:src/event/poll.rs` -> `src/event/mod.rs`
- `rustix:src/fs/abs.rs` -> `src/fs/status.rs`
- `rustix:src/fs/at.rs` -> `src/fs/mod.rs` -- `Directory` sealed, so that no owned descriptor is dropped before the call; `CWD` a value of its own, not a borrowed descriptor
- `rustix:src/fs/at.rs` -> `src/fs/status.rs` -- `statat`
- `rustix:src/fs/constants.rs` -> `src/fs/flags.rs`
- `rustix:src/fs/copy_file_range.rs` -> `src/fs/descriptor.rs`
- `rustix:src/fs/fadvise.rs` -> `src/fs/descriptor.rs`
- `rustix:src/fs/fcntl.rs` -> `src/fs/descriptor.rs`
- `rustix:src/fs/fd.rs` -> `src/fs/descriptor.rs` -- `seek`, `fallocate`, `syncfs`
- `rustix:src/fs/fd.rs` -> `src/fs/status.rs` -- `fstat`, `fstatfs`, `fstatvfs`
- `rustix:src/fs/inotify.rs` -> `src/fs/inotify.rs`
- `rustix:src/fs/ioctl.rs` -> `src/fs/descriptor.rs`
- `rustix:src/fs/makedev.rs` -> `src/fs/mod.rs` -- `major` and `minor`
- `rustix:src/fs/memfd_create.rs` -> `src/fs/descriptor.rs`
- `rustix:src/fs/seek_from.rs` -> `src/fs/flags.rs`
- `rustix:src/fs/xattr.rs` -> `src/fs/xattr.rs` -- every answer read whole: atomos's own
- `rustix:src/io/dup.rs` -> `src/io.rs`
- `rustix:src/io/fcntl.rs` -> `src/io.rs`
- `rustix:src/io/read_write.rs` -> `src/io.rs`
- `rustix:src/mount/mount_unmount.rs` -> `src/mount.rs`
- `rustix:src/mount/types.rs` -> `src/mount.rs`
- `rustix:src/net/addr.rs` -> `src/net/address.rs` -- each address held as the bytes the kernel reads, and PPPoE's `sockaddr_pppox`: atomos's own
- `rustix:src/net/send_recv/mod.rs` -> `src/net/mod.rs`
- `rustix:src/net/send_recv/msg.rs` -> `src/net/message.rs` -- `sendmsg` and `recvmsg`; the control data held as bytes and read by safe code, and the kernel's receive time read from its control message, atomos's own
- `rustix:src/net/socket.rs` -> `src/net/mod.rs` -- every socket made close-on-exec; packet sockets (`net::packet_socket`) atomos's own
- `rustix:src/net/socket_addr_any.rs` -> `src/net/address.rs`
- `rustix:src/net/sockopt.rs` -> `src/net/sockopt.rs` -- `SO_BINDTODEVICE` and `SO_BROADCAST` atomos's own
- `rustix:src/net/types.rs` -> `src/net/mod.rs` -- `AddressFamily`, `SocketType`, `Protocol`
- `rustix:src/net/types.rs` -> `src/net/netlink/mod.rs` -- its `netlink` module's address
- `rustix:src/path/arg.rs` -> `src/path.rs` -- `Argument`, the small-buffer conversion to a C string; only the string and path types atomos passes
- `rustix:src/process/chdir.rs` -> `src/process.rs`
- `rustix:src/process/chroot.rs` -> `src/process.rs`
- `rustix:src/process/id.rs` -> `src/process.rs`
- `rustix:src/process/pidfd.rs` -> `src/process.rs` -- the wait by a pidfd atomos's own
- `rustix:src/process/pivot_root.rs` -> `src/process.rs`
- `rustix:src/pty.rs` -> `src/pseudo_terminal.rs` -- the multiplexer opened as a file, unlocked, and its terminal side's number read
- `rustix:src/stdio.rs` -> `src/io.rs`
- `rustix:src/system.rs` -> `src/system.rs` -- `sethostname`; `nodename` written here, the others taken from atomos-init's system calls
- `rustix:src/thread/id.rs` -> `src/thread.rs`
- `rustix:src/thread/libcap.rs` -> `src/thread.rs`
- `rustix:src/thread/prctl.rs` -> `src/thread.rs`
- `rustix:src/time/clock.rs` -> `src/time.rs`
- `rustix:src/time/timerfd.rs` -> `src/time.rs`
- `rustix:src/timespec.rs` -> `src/time.rs`
- `rustix:src/ugid.rs` -> `src/process.rs`
- own -> `src/bpf.rs` -- rustix has no `bpf(2)`; written from the kernel's UAPI header `linux/bpf.h` for atomos's own XDP loader (decision 0086)
- own -> `src/device_mapper.rs` -- taken from atomos-init's system calls
- own -> `src/dmabuf.rs` -- written from the kernel's UAPI header `linux/udmabuf.h`
- own -> `src/drm/atomic.rs` -- written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h`; nothing of rustix
- own -> `src/drm/formats.rs` -- written from the kernel's UAPI header `drm/drm_mode.h` and its documentation of a plane's `IN_FORMATS`; nothing of rustix
- own -> `src/drm/ids.rs` -- written from the kernel's UAPI header `drm/drm_mode.h` in place of the drm crate (decision 0157); nothing of rustix
- own -> `src/drm/mod.rs` -- written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h` in place of the drm crate (decision 0157); nothing of rustix
- own -> `src/drm/tests.rs` -- the tests of `src/drm/mod.rs`, held to the same UAPI headers; nothing of rustix
- own -> `src/evdev.rs` -- written from the kernel's UAPI header `linux/input.h`
- own -> `src/fs/fanotify.rs` -- rustix has no fanotify(7)
- own -> `src/fs/handed.rs` -- a place a unit was handed, judged by the object mounted there
- own -> `src/fs/handle.rs` -- rustix has no `name_to_handle_at(2)`
- own -> `src/landlock.rs` -- rustix has no Landlock (decision 0139)
- own -> `src/lib.rs`
- own -> `src/malformed.rs` -- the one refusal of bytes the kernel writes that are not what it writes, for every reader of this crate that takes records apart by safe code
- own -> `src/net/alg.rs` -- the kernel's crypto API, `AF_ALG`
- own -> `src/net/datagrams.rs` -- rustix has no `recvmmsg` or `sendmmsg` with control data (decision 0125)
- own -> `src/net/filter.rs` -- rustix has no socket filter (roadmap M21.7); written from socket(7) and the kernel's `filter.h`
- own -> `src/net/netdevice.rs` -- the list of every card, by `if_nameindex(3)`; a card's index and flags by its name are atomos-syscall-process's
- own -> `src/net/netlink/audit.rs` -- the kernel's audit status over `NETLINK_AUDIT`, as `AUDIT_GET` answers it (`linux/audit.h`); rustix has no audit
- own -> `src/net/netdb.rs` -- rustix has no `getaddrinfo(3)`; written from its POSIX and glibc manual pages, for atomos-https's one lookup (decision 0405)
- own -> `src/net/netlink/udev.rs` -- udev's announcements of its devices, as libudev's monitor (`sd-device-monitor`) sends them and filters a listener's socket; nothing of rustix
- own -> `src/net/netlink/uevent.rs` -- the kernel's announcements of its devices, `NETLINK_KOBJECT_UEVENT`, as `lib/kobject_uevent.c` writes them
- own -> `src/net/packet/mod.rs` -- rustix has no packet socket options (roadmap M5.256); written from packet(7) and the kernel's `if_packet.h`
- own -> `src/net/packet/tests.rs` -- the tests of `src/net/packet/mod.rs`, held to packet(7); nothing of rustix
- own -> `src/ppp.rs` -- rustix has no PPP (roadmap M21.7); written from the kernel's `if_ppp.h`
- own -> `src/ptp.rs` -- a PTP clock's offset requests, which rustix has not
- own -> `src/raw/bpf.rs` -- as `src/bpf.rs`
- own -> `src/raw/dmabuf.rs` -- as `src/dmabuf.rs`
- own -> `src/raw/drm.rs` -- as `src/drm/mod.rs`
- own -> `src/raw/evdev.rs` -- as `src/evdev.rs`
- own -> `src/raw/landlock.rs` -- as `src/landlock.rs`
- own -> `src/raw/ppp.rs` -- as `src/ppp.rs`
- own -> `src/raw/ptp.rs` -- as `src/ptp.rs`
- own -> `src/raw/seccomp.rs` -- rustix has no seccomp (decision 0139)
- own -> `src/raw/signal.rs` -- as `src/signal.rs`
- own -> `src/raw/spawn.rs` -- rustix starts no program (decision 0139)
- own -> `src/raw/start.rs` -- what the process was handed at its start, recorded by an executable's `.preinit_array` before `main` (SC-21); rustix has no such record
- own -> `src/raw/sync_file.rs` -- written from the kernel's UAPI header `linux/sync_file.h`
- own -> `src/raw/uinput.rs` -- as `src/uinput.rs`
- own -> `src/raw/usb.rs` -- as `src/usb.rs`
- own -> `src/seccomp/mod.rs` -- rustix has no seccomp (decision 0139)
- own -> `src/seccomp/table.rs` -- the calls' names and numbers are Linux 6.12's `arch/x86/entry/syscalls/syscall_64.tbl`, as `linux-raw-sys` carries them
- own -> `src/signal.rs` -- rustix has no `signalfd(2)`; the calls atomos-event-loop's source of signals makes, which calloop made through nix (decision 0149)
- own -> `src/spawn.rs` -- rustix starts no program (decision 0139)
- own -> `src/sync_file.rs` -- written from the kernel's UAPI header `linux/sync_file.h`
- own -> `src/uinput.rs` -- written from the kernel's UAPI headers `linux/uinput.h` and `linux/input.h`
- own -> `src/usb.rs` -- written from the kernel's UAPI header `linux/usbdevice_fs.h` and `drivers/usb/core/devio.c`
