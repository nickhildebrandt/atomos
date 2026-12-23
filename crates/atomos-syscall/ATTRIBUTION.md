# Attribution

This crate, the kernel's interface as atomos calls it, is adopted code: the
part of **rustix** 1.1.6 (repository <https://github.com/bytecodealliance/rustix>,
crates.io's `rustix-1.1.6.crate`, SHA-256
`e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`) that
atomos calls, taken in, restructured and trimmed, on its libc backend alone,
as the owner's decision A-2 of 2026-12-18 and decision 0125 record. rustix
is named here as the origin only; the code is atomos's own, held to atomos's
whole standard, and compatible with nothing upstream. Upstream is watched:
the CI driver (`cargo xtask adopted`) fails the `deps` stage where an
advisory names the version followed (`ci/adopted.tsv`), and `ci/adopted.py
watch` makes a newer rustix release a dated work item, to be read for what
changed in the files named below. The code
follows rustix 1.1.7, read on 2026-12-22 (see [Releases
read](#releases-read)).

## Releases read

**1.1.7** changes 15 of the files named below; none changes what this crate
took, so nothing was taken over:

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
- `Errno::try_from_raw_os_error` (`src/backend/libc/io/errno.rs`): a new
  constructor; atomos makes an `Errno` only from what the C library set.
- `target_os = "linux"` made `linux_kernel` for pidfd and `waitid`
  (`src/process/wait.rs`, `src/process/pidfd.rs`,
  `src/backend/libc/process/syscalls.rs`), and Redox, Apple, AIX, Fuchsia,
  musl and s390x conditions (`conv.rs`, `fs/types.rs`, `io/syscalls.rs`,
  `src/fs/at.rs`, `src/io/read_write.rs`, `src/termios/types.rs`,
  `src/time/clock.rs`): this crate is built for Linux with glibc alone.

## Licence

rustix is licensed "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", at
the recipient's option. atomos takes it under the **Apache License,
Version 2.0**, atomos's own licence (the text is in
`LICENSES/Apache-2.0.txt`). Its copyright statement, word for word from
`COPYRIGHT` in that release:

    Copyrights in the `rustix` project are retained by their contributors.
    No copyright assignment is required to contribute to the `rustix`
    project.

    Some files include code derived from Rust's `libstd`; see the comments in
    the code for details.

Its authors, as its manifest names them: Dan Gohman and Jakub Konka, with
the rustix contributors. Two of the files below are derived in turn from the
Rust standard library (MIT OR Apache-2.0), as rustix records:
`src/backend/libc/io/syscalls.rs` (the limit of one read, from
`library/std/src/sys/unix/fd.rs`) and `src/fs/seek_from.rs` (from
`library/std/src/io/mod.rs`).

Every file was changed: each source file of this crate says in its header
which part of rustix it follows and what is atomos's own, as the Apache
License's section 4(b) asks.

## What was taken, file by file

The modules `errno`, `termios` and a process's own calls of `process` --
its ID, its signals, the groups and children it ends and waits for, its
mask -- are in `crates/atomos-syscall-process` since decision 0200, which
which this crate depends on and its callers name; the lines below name the upstream
files of both, and this crate's row of `ci/adopted.tsv` watches them all.

One line per module of this crate and the upstream files it follows. Where
rustix's code reached the kernel through its own raw system calls, this
crate calls the C library instead, and every `unsafe` block of the crate is
in `raw`, each under a SAFETY comment that names its preconditions
(`SC-1` to `SC-18` in `raw/mod.rs`).

- `errno` -- `src/io/errno.rs`, `src/backend/libc/io/errno.rs` (a newtype
  over the number; only the constants atomos names).
- `path` -- `src/path/arg.rs` (`Argument`, the small-buffer conversion to a C
  string; only the string and path types atomos passes).
- `event` -- `src/event/poll.rs`, `src/backend/libc/event/poll_fd.rs`.
- `event::epoll` -- `src/event/epoll.rs`, `src/backend/libc/event/epoll.rs`
  (the instance always close-on-exec; the wait by `epoll_pwait2(2)`, its
  timeout to the nanosecond: atomos's own).
- `fs` -- `src/fs/at.rs`, `src/fs/openat2.rs`, `src/fs/makedev.rs`
  (`Directory` sealed, so that no owned descriptor is dropped before the
  call; `CWD` a value of its own, not a borrowed descriptor).
- `fs::flags` -- `src/fs/constants.rs`, `src/fs/seek_from.rs`,
  `src/backend/libc/fs/types.rs`.
- `fs::status` -- `src/fs/abs.rs`, `src/fs/fd.rs`.
- `fs::descriptor` -- `src/fs/fcntl.rs`, `src/fs/fadvise.rs`,
  `src/fs/copy_file_range.rs`, `src/fs/ioctl.rs`, `src/fs/memfd_create.rs`.
- `fs::directory` -- `src/backend/linux_raw/fs/dir.rs` (its getdents64
  reader, on the C library's call; the parser of the kernel's entries fuzzed).
- `fs::inotify` -- `src/fs/inotify.rs`, `src/backend/libc/fs/inotify.rs`.
- `fs::xattr` -- `src/fs/xattr.rs` (every answer read whole: atomos's own).
- `io` -- `src/io/dup.rs`, `src/io/fcntl.rs`, `src/io/read_write.rs`,
  `src/stdio.rs`.
- `mount` -- `src/mount/mount_unmount.rs`, `src/mount/types.rs`,
  `src/backend/libc/mount/types.rs`.
- `net` -- `src/net/socket.rs`, `src/net/send_recv/mod.rs`,
  `src/net/types.rs` (every socket made close-on-exec; `recvmsg` with the
  kernel's receive time read from its control message: atomos's own).
- `net::address` -- `src/net/addr.rs`, `src/net/socket_addr_any.rs`,
  `src/backend/libc/net/addr.rs`, `src/backend/libc/net/read_sockaddr.rs`,
  `src/backend/libc/net/write_sockaddr.rs` (each address held as the bytes
  the kernel reads: atomos's own).
- `net::netdevice` -- `src/net/netdevice.rs`,
  `src/backend/libc/net/netdevice.rs`.
- `net::sockopt` -- `src/net/sockopt.rs`, `src/backend/libc/net/sockopt.rs`.
- `process` -- `src/process/id.rs`, `src/process/kill.rs`,
  `src/process/pidfd.rs`, `src/process/wait.rs`, `src/process/umask.rs`,
  `src/process/pivot_root.rs`, `src/process/rlimit.rs`,
  `src/process/chdir.rs`, `src/process/chroot.rs`, `src/pid.rs`,
  `src/ugid.rs`, `src/signal.rs`.
- `random` -- `src/rand/getrandom.rs` (no flag; `fill`, every byte, atomos's
  own).
- `termios` -- `src/termios/tc.rs`, `src/termios/types.rs`.
- `thread` -- `src/thread/setns.rs`, `src/thread/libcap.rs`,
  `src/thread/prctl.rs`, `src/thread/id.rs` (`unshare` safe, as no flag
  unshares the descriptor table: atomos's own).
- `time` -- `src/time/clock.rs`, `src/time/timerfd.rs`, `src/timespec.rs`,
  `src/clockid.rs` (`clock_adjtime`, the wall clock steered: atomos's own).
- `system` -- `src/system.rs` (`sethostname`; the rest atomos's own).
- `device_mapper` -- atomos's own, from atomos-init's system calls.
- `landlock`, `seccomp` with its table of the calls' numbers, and `spawn`
  -- atomos's own, with no upstream file: rustix has no Landlock, no
  seccomp and starts no program (decision 0139); their calls are in
  `raw`'s modules of the same names. `process`'s wait by a pidfd, its
  dump flag and its limits of memory, a file's size and a dump, and
  `thread`'s ID are atomos's own beside the files `process` and `thread`
  follow.
- `console` -- atomos's own, written from the kernel's UAPI header
  `linux/vt.h` and console_ioctl(2); nothing of rustix.
- `net::filter` and `ppp` -- atomos's own, with no upstream file: rustix
  has no socket filter and no PPP (roadmap M21.7); written from socket(7),
  the kernel's `filter.h` and `if_ppp.h`, their calls in `raw::net` and
  `raw::ppp`. So are `net::packet_socket`, `SO_BINDTODEVICE`,
  `SO_BROADCAST` and PPPoE's `sockaddr_pppox` beside the files `net`,
  `net::sockopt` and `net::address` follow.
- `drm` -- atomos's own, written from the kernel's UAPI headers
  (`drm/drm.h`, `drm/drm_mode.h`) in place of the drm crate (decision
  0157); nothing of rustix.
- `signal` -- atomos's own: rustix has no `signalfd(2)`; the calls
  atomos-event-loop's source of signals makes, which calloop made through
  nix.
- `ptp` -- atomos's own: a PTP clock's offset requests, which rustix has
  not.
- `raw` -- `src/backend/libc/conv.rs`, `src/backend/libc/fs/syscalls.rs`,
  `src/backend/libc/io/syscalls.rs`, `src/backend/libc/event/syscalls.rs`,
  `src/backend/libc/mount/syscalls.rs`, `src/backend/libc/net/syscalls.rs`,
  `src/backend/libc/net/send_recv.rs`,
  `src/backend/libc/process/syscalls.rs`, `src/backend/libc/process/wait.rs`,
  `src/backend/libc/rand/syscalls.rs`,
  `src/backend/libc/termios/syscalls.rs`,
  `src/backend/libc/thread/syscalls.rs`, `src/backend/libc/time/syscalls.rs`,
  `src/backend/libc/time/types.rs`, `src/backend/libc/system/syscalls.rs`
  (and atomos-init's former system-call module, for `finit_module`, the
  device-mapper, `execv`, `dup2`, `sync` and `reboot`; `raw::drm` and
  `raw::console` are atomos's own, as `drm` and `console` are).
