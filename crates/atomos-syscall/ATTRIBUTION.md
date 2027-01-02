# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rustix | crates.io | 1.1.6 | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

This crate, the kernel's interface as atomos calls it, is adopted code: the
part of **rustix** (repository <https://github.com/bytecodealliance/rustix>)
that atomos calls, taken in from rustix 1.1.6 (crates.io's
`rustix-1.1.6.crate`, SHA-256
`e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`),
restructured and trimmed, on its libc backend alone, as the owner's decision
A-2 and decision 0125 record. It follows rustix 1.1.7 (`rustix-1.1.7.crate`,
SHA-256 `78fc28619c8989d5a51b5e9d2aa50debdfbb0ede0659b117f31a1bf800072f51`,
the manifest's `checksum`). rustix is named here as the origin only; the
code is atomos's own, held to atomos's whole standard, and compatible with
nothing upstream.

The error number, a terminal's settings and a process's own calls -- its
ID, its signals, the groups and children it ends and waits for, its mask,
the namespaces its thread leaves, a card's index and flags, the kernel's
randomness and the calls a file's replacement makes -- are in
`crates/atomos-syscall-process` (decision 0200), which this crate depends
on and its callers name; that crate's `ATTRIBUTION.md` lists the upstream
files its code follows. The two crates share rustix: the files
`ci/adopted/rustix.sha256` keeps are those the two lists name, each listed
by the one crate whose code follows it (the other names it `(listed by
...)` where its code is cut from the same file), and each unit of
`ci/adopted/rustix.units` is followed or said not taken by one of them --
the units neither follows are this record's `## Not taken`. Upstream is
watched: the CI's driver (`cargo xtask __adopted`) fails the `deps` stage
where an advisory names the version followed, and a newer rustix release
that changes a file named below is a work item. The crate's origin is
declared in its manifest's `[package.metadata.atomos.origin]`, and stage
1's conformance rule C-ORIGIN-1 holds the manifest, this record and the
hashes equal.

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
`library/std/src/sys/unix/fd.rs`, which `src/raw/io.rs` does not keep),
`src/fs/seek_from.rs` (from `library/std/src/io/mod.rs`) and
`src/path/arg.rs` (its small-buffer conversion to a C string, from
`library/std/src/sys/common/small_c_string.rs`, which `src/path.rs`
follows, written anew without its `unsafe`). The standard library's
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

Every file was changed: each source file of this crate says in the first
paragraph of its documentation which files of rustix it follows and what
is atomos's own, as the Apache License's section 4(b) asks.

## What atomos changed

The crate is rustix's interface cut down to the calls atomos makes,
restructured to CONTRIBUTING's rules, and made over the C library alone, on
Linux with glibc (decision 0125): no inline assembly, no raw system call of
its own beside `syscall(2)` where glibc wraps none, no weak symbol and no
fallback for another C library, an older kernel or another platform. Every
`unsafe` block of the crate is in `raw`, one call each, under a SAFETY
comment that names its preconditions (`SC-1` to `SC-22` in `raw/mod.rs`),
and no function is `unsafe` to call: a call that would be unsound with some
argument does not take it. Every buffer the kernel writes is zeroed before
the call (`raw::zeroed`), where rustix hands the kernel uninitialised
memory; every descriptor the crate makes is close-on-exec, the epoll
instance, every socket, every descriptor received and every `dup`
included; an address is held as the bytes the kernel reads, written and
read by safe code; the kernel's directory entries and control messages are
read from their bytes by safe code that reads no record past the count the
kernel returned, the directory's reader fuzzed; an extended attribute and
its list are read whole, so that no caller sizes a buffer; and a peer whose
process the reader's PID namespace cannot name is no process
(`UCred::pid`, an `Option<Pid>`), where rustix holds the kernel's nought
in a `NonZeroI32`. Each file's line below says what it changed and why.

The calls of atomos-init's former system-call module -- `finit_module`,
the device-mapper, `execv`, `dup2`, `sync` and `reboot` -- came into
`raw` beside rustix's, and are atomos's own; so are the calls rustix has
not (`bpf(2)`, fanotify(7), Landlock, seccomp, the DRM, evdev, uinput,
usbfs, udmabuf, sync files, PPP, PTP clocks, `signalfd(2)`,
`pidfd_spawn(3)`, `recvmmsg(2)`, socket filters, `getaddrinfo(3)`, the
kernel's crypto API, netlink's one bounded question and device
announcements), each a file of its own below.

rustix 1.1.6 is the release taken; it carries rustix's fix of its
extended-attribute calls (advisory GHSA-jh2m-fhpj-3vr7, merged as
`8e6aaa67`): an empty buffer is no longer the C library's question for the
answer's length, which rustix's new `*_query` functions ask instead. A
caller that sized its buffer that way read every attribute back empty;
atomos-engine's sandbox did, and this crate's `fs::xattr` asks the length
and reads the answer whole itself.

The code follows rustix 1.1.7, read for both crates: it changes 15 of the
kept files -- 12 listed below, 3 in atomos-syscall-process's list -- and
none in what either crate took, so nothing of it was taken over:

- `MaybeUninit::uninit` made `zeroed` for `stat`, `statfs`, `statvfs` and
  `statx` (`src/backend/libc/fs/syscalls.rs`): this crate's `raw::fs`
  zeroes every buffer the kernel writes already (`raw::zeroed`, SC-4).
- `f_favail` read from `f_ffree` in the `statvfs` conversion (1.1.6 read
  it from `f_ffree`, 1.1.7 from `f_favail`): this crate's `StatVfs`
  (`fs::status`) holds the room counts, `f_flag`, `f_files` and `f_ffree`,
  each read from its own field, and no `f_favail`.
- A Unix socket's path that fills all of `sun_path`
  (`src/backend/libc/net/read_sockaddr.rs`): this crate decodes no Unix
  address the kernel writes; `SocketAddrUnix` is only made, never read
  back, and a path that fills `sun_path` is refused when it is made.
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

## Changes taken

None.

## Upstream tests

rustix's test files are not in its crates.io release; they are read in
rustix's repository at the commit the 1.1.7 release was packaged from,
`643f13e6173ddcc439a5cd732c09088be1d1915a` (tag `v1.1.7`): 130 files under
`tests/`, 371 `#[test]` functions (8 of them `#[ignore]`d upstream on
every target, and `tests/process/proc.rs`, 1 test, built by no test crate
of rustix's). A line names a whole file where all its tests share one
fate, else one test; each test's line is in the record of the crate whose
code it exercises -- the error number, `Pid`, the signals, `kill`,
`waitid`, the process group's calls, `umask`, the terminal's settings,
`getrandom`, a card's index, `openat2`, `unshare`, the subreaper, the
parent's death signal and a process's limits and the page size in
atomos-syscall-process's, every other here. "Replaced" names the atomos
test that holds the same property in its own words: no test of rustix's
was copied. Of the 371, this record holds 337 in 301 lines -- 144 tests
replaced, 193 not ported, 17 of the lines test crates' roots and helpers
that hold no test -- and atomos-syscall-process's the other 34 (with
`tests/process/id.rs`, `tests/process/prctl.rs`, `tests/termios/isatty.rs`
and `tests/param/auxv.rs` divided between the two by test). The `#[test]`s of the rustix files this crate follows
are 18, each with its line (6 replaced, 12 not ported); rustix's
`benches/` are benchmarks, no test, and are not ported.

The followed files carry 17 documentation examples, and none is ported as
a doc test: the two of `src/backend/libc/fs/types.rs` convert a raw mode
into a `Mode` and back by `From`, which the crate does not keep
(`Mode::from_raw_mode` and `Mode::as_raw_mode` serve, held by
`src/fs/flags.rs`'s tests); the module example of `src/fs/inotify.rs` reads
events through `inotify::Reader`, which the crate does not keep (its
callers read the descriptor's events by `read_events`, as
`src/fs/inotify.rs`'s
`a_name_made_in_a_watched_directory_is_told_with_its_name` does); the one of
`src/fs/statx.rs` asks `STATX_ATTR_MOUNT_ROOT`, as `src/fs/status.rs`'s
`the_root_of_a_mount_says_so_and_names_its_mount` does; the one of
`src/path/arg.rs` writes a caller generic over `Arg` calling
`into_c_str`, which `Argument` does not have; the nine of
`src/net/send_recv/msg.rs` size an ancillary buffer through `cmsg_space!`
and `SendAncillaryBuffer` or `RecvAncillaryBuffer`, none of which the crate
keeps (its control data is sized and written inside `net::message`); the
module example of `src/event/epoll.rs` is an edge-triggered echo server
over `EventData` and `CreateFlags`, which the crate does not keep, its use
of `add` and `wait` held by `src/event/epoll.rs`'s
`a_descriptor_with_something_to_read_is_told_with_its_number`; and the two
of `src/timespec.rs` show `Timespec::checked_add` and `checked_sub`, which
the crate does not keep.

- `rustix:tests/backends.rs` -- not ported: builds rustix's test crates under each backend choice and checks whether they link linux-raw-sys or libc; this crate has one backend, the C library (decision 0125), and upstream marks the test `#[ignore]`
- `rustix:tests/event/main.rs` -- not ported: the test crate's root and its helper `init`, holding no test
- `rustix:tests/event/epoll.rs` `test_epoll` -> `src/event/epoll.rs` `a_descriptor_with_something_to_read_is_told_with_its_number` -- replaced: a descriptor with bytes to read is told by `epoll::wait` with the caller's number; rustix's test serves a TCP client from an epoll loop
- `rustix:tests/event/epoll.rs` `test_epoll_event_data` -- not ported: tests `epoll::EventData` holding a number or a pointer; this crate's `epoll::Event` carries the caller's `u64` alone, never a pointer
- `rustix:tests/event/epoll_timeout.rs` `epoll_timeout_nsecs` -> `src/event/epoll.rs` `a_timeout_is_kept_below_a_millisecond` -- replaced: a wait's timeout given to the nanosecond is kept, by `epoll_pwait2(2)`, to within a millisecond
- `rustix:tests/event/epoll_timeout.rs` `epoll_timeout_secs` -> `src/event/epoll.rs` `a_timeout_is_kept_below_a_millisecond` -- replaced: a timeout of whole seconds is kept by the same wait
- `rustix:tests/event/eventfd.rs` `test_eventfd` -> `src/event/mod.rs` `an_eventfd_counts_what_is_written_and_is_ready_until_it_is_read` -- replaced: what is written to an eventfd is read back as its count
- `rustix:tests/event/poll.rs` `test_poll` -> `src/event/mod.rs` `a_descriptor_with_something_to_read_is_ready_and_one_without_times_out` -- replaced: `poll` tells a descriptor with bytes to read, and times out on one without
- `rustix:tests/event/poll.rs` `test_poll_fd_set_fd` -- not ported: tests putting another descriptor into a `PollFd` (`PollFd::set_fd`), which the crate does not keep: its `PollFd` borrows one descriptor for its whole life (`PollFd::new`)
- `rustix:tests/event/port.rs` -- not ported: tests illumos's and Solaris's event ports (`#[cfg(solarish)]`), platforms atomos is not built for (decision 0125: Linux with glibc)
- `rustix:tests/event/select.rs` -- not ported: tests `select(2)` and its `fd_set` helpers, which the crate does not keep (rustix's `src/event/select.rs` is not followed): a wait on descriptors is `event::poll` or `event::epoll`, which no descriptor's number bounds
- `rustix:tests/fs/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/fs/chmodat.rs` -- not ported: tests `chmod` and `chmodat`, which the crate does not keep: a file's mode is given where it is made (`fs::openat`, `fs::mkdirat`) or set through the standard library (`std::fs::set_permissions`)
- `rustix:tests/fs/dir.rs` `test_dir_read_from` -> `src/fs/directory.rs` `a_directory_s_entries_are_its_names_with_the_dots` -- replaced: `Dir::read_from` reads every name of a directory, `.` and `..` among them; rustix's test also rewinds, which this crate's `Dir` does not keep
- `rustix:tests/fs/dir.rs` `test_dir_seek` -> `src/fs/directory.rs` `a_reading_made_at_a_position_goes_on_with_the_entry_after_it` -- replaced: where rustix seeks its reading to an entry's offset (`Dir::seek`, `DirEntry::offset`), this crate makes a reading anew at the position an entry gave (`Dir::from_position`, `DirEntry::position_after`), through any descriptor of the same directory
- `rustix:tests/fs/dir.rs` `test_dir_new` -- not ported: tests `Dir::new`, which takes the descriptor, and `Dir::rewind`, which the crate does not keep: `Dir::read_from` reads through a borrowed descriptor, once
- `rustix:tests/fs/dir.rs` `dir_iterator_handles_dir_removal` -> `src/fs/directory.rs` `a_directory_removed_before_its_reading_answers_that_it_is_gone_once_then_ends` -- replaced: where rustix's reader ends at once on a removed directory, this crate's hands the kernel's `ENOENT` on once and then ends
- `rustix:tests/fs/dir.rs` `dir_iterator_handles_dir_removal_after_open` -> `src/fs/directory.rs` `a_directory_removed_after_its_reading_is_made_answers_that_it_is_gone_once_then_ends` -- replaced: a directory removed after its reader was made, as above
- `rustix:tests/fs/fallocate.rs` `allocate_full_length_even_if_large` -- not ported: holds rustix's `fallocate` to reserving the whole length, which matters where rustix builds it of other calls (Apple's `F_PREALLOCATE`); this crate's is Linux's `fallocate(2)` itself, and no test of it asks for 16 MiB
- `rustix:tests/fs/fallocate.rs` `increase_file_size` -> `src/fs/descriptor.rs` `space_is_allocated_with_or_without_the_size_changing` -- replaced: an allocation past the end grows the file, and one with `KEEP_SIZE` does not
- `rustix:tests/fs/fallocate.rs` `dont_decrease_file_size` -- not ported: an allocation inside a file leaves its size; the crate keeps `fallocate`, and no test of it allocates inside a file's length
- `rustix:tests/fs/fcntl_lock.rs` -- not ported: tests `fcntl_lock` (`F_SETLK`), which the crate does not keep: a lock on a file is atomos-syscall-process's `locked`, by `flock(2)` (CONTRIBUTING section 5d rule 42)
- `rustix:tests/fs/fcntl.rs` `test_fcntl_dupfd_cloexec` -> `src/io.rs` `a_copy_is_another_number_for_the_same_file_and_closed_on_exec` -- replaced: this crate's `io::dup` is `fcntl(F_DUPFD_CLOEXEC)`, the copy closed on exec
- `rustix:tests/fs/fcntl.rs` `test_fcntl_apple` -- not ported: Apple's `fcntl` requests, a platform atomos is not built for
- `rustix:tests/fs/file.rs` `test_file` -- not ported: walks many calls on one file; of them the crate keeps `openat`, `accessat`, `fstat`, `fstatfs`, `fstatvfs`, `fadvise`, `fcntl_getfl`, `fcntl_getfd`, `fcntl_setfd` and `ioctl_fionread`, each held by its own test in `src/fs/mod.rs`, `src/fs/status.rs`, `src/fs/descriptor.rs` and `src/io.rs`, and not `chown`, `fchown`, `fsync` or `fdatasync`, which are the standard library's (`std::os::unix::fs::fchown`, `File::sync_all`, `File::sync_data`)
- `rustix:tests/fs/file.rs` `test_setfl_append` -> `src/fs/descriptor.rs` `a_file_s_status_flags_are_read_and_set` -- replaced: a status flag set by `fcntl_setfl` is read back by `fcntl_getfl`
- `rustix:tests/fs/file.rs` `test_mode` -> `src/fs/flags.rs` `a_mode_keeps_the_permissions_and_a_file_type_the_kind` -- replaced: `Mode::from_raw_mode` keeps the permission bits and leaves the file type out
- `rustix:tests/fs/flock.rs` -- not ported: tests `flock`, which this crate does not keep: a lock on a file is atomos-syscall-process's `locked`, whose tests hold it
- `rustix:tests/fs/futimens.rs` -- not ported: tests `futimens`, which the crate does not keep: a file's times are set by `fs::utimensat` (`src/fs/mod.rs`, test `a_file_s_times_are_set_to_the_nanosecond`)
- `rustix:tests/fs/inotify.rs` `test_inotify_iter` -> `src/fs/inotify.rs` `a_name_made_in_a_watched_directory_is_told_with_its_name` -- replaced: a name made in a watched directory is told with its name; the events are read as typed values by `read_events`, rustix's `inotify::Reader` not kept
- `rustix:tests/fs/invalid_offset.rs` `invalid_offset_seek` -> `src/fs/descriptor.rs` `a_seek_finds_the_data_and_the_holes_of_a_sparse_file` -- replaced: an offset past `i64::MAX` is refused with `EINVAL`
- `rustix:tests/fs/invalid_offset.rs` `invalid_offset_fallocate` -- not ported: this crate's `fallocate` refuses an offset or a length past `i64::MAX` with `EINVAL` before any call, and no test of it asks one
- `rustix:tests/fs/invalid_offset.rs` `invalid_offset_fadvise` -> `src/fs/descriptor.rs` `the_kernel_is_told_a_range_s_pages_are_not_needed` -- replaced: an offset or a length past `i64::MAX` is refused with `EINVAL`
- `rustix:tests/fs/invalid_offset.rs` `invalid_offset_pread` -- not ported: tests `pread`, which the crate does not keep: a read at an offset is the standard library's `FileExt::read_at`
- `rustix:tests/fs/invalid_offset.rs` `invalid_offset_pwrite` -- not ported: tests `pwrite`, which the crate does not keep: a write at an offset is the standard library's `FileExt::write_at`
- `rustix:tests/fs/invalid_offset.rs` `invalid_offset_copy_file_range` -> `src/fs/descriptor.rs` `a_copy_moves_the_bytes_and_both_offsets` -- replaced: an offset past `i64::MAX` is refused with `EINVAL`
- `rustix:tests/fs/ioctl.rs` `test_ioctl_ficlone` -> `src/fs/descriptor.rs` `a_clone_the_file_system_cannot_make_is_refused` -- replaced: a clone the file system cannot make is the kernel's refusal
- `rustix:tests/fs/linkat.rs` `test_link` -- not ported: tests `link`, `readlink` and `stat` without a directory; of these the crate keeps `stat`, and a link is made by `fs::linkat`
- `rustix:tests/fs/linkat.rs` `test_linkat` -> `src/fs/mod.rs` `a_file_is_made_opened_linked_and_removed_by_its_names` -- replaced: a second name made by `linkat` names the same file
- `rustix:tests/fs/long_paths.rs` `test_long_paths` -> `src/path.rs` `a_string_at_and_past_the_stack_s_length_is_handed_whole` -- replaced: a path longer than the conversion's buffer on the stack reaches the call whole
- `rustix:tests/fs/makedev.rs` `makedev_roundtrip` -> `src/fs/mod.rs` `a_device_number_splits_as_the_c_library_splits_it` -- replaced: `major` and `minor` split what the C library's `makedev` joins; `makedev` itself is not kept
- `rustix:tests/fs/mkdirat.rs` `test_mkdir` -- not ported: tests `mkdir`, `access`, `unlink` and `rmdir` without a directory, which the crate does not keep: each is its `*at` call with `fs::CWD`
- `rustix:tests/fs/mkdirat.rs` `test_mkdirat` -> `src/fs/mod.rs` `a_file_is_made_opened_linked_and_removed_by_its_names` -- replaced: a directory made by `mkdirat` in an open directory and removed by `unlinkat`
- `rustix:tests/fs/mkdirat.rs` `test_mkdirat_with_o_path` -- not ported: a directory made through an `O_PATH` descriptor; the crate keeps both (`OFlags::PATH`, `fs::mkdirat`), and no test of it makes one so
- `rustix:tests/fs/mknodat.rs` `test_mknodat` -> `src/fs/mod.rs` `a_named_pipe_and_a_symbolic_link_are_made_as_asked` -- replaced: a named pipe made by `mknodat` has the type and mode asked
- `rustix:tests/fs/negative_timestamp.rs` -- not ported: sets a time before 1970 by `futimens` and reads it by `lstat`, neither of which the crate keeps; its `utimensat` takes the same `Timespec`, and its test sets times after 1970 alone
- `rustix:tests/fs/openat.rs` -- not ported: tests an unnamed file by `O_TMPFILE`; the crate keeps the flag, held to the kernel's bit (`src/fs/flags.rs`, test `every_flag_is_the_kernel_s_bit_for_it`), and an unnamed file is made by atomos-syscall-process's replacement, whose tests make one
- `rustix:tests/fs/readdir.rs` `dir_entries` -> `src/fs/directory.rs` `a_directory_s_entries_are_its_names_with_the_dots` -- replaced: every name of a directory is read
- `rustix:tests/fs/readdir.rs` `raw_dir_entries_heap` -- not ported: tests `RawDir` over a caller's buffer on the heap, which the crate does not keep: `Dir` reads into its own buffer and takes the records apart from the bytes by safe code (`src/fs/directory.rs`, test `records_are_read_up_to_the_first_that_is_not_one`)
- `rustix:tests/fs/readdir.rs` `raw_dir_entries_stack` -- not ported: tests `RawDir` over a caller's buffer on the stack, which the crate does not keep, as for `raw_dir_entries_heap`
- `rustix:tests/fs/readdir.rs` `raw_dir_entries_unaligned` -- not ported: tests `RawDir` over an unaligned buffer; this crate's `Dir` reads each record field by field from bytes, so no alignment is asked
- `rustix:tests/fs/readdir.rs` `dir_from_openat` -> `src/fs/directory.rs` `a_directory_s_entries_are_its_names_with_the_dots` -- replaced: a directory opened by the crate's own call is read
- `rustix:tests/fs/readlinkat.rs` `test_readlink` -- not ported: tests `readlink` and `symlink` without a directory, which the crate does not keep: each is its `*at` call with `fs::CWD`
- `rustix:tests/fs/readlinkat.rs` `test_readlinkat` -> `src/fs/mod.rs` `a_link_s_target_is_read_in_the_directory_it_is_named_in` -- replaced: a link's target is read by `readlinkat` in the directory it is named in
- `rustix:tests/fs/readlinkat.rs` `test_readlinkat_raw` -- not ported: tests `readlinkat_raw` into a caller's buffer, which the crate does not keep: `readlinkat` reads a target whole (`src/fs/mod.rs`, test `a_target_of_the_longest_path_is_read_whole`)
- `rustix:tests/fs/renameat.rs` -- not ported: tests `rename`, `renameat` and `renameat_with`, which this crate does not keep: a name is moved by atomos-syscall-process's replacement (`moved`, `exchanged`, by `renameat2(2)`), the one way (CONTRIBUTING section 5d rule 52)
- `rustix:tests/fs/seals.rs` `test_seals` -> `src/fs/mod.rs` `a_memory_file_is_sealed_and_says_its_seals` -- replaced: a memory file's seals are added and read back, and one sealed against sealing refuses more
- `rustix:tests/fs/seek.rs` `test_seek_holes` -> `src/fs/descriptor.rs` `a_seek_finds_the_data_and_the_holes_of_a_sparse_file` -- replaced: `SEEK_DATA` and `SEEK_HOLE` find a sparse file's data and holes
- `rustix:tests/fs/seek.rs` `test_seek_offsets` -> `src/fs/descriptor.rs` `a_seek_to_the_end_is_the_file_s_length_and_never_before_its_start` -- replaced: a seek from the end answers the offset, and one before the start is refused
- `rustix:tests/fs/special.rs` `test_special_fds` -- not ported: tests `fs::ABS` and `process::getcwd`, which the crate does not keep; `fs::CWD` is kept and held by `src/fs/mod.rs`'s test `the_working_directory_is_at_fdcwd_and_a_descriptor_is_its_number`
- `rustix:tests/fs/statfs.rs` `test_statfs_abi` -- not ported: holds rustix's `StatFs`, the C library's structure itself, to its layout; this crate's `StatFs` is a type of its own, filled field by field from the C library's `struct statfs`
- `rustix:tests/fs/statfs.rs` `test_statfs` -> `src/fs/status.rs` `a_file_system_says_its_magic_and_its_room` -- replaced: `statfs` answers a file system's magic and room
- `rustix:tests/fs/statfs.rs` `test_fstatfs` -> `src/fs/status.rs` `a_file_system_says_its_magic_and_its_room` -- replaced: `fstatfs` answers the same through a descriptor
- `rustix:tests/fs/statfs.rs` `test_statfs_procfs` -> `src/fs/status.rs` `a_file_system_says_its_magic_and_its_room` -- replaced: `/proc` says `PROC_SUPER_MAGIC`
- `rustix:tests/fs/statfs.rs` `test_statvfs` -> `src/fs/status.rs` `a_file_system_says_its_magic_and_its_room` -- replaced: `statvfs` answers the room
- `rustix:tests/fs/statfs.rs` `test_statvfs_mount_flags_abi` -- not ported: tests `StatVfsMountFlags`, which the crate does not keep: its `StatVfs` holds the four counts of room alone
- `rustix:tests/fs/statfs.rs` `test_statvfs_mount_flags_match_mountinfo` -- not ported: tests `StatVfsMountFlags` against `/proc/self/mountinfo`; the crate keeps no mount flags of `statvfs`, as above
- `rustix:tests/fs/statfs.rs` `test_fstatvfs` -> `src/fs/status.rs` `a_file_system_says_its_magic_and_its_room` -- replaced: `fstatvfs` answers the room through a descriptor
- `rustix:tests/fs/stat.rs` `test_stat` -> `src/fs/status.rs` `a_file_s_status_is_the_one_the_standard_library_reads` -- replaced: `fstat` and `stat` answer what the standard library reads; `lstat` is not kept, a link itself is asked by `statat` without following (test `a_link_is_asked_about_itself_where_it_is_not_followed`)
- `rustix:tests/fs/statx.rs` `test_statx_unknown_flags` -- not ported: holds rustix's `statx` to clearing from the answer the mask bits its `StatxFlags` does not name; this crate hands the kernel's `stx_mask` on as it was written (`src/fs/status.rs`)
- `rustix:tests/fs/statx.rs` `test_statx_reserved` -- not ported: holds rustix's `statx` to refusing `STATX__RESERVED` itself; this crate hands the mask to the kernel, which refuses it
- `rustix:tests/fs/symlinkat.rs` `test_symlink` -- not ported: tests `symlink`, `readlink` and `lstat` without a directory, which the crate does not keep: each is its `*at` call with `fs::CWD`
- `rustix:tests/fs/symlinkat.rs` `test_symlinkat` -> `src/fs/mod.rs` `a_named_pipe_and_a_symbolic_link_are_made_as_asked` -- replaced: a link made by `symlinkat` has the target asked
- `rustix:tests/fs/sync.rs` `test_sync` -> `src/system.rs` `the_buffers_are_written_out` -- replaced: `sync(2)` answers
- `rustix:tests/fs/sync.rs` `test_syncfs` -> `src/fs/descriptor.rs` `a_file_system_is_synced_through_any_open_file_on_it` -- replaced: `syncfs(2)` through an open file
- `rustix:tests/fs/utimensat.rs` `test_utimensat` -> `src/fs/mod.rs` `a_file_s_times_are_set_to_the_nanosecond` -- replaced: both times set by `utimensat` are read back to the nanosecond
- `rustix:tests/fs/utimensat.rs` `test_utimensat_noent` -- not ported: `utimensat` on a name that is not there answers `ENOENT`; the crate hands the kernel's answer on, and no test of it asks this one
- `rustix:tests/fs/utimensat.rs` `test_utimensat_notdir` -- not ported: `utimensat` through a name that is no directory answers `ENOTDIR`; the crate hands the kernel's answer on, and no test of it asks this one
- `rustix:tests/fs/xattr.rs` `xattr_basic` -> `src/fs/xattr.rs` `an_attribute_is_set_read_whole_listed_and_removed` -- replaced: an attribute set, read, listed and removed, by name and on a link itself; the `f` forms rustix also asks are not kept
- `rustix:tests/fs/xattr.rs` `set` -> `src/fs/xattr.rs` `an_attribute_is_set_read_whole_listed_and_removed` -- replaced: a value set is read back whole and listed; rustix's sizing queries (`getxattr_query`, `listxattr_query`) are not kept, every answer is read whole
- `rustix:tests/fs/xattr.rs` `empty_buffers` -- not ported: tests a caller's buffer of no length, which rustix answers with nought; this crate takes no buffer from its caller and reads every value and list whole (`src/fs/xattr.rs`, test `an_answer_that_grew_between_the_question_and_the_read_is_asked_again`)
- `rustix:tests/fs/y2038.rs` `test_y2038_with_utimensat` -- not ported: a time past 2038 set by `utimensat` and read back; the crate keeps both calls and its `Timespec` holds the seconds as an `i64`, and no test of it sets such a time
- `rustix:tests/fs/y2038.rs` `test_y2038_with_futimens` -- not ported: sets the time by `futimens`, which the crate does not keep: times are set by `fs::utimensat`
- `rustix:tests/fs/y2038.rs` `test_y2038_with_futimens_and_stat` -- not ported: sets the time by `futimens`, which the crate does not keep, as above
- `rustix:tests/io/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/io/close.rs` -- not ported: tests `io::close` and `io::try_close` of raw numbers, which the crate does not keep: a descriptor is an `OwnedFd`, closed when it is dropped
- `rustix:tests/io/dup.rs` `test_dup` -> `src/io.rs` `a_copy_is_another_number_for_the_same_file_and_closed_on_exec` -- replaced: a copy is another number for the same open file
- `rustix:tests/io/from_into.rs` -- not ported: tests rustix's `fd` module, the standard library's `std::os::fd` re-exported, which this crate names directly
- `rustix:tests/io/ioctl.rs` `test_ioctls` -> `src/fs/descriptor.rs` `what_a_socket_s_peer_sent_waits_until_it_is_read` -- replaced: `ioctl_fionread` says how many bytes wait to be read
- `rustix:tests/io/ioctl.rs` `test_int_setter` -- not ported: tests rustix's generic `ioctl` and its `IntegerSetter`, not taken (`## Not taken`: `rustix:src/ioctl/`)
- `rustix:tests/io/read_write.rs` `test_readwrite_pv` -- not ported: tests `preadv` and `pwritev`, which the crate does not keep: vectored reads and writes are the standard library's (`Read::read_vectored`, `Write::write_vectored`)
- `rustix:tests/io/read_write.rs` `test_readwrite_p` -- not ported: tests `pread` and `pwrite`, which the crate does not keep: the standard library's `FileExt::read_at` and `write_at`
- `rustix:tests/io/read_write.rs` `test_readwrite_p_uninit` -- not ported: tests `pread` into an uninitialised buffer, neither of which the crate keeps: its `io::read` takes an initialised slice
- `rustix:tests/io/read_write.rs` `test_readwrite_v` -- not ported: tests `readv` and `writev`, which the crate does not keep: the standard library's `Read::read_vectored` and `Write::write_vectored`
- `rustix:tests/io/read_write.rs` `test_readwrite` -> `src/io.rs` `a_read_takes_what_is_there_and_nought_at_the_end` -- replaced: `io::read` takes what is there and nought at the end; the `write` rustix's test makes first is the standard library's here
- `rustix:tests/io/read_write.rs` `test_readwrite_uninit` -- not ported: tests `read` into an uninitialised buffer, which the crate does not keep: its `io::read` takes an initialised slice
- `rustix:tests/io/read_write.rs` `test_rwf_values` -- not ported: tests `ReadWriteFlags`, the flags of `preadv2` and `pwritev2`, which the crate does not keep
- `rustix:tests/io/read_write.rs` `test_pwritev2` -- not ported: tests `pwritev2` and `preadv2`, which the crate does not keep
- `rustix:tests/io/read_write.rs` `test_preadv2_nowait` -- not ported: tests `preadv2` with `RWF_NOWAIT`, which the crate does not keep: a read that must not wait is made on a descriptor opened not to wait
- `rustix:tests/io/read_write.rs` `test_p_offsets` -- not ported: tests the offsets of `pread`, `pwrite`, `preadv`, `pwritev`, `preadv2` and `pwritev2`, none of which the crate keeps
- `rustix:tests/io_uring/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/io_uring/register.rs` -- not ported: tests io_uring, not taken (`## Not taken`: `rustix:src/io_uring/`)
- `rustix:tests/mm/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/mm/mlock.rs` -- not ported: tests `mm`, not taken (`## Not taken`: `rustix:src/mm/`)
- `rustix:tests/mm/mmap.rs` -- not ported: tests `mm`, not taken (`## Not taken`: `rustix:src/mm/`)
- `rustix:tests/mm/prot.rs` -- not ported: tests `mm`'s `ProtFlags`, not taken (`## Not taken`: `rustix:src/mm/`)
- `rustix:tests/mount/main.rs` -- not ported: the test crate's root, holding no test: upstream tests none of `mount`'s calls, which need privileges; this crate tests them in a mount namespace of their own (`src/mount.rs`, test `a_file_system_is_mounted_bound_moved_and_unmounted_in_a_namespace`)
- `rustix:tests/net/main.rs` -- not ported: the test crate's root and its helper `init`, holding no test
- `rustix:tests/net/addr.rs` `encode_decode` -> `src/net/address.rs` `an_ip_address_is_read_back_as_it_was_written` -- replaced: an IPv4 and an IPv6 address written are read back; a Unix address is only made here, never read back
- `rustix:tests/net/addr.rs` `test_unix_addr` -> `src/net/address.rs` `a_name_too_long_for_its_field_or_with_a_nul_is_refused` -- replaced: a path and an abstract name are made and one with a NUL refused; `SocketAddrUnix::path` and `abstract_name`, which read one back, are not kept
- `rustix:tests/net/cmsg.rs` `test_empty_buffers` -> `src/net/message.rs` `control_data_of_another_kind_or_cut_short_yields_no_descriptor` -- replaced: control data with no message yields no descriptor; rustix's `SendAncillaryBuffer` and `RecvAncillaryBuffer` are not kept, the control data is bytes read by safe code
- `rustix:tests/net/cmsg.rs` `test_buffer_sizes` -> `src/net/message.rs` `the_control_data_s_layout_is_the_kernel_s` -- replaced: a control message's space is `CMSG_SPACE`'s, as the kernel lays it
- `rustix:tests/net/cmsg.rs` `test_truncated_scm_rights` -> `src/net/message.rs` `control_data_of_another_kind_or_cut_short_yields_no_descriptor` -- replaced: control data cut short yields no descriptor
- `rustix:tests/net/connect_bind_send.rs` `net_v4_connect_any` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: a stream listened for, connected to and accepted; atomos's test connects to the loopback address, rustix's to the unspecified one
- `rustix:tests/net/connect_bind_send.rs` `net_v4_connect_any_accept_with` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: as `net_v4_connect_any`; rustix's `accept_with` flags are not kept, every connection accepted is closed on exec
- `rustix:tests/net/connect_bind_send.rs` `net_v6_connect_any` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: as `net_v4_connect_any`, over IPv6
- `rustix:tests/net/connect_bind_send.rs` `net_v6_connect_any_accept_with` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: as `net_v4_connect_any_accept_with`, over IPv6
- `rustix:tests/net/connect_bind_send.rs` `net_v4_connect` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: a stream connected to a listener's own address and accepted
- `rustix:tests/net/connect_bind_send.rs` `net_v6_connect` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: as `net_v4_connect`, over IPv6
- `rustix:tests/net/connect_bind_send.rs` `net_v4_connect_unspec` -- not ported: tests `connect_unspec` (`AF_UNSPEC`, dissolving an association) and `getpeername`, which the crate does not keep: a socket's peer is the address it was connected to, or the one `net::accept_from` names
- `rustix:tests/net/connect_bind_send.rs` `net_v6_connect_unspec` -- not ported: as `net_v4_connect_unspec`, over IPv6
- `rustix:tests/net/connect_bind_send.rs` `net_v4_bind_any` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: a listener bound, its address read by `getsockname`, connected to and accepted
- `rustix:tests/net/connect_bind_send.rs` `net_v6_bind_any` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: as `net_v4_bind_any`, over IPv6
- `rustix:tests/net/connect_bind_send.rs` `net_v4_sendto` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: `sendto` and `recvfrom` on a datagram socket; on the stream rustix's test calls them on, the address is not read
- `rustix:tests/net/connect_bind_send.rs` `net_v6_sendto` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_v4_sendto`; atomos's test sends over IPv4
- `rustix:tests/net/connect_bind_send.rs` `net_v4_sendto_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_v4_sendto`
- `rustix:tests/net/connect_bind_send.rs` `net_v6_sendto_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_v6_sendto`
- `rustix:tests/net/connect_bind_send.rs` `net_v4_acceptfrom` -> `src/net/mod.rs` `a_listener_that_does_not_wait_accepts_with_the_peer_s_address_or_answers_again` -- replaced: `accept_from`, rustix's `acceptfrom`, names the peer's address
- `rustix:tests/net/connect_bind_send.rs` `net_v6_acceptfrom` -> `src/net/mod.rs` `a_listener_that_does_not_wait_accepts_with_the_peer_s_address_or_answers_again` -- replaced: as `net_v4_acceptfrom`; atomos's test accepts over IPv4
- `rustix:tests/net/connect_bind_send.rs` `net_shutdown` -> `src/net/mod.rs` `a_listener_shut_ends_an_accept_and_a_stream_shut_for_writing_ends_its_peer_s_reading` -- replaced: a stream shut for writing ends its peer's reading
- `rustix:tests/net/dgram.rs` `net_dgram_v4_connect_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: a datagram sent to a bound socket and received; rustix's test connects the sender and sends with `send`, both kept and tested on streams (`a_stream_is_listened_for_connected_to_and_accepted`)
- `rustix:tests/net/dgram.rs` `net_dgram_v4_connect_any_accept_with` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_any`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_connect_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_any`; atomos's test sends over IPv4
- `rustix:tests/net/dgram.rs` `net_dgram_v6_connect_any_accept_with` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v6_connect_any`
- `rustix:tests/net/dgram.rs` `net_dgram_v4_connect` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_any`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_connect` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v6_connect_any`
- `rustix:tests/net/dgram.rs` `net_dgram_v4_connect_unspec` -- not ported: tests `connect_unspec` and `getpeername`, which the crate does not keep, as for `rustix:tests/net/connect_bind_send.rs`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_connect_unspec` -- not ported: as `net_dgram_v4_connect_unspec`, over IPv6
- `rustix:tests/net/dgram.rs` `net_dgram_v4_bind_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: a socket bound, its address read by `getsockname`, sent to and received from
- `rustix:tests/net/dgram.rs` `net_dgram_v6_bind_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_bind_any`; atomos's test binds over IPv4
- `rustix:tests/net/dgram.rs` `net_dgram_v4_connect_sendto` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: `sendto` and `recvfrom` with the sender's address
- `rustix:tests/net/dgram.rs` `net_dgram_v4_sendto` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_sendto`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_connect_sendto` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_sendto`; atomos's test sends over IPv4
- `rustix:tests/net/dgram.rs` `net_dgram_v6_sendto` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v6_connect_sendto`
- `rustix:tests/net/dgram.rs` `net_dgram_v4_connect_sendto_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_sendto`
- `rustix:tests/net/dgram.rs` `net_dgram_v4_sendto_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_sendto`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_connect_sendto_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v6_connect_sendto`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_sendto_any` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v6_connect_sendto`
- `rustix:tests/net/dgram.rs` `net_dgram_v4_acceptfrom` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v4_connect_any`
- `rustix:tests/net/dgram.rs` `net_dgram_v6_acceptfrom` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: as `net_dgram_v6_connect_any`
- `rustix:tests/net/netlink.rs` `encode_decode` -> `src/net/address.rs` `each_form_is_the_length_and_layout_of_the_kernel_s_structure` -- replaced: a netlink address is written as the kernel's `struct sockaddr_nl`; rustix's test reads it back too, which this crate does not
- `rustix:tests/net/netlink.rs` `test_bind_kobject_uevent` -> `src/net/netlink/mod.rs` `the_kernel_s_announcements_are_heard_without_privilege` -- replaced: a `NETLINK_KOBJECT_UEVENT` socket binds to the kernel's group without privilege
- `rustix:tests/net/netlink.rs` `test_usersock` -- not ported: tests `NETLINK_USERSOCK`, which the crate does not keep: the protocols kept are those atomos speaks (route, audit, uevent, generic, netfilter, sock_diag; `src/net/netlink/mod.rs`)
- `rustix:tests/net/poll.rs` `test_poll` -> `src/event/mod.rs` `a_descriptor_with_something_to_read_is_ready_and_one_without_times_out` -- replaced: `poll` tells a socket with bytes to read; rustix's test serves a TCP client by it
- `rustix:tests/net/recv_trunc.rs` `net_recv_uninit_trunc` -> `src/net/mod.rs` `a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender` -- replaced: a datagram received with `MSG_TRUNC` says its whole length; the uninitialised buffer is not kept
- `rustix:tests/net/recv_trunc.rs` `net_recvmsg_trunc` -> `src/net/message.rs` `a_datagram_with_a_descriptor_reaches_an_address_and_is_cut_to_the_buffer` -- replaced: a datagram longer than the buffer is cut and said so by `recvmsg`
- `rustix:tests/net/sockopt.rs` `test_sockopts_ipv4` -> `src/net/sockopt.rs` `the_boolean_options_and_linger_are_taken` -- replaced: the socket options the crate keeps are set and read back; of those rustix's test asks, `ip_ttl`, `ip_tos`, `ip_multicast_loop`, `ip_freebind`, `ip_original_dst`, `tcp_cork`, `tcp_quickack`, `tcp_keepcnt`, `tcp_thin_linear_timeouts`, `socket_oobinline`, `socket_incoming_cpu`, `socket_cookie` and `socket_protocol` are not kept, the options kept being those atomos's programs set
- `rustix:tests/net/sockopt.rs` `test_sockopts_ipv6` -> `src/net/sockopt.rs` `an_ipv6_multicast_s_card_and_hop_limit_are_set_as_the_kernel_reads_them` -- replaced: the IPv6 options kept are set and read back; `ipv6_unicast_hops`, `ipv6_multicast_loop`, `ipv6_tclass` and `ipv6_freebind` are not kept, as for `test_sockopts_ipv4`
- `rustix:tests/net/sockopt.rs` `test_socket_passcred` -- not ported: reads `SO_PASSCRED` back, which the crate does not keep: it sets the option (`sockopt::set_socket_passcred`, used by its test `a_filter_drops_what_it_does_not_keep_before_the_reader_wakes`) and never reads it
- `rustix:tests/net/sockopt.rs` `test_socketopts_ip_mtu` -- not ported: tests `ip_mtu`, which the crate does not keep, the options kept being those atomos's programs set (`src/net/sockopt.rs`)
- `rustix:tests/net/sockopt.rs` `test_socketopts_ipv6_mtu` -- not ported: tests `ipv6_mtu`, which the crate does not keep, as for `test_socketopts_ip_mtu`
- `rustix:tests/net/sockopt.rs` `test_ip_mtu_discover` -- not ported: tests `ip_mtu_discover` and `ipv6_mtu_discover`, which the crate does not keep, as for `test_socketopts_ip_mtu`
- `rustix:tests/net/sockopt.rs` `test_sockopts_multicast_ifv4` -- not ported: tests `set_ip_multicast_if` by an address (`struct in_addr`), which the crate does not keep: its `sockopt::set_ip_multicast_if` names the card by its index (`struct ip_mreqn`)
- `rustix:tests/net/sockopt.rs` `test_sockopts_multicast_if_with_ifindex` -> `src/net/sockopt.rs` `an_ipv4_multicast_leaves_by_the_card_it_is_told` -- replaced: an IPv4 multicast leaves by the card its index names
- `rustix:tests/net/sockopt.rs` `test_sockopts_multicast_ifv6` -> `src/net/sockopt.rs` `an_ipv6_multicast_s_card_and_hop_limit_are_set_as_the_kernel_reads_them` -- replaced: an IPv6 multicast's card is set and read back
- `rustix:tests/net/sockopt.rs` `test_sockopts_txtime` -- not ported: tests `SO_TXTIME`, which the crate does not keep, as for `test_socketopts_ip_mtu`
- `rustix:tests/net/unix.rs` `test_unix` -> `src/net/mod.rs` `a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name` -- replaced: a Unix stream bound by its path, connected to and accepted
- `rustix:tests/net/unix.rs` `test_unix_msg` -> `src/net/message.rs` `parts_are_sent_as_one_in_their_order_and_a_peer_gone_is_an_error_not_a_signal` -- replaced: a message sent by `sendmsg` arrives whole by `recvmsg`
- `rustix:tests/net/unix.rs` `test_unix_msg_unconnected` -> `src/net/message.rs` `a_unix_sender_without_a_name_is_said_by_none_and_a_named_one_by_its_address` -- replaced: a datagram sent to an address by `sendmsg_to` is received with its sender
- `rustix:tests/net/unix.rs` `test_abstract_unix_msg` -> `src/net/mod.rs` `a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name` -- replaced: a Unix socket bound by an abstract name is connected to
- `rustix:tests/net/unix.rs` `test_abstract_unix_msg_unconnected` -> `src/net/mod.rs` `a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name` -- replaced: as `test_abstract_unix_msg`
- `rustix:tests/net/unix.rs` `test_unix_msg_with_scm_rights` -> `src/net/message.rs` `descriptors_sent_beside_bytes_arrive_owned_and_closed_on_exec` -- replaced: descriptors sent by `SCM_RIGHTS` arrive owned and closed on exec
- `rustix:tests/net/unix.rs` `test_unix_peercred_explicit` -- not ported: tests `SCM_CREDENTIALS` sent and received as control data, which the crate does not keep: a peer's credentials are read by `sockopt::socket_peercred` (`SO_PEERCRED`; `src/net/sockopt.rs`, test `a_unix_socket_s_peer_is_this_process`)
- `rustix:tests/net/unix.rs` `test_unix_peercred_implicit` -- not ported: as `test_unix_peercred_explicit`
- `rustix:tests/net/unix.rs` `test_unix_msg_with_combo` -- not ported: descriptors and credentials in one message; `SCM_CREDENTIALS` is not kept, as for `test_unix_peercred_explicit`
- `rustix:tests/net/unix.rs` `test_bind_unnamed_address` -- not ported: tests `SocketAddrUnix::new_unnamed` (autobind), which the crate does not keep: a socket's address is a path or an abstract name its caller gives
- `rustix:tests/net/unix.rs` `test_long_named_address` -> `src/net/address.rs` `a_name_too_long_for_its_field_or_with_a_nul_is_refused` -- replaced: a path of the longest length `sun_path` holds is taken, a longer one refused
- `rustix:tests/net/unix.rs` `test_getsockname_long_named_address` -- not ported: reads a Unix address back from `getsockname`, which the crate does not: it decodes no Unix address
- `rustix:tests/net/unix_alloc.rs` `test_unix` -> `src/net/mod.rs` `a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name` -- replaced: as `rustix:tests/net/unix.rs` `test_unix`, of which it is the variant over allocated buffers
- `rustix:tests/net/unix_alloc.rs` `test_unix_msg` -> `src/net/message.rs` `parts_are_sent_as_one_in_their_order_and_a_peer_gone_is_an_error_not_a_signal` -- replaced: as `rustix:tests/net/unix.rs` `test_unix_msg`
- `rustix:tests/net/unix_alloc.rs` `test_unix_msg_unconnected` -> `src/net/message.rs` `a_unix_sender_without_a_name_is_said_by_none_and_a_named_one_by_its_address` -- replaced: as `rustix:tests/net/unix.rs` `test_unix_msg_unconnected`
- `rustix:tests/net/unix_alloc.rs` `test_abstract_unix_msg` -> `src/net/mod.rs` `a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name` -- replaced: as `rustix:tests/net/unix.rs` `test_abstract_unix_msg`
- `rustix:tests/net/unix_alloc.rs` `test_abstract_unix_msg_unconnected` -> `src/net/mod.rs` `a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name` -- replaced: as `rustix:tests/net/unix.rs` `test_abstract_unix_msg_unconnected`
- `rustix:tests/net/unix_alloc.rs` `test_unix_msg_with_scm_rights` -> `src/net/message.rs` `descriptors_sent_beside_bytes_arrive_owned_and_closed_on_exec` -- replaced: as `rustix:tests/net/unix.rs` `test_unix_msg_with_scm_rights`
- `rustix:tests/net/unix_alloc.rs` `test_unix_peercred` -- not ported: `SCM_CREDENTIALS` is not kept, as for `rustix:tests/net/unix.rs` `test_unix_peercred_explicit`
- `rustix:tests/net/unix_alloc.rs` `test_unix_msg_with_combo` -- not ported: `SCM_CREDENTIALS` is not kept, as for `rustix:tests/net/unix.rs` `test_unix_msg_with_combo`
- `rustix:tests/net/v4.rs` `test_v4` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: a TCP stream over IPv4 listened for, connected to and accepted
- `rustix:tests/net/v4.rs` `test_v4_msg` -> `src/net/message.rs` `parts_are_sent_as_one_in_their_order_and_a_peer_gone_is_an_error_not_a_signal` -- replaced: a message of several parts sent by `sendmsg` arrives in order; atomos's test sends over a Unix pair, rustix's over TCP
- `rustix:tests/net/v4.rs` `test_v4_sendmmsg` -- not ported: tests `sendmmsg(2)`, which the crate does not keep (no member sends by it; a patch restores it, decision 0125's amendment of 2027-01-01); many datagrams received to a call are `src/net/datagrams.rs` `datagrams_are_received_many_to_a_call_with_their_codepoints`
- `rustix:tests/net/v4.rs` `test_v4_txtime` -- not ported: tests `SO_TXTIME` and its control message, which the crate does not keep, the options kept being those atomos's programs set (`src/net/sockopt.rs`)
- `rustix:tests/net/v6.rs` `test_v6` -> `src/net/mod.rs` `a_stream_is_listened_for_connected_to_and_accepted` -- replaced: a TCP stream over IPv6 listened for, connected to and accepted
- `rustix:tests/net/v6.rs` `test_v6_msg` -> `src/net/message.rs` `parts_are_sent_as_one_in_their_order_and_a_peer_gone_is_an_error_not_a_signal` -- replaced: as `rustix:tests/net/v4.rs` `test_v4_msg`
- `rustix:tests/net/v6.rs` `test_v6_sendmmsg` -- not ported: as `rustix:tests/net/v4.rs` `test_v4_sendmmsg`
- `rustix:tests/net/v6.rs` `test_v6_txtime` -- not ported: `SO_TXTIME` is not kept, as for `rustix:tests/net/v4.rs` `test_v4_txtime`
- `rustix:tests/param/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/param/weak.rs` -- not ported: a helper module of the test crate (weak linkage by `dlsym`), holding no test
- `rustix:tests/param/auxv.rs` `test_clock_ticks_per_second` -- not ported: tests `param`, not taken (`## Not taken`: `rustix:src/param/`)
- `rustix:tests/param/auxv.rs` `test_linux_hwcap` -- not ported: tests `param`, not taken (`## Not taken`: `rustix:src/param/`)
- `rustix:tests/param/auxv.rs` `test_linux_minsigstksz` -- not ported: tests `param`, not taken (`## Not taken`: `rustix:src/param/`)
- `rustix:tests/path/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/path/arg.rs` `test_arg` -> `src/path.rs` `every_string_type_reaches_the_call_as_its_bytes_and_a_nul` -- replaced: every string type reaches the call as its bytes and a NUL; `Arg::as_str`, `to_string_lossy` and `as_cow_c_str` are not kept, `Argument` has the one method `with_c_str`
- `rustix:tests/path/arg.rs` `test_invalid` -> `src/path.rs` `every_string_type_reaches_the_call_as_its_bytes_and_a_nul` -- replaced: bytes that are no UTF-8 reach the call as they are; the readings as a string that rustix's test refuses are not kept
- `rustix:tests/path/arg.rs` `test_embedded_nul` -> `src/path.rs` `a_nul_inside_a_string_is_refused_before_any_call` -- replaced: a NUL inside a string is refused with `EINVAL` before any call
- `rustix:tests/path/dec_int.rs` -- not ported: tests `path::DecInt`, which the crate does not keep: a number in a path is written by the standard library's formatting
- `rustix:tests/pipe/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/pipe/basic.rs` -- not ported: tests `pipe`, not taken (`## Not taken`: `rustix:src/pipe.rs`)
- `rustix:tests/pipe/fcntl.rs` -- not ported: tests a pipe's size, not taken (`## Not taken`: `rustix:src/pipe.rs`)
- `rustix:tests/pipe/splice.rs` -- not ported: tests `splice` and `vmsplice`, not taken (`## Not taken`: `rustix:src/pipe.rs`)
- `rustix:tests/pipe/tee.rs` -- not ported: tests `tee`, not taken (`## Not taken`: `rustix:src/pipe.rs`)
- `rustix:tests/process/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/process/fcntl_getlk.rs` -- not ported: tests `fcntl_getlk` and `fcntl_lock`, which the crate does not keep: a lock on a file is atomos-syscall-process's `locked`, by `flock(2)` (CONTRIBUTING section 5d rule 42)
- `rustix:tests/process/id.rs` `test_getuid` -> `src/process.rs` `the_ids_are_the_process_s_own` -- replaced: `getuid` is the C library's answer
- `rustix:tests/process/id.rs` `test_getgid` -> `src/process.rs` `the_ids_are_the_process_s_own` -- replaced: `getgid` is the C library's answer
- `rustix:tests/process/id.rs` `test_geteuid` -> `src/process.rs` `the_ids_are_the_process_s_own` -- replaced: `geteuid` is the C library's answer
- `rustix:tests/process/id.rs` `test_getegid` -> `src/process.rs` `the_ids_are_the_process_s_own` -- replaced: `getegid` is the C library's answer
- `rustix:tests/process/id.rs` `test_getgroups` -- not ported: tests `getgroups`, which the crate does not keep: of a thread's groups it keeps their leaving (`thread::setgroups`)
- `rustix:tests/process/id.rs` `test_getpid` -> `src/process.rs` `a_descriptor_of_this_process_is_copied_through_its_pidfd` -- replaced: `getpid` is the standard library's `std::process::id`
- `rustix:tests/process/id.rs` `test_getppid` -- not ported: tests `getppid`, which the crate does not keep: the standard library's `std::os::unix::process::parent_id` serves
- `rustix:tests/process/id.rs` `test_getsid` -- not ported: tests `getsid`, which the crate does not keep: a session is made by `process::setsid` (test `a_session_of_its_own_is_had_once`)
- `rustix:tests/process/pidfd.rs` `test_pidfd_waitid` -> `src/process.rs` `a_stopped_child_is_seen_by_its_pidfd_and_left_for_its_reaper` -- replaced: a child stopped, continued and ended is seen through its pidfd (`waitid_pidfd`, `waitid_pidfd_stopped`; also `a_child_is_waited_for_by_its_pidfd_however_it_ended`)
- `rustix:tests/process/pidfd.rs` `test_pidfd_send_signal` -> `src/process.rs` `a_process_s_descriptor_signals_it_and_waits_for_its_end` -- replaced: a signal sent through a pidfd ends the child
- `rustix:tests/process/pidfd.rs` `test_pidfd_poll` -> `src/process.rs` `a_process_s_end_is_seen_through_its_pidfd_before_it_is_reaped` -- replaced: a pidfd polls readable once its process ended
- `rustix:tests/process/prctl.rs` `test_dumpable_behavior` -> `tests/processes/process.rs` `a_process_made_undumpable_says_so_and_its_proc_entry_is_root_s` -- replaced: `PR_GET_DUMPABLE` read after it is set
- `rustix:tests/process/prctl.rs` `test_timing_method` -- not ported: tests `PR_GET_TIMING`, a `prctl(2)` request the crate does not keep: of `rustix:src/process/prctl.rs` atomos keeps the dumpable flag, the subreaper and the parent's death signal alone, each `prctl` it makes a function of its own, and no program of atomos's asks the rest
- `rustix:tests/process/prctl.rs` `test_machine_check_memory_corruption_kill_policy` -- not ported: tests `PR_MCE_KILL_GET`, a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_time_stamp_counter_readability` -- not ported: tests `PR_GET_TSC`, a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_unaligned_access_control` -- not ported: tests `PR_GET_UNALIGN` (ia64, PA-RISC and others; upstream `#[ignore]`s it), a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_floating_point_exception_mode` -- not ported: tests `PR_GET_FPEXC` (PowerPC), a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_endian_mode` -- not ported: tests `PR_GET_ENDIAN` (PowerPC), a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_floating_point_mode` -- not ported: tests `PR_GET_FP_MODE` (MIPS), a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_enabled_pointer_authentication_keys` -- not ported: tests `PR_PAC_GET_ENABLED_KEYS` (ARMv8.3; upstream `#[ignore]`s it), a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_speculative_feature_state` -- not ported: tests `PR_GET_SPECULATION_CTRL`, a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_is_io_flusher` -- not ported: tests `PR_GET_IO_FLUSHER`, a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_virtual_memory_map_config_struct_size` -- not ported: tests `PR_SET_MM_MAP_SIZE`, a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/prctl.rs` `test_floating_point_emulation_control` -- not ported: tests `PR_GET_FPEMU` (ia64; upstream `#[ignore]`s it), a request the crate does not keep, as for `test_timing_method`
- `rustix:tests/process/priority.rs` `test_priorities` -> `src/process.rs` `a_thread_s_nice_value_is_raised_as_asked_and_lowered_only_by_whom_may` -- replaced: the file declares `test_priorities` twice, one per platform, and each sets and reads a nice value; this crate keeps rustix's `setpriority_process` as `set_nice`, of one thread, and not `nice` or `getpriority_process`
- `rustix:tests/process/procctl.rs` -- not ported: tests FreeBSD's `procctl(2)` (`#[cfg(freebsdlike)]`), a platform atomos is not built for
- `rustix:tests/process/proc.rs` -- not ported: no `mod proc` in `tests/process/main.rs`, so upstream never builds it, and the calls it names (`io::proc_self_maps` and kin) are not in rustix 1.1.7
- `rustix:tests/process/working_directory.rs` `test_changing_working_directory` -> `tests/processes/process.rs` `the_working_directory_is_changed_in_a_process_of_its_own` -- replaced: `chdir` changes the working directory; the `getcwd` rustix's test reads it with is the standard library's `std::env::current_dir` here
- `rustix:tests/pty/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/pty/openpty.rs` `openpty_basic` -> `src/pseudo_terminal.rs` `a_pseudo_terminal_is_opened_unlocked_with_its_number` -- replaced: a pseudo-terminal opened and unlocked, its terminal side opened by its path, and what is written there read on the controlling side
- `rustix:tests/pty/openpty.rs` `openpty_get_peer` -- not ported: tests `ioctl_tiocgptpeer`, which the crate does not keep: the terminal side is opened by its path (`PseudoTerminal::path`)
- `rustix:tests/shm/main.rs` -- not ported: tests `shm`, not taken (`## Not taken`: `rustix:src/shm.rs`)
- `rustix:tests/stdio/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/stdio/dup2_stdio.rs` -- not ported: tests `stdio::dup2_stdin` and its kin onto the stream itself, which the crate does not keep: a copy is put at a number by `io::dup_at_slot` (`dup3(2)`; `src/io.rs`, test `a_copy_is_placed_at_its_slot_and_an_open_slot_is_refused`)
- `rustix:tests/stdio/dup2_to_replace_stdio.rs` -- not ported: replaces a standard stream by `stdio::dup2_stdout`, which the crate does not keep, as for `rustix:tests/stdio/dup2_stdio.rs`
- `rustix:tests/system/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/system/module.rs` `test_kernel_module` -> `tests/processes/system.rs` `a_module_is_loaded_only_with_the_right_to` -- replaced: `finit_module` answers; `init_module` and `delete_module`, which rustix's test calls too, are not kept
- `rustix:tests/system/reboot.rs` `test_reboot` -> `tests/processes/system.rs` `a_restart_and_a_halt_end_a_pid_namespace_of_their_own` -- replaced: `reboot` in a PID namespace of its own
- `rustix:tests/system/sysinfo.rs` `test_sysinfo` -> `src/system.rs` `the_memory_is_what_meminfo_says_in_bytes` -- replaced: `sysinfo(2)`'s memory is `/proc/meminfo`'s, in bytes; `sysinfo` itself is the crate's raw call
- `rustix:tests/system/uname.rs` `test_uname` -> `src/system.rs` `uname_s_structure_is_the_kernel_s` -- replaced: `uname(2)`'s structure, of which the crate reads the node name and the release (`nodename`, `kernel_release`)
- `rustix:tests/termios/isatty.rs` `stdio_descriptors` -- not ported: tests `stdio::stdin`, `stdout` and `stderr`, which the crate does not keep: the standard streams are the standard library's (`std::io::stdin` and its kin)
- `rustix:tests/thread/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/thread/clocks.rs` -- not ported: tests `nanosleep` and `clock_nanosleep`, which the crate does not keep: a sleep is the standard library's `std::thread::sleep`
- `rustix:tests/thread/cpu_set.rs` `test_cpu_set` -> `src/process.rs` `a_thread_runs_on_the_processors_asked_and_is_read_back_so` -- replaced: `sched_getaffinity` reads the processors a thread may run on
- `rustix:tests/thread/futex.rs` -- not ported: tests `futex`, which the crate does not keep (rustix's `src/thread/futex.rs` is not followed): a thread waits on a word through the standard library's `std::sync`
- `rustix:tests/thread/id.rs` `test_gettid` -> `tests/processes/thread.rs` `a_thread_s_id_is_its_own_and_the_first_s_the_process_s` -- replaced: each thread's ID is its own, and the first thread's is the process's
- `rustix:tests/thread/id.rs` `test_setuid` -- not ported: tests `set_thread_uid`, which the crate does not keep: of a thread's credentials it keeps its capabilities and its supplementary groups (`thread::set_capabilities`, `thread::setgroups`)
- `rustix:tests/thread/id.rs` `test_setresuid` -- not ported: tests `set_thread_res_uid`, which the crate does not keep, as for `test_setuid`
- `rustix:tests/thread/id.rs` `test_setgid` -- not ported: tests `set_thread_gid`, which the crate does not keep, as for `test_setuid`
- `rustix:tests/thread/id.rs` `test_setresgid` -- not ported: tests `set_thread_res_gid`, which the crate does not keep, as for `test_setuid`
- `rustix:tests/thread/libcap.rs` `libcap` -> `tests/processes/thread.rs` `capabilities_are_taken_out_and_never_put_back` -- replaced: capabilities read by `capabilities` and set by `set_capabilities`
- `rustix:tests/thread/membarrier.rs` -- not ported: tests `membarrier`, which the crate does not keep (rustix's `src/thread/membarrier.rs` is not followed): memory is ordered between threads by the standard library's atomics
- `rustix:tests/thread/prctl.rs` `test_get_keep_capabilities` -- not ported: tests `PR_GET_KEEPCAPS`, a `prctl(2)` request the crate does not keep: of `rustix:src/thread/prctl.rs` atomos keeps the name, `no_new_privs` and the bounding set's drop alone, each `prctl` it makes a function of its own, and no program of atomos's asks the rest
- `rustix:tests/thread/prctl.rs` `test_name` -> `tests/processes/thread.rs` `a_thread_s_name_is_what_proc_shows` -- replaced: a thread's name set by `PR_SET_NAME` is what `/proc` shows; rustix's reading of it by `PR_GET_NAME` is not kept
- `rustix:tests/thread/prctl.rs` `test_capability_is_in_bounding_set` -> `tests/processes/thread.rs` `the_bounding_set_loses_one_capability_at_a_time` -- replaced: the bounding set loses a capability by `PR_CAPBSET_DROP`; rustix's query `PR_CAPBSET_READ` is not kept
- `rustix:tests/thread/prctl.rs` `test_capabilities_secure_bits` -- not ported: tests `PR_GET_SECUREBITS`, a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_current_timer_slack` -- not ported: tests `PR_GET_TIMERSLACK`, a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_no_new_privs` -> `tests/processes/thread.rs` `no_new_privileges_once_set_stays_set` -- replaced: `no_new_privs` read before and after it is set
- `rustix:tests/thread/prctl.rs` `test_capability_is_in_ambient_set` -- not ported: tests `PR_CAP_AMBIENT_IS_SET`, a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_sve_vector_length_configuration` -- not ported: tests `PR_SVE_GET_VL` (arm64), a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_current_tagged_address_mode` -- not ported: tests `PR_GET_TAGGED_ADDR_CTRL` (arm64), a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_transparent_huge_pages_are_disabled` -- not ported: tests `PR_GET_THP_DISABLE`, a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_secure_computing_mode` -- not ported: tests `PR_GET_SECCOMP`, a request the crate does not keep: a filter is installed by `seccomp(2)` (`src/seccomp/mod.rs`)
- `rustix:tests/thread/prctl.rs` `test_get_clear_child_tid_address` -- not ported: tests `PR_GET_TID_ADDRESS`, a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/prctl.rs` `test_core_scheduling_cookie` -- not ported: tests `PR_SCHED_CORE`, a request the crate does not keep, as for `test_get_keep_capabilities`
- `rustix:tests/thread/sched.rs` `test_sched_yield` -- not ported: tests `sched_yield`, which the crate does not keep: the standard library's `std::thread::yield_now` serves
- `rustix:tests/thread/sched.rs` `test_sched_getcpu` -> `src/thread.rs` `a_thread_runs_on_a_processor_online` -- replaced: `sched_getcpu` names a processor online (`thread::processor`)
- `rustix:tests/time/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/time/clocks.rs` `test_boottime_clock` -> `src/time.rs` `the_wall_clock_is_the_standard_library_s_and_the_boot_clock_runs` -- replaced: `CLOCK_BOOTTIME` runs; rustix's `clock_gettime_dynamic` is not kept
- `rustix:tests/time/clocks.rs` `test_boottime_alarm_clock` -- not ported: tests `CLOCK_BOOTTIME_ALARM`, which the crate's `ClockId` does not keep: it keeps the clocks atomos reads (`Realtime`, `Monotonic`, `Boottime` and the processor clocks)
- `rustix:tests/time/clocks.rs` `test_uptime_clock` -- not ported: tests `CLOCK_UPTIME`, a clock of BSD that Linux does not have
- `rustix:tests/time/clocks.rs` `test_process_cputime_clock` -> `src/time.rs` `a_process_s_processor_time_is_read_by_its_id_moved_by_work_and_not_by_a_wait` -- replaced: a process's processor clock runs while it works
- `rustix:tests/time/clocks.rs` `test_thread_cputime_clock` -> `src/time.rs` `a_thread_s_processor_clock_runs_while_it_works_and_only_for_its_process` -- replaced: a thread's processor clock runs while it works
- `rustix:tests/time/clocks.rs` `test_realtime_coarse_clock` -- not ported: tests `CLOCK_REALTIME_COARSE`, which the crate's `ClockId` does not keep, as for `test_boottime_alarm_clock`
- `rustix:tests/time/clocks.rs` `test_realtime_alarm_clock` -- not ported: tests `CLOCK_REALTIME_ALARM`, which the crate's `ClockId` does not keep, as for `test_boottime_alarm_clock`
- `rustix:tests/time/clocks.rs` `test_tai_clock` -- not ported: tests `CLOCK_TAI`, which the crate's `ClockId` does not keep, as for `test_boottime_alarm_clock`
- `rustix:tests/time/clocks.rs` `test_monotonic_coarse_clock` -- not ported: tests `CLOCK_MONOTONIC_COARSE`, which the crate's `ClockId` does not keep, as for `test_boottime_alarm_clock`
- `rustix:tests/time/clocks.rs` `test_monotonic_raw_clock` -- not ported: tests `CLOCK_MONOTONIC_RAW`, which the crate's `ClockId` does not keep, as for `test_boottime_alarm_clock`
- `rustix:tests/time/dynamic_clocks.rs` -- not ported: tests `clock_gettime_dynamic` and `DynamicClockId`, which the crate does not keep: a process's or a thread's processor clock is a `ClockId` carrying its ID, and a PTP clock is read by its own requests (`src/ptp.rs`)
- `rustix:tests/time/monotonic.rs` `test_monotonic_clock` -> `src/time.rs` `the_wall_clock_is_the_standard_library_s_and_the_boot_clock_runs` -- replaced: `CLOCK_MONOTONIC` is read and runs
- `rustix:tests/time/monotonic.rs` `test_monotonic_clock_with_sleep_1s` -- not ported: sleeps by `thread::nanosleep`, which the crate does not keep (a sleep is `std::thread::sleep`); the monotonic clock's reading is held by `test_monotonic_clock`'s replacement
- `rustix:tests/time/monotonic.rs` `test_monotonic_clock_with_sleep_1ms` -- not ported: as `test_monotonic_clock_with_sleep_1s`
- `rustix:tests/time/monotonic.rs` `test_monotonic_clock_vs_libc` -> `src/time.rs` `the_wall_clock_is_the_standard_library_s_and_the_boot_clock_runs` -- replaced: the clocks read are the C library's, the crate's `clock_gettime` being its call
- `rustix:tests/time/settime.rs` `test_settime` -- not ported: tests `clock_settime`, which the crate does not keep: the wall clock is steered by `clock_adjtime` alone (the time service's steerer), and no member sets it
- `rustix:tests/time/timerfd.rs` `test_timerfd` -> `src/time.rs` `a_timer_s_descriptor_is_readable_once_it_expired` -- replaced: a timer set by `timerfd_settime` makes its descriptor readable once it expired; `timerfd_gettime` is not kept
- `rustix:tests/time/timerfd.rs` `test_timerfd_with_interval` -- not ported: a timer with an interval; the crate keeps `Itimerspec::it_interval`, and no test of it sets one
- `rustix:tests/time/timespec.rs` `test_timespec_layout` -- not ported: holds rustix's `Timespec`, `Secs`, `Nsecs`, `UTIME_NOW` and `UTIME_OMIT` to the C library's; this crate's `Timespec` is converted field by field to the C library's `timespec` (`Timespec::raw`), and `Secs`, `Nsecs`, `UTIME_NOW` and `UTIME_OMIT` are not kept
- `rustix:tests/time/wall.rs` `test_wall_clock` -> `src/time.rs` `the_wall_clock_is_the_standard_library_s_and_the_boot_clock_runs` -- replaced: `CLOCK_REALTIME` is the standard library's `SystemTime`
- `rustix:tests/time/y2038.rs` `test_y2038` -- not ported: holds rustix's `Timespec` to seconds past 2038 on 32-bit targets; this crate's `Timespec` holds its seconds as an `i64` on every target (`src/time.rs`)
- `rustix:tests/time/y2038.rs` `test_y2038_with_timerfd` -- not ported: a timer set past 2038 and read back by `timerfd_gettime`, which the crate does not keep
- `rustix:src/backend/libc/fs/syscalls.rs` `test_sizes` -- not ported: it holds `loff_t` to `u64` and rustix's `Timestamps` to libc's `[timespec; 2]`, a layout atomos never shares: `utimensat` hands the kernel libc's own `timespec`s made field by field from `fs::Timestamps`, and `copy_file_range` passes `i64` offsets, `loff_t`'s own type
- `rustix:src/backend/linux_raw/fs/dir.rs` `dir_iterator_handles_io_errors` -> `src/fs/directory.rs` `a_directory_removed_before_its_reading_answers_that_it_is_gone_once_then_ends` -- replaced: a read that fails is answered once with its error and the iterator then ends; upstream makes it fail by `dup2` of a file over the `Dir`'s private descriptor, which atomos's `Dir` does not expose, so the directory is removed instead and `ENOENT` (which upstream would swallow) is the error handed on
- `rustix:src/fs/constants.rs` `test_layouts` -- not ported: it holds rustix's `Stat` to libc's `stat` field by field and its mode, device and ID types to the kernel's; atomos's `Stat` is a structure of its own filled field by field from libc's (`From<libc::stat>` in `src/fs/status.rs`), so no layout is shared, and `src/fs/status.rs`'s `a_file_s_status_is_the_one_the_standard_library_reads` holds its values
- `rustix:src/net/addr.rs` `test_layouts` -- not ported: it holds rustix's `SocketAddrLen` to the size of `socklen_t` and of `msghdr`'s `msg_namelen`; the crate keeps no length type of its own, its calls take the C library's `socklen_t` and convert each length by `try_from` (`raw/net.rs`)
- `rustix:src/net/send_recv/msg.rs` `macro_hygiene` -- not ported: it tests the hygiene of the `cmsg_space!` and `cmsg_aligned_space!` macros, which the crate does not keep; control data is sized by `space` and `CONTROL`, whose layout `src/net/message.rs` `the_control_data_s_layout_is_the_kernel_s` holds to the kernel's
- `rustix:src/net/socket_addr_any.rs` `any_read` -> `src/net/address.rs` `an_address_is_read_from_its_bytes_and_no_longer_than_any_is` -- replaced: an address read back from its own bytes is the same address (an IPv4 address where rustix's is IPv6, whose round trip `an_ip_address_is_read_back_as_it_was_written` holds), and bytes longer than any address are refused
- `rustix:src/net/sockopt.rs` `test_sizes` -- not ported: it holds rustix's `Timeout` to the size of a `c_int`, which its backend casts it to; the crate's `Timeout` is never cast, `Timeout::raw` names the option by a `match`
- `rustix:src/net/types.rs` `test_sizes` -> `src/net/address.rs` `each_form_is_the_length_and_layout_of_the_kernel_s_structure` -- replaced in part: of its assertions only `SocketAddrStorage`'s size, the 128 bytes of `sockaddr_storage`, applies, which the atomos test holds with each address's length and layout; the others hold `Protocol`, `SocketType`, `SocketFlags`, `Option<Protocol>` and `UCred` to C integer sizes for transmutes and casts the crate does not make (its `UCred` is read field by field) and `xdp`'s structures, which it does not keep
- `rustix:src/event/epoll.rs` `test_epoll_layouts` -> `src/event/epoll.rs` `the_flags_and_the_event_are_the_kernel_s` -- replaced: atomos declares no `Event` of rustix's layout and hands the kernel libc's `epoll_event`, whose size (twelve bytes on x86-64) and number's offset this test holds to linux-raw-sys's, with the flags and the `EPOLL_CTL_*` operations
- `rustix:src/system.rs` `test_sysinfo_layouts` -- not ported: it holds rustix's own `Sysinfo` to libc's `struct sysinfo`, and atomos declares no `Sysinfo`, reading libc's itself; what it reads of it `src/system.rs`'s `the_memory_is_what_meminfo_says_in_bytes` and `the_swap_is_what_meminfo_says_in_bytes` hold to `/proc/meminfo`
- `rustix:src/backend/libc/time/types.rs` `test_types` -> `src/time.rs` `every_constant_is_the_kernel_s` -- replaced: upstream holds the flag sets' size to a C `int`, for its casts; the crate casts no flag set, converting each by value, and holds the flags' bits to the kernel's instead
- `rustix:src/timespec.rs` `test_negative_timestamps` -- not ported: tests `fix_negative_nsecs`, Apple's alone, which the crate does not keep (64-bit Linux alone, decision 0125)
- `rustix:src/timespec.rs` `test_sizes` -- not ported: holds `Secs` and `Nsecs` wide enough on every target; the crate's `Timespec` declares both fields `i64`, so the compiler holds it
- `rustix:src/timespec.rs` `test_to_timeval` -- not ported: tests `Timespec::to_timeval`, which the crate does not keep; its one `timeval`, a clock's step, is `stepped_by`'s, held by `src/time.rs`'s `a_step_back_is_whole_seconds_back_and_nanoseconds_forward`
- `rustix:src/timespec.rs` `test_fix_y2038` -- not ported: holds a 32-bit `time_t`, which no target of atomos has (64-bit Linux alone, decision 0125)
- `rustix:src/timespec.rs` `timespec_layouts` -- not ported: holds `Timespec`'s layout to `libc::timespec` for upstream's pointer casts; the crate converts field by field (`Timespec::raw`, `Timespec::of`) and casts none
- `rustix:src/timespec.rs` `test_against_kernel_timespec` -> `src/time.rs` `every_constant_is_the_kernel_s` -- replaced: the crate hands the kernel the C library's `timespec` and `itimerspec`, whose sizes it holds to `__kernel_timespec` and `__kernel_itimerspec`
- `rustix:src/ugid.rs` `test_sizes` -- not ported: holds `RawUid` and `RawGid` to `u32` and to `uid_t` and `gid_t`; the crate's `Uid` and `Gid` hold the `u32` that `libc::getuid` and its kin return, so the compiler holds it
- `rustix` documentation examples: 17 -- none ported as a doc test, each declined above: every one shows an item the crate does not keep, or is held by the test named

## Names

rustix's items that have another name here, each pair a line of `## Files`. Items declared inside a `bitflags!` invocation keep rustix's names, but for `PollFlags::ERR` and `PollFlags::RDHUP`, which are `PollFlags::ERROR` and `PollFlags::READ_HANG_UP` (`src/event/mod.rs`).

- `rustix:src/path/arg.rs` `Arg` -> `src/path.rs` `Argument`
- `rustix:src/path/arg.rs` `Arg::into_with_c_str` -> `src/path.rs` `Argument::with_c_str` -- a trait's method (see Notes 8)
- `rustix:src/path/arg.rs` `with_c_str` -> `src/path.rs` `with_bytes` -- private helper; atomos's `with_c_str` is the trait's method
- `rustix:src/backend/libc/fs/syscalls.rs` `statat` -> `src/raw/fs.rs` `fstatat` -- named for its call
- `rustix:src/backend/libc/fs/syscalls.rs` `accessat` -> `src/raw/fs.rs` `faccessat` -- named for its call
- `rustix:src/backend/libc/fs/syscalls.rs` `seek` -> `src/raw/fs.rs` `lseek` -- named for its call
- `rustix:src/backend/libc/fs/syscalls.rs` `getdents_uninit` -> `src/raw/fs.rs` `getdents64` -- named for its call
- `rustix:src/backend/libc/fs/syscalls.rs` `fcntl_getfl` -> `src/raw/fs.rs` `fcntl` -- one call taking its command
- `rustix:src/backend/libc/fs/syscalls.rs` `fcntl_setfl` -> `src/raw/fs.rs` `fcntl` -- one call taking its command
- `rustix:src/backend/libc/fs/syscalls.rs` `fcntl_add_seals` -> `src/raw/fs.rs` `fcntl` -- one call taking its command
- `rustix:src/backend/libc/fs/syscalls.rs` `lgetxattr` -> `src/raw/fs.rs` `getxattr` -- the `link` argument chooses
- `rustix:src/backend/libc/fs/syscalls.rs` `llistxattr` -> `src/raw/fs.rs` `listxattr` -- the `link` argument chooses
- `rustix:src/backend/libc/fs/syscalls.rs` `lsetxattr` -> `src/raw/fs.rs` `setxattr` -- the `link` argument chooses
- `rustix:src/backend/libc/fs/syscalls.rs` `lremovexattr` -> `src/raw/fs.rs` `removexattr` -- the `link` argument chooses
- `rustix:src/backend/libc/net/read_sockaddr.rs` `read_sockaddr_v4` -> `src/net/address.rs` `SocketAddrV4::try_from` -- the standard library's address read from a `SocketAddrAny`
- `rustix:src/backend/libc/net/read_sockaddr.rs` `read_sockaddr_v6` -> `src/net/address.rs` `SocketAddrV6::try_from`
- `rustix:src/backend/libc/net/write_sockaddr.rs` `encode_sockaddr_v4` -> `src/net/address.rs` `SocketAddrV4::encoded` -- the bytes the kernel reads, of the trait `SocketAddress`
- `rustix:src/backend/libc/net/write_sockaddr.rs` `encode_sockaddr_v6` -> `src/net/address.rs` `SocketAddrV6::encoded`
- `rustix:src/net/addr.rs` `SocketAddrArg` -> `src/net/address.rs` `SocketAddress` -- a safe sealed trait for an unsafe one
- `rustix:src/net/addr.rs` `SocketAddrArg::with_sockaddr` -> `src/net/address.rs` `SocketAddress::encoded` -- the address's bytes returned, no closure handed a pointer
- `rustix:src/net/socket_addr_any.rs` `SocketAddrAny::address_family` -> `src/net/address.rs` `SocketAddrAny::family`
- `rustix:src/net/socket.rs` `socket_with` -> `src/net/mod.rs` `socket_waiting` -- a `Waiting` in place of `SocketFlags`
- `rustix:src/net/socket.rs` `acceptfrom_with` -> `src/net/mod.rs` `accept_from`
- `rustix:src/backend/libc/net/syscalls.rs` `accept_with` -> `src/raw/net.rs` `accept4` -- named for the call it makes
- `rustix:src/backend/libc/net/syscalls.rs` `acceptfrom_with` -> `src/raw/net.rs` `accept4_from`
- `rustix:src/net/send_recv/msg.rs` `sendmsg_addr` -> `src/net/message.rs` `sendmsg_to`
- `rustix:src/net/send_recv/msg.rs` `RecvMsg` -> `src/net/message.rs` `Received`
- `rustix:src/net/send_recv/msg.rs` `RecvMsg::bytes` -> `src/net/message.rs` `Received::full_length`
- `rustix:src/net/send_recv/msg.rs` `RecvMsg::address` -> `src/net/message.rs` `Received::from`
- `rustix:src/net/send_recv/msg.rs` `__cmsg_space` -> `src/net/message.rs` `space` -- `CMSG_SPACE`, crate-visible
- `rustix:src/net/sockopt.rs` `set_tcp_keepidle` -> `src/net/sockopt.rs` `set_tcp_keepalive_idle`
- `rustix:src/net/sockopt.rs` `tcp_keepidle` -> `src/net/sockopt.rs` `tcp_keepalive_idle`
- `rustix:src/net/sockopt.rs` `set_tcp_keepintvl` -> `src/net/sockopt.rs` `set_tcp_keepalive_interval`
- `rustix:src/net/sockopt.rs` `tcp_keepintvl` -> `src/net/sockopt.rs` `tcp_keepalive_interval`
- `rustix:src/net/sockopt.rs` `socket_acceptconn` -> `src/net/sockopt.rs` `socket_is_listening`
- `rustix:src/net/sockopt.rs` `set_ip_multicast_if_with_ifindex` -> `src/net/sockopt.rs` `set_ip_multicast_if` -- a card by its index and a source address; rustix's `set_ip_multicast_if` of an address alone is not kept
- `rustix:src/backend/libc/net/sockopt.rs` `set_tcp_keepidle` -> `src/net/sockopt.rs` `set_tcp_keepalive_idle`
- `rustix:src/backend/libc/net/sockopt.rs` `tcp_keepidle` -> `src/net/sockopt.rs` `tcp_keepalive_idle`
- `rustix:src/backend/libc/net/sockopt.rs` `set_tcp_keepintvl` -> `src/net/sockopt.rs` `set_tcp_keepalive_interval`
- `rustix:src/backend/libc/net/sockopt.rs` `tcp_keepintvl` -> `src/net/sockopt.rs` `tcp_keepalive_interval`
- `rustix:src/backend/libc/net/sockopt.rs` `socket_acceptconn` -> `src/net/sockopt.rs` `socket_is_listening`
- `rustix:src/net/types.rs` `AddressFamily::as_raw` -> `src/net/mod.rs` `AddressFamily::raw`
- `rustix:src/net/types.rs` `SocketAddrNetlink::pid` -> `src/net/netlink/mod.rs` `SocketAddrNetlink::port` -- a named field; rustix's struct is in its nested `pub mod netlink`
- `rustix:src/backend/libc/conv.rs` `ret_c_int` -> `src/raw/mod.rs` `checked` -- private on both sides
- `rustix:src/backend/libc/conv.rs` `ret_usize` -> `src/raw/mod.rs` `counted` -- private on both sides
- `rustix:src/backend/libc/conv.rs` `ret_owned_fd` -> `src/raw/mod.rs` `owned` -- private on both sides; safe, as `owned` checks the number itself
- `rustix:src/backend/libc/event/syscalls.rs` `epoll_create` -> `src/raw/event.rs` `epoll_create1`
- `rustix:src/backend/libc/event/syscalls.rs` `epoll_add` -> `src/raw/event.rs` `epoll_ctl` -- with `EPOLL_CTL_ADD`; one call for the three operations
- `rustix:src/backend/libc/event/syscalls.rs` `epoll_mod` -> `src/raw/event.rs` `epoll_ctl` -- with `EPOLL_CTL_MOD`
- `rustix:src/backend/libc/event/syscalls.rs` `epoll_del` -> `src/raw/event.rs` `epoll_ctl` -- with `EPOLL_CTL_DEL`
- `rustix:src/backend/libc/event/syscalls.rs` `epoll_wait` -> `src/raw/event.rs` `epoll_pwait2`
- `rustix:src/backend/libc/io/syscalls.rs` `fcntl_dupfd_cloexec` -> `src/raw/io.rs` `dup`
- `rustix:src/backend/libc/mount/syscalls.rs` `unmount` -> `src/raw/mount.rs` `umount2`
- `rustix:src/backend/linux_raw/pty/syscalls.rs` `unlockpt` -> `src/raw/pseudo_terminal.rs` `set_pseudo_terminal_lock` -- the lock set or cleared by its argument
- `rustix:src/backend/linux_raw/pty/syscalls.rs` `ptsname` -> `src/raw/pseudo_terminal.rs` `pseudo_terminal_number` -- the number, not the path
- `rustix:src/pty.rs` `openpt` -> `src/pseudo_terminal.rs` `open` -- opens, unlocks and reads the number in one
- `rustix:src/pty.rs` `ptsname` -> `src/pseudo_terminal.rs` `PseudoTerminal::path`
- `rustix:src/system.rs` `Uname::nodename` -> `src/system.rs` `nodename`
- `rustix:src/system.rs` `Uname` -> `src/system.rs` `Names` -- a structure of each name's bytes before their NUL, read once, where rustix keeps libc's `struct utsname` behind methods
- `rustix:src/system.rs` `Uname::sysname` -> `src/system.rs` `Names::system`
- `rustix:src/system.rs` `Uname::domainname` -> `src/system.rs` `Names::domain`
- `rustix:src/clockid.rs` `ClockId::ProcessCPUTime` -> `src/time.rs` `ClockId::ProcessCpuTime` -- named by the Rust API guidelines' case, and the clock of the process its `Pid` names, where rustix's is the calling process's
- `rustix:src/clockid.rs` `ClockId::ThreadCPUTime` -> `src/time.rs` `ClockId::ThreadCpuTime` -- named by the Rust API guidelines' case, and the clock of the thread its `Pid` names, where rustix's is the calling thread's
- `rustix:src/thread/id.rs` `set_thread_groups` -> `src/thread.rs` `setgroups` -- named for the C library's call it makes, which sets every thread's groups
- `rustix:src/backend/libc/process/syscalls.rs` `setpriority_process` -> `src/raw/process.rs` `setpriority` -- the one `which` atomos takes, `PRIO_PROCESS`
- `rustix:src/backend/libc/thread/syscalls.rs` `setgroups_thread` -> `src/raw/thread.rs` `setgroups` -- the C library's `setgroups(3)`, every thread's
- `rustix:src/process/prctl.rs` `dumpable_behavior` -> `src/process.rs` `dumpable` -- a `bool` for `DumpableBehavior`
- `rustix:src/process/prctl.rs` `set_dumpable_behavior` -> `src/process.rs` `set_dumpable`
- `rustix:src/process/priority.rs` `setpriority_process` -> `src/process.rs` `set_nice` -- one thread's nice value, by its ID
- `rustix:src/thread/sched.rs` `sched_getcpu` -> `src/thread.rs` `processor`

## Not taken

What of rustix's `src/` neither this crate nor atomos-syscall-process
follows, a unit each of `ci/adopted/rustix.units`, and why.

- `rustix:src/bitcast.rs` -- the macros rustix casts its own flag types with; the calls taken are written over the C library's constants, each flag set a `bitflags` type of the crate's, with no cast to make
- `rustix:src/buffer.rs` -- the `Buffer` trait rustix's reading calls are generic over; the calls taken read into a `&mut [u8]` the kernel is told the length of (SC-3)
- `rustix:src/check_types.rs` -- the macros rustix checks its types' layouts against libc's with; the calls taken use the C library's own types, and each structure of the kernel's the crate declares is held to `linux-raw-sys` by its tests
- `rustix:src/cstr.rs` -- the `cstr!` macro; a C string here is core's `CStr`, a literal written `c"..."`
- `rustix:src/ffi.rs` -- re-exports of core's C types, kept by rustix for compatibility; core's are named directly, and atomos owes upstream no compatibility (decision 0149)
- `rustix:src/io_uring/` -- io_uring, refused: its operations run past the seccomp filter (atomos-confinement's table of system calls)
- `rustix:src/ioctl/` -- rustix's generic `ioctl` interface; each `ioctl` atomos makes is a typed call of its own in `raw`, its request number made from its structure's size
- `rustix:src/kernel_sigset.rs` -- the kernel's signal set for rustix's raw system calls; this crate calls the C library, whose `sigset_t` its signal calls take
- `rustix:src/lib.rs` -- rustix's root; the crate's root is atomos's own (`src/lib.rs`)
- `rustix:src/maybe_polyfill/` -- the standard library's items for builds without it; atomos builds with the standard library
- `rustix:src/mm/` -- memory maps, their protection and advice; atomos maps memory through one call of its own, atomos-syscall-process's (`src/raw/mapping.rs`), each use a kind of its own (SC-19 there), where rustix's `mm` leaves every access to its caller's `unsafe`; a memory file a program fills is written and read by `pwrite(2)` and `pread(2)` through the standard library (atomos-picture-loader's `memory`), which needs no `unsafe` (CONTRIBUTING §3); `src/memory.rs` lays a file's pages locked and asked over that one call
- `rustix:src/msan.rs` -- MemorySanitizer's annotations of rustix's raw system calls; this crate calls the C library, which the sanitizer sees itself
- `rustix:src/not_implemented.rs` -- rustix's documentation of what it does not implement; no code, and what this crate does not make its own documentation says
- `rustix:src/param/` -- `sysconf` and the auxiliary vector; the page size is a `sysconf` call of atomos's own, in atomos-syscall-process's `raw/memory.rs`, and nothing of atomos reads the auxiliary vector
- `rustix:src/pipe.rs` -- pipes, `splice` and `tee`; a pipe atomos needs is the standard library's `std::io::pipe`
- `rustix:src/prctl.rs` -- rustix's `prctl` helpers; each `prctl` atomos makes is a call of its own, in `raw/thread.rs` here and `raw/process.rs` of atomos-syscall-process
- `rustix:src/runtime_5edd8d90a46b646a.rs` -- the interface for runtimes in place of a C library, such as Origin; atomos runs on the C library (decision 0125)
- `rustix:src/shm.rs` -- POSIX shared memory; memory shared between processes is a memory file (`fs::memfd_create`) handed over a socket, which no name under `/dev/shm` reaches
- `rustix:src/types.rs` -- platform types rustix copied from libc; libc's own are named
- `rustix:src/utils.rs` -- rustix's internal helpers; the calls taken are written over the C library without them
- `rustix:src/weak.rs` -- weak linkage to symbols an older C library lacks; atomos links one known C library, glibc (decision 0125)

## Files

- `rustix:src/backend/libc/conv.rs` -> `src/raw/mod.rs` -- a call's return turned into a value or the `Errno` it failed with by `checked`, `counted` and `owned` (rustix's `ret_c_int`, `ret_usize` and `ret_owned_fd`), with `returned`, `checked_long` and `owned_long` for the POSIX threads' and `syscall(2)`'s returns, and `zeroed` over the `Zeroable` trait in place of rustix's uninitialised buffers; rustix's argument converters (`c_str`, `borrowed_fd`, `no_fd`, `owned_fd`) and its other `ret_*` kinds not kept, each call converting its own arguments under the preconditions SC-1 to SC-19 named once here; atomos-syscall-process's `src/raw/mod.rs` keeps those its own calls need: one backend, the C library on Linux, every `unsafe` in one module under named preconditions (decision 0125)
- `rustix:src/backend/libc/event/epoll.rs` -> `src/event/epoll.rs` -- `EventFlags` names `IN` and `OUT` alone and keeps every bit the kernel answers; `CreateFlags` not kept, the instance always made with `EPOLL_CLOEXEC`: atomos watches level-triggered for reading and writing only, and no descriptor of atomos's is inherited by a program it starts (decision 0125)
- `rustix:src/backend/libc/event/poll_fd.rs` -> `src/event/mod.rs` -- `PollFd` keeps `new` and `revents` alone and holds atomos-syscall-process's `event::PollFd`, the one wrapper's, which borrows its file from `new`; `PollFlags` is a `u16` naming `IN`, `OUT`, `ERROR`, `HUP`, `NVAL`, `PRI` and `READ_HANG_UP` (rustix's `ERR` and `RDHUP`), without the `RDNORM`, `WRNORM`, `RDBAND` and `WRBAND` atomos never asks for: only what atomos's callers wait for, on Linux alone, named for what they are (decision 0125)
- `rustix:src/backend/libc/event/syscalls.rs` -> `src/raw/event.rs` -- `eventfd`, `epoll_create1`, `epoll_ctl` and `epoll_pwait2` alone, each one C library call, `ppoll` atomos-syscall-process's `src/raw/event.rs`, the one: `epoll_add`, `epoll_mod` and `epoll_del` are one `epoll_ctl` taking the operation, the wait is always `epoll_pwait2(2)` with a nanosecond timeout where rustix falls back to `epoll_wait(2)`'s milliseconds without its `linux_5_11` feature, the events are libc's `epoll_event` rather than rustix's own `Event`, eventfd(2) is glibc's wrapper rather than `syscall(SYS_eventfd2)`, and the counts the kernel answers are bounded by the slices' lengths; kqueue, `select`, event ports, `pause` and the y2038 conversions not kept: the calls atomos makes, on glibc and Linux 6.12 alone (decision 0125)
- `rustix:src/backend/libc/event/types.rs` -> `src/event/mod.rs` -- `EventfdFlags` of `NONBLOCK` and `CLOEXEC` alone, of the C library's constants, without `SEMAPHORE` and without `const _ = !0`: the two flags atomos's counters are made with, and no bit the crate does not name (decision 0125)
- `rustix:src/backend/libc/fs/inotify.rs` -> `src/fs/inotify.rs` -- `CreateFlags` and `WatchFlags` with the constants atomos names (`CLOEXEC`, `NONBLOCK`; nine `IN_*` events), without upstream's `const _ = !0` and without `ReadFlags`, no event being read back through this crate: only what atomos's callers watch for (decision 0125)
- `rustix:src/backend/libc/fs/syscalls.rs` -> `src/raw/fs.rs` -- the calls atomos's `fs` makes, each one C library call (glibc's wrapper, `syscall(2)` for `getdents64`) under a `SAFETY` comment naming its preconditions, its result read through `raw`'s `checked`, `counted` and `owned`; the `l*xattr` forms folded into their calls by a `link` argument and the `fcntl` commands into one `fcntl`, every structure the kernel writes zeroed first (`raw::zeroed`), and no weak symbol, raw-syscall fallback, old-kernel emulation or other platform's branch; `fanotify_init`, `fanotify_mark`, `name_to_handle_at` and the `ioctl`s `FICLONERANGE`, `FS_IOC_FIEMAP`, `FBIOPUT_CON2FBMAP`, `VT_OPENQRY` and `FIONREAD` atomos's own: rustix adopted on its libc backend alone, for Linux and glibc, each `unsafe` call in `raw` (decision 0125); its `openat`, `openat2`, `mkdirat`, `linkat`, `unlinkat`, `renameat2`, `fstatfs` and `syncfs`, and `fcntl`'s `F_GET_SEALS`, are atomos-syscall-process's `src/raw/file.rs` (decision 0200)
- `rustix:src/backend/libc/fs/types.rs` -> `src/fs/flags.rs` -- the flag sets atomos passes (`OFlags`, `Mode`, `AtFlags`, `ResolveFlags`, `Access`, `MemfdFlags`, `SealFlags`, `FallocateFlags`) each with the constants it names, `FileType`, and `Advice` cut to `DontNeed` and mapped to its constant by `Advice::raw`; `Mode` keeps the permission bits alone (`const _ = 0o7777`, upstream every bit), `FileType::Unknown` is no bits (upstream `S_IFMT`), and no `From` conversion of a raw mode, no `RawMode`, `Dev`, `CloneFlags`, `CopyfileFlags`, `RenameFlags`, `StatVfsMountFlags` or `FlockOperation`: only what atomos calls, over libc's constants for Linux alone (decision 0125)
- `rustix:src/backend/libc/fs/types.rs` -> `src/fs/status.rs` -- `Stat`, `StatFs` and `StatVfs` made structures of atomos's own holding the fields its callers read, filled field by field from libc's (`From<libc::stat>`, `From<libc::statvfs>`), where upstream names libc's `stat` and `statfs` themselves; `StatFs` keeps `f_type` and `f_fsid` as two words, `StatVfs` its room counts, `f_files` and `f_ffree` with `f_flag` read as `mount::MountFlags`, and no `f_favail`: a caller sees only fields of meaning on Linux, no padding of glibc's (decision 0125)
- `rustix:src/backend/libc/io/syscalls.rs` -> `src/raw/io.rs` -- `read`, `pread`, `fcntl_getfd`, `fcntl_setfd` and `dup` (rustix's `fcntl_dupfd_cloexec`) kept, `read` and `pread` over a borrowed slice with no `READ_LIMIT` of their own, `pread`'s offset an `i64` the caller checked (`io::kernel_offset`); the descriptor-number calls `fcntl_getfd_number`, `fcntl_setfd_number` and `inherited`, and `ioctl_written` over the `Written` trait, in place of rustix's generic `ioctl`, are atomos's own; `write`, the other positioned and the vectored reads and writes, `close`, `dup2` and `dup3` not kept: atomos's callers read and write through the standard library -- `pread` the whole copy's, where `splice(2)` refuses its source or its target, made again where a signal interrupts it --, Linux caps one read at `MAX_RW_COUNT` itself, and each `ioctl` is a request the crate names (decision 0125, SC-7)
- `rustix:src/backend/libc/mount/syscalls.rs` -> `src/raw/mount.rs` -- `mount` kept line for line over a plain `c_ulong` of flags, and `unmount` as `umount2`; of the new mount API, `fsopen`, `fsconfig`, `fsmount` and `move_mount` made through `syscall(2)`, which glibc 2.41 wraps none of, for the document store's views (decision 0334), and `open_tree` and `fspick` not kept: atomos opens no tree and picks no mount's context (decision 0125)
- `rustix:src/backend/libc/mount/types.rs` -> `src/mount.rs` -- `MountFlags` names `RDONLY`, `NOSUID`, `NODEV`, `NOEXEC` and `STRICTATIME` and retains no other bit, `MountPropagationFlags` `PRIVATE` and `REC`, `UnmountFlags` `DETACH` and `NOFOLLOW`; the bind, move and remount bits are each a function's own, not flags, and of the new mount API's flag sets only `MountAttributes` (`MOUNT_ATTR_RDONLY`, `NOSUID`, `NODEV`, `NOEXEC`) kept, the others each a function's own fixed bits: a flag set can make no other call of `mount` than the one named, and atomos uses no other mount options (decision 0125)
- `rustix:src/backend/libc/net/addr.rs` -> `src/net/address.rs` -- `SocketAddrUnix` alone, held as its family and the path's bytes with their NUL rather than a `sockaddr_un`, made by `new` and `new_abstract_name` and never read back (no `path`, `path_bytes`, `abstract_name` or `new_unnamed`), a path that fills all 108 bytes of `sun_path` refused with `NAMETOOLONG` where rustix takes it without its NUL, and no `SocketAddrStorage` or `offsetof_sun_path`, the layout being Linux's alone: an address is the bytes the kernel reads, and atomos makes a Unix address only to bind, connect and send to (decision 0125)
- `rustix:src/backend/libc/net/read_sockaddr.rs` -> `src/net/address.rs` -- `read_sockaddr_v4` and `read_sockaddr_v6` alone, made the `TryFrom<SocketAddrAny>` of the standard library's addresses and read by safe code from the bytes, another family or too short a form answered `INVAL` where rustix answers `AFNOSUPPORT` and asserts the length, IPv6's flow information read in the machine's order as the standard library hands it over where rustix swaps it from the network's; no Unix, netlink or XDP address read back, so 1.1.7's change for a Unix path that fills `sun_path` reaches nothing here: an address is read from whatever bytes a caller hands `SocketAddrAny::read`, and atomos reads back only IP addresses (SC-6, decision 0125)
- `rustix:src/backend/libc/net/send_recv.rs` -> `src/net/message.rs` -- `SendFlags` of `DONTWAIT` and `NOSIGNAL` alone, of the C library's constants, and no `ReturnFlags` (a receive's `MSG_CTRUNC` is `Received::descriptors_cut`): the two flags atomos's sends take (decision 0125)
- `rustix:src/backend/libc/net/send_recv.rs` -> `src/net/mod.rs` -- `RecvFlags` of `DONTWAIT`, `TRUNC` and `PEEK` alone, of the C library's constants, without `CMSG_CLOEXEC`, which every `recvmsg` here sets itself: the flags atomos's receives take, and every descriptor received closed on exec (decision 0125)
- `rustix:src/backend/libc/net/sockopt.rs` -> `src/net/sockopt.rs` -- the options atomos sets and reads, each merged with `net::sockopt`'s function of the same option into one that makes its call, its value its own type (`Duration`, `Option<Errno>`, a `UCred` whose `pid` is an `Option<Pid>`), a zero keepalive span or user timeout refused before the call, a linger of whole seconds with a part of a second dropped where rustix rounds it up, a congestion control's name over 15 bytes refused and one the kernel wrote without its NUL or outside UTF-8 answered `INVAL` where rustix asserts and unwraps; the generic `getsockopt` and `setsockopt` are `raw::net`'s; `SO_BINDTODEVICE`, `SO_TIMESTAMPNS`, `SO_PEERGROUPS`, `SO_PEERPIDFD` and `UDP_GRO` atomos's own: one backend, the options atomos's services use, and a peer outside the reader's PID namespace said as no process, where rustix's `UCred` holds the kernel's process nought in a `NonZeroI32` (decision 0125); forwarded: https://github.com/bytecodealliance/rustix/issues/1698
- `rustix:src/backend/libc/net/sockopt.rs` -> `src/raw/net.rs` -- `getsockopt` and `setsockopt` of a value of the option's type, bounded by the marker trait `OptionValue` of the C types an option takes, zeroed before the call and with no assertion on the length the kernel wrote back; the byte, group and descriptor forms atomos's own: the one place a socket option's value is handed to the kernel, its `unsafe` under SC-4 (decision 0125)
- `rustix:src/backend/libc/net/syscalls.rs` -> `src/raw/net.rs` -- the calls atomos makes (`socket`, `socketpair`, `bind`, `connect`, `listen`, `shutdown`, `accept4`, `getsockname`, `send`, `sendto`, `sendmsg`, `recvmsg`), each taking an address as its bytes and their length rather than a `SocketAddrArg` closure, `accept` made by `accept4` with the caller's flags, `send` always with `MSG_NOSIGNAL`, a datagram's `recv` and `recvfrom` made by `recvmsg` without control data, whose returned flags say a cut (`MSG_TRUNC`), which `recvfrom(2)` cannot, `recvmsg` always with `MSG_CMSG_CLOEXEC` and room for one `SCM_RIGHTS` message of 253 descriptors, each owned once, and no `recv`, `connect_unspec`, `getpeername` or `MMsgHdr`'s `sendmmsg`; `sendmsg` of many parts, `recvmmsg`, the socket filters and `getaddrinfo` atomos's own: one call into the C library each, its `unsafe` under the SAFETY conditions `raw` names (decision 0125)
- `rustix:src/backend/libc/net/write_sockaddr.rs` -> `src/net/address.rs` -- `encode_sockaddr_v4` and `encode_sockaddr_v6` made `SocketAddress::encoded` of the standard library's addresses, written field by field into bytes rather than into a `sockaddr_in` or `sockaddr_in6`, IPv6's flow information in the machine's order where rustix writes it in the network's: an address is handed to the kernel as the bytes it reads, no C structure made, so no padding is left unwritten (decision 0125)
- `rustix:src/backend/libc/process/syscalls.rs` -> `src/raw/fs.rs` -- only `chdir` and `chroot`, each the C library's call as upstream makes it, under a `SAFETY` comment and through `raw::checked`: the two calls of that file that are about the file system, beside the others in `src/raw/process.rs` (decision 0125)
- `rustix:src/backend/libc/process/syscalls.rs` -> `src/raw/process.rs` -- the pidfd calls but `pidfd_open` and the wait, `pivot_root`, `setsid` and `setpriority` alone, each over the C library's wrapper or `syscall(2)` with raw integers in and `Errno` out (`checked`, `owned_long`); `_waitid_pidfd` not kept here, the wait by a pidfd made by atomos-syscall-process's one `waitid` with `P_PIDFD`, and its `kill`, `waitid`, `umask`, `prlimit`, `pidfd_open` and the process group's calls (`setpgid`, `getpgid`, `getpgrp`) are atomos-syscall-process's `src/raw/process.rs`; `chdir` and `chroot` are in `src/raw/fs.rs`; the IDs, `sched_setscheduler`, `sched_getscheduler`, `sched_getparam`, `execv`, `execve` (through `libc::execve`), glibc's `pidfd_getpid` (declared by hand) and the signal set's calls beside them are atomos's own: the calls atomos makes, on Linux with glibc alone, every one safe behind its typed caller (decision 0125)
- `rustix:src/backend/libc/system/syscalls.rs` -> `src/raw/system.rs` -- `sethostname` and `setdomainname` follow rustix's, over the C library's wrappers; `uname` and `sysinfo` are written here, as rustix has them, over buffers zeroed in place of rustix's uninitialised ones and with the C library's failure returned rather than ignored, and `adjtimex`, `page_size` (`sysconf(_SC_PAGESIZE)`) and `io_uring_setup`, which asks only whether the kernel makes an instance, are written here too; `finit_module`, `sync`, `reboot` and the device-mapper's `ioctl` are taken from atomos-init's system calls, not from rustix's `finit_module` and `reboot`; `init_module` and `delete_module` not kept: the calls PID 1, the build sandbox and atomos's services make, on glibc alone (decision 0125)
- `rustix:src/backend/libc/thread/syscalls.rs` -> `src/raw/process.rs` -- `sched_setaffinity` and `sched_getaffinity` alone, through `syscall(2)` over a mask of the caller's words rather than the C library's wrappers over a whole `cpu_set_t`, `sched_getaffinity` handing back the bytes the kernel wrote: the C library's wrapper answers nought and hides how much of the mask the kernel filled, and atomos reads processors by number from it (decision 0125)
- `rustix:src/backend/libc/thread/syscalls.rs` -> `src/raw/thread.rs` -- `capget` and `capset` of the calling thread alone over two words of three `u32`s each, rather than `linux-raw-sys`'s structures with a process's ID; `gettid` by the C library's own `gettid` rather than a weak symbol or `syscall(2)`; `sched_getcpu` answering its failure rather than asserting it away; `setgroups_thread`'s raw call made the C library's `setgroups(3)`, which sets every thread's groups; `prctl` and `set_name` beside them follow `src/thread/prctl.rs`; `unshare` is atomos-syscall-process's `src/raw/thread.rs`: the calls atomos makes, on glibc alone, with no `linux-raw-sys` in the build, and a sandbox that leaves its groups leaves them whole (decision 0125)
- `rustix:src/backend/libc/time/syscalls.rs` -> `src/raw/time.rs` -- `clock_gettime`, `timerfd_create` and `timerfd_settime` alone, over the C library's types and calls with no 32-bit `time_t` or Apple path, `clock_gettime` answering its failure rather than unwrapping it and `timerfd_settime` asking no setting before; `clock_adjtime` and the zeroed `timex` it is made with are atomos's own: the calls atomos makes, on 64-bit Linux with glibc alone (decision 0125)
- `rustix:src/backend/libc/time/types.rs` -> `src/time.rs` -- `TimerfdClockId`, `TimerfdFlags`, `TimerfdTimerFlags`; the clock id without `RealtimeAlarm` and without discriminants, mapped to the C library's number by `timerfd_create`, the flag sets without the bits they do not name, and the `LibcItimerspec` casts gone, a setting converted field by field into `libc::itimerspec`: only the clocks and flags atomos uses, and no layout cast between a type of the crate's and the C library's (decision 0125)
- `rustix:src/backend/linux_raw/fs/dir.rs` -> `src/fs/directory.rs` -- its getdents64 reader, on the C library's `syscall(2)` instead of linux_raw's own system call; the entries taken apart from the bytes by safe code (`DirEntry::read`), which stops at the first record that is none where upstream asserts and unwraps, and is fuzzed; a `DirEntry` keeps the name, the type (`file_type` `None` for `DT_UNKNOWN`) and the position after it (`d_off`, `position_after`), one 32 KiB buffer a read, no `rewind`, `seek`, `stat`, `statfs`, `statvfs` or `chdir` of a `Dir` -- a reading is made anew at a position (`Dir::from_position`) --, no retry on `EINTR`, the directory opened read-only by `.` whatever the caller's flags, and `ENOENT` of a directory removed while it is read handed on once where upstream ends the listing silently: a reader of bytes the kernel wrote holds no record past them, and a listing cut short by its directory's removal is not told as whole (decision 0125); not-forwarded: waits for the owner
- `rustix:src/backend/linux_raw/pty/syscalls.rs` -> `src/raw/pseudo_terminal.rs` -- `TIOCSPTLCK` and `TIOCGPTN` as linux_raw's `unlockpt` and `ptsname` make them, through the C library's `ioctl` rather than a raw system call, the lock set or cleared (`set_pseudo_terminal_lock`) and the number returned as a number (`pseudo_terminal_number`) rather than a `/dev/pts/` path; the libc backend calls the C library's `unlockpt(3)` and `ptsname_r(3)`, which atomos does not call: the two requests are all `pseudo_terminal::open` needs of the multiplexer it opened itself, on one backend (decision 0125)
- `rustix:src/clockid.rs` -> `src/time.rs` -- `ClockId` cut to `Realtime`, `Monotonic` and `Boottime`, its processor-time clocks made those of any process or thread by its ID as the kernel encodes them (`MAKE_PROCESS_CPUCLOCK`, `MAKE_THREAD_CPUCLOCK`) beside a profiling clock of atomos's own (`ProcessProfiling`), mapped to the C library's number by a function rather than by `#[repr]` discriminants; `DynamicClockId`, its descriptor clocks and `TryFrom<clockid_t>` not taken: the clocks atomos reads, the CI's runner reading another process's processor time and limits checked against the profiling clock (decision 0125)
- `rustix:src/event/epoll.rs` -> `src/event/epoll.rs` -- `create` takes no flags and always makes the instance close-on-exec, `add` and `modify` take one `Event` of flags and a `u64` number in place of rustix's `EventData` union and flags, and `wait` fills an `Events` of its own, reused from wait to wait, in place of a generic `Buffer`; the wait is by `epoll_pwait2(2)`, its timeout to the nanosecond: atomos's own, as no atomos event carries a pointer, a timer's wait must not round to milliseconds (measurement 0137), and no descriptor of atomos's is inherited (decision 0125)
- `rustix:src/event/eventfd.rs` -> `src/event/mod.rs` -- `eventfd` hands the raw call its flags' bits rather than the typed set, and answers `Errno` where rustix answers `io::Result`: the raw module takes the C library's integers, each call converted by the safe module beside it (decision 0125)
- `rustix:src/event/poll.rs` -> `src/event/mod.rs` -- `poll` hands its descriptors to atomos-syscall-process's `event::poll`, the one wrapper of `ppoll(2)`, which copies them into a vector of the C library's `pollfd` and back rather than casting `PollFd`s, and takes atomos's `time::Timespec`; the wait held to its timeout through signals is that crate's `event::uninterrupted`: no pointer cast of a type not declared `repr(transparent)`, one call on Linux, and one wrapper beneath the CI's driver and the product (decision 0125, decision 0200)
- `rustix:src/fs/abs.rs` -> `src/fs/mod.rs` -- `open` alone, as `openat` at `CWD` rather than the C library's `open`: one call for every open by name (decision 0125)
- `rustix:src/fs/abs.rs` -> `src/fs/status.rs` -- `stat`, `statfs` and `statvfs` alone, `stat` as `statat` at `CWD`; `chmod`, `lstat`, `readlink`, `rename`, `unlink`, `rmdir`, `link`, `symlink`, `mkdir`, `access` and `chown` not kept, their callers naming `CWD` to the `*at` forms: only the calls atomos makes (decision 0125)
- `rustix:src/fs/at.rs` -> `src/fs/mod.rs` -- `openat`, `mkdirat`, `mknodat`, `symlinkat`, `readlinkat`, `linkat`, `unlinkat`, `accessat` and `utimensat`, over a sealed `Directory` taken by reference, so that no owned descriptor is dropped before the call, and `CWD` a value of its own, not a borrowed descriptor; `readlinkat` reads into one buffer of `PATH_MAX` and a byte and refuses a target that fills it (`NAMETOOLONG`) where upstream grows a reused `Vec` until the target fits, and `utimensat` hands the kernel libc's two `timespec`s made from `Timestamps`; `openat`, `mkdirat`, `mknodat`, `linkat` and `unlinkat` made through atomos-syscall-process's `file`, and `renameat`, `renameat_with`, `chmodat`, `chownat`, `mkfifoat`, `fclonefileat`, `readlinkat_raw`, `UTIME_NOW` and `UTIME_OMIT` not kept: only the calls atomos makes, each call made once beneath the CI's driver (decisions 0125, 0200)
- `rustix:src/fs/at.rs` -> `src/fs/status.rs` -- `statat`, by `fstatat(2)` into libc's `stat` read into atomos's own `Stat`, with no `statx` fallback for 32-bit targets: Linux on 64-bit x86 alone, glibc's `fstatat` (decision 0125)
- `rustix:src/fs/constants.rs` -> `src/fs/flags.rs` -- the re-export of the backend's types (`pub use backend::fs::types::*`) made the types' own declarations in this file, and `FileType`'s `is_*` methods not kept: one backend, nothing to re-export, and callers compare the variants (decision 0125)
- `rustix:src/fs/copy_file_range.rs` -> `src/fs/descriptor.rs` -- both offsets required (`&mut u64`) where upstream takes `Option`, each checked to fit an `i64` before the call (`INVAL`) where upstream casts it silently and leaves the refusal to the kernel, and the C library's `copy_file_range` instead of a `syscall!` fallback: every copy atomos makes names its offsets, and glibc has the call (decision 0125)
- `rustix:src/fs/fadvise.rs` -> `src/fs/descriptor.rs` -- the length an `Option<u64>` (none or nought for the rest of the file) where upstream takes `Option<NonZeroU64>`, the offset and length checked to fit an `i64` (`INVAL`), and the C library's `posix_fadvise64` with its returned error number taken as the `Errno`: only `DontNeed` is told, on Linux alone (decision 0125)
- `rustix:src/fs/fcntl.rs` -> `src/fs/descriptor.rs` -- `fcntl_getfl` and `fcntl_setfl`, each the public function and its backend's made one, through one `raw::fs::fcntl`; `fcntl_lock` not kept: a lock on a file is atomos-syscall-process's `locked`, by `flock(2)` (decisions 0125, 0200)
- `rustix:src/fs/fcntl.rs` -> `src/fs/mod.rs` -- `fcntl_add_seals` and `fcntl_get_seals`, each the public function and its backend's made one, through one `raw::fs::fcntl` but `fcntl_get_seals`, which hands on atomos-syscall-process's `file::get_seals`, beside the mapping its seals judge, defined in the module `fs` itself: the path at which Clippy's table refuses the first everywhere but in `memfd_sealed`, which writes a sealed memory file once (archreview-r113 R113-8)
- `rustix:src/fs/fd.rs` -> `src/fs/descriptor.rs` -- `seek`, `fallocate`, `syncfs`; `seek` takes `SeekFrom`'s three forms atomos uses and `fallocate` its offsets checked to fit an `i64` (`INVAL`) where upstream casts silently, through `lseek64` and `fallocate64`; `syncfs` made by atomos-syscall-process's `file::syncfs`, and `tell`, `fchmod`, `fchown`, `futimens`, `fsync`, `fdatasync`, `ftruncate` and `flock` not kept: only the calls atomos makes, each made once beneath the CI's driver (decisions 0125, 0200)
- `rustix:src/fs/fd.rs` -> `src/fs/mod.rs` -- `Timestamps` alone, its two fields atomos's `time::Timespec`, handed to the kernel as libc's `timespec`s rather than by its own layout: no layout shared with the C library to hold (decision 0125)
- `rustix:src/fs/fd.rs` -> `src/fs/status.rs` -- `fstat`, `fstatfs`, `fstatvfs`, into atomos's own `Stat`, `StatFs` and `StatVfs`; `fstatfs` made by atomos-syscall-process's `file::fstatfs`: the fields atomos reads alone, each call made once beneath the CI's driver (decisions 0125, 0200)
- `rustix:src/fs/inotify.rs` -> `src/fs/inotify.rs` -- `init` and `add_watch` alone; `remove_watch`, `Reader` and `Event` not kept, the events read through the descriptor by the caller (`io::read`): only the calls atomos makes (decision 0125)
- `rustix:src/fs/ioctl.rs` -> `src/fs/descriptor.rs` -- `ioctl_blksszget` and `ioctl_ficlone` alone, through `raw`'s typed requests (`ioctl_int`, `ioctl_ficlone`) rather than rustix's generic `ioctl` interface, and `ioctl_blkpbszget`, `ext4_ioc_resize_fs`, `ioctl_getflags` and `ioctl_setflags` not kept; `ioctl_ficlonerange`, `ioctl_fiemap`, `ioctl_fbioput_con2fbmap` and `ioctl_vt_openqry` atomos's own: each `ioctl` atomos makes is a typed call of its own (decision 0125)
- `rustix:src/fs/makedev.rs` -> `src/fs/mod.rs` -- `major` and `minor` as `const fn`s of libc's own, without the backend's per-platform arithmetic, and no `makedev`: Linux and glibc alone, and no caller makes a device number (decision 0125)
- `rustix:src/fs/memfd_create.rs` -> `src/fs/descriptor.rs` -- the C library's `memfd_create` called directly, without the backend's `weak_or_syscall!` fallback: glibc has the call (decision 0125)
- `rustix:src/fs/openat2.rs` (listed by atomos-syscall-process) -> `src/fs/mod.rs` -- the typed interface, of `OFlags`, `Mode` and `ResolveFlags`, kept; the `open_how` built from their bits and handed to atomos-syscall-process's `file::openat2`, which makes the call: one call, made once, beneath the CI's driver (decision 0200)
- `rustix:src/fs/seek_from.rs` -> `src/fs/flags.rs` -- `SeekFrom` cut to `Data`, `Hole` and `End`, without `Start`, `Current` and the standard library's stability attributes: the seeks atomos makes, a sparse file's data and holes and a DMA-BUF's size (decision 0125)
- `rustix:src/fs/statx.rs` -> `src/fs/flags.rs` -- `StatxFlags` and `StatxAttributes` naming every bit of the kernel's `struct statx`, without `const _ = !0`: a bit no name has kept as the kernel set it (decision 0125, roadmap M24.31)
- `rustix:src/fs/statx.rs` -> `src/fs/status.rs` -- `statx` and `Statx`, every field of the kernel's `struct statx` typed (roadmap M24.31), filled from libc's `statx`, without the `compat` fallback for kernels before 4.11 and without `StatxTimestamp`: Linux 6.12 and glibc alone (decision 0125)
- `rustix:src/fs/xattr.rs` -> `src/fs/xattr.rs` -- every answer read whole into a `Vec` (asked its length, read, asked again on `ERANGE`, at most eight times) and a list split into its names, where upstream reads into the caller's buffer and asks the length by `*_query`; `setxattr` and `lsetxattr` with no flags, the `f*xattr` forms read whole as the others (roadmap M24.31), and `XattrFlags` and the queries not kept: no caller sizes a buffer, and a buffer of no length reads empty since rustix 1.1.6 (decision 0125)
- `rustix:src/io/dup.rs` -> `src/io.rs` -- `dup` makes its copy by `fcntl(F_DUPFD_CLOEXEC)`, closed on `exec`, where rustix's `dup(2)` makes one that is inherited; `dup_at_slot`, a copy at exactly a number or refused, is atomos's own; `dup2` and `dup3` not kept, as no `OwnedFd` is ever replaced in place: every descriptor of atomos's is close-on-exec and owned once (decision 0125)
- `rustix:src/io/errno.rs` (listed by atomos-syscall-process) -> `src/io.rs` -- `retry_on_intr` alone, its loop as rustix's, the rest of the file atomos-syscall-process's `src/errno.rs`: the retry is atomos-syscall's, beside the calls it repeats, and the error number beneath it (decision 0200)
- `rustix:src/io/fcntl.rs` -> `src/io.rs` -- `fcntl_getfd` and `fcntl_setfd` kept and `fcntl_dupfd_cloexec` made `dup`, the inherited `fcntl_dupfd` not kept, and `F_GETFD` named for a seccomp filter to compare with: the calls atomos makes, every copy close-on-exec (decision 0125; roadmap M21.6)
- `rustix:src/io/ioctl.rs` -> `src/fs/descriptor.rs` -- `ioctl_fionread` alone, through `raw::fs::ioctl_int`'s typed request rather than rustix's generic `ioctl` interface, answering the kernel's `int` as a `u32` where rustix widens it to a `u64`: each `ioctl` atomos makes is a typed call of its own (decision 0125)
- `rustix:src/io/read_write.rs` -> `src/io.rs` -- `read` alone, into a `&mut [u8]` rather than a generic `Buffer`: atomos reads into slices, and writes and the positioned and vectored calls through the standard library (decision 0125)
- `rustix:src/mount/fsopen.rs` -> `src/mount.rs` -- `fsopen`, `fsconfig_set_string`, `fsconfig_set_flag`, `fsconfig_create`, `fsmount` and `move_mount` made `move_mount_attach` kept, each over the crate's `Argument` and borrowed descriptors, the context and the mount always close-on-exec and their flags fixed; `fspick`, `fsconfig`'s binary, path and reconfigure commands and `move_mount`'s other flags not kept: the document store makes one file system's mount and attaches it, nothing more (decision 0334)
- `rustix:src/mount/mount_unmount.rs` -> `src/mount.rs` -- `mount`, `mount_bind`, `mount_move`, `mount_change` and `unmount` kept, each refusing with `Errno::INVAL` a flag this crate does not name before the kernel is asked; `mount_remount_bind`, a bind remounted with flags, is atomos's own, `mount_remount` not kept (no program of atomos remounts a file system with other options: the build's tmpfs is mounted once with its bound), and `mount_bind_recursive` not kept: a flag retained by `from_bits_retain` cannot turn a call into a bind, a move or a remount, and atomos binds no tree recursively (decision 0125)
- `rustix:src/mount/types.rs` -> `src/mount.rs` -- rustix's re-export of its backend's flag types; the types are declared in `src/mount.rs` itself: one backend, one module (decision 0125)
- `rustix:src/net/addr.rs` -> `src/net/address.rs` -- `SocketAddrArg`, an unsafe trait that hands a closure a pointer and a length, made `SocketAddress`, a safe trait sealed to this crate whose `encoded` returns the address's bytes, with no `SocketAddrOpaque`, `SocketAddrLen` or `call_with_sockaddr`; each address held as the bytes the kernel reads, and `SocketAddrAlg`, `SocketAddrLink` and PPPoE's `SocketAddrPppoe` (`sockaddr_pppox`) atomos's own: only the addresses of this crate are handed to the kernel, and no `unsafe` leaves `raw` (decision 0125)
- `rustix:src/net/send_recv/mod.rs` -> `src/net/mod.rs` -- `recv`, `recvfrom`, `send` and `sendto` over a byte slice rather than a `Buffer`, `send` and `sendto` taking no flags (`send` always `MSG_NOSIGNAL`), `recv` and `recvfrom` made as `recvmsg(2)` without control data, as rustix's are `recv(2)` and `recvfrom(2)`, and returning a `Came` -- the bytes put, the count the kernel returned and whether the buffer cut what came (`data_cut`, `MSG_TRUNC` in the flags the kernel returned) --, and `recvfrom`'s address read from bytes zeroed before the call, `None` where the kernel wrote none: the calls atomos's sockets make, a cut datagram said whether or not `MSG_TRUNC` was asked, a peer gone said by `EPIPE` alone (decision 0125)
- `rustix:src/net/send_recv/msg.rs` -> `src/net/message.rs` -- `sendmsg` and `recvmsg` of one buffer with one `SCM_RIGHTS` message of borrowed descriptors in place of `SendAncillaryBuffer`, `RecvAncillaryBuffer`, `cmsg_space!` and `AncillaryDrain`, `sendmsg_addr` named `sendmsg_to`, `RecvMsg` named `Received` and holding the descriptors owned, `MSG_CTRUNC` and the sender's `SCM_CREDENTIALS` with its `pid` an `Option<Pid>`, and no `sendmmsg` or `MMsgHdr`; the control data held as bytes and read by safe code, more than 253 descriptors refused before the call, `send_vectored` and the kernel's receive time read from its control message atomos's own: no caller sizes or parses control data, and each descriptor received is owned once (SC-10, decision 0125); forwarded: https://github.com/bytecodealliance/rustix/issues/1698
- `rustix:src/net/socket.rs` -> `src/net/mod.rs` -- every socket and every accepted connection made close-on-exec, `socket_with` and `acceptfrom_with` made `socket_waiting` and `accept_from`, each with a `Waiting` in place of `SocketFlags` and `accept_from` answering the peer's address always, `bind` and `connect` taking a `SocketAddress`, and no `connect_unspec`, `getpeername` or `accept_with`; `shutdown_reading` and packet sockets (`net::packet_socket`) atomos's own: no socket of atomos's is ever inherited by a program it starts, and each call is made only the way atomos makes it (decision 0125)
- `rustix:src/net/socket_addr_any.rs` -> `src/net/address.rs` -- `SocketAddrAny` held as up to 128 bytes and their length and read from any bytes by a safe `read` that refuses more (`INVAL`), where rustix's `new` and `read` are unsafe over a `SocketAddrStorage` and assert, its family (`address_family` named `family`) `None` for too short a form, its conversions to the standard library's IP addresses kept and every `From` into it and its Unix, netlink and XDP conversions not: an address the kernel wrote is read by safe code alone (SC-6, decision 0125)
- `rustix:src/net/socketpair.rs` -> `src/net/mod.rs` -- `socketpair` always close-on-exec and blocking, with `socketpair_waiting` taking a `Waiting` in place of rustix's `SocketFlags`, the pair of the crate's `AddressFamily`, `SocketType` and `Protocol`: no socket of atomos's is inherited by a program it starts, and the one flag left to the caller is whether a call waits (decision 0125)
- `rustix:src/net/sockopt.rs` -> `src/net/sockopt.rs` -- 37 of rustix's 110 option functions, each making its option's call here rather than forwarding to a backend, `set_tcp_keepidle`, `set_tcp_keepintvl`, `socket_acceptconn` and their readers named for what they hold, `set_ip_multicast_if` naming a card by its index and a source address (`ip_mreqn`, as rustix's `set_ip_multicast_if_with_ifindex`), `socket_error` an `Option<Errno>` and `set_tcp_user_timeout` an `Option<Duration>`; `SO_BINDTODEVICE`, `SO_TIMESTAMPNS`, `SO_PEERGROUPS`, `SO_PEERPIDFD` and `UDP_GRO` atomos's own, `SO_BROADCAST` rustix's `set_socket_broadcast`: trimmed to the options atomos's services call, each value typed (decision 0125)
- `rustix:src/net/types.rs` -> `src/net/mod.rs` -- `AddressFamily`, `SocketType`, `Protocol`, `Shutdown` and the `ipproto` and `eth` protocols cut to the seven families, four types and seven protocols atomos speaks, `Protocol` a `u32` where rustix's is a `NonZeroU32`, `AddressFamily::as_raw` named `raw`, and no `SocketFlags` (a `Waiting` instead), `sysproto` or `xdp`: the families and protocols atomos's sockets use, and a protocol of nought (`netlink::ROUTE`) one of them (decision 0125)
- `rustix:src/net/types.rs` -> `src/net/netlink/mod.rs` -- `SocketAddrNetlink` with its port (rustix's `pid`) and groups set once by `new`, without getters or setters, written as the bytes of `sockaddr_nl`, and five of its 21 protocols with `ROUTE`, nought, which rustix's `NonZeroU32` cannot hold; the netlink options (`Switch`, `set_switch`, `add_membership`), `socket` and `asked` -- one request to the kernel and its answer within a bound, as testd asks `NETLINK_AUDIT` for its status, the message atomos-netlink's (`audit`) -- atomos's own: the protocols atomos speaks, and an address made only to bind and send to (decision 0125)
- `rustix:src/net/types.rs` -> `src/net/sockopt.rs` -- `UCred` read from the kernel's `struct ucred` field by field, its `pid` an `Option<Pid>` and a user the reader's namespace cannot name refused (`INVAL`): a peer outside the reader's PID namespace has process nought, which rustix's `NonZeroI32` `Pid` cannot hold (decision 0125); forwarded: https://github.com/bytecodealliance/rustix/issues/1698
- `rustix:src/path/arg.rs` -> `src/path.rs` -- `Arg` made `Argument`, one method `with_c_str` with its small-buffer conversion (256 bytes on the stack, a longer string allocated) written in safe code by `CStr::from_bytes_with_nul` over a zeroed array where upstream writes an uninitialised buffer by pointer; only the string and path types atomos passes, no `as_str`, `to_string_lossy`, `as_cow_c_str` or `into_c_str`, no `Cow`, `Component`, `Vec<u8>`, `DecInt` or `no_std` forms: the one conversion every call makes, held to `Errno::INVAL` for a NUL inside (decision 0125)
- `rustix:src/process/chdir.rs` -> `src/process.rs` -- `chdir` alone, over the crate's `Argument` and the call in `src/raw/fs.rs`; `fchdir` and `getcwd` not taken: the calls atomos makes (decision 0125)
- `rustix:src/process/chroot.rs` -> `src/process.rs` -- `chroot` over the crate's `Argument`, the call in `src/raw/fs.rs`, its documentation saying the working directory stays outside: the crate's path type and one raw module (decision 0125)
- `rustix:src/process/id.rs` -> `src/process.rs` -- `getuid`, `geteuid`, `getgid`, `getegid`, `getpid` and `setsid` alone, the IDs of the crate's own `Uid` and `Gid` and `Pid` of atomos-syscall-process; `getpid` and `setsid` refuse a nought ID with `Errno::INVAL` rather than make a `Pid` of it unchecked; `setpgid`, `getpgid` and `getpgrp` are atomos-syscall-process's `src/process.rs`, and `getppid`, `getsid` and `getgroups` not taken: the calls atomos makes, and no `unsafe` constructor of a `Pid` (decision 0125)
- `rustix:src/process/pidfd.rs` -> `src/process.rs` -- `PidfdFlags` with `THREAD` (Linux 6.9) added and no bits it does not name, `pidfd_open` over atomos-syscall-process's, the one wrapper, and `pidfd_send_signal` over the raw call; the wait by a pidfd (`waitid_pidfd`, `waitid_pidfd_stopped`, `ChildStatus`), made by atomos-syscall-process's one `waitid`, `pidfd_ended`, a pidfd's process told apart by pidfs (`pidfd_identity`), and the ID of a pidfd's process by glibc's `pidfd_getpid` atomos's own: what PID 1, the CI's runner, the test daemon and a shell's jobs need of a process they started (decision 0125)
- `rustix:src/process/pidfd_getfd.rs` -> `src/process.rs` -- `pidfd_getfd` without `PidfdGetfdFlags`, its target a `RawFd`, the copy always close-on-exec as the kernel makes it: the kernel defines no flag for the call, and atomos copies descriptors a C library holds without owning them (decision 0125)
- `rustix:src/process/pivot_root.rs` -> `src/process.rs` -- unchanged but for names and format
- `rustix:src/process/prctl.rs` (listed by atomos-syscall-process) -> `src/process.rs` -- `dumpable_behavior` and `set_dumpable_behavior` made `dumpable` and `set_dumpable` of a `bool` in place of `DumpableBehavior`, through `raw::thread::prctl` rather than rustix's `prctl` helpers; every other request of the file not taken: atomos sets a process dumpable or not and never asks for root's readable cores (`SUID_DUMP_ROOT`), and each `prctl` it makes is a function of its own (decision 0125)
- `rustix:src/process/priority.rs` -> `src/process.rs` -- `setpriority_process` alone, made `set_nice` of one thread's `Pid` rather than an `Option<Pid>` for the calling process, over `raw::process::setpriority`; `nice`, the `getpriority_*` calls and the user's and process group's `setpriority_*` not taken: on Linux a nice value is a thread's own, and atomos sets one thread's at a time (decision 0125)
- `rustix:src/process/umask.rs` (listed by atomos-syscall-process) -> `src/process.rs` -- `umask` keeps upstream's interface, `fs::Mode` in and out, and hands the raw bits to atomos-syscall-process's `process::umask`, which makes the call: each call made once, beneath this crate (decision 0200)
- `rustix:src/process/wait.rs` (listed by atomos-syscall-process) -> `src/process.rs` -- `waitid`'s pidfd case as `waitid_pidfd`, a wait for an end alone through atomos-syscall-process's one `waitid` with `WaitId::Pidfd`, of its `WaitIdOptions`, `STOPPED` and `CONTINUED` refused before it waits, what became of the child read from that crate's `WaitStatus` into `ChildStatus` (exited with its code, killed or dumped with its signal), and `waitid_pidfd_stopped` beside it atomos's own: a child named by a pidfd, which no reuse of its ID can mistake, only the ends atomos reads, and no stop taken from another waiter (decision 0125)
- `rustix:src/pty.rs` -> `src/pseudo_terminal.rs` -- the multiplexer opened as a file, unlocked, and its terminal side's number read, `open` making `openpt`, `unlockpt` and `ptsname` one call that answers a `PseudoTerminal` of the controlling side and the number, the side opened read and write, no controlling terminal, close-on-exec always, and `ENOSPC` left as the kernel answered it where rustix answers `EAGAIN`; `grantpt` and `ioctl_tiocgptpeer` not kept: a terminal emulator's one use, with no step left to its caller and the kernel's own answer (decision 0125)
- `rustix:src/stdio.rs` -> `src/io.rs` -- rustix's unsafe `take_stdin`, `take_stdout` and `take_stderr`, which own a fixed number, become the safe `take_inherited` and `take_inherited_number`, which own the numbers from `INHERITED_START` systemd hands a service (`sd_listen_fds(3)`) or a starting process names, each checked open and not close-on-exec and marked close-on-exec under one lock before it is owned once; no standard stream is borrowed, taken or `dup2`ed over: no function of the crate is unsafe to call (decision 0125), and atomos's services take systemd's descriptors
- `rustix:src/system.rs` -> `src/system.rs` -- `sethostname` and `setdomainname` follow rustix's; `uname` reads one `uname(2)` into `Names`, each name its bytes before their NUL, and `nodename` is written over it, where rustix's `Uname` keeps libc's structure behind methods; `total_memory`, `total_swap`, `clock_synchronised`, `page_size`, `information_written` and `io_uring_creatable` are written here; `finit_module`, `sync` and `reboot` (its `RebootCommand` of `Restart` and `Halt` alone) are taken from atomos-init's system calls, not from rustix's; `Sysinfo`, `init_module` and `delete_module` not kept: what PID 1, the build sandbox, the test daemon and the units that size the kernel's tables by the memory ask, each answer a value of its own (decision 0125)
- `rustix:src/thread/id.rs` -> `src/thread.rs` -- `gettid`, refusing a nought ID with `Errno::INVAL`; `set_thread_groups` as `setgroups`, which sets every thread's groups through the C library rather than the calling thread's alone; `Cpuid` and the `set_thread_*id` calls not taken: a sandbox that leaves its groups leaves them whole, and the calls atomos makes (decision 0125)
- `rustix:src/thread/libcap.rs` -> `src/thread.rs` -- `CapabilitySets`, `CapabilitySet` with the thirteen capabilities atomos names by their numbers (the C library declares none) and every other bit kept, `capabilities` and `set_capabilities` of the calling thread alone, without a process's ID; the deprecated `CapabilityFlags` not taken: the calls atomos makes, with no `linux-raw-sys` in the build (decision 0125)
- `rustix:src/thread/prctl.rs` -> `src/raw/thread.rs` -- `prctl` of integer arguments alone, its unused arguments nought, and `set_name`'s `PR_SET_NAME`, each the C library's `prctl` called directly where rustix goes through its `prctl_2args` helper of `src/prctl.rs`: one raw call for the bounding set, `no_new_privs` and the dumpable flag, and the name's, under SC-16 and SC-1 (decision 0125)
- `rustix:src/thread/prctl.rs` -> `src/thread.rs` -- `remove_capability_from_bounding_set` of one `CapabilitySet` bit rather than a `Capability`, `no_new_privs`, `set_no_new_privs` and `set_name`, each through `raw::thread`'s `prctl` with its unused arguments nought; every other `prctl` not taken: the calls atomos makes, one raw module (decision 0125)
- `rustix:src/thread/sched.rs` -> `src/process.rs` -- `sched_setaffinity` and `sched_getaffinity` of one thread's `Pid` and a slice or vector of processor numbers in place of `CpuSet`, the mask 1,024 processors of the caller's words, a processor beyond it refused (`INVAL`), and the bytes the kernel wrote read back alone; `CpuSet` and `sched_yield` not taken: atomos names processors by number, and a thread yields through the standard library (decision 0125)
- `rustix:src/thread/sched.rs` -> `src/thread.rs` -- `sched_getcpu` made `processor`, answering the C library's failure and a number that fits a `u32` where rustix asserts and returns a `usize`: the processor is asked, never assumed (decision 0125)
- `rustix:src/time/clock.rs` -> `src/time.rs` -- `clock_gettime` alone, `clock_gettime` answering its failure, which a process's processor clock gives once the process is gone, rather than panicking; `clock_getres`, `clock_settime` and `clock_gettime_dynamic` not taken; `clock_adjtime`, the wall clock steered (`Timex`, `TimexModes`, `TimexStatus`, `ClockState`, `synchronised`), atomos's own: the clocks atomos reads and the time service's steerer (decision 0125)
- `rustix:src/time/timerfd.rs` -> `src/time.rs` -- `Itimerspec`, `timerfd_create` and `timerfd_settime`, which asks no setting before and returns none; `timerfd_gettime` not taken: the calls atomos makes (decision 0125)
- `rustix:src/timespec.rs` -> `src/time.rs` -- `Timespec` of two `i64`s, converted field by field to and from `libc::timespec`, made of a `Duration` by `From` saturating at `i64::MAX` seconds; its arithmetic (`checked_add`, `checked_sub`, `Add`, `Sub`, `Neg`), the conversion to a `Duration` and the 32-bit and Apple helpers not taken: 64-bit Linux alone, and no wait of atomos's comes near the bound (decision 0125)
- `rustix:src/ugid.rs` -> `src/process.rs` -- `Uid` and `Gid` over `u32`, made by the crate alone (`from_raw` crate-visible, no `ROOT`, no `from_raw_unchecked`), `Uid::is_root` kept and `Gid`'s not; the formatting impls and `translate_fchown_args` not taken: an ID is one the kernel said, and only what atomos asks of one (decision 0125)
- own -> `src/bpf.rs` -- rustix has no `bpf(2)`; written from the kernel's UAPI header `linux/bpf.h` for atomos's own XDP loader (decision 0086)
- own -> `src/device_mapper.rs` -- taken from atomos-init's system calls
- own -> `src/dmabuf.rs` -- written from the kernel's UAPI header `linux/udmabuf.h`
- own -> `src/drm/atomic.rs` -- written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h`; nothing of rustix
- own -> `src/drm/formats.rs` -- written from the kernel's UAPI header `drm/drm_mode.h` and its documentation of a plane's `IN_FORMATS`; nothing of rustix
- own -> `src/drm/ids.rs` -- written from the kernel's UAPI header `drm/drm_mode.h` in place of the drm crate (decision 0157); nothing of rustix
- own -> `src/drm/mod.rs` -- written from the kernel's UAPI headers `drm/drm.h` and `drm/drm_mode.h` in place of the drm crate (decision 0157); nothing of rustix
- own -> `src/drm/tests.rs` -- the tests of `src/drm/mod.rs`, held to the same UAPI headers; nothing of rustix
- own -> `src/evdev.rs` -- written from the kernel's UAPI header `linux/input.h`
- own -> `src/format.rs` -- glibc's `vsnprintf` over a `VaList`, for the binding crates' log handlers (decision 0422 section 5.5)
- own -> `src/fs/alone.rs` -- a directory a user keeps to themself, made so or read and never written; rustix has no such judgement
- own -> `src/fs/beneath.rs` -- a file opened beneath a directory name by name with `openat(2)`, where a unit's filter refuses `openat2(2)`; nothing of rustix
- own -> `src/fs/fanotify.rs` -- rustix has no fanotify(7)
- own -> `src/fs/handed.rs` -- a place a unit was handed, judged by the object mounted there
- own -> `src/fs/handle.rs` -- rustix has no `name_to_handle_at(2)`
- own -> `src/fs/permissions.rs` -- `fchmodat2(2)` and `fchownat(2)`, written from chmod(2) and chown(2); nothing of rustix (roadmap M24.31)
- own -> `src/fs/sealed.rs` -- a memory file holding given bytes, sealed against every change, made once; rustix has none
- own -> `src/landlock.rs` -- rustix has no Landlock (decision 0139)
- own -> `src/lib.rs`
- own -> `src/malformed.rs` -- the one refusal of bytes the kernel writes that are not what it writes, for every reader of this crate that takes records apart by safe code
- own -> `src/memory.rs` -- written from mmap(2) and shmop(2) and held to `linux-raw-sys`'s `PROT_*`: the words a confined program's filter reads, no call (decision 0139 as amended 2026-12-30); and a file's pages mapped, locked and asked whether they are in memory (decision 0400), over atomos-syscall-process's one mapping; rustix's `mm` not taken
- own -> `src/net/alg.rs` -- the kernel's crypto API, `AF_ALG`
- own -> `src/net/datagrams.rs` -- rustix has no `recvmmsg(2)` (decision 0125)
- own -> `src/net/filter.rs` -- rustix has no socket filter (roadmap M21.7); written from socket(7) and the kernel's `filter.h`
- own -> `src/net/listening.rs` -- whether a local socket listens yet, and the inotify(7) watch of its way, as sd-bus's watch bind (`bus-socket.c` of systemd v257.13, read, not translated); moved here from atomos-dbus for its every client (decision 0032 as amended 2026-12-31); nothing of rustix
- own -> `src/net/netdevice.rs` -- the list of every card, by `if_nameindex(3)`; a card's index and flags by its name are atomos-syscall-process's
- own -> `src/net/netdb.rs` -- rustix has no `getaddrinfo(3)`; written from its POSIX and glibc manual pages, for atomos-https's one lookup (decision 0405)
- own -> `src/net/netlink/udev.rs` -- udev's announcements of its devices, as libudev's monitor (`sd-device-monitor`) sends them and filters a listener's socket; nothing of rustix
- own -> `src/net/netlink/uevent.rs` -- the kernel's announcements of its devices, `NETLINK_KOBJECT_UEVENT`, as `lib/kobject_uevent.c` writes them
- own -> `src/net/packet/mod.rs` -- rustix has no packet socket options (roadmap M5.256); written from packet(7) and the kernel's `if_packet.h`
- own -> `src/net/packet/tests.rs` -- the tests of `src/net/packet/mod.rs`, held to packet(7); nothing of rustix
- own -> `src/net/unread.rs` -- what a Unix socket's peer left unread, `SIOCOUTQ` (`linux/sockios.h`), and the descriptors a broker passed counted against it
- own -> `src/ppp.rs` -- rustix has no PPP (roadmap M21.7); written from the kernel's `if_ppp.h`
- own -> `src/ptp.rs` -- a PTP clock's offset requests, which rustix has not
- own -> `src/raw/bpf.rs` -- as `src/bpf.rs`
- own -> `src/raw/dmabuf.rs` -- as `src/dmabuf.rs`
- own -> `src/raw/drm.rs` -- as `src/drm/mod.rs`
- own -> `src/raw/evdev.rs` -- as `src/evdev.rs`
- own -> `src/raw/ffi.rs` -- generated by atomos's own generator, `cargo xtask build binding atomos-syscall`, from glibc's `stdio.h` (decision 0422)
- own -> `src/raw/format.rs` -- as `src/format.rs`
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
- own -> `src/raw/userfaultfd.rs` -- as `src/userfaultfd.rs`
- own -> `src/seccomp/mod.rs` -- rustix has no seccomp (decision 0139)
- own -> `src/seccomp/table.rs` -- the calls' names and numbers are Linux 6.12's `arch/x86/entry/syscalls/syscall_64.tbl`, as `linux-raw-sys` carries them
- own -> `src/signal.rs` -- rustix has no `signalfd(2)`; the calls atomos-event-loop's source of signals makes, which calloop made through nix (decision 0149)
- own -> `src/spawn.rs` -- rustix starts no program (decision 0139); a child's process group and its terminal's foreground set by glibc's spawn attributes and file actions, and the signals its caller names kept ignored (decision 0139 item 3, amended 2026-12-30)
- own -> `src/sync_file.rs` -- written from the kernel's UAPI header `linux/sync_file.h`
- own -> `src/uinput.rs` -- written from the kernel's UAPI headers `linux/uinput.h` and `linux/input.h`
- own -> `src/usb.rs` -- written from the kernel's UAPI header `linux/usbdevice_fs.h` and `drivers/usb/core/devio.c`
- own -> `src/userfaultfd.rs` -- rustix has no userfaultfd; written from userfaultfd(2), ioctl_userfaultfd(2) and the kernel's UAPI header `linux/userfaultfd.h`
