# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rustix | crates.io | 1.1.6 | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

This crate is part of atomos-syscall's adoption of **rustix** (repository
<https://github.com/bytecodealliance/rustix>; decision 0125): the part of
atomos-syscall that a process's own calls are -- the error number, its
signals, the process groups and children it ends and waits for, the
orphans it takes in and the parent whose end it hears, its mask, its
terminal, the namespaces its thread leaves, a network card's index and
flags, the kernel's randomness and the calls a file's replacement makes in
a directory -- moved beneath atomos-syscall so that the CI's driver builds
without it (decision 0200). Its origin, the release taken (1.1.6) and the
one followed (1.1.7, read for both crates) are as
`crates/atomos-syscall/ATTRIBUTION.md` records them. rustix is named here
as the origin only; the code is atomos's own, held to atomos's whole
standard, and compatible with nothing upstream.

The two crates share rustix: the files `ci/adopted/rustix.sha256` keeps are
those the two records list, each listed by the one crate whose code follows
it -- a file of this crate cut from a file atomos-syscall lists names it
`(listed by atomos-syscall)`, and the other way round -- and each unit of
`ci/adopted/rustix.units` is followed or said not taken by one of them:
every unit neither crate follows is in atomos-syscall's `## Not taken`, so
this record's says `None.`. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, and stage 1's conformance
rule C-ORIGIN-1 holds the manifest, this record and the hashes equal.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links, and the GPL, version
2, takes in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4;
CONTRIBUTING §11, "A shared part offered under MIT as well"). Before the
offer, every file's origin was read, file by file (D-20261230-0011-3): each
is atomos's own, or follows rustix, or both, as [Files](#files) lists them;
no code of any other project than rustix is in it. What an interface is -- a structure,
a constant or a system call's number, as the kernel's UAPI headers,
`linux-raw-sys`, the manual pages and glibc's headers declare it, or a
format as its writer's documentation and code show it -- is restated, never
copied as code.

rustix is licensed "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", at
the recipient's option; atomos takes it under its MIT licence and its Apache
License, Version 2.0, and passes it on under either. The notices that
travel with every copy and substantial portion, word for word from
`COPYRIGHT` and `LICENSE-MIT` in that release:

    Copyrights in the `rustix` project are retained by their contributors.
    No copyright assignment is required to contribute to the `rustix`
    project.

    Some files include code derived from Rust's `libstd`; see the comments in
    the code for details.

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

None of the files this crate follows carries code of the Rust standard
library. Its authors, as its manifest names them: Dan Gohman and Jakub Konka, with
the rustix contributors. Every file was changed: each source file of this
crate says in the first paragraph of its documentation which files of
rustix it follows and what is atomos's own, as the Apache License's
section 4(b) asks. What is atomos's own -- every file listed `own` below,
and in every other file what that paragraph says is atomos's -- is the
atomos authors', offered under the same two licences:

    Copyright (c) The atomos authors

## What atomos changed

The crate is rustix's interface for a process's own calls, cut to the calls
atomos makes and made over the C library alone, on Linux with glibc
(decision 0125). Every `unsafe` block is in `raw`, one call of the C
library each, under a SAFETY comment that names its preconditions:
atomos-syscall's, by the same names, with `SC-8` -- `unshare` never told
`CLONE_FILES` -- defined here alone, as `unshare` moved here with it
(`src/raw/mod.rs`). No function is `unsafe` to call: `Signal::from_raw` and
`unshare` are safe where rustix's counterparts are not, the one because a
number no signal has is the kernel's `EINVAL` where it reaches a call, the
other by the flags it can be told. A `Pid` is never negative, so that none
names a process group or every process to `kill(2)` by mistake, a card's
name holding a NUL is refused rather than read by the kernel up to it, and
a buffer the kernel writes is zeroed before the call (`Zeroable`), where
rustix hands the kernel uninitialised memory.

Seven of its files translate rustix files atomos-syscall lists, cut from
them when the calls moved beneath it (decision 0200): `src/raw/mod.rs` the
conversions of `src/backend/libc/conv.rs`, `src/raw/file.rs` the calls of
`src/backend/libc/fs/syscalls.rs` the replacement makes, `src/raw/process.rs`
and `src/process.rs` `kill`, `waitid`, `pidfd_open` and the process
group's calls of `src/backend/libc/process/syscalls.rs`, `src/process.rs`
too `setpgid`, `getpgid` and `getpgrp` of `src/process/id.rs`,
`src/raw/thread.rs` `unshare` of `src/backend/libc/thread/syscalls.rs`,
and `src/raw/event.rs` and `src/event.rs` `poll(2)` of
`src/backend/libc/event/syscalls.rs`, `src/backend/libc/event/poll_fd.rs`
and `src/event/poll.rs`, the one wrapper of the call beneath
atomos-syscall's typed front and the runner (roadmap M0.294);
atomos-syscall in turn cuts its typed `openat2`, `retry_on_intr`, `umask`,
`waitid_pidfd` and the dumpable flag from files this crate lists, its
`waitid_pidfd` waiting by this crate's one `waitid`. Its own beside
rustix's: the signals a process notes instead of ending by them, and the
pipe their handler tells the first of, a signal's disposition set and read
and `raise`, `kill_every_process`, `wait4` and the processor time a reaped
child spent, `close_range` marking descriptors close-on-exec, a card's
flags read and set, the locks held on files (`locked`), `/proc`'s
processes and threads (`proc_pid`), the control groups (`control_group`),
the one runner of a child program, which bounds, drains and ends it with
its group (`supervision`, decision 0200), the one replacement of a file's
content and move of a name (`replacement`, CONTRIBUTING §5d rule 52), the
one temporary directory (`temporary`), a terminal's settings held private
behind methods (REQ-SYSCALL-29) with its control characters by the
kernel's names and raw mode in safe code, and a terminal's foreground
group read as `None` where it has none.

The code follows rustix 1.1.7. Of the files this crate lists, 1.1.7 changes
three, and nothing the crate takes on Linux with glibc:
`src/backend/libc/io/errno.rs` adds `Errno::try_from_raw_os_error`, a
constructor atomos does not need, since it makes an `Errno` only from what
the C library set; `src/process/wait.rs` makes `target_os = "linux"`
`linux_kernel` for `WaitId::PidFd`, a condition of other targets, and
atomos builds for Linux alone; `src/termios/types.rs` changes AIX, Fuchsia,
musl, Emscripten and Redox conditions, of other targets, and casts the
output modes' delay values (`NL0` to `VT1`) by `bitcast!`, a change of type
alone that the crate, which takes them as the `u32` Linux's `tcflag_t` is,
does not need. Of the files listed
by atomos-syscall that this crate cuts from, `src/backend/libc/conv.rs`,
`src/backend/libc/fs/syscalls.rs`, `src/backend/libc/process/syscalls.rs`
and `src/backend/libc/thread/syscalls.rs` change too -- Redox conditions,
`target_os = "linux"` made `linux_kernel` for the pidfd calls and
`waitid`, `MaybeUninit::uninit` made `zeroed` for the `stat` family, and
`futex`'s `val2` -- none in a call this crate makes, and its `fstatfs`
zeroes its buffer already.

## Changes taken

None.

## Upstream tests

rustix's test files are read in its repository at the commit the 1.1.7
release was packaged from, as atomos-syscall's record says, where the
fates of every test of the code it follows stand. This record holds the
tests of this crate's code: 34 of rustix's 371 in 32 lines -- 24 replaced
by a test of this crate's, 10 not ported, 2 of the lines test crates'
roots that hold no test -- and the 14 `#[test]`s of the rustix files this
crate lists (7 replaced, 7 not ported). "Replaced" names the atomos test
that holds the same property in its own words: no test of rustix's was
copied. The rustix files this crate lists carry no documentation example
(no fenced block in a `///`, `//!` or `#[doc]` of any of them).

- `rustix:tests/fs/openat2.rs` `test_openat2` -> `src/file.rs` `a_file_is_opened_beneath_the_directory_through_no_link` -- replaced: a file opened beneath a directory through no link, and a path leaving it refused; atomos-syscall's typed `fs::openat2` is tested with each resolve flag by its `openat2_walks_a_path_as_it_is_told`
- `rustix:tests/io/error.rs` `test_error` -> `src/errno.rs` `an_errno_is_said_as_the_c_library_says_it_and_keeps_its_number` -- replaced: an `Errno` made of a number keeps it
- `rustix:tests/io/error.rs` `test_try_from_raw` -- not ported: tests `Errno::try_from_raw_os_error`, new in 1.1.7, which the crate does not keep: an `Errno` is made from what the C library set (`Errno::last`) or of a number atomos names (`Errno::from_raw_os_error`)
- `rustix:tests/param/auxv.rs` `test_page_size` -> `src/memory/tests.rs` `the_page_size_is_the_one_getconf_says` -- replaced: the page size is the C library's `sysconf(_SC_PAGESIZE)`, a call of atomos's own (`raw/memory.rs`)
- `rustix:tests/process/id.rs` `test_getpgid` -> `src/process.rs` `a_child_s_group_is_read_and_a_child_that_executed_is_not_moved` -- replaced: `getpgid` of this process and of its child is the group `getpgrp` and `/proc/<pid>/stat` say; `is_init` is not kept
- `rustix:tests/process/id.rs` `test_getpgrp` -> `src/process.rs` `a_child_s_group_is_read_and_a_child_that_executed_is_not_moved` -- replaced: `getpgrp` is the group `getpgid` reads for this process
- `rustix:tests/process/prctl.rs` `test_parent_process_death_signal` -> `tests/own.rs` `the_signal_a_parent_s_end_sends_is_set_and_taken_away` -- replaced: the parent's death signal is set, read back and taken away
- `rustix:tests/process/prctl.rs` `test_child_subreaper` -> `tests/own.rs` `an_orphan_is_handed_to_its_reaper_and_hears_its_parent_s_end` -- replaced: a process made a subreaper is handed its orphans; rustix's reading of `PR_GET_CHILD_SUBREAPER` is not kept
- `rustix:tests/process/rlimit.rs` `test_getrlimit` -> `src/limit.rs` `this_process_s_limit_is_read_set_and_a_soft_one_above_the_hard_refused` -- replaced: a limit is read by `getrlimit`
- `rustix:tests/process/rlimit.rs` `test_setrlimit` -> `src/limit.rs` `this_process_s_limit_is_read_set_and_a_soft_one_above_the_hard_refused` -- replaced: a limit is set by `setrlimit` and by `prlimit`, and a soft limit above the hard one refused
- `rustix:tests/process/umask.rs` `test_umask` -> `tests/own.rs` `the_mask_is_set_and_the_one_before_handed_back` -- replaced: `umask` sets the mask and hands the one before back
- `rustix:tests/process/wait.rs` `test_waitpid_none` -- not ported: tests `waitpid` and its status word, rustix's `WaitStatus`, which the crate does not keep: a child is waited for by `process::waitid` (by its ID, its group, its pidfd or as any child, a stop and a continuation told by the crate's own `WaitStatus`, read from `si_code`) or reaped by `process::wait4`; the stop and the end this test waits for are held by `test_waitid`'s replacement
- `rustix:tests/process/wait.rs` `test_waitpid_some` -- not ported: as `test_waitpid_none`
- `rustix:tests/process/wait.rs` `test_waitpgid` -- not ported: tests `waitpgid`, which the crate does not keep, as for `test_waitpid_none`; a group is waited for by `process::waitid`'s `WaitId::Group`
- `rustix:tests/process/wait.rs` `test_waitid` -> `src/process.rs` `a_stopped_process_is_told_stopped_and_continued_by_the_one_wait`, `src/process.rs` `an_ended_child_is_named_and_left_to_be_reaped` -- replaced: a child stopped, continued and killed is told so by `waitid`, by its ID and by its group (`P_PGID`), a stop by its signal, and an end left to be reaped by `NOWAIT`; `raw_signo`, `raw_errno` and `raw_code` are not kept
- `rustix:tests/rand/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/rand/getrandom.rs` `test_getrandom` -> `src/random.rs` `a_buffer_is_filled_to_its_last_byte_and_never_twice_the_same` -- replaced: `random::fill` asks `getrandom(2)` until every byte is filled
- `rustix:tests/rand/getrandom.rs` `test_getrandom_uninit` -- not ported: tests `getrandom` into an uninitialised buffer, which the crate does not keep: `random::fill` takes an initialised slice
- `rustix:tests/termios/main.rs` -- not ported: the test crate's root, holding no test
- `rustix:tests/termios/isatty.rs` `std_file_is_not_terminal` -> `src/termios.rs` `a_file_is_no_terminal` -- replaced: a file is no terminal, as every terminal call refuses it with `ENOTTY`; `isatty` is not kept, the standard library's `IsTerminal` serves
- `rustix:tests/termios/isatty.rs` `stdout_stderr_terminals` -- not ported: tests `isatty` of the standard streams, which the crate does not keep: the standard library's `IsTerminal` serves
- `rustix:tests/termios/pgrp.rs` -> `src/termios.rs` `a_file_is_no_terminal`, `src/termios.rs` `a_terminal_names_the_session_it_controls_and_its_foreground_group` -- replaced: `tcgetpgrp` and `tcsetpgrp` of a file refused with `ENOTTY`; a pseudo-terminal of no session has no foreground group, which atomos answers `None` where rustix answers `OPNOTSUPP`, and cannot be given one by a process it does not control
- `rustix:tests/termios/sid.rs` -> `src/termios.rs` `a_file_is_no_terminal`, `src/termios.rs` `a_terminal_names_the_session_it_controls_and_its_foreground_group` -- replaced: `tcgetsid` of a file refused with `ENOTTY`, and of a session's controlling terminal its leader, as `/proc/<pid>/stat` says, where rustix compares the standard input's with `getsid`, which the crate does not keep
- `rustix:tests/termios/termios.rs` `test_termios_flush` -> `src/termios.rs` `what_was_typed_and_not_read_is_thrown_away_by_a_flush_alone` -- replaced: `tcflush` of each queue, what was typed and not read thrown away by it alone
- `rustix:tests/termios/termios.rs` `test_termios_drain` -> `src/termios.rs` `what_was_typed_and_not_read_is_thrown_away_by_a_flush_alone` -- replaced: `tcdrain` returns once what was written is sent
- `rustix:tests/termios/termios.rs` `test_termios_winsize` -> `src/termios.rs` `a_size_set_on_one_side_is_read_on_the_other` -- replaced: a pseudo-terminal's size starts at nought, and one set by `tcsetwinsize` is read back by `tcgetwinsize` and by GNU's `stty size`
- `rustix:tests/termios/termios.rs` `test_termios_modes` -> `src/termios.rs` `every_mode_group_speed_and_control_character_set_is_what_stty_reads`, `src/termios.rs` `the_settings_set_are_the_settings_read_back` -- replaced: a mode of each group set by `tcsetattr` is read back by `tcgetattr` and by GNU's `stty -a`, and every combination of each group's bits round-trips
- `rustix:tests/termios/termios.rs` `test_termios_special_codes` -> `src/termios.rs` `every_mode_group_speed_and_control_character_set_is_what_stty_reads`, `src/termios.rs` `the_settings_set_are_the_settings_read_back` -- replaced: every control character set is read back, each named by an enum of the kernel's names (`SpecialCodeIndex`) rather than indexing `c_cc`
- `rustix:tests/termios/termios.rs` `test_termios_speeds` -> `src/termios.rs` `every_mode_group_speed_and_control_character_set_is_what_stty_reads`, `src/termios.rs` `the_settings_set_are_the_settings_read_back`, `src/termios.rs` `each_part_is_changed_by_its_own_method_and_no_other_part` -- replaced: speeds with a code of their own and without one, the input's apart from the output's, set and read back as numbers of bits a second
- `rustix:tests/termios/termios.rs` `test_termios_tcgetattr_not_tty` -> `src/termios.rs` `a_file_is_no_terminal` -- replaced: `tcgetattr` of a file is refused with `ENOTTY`
- `rustix:tests/termios/ttyname.rs` -- not ported: tests `ttyname`, which the crate does not keep: a pseudo-terminal's path is atomos-syscall's `PseudoTerminal::path`, from its number (`TIOCGPTN`)
- `rustix:tests/thread/setns.rs` -- not ported: tests `move_into_link_name_space` and `move_into_thread_name_spaces` (`setns(2)`; upstream `#[ignore]`s both, as they need `CAP_SYS_ADMIN`), which the crate does not keep: a thread leaves its namespaces for new ones by `thread::unshare`
- `rustix:src/pid.rs` `test_sizes` -- not ported: it holds `Pid` and `Option<Pid>` to the size of a raw `pid_t` for rustix's raw system calls; atomos hands the kernel the number (`as_raw_nonzero().get()`) and never a `Pid` or an `Option<Pid>` as memory
- `rustix:src/pid.rs` `test_ctors` -> `src/process.rs` `an_id_is_positive_and_a_child_s_is_its_own` -- replaced: `from_raw` of nought and of a negative number is `None`, and a child's ID is its own; `as_raw_pid` and `as_raw` are not kept
- `rustix:src/pid.rs` `test_specials` -- not ported: tests `Pid::INIT` and `Pid::is_init`, which the crate does not keep (no caller asks whether a process is the first)
- `rustix:src/signal.rs` `test_basics` -> `src/process.rs` `a_stopped_process_is_told_stopped_and_continued_by_the_one_wait` -- replaced: each constant is held to the kernel's number (`linux-raw-sys`), and the signals are sent; `from_raw_nonzero_unchecked` is not kept
- `rustix:src/signal.rs` `test_named` -> `src/process.rs` `a_signal_is_said_by_its_name` -- replaced: atomos has no `from_named_raw`; its `Display` names the signals it keeps and says any other by its number, which this test holds
- `rustix:src/termios/types.rs` `termios_layouts` -- not ported: it holds rustix's own `Termios` and `Winsize`, which rustix hands the kernel, to the C library's layouts; atomos hands the kernel the `libc` crate's own `struct termios2` and `struct winsize`, filled field by field from its `Termios` and `Winsize`, and no layout of its own
- `rustix:src/termios/types.rs` `termios_legacy` -- not ported: tests the `EXTA` and `EXTB` aliases of rustix's speed constants; atomos names no speed constant, a speed being its number of bits a second
- `rustix:src/termios/types.rs` `termios_bsd` -- not ported: BSD's speed constants; atomos builds for Linux alone (decision 0125)
- `rustix:src/termios/types.rs` `termios_speed_encoding` -> `src/termios.rs` `the_flags_indices_and_speeds_are_the_kernel_s` -- replaced: each speed with a code of its own is encoded as the kernel's `B*` code, any other as `BOTHER`; no decoding is kept, the kernel answering the numbers in `struct termios2`
- `rustix:src/termios/types.rs` `termios_ioctl_contiguity` -> `src/termios.rs` `the_flags_indices_and_speeds_are_the_kernel_s` -- replaced: each `OptionalActions` is held to its request, `TCSETS2`, `TCSETSW2` or `TCSETSF2`, which atomos names one by one where rustix adds the action to `TCSETS2`
- `rustix:src/termios/types.rs` `termios_cibaud` -> `src/termios.rs` `the_flags_indices_and_speeds_are_the_kernel_s` -- replaced: `CBAUD`, `CIBAUD` and `IBSHIFT`, by which the input speed's code is put into `CIBAUD`, are held to the kernel's numbers
- `rustix:src/net/netdevice.rs` `test_name_to_index` -> `src/netdevice.rs` `the_loopback_is_the_first_card_and_another_name_none` -- replaced: the loopback's index, and a name no card has, one too long and one holding a NUL refused
- `rustix:src/net/netdevice.rs` `test_index_to_name_inlined` -- not ported: tests `index_to_name_inlined`, which the crate does not keep (no caller names a card by its index; the list of every card is atomos-syscall's `src/net/netdevice.rs`)
- `rustix:src/net/netdevice.rs` `test_index_to_name` -- not ported: tests `index_to_name`, which the crate does not keep, as above
- `rustix` documentation examples: 0 -- the rustix files this crate lists carry none

## Names

rustix's items that have another name here, each pair a line of `## Files`; every `Errno` constant keeps rustix's name.

- `rustix:src/backend/libc/conv.rs` `ret_c_int` -> `src/raw/mod.rs` `checked`
- `rustix:src/backend/libc/conv.rs` `ret_owned_fd` -> `src/raw/mod.rs` `owned` -- safe to call: the number is checked before it is owned (SC-5)
- `rustix:src/backend/libc/event/syscalls.rs` `poll` -> `src/raw/event.rs` `ppoll`
- `rustix:src/backend/libc/fs/syscalls.rs` `fcntl_get_seals` -> `src/raw/file.rs` `get_seals` -- moved from atomos-syscall's one `fcntl`, beside the mapping its seals judge (SC-20)
- `rustix:src/backend/libc/io/errno.rs` `Errno::last_os_error` -> `src/errno.rs` `Errno::last` -- public: atomos-syscall's raw module reads the number through it
- `rustix:src/backend/libc/net/netdevice.rs` `name_to_index` -> `src/raw/netdevice.rs` `interface_index` -- named for `SIOCGIFINDEX`, beside `interface_flags` and `set_interface_flags`
- `rustix:src/backend/libc/process/types.rs` `Resource::As` -> `src/limit.rs` `Resource::AddressSpace`
- `rustix:src/backend/libc/process/types.rs` `Resource::Fsize` -> `src/limit.rs` `Resource::FileSize`
- `rustix:src/backend/libc/process/types.rs` `Resource::Cpu` -> `src/limit.rs` `Resource::ProcessorTime`
- `rustix:src/backend/libc/process/types.rs` `Resource::Nproc` -> `src/limit.rs` `Resource::Processes`
- `rustix:src/backend/libc/process/syscalls.rs` `kill_process` -> `src/raw/process.rs` `kill` -- one call for a process and a group, by the sign of the ID
- `rustix:src/backend/libc/process/syscalls.rs` `kill_process_group` -> `src/raw/process.rs` `kill` -- the ID negated by `src/process.rs`'s `kill_process_group`
- `rustix:src/backend/libc/process/syscalls.rs` `_waitid_pidfd` -> `src/raw/process.rs` `waitid` -- the pidfd's case of the one call, `P_PIDFD`, through which atomos-syscall's `waitid_pidfd` waits
- `rustix:src/process/wait.rs` `WaitId::Pgid` -> `src/process.rs` `WaitId::Group` -- a group by its ID alone, never this process's by `None`
- `rustix:src/process/wait.rs` `WaitId::PidFd` -> `src/process.rs` `WaitId::Pidfd` -- written as every other pidfd item of atomos's
- `rustix:src/rand/getrandom.rs` `getrandom` -> `src/random.rs` `fill` -- every byte of the buffer, no flag; `src/raw/random.rs`'s `getrandom` is the one call
- `rustix:src/signal.rs` `Signal::ABORT` -> `src/process.rs` `Signal::ABRT` -- signal(7)'s name without `SIG`, as every other constant
- `rustix:src/signal.rs` `Signal::from_raw_unchecked` -> `src/process.rs` `Signal::from_raw` -- safe: a number no signal has is answered `EINVAL` by the call it reaches
- `rustix:src/signal.rs` `Signal::CHILD` -> `src/process.rs` `Signal::CHLD` -- signal(7)'s name without `SIG`, as every other constant
- `rustix:src/termios/types.rs` `Termios::make_raw` -> `src/termios.rs` `Termios::with_raw_mode` -- the same settings answered in raw mode, a read of one byte at a time among them
- `rustix:src/termios/types.rs` `Termios::set_speed` -> `src/termios.rs` `Termios::with_speed` -- the same settings answered with both speeds, any number taken
- `rustix:src/termios/types.rs` `Termios::set_input_speed` -> `src/termios.rs` `Termios::with_input_speed`
- `rustix:src/termios/types.rs` `Termios::set_output_speed` -> `src/termios.rs` `Termios::with_output_speed`
- `rustix:src/termios/types.rs` `QueueSelector::IFlush` -> `src/termios.rs` `QueueSelector::Input` -- each queue named for what it holds
- `rustix:src/termios/types.rs` `QueueSelector::OFlush` -> `src/termios.rs` `QueueSelector::Output`
- `rustix:src/termios/types.rs` `QueueSelector::IOFlush` -> `src/termios.rs` `QueueSelector::Both`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VINTR` -> `src/termios.rs` `SpecialCodeIndex::Interrupt` -- a variant of an enum, named for what the character does, where rustix's are constants of the C names
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VQUIT` -> `src/termios.rs` `SpecialCodeIndex::Quit`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VERASE` -> `src/termios.rs` `SpecialCodeIndex::Erase`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VKILL` -> `src/termios.rs` `SpecialCodeIndex::Kill`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VEOF` -> `src/termios.rs` `SpecialCodeIndex::EndOfFile`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VTIME` -> `src/termios.rs` `SpecialCodeIndex::Time`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VMIN` -> `src/termios.rs` `SpecialCodeIndex::Minimum`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VSWTC` -> `src/termios.rs` `SpecialCodeIndex::Switch`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VSTART` -> `src/termios.rs` `SpecialCodeIndex::Start`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VSTOP` -> `src/termios.rs` `SpecialCodeIndex::Stop`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VSUSP` -> `src/termios.rs` `SpecialCodeIndex::Suspend`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VEOL` -> `src/termios.rs` `SpecialCodeIndex::EndOfLine`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VREPRINT` -> `src/termios.rs` `SpecialCodeIndex::Reprint`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VDISCARD` -> `src/termios.rs` `SpecialCodeIndex::Discard`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VWERASE` -> `src/termios.rs` `SpecialCodeIndex::WordErase`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VLNEXT` -> `src/termios.rs` `SpecialCodeIndex::LiteralNext`
- `rustix:src/termios/types.rs` `SpecialCodeIndex::VEOL2` -> `src/termios.rs` `SpecialCodeIndex::EndOfLine2`
- `rustix:src/thread/setns.rs` `unshare_unsafe` -> `src/thread.rs` `unshare` -- safe: `UnshareFlags` holds no `CLONE_FILES` (SC-8)
- `rustix:src/process/prctl.rs` `set_parent_process_death_signal` -> `src/raw/process.rs` `set_parent_death_signal`
- `rustix:src/process/prctl.rs` `parent_process_death_signal` -> `src/raw/process.rs` `parent_death_signal`

## Not taken

None.

## Files

- `rustix:src/backend/libc/conv.rs` (listed by atomos-syscall) -> `src/raw/mod.rs` -- `checked`, `owned` and `counted` turn a call's return into a value or the `Errno` the C library set, as rustix's `ret_c_int`, `ret_owned_fd` and `ret_usize` do, and `owned_long` does it for a descriptor `syscall(2)` returns, its number checked to fit; `zeroed` and the unsafe trait `Zeroable` atomos's own in place of rustix's `MaybeUninit`, and the file's C strings, borrowed descriptors and send and receive lengths not taken: this crate makes only a process's own calls, beneath atomos-syscall, whose `src/raw/mod.rs` keeps the rest (decision 0200), and a buffer the kernel writes is zeroed before the call (SC-4)
- `rustix:src/backend/libc/event/poll_fd.rs` (listed by atomos-syscall) -> `src/event.rs` -- `PollFd` borrowing its file from `new` for the value's life and keeping `new` and `revents` alone, its events the C library's `POLL*` bits as an `i16` where atomos-syscall's typed front names them: the one wrapper of `poll(2)` beneath atomos-syscall's `src/event/mod.rs` and the runner, so that the CI's driver waits for a program's end beside its pipes without atomos-syscall (decision 0200, roadmap M0.294)
- `rustix:src/backend/libc/event/syscalls.rs` (listed by atomos-syscall) -> `src/raw/event.rs` -- `ppoll` alone, moved here from atomos-syscall's `raw/event.rs` with its SAFETY comment, with no signal mask and a borrowed `timespec` or none: the one call of `poll(2)`, beneath atomos-syscall's `poll` and the runner's wait (decision 0200, roadmap M0.294)
- `rustix:src/backend/libc/fs/syscalls.rs` (listed by atomos-syscall) -> `src/raw/file.rs` -- `openat`, `openat2`, `mkdirat`, `mknodat`, `linkat`, `unlinkat`, `renameat2`, `fstatfs` and `syncfs` alone, moved from atomos-syscall's `raw::fs` with their SAFETY comments (`mknodat` on 2027-01-01, for the named pipe the CI's driver makes its run's jobserver of), each taking its directory as a borrowed descriptor's number or `AT_FDCWD` and the kernel's flags and mode as integers; `openat2` through `syscall(2)` with `struct open_how` as three `u64`s, as rustix makes it, and `renameat2` and `openat` on glibc's wrappers without rustix's fallbacks for other C libraries and for glibc before 2.25: the calls of the one replacement and of the CI's driver, which build where atomos-syscall does not (decision 0200), on Linux with glibc alone (decision 0125); `fcntl(2)`'s `F_GET_SEALS` atomos's own, moved from atomos-syscall's `fcntl`: the question for a memory file's seals the one mapping's unchanging kind is judged by (SC-20)
- `rustix:src/backend/libc/io/errno.rs` -> `src/errno.rs` -- a newtype over the number with only the 55 constants atomos tells apart, `last` reading the thread's number through the standard library (`EIO` where none was set), `from_io_error` keeping any number, and `Display` by `thiserror` as the standard library says the number; `try_from_raw_os_error` and the other platforms' constants not taken: atomos makes an `Errno` only from what the C library set, on Linux with glibc alone (decision 0125)
- `rustix:src/backend/libc/net/netdevice.rs` -> `src/raw/netdevice.rs` -- `name_to_index` as `interface_index`, its `struct ifreq` made by `interface_request`, which refuses a name of 16 bytes or more and one holding a NUL with `ENODEV`, and an index the kernel could only say negative; `SIOCGIFFLAGS` and `SIOCSIFFLAGS` atomos's own beside it, `index_to_name` not taken: a card's flags read and set bring the loopback of a network of a process's own up, and no caller names a card by its index (the list of every card is atomos-syscall's `src/net/netdevice.rs`); not-forwarded: waits for the owner
- `rustix:src/backend/libc/process/syscalls.rs` (listed by atomos-syscall) -> `src/process.rs` -- `kill_process_group`'s negated ID and `waitid`'s `P_PID`, `P_PGID`, `P_PIDFD` and `P_ALL` cases made in the safe module, over the one `raw::process::kill` and `raw::process::waitid`, and what became of the child decoded there from the `si_code` and `si_status` the raw call hands back: the safe module decides a call's arguments and reads its answer, and the raw one makes one call of the C library (decision 0125)
- `rustix:src/backend/libc/process/syscalls.rs` (listed by atomos-syscall) -> `src/raw/process.rs` -- `kill`, `waitid`, `umask`, `prlimit`, `pidfd_open`, `setpgid`, `getpgid` and `getpgrp` as the libc backend makes them, `pidfd_open` moved here from atomos-syscall's `raw/process.rs`, the one, `kill` one call for a process and a group by the sign of the ID, `waitid` one call for every kind of ID, a pidfd's (`_waitid_pidfd`) among them, answering the child's ID, `si_code` and `si_status` read from a zeroed `siginfo_t` rather than a `WaitIdStatus`, `umask` of a plain `mode_t`, `prlimit` through `prlimit64` with a null new limit for a read, so that a read fails where rustix's `getrlimit` takes it as infallible; the signals noted and the pipe their handler tells the first of, a signal's disposition set and read by `sigaction` (the default or ignored, never a handler of the caller's), `raise`, `wait4` and `close_range` atomos's own, the subreaper and the parent's death signal following `src/process/prctl.rs`: the calls a process makes of its own, beneath atomos-syscall (decision 0200), on glibc alone (decision 0125)
- `rustix:src/backend/libc/process/types.rs` -> `src/limit.rs` -- `Resource` cut to the nine resources atomos limits, its variants named for what they limit (`AddressSpace`, `FileSize`, `ProcessorTime`, `Processes`), mapped to the C library's number by a function rather than `#[repr]` discriminants; `RawId` and the other resources not taken: the limits atomos sets, said in words (decision 0125)
- `rustix:src/backend/libc/process/wait.rs` -> `src/process.rs` -- the `W*` options of `WaitIdOptions`, `WEXITED`, `WSTOPPED`, `WCONTINUED`, `WNOWAIT` and `WNOHANG` alone, named from the C library where rustix re-exports them; atomos-syscall's `waitid_pidfd` takes the same, and refuses `WSTOPPED` and `WCONTINUED`: the options atomos's waits ask, on glibc alone (decision 0125)
- `rustix:src/backend/libc/rand/syscalls.rs` -> `src/raw/random.rs` -- `getrandom(2)` through `syscall(2)` without flags, its count held to the buffer's length, where rustix calls glibc's wrapper, falling back to `syscall(2)` for a glibc before 2.25, and takes `GetRandomFlags`: glibc 2.41's wrapper sets up a state of its own in each thread at its first call, which a program drawing a few bytes once pays 20 us and 12 kB for (measurement 0525), and atomos asks no flag (decision 0125)
- `rustix:src/backend/libc/termios/syscalls.rs` -> `src/raw/termios.rs` -- `tcgetattr` as `ioctl(TCGETS2)` and `tcsetattr` as `TCSETS2`, `TCSETSW2` or `TCSETSF2` on the kernel's `struct termios2`, as rustix makes them on Linux, without its fallback to `TCGETS` and `TCSETS` and with the request the caller names where rustix adds the action to `TCSETS2`; `tcgetwinsize`, `tcsetwinsize`, `tcgetpgrp`, `tcsetpgrp`, `tcgetsid`, `tcflush` and `tcdrain` as rustix makes them; `tcflow`, `tcsendbreak`, `isatty`, `ttyname`, `cfmakeraw` and the speeds' setters not taken, and a test's terminal by `openpty(3)` atomos's own: every kernel atomos runs knows `TCGETS2`, whose speeds are numbers, raw mode and the speeds are safe code of `src/termios.rs`, and no caller flows or breaks a line (decision 0125)
- `rustix:src/backend/libc/thread/syscalls.rs` (listed by atomos-syscall) -> `src/raw/thread.rs` -- `unshare` alone, safe to call since its flags never hold `CLONE_FILES` (SC-8), where rustix's is `unsafe`: the namespaces a process's thread leaves, beneath atomos-syscall (decision 0200), the call safe by what it can be told (decision 0125)
- `rustix:src/event/poll.rs` (listed by atomos-syscall) -> `src/event.rs` -- `poll` copies its descriptors into a vector of the C library's `pollfd` and back for `ppoll(2)`, and takes what is left of its timeout from a function of the time passed in place of a `Timespec`; `uninterrupted`, the one wait held to its timeout through signals, atomos's own: atomos-syscall's `event::poll` and `epoll::wait` are its typed front and call down to it, and the runner waits for a program's end through it (decision 0200, roadmap M0.294)
- `rustix:src/fs/openat2.rs` -> `src/file.rs` -- `struct open_how` as `OpenHow`, of the C library's bits, with `READ_BENEATH` and `WRITE_BENEATH`, and the directory an `At`; the typed interface, of `OFlags`, `Mode` and `ResolveFlags`, is atomos-syscall's `src/fs/mod.rs`: the replacement and the CI's driver open beneath a directory without atomos-syscall's flag types (decision 0200)
- `rustix:src/io/errno.rs` -> `src/errno.rs` -- `kind` and the conversion into `std::io::Error` kept, `Display` and `Debug` by `thiserror` and the derive, as the standard library says the number; the `Result` alias, the builds without the standard library and `retry_on_intr` not taken here: atomos builds with the standard library, and a call a signal interrupts is made again by its caller (`random::fill` here, atomos-syscall's `io::retry_on_intr` there)
- `rustix:src/net/netdevice.rs` -> `src/netdevice.rs` -- `name_to_index` alone, through any socket that is `AsFd`, beside a card's flags read and set (`InterfaceFlags`, `interface_flags`, `set_interface_flags`), atomos's own; `index_to_name`, `index_to_name_inlined` and `InlinedName` not taken: no caller names a card by its index, and the flags bring up the loopback of a network of a process's own
- `rustix:src/pid.rs` -> `src/process.rs` -- `Pid` with `from_raw` refusing a negative number, `from_child` taking the child's `id()` and refusing one above `i32::MAX`, and `as_raw_nonzero`; `RawPid`, `INIT`, `from_raw_unchecked`, `as_raw_pid`, `as_raw`, `is_init` and the formatting traits not taken: a negative number as a `Pid` would name a process group, or every process, to `kill(2)`, so none is made, and no caller asks the rest
- `rustix:src/process/id.rs` (listed by atomos-syscall) -> `src/process.rs` -- `setpgid`, `getpgid` and `getpgrp` alone, over the raw calls, `getpgid` and `getpgrp` refusing a nought group with `Errno::INVAL` rather than make a `Pid` of it unchecked, and `getpgrp` answering that failure where rustix's is infallible; atomos-syscall's `src/process.rs` keeps the IDs and `setsid`: the calls a shell's job control makes, beneath atomos-syscall (decision 0200, D-20261230-0011)
- `rustix:src/process/kill.rs` -> `src/process.rs` -- `kill_process` and `kill_process_group` alone, beside `kill_every_process` (`kill(-1)`), atomos's own; `kill_current_process_group` and the `test_kill_*` calls not taken: the calls atomos's supervisors and its test runner make, each over the one `raw::process::kill` (decision 0125)
- `rustix:src/process/prctl.rs` -> `src/process.rs` -- `set_parent_process_death_signal` and `parent_process_death_signal` of an `Option<Signal>` as rustix has them, the signal read back through `Signal::from_raw` rather than an unchecked constructor, and `set_child_subreaper` taking no argument and making this process the reaper where rustix's takes an `Option<Pid>`; `child_subreaper`, the dumpable flag (atomos-syscall's `src/process.rs`) and every other request of the file not taken: a supervisor makes itself the reaper of its orphans and never names another, a number no signal has is the kernel's to refuse (decision 0125), and each `prctl` atomos makes is a function of its own
- `rustix:src/process/prctl.rs` -> `src/raw/process.rs` -- `PR_SET_CHILD_SUBREAPER`, `PR_SET_PDEATHSIG` and `PR_GET_PDEATHSIG` each the C library's `prctl` called directly with its unused arguments nought, where rustix goes through its `prctl_2args` and `prctl_get_at_arg2_optional` helpers of `src/prctl.rs`: one call each, under the preconditions `raw` names (decision 0125)
- `rustix:src/process/rlimit.rs` -> `src/limit.rs` -- `Rlimit` and `getrlimit`, `setrlimit` and `prlimit`, all three over one `prlimit64` call, `getrlimit` answering its failure rather than taking none for no limit; `Resource` the nine resources atomos limits, named for what they limit: the calls atomos makes, said rather than guessed (decision 0125), beneath atomos-syscall so that the CI's driver sets the limit of open descriptors every job starts with (decision 0200)
- `rustix:src/process/umask.rs` -> `src/process.rs` -- `umask` of the mode's bits as a `u32`, where rustix types it with `fs::Mode`; atomos-syscall's `process::umask` types it with `fs::Mode`: this crate has no file mode types, which are atomos-syscall's (decision 0200)
- `rustix:src/process/wait.rs` -> `src/process.rs` -- `waitid` alone, of `WaitId::Pid`, `WaitId::All`, `WaitId::Pgid` as `Group` and `WaitId::PidFd` as `Pidfd`, answering the child's ID and what became of it (`Waited`, of a `WaitStatus` read from `si_code` and `si_status`, the child exited, killed, dumped, stopped, continued or trapped) where rustix answers a `WaitIdStatus` of the raw `siginfo_t`; `waitpid`, `waitpgid`, `wait`, `WaitOptions`, rustix's `WaitStatus` word and `WaitIdStatus` not taken, and atomos-syscall's `waitid_pidfd` is the pidfd's wait for an end: atomos waits for a child by its ID, its group or its pidfd, as a shell waits for a job to end, stop or continue, and a raw status no caller reads (decision 0125)
- `rustix:src/rand/getrandom.rs` -> `src/random.rs` -- no flag; `fill`, every byte, made again where a signal interrupted the call or the kernel gave fewer bytes, atomos's own: the kernel's randomness for what is not secret, an identifier or a name, while what is secret is drawn from atomos-cryptography's generator (decision 0074)
- `rustix:src/signal.rs` -> `src/process.rs` -- `Signal` over an `i32` with the sixteen constants atomos sends, notes or ignores, `ABORT` named `ABRT` and `CHILD` `CHLD`, `from_raw` safe, `realtime` and `every_realtime` counted from glibc's `SIGRTMIN`, and `Display` by signal(7)'s names where rustix has `Debug`; the signals noted (`note_signals`, `noted_signal`, `times_noted`), a signal's disposition set to its default or ignored and read (`set_signal_action`, `signal_disposition`) and `raise` atomos's own: a number that is no signal is the kernel's `EINVAL` where it reaches a call, so making one needs no `unsafe`, and a shell and its commands keep a signal ignored or at its default and end by the one that ended their work (decision 0125)
- `rustix:src/termios/tc.rs` -> `src/termios.rs` -- `tcgetattr`, `tcsetattr`, `tcgetwinsize`, `tcsetwinsize`, `tcgetpgrp`, `tcsetpgrp`, `tcgetsid`, `tcflush` and `tcdrain`, over `impl AsFd`, `tcgetpgrp` answering `None` where a terminal has no foreground group, where rustix answers `OPNOTSUPP`, atomos's own; `tcflow` and `tcsendbreak` not taken: the calls a shell's job control and atomos's terminal programs make (D-20261230-0011), a terminal of no session no failure, and no caller flows or breaks a line
- `rustix:src/termios/types.rs` -> `src/termios.rs` -- `Termios` of the kernel's `struct termios2` whole, its input, output, control and local modes, its line discipline, its control characters and both speeds as numbers of bits a second, the speeds' codes in `c_cflag` written from the numbers on every set (`BOTHER` for a speed without a code of its own); its fields private, read by methods and changed by `with_` methods (REQ-SYSCALL-29), the control characters by an enum of the kernel's names (`SpecialCodeIndex`), and raw mode in safe code as cfmakeraw(3) defines it, with a read of one byte, atomos's own; `InputModes`, `OutputModes`, `ControlModes` and `LocalModes` of the flags Linux names, `OptionalActions` of `Now`, `Drain` and `Flush`, `QueueSelector` of its three queues, `Winsize` of rows, columns and pixels; `Action`, the `speed` constants, `SpecialCodes` and other platforms' flags not taken: a shell sets a terminal's every setting and puts back what it read, a speed is set by its number, and no caller flows a line (decision 0125)
- `rustix:src/thread/setns.rs` -> `src/thread.rs` -- `UnshareFlags` of the six `CLONE_NEW*` namespaces atomos asks for, without `FILES`, `FS`, `SYSVSEM`, `NEWCGROUP` and `NEWTIME`, and `unshare` safe, refusing any other bit with `EINVAL` before the kernel is asked, where rustix deprecates its safe `unshare` and offers `unshare_unsafe`; `setns` and its namespace types not taken: no flag unshares the descriptor table, so the call cannot leave another thread with a descriptor no longer its own, and is safe by what it can be told (decision 0125); not-needed: rustix itself deprecated its safe `unshare` for that unsoundness
- own -> `src/accounting.rs` -- what the kernel counts of a process's work and waits, read from `/proc` through `src/proc_pid.rs`; the pressure files are `src/control_group/pressure.rs`'s
- own -> `src/bounded/mod.rs` -- the one bounded read of a file or a stream, held to its bound and one byte; the standard library's reads
- own -> `src/bounded/tests.rs`
- own -> `src/control_group/cpu_stat.rs` -- a control group's `cpu.stat`, its time and its throttling, read by atomos's own reader
- own -> `src/control_group/group_events.rs` -- a control group's `cgroup.events`, whether it holds a process and whether it is frozen, read by atomos's own reader
- own -> `src/control_group/memory_events.rs` -- a control group's `memory.events`, its six counts, read by atomos's own reader
- own -> `src/control_group/memory_peak.rs` -- a control group's `memory.peak`, read by atomos's own reader
- own -> `src/control_group/memory_stat.rs` -- a control group's `memory.stat`, what of it the kernel takes back and what reclaim scanned and refaulted, read by atomos's own reader
- own -> `src/control_group/pressure.rs` -- a control group's or the machine's pressure stall information (`cpu.pressure`, `io.pressure`, `memory.pressure`, `irq.pressure`), each line's shares and total, read by atomos's own reader
- own -> `src/control_group/mod.rs` -- the kernel's control groups, version 2, each file read or written whole through the standard library
- own -> `src/control_group/tightest.rs` -- the one rule of a group's room, the bounded group along a process's path that leaves it least, read by atomos's own readers
- own -> `src/jobserver.rs` -- the GNU make jobserver a process is handed, read from the flags its environment names as GNU make's manual, "Sharing Job Slots with GNU make", gives them; moved from atomos-ci's runner
- own -> `src/kept.rs` -- a kept place's directory held by its descriptor, read through `openat(2)` and written by the crate's own replacement alone; the standard library's and the crate's calls
- own -> `src/lib.rs`
- own -> `src/locked.rs` -- a lock on a file by `flock(2)`, let go by `LOCK_UN`; the standard library's calls
- own -> `src/machine.rs` -- the cores a process may use, the one count the CI's driver and the engine's job server share; moved from atomos-ci
- own -> `src/mapping.rs` -- the kinds of the one `mmap(2)`, and which files are mapped for reading, judged by their seals or the verified layer's device, owner and mode (decision 0393); rustix's `mm` leaves every access to its caller's `unsafe`
- own -> `src/memory/mod.rs` -- the size of a process's pages, and its secret memory, `memfd_secret(2)`'s, held in guarded regions and wiped as it goes; the page size a `sysconf` call, as `rustix:src/param/` gives it, which atomos-syscall lists as not taken
- own -> `src/memory/tests.rs`
- own -> `src/meminfo.rs` -- the kernel's `/proc/meminfo`, read by its one parser; rustix reads no such file
- own -> `src/proc_pid.rs` -- a process group's processes, a process's threads and what each thread is doing, read from `/proc` as proc(5) gives it; the standard library's reads
- own -> `src/processor_time.rs` -- the processors' time of `/proc/stat` and a process's of `/proc/<pid>/stat`, as proc(5) gives them; the standard library's parsing, moved from the CI's driver
- own -> `src/raw/mapping.rs` -- `mmap(2)`, `munmap(2)`, `mlock(2)` and `mincore(2)`, written from their manual pages (Linux 6.12, glibc 2.41), the reads and writes of what they map, what is asked of a mapping's own range -- its pages locked, and which of them are in memory --, and the slice of what nothing can change (SC-19 to SC-21)
- own -> `src/raw/memory.rs` -- `memfd_secret(2)`, the advice on its mapping, written from their manual pages and Linux 6.12's mm/secretmem.c; the page size by `sysconf(_SC_PAGESIZE)`, moved here from atomos-syscall's `raw/system.rs`
- own -> `src/processor_ticks.rs` -- the processors' ticks of the kernel's `/proc/stat`, read by its one parser; rustix reads no such file
- own -> `src/processor_time.rs` -- a process's processor time of `/proc/<pid>/stat`, as proc(5) gives it; the standard library's parsing, moved from the CI's driver
- own -> `src/replacement/mod.rs` -- a file's content replaced whole and a name moved, the one way (CONTRIBUTING §5d rule 52)
- own -> `src/replacement/tests.rs`
- own -> `src/supervision/bound.rs` -- the runner's bound, ending and stop (decision 0200, roadmap M0.294)
- own -> `src/supervision/mod.rs` -- the one runner of a child program (decision 0200, roadmap M0.294)
- own -> `src/supervision/started.rs` -- a started program followed to its end: its streams drained, its end heard by its pidfd in one `poll(2)` of `src/event.rs`
- own -> `src/supervision/tests.rs` -- the tests of `src/supervision/`
- own -> `src/temporary.rs` -- the one temporary directory of atomos's programs, removed when dropped
