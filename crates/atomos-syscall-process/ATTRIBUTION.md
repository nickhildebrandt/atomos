# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rustix | crates.io | 1.1.6 | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

This crate is part of atomos-syscall's adoption of **rustix** 1.1.6
(repository <https://github.com/bytecodealliance/rustix>): the part of
atomos-syscall that a process's own calls are, moved beneath it so that the
CI's driver builds without atomos-syscall (decision 0200). Its origin, its
licence, rustix's copyright statement, its authors and the release it
follows now, 1.1.7, read for both crates, are as
`crates/atomos-syscall/ATTRIBUTION.md` records them. rustix is named here as
the origin only; the code is atomos's own, held to atomos's whole standard,
and compatible with nothing upstream. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, the upstream files it follows
are hashed in `ci/adopted/rustix.sha256` -- one set for both crates, each
file listed by the one whose code follows it -- and stage 1's conformance
rule C-ORIGIN-1 holds the three equal.

Every file was changed: each source file of this crate says in its header
which part of rustix it follows and what is atomos's own, as the Apache
License's section 4(b) asks.

## Files

- `rustix:src/backend/libc/io/errno.rs` -> `src/errno.rs` -- a newtype over the number; only the constants atomos names
- `rustix:src/backend/libc/net/netdevice.rs` -> `src/raw/netdevice.rs`
- `rustix:src/backend/libc/process/wait.rs` -> `src/process.rs` -- the `W*` options of `WaitIdOptions`; atomos-syscall's `waitid_pidfd` takes the same
- `rustix:src/backend/libc/rand/syscalls.rs` -> `src/raw/random.rs`
- `rustix:src/backend/libc/termios/syscalls.rs` -> `src/raw/termios.rs`
- `rustix:src/fs/openat2.rs` -> `src/file.rs` -- `struct open_how` as `OpenHow`; the typed interface, of `OFlags`, `Mode` and `ResolveFlags`, is atomos-syscall's `src/fs/mod.rs`
- `rustix:src/io/errno.rs` -> `src/errno.rs`
- `rustix:src/net/netdevice.rs` -> `src/netdevice.rs` -- a card's flags, read and set: atomos's own
- `rustix:src/pid.rs` -> `src/process.rs`
- `rustix:src/process/kill.rs` -> `src/process.rs`
- `rustix:src/process/rlimit.rs` -> `src/limit.rs`
- `rustix:src/process/umask.rs` -> `src/process.rs` -- atomos-syscall's `process::umask` types it with `fs::Mode`
- `rustix:src/process/wait.rs` -> `src/process.rs` -- atomos-syscall's `waitid_pidfd` is the pidfd's case
- `rustix:src/rand/getrandom.rs` -> `src/random.rs` -- no flag; `fill`, every byte, atomos's own
- `rustix:src/signal.rs` -> `src/process.rs` -- the signals noted, the subreaper and the parent's death signal atomos's own
- `rustix:src/termios/tc.rs` -> `src/termios.rs`
- `rustix:src/termios/types.rs` -> `src/termios.rs`
- `rustix:src/thread/setns.rs` -> `src/thread.rs` -- `unshare` safe, as no flag unshares the descriptor table: atomos's own
- own -> `src/control_group/cpu_stat.rs` -- a control group's `cpu.stat`, read by atomos's own reader
- own -> `src/control_group/memory_peak.rs` -- a control group's `memory.peak`, read by atomos's own reader
- own -> `src/control_group/memory_stat.rs` -- a control group's `memory.stat`, what of it the kernel takes back, read by atomos's own reader
- own -> `src/control_group/mod.rs`
- own -> `src/lib.rs`
- own -> `src/locked.rs` -- a lock on a file by `flock(2)`, let go by `LOCK_UN`; the standard library's calls
- own -> `src/mapping.rs` -- the kinds of the one `mmap(2)`, and which files are mapped for reading, judged by their seals or the verified layer's device, owner and mode (decision 0393); rustix's `mm` leaves every access to its caller's `unsafe`
- own -> `src/memory/mod.rs` -- the size of a process's pages, and its secret memory, `memfd_secret(2)`'s, held in guarded regions and wiped as it goes; the page size a `sysconf` call, as `rustix:src/param/` gives it, which atomos-syscall lists as not taken
- own -> `src/memory/tests.rs`
- own -> `src/proc_pid.rs` -- a process group's processes, a process's threads and what each thread is doing, read from `/proc` as proc(5) gives it; the standard library's reads
- own -> `src/meminfo.rs` -- the kernel's `/proc/meminfo`, read by its one parser; rustix reads no such file
- own -> `src/raw/file.rs` -- `openat2(2)` through `syscall(2)`, as `rustix:src/backend/libc/fs/syscalls.rs` makes it, which atomos-syscall lists for its `src/raw/fs.rs`; `fcntl(2)`'s `F_GET_SEALS` atomos's own
- own -> `src/raw/mapping.rs` -- `mmap(2)` and `munmap(2)`, written from their manual pages (Linux 6.12, glibc 2.41), the reads and writes of what they map, and the slice of what nothing can change (SC-19 to SC-21)
- own -> `src/raw/memory.rs` -- `memfd_secret(2)`, the advice on its mapping, written from their manual pages and Linux 6.12's mm/secretmem.c; the page size by `sysconf(_SC_PAGESIZE)`, moved here from atomos-syscall's `raw/system.rs`
- own -> `src/raw/mod.rs` -- `checked`, `owned_long` and `zeroed`, as `rustix:src/backend/libc/conv.rs` converts a call's return, which atomos-syscall lists for its `src/raw/mod.rs`
- own -> `src/raw/process.rs` -- `kill`, `waitid`, `umask` and `prlimit` as `rustix:src/backend/libc/process/syscalls.rs` makes them, which atomos-syscall lists for its `src/raw/process.rs`; the signals noted, `wait4`, the subreaper and the parent's death signal atomos's own
- own -> `src/raw/thread.rs` -- `unshare` as `rustix:src/backend/libc/thread/syscalls.rs` makes it, which atomos-syscall lists for its `src/raw/thread.rs`
- own -> `src/replacement.rs` -- a file's content replaced whole and a name moved, the one way (§5d rule 52)
- own -> `src/temporary.rs` -- the one temporary directory of atomos's programs, removed when dropped
