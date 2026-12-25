# Attribution

This crate is part of atomos-syscall's adoption of **rustix** 1.1.6
(repository <https://github.com/bytecodealliance/rustix>): the part of
atomos-syscall that a process's own calls are, moved beneath it so that the
CI's driver builds without atomos-syscall (decision 0200). Its origin, its
licence, rustix's copyright statement and its authors are as
`crates/atomos-syscall/ATTRIBUTION.md` records them; the watch upstream is
that crate's row of `ci/adopted.tsv`, which names every upstream file both
crates follow. rustix is named here as the origin only; the code is
atomos's own, held to atomos's whole standard, and compatible with nothing
upstream.

Every file was changed: each source file of this crate says in its header
which part of rustix it follows and what is atomos's own, as the Apache
License's section 4(b) asks.

## What was taken, file by file

- `errno` -- `src/io/errno.rs`, `src/backend/libc/io/errno.rs` (a newtype
  over the number; only the constants atomos names).
- `process` -- `src/process/id.rs`, `src/process/kill.rs`,
  `src/process/wait.rs`, `src/process/umask.rs`, `src/pid.rs`,
  `src/signal.rs` (the signals noted, the subreaper and the parent's death
  signal atomos's own).
- `termios` -- `src/termios/tc.rs`, `src/termios/types.rs`.
- `thread` -- `src/thread/setns.rs` (`unshare` safe, as no flag unshares
  the descriptor table: atomos's own).
- `netdevice` -- `src/net/netdevice.rs`,
  `src/backend/libc/net/netdevice.rs` (a card's flags, read and set:
  atomos's own).
- `raw` -- `src/backend/libc/conv.rs`,
  `src/backend/libc/process/syscalls.rs`, `src/backend/libc/process/wait.rs`,
  `src/backend/libc/termios/syscalls.rs`,
  `src/backend/libc/thread/syscalls.rs`.
