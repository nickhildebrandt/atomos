# 0149 -- calloop adopted as `atomos-event-loop`, and no forks: another's code is a dependency as published or adopted

**Date:** 2026-12-20 · **Status:** amended; accepted (the owner's rule, by voice,
2026-12-20 ~20:20: "forks/ makes no sense; we don't fork -- we take
repositories in, change them heavily and remove a lot"; Q-596) ·
**Paragraphs:** §3, §4, §5, §5d, §7, §10 · **Amends:** [decision
0112](0112-atomos-s-own-smithay-fork.md) (its point 5 ends) and [decision
0125](0125-atomos-syscall.md) (two files more followed) · [measurement
0137](../measurements/0137-the-adopted-event-loop.md) · **Amended by:** Q-346
(Kanidm not adopted, Identity written new); block originmanifest,
2026-12-24 (what adopted means, and the origin a crate declares);
[decision 0381](0381-atomos-reactor-the-one-i-o-engine.md) (2026-12-25:
the loop is atomos-reactor's too, given a `Duplex` source and a vacant
place taken from a list); block
filewatch, 2026-12-27 (the file system watched)

## Context

Decision 0112 brought calloop 0.14.5 in as the compositor's event loop, and
with it a second way to take in another's code beside adoption: a **fork**,
the published crate kept under `forks/calloop/` as crates.io served it, but
for one line of its manifest -- tracing without its `log` feature -- put in
place by `[patch.crates-io]` in both workspaces and held to the published
files by `ci/forks.py`. It was no member, so no rule of atomos code read
it: its `unsafe`, its style and its polling crate were upstream's.

The owner ruled on 2026-12-20 that there is no such second way. Code taken
into the repository is *adopted*: atomos's own from then on, restructured
and trimmed to what atomos uses, held to the whole standard, with no
compatibility owed upstream -- as `atomos-syscall` adopted rustix (decision
0125), `atomos-yaml` and `atomos-jinja` their sources, and
`atomos-multiprecision` rug (decision 0131). A fork is neither: it keeps
upstream's code and calls it ours.

## Decision

1. **One way.** Another's code is a dependency as published, or adopted
   under `crates/` as a member held to every rule (CONTRIBUTING §5d rule
   4). There is no `forks/` folder, no `[patch]` or `[replace]` table, no
   `ci/forks.tsv`, `ci/forks/` or `ci/forks.py`, and no `check_forks`; the
   `deps` stage's `check_published_or_adopted` fails a `[patch]` or
   `[replace]` table in either manifest and a package of either lock from
   a path outside `crates/` and the fuzz targets, which `cargo deny`'s
   source rules do not see. `ci/debian-copyright.py` refuses such a
   package too, rather than naming it.
2. **calloop is adopted as `atomos-event-loop`**, named for what it holds,
   as `atomos-syscall` and `atomos-multiprecision` are: the compositor's
   event loop, Apache-2.0 with calloop's MIT notice in `ATTRIBUTION.md`,
   `#![forbid(unsafe_code)]`, depending on `atomos-syscall` alone.
   `atomos-wayland` and `atomos-compositor` depend on it. It keeps
   calloop's design -- an `EventLoop` of sources, each an `EventSource`
   with its callback, composed sources telling their parts apart by
   `Token`s, the timers in the loop's own heap -- and is trimmed to what
   the two crates use: `Generic`, `Timer` and `Signals`. Not taken: the
   futures executor and adapters, channels, ping and its eventfd and pipe
   backends, stream and transient sources, idle callbacks, `LoopSignal`
   and `run`, the macros, `Readiness`, `Interest`, `Mode`, metadata and
   `InsertError`.
3. **Its kernel interface is `atomos-syscall`'s.** The polling crate and
   `nix` give way to safe calls `atomos-syscall` gains, each tested against
   the kernel: `event::epoll` (create, add, modify, delete and
   `epoll_pwait2(2)`, adopted from rustix 1.1.6 like the rest of the crate,
   so `ci/adopted/rustix.sha256` follows two files more), the `signal`
   module (a signal set, `pthread_sigmask(3)`, `signalfd(2)` and its
   record read, atomos's own, as rustix has no signalfd), `Signal::INT`,
   `Errno::MFILE` and `TimerfdClockId::Monotonic`. The signalfd record is
   read into the C library's structure inside `raw`, so nothing parses it
   in safe code and no fuzz target is needed: the crate reads no format.
4. **What it does otherwise than calloop, and why:**
   - **Every timed wait ends by one timer descriptor of the loop's own**,
     on `CLOCK_MONOTONIC`, the clock of `Instant`, kept in the epoll set
     and armed only when the end of the wait changes. epoll's own timeout
     is stretched by the thread's timer slack, 50 µs by default, or a
     thousandth of the timeout where that is more, up to 100 ms; a first
     design that used it fired timers 53 to 72 µs late at the median, where
     the timer descriptor fires them 6 to 7 µs late, as calloop does. A
     dispatch of a ready descriptor makes two system calls where calloop's
     polling made five (two `epoll_ctl` that re-arm its one-shot interests
     in its timerfd and its notifier, and a failing `read` of the
     notifier), a timer's three, and takes 1.0 µs against 2.1 µs
     (measurement 0137).
   - **Read interest alone, level-triggered**, with no interest or mode to
     choose: every source of atomos reads. A paused `Generic` leaves the
     epoll set rather than staying in it with an empty interest, as epoll
     reports `EPOLLHUP` and `EPOLLERR` whatever the interest, and a
     hung-up descriptor would wake the loop for ever. A `Generic` dropped
     leaves the set, as calloop's did.
   - **Every failure is returned.** `dispatch` returns the first error --
     the kernel's refusal with the call named, a source's own, a token
     space exhausted, a registration token of no source, a source asked
     to change while it processes its events -- and calloop's logged
     warnings are gone with its tracing. A dispatch an error ends loses
     for good the timers that were due in it -- an error is meant to end
     the loop, as the compositor's does -- and the documentation says so.
   - **A timer leaves the heap when it is dropped or registered again**,
     where calloop's stays in it as a stale entry -- a timer enabled twice,
     or registered again before its due deadline was processed, fired
     twice -- and a place's generation moves on before its source
     registers, as calloop's does: nothing a refused composite source
     left behind is taken for the next source's.
   - **A wait a signal interrupts is taken up again** for what is left of
     its timeout (`EINTR`, a stop and a continue among its causes), as
     calloop's loop did; tests stop the waiting thread with
     `SIGSTOP` and `SIGCONT` to show it.
   - **Tokens never panic:** a source's parts beyond 65,536 are an error;
     the token is 64 bits on every target, and the last slot is the timer
     descriptor's.
   - **Sources and callbacks are `'static`**; the loop has no lifetime
     parameter, as no caller lent it anything.
   - **No tracing at all**, and so no `log` fallback: the reason for the
     fork is gone with it. `check_tracing_without_log` holds both locks
     to tracing without its `log` feature, so no other crate brings it
     back.
5. **Watched as adopted code is**: `ci/adopted.tsv` records calloop 0.14.5,
   taken and followed, with the `.crate`'s SHA-256, and
   `ci/adopted/calloop.sha256` the ten upstream files the crate follows,
   which `ATTRIBUTION.md` names module by module. 0.14.5 is the newest
   release on 2026-12-20.

## Consequences

- calloop, polling, concurrent-queue, crossbeam-utils, nix, cfg_aliases,
  windows-sys, windows-link and a second hermit-abi leave both lock
  files. rustix 1 stays, under tempfile, wayland-backend and
  wayland-server (and wayland-client in `Cargo.lock`); it is not atomos's
  to remove here.
- The workspace has seventy-three crates; the dependency direction table
  names `atomos-event-loop` with `atomos-syscall` alone.
- 2,641 lines of the crate (1,886 of `src`, 755 of tests) and 771 added
  to `atomos-syscall`, tests among them, stand for the 5,020 lines of
  the ten calloop files it follows and the 6,371 of polling under them;
  every line of `src` is covered by tests that assert.
- What the roadmap planned as forks is adopted code: the RAR reader
  (M12.27), lz4 and lz4-sys (M12.28) and s3s (M23.1) are recorded in
  `ci/adopted.tsv` when they come in (Kanidm struck, amendment of
  2026-12-23). An adopted `lz4-sys` holds `unsafe` FFI, which needs a place in CONTRIBUTING
  §3 -- a question for the owner.
- `atomos-wayland` is adopted code, as it always was in substance; its
  description, its documentation and the porting record say so.

## Amendment of 2026-12-21: a ping and a bounded channel

Decision 0219's interfaces open their bus connection on a thread and serve
it in the loop, so the loop gains two sources, general ones with their own
tests and every line covered, rather than a wakeup of the compositor's own:

- **`PingSource`**, after calloop's `sources/ping.rs` and its eventfd
  backend: an `eventfd(2)` (`atomos-syscall` gains `event::eventfd`) that
  a `Ping` counts up by two and the last handle's drop by one; the
  source's callback runs once for every ping between two dispatches, and
  the source leaves the loop at the dispatch after the last handle is
  dropped -- after its callback, where it was pinged first.
- **`Channel`**, after calloop's `sources/channel.rs`: a standard channel of
  a bound the caller names (at least one) whose every send pings the loop.
  A send into a full channel never waits: it is refused, and the value
  handed back (`Refused::Full`), as is one to a channel whose source is gone
  (`Refused::Closed`); no thread, the loop's own least of all, can be held
  up by a callback that has not run. At most the bound is handed over at
  one dispatch -- every value sent before the ping was read -- and once
  every sender is gone and what it sent handed over, the callback is told
  `Received::Closed` and the source leaves the loop.

`ci/adopted/calloop.sha256` follows three files more (thirteen), and
`ATTRIBUTION.md` names them.

## Alternatives

- **Keep the fork** (decision 0112, point 5): the owner's rule ends it,
  and it kept calloop's 9,147 lines of upstream's code, its `unsafe` and its
  polling crate outside every rule of atomos code.
- **calloop as published, its `log` fallback accepted**: the fallback in
  every program of the workspace and its lines uncovered in every crate
  that logs, as decision 0112 found.
- **An event loop of atomos's own, written fresh**: calloop's design --
  sources composed by tokens, callbacks handed the loop's data -- is what
  Smithay's and `atomos-wayland`'s code is written against; adopting it
  keeps that shape and its tests' knowledge, and costs no more code than
  writing it.
- **epoll's own timeout for timed waits**: one system call fewer a
  dispatch, and every timer 50 µs late (measurement 0137).
- **The timer descriptor armed lazily**, only when the end of a wait
  moves earlier, a later end left to a spurious wake: 0.4 µs a dispatch
  for one more state to get wrong.

## Amendment of 2026-12-22: the checks in the CI's driver

`check_published_or_adopted` is the `deps` stage's graph job since roadmap
M0.83 (decision 0200), reading the graph from the locks as they are. A
path package outside `crates/` is judged against the workspace's graph;
where that graph cannot be read, its failure is the one finding.
`check_tracing_without_log` is a construction: `deny.toml` bans tracing's
`log` feature (`[[bans.features]]`), and `cargo deny` holds both locks to
it.

## Amendment (2026-12-23, block tonightrecords): Kanidm is not adopted

The consequences named Kanidm as atomos Identity among the adopted code. The
owner decided on 2026-12-22 at about 21:43 (evening item 15.8 Q1) that atomos
Identity is Apache-2.0 and written new: Kanidm's and webauthn-rs's MPL-2.0
files stay MPL however much they change, so nothing of them is taken in, and
Kanidm is studied, never copied ([Q-346](../QUESTIONS.md#settled) and
[Q-596](../QUESTIONS.md#settled) as changed). It is struck from that list.

## Amendment of 2026-12-24 (block originmanifest; roadmap M0.377): what adopted means

"Adopted" was defined by its mechanism -- a crate "whose files follow
another's crate's" -- so that code taken from a Git repository (Smithay's
protocol frontend) or translated from another language fell outside its
wording. It is defined by what was done: another's source files taken in
and followed file by file, whatever their language or where they are
published, are adopted; another's program re-implemented and followed as a
whole, release by release (rulebook R19), is ported; another's work read
with no line translated is studied; code generated from another's data
is generated; everything else is atomos's own. Each crate says which in its
manifest's `[package.metadata.atomos.origin]` (CONTRIBUTING §5d rule 47,
C-ORIGIN-1), decided by the brief that creates or changes it. "No forks"
stands as decided: the kinds name what a crate is, never a third way to
take another's code.

## Amendment of 2026-12-27 (block filewatch; roadmap M22.622): the file system watched

Every program that waited for a file, a directory or a mount wrote its own
watch over inotify(7) or took GLib's `GFileMonitor` and
`GUnixMountMonitor` (the GLib exit's gap G1); the owner's rule of
D-20261226-2153 asks for each core technology once. The loop, which every
program of atomos without GLib runs on, gains the one watch, as general
sources with their own tests and every line covered, in a module of their
own (`watch`), atomos's own code beside the adopted:

- **`FileWatch`**: a directory's names, or one file through its
  directory, by inotify(7), told as typed changes -- made, contents
  changed, metadata changed, a write closed, moved, removed, a file
  renamed over the watched one, changes lost to the queue's overflow, the
  watch's end. A rename's two halves are paired by their cookie; where a
  read falls between them, reading the watched directory's entries waits
  the rename out under the lock it holds until both are queued
  ([measurement 0448](../measurements/0448-a-rename-s-two-events-split-by-a-read.md)),
  never a while. A dispatch reads a bounded share of the kernel's queue
  and waits at most once; what it cannot settle yet it holds back, and
  wakes itself by a `Ping` of its own to settle it at the next, so that a
  stream of renames keeps no other source waiting. A burst of a file's
  writes read at once is told once. A watched file is known by its device
  and inode numbers and the time it was made (`statx(2)`'s `STATX_BTIME`,
  added to atomos-syscall's `Statx`): the events that make, remove or move
  its name are the cue to look it up, and a change is told only where its
  name came to hold another file than the one told -- once, however far the
  look ran ahead of the events. The directory is held by its path, which
  each look checks still names it, never by a descriptor, whose reference
  would keep the kernel from telling its removal. A look or a wait the
  kernel refuses is told as changes lost; only a refused read of the
  inotify descriptor itself is the loop's error.
- **One inotify instance a thread.** The kernel allows a user
  `max_user_instances` instances (128 by default) across all of the
  user's programs, and 125 test buses once used them up (measurement
  0170). So a thread's `FileWatch`es share one, made by the first and
  closed with the last; each waits on a duplicate descriptor of it, and
  the one that reads the queue hands each event to the watches of its
  directory and wakes them. Two watches of one directory are the
  kernel's one watch of it, taken away by `inotify_rm_watch(2)` -- a
  call added to `atomos-syscall` for it (the coordinator, 2026-12-27) --
  with the last of them.
- **`MountWatch`**: the mount table, told whole by `atomos-mounts`' one
  reader each time the kernel marks `proc_pid_mountinfo(5)` changed, or
  why it could not be read then (a `Result` to the callback: the change
  is consumed as epoll reports it, and the loop goes on). The
  kernel says a change as `POLLPRI` and `POLLERR` together, and epoll
  tells a failure unasked, so the table is a `Generic` waited for its
  hang-up or failure alone: no interest of its own in the loop's `Poll`.

The crate depends on `atomos-mounts` for the table's reader; its
specification is the area WATCH (`docs/specification/watch.md`). The
rule that a program watches the file system through these alone, never
an inotify descriptor or a poll of its own, becomes a check in coretech's
hard-check block; the programs that hold their own still are named with
their blocks in roadmap M22.622. The watch lands after servingloop and is
ported onto its `EventSource` (the coordinator, 2026-12-27).
