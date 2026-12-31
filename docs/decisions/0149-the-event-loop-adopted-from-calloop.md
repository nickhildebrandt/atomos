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
filewatch, 2026-12-27 (the file system watched); [decision
0023](0023-the-command-line-shows-and-says.md) as amended 2026-12-28 (the
refusal of tracing's `log` feature ends); block oneserving, 2026-12-29
(one kind of source for a descriptor: the `Duplex` source made
`Generic`'s holder's end); block oneserving, 2026-12-29 (one store of
deadlines, and now read on one clock;
[measurement 0524](../measurements/0524-the-one-store-of-deadlines.md));
block reactorbar, 2026-12-31 (a wait's end handed as a moment, and an
entry's deadline moved in one step;
[measurement 0568](../measurements/0568-the-reactor-s-cost-a-request-against-bare-epoll.md);
block servingusers5, 2026-12-31 (a hang-up told apart, and a wait that
took in all it takes said so;
[measurement 0572](../measurements/0572-a-wake-of-the-bus-on-poll-and-on-the-event-loop.md));
block servingusers2, 2026-12-31 (point 4: one timer descriptor a clock,
and one form of a moment to fire again at)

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
   `atomos-wayland` and `atomos-compositor` depend on it. **Amended
   2026-12-23** (block eventloopsound): atomos's event loop, not the
   compositor's alone -- atomos-notifications and atomos-reflect wait on it
   too -- and it depends on `atomos-syscall` and `atomos-syscall-process`,
   the error number and the process's signals (decision 0200). It keeps
   calloop's design -- an `EventLoop` of sources, each an `EventSource`
   with its callback, composed sources telling their parts apart by
   `Token`s, the timers in the loop's own heap -- and is trimmed to what
   the two crates use: `Generic`, `Timer` and `Signals`. Not taken: the
   futures executor and adapters, channels, ping and its eventfd and pipe
   backends, stream and transient sources, idle callbacks, `LoopSignal`
   and `run`, the macros, `Readiness`, `Interest`, `Mode`, metadata and
   `InsertError`. **Amended 2026-12-26** (block servingloop): `Readiness`,
   `Interest`, `run` with its `Stop` (calloop's `LoopSignal`) and
   `LoopHandle::update` came with their callers, the serving loop
   (below).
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
   **Amended 2026-12-26** (block servingloop, archreview-r70 R70-12): the
   format reason stands; the loop's state machine has a fuzz target of its
   own, `drive_event_loop`, which drives it by sequences of operations.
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
     (measurement 0137). **Amended 2026-12-29** (block updatedeadlines3:
     this is the one loop, and no program keeps an epoll or a timerfd of
     its own): a moment of the wall clock waits in the loop too, told
     once the clock reads it and whenever the clock is set -- since
     2026-12-31 a timer of the one kind, on the wall clock (below; the
     coordinator's ruling of 2026-12-31 14:2x on servingusers2's review,
     decision 1 (a): the second of the two to land folds the wall clock
     into `TimerClock`, and `WallTimer` goes). **Amended 2026-12-31** (block reactorbar,
     measurement 0568): a wait's end may be handed as a moment
     (`EventLoop::dispatch_until`), so that a holder whose next deadline
     stays arms nothing again, and a dispatch of a ready descriptor makes
     one system call (the amendment of 2026-12-31 below). **Amended 2026-12-31** (block servingusers2,
     D-20261226-2153: a timer on a chosen clock): one timer descriptor a
     clock. A `Timer` counts on the clock it is made for,
     `TimerClock::Monotonic` by default, `Boottime` -- which counts a
     suspend, as a power service's wait for the machine to sleep must --
     or `BoottimeAlarm`, which wakes the machine from a suspend where the
     process may (`CAP_WAKE_ALARM`; refused at its registration where it
     may not). Each boot clock's descriptor is made at the first timer of
     that clock and armed, as the monotonic one is, only when its earliest
     deadline changes; each clock keeps its deadlines in a store of its
     own, a boot clock's moments being the time since the machine booted.
     A dispatch hands the timers due on every clock in the order they came
     due -- the one due longest first, each reckoned on its own clock --
     and of those due as long, the monotonic clock's, the boot clock's and
     its alarm's; a boot clock's timer that asks to fire again does so from
     that clock as the wait before the dispatch read it, so that firing
     never asks the kernel. A wait with no timeout ends at a boot clock's
     deadline by that clock's descriptor; `EventLoop::next_deadline` names
     the monotonic clock's alone. A test's clock moves both: a suspend
     moves the boot clock and not the monotonic one (`tests/clock.rs`, its
     property of the order across clocks). And `TimerClock::Realtime`, the
     wall clock, a date (`Moment::Realtime`, a `SystemTime`): its
     descriptor, made at its first timer as a boot clock's is, is armed for
     the earliest moment itself (`TFD_TIMER_ABSTIME`), so that the clock
     set forward past it brings it due at once, and cancelled as the clock
     is set (`TFD_TIMER_CANCEL_ON_SET`, the read's `ECANCELED`): every timer
     of the wall clock is then told, once, with the clock's now in place of
     its moment, and asks again or leaves by what its callback returns, as
     a timer that came due does (`src/wall.rs`; `tests/wall.rs`, and the
     timer's own test of a set told). Of timers due as long, the wall
     clock's come last. A timer's callback asks it to fire again after a
     duration on its clock (`TimeoutAction::ToDuration`) or at a moment
     of its own clock (`TimeoutAction::ToMoment`, the one form of a moment:
     the coordinator's ruling coretech-r143 A143-1 of 2027-01-01, which
     joins block uitime's `ToInstant(Instant)` into it): a moment of
     another clock -- a monotonic instant for a timer of the boot or the
     wall clock, which would come due at the wrong time after a suspend or
     a set of the clock -- is refused, and the timer fires no more (the
     timer's test of a wall clock's timer re-armed at a date).
   - **Read interest alone, level-triggered**, with no interest or mode to
     choose: every source of atomos reads. **Amended 2026-12-26** (block
     servingloop, archreview-r27 R27-7): read and write interest, still
     level-triggered with no mode to choose -- a serving program waits for
     room to write while it has something queued (below). A paused `Generic` leaves the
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
     **Amended 2026-12-23** (block eventloopsound): ended by construction,
     no caller's convention (below).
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
   release on 2026-12-20. **Amended 2026-12-23** (block eventloopsound):
   thirteen files since the amendment of 2026-12-21, and upstream's own
   tests that apply came with the code (below).

## Consequences

- calloop, polling, concurrent-queue, crossbeam-utils, nix, cfg_aliases,
  windows-sys, windows-link and a second hermit-abi leave both lock
  files. rustix 1 stays, under tempfile, wayland-backend and
  wayland-server (and wayland-client in `Cargo.lock`); it is not atomos's
  to remove here.
- The workspace has seventy-three crates; the dependency direction table
  names `atomos-event-loop` with `atomos-syscall` alone. **Amended
  2026-12-23** (block eventloopsound): with `atomos-syscall` and
  `atomos-syscall-process`, and four crates on it.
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

## Amendment of 2026-12-23: the loop held to its own contract

The architecture review of 2026-12-23 (archreview-r27 R27-7, archreview-r36
R36-7) found four of the loop's promises held by words alone, and a
differential oracle against calloop and calloop's own tests found what its
suite lacked (block eventloopsound, roadmap M0.244). Each is now held by
construction, and each by a test:

- **A source's error is its own type.** `EventSource` has an associated
  `Error` (any `std::error::Error + Send + Sync`); the loop's
  `Error::Source` carries it as its cause, for a caller to inspect, and a
  person reads the source's own cause in the chain said whole (CONTRIBUTING
  §6). `Generic` takes its callback's error type as a parameter; a source
  that cannot fail -- a timer, the Wayland sockets, which pause rather than
  fail -- says `Infallible`. No source turns its error into an
  `io::Error::other` any more.
- **A failed dispatch ends the loop.** "An error is meant to end the loop"
  (§4) was a convention of each caller; now a dispatch that fails, or that
  a panic unwinds through, ends it, and every later dispatch, insertion
  and removal is refused with `Error::Ended`, without a wait -- so the
  timers due in the failed dispatch are never lost silently.
- **A loop dropped drops its sources.** A callback that holds a handle of
  its loop, as the compositor's do, made a cycle that kept the loop, its
  sources and their descriptors for ever; dropping the `EventLoop` now
  drops every source, and a handle left elsewhere answers `Error::Ended`.
- **A token names one source for good.** A place's generation was a
  16-bit counter that wrapped, so a token kept for 65,536 reuses of its
  place could remove an innocent source; a place whose last generation is
  spent is now retired, never given again -- 24 bytes for each 65,536
  sources inserted into one place.
- **`Signals` is made only in a process of one thread** (counted from
  `/proc/self/task`, `Error::Threads` otherwise), so that every thread
  blocks its signals by construction. It blocks them for good: its drop
  lifts nothing, since a signal that came after the last dispatch is
  pending, and lifting the block would hand it to its default action in
  the middle of the program's own ending (the reflector's goodbyes, the
  notifications' last write). Where its signalfd cannot be made, the mask
  is restored exactly -- the signals the program had blocked itself stay
  blocked -- by `pthread_sigmask(3)`'s old mask, which `atomos-syscall`'s
  call now returns. A child inherits the mask: the standard library's
  `Command` leaves it as it is, so a program that holds the source starts
  its children by `atomos_syscall::spawn::pidfd_spawn`, which empties it.
- **No API without a caller:** `LoopHandle::disable` and `enable` stay
  for their one caller, the reactor's worker, which rests its listener
  and watches it again (decision 0381), each refused once the loop ended
  (a source otherwise leaves by its `PostAction` or by `remove`, and a
  `Generic` pauses itself); `remove`, `RegistrationToken`, `Error::Stale`,
  `Error::Busy`, `TimeoutAction::ToDuration` and `TimeoutAction::ToMoment`
  (atomos-view's timer of a period, on the grid of its first) stay, each
  with its caller.
- **Upstream's tests came with the code:** the 25 of calloop's tests that
  apply are `tests/upstream.rs`, each naming its file; the oracle's
  scenarios are tests of their own (a descriptor's number reused, more
  ready descriptors than one wait takes, a duplicate insertion, a signal
  pending as the source is dropped, a child's mask), and a model of the
  places and the timer heap is held against random sequences of
  insertions, removals, failures and dispatches.
- **Measurement 0137's counts are a test:** `tests/cost.rs` counts the
  system calls of a dispatch in a trace (`strace -f -c`, the difference of
  two numbers of dispatches): one `epoll_pwait2` and one
  `timerfd_settime` for a ready descriptor, none of the latter where the
  wait ends where the last did, and a read of the timer descriptor besides
  for a timer. *(Amended 2026-12-31, block reactorbar: none of the latter
  for a dispatch until a moment that stays.)* Its timings are an ignored measurement test of the same
  file, run by hand on a quiet machine.

A closed descriptor cannot be inserted: `Generic` holds a value that owns
or borrows an open one, which I/O safety keeps open as long as the value.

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

*Amended 2026-12-28 (decision 0023 as amended that day, the block
ownevents):* that refusal ends, with REQ-CI-541 and REQ-DEP-5. No member
links tracing any more -- `deny.toml` refuses it, its core, its macros and
its subscriber to every member (REQ-DEP-290) --, and the manual's
toolchain, which alone still brings it, turns `log` on nowhere: a rule
against a fallback no graph can have would be a rule no change could
break.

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

## Amendment of 2026-12-26: write interest, a run to its end, and the serving loop

Every program of atomos's that serves a socket waited in a `poll(2)` loop of
its own, eight of ten of them for room to write as well as for something
to read (archreview-r1 A4, r4, r27 R27-7). The serving loop
(`atomos-serving`, decision 0136 point 2), which those programs move onto
one after the other, waits on this loop, so the loop gains
what those programs need, each with the caller that needs it and its
tests:

- **Write interest.** A `Generic` is waited for by its `Interest` --
  something to read, room to write, both, or its hang-up alone, which
  replaces the hang-up's own watch -- changed by `set_interest` and taking
  effect at its next registration, and level-triggered as before. A
  source is told what its descriptor was ready for: `process_events` takes
  the `Readiness` of the event as calloop's does, and a `Generic` hands it
  to its callback; a hang-up or a failure is both readable and writable, as
  the polling crate under calloop reads epoll's flags. A timer is told
  `Readiness::EMPTY`. The reactor's `DuplexSource`, whose holder's end
  changes what it is watched for at once, is watched by the same
  `Interest`: one type says what any descriptor of the loop waits for.
- **`LoopHandle::update`**, calloop's: a source registered again from
  outside its callback, as a connection another's callback queued
  something on now waits for room to write -- power's connections, whose
  answers and published states its rounds queue and send. From its own
  callback it is refused (`Error::Busy`); the callback returns
  `PostAction::Reregister`. A connection whose queue reaches its
  service's high water is waited for to write alone, and read no more
  until it drains (`Interest::WRITE`).
- **`EventLoop::run` and its `Stop`**, calloop's `run` and `LoopSignal` on
  the loop's one thread: the one way a program runs its loop to its end.
  Before each dispatch a turn is handed the data and says how long that
  dispatch may wait; a stop a callback asks ends the run after its
  dispatch, one the turn asks before the next, and one asked before the
  run began is forgotten. atomos-notifications and atomos-reflect run on
  it, and power and the Secret Service through atomos-serving; each wrote
  its own loop and stop flag, or `poll(2)` loop, before.
- **The order of a dispatch is said and tested:** the ready descriptors in
  the order the kernel readied them (epoll's ready list), then the timers
  due by their deadlines and, of equal ones, by their insertion; a source
  an earlier callback of the dispatch removed is not told. Nine scenarios
  hold it (`tests/order.rs`, from the architecture review's probes of
  2026-12-25, which ran them 200 times each on develop and on the loop's
  sound form: 9 of 9), and the state machine has its fuzz target,
  `drive_event_loop`, whose corpus is that review's campaign of 300 s on
  the sound form, which found nothing (1,643,366 inputs; against calloop
  0.14.5 no unexplained difference), and which drives sockets whose
  interest changes from outside their callbacks, registered again by
  `update`, and runs a callback stops, too. The calloop differential stays a
  review instrument: calloop as a development dependency would bring
  polling, rustix and tracing back for one test.

Requirements REQ-SERVING-1, REQ-SERVING-6, REQ-SERVING-8 and
REQ-SERVING-9 (`docs/specification/serving.md`).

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
their blocks in roadmap M22.622. The watch came after servingloop and is
on its `EventSource` (the coordinator, 2026-12-27): each watch says its
failure as its own error type, is told what its descriptor was ready for,
and the mount table is a `Generic` made by `Generic::hang_up`
(`Interest::HANG_UP`).

## Amendment of 2026-12-29: a source asked before each wait

calloop's `before_sleep`, the one of its extra lifecycle events atomos
takes (block oneserving, taking in dbuswaiting; decision 0150's amendment
of the same day). A reader may hold events no descriptor tells -- a D-Bus
connection that read a whole message with the answer it waited for --, and
a loop that waited on the descriptor would sleep over them.
`EventSource::before_sleep` answers whether the source holds such events;
the loop asks it only of a source whose `ASKED_BEFORE_SLEEP` says so
(calloop's `NEEDS_EXTRA_LIFECYCLE_EVENTS`), so that a loop of many sources
pays a call for the few, and none for the rest. Where one holds, the
dispatch's wait only looks, so that the other sources' readiness comes in
the same turn, and the source is handed its events first, once, readable,
by the token of its first part -- together with what the wait found that
part ready for -- where calloop's source names a readiness and a token:
the loop knows the first part's token of every registration, so a source
need not keep the token, which changes at each registration, to name it. A
failure
to ask a source (its state borrowed) ends the dispatch before its wait, and
the loop, as every other failure of a dispatch does.

## Amendment of 2026-12-29: one kind of source for a descriptor

The coordinator's ruling on block oneserving (D-20261226-2153, item 3:
"the event loop has one kind of source: `Generic` with `Interest`
{readable, writable}") ends the second kind the amendment of 2026-12-25
gave the reactor:

- **`Duplex` and `DuplexSource` are gone.** What they did that `Generic`
  did not -- a holder that reads and writes the descriptor and changes
  what it is watched for at once, outside any dispatch, with no
  registration again -- is `Generic`'s holder's end, `Watching`, made by
  `Generic::watching` for a source whose descriptor is shared
  (`Rc<OwnedFd>`). It and the source share one interest and one
  registration: `set_interest` still takes effect at the next
  registration, `Watching::watch` at once where the source is in the
  set, and either way the other sees it. A source paused or dropped
  leaves the set though its holder keeps the descriptor open, and the
  holder's changes are then recorded for its next registration.
- **A descriptor many loops wait on wakes one of them**:
  `Generic::exclusive` registers it with `EPOLLEXCLUSIVE`, which the
  kernel lets no `EPOLL_CTL_MOD` change, so a change of interest or a
  registration again makes the watch anew (delete and add). Its first
  user is a listening socket every thread of atomos-reactor waits on
  (decision 0381, as amended 2026-12-29).

## Amendment of 2026-12-29: one store of deadlines, and now read on one clock

The architecture review found the loop's heap re-arming a periodic timer
through a cancellation that passed over every timer (archreview-r88: 3,262
ns a firing beside 10,000 timers, calloop's 86), and atomos-reactor
keeping its connections' deadlines in a timing wheel of its own; the
coordinator ruled one store, chosen by measurement (block oneserving).

- **One store, `Deadlines<T>`**, public in this crate: an indexed heap of
  four children a node, each entry's deadline an exact `Instant`, handed
  out by `take_due` in the order of deadline and then insertion,
  inserted, cancelled by its `DeadlineKey` and its earliest taken out in
  time logarithmic in the entries held. It reads no clock: its holder
  hands it now. The loop's timers and each reactor thread's connection
  deadlines are kept in it; the reactor's wheel is deleted. Measured at
  10, 1,000, 10,000 and 100,000 entries (measurement 0524): at 10,000 it
  cancels in 17 ns and re-arms in 29 where the heap as it was took 29,425
  and 19,611, and a periodic timer's firing through the loop beside 10,000
  others takes 136 ns. The wheel was faster at a thousand entries and
  more, but its millisecond tick hands a deadline out up to a millisecond
  late, those of one tick together, and woke the loop 2.4 times a firing
  with 10 entries, at slot boundaries where nothing was due: it cannot
  keep §4's timer descriptor's precision or REQ-SERVING-9's order, and a
  wheel made exact does more in every operation than the one measured.
  Four children rather than two cancelled and re-armed faster in every
  run, by 4 to 45 % -- what a server does at every request -- and fired
  faster in the quietest run, slower in a loaded one; a heap that leaves
  cancelled entries in place
  fired faster below 100,000 but rebuilds itself whole once they
  outnumber the live ones, a pause a store of only logarithmic operations
  has not. "A timer leaves the heap when it is dropped or registered
  again" (§4) holds of the store; a timer's re-arming is an insertion of
  its own, ordered after those before it.
- **The loop reads now on one clock** (§5d rule 28), `atomos_monotonic`'s
  `Now`: the machine's by `EventLoop::new`, a test's by `EventLoop::on`.
  A timer's deadline is reckoned on it at its first registration (a
  `Timer::from_duration`'s delay from then), its next from it at its
  firing, and every wait's end; on a test's clock a timer fires at the
  first dispatch after the test moves the clock to its deadline, never
  before (`tests/clock.rs`). The timer descriptor stays on
  `CLOCK_MONOTONIC`, armed for what the loop's clock says is left, so a
  wait lasts real time: a test moves the clock and dispatches with no
  wait, and its timers fire with no real time passing. The fuzz target `drive_event_loop` runs its loop on a
  clock its case moves (code 15), and holds each timer to the exact
  deadline the case reckons, fired at the first dispatch that reaches it.

## Amendment of 2026-12-30 (block clisecrets3; roadmap M3.296): signals held for a scope

A secret's prompt (`atomos-tui`, REQ-VAULT-370) must keep the terminal's
signals from acting while the echo is off and, when one comes, put the
terminal back first and then let the signal act as the program had it:
`SIGINT` ends the program, `SIGTSTP` stops it and the prompt asks again once
it is continued. `Signals` cannot be that hold. It is made only in a process
of one thread, and `atomos` runs its display's indicator thread while it
asks. And it never lifts its block, while the prompt has to lift exactly what
it blocked once the terminal is back. The prompt had laid a signalfd and a
poll of its own beside the loop's. The coordinator's ruling of 2026-12-30
(coretech-r83 D-8: nothing newly doubled lands) gives that hold to the loop
instead, as a second form beside `Signals`:

- **`ScopedSignals`** blocks its set in the calling thread for the scope of
  the value, reads the signals it blocked from a signalfd of its own, and
  puts back exactly the mask it found when it goes: what it blocked is
  lifted, so that a signal that came and was not read acts then, as it
  would have. A signal of the set the thread blocked before is the
  caller's: it is neither read nor lifted.
- **It is made only where every other thread of the process blocks each
  signal of its set already**, read from each thread's `SigBlk` in
  `/proc/self/task` (proc(5)), never assumed. A thread that does not block
  one is `Error::Unblocked`, naming the thread and the signal, because the
  kernel would hand it a signal sent to the process and its default action
  would run there. A thread that ended is passed over. A program that
  prompts starts its other threads with the set blocked
  (`atomos_tui::apart`); the hold proves it rather than believes it. The
  rule of one thread stays `Signals`' own: a program's whole life is not a
  scope.
- **One scope a thread at a time.** A second made while one lives would
  find the first's block and put it back with its own, so it is refused
  (`Error::Nested`). The value is `!Send`, since the mask it puts back is
  the making thread's.
- **Waited for beside one more descriptor**
  (`ScopedSignals::waited_beside`), with no loop made: the prompt waits for
  the terminal and its signals in one `poll(2)`, and a wait an unrelated
  handler interrupts is taken up again.

`atomos-tui` lays no signalfd of its own any more. Its tests, and the
loop's (a property over the mask before and after, a nested scope refused,
and a breaker with a second thread that does not block), trace to
REQ-SYSCALL-130 and REQ-VAULT-370.

## Amendment of 2026-12-31: a wait's end handed as a moment, and an entry moved in one step

Decision 0381's bar -- atomos-reactor under 3 % of requests a processor
second behind a bare level-triggered epoll loop -- stood open after
measurements 0395 and 0525 (-3.93 % at the median there). Measurement
0568 looked for the distance and found two parts of it in this crate.
The reactor handed each dispatch the time left to its next deadline, a
timeout reckoned from its own reading of the clock, which the loop
reckoned into a moment again from its own: the end of every wait moved
by the time between the two readings, and the loop armed its timer
descriptor anew at every dispatch -- a `timerfd_settime` the bare loop
does not make, 0.4 µs of system time of a request's 15 where a turn
serves one request. And
a connection's deadline moved at each request was a cancellation and an
insertion, two passes of the heap's height. (The rest of the distance
is the reactor's own, measurement 0568; the bar against a bare loop is
a claim of its own before 1.0, roadmap M4.328.)

- **`EventLoop::dispatch_until`**: a dispatch whose wait ends at a
  moment of the loop's clock, `None` never, beside `dispatch` and its
  timeout. A holder whose next deadline is a moment -- the reactor's
  store of deadlines -- hands it as it is, and the end of its waits moves
  only where that deadline does: where a turn serves one request of
  sixteen connections served in turn, once in sixteen turns rather than
  at each; where a turn serves most of them, as case A's 12 to 14 on a
  build VM, the one served longest ago is nearly always among them and
  the descriptor is armed at each turn still, a fourteenth of it a
  request (measurement 0568). §4's rule stands
  as it was -- the descriptor armed only when the end of the wait changes
  --, and with it its precision and its one wake a timed wait. The
  alternative §4 refused, the descriptor armed lazily and a later end left
  to a spurious wake, was tried first in this block and dropped: it woke
  a loop where nothing was due whenever a wait ended by a descriptor
  before its timeout and the next wait asked for a later end, the
  compositor's and every bus service's common case. `tests/cost.rs`
  counts it in a trace: a ready dispatch until a moment that stays makes
  one `epoll_pwait2` and no `timerfd_settime`; its breaker, the same
  dispatch with a timeout, one of each.
- **`Deadlines::reschedule`** moves an entry to another deadline in one
  pass up or down the heap (Johnson's update, 1975), where a cancellation
  and an insertion made two: its key is renewed, and it is ordered after
  every entry inserted before, as the two would have ordered it. The
  reactor moves a connection's deadline so at each phase it begins.

## Amendment of 2026-12-31 (block servingusers5; roadmap M22.108): a hang-up told apart, and a full wait said

The bus's broker moved onto the loop (decision 0228's amendment "One wait
on the event loop"). Its order -- a connection's end handled before what
others sent after it -- needs two things the loop did not say:

- **`Readiness::hung_up`**, a public field: the wait found `EPOLLHUP` or
  `EPOLLERR` on the descriptor -- its peer closed, both ways shut, or an
  error pending. Such a descriptor is told readable and writable as
  before; the field tells its end apart from bytes to read, without a
  second look at the socket. A held source's part the wait also readied
  is told once, the field joined with the rest. Every literal
  `Readiness { .. }` names it.
- **`EventLoop::filled`**: whether the last dispatch's wait took in as
  many ready descriptors as one wait takes (32). More may have been
  ready; a level-triggered descriptor left over is told again at the
  next wait, and the kernel tells those left over before those it told.
  A holder that handles what one moment made ready as one -- the bus,
  whose hang-ups go first -- dispatches again without a wait while it
  holds, until a look tells it nothing new (`tests/dispatch.rs`
  `a_wait_that_took_in_all_it_takes_says_so_and_the_next_tells_the_rest`;
  the bus's `a_hang_up_beyond_what_one_wait_takes_in_is_closed_in_its_round`).

The size of a wait is unchanged: a compositor has a handful of sources,
and the look again costs only a holder that has more than 32 ready at
once.

