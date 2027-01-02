# 0137 — The compositor's event loop, adopted from calloop

**Date:** 2026-12-20
**Question:** When calloop 0.14.5 gives way to `atomos-event-loop`, its
adoption on `atomos-syscall`'s epoll, timerfd and signalfd (decision 0149),
does a timer still fire as early, and what does a dispatch cost -- in time
and in system calls?
**Answer:** **A timer fires as early as under calloop, a dispatch takes
less than half its time, and makes two system calls where calloop's made
five -- three for a timer's.** Over three interleaved rounds of 2,000 timers of 1 ms, the median
lateness is 6.1 to 6.8 µs against calloop's 5.4 to 8.1 µs, and the 99th
percentile 23 to 28 µs against 26 to 75 µs. A dispatch of one ready
descriptor takes 0.99 to 1.11 µs against 2.13 to 2.16 µs. A first design
that ended each wait by epoll's own timeout was faster still (0.57 µs) but
late by 53 to 72 µs at the median: the kernel stretches that timeout by
the thread's timer slack, or a thousandth of the timeout where that is
more. So every timed wait ends by one timer descriptor
of the loop's own, armed only when the end of the wait changes.
*(Amended 2026-12-31, block reactorbar,
[measurement 0568](0568-the-reactor-s-cost-a-request-against-bare-epoll.md):
a wait's end may be handed as a moment, `EventLoop::dispatch_until`, so
that a dispatch of a ready descriptor whose holder's next deadline stays
makes one system call.)*

---

## Input and hardware

- **Timings:** the workstation the block ran on: an AMD Ryzen 7 PRO 8700G
  (8 cores, 16 threads), 60 GiB, Debian 13, Linux 6.12.121, Rust 1.100.1,
  timer slack 50,000 ns (`/proc/self/timerslack_ns`), with other builds
  running (load 3.3 to 4.2). The timings that compare are the interleaved
  ones: each round ran calloop and the adopted loop back to back. The
  comparison holds; the microseconds themselves are a loaded workstation's
  and no reference -- on 2026-12-21 no machine of the project was quiet
  enough to take them again (the workstation at load 26 to 33, the build
  VMs at 14 to 82), so a run on an idle machine is still owed.
  *(Amended 2027-01-01, block waylandoneloop: still owed. The adopted
  loop before and after that block's change was taken again on a build
  VM, which was not idle either -- none was --, and measures alike;
  calloop's side could not be taken there, as the build VMs take crates
  only from their store of the trees' locks, which hold no calloop. The
  idle run against calloop falls to the measuring order of 2026-12-30,
  whose row for it the coordinator lays -- none names it yet; see "Taken
  again, 2027-01-01" below.)*
- **System calls:** the Azure build VM `atomos-build` (Debian 13, Linux
  6.12), which has `strace`; the workstation has none.
- **Before:** calloop 0.14.5 from crates.io, as the compositor used it
  (`Generic` sources level-triggered, `Timer`, the polling crate 3.12.0
  under it). **After:** `atomos-event-loop` as this block adopted it.

## The program

One binary links both loops, so that the same compiler, profile and
callback body run on each: a scratch package `evl-measure` (edition 2024,
release profile, `opt-level = 3`) with `calloop = "=0.14.5"` and
`atomos-event-loop` as a path dependency on this tree.

- **`timer`:** one timer of 1 ms that asks to fire again 1 ms after each
  firing; the callback writes down how long after its deadline it ran;
  `dispatch(None)` until it fired `count` times.
- **`ready`:** a pipe holding one byte that is never read, so that its
  reading end is always ready, in a level-triggered `Generic`; the
  callback counts; `dispatch(Some(5 ms))` `count` times.

```rust
//! Measurement 0137: calloop 0.14.5 against atomos-event-loop.
//! Usage: measure <calloop|atomos> <timer|ready> <count>
use std::time::{Duration, Instant};

const PERIOD: Duration = Duration::from_micros(1000);

fn report(label: &str, mut late: Vec<Duration>, took: Duration, count: usize) {
    late.sort();
    let pick = |q: f64| late.get(((late.len() as f64 - 1.0) * q) as usize).copied().unwrap_or_default();
    println!(
        "{label}: {count} dispatches in {took:?} ({:?} each); lateness p50 {:?} p99 {:?} max {:?}",
        took / count as u32,
        pick(0.5),
        pick(0.99),
        late.last().copied().unwrap_or_default()
    );
}

fn calloop_timer(count: usize) {
    use calloop::timer::{TimeoutAction, Timer};
    let mut event_loop = calloop::EventLoop::<Vec<Duration>>::try_new().unwrap();
    event_loop
        .handle()
        .insert_source(Timer::from_duration(PERIOD), |deadline, _, late| {
            late.push(Instant::now().saturating_duration_since(deadline));
            TimeoutAction::ToDuration(PERIOD)
        })
        .unwrap();
    let mut late = Vec::with_capacity(count);
    let started = Instant::now();
    while late.len() < count {
        event_loop.dispatch(None, &mut late).unwrap();
    }
    report("calloop timer", late, started.elapsed(), count);
}

fn atomos_timer(count: usize) {
    use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
    let mut event_loop = EventLoop::<Vec<Duration>>::new().unwrap();
    event_loop
        .handle()
        .insert_source(Timer::from_duration(PERIOD), |deadline, late: &mut Vec<Duration>| {
            late.push(Instant::now().saturating_duration_since(deadline));
            TimeoutAction::ToDuration(PERIOD)
        })
        .unwrap();
    let mut late = Vec::with_capacity(count);
    let started = Instant::now();
    while late.len() < count {
        event_loop.dispatch(None, &mut late).unwrap();
    }
    report("atomos timer", late, started.elapsed(), count);
}

fn ready_pipe() -> std::os::fd::OwnedFd {
    use std::io::Write;
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"x").unwrap();
    std::mem::forget(writer);
    reader.into()
}

fn calloop_ready(count: usize) {
    use calloop::generic::Generic;
    use calloop::{Interest, Mode, PostAction};
    let mut event_loop = calloop::EventLoop::<usize>::try_new().unwrap();
    event_loop
        .handle()
        .insert_source(Generic::new(ready_pipe(), Interest::READ, Mode::Level), |_, _, told| {
            *told += 1;
            Ok(PostAction::Continue)
        })
        .unwrap();
    let mut told = 0;
    let started = Instant::now();
    for _ in 0..count {
        event_loop.dispatch(Some(Duration::from_millis(5)), &mut told).unwrap();
    }
    assert_eq!(told, count);
    report("calloop ready", Vec::new(), started.elapsed(), count);
}

fn atomos_ready(count: usize) {
    use atomos_event_loop::{EventLoop, Generic, PostAction};
    let mut event_loop = EventLoop::<usize>::new().unwrap();
    event_loop
        .handle()
        .insert_source(Generic::new(ready_pipe()), |(), told: &mut usize| {
            *told += 1;
            Ok(PostAction::Continue)
        })
        .unwrap();
    let mut told = 0;
    let started = Instant::now();
    for _ in 0..count {
        event_loop.dispatch(Some(Duration::from_millis(5)), &mut told).unwrap();
    }
    assert_eq!(told, count);
    report("atomos ready", Vec::new(), started.elapsed(), count);
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let count: usize = arguments[3].parse().unwrap();
    match (arguments[1].as_str(), arguments[2].as_str()) {
        ("calloop", "timer") => calloop_timer(count),
        ("atomos", "timer") => atomos_timer(count),
        ("calloop", "ready") => calloop_ready(count),
        ("atomos", "ready") => atomos_ready(count),
        _ => panic!("usage"),
    }
}
```

The command lines, three rounds each, interleaved:

```sh
cargo build --release --offline
for r in 1 2 3; do for k in calloop atomos; do ./target/release/measure $k timer 2000; done; done
for r in 1 2 3; do for k in calloop atomos; do ./target/release/measure $k ready 200000; done; done
# on atomos-build:
strace -c -f ./target/release/measure <calloop|atomos> timer 1000
strace -c -f ./target/release/measure <calloop|atomos> ready 100000
```

## A timer's lateness

2,000 firings of a 1 ms timer each; how long after its deadline the
callback ran.

| Round | calloop p50 | p99 | max | atomos p50 | p99 | max |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 7.9 µs | 33.5 µs | 3,956 µs | 6.8 µs | 28.2 µs | 227 µs |
| 2 | 5.4 µs | 25.6 µs | 35 µs | 6.2 µs | 26.0 µs | 65 µs |
| 3 | 8.1 µs | 75.5 µs | 3,444 µs | 6.1 µs | 23.2 µs | 1,827 µs |

The maxima are the machine's: a firing that waited for a core the other
builds held, in both loops alike. Earlier runs of the same program on the
same machine, at load 2 to 5, gave the same picture: calloop 5.4 to 25 µs
at the median, the adopted loop 4.7 to 4.9 µs.

**The design measured first, and left:** each wait ended by
`epoll_pwait2`'s own timeout, to the nanosecond, with no timer descriptor:
late by **53 to 72 µs** at the median and 146 to 417 µs at the 99th
percentile, over the same program and machine. The kernel stretches a
sleeping wait's timeout by the thread's timer slack (prctl(2),
`PR_SET_TIMERSLACK`), 50 µs by default, or by a thousandth of the timeout
-- a two-hundredth for a thread of positive nice value -- where that is
more, at most 100 ms (`select_estimate_accuracy`, `fs/select.c`): 60 ms
for a wait of a minute. A timerfd's timer has no such slack.
calloop's polling crate arms a timerfd at every wait for the same reason.

## A dispatch's time

200,000 dispatches of one ready descriptor.

| Round | calloop | atomos |
|---|---:|---:|
| 1 | 431.99 ms (2.159 µs each) | 198.77 ms (0.993 µs each) |
| 2 | 425.74 ms (2.128 µs each) | 221.65 ms (1.108 µs each) |
| 3 | 426.77 ms (2.133 µs each) | 199.39 ms (0.996 µs each) |

The first design, without the timer descriptor, took 0.57 µs a dispatch:
the price of firing on time is one `timerfd_settime` a timed wait.

## System calls

`strace -c -f` over the whole run, setup included.

| Workload | calloop 0.14.5 | atomos-event-loop |
|---|---|---|
| 1,000 timers | 5,071 calls: `epoll_pwait` 1,000, `epoll_ctl` 2,004, `timerfd_settime` 1,000, `read` 1,005 (1,000 of them failing) | 3,066 calls: `epoll_pwait2` 1,000, `timerfd_settime` 1,000, `read` 1,005 |
| 100,000 ready dispatches | 500,076 calls: `epoll_ctl` 200,006, `timerfd_settime` 100,000, `epoll_pwait` 100,000, `read` 100,005 (failing) | 200,071 calls: `timerfd_settime` 100,000, `epoll_pwait2` 100,000 |

Where calloop's dispatch makes five calls, the adopted one makes two for a
ready descriptor and three for a timer:

- polling 3.12.0 (`wait_deadline`) arms its timerfd, re-arms its one-shot
  interest in it with `epoll_ctl(EPOLL_CTL_MOD)`, waits, reads its own
  notification descriptor, which fails with `EAGAIN` when nothing woke
  it, and re-arms its one-shot interest in that with a second
  `EPOLL_CTL_MOD`;
- the adopted loop's timerfd stays in the set, level-triggered, and is
  read only when it fired; its arming is the one call besides the wait.
  When the end of the wait is the same as the last, as with a timer due
  at one moment, not even that is made.

## Held by tests since 2026-12-23

The system-call counts above are held by `atomos-event-loop`'s
`tests/cost.rs` (decision 0149's amendment of 2026-12-23, roadmap M0.244):
each workload runs in a child of the test's own program under `strace -f
-c`, for 100 and for 200 dispatches, and the difference, divided by 100, is
a dispatch's own -- one `epoll_pwait2` and one `timerfd_settime` for a ready
descriptor, a `read` of the timer descriptor besides for a timer, and no
`timerfd_settime` where the wait ends where the last one did. They are
oracles of the mechanism stage, as strace is a program. The atomos side of
the program above is the ignored measurement test of the same file, run by
hand with `--ignored` on a quiet machine; calloop's side stays here as text,
never a dependency.

## Taken again, 2027-01-01

Block waylandoneloop added an edge-triggered watch to `atomos-event-loop`
(`Generic::edge`, one mode word in place of `add_exclusive`) and made
each Wayland client's socket a source of the compositor's loop. It took
this measurement again, the adopted loop as its base (695cd572984) had
it against the loop as the block left it, interleaved, three rounds.

- **Where:** the Azure build VM `atomos-build18` (64 cores, Debian 13,
  Linux 6.12, Rust 1.101.0), in a run of `vm-run.sh`, which runs every
  command at nice 19. The load was 50 at the start and 47 at the end
  (about 0.7 to 0.8 a core): no build VM was idle that morning. The
  timers' lateness below is that load's and the nice value's (a thread
  of positive nice value is woken later); the comparison holds.
- **The program:** the atomos side of the program above, as
  `atomos-event-loop`'s ignored measurement test holds it
  (`tests/cost.rs`, `a_timer_s_lateness_and_a_ready_dispatch_s_time_are_measured`),
  built `--release` in each tree. calloop 0.14.5 is in no lock of the
  tree any more, and the build VMs take crates only from their store of
  the trees' locks, so calloop's side was not taken again: its figures
  above stand, from the workstation.

| Round | Base: timer p50 / p99 | Base: a ready dispatch | After: timer p50 / p99 | After: a ready dispatch |
|---|---:|---:|---:|---:|
| 1 | 28.3 us / 2,065 us | 1.952 us | 24.6 us / 1,379 us | 1.959 us |
| 2 | 22.3 us / 1,891 us | 1.638 us | 21.1 us / 376 us | 1.460 us |
| 3 | 11.6 us / 35.7 us | 1.360 us | 21.5 us / 49.8 us | 1.407 us |

The system-call oracles of `tests/cost.rs` (under `strace -f -c`) passed
on both trees in the same run: a ready dispatch still makes one wait and
one arming, a timer's one wait, at most one arming and one read.

The idle run owed since 2026-12-21 ("Input and hardware" above) is
still owed: calloop's side and the adopted loop's, interleaved, on a
machine at rest. It falls to the measuring order of 2026-12-30, taken
once the base, the file system and the interface stand still (the
coordinator's ruling of 2027-01-01 on the review of block
waylandoneloop, decision 4), in a row of that order the coordinator
lays -- on 2027-01-01 no row of the roadmap names it: calloop 0.14.5
laid in the build VM's crate store for that measurement alone, and the
run taken when a VM is quiet.

## Conclusion

The adopted loop keeps calloop's punctuality and halves the cost of a
dispatch. Its timed waits end by a timer descriptor, never by epoll's
timeout, and `atomos-syscall`'s `epoll::wait` says why. A further saving
-- arming the timer descriptor only when the end of the wait moves earlier
and letting a later end run out on a spurious wake -- was weighed and left:
one more state for 0.4 µs.
