// SPDX-License-Identifier: Apache-2.0

//! What a dispatch costs (measurement 0137, on which decision 0149 rests):
//! the system calls one dispatch makes, counted in a trace -- a count is
//! what a gate holds a cost to, never the clock (CONTRIBUTING §5d rule 45)
//! -- and the time a dispatch and a timer's lateness take, a measurement
//! run by hand on a quiet machine.
//!
//! The count runs each workload in a child process of this test's own
//! program under `strace -f -c`, twice, for two numbers of dispatches: what
//! the program makes besides the dispatches -- its start, libtest's
//! threads, the loop made -- is the same in both runs, so the difference
//! is the dispatches' own, exactly. strace stops the child at every call,
//! for as long as a loaded machine makes it: no count rests on a wait
//! being short. A workload that changes the epoll set at every dispatch is
//! the counts' breaker: the trace sees what the loop does.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, Moment, PostAction, TimeoutAction, Timer};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// Set in the child: the workload and how many dispatches it makes.
const CHILD: &str = "ATOMOS_EVENT_LOOP_COST_CHILD";

/// The calls counted: the wait, the arming of the timer descriptor, a
/// change of the epoll set, and a read -- of the timer descriptor, or of
/// what calloop's polling read at every wait.
const COUNTED: &str = "trace=epoll_pwait2,timerfd_settime,epoll_ctl,read";

/// The period of measurement 0137's timer.
const PERIOD: Duration = Duration::from_millis(1);

/// A wait's end never reached in a count, and moved at every dispatch.
const AN_HOUR: Duration = Duration::from_secs(3600);

/// The timeout of each of measurement 0137's ready dispatches.
const MEASURED_TIMEOUT: Duration = Duration::from_millis(5);

/// A pipe's reading end that always has something to read: its byte is
/// never read, and its writing end is kept open.
fn ready() -> (OwnedFd, std::io::PipeWriter) {
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(b"x").expect("written");
    (reader.into(), writer)
}

/// A loop whose one source is a descriptor always ready, each event of
/// it counted, and the writing end that keeps it so.
fn always_ready() -> (EventLoop<u32>, std::io::PipeWriter) {
    let (reader, writer) = ready();
    let event_loop = EventLoop::<u32>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            Generic::<_, std::convert::Infallible>::new(reader),
            |_, told: &mut u32| {
                *told += 1;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    (event_loop, writer)
}

/// The workloads of the child, each `dispatches` dispatches of one loop.
fn workload(name: &str, dispatches: u32) {
    match name {
        // Measurement 0137's `ready`: one descriptor always ready, each
        // dispatch with a timeout of its own -- an hour, so that the end of
        // the wait moves at every dispatch and is never reached.
        "ready" => {
            let (mut event_loop, _writer) = always_ready();
            let mut told = 0;
            for _ in 0..dispatches {
                event_loop
                    .dispatch(Some(AN_HOUR), &mut told)
                    .expect("dispatched");
            }
            assert_eq!(told, dispatches);
        }
        // The same, each dispatch until one moment an hour away, as a
        // server hands its next deadline: the end of the wait never moves.
        "until" => {
            let (mut event_loop, _writer) = always_ready();
            let until = Instant::now() + AN_HOUR;
            let mut told = 0;
            for _ in 0..dispatches {
                event_loop
                    .dispatch_until(Some(until), &mut told)
                    .expect("dispatched");
            }
            assert_eq!(told, dispatches);
        }
        // The breaker: a descriptor inserted and removed at every dispatch,
        // two changes of the epoll set, which the counts must see.
        "changing" => {
            let (reader, _writer) = ready();
            let reader = std::rc::Rc::new(reader);
            let mut event_loop = EventLoop::<u32>::new().expect("a loop");
            let handle = event_loop.handle();
            let mut told = 0;
            for _ in 0..dispatches {
                let token = handle
                    .insert_source(
                        Generic::<_, std::convert::Infallible>::new(std::rc::Rc::clone(&reader)),
                        |_, told: &mut u32| {
                            *told += 1;
                            Ok(PostAction::Continue)
                        },
                    )
                    .expect("inserted");
                event_loop.dispatch(None, &mut told).expect("dispatched");
                handle.remove(token).expect("removed");
            }
            assert_eq!(told, dispatches);
        }
        // The same descriptor beside a timer whose deadline never moves:
        // every wait ends at the same moment.
        "unchanged" => {
            let (reader, _writer) = ready();
            let mut event_loop = EventLoop::<u32>::new().expect("a loop");
            let handle = event_loop.handle();
            handle
                .insert_source(
                    Generic::<_, std::convert::Infallible>::new(reader),
                    |_, told: &mut u32| {
                        *told += 1;
                        Ok(PostAction::Continue)
                    },
                )
                .expect("inserted");
            handle
                .insert_source(Timer::from_duration(AN_HOUR), |_, _| TimeoutAction::Drop)
                .expect("inserted");
            let mut told = 0;
            for _ in 0..dispatches {
                event_loop.dispatch(None, &mut told).expect("dispatched");
            }
            assert_eq!(told, dispatches);
        }
        // Measurement 0137's `timer`: one timer of a millisecond, fired
        // again a millisecond after each firing.
        "timer" => {
            let mut event_loop = EventLoop::<u32>::new().expect("a loop");
            event_loop
                .handle()
                .insert_source(Timer::from_duration(PERIOD), |_, fired: &mut u32| {
                    *fired += 1;
                    TimeoutAction::ToDuration(PERIOD)
                })
                .expect("inserted");
            let mut fired = 0;
            while fired < dispatches {
                event_loop.dispatch(None, &mut fired).expect("dispatched");
            }
        }
        _ => panic!("no workload {name}"),
    }
}

/// Whether this is the child; where it is, its workload run.
fn in_the_child() -> bool {
    let Ok(asked) = std::env::var(CHILD) else {
        return false;
    };
    let (name, dispatches) = asked.split_once(' ').expect("a workload and a number");
    workload(name, dispatches.parse().expect("a number of dispatches"));
    true
}

/// The calls of [`COUNTED`] that `dispatches` dispatches of `name` make in
/// the child, its start and end included, by `strace -f -c`'s summary.
fn traced(test: &str, name: &str, dispatches: u32) -> BTreeMap<String, u64> {
    let directory = tempfile::tempdir().expect("a directory");
    let summary = directory.path().join("summary");
    let this = std::env::current_exe().expect("this test");
    let ran = Run::new("/usr/bin/strace")
        .args(["-f", "-c", "-e", COUNTED, "-o"])
        .args([summary.as_os_str(), this.as_os_str()])
        .args(["--exact", test, "--ignored", "--test-threads", "1"])
        .env(CHILD, format!("{name} {dispatches}"))
        .timeout(Timeout::Start)
        .output()
        .expect("traced to its end");
    assert!(ran.status.success(), "{ran:?}");
    let summary = std::fs::read_to_string(&summary).expect("the summary");
    // `% time  seconds  usecs/call  calls  [errors]  syscall`: the calls
    // the fourth column, the call's name the last.
    let calls: BTreeMap<String, u64> = summary
        .lines()
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            let calls = columns.get(3)?.parse().ok()?;
            let name = columns.last()?;
            (*name != "total").then(|| ((*name).to_owned(), calls))
        })
        .collect();
    assert!(calls.contains_key("epoll_pwait2"), "{summary}");
    calls
}

/// The calls 100 dispatches of `name` make: the difference of two runs,
/// of 200 and of 100 dispatches.
fn hundred(test: &str, name: &str) -> BTreeMap<String, u64> {
    let fewer = traced(test, name, 100);
    let more = traced(test, name, 200);
    ["epoll_pwait2", "timerfd_settime", "epoll_ctl", "read"]
        .into_iter()
        .map(|call| {
            let of = |calls: &BTreeMap<String, u64>| calls.get(call).copied().unwrap_or(0);
            (call.to_owned(), of(&more) - of(&fewer))
        })
        .collect()
}

/// The counts of 100 dispatches that make `each` calls each, call by call.
fn counts(each: [u64; 4]) -> BTreeMap<String, u64> {
    ["epoll_pwait2", "timerfd_settime", "epoll_ctl", "read"]
        .into_iter()
        .map(ToOwned::to_owned)
        .zip(each.map(|calls| calls * 100))
        .collect()
}

/// Verifies: decision 0149 §4 (a dispatch of a ready descriptor makes two
/// system calls), measurement 0137. Technique: metamorphic, two numbers of
/// dispatches. Oracle: reference, strace's count of the calls.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_ready_dispatch_makes_one_wait_and_one_arming_in_a_trace() {
    if in_the_child() {
        return;
    }
    let made = hundred(
        "a_ready_dispatch_makes_one_wait_and_one_arming_in_a_trace",
        "ready",
    );
    assert_eq!(made, counts([1, 1, 0, 0]));
}

/// Verifies: decision 0149 §4 (the timer descriptor armed only when the
/// end of the wait changes), measurement 0137. Technique: metamorphic, two
/// numbers of dispatches. Oracle: reference, strace's count.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_dispatch_whose_wait_ends_where_the_last_did_arms_nothing_in_a_trace() {
    if in_the_child() {
        return;
    }
    let made = hundred(
        "a_dispatch_whose_wait_ends_where_the_last_did_arms_nothing_in_a_trace",
        "unchanged",
    );
    assert_eq!(made, counts([1, 0, 0, 0]));
}

/// Verifies: decision 0149 §4 as amended 2026-12-31 (a wait's end handed
/// as a moment), measurement 0568. Technique: metamorphic, two numbers of
/// dispatches. Oracle: reference, strace's count.
///
/// Its breaker is the `ready` count: the same dispatches, each with a
/// timeout reckoned again from now, arm the descriptor at each.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_dispatch_until_a_moment_that_stays_arms_nothing_in_a_trace() {
    if in_the_child() {
        return;
    }
    let made = hundred(
        "a_dispatch_until_a_moment_that_stays_arms_nothing_in_a_trace",
        "until",
    );
    assert_eq!(made, counts([1, 0, 0, 0]));
}

/// Verifies: decision 0149 §4 (a timer's dispatch makes three system
/// calls), measurement 0137. Technique: metamorphic, two numbers of
/// firings. Oracle: reference, strace's count.
///
/// A firing whose next deadline passed while strace held the program --
/// a millisecond on a loaded machine -- is a look, which neither arms nor
/// reads: so each firing makes one wait, and as many armings as reads,
/// one at the most.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_timer_s_dispatch_makes_one_wait_and_at_most_one_arming_and_one_read_in_a_trace() {
    if in_the_child() {
        return;
    }
    let made = hundred(
        "a_timer_s_dispatch_makes_one_wait_and_at_most_one_arming_and_one_read_in_a_trace",
        "timer",
    );
    assert_eq!((made["epoll_pwait2"], made["epoll_ctl"]), (100, 0));
    assert_eq!(made["timerfd_settime"], made["read"], "{made:?}");
    assert!(made["read"] <= 100, "{made:?}");
}

/// Verifies: CONTRIBUTING §5d rule 45 (each count has its breaker).
/// Technique: metamorphic, two numbers of dispatches. Oracle: reference,
/// strace's count -- the two changes of the epoll set each dispatch makes
/// seen.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_dispatch_that_changes_the_epoll_set_is_seen_so_in_a_trace() {
    if in_the_child() {
        return;
    }
    let made = hundred(
        "a_dispatch_that_changes_the_epoll_set_is_seen_so_in_a_trace",
        "changing",
    );
    assert_eq!(made, counts([1, 0, 2, 0]));
}

/// Verifies: measurement 0137 (a timer as early as calloop's; a dispatch
/// of a microsecond). Technique: scenario, the measurement's two
/// workloads. Oracle: invariant -- no timer fires before its deadline --
/// and the numbers said, for the measurement's record.
#[test]
#[ignore = "a measurement: run it with --ignored when the loop's dispatch or its timers change, on a quiet machine"]
fn a_timer_s_lateness_and_a_ready_dispatch_s_time_are_measured() {
    // Measurement 0137's `timer`: 2,000 firings of a 1 ms timer, each
    // asked to fire again a millisecond after it fired.
    let mut event_loop = EventLoop::<Vec<Duration>>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            Timer::from_duration(PERIOD),
            |deadline, late: &mut Vec<Duration>| {
                let Moment::Monotonic(deadline) = deadline else {
                    panic!("a timer of the monotonic clock fired for {deadline:?}");
                };
                let now = Instant::now();
                assert!(now >= deadline, "fired before its deadline");
                late.push(now - deadline);
                TimeoutAction::ToDuration(PERIOD)
            },
        )
        .expect("inserted");
    let mut late = Vec::with_capacity(2000);
    let started = Instant::now();
    while late.len() < 2000 {
        event_loop.dispatch(None, &mut late).expect("dispatched");
    }
    let took = started.elapsed();
    late.sort_unstable();
    let at = |share: usize| late[(late.len() - 1) * share / 100];
    println!(
        "timer: 2000 firings in {took:?}; lateness p50 {:?} p99 {:?} max {:?}",
        at(50),
        at(99),
        late[late.len() - 1]
    );
    // Measurement 0137's `ready`: 200,000 dispatches of a descriptor
    // always ready.
    let (reader, _writer) = ready();
    let mut event_loop = EventLoop::<usize>::new().expect("a loop");
    event_loop
        .handle()
        .insert_source(
            Generic::<_, std::convert::Infallible>::new(reader),
            |_, told: &mut usize| {
                *told += 1;
                Ok(PostAction::Continue)
            },
        )
        .expect("inserted");
    let mut told = 0;
    let started = Instant::now();
    for _ in 0..200_000 {
        event_loop
            .dispatch(Some(MEASURED_TIMEOUT), &mut told)
            .expect("dispatched");
    }
    let took = started.elapsed();
    assert_eq!(told, 200_000);
    println!(
        "ready: 200000 dispatches in {took:?} ({:?} each)",
        took / 200_000
    );
}
