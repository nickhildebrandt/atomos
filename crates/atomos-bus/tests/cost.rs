// SPDX-License-Identifier: Apache-2.0

//! What one wake of the bus costs beside connections that say nothing
//! (roadmap M22.108, decision 0228): the system calls the broker's one
//! thread makes for each call one client sends it, beside 10, 100 and
//! 1,000 idle connections, and the descriptors it hands the kernel for
//! them -- counted in a trace, a count and never the clock (CONTRIBUTING
//! §5d rule 45), as `atomos-event-loop`'s own `tests/cost.rs` counts a
//! dispatch.
//!
//! The bus runs in a child process of this test's own program, under
//! `strace -f`, on atomos-testkit's bus; the test is its clients: the idle
//! connections, each authenticated and greeted and then silent, and one
//! that calls the bus's `GetId` and waits for each answer. Each number of
//! idle connections is run twice, for two numbers of calls: the bus's
//! start, the connections' and the trace's own are the same in both, so
//! the difference is the calls' own, exactly. strace stops the child at
//! every call, for as long as a loaded machine makes it: no count rests on
//! a wait being short.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;

use atomos_bus::broker::{Limits, Monitoring};
use atomos_dbus::address::Address;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::Bus;

use common::bus::{PATIENCE, options};

/// Set in the child: where its bus listens.
const CHILD: &str = "ATOMOS_BUS_COST_CHILD";

/// The calls traced: the waits -- `poll(2)` as the broker waited until
/// roadmap M22.108, `epoll(7)` since --, a change of the epoll set, the
/// loop's timer descriptor armed and read, and a connection's reads and
/// writes.
const COUNTED: &str =
    "trace=ppoll,poll,epoll_pwait2,epoll_ctl,timerfd_settime,read,recvmsg,sendmsg";

/// The waits among [`COUNTED`]: one a wake.
const WAITS: [&str; 3] = ["ppoll", "poll", "epoll_pwait2"];

/// The numbers of idle connections the wake is measured beside.
const IDLE: [usize; 3] = [10, 100, 1_000];

/// The calls of the fewer of the two runs; the other makes twice as many.
const CALLS: u32 = 100;

/// The connections one user may hold on the measured bus: more than the
/// most idle connections and the calling one.
const CONNECTIONS: usize = 2 * 1_024;

/// The soft limit of open descriptors raised to the hard one, for the
/// child -- every idle connection's socket and its process's pidfd -- and
/// the test, which hold more than one test's share of the budget: the
/// measurement is run alone (`--exact`, `--ignored`), so the share bounds
/// no other test beside it.
fn room() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
}

/// How the calling client calls.
#[derive(Clone, Copy)]
enum Calling {
    /// Every call on its one connection.
    Kept,
    /// Each call on a connection of its own, opened for it and closed
    /// after its answer: the breaker of a count of the epoll set's
    /// changes, which a connection made and closed in the measured span
    /// is.
    Fresh,
}

/// Whether this is the child; where it is, its bus served until its
/// standard input ends.
fn in_the_child() -> bool {
    let Some(socket) = std::env::var_os(CHILD) else {
        return false;
    };
    room();
    let mut options = options(Monitoring::Refused);
    // Every connection is the test's user's: as many as the most idle.
    options.limits = Limits {
        connections: CONNECTIONS,
        ..Limits::session()
    };
    let mut bus = Bus::at(Path::new(&socket), options.into());
    // The test closes the child's standard input once it is done: a read
    // that ends then. Made in both runs alike, so no count of it remains.
    let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
    bus.stop();
    true
}

/// The calls of [`COUNTED`] a child's bus made, beside `idle` idle
/// connections, as it answered `calls` calls: each call by its name, and
/// as `descriptors` the descriptors its waits handed the kernel --
/// `poll(2)`'s number of them, which it takes at every wait, and one for
/// each change of the epoll set.
fn traced(test: &str, idle: usize, calls: u32, calling: Calling) -> BTreeMap<String, u64> {
    let directory = atomos_testkit::shallow::directory("cost").expect("a directory");
    let socket = directory.path().join("bus");
    let trace = directory.path().join("trace");
    let this = std::env::current_exe().expect("this test");
    let mut child = atomos_testkit::run::command("/usr/bin/strace")
        .args(["-f", "-e", COUNTED, "-o"])
        .args([trace.as_os_str(), this.as_os_str()])
        .args(["--exact", test, "--ignored", "--test-threads", "1"])
        .env(CHILD, &socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("the bus traced");
    let address = Address::of_socket(&socket).to_string();
    let first = Connection::open_when_listening(&address, Timeout::Start.duration(), |_| {})
        .expect("the bus listening");
    let others: Vec<Connection> = (1..idle)
        .map(|_| Connection::open(&address, PATIENCE).expect("an idle connection"))
        .collect();
    let mut active = Connection::open(&address, PATIENCE).expect("the calling connection");
    let call = Message::method_call(BUS_PATH, "GetId")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .expect("a call");
    for _ in 0..calls {
        match calling {
            Calling::Kept => active.call(&call, PATIENCE),
            Calling::Fresh => Connection::open(&address, PATIENCE)
                .expect("a connection of its own")
                .call(&call, PATIENCE),
        }
        .expect("answered");
    }
    drop((first, others, active));
    let mut input = child.stdin.take().expect("its input");
    let _ = input.write_all(b"\n");
    drop(input);
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
        "the bus did not end within its bound"
    );
    let status = child.wait().expect("its status");
    assert!(status.success(), "the traced bus ended {status}");
    let lines = std::fs::read_to_string(&trace).expect("the trace");
    counted(&lines)
}

/// Each call of `trace` -- strace's lines, each led by its thread's number
/// -- by its name, a call cut by another thread's counted where it began;
/// and `descriptors`: the descriptors the waits handed the kernel.
fn counted(trace: &str) -> BTreeMap<String, u64> {
    let mut calls = BTreeMap::new();
    for line in trace.lines() {
        let Some((_, call)) = line.split_once(' ') else {
            continue;
        };
        let call = call.trim_start();
        let Some((name, arguments)) = call.split_once('(') else {
            continue;
        };
        if name.starts_with('<') || name.contains(' ') {
            continue;
        }
        *calls.entry(name.to_owned()).or_insert(0) += 1;
        let handed = match name {
            // `ppoll(fds, nfds, ...)`: the array closes at its first `]`.
            "ppoll" | "poll" => arguments
                .split_once("], ")
                .and_then(|(_, rest)| rest.split(',').next())
                .and_then(|number| number.trim().parse::<u64>().ok())
                .unwrap_or_else(|| panic!("no number of descriptors in {line:?}")),
            "epoll_ctl" => 1,
            _ => 0,
        };
        *calls.entry("descriptors".to_owned()).or_insert(0) += handed;
    }
    calls
}

/// The calls `CALLS` calls made as `calling` says make beside `idle`
/// idle connections: the difference of two runs, of `2 * CALLS` and of
/// `CALLS` calls.
fn hundred(test: &str, idle: usize, calling: Calling) -> BTreeMap<String, u64> {
    let fewer = traced(test, idle, CALLS, calling);
    let more = traced(test, idle, 2 * CALLS, calling);
    more.keys()
        .chain(fewer.keys())
        .map(|name| {
            let of = |calls: &BTreeMap<String, u64>| calls.get(name).copied().unwrap_or(0);
            (name.clone(), of(&more).saturating_sub(of(&fewer)))
        })
        .collect()
}

/// Verifies: roadmap M22.108 (a wake of the broker counted at 10, 100 and
/// 1,000 idle connections, before and after its wait moved onto the event
/// loop), decision 0228. Technique: metamorphic, two numbers of calls for
/// each number of idle connections. Oracle: reference, strace's trace;
/// the figures said for the measurement's record.
#[test]
#[ignore = "a measurement: run it with --ignored when the bus's loop changes, where strace is, and record it in measurement 0572"]
fn a_wake_of_the_bus_is_counted_beside_ten_a_hundred_and_a_thousand_idle_connections() {
    if in_the_child() {
        return;
    }
    let test = "a_wake_of_the_bus_is_counted_beside_ten_a_hundred_and_a_thousand_idle_connections";
    room();
    let mut said = String::new();
    for idle in IDLE {
        let made = hundred(test, idle, Calling::Kept);
        let wakes: u64 = WAITS.iter().filter_map(|wait| made.get(*wait)).sum();
        assert!(wakes > 0, "{made:?}");
        let names: Vec<String> = made
            .iter()
            .filter(|(_, count)| **count > 0)
            .map(|(name, count)| {
                // In hundredths, to two places: no float in a count.
                let hundredths = count * 100 / wakes;
                format!(
                    "{name} {count} ({}.{:02} a wake)",
                    hundredths / 100,
                    hundredths % 100
                )
            })
            .collect();
        let _ = writeln!(
            said,
            "{idle} idle, {CALLS} calls, {wakes} wakes: {}",
            names.join(", ")
        );
    }
    // The figures, for the record: the test's own output.
    println!("{said}");
}

/// Verifies: REQ-BUS-170 (a connection that sends nothing costs a wake
/// nothing). Technique: metamorphic -- 10 and 1,000 idle connections
/// beside one that calls, two numbers of calls each. Oracle: reference,
/// strace's count of the calls: for each call answered, no descriptor
/// handed the kernel -- no `poll(2)` of every connection, no change of the
/// epoll set -- and one write, whatever the number idle. Its breaker in
/// the test: each call on a connection of its own, made and closed in the
/// measured span, is counted as changes of the epoll set, at least one a
/// call.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn a_call_hands_the_kernel_no_idle_connection_beside_ten_or_a_thousand_in_a_trace() {
    if in_the_child() {
        return;
    }
    let test = "a_call_hands_the_kernel_no_idle_connection_beside_ten_or_a_thousand_in_a_trace";
    room();
    for idle in [10, 1_000] {
        let made = hundred(test, idle, Calling::Kept);
        let of = |name: &str| made.get(name).copied().unwrap_or(0);
        assert_eq!(
            (of("descriptors"), of("ppoll") + of("poll"), of("sendmsg")),
            (0, 0, u64::from(CALLS)),
            "beside {idle} idle connections: {made:?}"
        );
    }
    let made = hundred(test, 10, Calling::Fresh);
    let handed = made.get("descriptors").copied().unwrap_or(0);
    assert!(handed >= u64::from(CALLS), "{made:?}");
}
