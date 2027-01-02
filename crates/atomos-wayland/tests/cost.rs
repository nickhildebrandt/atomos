// SPDX-License-Identifier: Apache-2.0

//! What one client's request costs a wake of `atomos_wayland::clients`, and
//! how that grows with the clients connected (archreview-r70): the system
//! calls of the wake that reads it, counted in a trace -- a count is what a
//! gate holds a cost to, never the clock (CONTRIBUTING §5d rule 45).
//!
//! The count runs each workload in a child process of this test's own
//! program under `strace -f -c`, twice, for two numbers of turns: what the
//! program makes besides the turns -- its start, libtest's threads, the
//! clients connected -- is the same in both runs, so the difference is the
//! turns' own, exactly. Each turn writes a `wl_display.sync`, waits once on
//! the program's one loop -- whose sources the clients' sockets are, the
//! compositor's own way (decision 0149) --, dispatches the clients it named
//! ready, sends what they were told and reads the answer. The calls
//! counted are the server's -- the loop's wait, the reads and writes of a
//! socket, the dispatch's ask for its thread's number and the changes of
//! an epoll set; no thread of the clients' runs beside them.
//! strace stops the child at every call, for as long as a loaded machine
//! makes it: no count rests on a wait being short. A workload whose every
//! client writes at every turn is the counts' breaker: the trace sees the
//! calls of each client dispatched.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use atomos_event_loop::EventLoop;
use atomos_monotonic::Monotonic;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::machine::Machine;
use atomos_wayland::clients::{Clients, ThreadClocks};
use atomos_wayland_server::Display;

/// Set in the child: the workload, the clients connected and how many
/// turns it makes.
const CHILD: &str = "ATOMOS_WAYLAND_COST_CHILD";

/// The calls counted, as strace names them: the loop's wait and its
/// arming of its timer, a wait on a second set (`ppoll`), the socket's
/// reads and writes, the ask for the thread's number and the changes of an
/// epoll set.
const CALLS: [&str; 7] = [
    "epoll_pwait2",
    "timerfd_settime",
    "ppoll",
    "recvmsg",
    "sendmsg",
    "gettid",
    "epoll_ctl",
];

/// The id each client gives the callback of its `wl_display.sync`: free
/// again once the callback is done.
const CALLBACK: u32 = 2;

/// The turns of the child: `connected` clients, of which those of the
/// workload `name` write a `wl_display.sync` at each of `turns` turns, and
/// read its answer.
fn workload(name: &str, connected: usize, turns: u32) {
    let mut display = Display::<()>::new(atomos_wayland::quota::IDS);
    // A machine that takes nothing, none of its sources there.
    let none = Path::new("/nonexistent/atomos-wayland-test");
    let machine = Machine::at(none.join("stat"), none.join("task"), None);
    let mut clients = Clients::on(machine, Monotonic, ThreadClocks);
    let mut event_loop = EventLoop::<()>::new().expect("a loop");
    clients
        .serve_on(&event_loop.handle())
        .expect("the clients served on the loop");
    // One end for every wait, as the compositor hands its next deadline as
    // a moment: the loop's timer armed once, not at each turn.
    let until = Instant::now() + Timeout::Start.duration();
    // Each client a sandboxed app's instance of its own: the bound of one
    // process's connections would refuse the seventeenth.
    let mut peers: Vec<UnixStream> = (0..connected)
        .map(|instance| {
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            let access = ClientAccess::sandboxed(SandboxIdentity {
                instance_id: Some(instance.to_string()),
                ..SandboxIdentity::default()
            });
            clients
                .insert(&mut display.handle(), ours, Arc::new(access))
                .expect("served");
            theirs
        })
        .collect();
    let writing = match name {
        // The last client to connect: the last among those served.
        "one" => connected - 1..connected,
        "every" => 0..connected,
        _ => panic!("no workload {name}"),
    };
    for _ in 0..turns {
        for peer in &mut peers[writing.clone()] {
            peer.write_all(&wire::sync(CALLBACK)).expect("written");
        }
        // Something to read is there: the wait returns at once.
        event_loop
            .dispatch_until(Some(until), &mut ())
            .expect("the loop's wait");
        assert!(clients.ready(), "the loop named the clients that wrote");
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        display.flush_clients().expect("flushed");
        for peer in &mut peers[writing.clone()] {
            let events = wire::read_events(peer).expect("its events");
            assert!(
                events
                    .iter()
                    .any(|event| (event.object, event.opcode) == (CALLBACK, 0)),
                "the request answered: {events:?}"
            );
        }
    }
    assert_eq!(clients.len(), connected);
}

/// Whether this is the child; where it is, its workload run.
fn in_the_child() -> bool {
    let Ok(asked) = std::env::var(CHILD) else {
        return false;
    };
    let words: Vec<&str> = asked.split(' ').collect();
    let [name, connected, turns] = words.as_slice() else {
        panic!("a workload, a number of clients and one of turns: {asked:?}");
    };
    workload(
        name,
        connected.parse().expect("a number of clients"),
        turns.parse().expect("a number of turns"),
    );
    true
}

/// The calls of [`CALLS`] that `turns` turns of `name` among `connected`
/// clients make in the child, its start and end included, by `strace -f
/// -c`'s summary.
fn traced(test: &str, name: &str, connected: usize, turns: u32) -> BTreeMap<String, u64> {
    let directory = tempfile::tempdir().expect("a directory");
    let summary = directory.path().join("summary");
    let this = std::env::current_exe().expect("this test");
    let counted = format!("trace={}", CALLS.join(","));
    let ran = Run::new("/usr/bin/strace")
        .args(["-f", "-c", "-e", counted.as_str(), "-o"])
        .args([summary.as_os_str(), this.as_os_str()])
        .args(["--exact", test, "--ignored", "--test-threads", "1"])
        .env(CHILD, format!("{name} {connected} {turns}"))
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

/// The calls 100 turns of `name` among `connected` clients make: the
/// difference of two runs, of 200 and of 100 turns.
fn hundred(test: &str, name: &str, connected: usize) -> BTreeMap<String, u64> {
    let fewer = traced(test, name, connected, 100);
    let more = traced(test, name, connected, 200);
    CALLS
        .into_iter()
        .map(|call| {
            let of = |calls: &BTreeMap<String, u64>| calls.get(call).copied().unwrap_or(0);
            (call.to_owned(), of(&more) - of(&fewer))
        })
        .collect()
}

/// The counts of 100 turns that make `each` calls each, call by call in
/// the order of [`CALLS`].
fn counts(each: [u64; 7]) -> BTreeMap<String, u64> {
    CALLS
        .into_iter()
        .map(ToOwned::to_owned)
        .zip(each.map(|calls| calls * 100))
        .collect()
}

/// Verifies: M22.5 (archreview-r70: a wake costs what the clients ready
/// cost, whatever the number served). Technique: metamorphic -- 1, 10 and
/// 50 clients connected, the last of them with a request at each turn.
/// Oracle: reference, strace's count of the calls: at each turn one wait
/// on the loop's epoll, its timer armed for none -- no second set of
/// descriptors waited on beside it --, one read of the client's socket -- its request; a dispatch reads
/// a client once (`atomos_wayland_server::bounds::READS`), where it read it
/// twice before, the second finding nothing more --, one write of its
/// answer and one ask for the dispatching thread's number, and no change
/// of an epoll set for a request that awaits nothing, the same whatever
/// the number connected.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn one_client_s_request_makes_the_same_calls_among_1_10_and_50_clients_in_a_trace() {
    if in_the_child() {
        return;
    }
    let test = "one_client_s_request_makes_the_same_calls_among_1_10_and_50_clients_in_a_trace";
    for connected in [1, 10, 50] {
        assert_eq!(
            hundred(test, "one", connected),
            counts([1, 0, 0, 1, 1, 1, 0]),
            "among {connected} clients"
        );
    }
}

/// Verifies: CONTRIBUTING §5d rule 45 (each count has its breaker).
/// Technique: metamorphic, two numbers of turns. Oracle: reference,
/// strace's count -- ten clients with a request at each turn, read on one
/// wait, are ten times one client's reads, writes and asks for the
/// thread's number, seen.
#[test]
#[ignore = "an oracle: needs strace, and the mechanism stage runs it"]
fn ten_clients_with_a_request_each_make_ten_times_the_calls_of_one_in_a_trace() {
    if in_the_child() {
        return;
    }
    let made = hundred(
        "ten_clients_with_a_request_each_make_ten_times_the_calls_of_one_in_a_trace",
        "every",
        10,
    );
    assert_eq!(made, counts([1, 0, 0, 10, 10, 10, 0]));
}
