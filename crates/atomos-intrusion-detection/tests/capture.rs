// SPDX-License-Identifier: Apache-2.0

//! The capture against the kernel, in a network of the test process's own
//! (`atomos_testkit::network_namespace::administered`): a wire `a0` to
//! `a1`, a packet socket on `a1` made, joined to its fanout group and
//! handed by the test as the reconciler hands it, and the engine -- this
//! program run again with [`ENGINE`] set, single-threaded as its
//! confinement requires -- receiving it on its connection, confining
//! itself and counting a client's traffic sent by `a0`.
//!
//! The target is `harness = false` (roadmap M21.6): the engine is a run of
//! the test's own program, which confines itself on the one thread there
//! is and never returns to a harness.
//!
//! Beside the traffic, each way the engine ends before or while it serves
//! that a reconciler or a card can bring about: a reply, a connection
//! ended or no call before the call, a connection at another number than
//! systemd's, a socket that is no packet socket, a memory bound that holds
//! no flow table, a second message, descriptors it cannot hold, and a card
//! gone down while it reads.
//!
//! And each way a call of the kernel's can fail it while it serves, by
//! fault injection: the engine run with a seccomp filter of the test's
//! own under its own, which answers the one call `ENOSYS` -- the one error
//! number a filter of atomos's gives a call it refuses (SC-12;
//! `atomos_syscall::seccomp::Action::Unsupported`) --, a row each, the
//! line it says and what it does next asserted. Beside them, the two ends
//! of serving no error number brings about: a reconciler that reads no
//! more of what the engine answers, and one that ends its reading of the
//! connection, not its writing.
//!
//! And the memory the engine maps: confined, none it can run -- new memory
//! mapped to be run ends it at the call --, while under every layer of its
//! confinement but its filter the kernel lets it.

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, ExitCode, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::runnable::Asked;
use atomos_intrusion_detection::capture::confinement::{allow_list, limits};
use atomos_intrusion_detection::capture::interface::{REFUSED, capture_call};
use atomos_intrusion_detection::capture::serve::{self, CALL_WAITED};
use atomos_intrusion_detection::capture::slot::{CONNECTION, place};
use atomos_intrusion_detection::network::Network;
use atomos_journal::message::intrusion_detection as messages;
use atomos_json::Value;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::packet::{Fanout, set_packet_fanout};
use atomos_syscall::net::sockopt::set_socket_send_buffer_size;
use atomos_syscall::net::{self, SocketAddrLink, SocketType, Waiting, eth};
use atomos_syscall::seccomp::{self, Action, SystemCall, seccomp_set_mode_filter};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::netdevice::{
    InterfaceFlags, interface_flags, name_to_index, set_interface_flags,
};
use atomos_testkit::card;
use atomos_testkit::namespaces::Test;
use atomos_testkit::processes::ended_within;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};

/// Set where the program is the engine: the socket it connects to, which
/// stands in for systemd's accepting the reconciler's connection.
const ENGINE: &str = "ATOMOS_INTRUSION_DETECTION_ENGINE";

/// Set where the program is an attempt to send on its capture socket:
/// `confined` or `unconfined`, a space, and the call it sends by,
/// `sendto` or `sendmsg`; or an attempt to map memory: `confined` or
/// `unfiltered`, a space, and the mapping by its word, `written` or
/// `executable` (`atomos_confinement::runnable::Asked`).
const ATTEMPT: &str = "ATOMOS_INTRUSION_DETECTION_ATTEMPT";

/// Set where the engine is run with another memory bound than
/// [`MEMORY`]: its bytes.
const MEMORY_GIVEN: &str = "ATOMOS_INTRUSION_DETECTION_MEMORY";

/// Set where the engine is handed its connection at another number than
/// systemd hands it at.
const ELSEWHERE: &str = "ATOMOS_INTRUSION_DETECTION_ELSEWHERE";

/// Set where the engine serves with a call of the kernel's that fails:
/// the call's name, which a filter of the test's answers `ENOSYS`.
const UNSUPPORTED: &str = "ATOMOS_INTRUSION_DETECTION_UNSUPPORTED";

/// Set where the engine's connection holds the least the kernel lets a
/// socket hold unread of what it sent.
const SMALL_SEND: &str = "ATOMOS_INTRUSION_DETECTION_SMALL_SEND";

/// The longest the tests wait for the engine's end between two frames
/// they send it: a quarter of its turn of a second, so that each turn
/// counts a frame.
const TURN: std::time::Duration = std::time::Duration::from_millis(250);

/// The memory bound the engine is run with.
const MEMORY: u64 = 32 << 20;

/// `SIGSYS`: the signal a seccomp filter ends a process with.
const SIGSYS: i32 = 31;

/// The frames a client sends at once, and how many times: the rate the
/// test holds the loss to nought at -- a burst of this many frames on a
/// wire, then the next once the engine has counted it. A burst lies in
/// the socket's queue until the engine is scheduled: at 250 frames, about
/// what the kernel's default queue of a socket holds, a loaded build
/// machine lost a dozen of 762 -- each counted by the kernel and answered
/// as lost (2026-12-28). How large a capture socket's queue is, is the
/// reconciler's to set.
const BURST: u64 = 100;
const BURSTS: u64 = 10;

/// The client's wire's MTU, and the data of the long frame it sends: a
/// frame of over 8,000 bytes, four times the room the capture once had.
const JUMBO: u32 = 9000;
const JUMBO_DATA: usize = 8000;

fn main() -> ExitCode {
    if let Ok(socket) = std::env::var(ENGINE) {
        return engine_program(&socket);
    }
    atomos_testkit::network_namespace::administered(&[
        Test {
            name: "a_client_s_traffic_is_read_whole_and_counted_and_none_is_lost",
            body: a_client_s_traffic_is_read_whole_and_counted_and_none_is_lost,
        },
        Test {
            name: "a_confined_engine_ends_at_a_send_on_its_capture_socket_and_an_unconfined_one_sends",
            body:
                a_confined_engine_ends_at_a_send_on_its_capture_socket_and_an_unconfined_one_sends,
        },
        Test {
            name: "a_confined_engine_maps_no_memory_it_can_run_and_without_its_filter_the_kernel_does",
            body:
                a_confined_engine_maps_no_memory_it_can_run_and_without_its_filter_the_kernel_does,
        },
        Test {
            name: "a_call_whose_sockets_are_not_its_networks_is_refused",
            body: a_call_whose_sockets_are_not_its_networks_is_refused,
        },
        Test {
            name: "a_one_way_call_is_refused_and_answered_with_nothing",
            body: a_one_way_call_is_refused_and_answered_with_nothing,
        },
        Test {
            name: "a_call_of_more_networks_than_slots_below_its_first_places_every_socket",
            body: a_call_of_more_networks_than_slots_below_its_first_places_every_socket,
        },
        Test {
            name: "a_reply_or_an_end_where_the_call_is_awaited_ends_the_engine",
            body: a_reply_or_an_end_where_the_call_is_awaited_ends_the_engine,
        },
        Test {
            name: "an_engine_no_call_comes_to_ends_once_it_has_waited_its_bound",
            body: an_engine_no_call_comes_to_ends_once_it_has_waited_its_bound,
        },
        Test {
            name: "a_connection_at_another_number_than_systemd_s_ends_the_engine",
            body: a_connection_at_another_number_than_systemd_s_ends_the_engine,
        },
        Test {
            name: "a_socket_that_is_no_packet_socket_is_refused_by_its_reason",
            body: a_socket_that_is_no_packet_socket_is_refused_by_its_reason,
        },
        Test {
            name: "a_memory_bound_that_holds_no_flow_table_refuses_the_call",
            body: a_memory_bound_that_holds_no_flow_table_refuses_the_call,
        },
        Test {
            name: "a_second_message_or_descriptors_the_engine_cannot_hold_end_it",
            body: a_second_message_or_descriptors_the_engine_cannot_hold_end_it,
        },
        Test {
            name: "a_card_gone_down_is_said_and_the_other_networks_are_read_on",
            body: a_card_gone_down_is_said_and_the_other_networks_are_read_on,
        },
        Test {
            name: "each_call_of_the_kernel_s_that_fails_is_said_and_ends_the_engine_or_not_as_it_must",
            body:
                each_call_of_the_kernel_s_that_fails_is_said_and_ends_the_engine_or_not_as_it_must,
        },
        Test {
            name: "a_reconciler_that_reads_no_more_ends_the_engine",
            body: a_reconciler_that_reads_no_more_ends_the_engine,
        },
        Test {
            name: "a_reconciler_that_ends_its_reading_ends_the_engine_as_an_end_of_the_connection",
            body: a_reconciler_that_ends_its_reading_ends_the_engine_as_an_end_of_the_connection,
        },
    ])
}

/// The engine's program: connected to the test's socket at the number
/// systemd hands a connection at, then served -- or, with [`ATTEMPT`], its
/// one socket placed and a frame sent on it.
fn engine_program(socket: &str) -> ExitCode {
    let connection = OwnedFd::from(UnixStream::connect(socket).expect("the test's socket"));
    assert_eq!(
        connection.as_raw_fd(),
        CONNECTION,
        "the connection's number"
    );
    atomos_journal::keep_the_stream();
    let memory = std::env::var(MEMORY_GIVEN).map_or(MEMORY, |bytes| bytes.parse().expect("bytes"));
    if let Ok(how) = std::env::var(ATTEMPT) {
        return attempt(connection, &how);
    }
    let connection = if std::env::var_os(ELSEWHERE).is_some() {
        connection
            .try_clone()
            .expect("a copy at the next free number")
    } else {
        connection
    };
    if std::env::var_os(SMALL_SEND).is_some() {
        // The kernel takes the least it allows for less.
        set_socket_send_buffer_size(&connection, 1).expect("its room");
    }
    if let Ok(call) = std::env::var(UNSUPPORTED) {
        unsupported(&call);
    }
    ExitCode::from(serve::serve(
        connection,
        memory,
        &mut atomos_journal::Process,
    ))
}

/// The calling thread -- the engine's one -- given a seccomp filter that
/// answers `call` `ENOSYS` and lets every other call through: the engine's
/// own filter, laid over it, lets the call through to this one.
fn unsupported(call: &str) {
    let call: SystemCall = call.parse().expect("a call Linux knows");
    set_no_new_privs(true).expect("no new privileges");
    seccomp_set_mode_filter(&[
        seccomp::Instruction::load_system_call(),
        seccomp::Instruction::jump_if_equal(call.number(), 0, 1),
        seccomp::Instruction::give(Action::Unsupported),
        seccomp::Instruction::give(Action::Allow),
    ])
    .expect("the test's filter");
}

/// The attempt `how`: the one socket handed beside a message taken and
/// placed, its card's index read, the engine confined where `how` says
/// so, and a frame sent on the socket by the call it names -- what a
/// compromised engine would try. `sendto` is on no list of the engine's;
/// `sendmsg` is, held by its argument to the connection.
fn attempt(connection: OwnedFd, how: &str) -> ExitCode {
    let (confinement, call) = how.split_once(' ').expect("how the attempt is made");
    let mut connection = Connection::new(UnixStream::from(connection), 1 << 16, Descriptors::Taken);
    let deadline = Instant::now() + Timeout::Answer.duration();
    let received = loop {
        if let Some(received) = connection.received().expect("read") {
            break received;
        }
        assert!(Instant::now() < deadline, "no message came");
        assert_ne!(connection.fill().expect("read"), Filled::Ended);
    };
    let socket = place(
        received.descriptors.into_iter().next().expect("a socket"),
        0,
    )
    .expect("placed");
    if let Some(asked) = Asked::named(call) {
        return mapping_attempt(confinement, asked);
    }
    let index = name_to_index(&socket, "b0").expect("a card");
    let frame = frame(1, 0);
    if confinement == "confined" {
        layers::confine(&Confinement {
            limits: limits(MEMORY),
            system_calls: &allow_list().expect("the list"),
            beneath: &[],
        });
    }
    let sent = match call {
        "sendto" => net::sendto(
            &socket,
            &frame,
            &SocketAddrLink::new(eth::ALL, index, [0xff; 6]),
        ),
        _ => net::sendmsg(&socket, &frame, &[], net::SendFlags::NOSIGNAL),
    };
    ExitCode::from(u8::from(sent != Ok(frame.len())))
}

/// The attempt of a mapping, `asked`, by the engine holding its one socket
/// placed: the engine confined where `confinement` says so, or under every
/// layer of its confinement but its filter where it says `unfiltered`, and
/// then the mapping (`atomos_confinement::runnable`) -- the engine holds
/// no file it could map, so an `executable` one is new memory. Its status
/// nought where the kernel made it.
fn mapping_attempt(confinement: &str, asked: Asked) -> ExitCode {
    if confinement == "confined" {
        layers::confine(&Confinement {
            limits: limits(MEMORY),
            system_calls: &allow_list().expect("the list"),
            beneath: &[],
        });
    } else if confinement == "unfiltered" {
        layers::all_but_the_filter(&limits(MEMORY), &[]).expect("every layer but the filter");
    }
    let made = asked.made(None);
    ExitCode::from(u8::from(made.is_err()))
}

/// The test's listening socket in a directory of its own, and the engine
/// started and connected to it, with [`ATTEMPT`] set to `attempt` where
/// there is one.
fn engine_started(attempt: Option<&str>) -> (tempfile::TempDir, Connection, Child) {
    let attempt: Vec<(&str, &str)> = attempt
        .map(|attempt| (ATTEMPT, attempt))
        .into_iter()
        .collect();
    engine_with(&attempt, Stdio::inherit())
}

/// [`engine_started`] with the variables `environment` set, what it says
/// on its standard error going to `said`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn engine_with(
    environment: &[(&str, &str)],
    said: Stdio,
) -> (tempfile::TempDir, Connection, Child) {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("engine");
    let listener = UnixListener::bind(&path).expect("listening");
    let mut command = atomos_testkit::run::command(std::env::current_exe().expect("the program"));
    command
        .env(ENGINE, &path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(said);
    for (name, value) in environment {
        command.env(name, value);
    }
    let child = command.spawn().expect("the engine started");
    let (stream, _) = listener.accept().expect("its connection");
    let connection = Connection::new(stream, 1 << 20, Descriptors::Taken);
    (directory, connection, child)
}

/// The wire `one` to `other`, both transmitting: a wire of each test's
/// own, as the tests share their network.
fn wired(one: &str, other: &str) {
    card::wire(one, other)
        .and_then(|()| card::up(one))
        .and_then(|()| card::up(other))
        .and_then(|()| card::transmitting(one))
        .and_then(|()| card::transmitting(other))
        .unwrap_or_else(|error| panic!("the wire: {}", atomos_error::said(&error)));
}

/// The card `name` brought down, as a person or a cable can.
fn down(name: &str) {
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let flags = interface_flags(&probe, name).expect("its flags");
    set_interface_flags(&probe, name, flags - InterfaceFlags::UP).expect("down");
}

/// How `engine` ended: its status, by its code where it has one.
fn ended(engine: &mut Child) -> Option<i32> {
    let status = engine.wait().expect("the engine ended");
    assert_eq!(status.signal(), None, "{status:?}");
    status.code()
}

/// A packet socket of every frame on `card`, as the reconciler makes one
/// for a network's capture: bound, its filter locked, not waiting.
fn capture_socket(card: &str) -> OwnedFd {
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let index = name_to_index(&probe, card).expect("a card");
    let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
    net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .expect("a packet socket")
}

/// The network `name` of the test, its home the client's prefix.
fn network(name: &str) -> Network {
    Network::new(name, vec!["192.168.1.0/24".parse().expect("a prefix")])
}

/// A frame of IPv4 from 192.168.1.10 to 198.51.100.7, UDP from port
/// `1000 + flow` to 53, numbered `number` in its payload.
fn frame(flow: u16, number: u64) -> Vec<u8> {
    long_frame(flow, number, 0)
}

/// [`frame`] with `more` bytes of nought after its number.
fn long_frame(flow: u16, number: u64, more: usize) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    let mut payload = number.to_be_bytes().to_vec();
    payload.resize(8 + more, 0);
    let total = u16::try_from(28 + payload.len()).expect("short");
    let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0];
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[192, 168, 1, 10, 198, 51, 100, 7]);
    let checksum = atomos_packet::checksum::checksum(&ip);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&(1000 + flow).to_be_bytes());
    frame.extend_from_slice(&53_u16.to_be_bytes());
    frame.extend_from_slice(
        &u16::try_from(8 + payload.len())
            .expect("short")
            .to_be_bytes(),
    );
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&payload);
    frame
}

/// The next reply on `connection` from `engine`, within the bound of an
/// answer; where the engine ends first, how it ended.
fn reply(connection: &mut Connection, engine: &mut Child) -> Reply {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        if let Some(received) = connection.received().expect("read") {
            let Message::Reply(reply) = received.message else {
                panic!("a call came: {:?}", received.message);
            };
            return reply;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no reply came");
        let file = connection.as_fd();
        let mut ready = [PollFd::new(&file, PollFlags::IN)];
        poll(&mut ready, Some(&Timespec::from(left))).expect("waited");
        if connection.fill().expect("read") == Filled::Ended {
            let status = engine.wait().expect("the engine ended");
            panic!("the engine ended before its reply: {status:?}");
        }
    }
}

/// The first reply on `connection` from `engine` that counts at least
/// `sent` frames read and handed.
fn reply_after(connection: &mut Connection, engine: &mut Child, sent: u64) -> Reply {
    loop {
        let counted = reply(connection, engine);
        if count(&counted, "frames") >= sent && count(&counted, "handed") >= sent {
            return counted;
        }
    }
}

/// A count of the first network in `reply`.
fn count(reply: &Reply, name: &str) -> u64 {
    count_of(reply, 0, name)
}

/// A count of the network at `place` in `reply`.
fn count_of(reply: &Reply, place: usize, name: &str) -> u64 {
    reply.parameters["counts"][place][name]
        .as_u64()
        .unwrap_or_else(|| panic!("{name} of {place} in {reply:?}"))
}

/// Verifies: REQ-IDS-19. Technique: scenario. Oracle: observation.
/// The rate: bursts of [`BURST`] frames, each sent at once on the wire,
/// then one frame longer than a 1,500-byte MTU's, read whole. The
/// engine's answers count frames, so the test holds the reading; its
/// following is `tests/engine.rs`'s.
fn a_client_s_traffic_is_read_whole_and_counted_and_none_is_lost() {
    wired("a0", "a1");
    for card in ["a0", "a1"] {
        card::mtu(card, JUMBO)
            .unwrap_or_else(|error| panic!("the MTU: {}", atomos_error::said(&error)));
    }
    let (_directory, mut connection, mut child) = engine_started(None);
    let socket = capture_socket("a1");
    set_packet_fanout(&socket, Fanout::by_flow(7)).expect("joined");
    connection.send(&capture_call(&[network("household")]).json(), vec![socket]);
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    assert_eq!(
        first.parameters["counts"][0]["network"],
        Value::from("household")
    );
    let client = capture_socket("a0");
    let mut sent = 0;
    let mut bytes = 0;
    for burst in 0..BURSTS {
        for number in 0..BURST {
            let frame = frame(
                u16::try_from(number % 8).expect("few"),
                burst * BURST + number,
            );
            assert_eq!(net::send(&client, &frame), Ok(frame.len()));
            sent += 1;
        }
        // The counts come once a second where they changed; the card's own
        // frames (IPv6's solicitations) are counted beside the test's.
        let counted = reply_after(&mut connection, &mut child, sent);
        assert_eq!(count(&counted, "lost"), 0, "{counted:?}");
        assert_eq!(count(&counted, "cut"), 0, "{counted:?}");
        assert!(count(&counted, "bytes") >= sent * 50, "{counted:?}");
        bytes = count(&counted, "bytes");
    }
    // A frame past the room of a 1,500-byte MTU, as a card's receive
    // offload hands one: read whole, its bytes counted, none cut.
    let long = long_frame(0, sent, JUMBO_DATA);
    assert_eq!(net::send(&client, &long), Ok(long.len()));
    sent += 1;
    let counted = reply_after(&mut connection, &mut child, sent);
    assert_eq!(count(&counted, "cut"), 0, "{counted:?}");
    assert!(
        count(&counted, "bytes") >= bytes + u64::try_from(long.len()).expect("short"),
        "{counted:?}"
    );
    drop(connection);
    let status = child.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// Verifies: REQ-IDS-18. Technique: scenario. Oracle: observation.
/// The breaker: unconfined, the engine's send on its capture socket goes
/// out by either call; confined as the engine confines itself, each send
/// ends it -- `sendmsg` by its argument, as the engine's own answers are
/// sent by it on its connection.
fn a_confined_engine_ends_at_a_send_on_its_capture_socket_and_an_unconfined_one_sends() {
    wired("b0", "b1");
    for call in ["sendto", "sendmsg"] {
        for (confinement, ended) in [
            ("unconfined", (Some(0), None)),
            ("confined", (None, Some(SIGSYS))),
        ] {
            let attempt = format!("{confinement} {call}");
            let (_directory, mut connection, mut child) = engine_started(Some(&attempt));
            let call = capture_call(&[network("household")]);
            connection.send(&call.json(), vec![capture_socket("b0")]);
            assert!(connection.flush().expect("sent"));
            let status = child.wait().expect("the attempt ended");
            assert_eq!(
                (status.code(), status.signal()),
                ended,
                "{attempt}: {status:?}"
            );
        }
    }
}

/// Verifies: REQ-PERM-293. Technique: fault-injection. Oracle: mmap(2),
/// seccomp(2) -- the filter's `SIGSYS`.
///
/// The breaker of the engine's memory: confined as the engine confines itself,
/// holding its capture socket, an engine taken over by a frame it reads maps no
/// new memory it can run -- new memory mapped to be read and written is mapped,
/// its allocator's way, as its work maps, while new memory mapped to be run
/// ends it by `SIGSYS`. The engine holds no file it could map -- its connection
/// and its capture sockets alone --, so what it would run is new memory. The
/// control: every layer of its confinement but its filter, where the kernel
/// lets it. Memory made runnable after it was mapped is refused by the filter
/// too, but asked of no kernel until the owner grants `mprotect(2)` its place
/// (mpr-1).
fn a_confined_engine_maps_no_memory_it_can_run_and_without_its_filter_the_kernel_does() {
    wired("p0", "p1");
    let exited = (Some(0), None);
    let ended_by_its_filter = (None, Some(SIGSYS));
    for (confinement, mapping, ended) in [
        ("confined", "written", exited),
        ("confined", "executable", ended_by_its_filter),
        ("unfiltered", "executable", exited),
    ] {
        let attempt = format!("{confinement} {mapping}");
        let (_directory, mut connection, mut child) = engine_started(Some(&attempt));
        let call = capture_call(&[network("household")]);
        connection.send(&call.json(), vec![capture_socket("p1")]);
        assert!(connection.flush().expect("sent"));
        let status = child.wait().expect("the attempt ended");
        assert_eq!(
            (status.code(), status.signal()),
            ended,
            "{attempt}: {status:?}"
        );
    }
}

/// Verifies: REQ-IDS-18. Technique: scenario. Oracle: specification.
fn a_call_whose_sockets_are_not_its_networks_is_refused() {
    let (_directory, mut connection, mut child) = engine_started(None);
    let networks = [network("household"), network("guests")];
    connection.send(
        &capture_call(&networks).json(),
        vec![OwnedFd::from(UnixStream::pair().expect("a pair").0)],
    );
    assert!(connection.flush().expect("sent"));
    let refused = reply(&mut connection, &mut child);
    assert_eq!(
        refused.error.as_deref(),
        Some("org.varlink.service.InvalidParameter"),
        "{refused:?}"
    );
    let status = child.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(1), "{status:?}");
}

/// Verifies: REQ-IDS-18. Technique: scenario. Oracle: specification.
/// Varlink answers a one-way call with nothing: the engine, which serves
/// only a stream of replies, refuses it in its journal and ends, its
/// connection closed with no message on it.
fn a_one_way_call_is_refused_and_answered_with_nothing() {
    let (_directory, mut connection, mut child) = engine_started(None);
    let call = Call {
        oneway: true,
        more: false,
        ..capture_call(&[network("household")])
    };
    connection.send(
        &call.json(),
        vec![OwnedFd::from(UnixStream::pair().expect("a pair").0)],
    );
    assert!(connection.flush().expect("sent"));
    let status = child.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(1), "{status:?}");
    // The engine has ended: what it sent is there to be read, to its end.
    loop {
        if let Some(answered) = connection.received().expect("read") {
            panic!("a one-way call answered: {:?}", answered.message);
        }
        if connection.fill().expect("read") == Filled::Ended {
            break;
        }
    }
}

/// Verifies: REQ-IDS-18. Technique: boundary. Oracle: specification.
/// Twenty networks' sockets, whose copies the kernel lays from the lowest
/// free number on past where a slot of fewer would begin, are each placed
/// at their slot and counted.
fn a_call_of_more_networks_than_slots_below_its_first_places_every_socket() {
    wired("c0", "c1");
    let (_directory, mut connection, mut child) = engine_started(None);
    let networks: Vec<Network> = (0..20)
        .map(|number| network(&format!("network{number}")))
        .collect();
    let sockets = (0..20).map(|_| capture_socket("c1")).collect();
    connection.send(&capture_call(&networks).json(), sockets);
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    assert_eq!(
        first.parameters["counts"].as_array().map(Vec::len),
        Some(20),
        "{first:?}"
    );
    drop(connection);
    let status = child.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// Verifies: REQ-IDS-18. Technique: fault-injection. Oracle: specification.
/// Before its call the engine reads a call alone: a reply in its place,
/// or the connection ended, ends it with 1.
fn a_reply_or_an_end_where_the_call_is_awaited_ends_the_engine() {
    let (_directory, mut connection, mut child) = engine_started(None);
    connection.send(&Reply::default().json(), Vec::new());
    assert!(connection.flush().expect("sent"));
    assert_eq!(ended(&mut child), Some(1));
    let (_directory, connection, mut child) = engine_started(None);
    drop(connection);
    assert_eq!(ended(&mut child), Some(1));
}

/// Verifies: REQ-IDS-18. Technique: boundary. Oracle: specification.
/// The reconciler calls as soon as the connection is accepted; an engine
/// no call comes to waits [`CALL_WAITED`] for it, no longer, and ends with
/// 1.
fn an_engine_no_call_comes_to_ends_once_it_has_waited_its_bound() {
    let started = Instant::now();
    let (_directory, _connection, mut child) = engine_started(None);
    assert_eq!(ended(&mut child), Some(1));
    assert!(started.elapsed() >= CALL_WAITED, "{:?}", started.elapsed());
}

/// Verifies: REQ-IDS-18. Technique: fault-injection. Oracle: specification.
/// The engine serves a connection at the number systemd hands it alone:
/// one elsewhere, as a unit set up otherwise hands it, ends it with 1
/// before it reads a call.
fn a_connection_at_another_number_than_systemd_s_ends_the_engine() {
    let (_directory, _connection, mut child) = engine_with(&[(ELSEWHERE, "yes")], Stdio::inherit());
    assert_eq!(ended(&mut child), Some(1));
}

/// Verifies: REQ-IDS-18. Technique: fault-injection. Oracle: specification.
/// A descriptor beside the call that is no packet socket is placed but
/// cannot be read as one: the call is refused by the interface's error,
/// its reason naming the network's socket, and the engine ends with 1.
fn a_socket_that_is_no_packet_socket_is_refused_by_its_reason() {
    let (_directory, mut connection, mut child) = engine_started(None);
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![OwnedFd::from(UnixStream::pair().expect("a pair").0)],
    );
    assert!(connection.flush().expect("sent"));
    let refused = reply(&mut connection, &mut child);
    assert_eq!(refused.error.as_deref(), Some(REFUSED), "{refused:?}");
    let reason = refused.parameters["reason"].as_str().expect("a reason");
    assert!(
        reason.starts_with("the socket of network 0 cannot be placed"),
        "{reason}"
    );
    assert_eq!(ended(&mut child), Some(1));
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
/// An engine given no memory has no room for a flow table: it refuses the
/// call, saying so, and ends with 1 before it reads a frame.
fn a_memory_bound_that_holds_no_flow_table_refuses_the_call() {
    wired("e0", "e1");
    let (_directory, mut connection, mut child) =
        engine_with(&[(MEMORY_GIVEN, "0")], Stdio::inherit());
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![capture_socket("e1")],
    );
    assert!(connection.flush().expect("sent"));
    let refused = reply(&mut connection, &mut child);
    assert_eq!(refused.error.as_deref(), Some(REFUSED), "{refused:?}");
    let reason = refused.parameters["reason"].as_str().expect("a reason");
    assert!(
        reason.starts_with("the engine does not fit its memory bound"),
        "{reason}"
    );
    assert_eq!(ended(&mut child), Some(1));
}

/// Verifies: REQ-IDS-18. Technique: fault-injection. Oracle: specification.
/// The connection carries one call: a second message ends the engine with
/// 1, and so do more descriptors than its bound of them lets it take --
/// the kernel cuts them, and the connection fails.
fn a_second_message_or_descriptors_the_engine_cannot_hold_end_it() {
    wired("f0", "f1");
    let second = |descriptors: Vec<OwnedFd>| {
        let (_directory, mut connection, mut child) = engine_started(None);
        connection.send(
            &capture_call(&[network("household")]).json(),
            vec![capture_socket("f1")],
        );
        assert!(connection.flush().expect("sent"));
        let first = reply(&mut connection, &mut child);
        assert_eq!(first.error, None, "{first:?}");
        connection.send(&capture_call(&[]).json(), descriptors);
        assert!(connection.flush().expect("sent"));
        ended(&mut child)
    };
    assert_eq!(second(Vec::new()), Some(1));
    let (kept, _) = UnixStream::pair().expect("a pair");
    let many = (0..200)
        .map(|_| OwnedFd::from(kept.try_clone().expect("a copy")))
        .collect();
    assert_eq!(second(many), Some(1));
}

/// Verifies: REQ-IDS-19. Technique: fault-injection. Oracle: observation.
/// A card brought down while the engine reads it: the kernel answers its
/// socket's next read `ENETDOWN` once, which the engine says, and it reads
/// on -- a client's frames on its other network are counted whole -- and
/// ends with 0 when the reconciler ends the connection. The card stays
/// down: a wire's end brought up again leaves its other end's frames to
/// the link watch's timing.
fn a_card_gone_down_is_said_and_the_other_networks_are_read_on() {
    wired("g0", "g1");
    wired("h0", "h1");
    let (_directory, mut connection, mut child) = engine_with(&[], Stdio::piped());
    connection.send(
        &capture_call(&[network("household"), network("guests")]).json(),
        vec![capture_socket("g1"), capture_socket("h1")],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    down("g1");
    let client = capture_socket("h0");
    for number in 0..BURST {
        let frame = frame(1, number);
        assert_eq!(net::send(&client, &frame), Ok(frame.len()));
    }
    let counted = loop {
        let counted = reply(&mut connection, &mut child);
        if count_of(&counted, 1, "frames") >= BURST && count_of(&counted, 1, "handed") >= BURST {
            break counted;
        }
    };
    assert_eq!(count_of(&counted, 1, "lost"), 0, "{counted:?}");
    drop(connection);
    assert_eq!(ended(&mut child), Some(0));
    let mut said = String::new();
    child
        .stderr
        .take()
        .expect("its standard error")
        .read_to_string(&mut said)
        .expect("read");
    assert!(
        said.lines().any(|line| is_said(
            line,
            &messages::INTRUSION_DETECTION_SOCKET_UNREAD,
            "a capture socket could not be read"
        )),
        "{said}"
    );
}

/// What the engine `child` says on its standard error, line by line, as it
/// says it: read on a thread of the test's to the stream's end.
fn lines_of(child: &mut Child) -> Receiver<String> {
    let said = child.stderr.take().expect("its standard error");
    let (lines, read) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(said).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    read
}

/// Whether `line`, an entry as the engine's stream takes it, is an
/// instance of the catalogue's `message` whose text holds `text`.
fn is_said(line: &str, message: &atomos_journal::message::Message, text: &str) -> bool {
    line.split_once(&format!("[{}] ", message.name))
        .is_some_and(|(_, said)| said.contains(text))
}

/// Waits, within the bound of an answer, until `lines` has said `message`
/// with a text holding `text` `times` times.
fn said_times(
    lines: &Receiver<String>,
    (message, text): (&atomos_journal::message::Message, &str),
    times: usize,
) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut seen = 0;
    while seen < times {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = lines
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("{} {text:?} said {seen} times of {times}", message.name));
        seen += usize::from(is_said(&line, message, text));
    }
}

/// How the engine goes on once the call fails.
#[derive(Debug, Clone, Copy)]
enum Next {
    /// It ends at once, with this code.
    Ends(u8),
    /// It serves on, saying the failure at each turn that meets it, until
    /// the reconciler ends the connection: then 0.
    ServesOn,
}

/// The calls of the kernel's the engine makes while it serves, each
/// answered `ENOSYS`: what it says, and what it does next.
const FAULTS: [(&str, &atomos_journal::message::Message, &str, Next); 5] = [
    // The connection read before the call: no call to serve.
    (
        "recvmsg",
        &messages::INTRUSION_DETECTION_UNSERVED,
        "the connection failed",
        Next::Ends(1),
    ),
    // The connection and the sockets waited on together.
    (
        "ppoll",
        &messages::INTRUSION_DETECTION_CONNECTION_FAILED,
        "waiting failed",
        Next::Ends(1),
    ),
    // The counts sent on the connection.
    (
        "sendmsg",
        &messages::INTRUSION_DETECTION_CONNECTION_FAILED,
        "the connection's socket failed",
        Next::Ends(1),
    ),
    // The kernel's counts of a socket, each second.
    (
        "getsockopt",
        &messages::INTRUSION_DETECTION_COUNTS_UNTAKEN,
        "the kernel's counts",
        Next::ServesOn,
    ),
    // A capture socket's frames.
    (
        "recvmmsg",
        &messages::INTRUSION_DETECTION_SOCKET_UNREAD,
        "a capture socket could not be read",
        Next::ServesOn,
    ),
];

/// Verifies: REQ-IDS-18, REQ-IDS-19. Technique: fault-injection. Oracle:
/// specification.
/// Each row of [`FAULTS`]: the engine, its call answered by the test's
/// filter, says the line of the row and ends with its code, or serves on
/// -- a second's turn after another, its counts unchanged -- and ends
/// with 0 when the reconciler ends the connection.
fn each_call_of_the_kernel_s_that_fails_is_said_and_ends_the_engine_or_not_as_it_must() {
    wired("m0", "m1");
    for (call, message, line, next) in FAULTS {
        let (_directory, mut connection, mut child) =
            engine_with(&[(UNSUPPORTED, call)], Stdio::piped());
        let lines = lines_of(&mut child);
        connection.send(
            &capture_call(&[network("household")]).json(),
            vec![capture_socket("m1")],
        );
        assert!(connection.flush().expect("sent"), "{call}");
        match next {
            Next::Ends(code) => {
                said_times(&lines, (message, line), 1);
                assert_eq!(ended(&mut child), Some(i32::from(code)), "{call}");
            }
            Next::ServesOn => {
                said_times(&lines, (message, line), 2);
                drop(connection);
                assert_eq!(ended(&mut child), Some(0), "{call}");
            }
        }
    }
}

/// Verifies: REQ-IDS-19. Technique: boundary. Oracle: specification.
/// The engine holds at most 256 KiB unsent: a reconciler that reads none
/// of its answers -- the counts of 64 networks of long names, a frame on
/// their card each turn, so that each second's answer is new -- past what
/// the kernel holds of them ends it with 1, saying why.
fn a_reconciler_that_reads_no_more_ends_the_engine() {
    wired("n0", "n1");
    let (_directory, mut connection, mut child) =
        engine_with(&[(SMALL_SEND, "yes")], Stdio::piped());
    let lines = lines_of(&mut child);
    let networks: Vec<Network> = (0..64)
        .map(|number| network(&format!("{number:02}{}", "n".repeat(800))))
        .collect();
    let sockets = (0..64).map(|_| capture_socket("n1")).collect();
    connection.send(&capture_call(&networks).json(), sockets);
    assert!(connection.flush().expect("sent"));
    let client = capture_socket("n0");
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut number = 0;
    // A frame on the card, then its end waited for -- the engine's turn
    // counts it within the wait --, until it ends.
    loop {
        assert!(Instant::now() < deadline, "the engine served on");
        let frame = frame(1, number);
        number += 1;
        assert_eq!(net::send(&client, &frame), Ok(frame.len()));
        if ended_within(child.id(), TURN).expect("its end waited on") {
            break;
        }
    }
    let status = child.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(1), "{status:?}");
    said_times(
        &lines,
        (
            &messages::INTRUSION_DETECTION_UNREAD,
            "the reconciler reads no more",
        ),
        1,
    );
}

/// Verifies: REQ-IDS-19. Technique: boundary. Oracle: specification.
/// A reconciler that shuts its connection for reading, not for writing:
/// the engine's next answer is refused (`EPIPE`), and it ends with 0 as at
/// the connection's end, saying nothing of it.
fn a_reconciler_that_ends_its_reading_ends_the_engine_as_an_end_of_the_connection() {
    wired("o0", "o1");
    let (_directory, mut connection, mut child) = engine_with(&[], Stdio::piped());
    let lines = lines_of(&mut child);
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![capture_socket("o1")],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    net::shutdown_reading(connection.as_fd()).expect("reading ended");
    let client = capture_socket("o0");
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut number = 0;
    // A frame on the card, then its end waited for -- the engine's turn
    // counts it within the wait --, until it ends.
    loop {
        assert!(Instant::now() < deadline, "the engine served on");
        let frame = frame(1, number);
        number += 1;
        assert_eq!(net::send(&client, &frame), Ok(frame.len()));
        if ended_within(child.id(), TURN).expect("its end waited on") {
            break;
        }
    }
    let status = child.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(0), "{status:?}");
    drop(connection);
    let said: Vec<String> = lines.iter().collect();
    assert!(said.iter().all(|line| !line.contains("failed")), "{said:?}");
}
