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
//! What the engine says it says on its journal, a datagram socket of the
//! test's own handed to it as its unit hands journald's -- connected before
//! it runs, placed at its slot --, which the test reads back field by field
//! by the one reader of journald's native framing; beside it, a journal
//! socket full that never holds up the capture, one gone that ends the
//! engine, and one handed that is none.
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

use std::io::Read as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, ExitCode, Stdio};
use std::time::Instant;

use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::runnable::Asked;
use atomos_dhcp::message::{HardwareAddress, Kind, Message as Message4};
use atomos_dhcp::option as dhcp_option;
use atomos_interface_name::InterfaceName;
use atomos_intrusion_detection::capture::confinement::{allow_list, limits};
use atomos_intrusion_detection::capture::interface::{REFUSED, capture_call};
use atomos_intrusion_detection::capture::serve::{self, CALL_WAITED, CLIENT_HARDWARE_ADDRESS};
use atomos_intrusion_detection::capture::slot::{
    CONNECTION, FIRST, JOURNAL as JOURNAL_SLOT, place,
};
use atomos_intrusion_detection::network::Network;
use atomos_journal::entry::FieldName;
use atomos_journal::message::intrusion_detection as messages;
use atomos_journal::message::journal::ENTRIES_DROPPED;
use atomos_journal::message::{NETWORK, PEER_ADDRESS, PEER_HARDWARE_ADDRESS};
use atomos_journal_export::Exported;
use atomos_json::Value;
use atomos_packet::checksum::{ipv4_pseudo_header, ipv6_pseudo_header};
use atomos_packet::discovery::{Discovered, RouterAdvertisement};
use atomos_packet::{ethernet, ipv4, ipv6, protocol, udp};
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

/// The path of the datagram socket of the test's own that stands in for
/// journald's: the engine is handed a socket connected to it, as its
/// unit's `OpenFile=` connects one to journald's before it runs, and says
/// its entries there by journald's native protocol, which the test reads
/// back field by field -- a finding's sender is in its fields alone, never
/// in its text (decision E-3 of coretech-r107).
const JOURNAL: &str = "ATOMOS_INTRUSION_DETECTION_JOURNAL";

/// Set where the engine is handed, in its journal's place, the end of a
/// stream: no datagram socket, which it refuses.
const UNJOURNALED: &str = "ATOMOS_INTRUSION_DETECTION_UNJOURNALED";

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
            name: "a_neighbour_s_router_and_dhcp_server_are_said_and_held_and_this_machine_s_own_frames_never",
            body: a_neighbour_s_router_and_dhcp_server_are_said_and_held_and_this_machine_s_own_frames_never,
        },
        Test {
            name: "a_router_advertisement_the_engine_says_is_one_the_kernel_as_a_host_takes",
            body: a_router_advertisement_the_engine_says_is_one_the_kernel_as_a_host_takes,
        },
        Test {
            name: "a_full_journal_never_holds_up_the_capture_and_what_it_dropped_is_counted_once",
            body: a_full_journal_never_holds_up_the_capture_and_what_it_dropped_is_counted_once,
        },
        Test {
            name: "a_journal_whose_socket_is_gone_ends_the_engine_said_on_its_stream",
            body: a_journal_whose_socket_is_gone_ends_the_engine_said_on_its_stream,
        },
        Test {
            name: "a_journal_that_is_no_datagram_socket_ends_the_engine_before_its_call",
            body: a_journal_that_is_no_datagram_socket_ends_the_engine_before_its_call,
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
/// systemd hands a connection at, handed its journal's socket connected to
/// the test's [`JOURNAL`], then served -- or, with [`ATTEMPT`], its one
/// socket placed and a frame sent on it.
#[expect(
    clippy::disallowed_methods,
    reason = "the engine's journal socket is connected to the test's journald stand-in, as the unit's OpenFile= connects journald's (ci/datagram-senders.tsv)"
)]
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
    // Connected as the unit's `OpenFile=` connects journald's socket before
    // the engine runs; the engine places it at its slot.
    let journal = if std::env::var_os(UNJOURNALED).is_some() {
        OwnedFd::from(UnixStream::pair().expect("a pair").0)
    } else {
        let journal = UnixDatagram::unbound().expect("a socket");
        journal
            .connect(std::env::var_os(JOURNAL).expect("the test's journal"))
            .expect("connected to the test's journal");
        OwnedFd::from(journal)
    };
    ExitCode::from(serve::serve(connection, memory, journal))
}

/// The calling thread -- the engine's one -- given a seccomp filter that
/// answers `call` `ENOSYS` and lets every other call through: the engine's
/// own filter, laid over it, lets the call through to this one. A call on
/// a descriptor that the engine makes on its capture sockets and on its
/// journal's socket as it takes it -- `getsockopt` -- is answered so on
/// the capture sockets' slots alone, from [`FIRST`] to the journal's.
fn unsupported(name: &str) {
    let call: SystemCall = name.parse().expect("a call Linux knows");
    let (from, until) = if name == "getsockopt" {
        (FIRST.unsigned_abs(), JOURNAL_SLOT.unsigned_abs())
    } else {
        (0, u32::MAX)
    };
    set_no_new_privs(true).expect("no new privileges");
    seccomp_set_mode_filter(&[
        seccomp::Instruction::load_system_call(),
        seccomp::Instruction::jump_if_equal(call.number(), 0, 4),
        seccomp::Instruction::load_argument(seccomp::Argument::First, seccomp::Half::Low),
        seccomp::Instruction::jump_if_at_least(from, 0, 2),
        seccomp::Instruction::jump_if_at_least(until, 1, 0),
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's frame on a packet socket, sent with no descriptors by the system call itself (ci/raw-datagram-senders.tsv)"
)]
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
    let card = InterfaceName::read(b"b0").expect("a card's name");
    let index = name_to_index(&socket, &card).expect("a card");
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

/// What a test keeps of an engine beside its connection and its process:
/// the directory of their sockets, and the socket that stands in for
/// journald's, where the engine says its entries.
struct Kept {
    _directory: atomos_testkit::shallow::Directory,
    journal: UnixDatagram,
}

/// The test's listening socket and its journal's in a directory of its
/// own, and the engine started and connected to them, with [`ATTEMPT`] set
/// to `attempt` where there is one.
fn engine_started(attempt: Option<&str>) -> (Kept, Connection, Child) {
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
fn engine_with(environment: &[(&str, &str)], said: Stdio) -> (Kept, Connection, Child) {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies.
    let directory =
        atomos_testkit::shallow::directory("capture").expect("a directory of the test's own");
    let path = directory.path().join("engine");
    let listener = UnixListener::bind(&path).expect("listening");
    let at = directory.path().join("journal");
    let journal = UnixDatagram::bind(&at).expect("the engine's journal");
    let mut command = atomos_testkit::run::command(std::env::current_exe().expect("the program"));
    command
        .env(ENGINE, &path)
        .env(JOURNAL, &at)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(said);
    for (name, value) in environment {
        command.env(name, value);
    }
    let child = command.spawn().expect("the engine started");
    let (stream, _) = listener.accept().expect("its connection");
    let connection = Connection::new(stream, 1 << 20, Descriptors::Taken);
    let kept = Kept {
        _directory: directory,
        journal,
    };
    (kept, connection, child)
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
    let name = InterfaceName::read(name.as_bytes()).expect("a card's name");
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let flags = interface_flags(&probe, &name).expect("its flags");
    set_interface_flags(&probe, &name, flags - InterfaceFlags::UP).expect("down");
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
    let card = InterfaceName::read(card.as_bytes()).expect("a card's name");
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let index = name_to_index(&probe, &card).expect("a card");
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
        .on("pci-0000:03:00.0", vec![OWN])
        .serving(Vec::new())
}

/// The router's own address on the test's network.
const OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

/// A frame from the card `card` of a router advertisement of `source`,
/// sent to all nodes with the hop limit `hop_limit` -- 255 where sent on
/// the link --, whose router lifetime is `lifetime` seconds.
fn advertisement(card: [u8; 6], source: Ipv6Addr, hop_limit: u8, lifetime: u16) -> Vec<u8> {
    advertisement_of(card, source, hop_limit, (64, 0, lifetime), &[])
}

/// A frame from the card `card` of a router advertisement of `source`,
/// sent to all nodes with the hop limit `hop_limit`, telling its hosts the
/// hop limit, the flags and the router lifetime `told`, with `options`.
fn advertisement_of(
    card: [u8; 6],
    source: Ipv6Addr,
    hop_limit: u8,
    (told_hop_limit, flags, lifetime): (u8, u8, u16),
    options: &[u8],
) -> Vec<u8> {
    let to = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let (header, body) = RouterAdvertisement {
        hop_limit: told_hop_limit,
        flags,
        router_lifetime: lifetime,
        reachable_time: 0,
        retransmission_timer: 0,
        options,
    }
    .write();
    let length = u32::try_from(8 + body.len()).expect("short");
    let message = header
        .sealed_over(
            ipv6_pseudo_header(source, to, protocol::ICMPV6, length),
            &body,
        )
        .write(&body);
    let packet = ipv6::Header {
        version: ipv6::VERSION,
        traffic_class: 0,
        flow_label: 0,
        payload_length: u16::try_from(message.len()).expect("short"),
        next_header: protocol::ICMPV6,
        hop_limit,
        source,
        destination: to,
    }
    .write(&message);
    ethernet::write([0x33, 0x33, 0, 0, 0, 1], card, ethernet::IPV6, &packet)
}

/// A broadcast frame from the card `card` at `source`, from port `from`
/// to `to`, carrying `message`.
fn dhcp_frame(
    card: [u8; 6],
    source: Ipv4Addr,
    (from, to): (u16, u16),
    message: &Message4,
) -> Vec<u8> {
    let data = message.bytes();
    let length = u16::try_from(8 + data.len()).expect("short");
    let datagram = udp::Header {
        source_port: from,
        destination_port: to,
        length,
        checksum: 0,
    }
    .sealed(
        ipv4_pseudo_header(source, Ipv4Addr::BROADCAST, protocol::UDP, length),
        &data,
    )
    .write(&data);
    let packet = ipv4::Header {
        version: ipv4::VERSION,
        header_words: 5,
        type_of_service: 0,
        total_length: u16::try_from(20 + datagram.len()).expect("short"),
        identification: 1,
        fragment: 0,
        time_to_live: 64,
        protocol: protocol::UDP,
        checksum: 0,
        source,
        destination: Ipv4Addr::BROADCAST,
    }
    .sealed(&[])
    .write(&[], &datagram);
    ethernet::write(ethernet::BROADCAST, card, ethernet::IPV4, &packet)
}

/// A DHCP message of `kind` of the client `client`, naming `server` as
/// its server and a lease of `lease` seconds.
fn dhcp_message(kind: Kind, client: [u8; 6], server: Ipv4Addr, lease: u32) -> Message4 {
    let mut message = Message4::new(kind, 7, HardwareAddress(client));
    message
        .options
        .insert(dhcp_option::SERVER_IDENTIFIER, server.octets().to_vec());
    message
        .options
        .insert(dhcp_option::LEASE_TIME, lease.to_be_bytes().to_vec());
    message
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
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
    wired("s0", "s1");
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
        connection.send(&call.json(), vec![capture_socket("s1")]);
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
    let (kept, mut connection, mut child) = engine_started(None);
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
    said_times(
        &kept.journal,
        (
            &messages::INTRUSION_DETECTION_SOCKET_UNREAD,
            "a capture socket could not be read",
        ),
        1,
    );
}

/// Verifies: REQ-IDS-39, REQ-IDS-40, REQ-IDS-41. Technique: scenario,
/// state transition. Oracle: RFC 4861 section 4.2 and RFC 2131 sections
/// 3.1 and 4.3.2, with packet(7) as the oracle of the way a frame came: a
/// neighbour on the router's wire sends a router advertisement and a
/// broadcast offer, each of lifetimes of nought, and a client's request
/// names a third server, whose broadcast acknowledgement of nought
/// follows -- each finding is raised naming its sender, the third server
/// said by the client's choice and again by its own card; and neither
/// finding cleared though every lifetime the servers gave has run out, as
/// a router said after them shows, each holding its least time (the clear
/// itself is the in-process tests'). The breaker: frames of the same
/// kinds sent out of the router's own card, as its own servers would send
/// them, and a client's request naming the router's own address for the
/// offer it sent -- the same transaction, client and address --, raise
/// nothing: a reader that judged by addresses, not by the way a frame
/// came, says them.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: the frames sent, every line expected in its order, and the breaker's"
)]
fn a_neighbour_s_router_and_dhcp_server_are_said_and_held_and_this_machine_s_own_frames_never() {
    wired("r0", "r1");
    let (kept, mut connection, mut child) = engine_started(None);
    let journal = &kept.journal;
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![capture_socket("r1")],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    let own_card = [2, 0, 0, 0, 0, 0x99];
    let rogue = [2, 0, 0, 0, 0x66, 1];
    let client = [2, 0, 0, 0, 0x10, 1];
    let third = [2, 0, 0, 0, 0x77, 1];
    let router = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x66);
    let at = |host| Ipv4Addr::new(192, 168, 1, host);
    // The router's own: sent out of its card, its offer of .50 among them.
    let ours = capture_socket("r1");
    let mut offered = dhcp_message(Kind::Offer, client, OWN, 2);
    offered.your_address = at(50);
    let mut chose_own = dhcp_message(Kind::Request, client, OWN, 2);
    chose_own
        .options
        .insert(dhcp_option::REQUESTED_ADDRESS, at(50).octets().to_vec());
    for frame in [
        advertisement(
            own_card,
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x99),
            255,
            2,
        ),
        dhcp_frame(own_card, at(99), (67, 68), &offered),
    ] {
        assert_eq!(net::send(&ours, &frame), Ok(frame.len()));
    }
    // The neighbour's, and a client of it.
    let neighbour = capture_socket("r0");
    for frame in [
        advertisement(rogue, router, 255, 0),
        dhcp_frame(
            rogue,
            at(66),
            (67, 68),
            &dhcp_message(Kind::Offer, client, at(66), 0),
        ),
        dhcp_frame(
            client,
            Ipv4Addr::UNSPECIFIED,
            (68, 67),
            &dhcp_message(Kind::Request, client, at(77), 3_600),
        ),
        dhcp_frame(
            third,
            at(77),
            (67, 68),
            &dhcp_message(Kind::Ack, client, at(77), 0),
        ),
        dhcp_frame(client, Ipv4Addr::UNSPECIFIED, (68, 67), &chose_own),
    ] {
        assert_eq!(net::send(&neighbour, &frame), Ok(frame.len()));
    }
    let neighbour_s = "02:00:00:00:66:01";
    let (network, peer, hardware, client) = (
        NETWORK,
        PEER_ADDRESS,
        PEER_HARDWARE_ADDRESS,
        CLIENT_HARDWARE_ADDRESS,
    );
    let household = (&network, "household");
    let expected: [Expected<'_>; 4] = [
        (
            &messages::ROGUE_IPV6_ROUTER,
            "rogue-ipv6-router: a device (heard from its own card)",
            vec![household, (&peer, "fe80::66"), (&hardware, neighbour_s)],
        ),
        (
            &messages::ROGUE_DHCP_SERVER,
            "rogue-dhcp-server: a device (heard from its own card)",
            vec![household, (&peer, "192.168.1.66"), (&hardware, neighbour_s)],
        ),
        (
            &messages::ROGUE_DHCP_SERVER,
            "rogue-dhcp-server (one more): a device (chosen by a client's broadcast request)",
            vec![
                household,
                (&peer, "192.168.1.77"),
                (&client, "02:00:00:00:10:01"),
            ],
        ),
        (
            &messages::ROGUE_DHCP_SERVER,
            "rogue-dhcp-server (one more): a device (heard from its own card)",
            vec![
                household,
                (&peer, "192.168.1.77"),
                (&hardware, "02:00:00:00:77:01"),
            ],
        ),
    ];
    let mut heard = Vec::new();
    for (message, text, fields) in &expected {
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            let entry = heard_by(journal, deadline).unwrap_or_else(|| {
                panic!("{} {text:?} {fields:?} not said: {heard:#?}", message.id)
            });
            let found = is_entry(&entry, message, text, fields);
            heard.push(entry);
            if found {
                break;
            }
        }
    }
    // Their lifetimes nought, each ran out as it came. A router after them,
    // said once the engine turned past them, shows that none was cleared
    // before the least time: a turn says its clears after its frames.
    let later = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x65);
    let marker = advertisement(rogue, later, 255, 0);
    assert_eq!(net::send(&neighbour, &marker), Ok(marker.len()));
    let deadline = Instant::now() + Timeout::Answer.duration();
    let one_more = "rogue-ipv6-router (one more): a device (heard from its own card)";
    loop {
        let entry =
            heard_by(journal, deadline).unwrap_or_else(|| panic!("fe80::65 not said: {heard:#?}"));
        let found = is_entry(
            &entry,
            &messages::ROGUE_IPV6_ROUTER,
            one_more,
            &[(&NETWORK, "household"), (&PEER_ADDRESS, "fe80::65")],
        );
        heard.push(entry);
        if found {
            break;
        }
    }
    heard.extend(std::iter::from_fn(|| heard_by(journal, Instant::now())));
    drop(connection);
    assert_eq!(ended(&mut child), Some(0));
    heard.extend(std::iter::from_fn(|| heard_by(journal, Instant::now())));
    for cleared in [
        &messages::ROGUE_IPV6_ROUTER_CLEARED,
        &messages::ROGUE_DHCP_SERVER_CLEARED,
    ] {
        assert!(
            !heard.iter().any(|entry| is_entry(entry, cleared, "", &[])),
            "{heard:#?}"
        );
    }
    // The router's own card and addresses are said in no field and no
    // text, and no text names any address: the fields alone carry them.
    said_nowhere(
        &heard,
        &[
            "fe80::99",
            "192.168.1.99",
            "192.168.1.1",
            "02:00:00:00:00:99",
        ],
    );
    for entry in &heard {
        let text = entry.text("MESSAGE").unwrap_or_default();
        for address in [
            "fe80::66",
            "fe80::65",
            "192.168.1.66",
            "192.168.1.77",
            "02:00:00:00:",
        ] {
            assert!(!text.contains(address), "{address} in the text: {entry:#?}");
        }
    }
    let raised = |message: &atomos_catalogue::Entry| {
        heard
            .iter()
            .filter(|entry| is_entry(entry, message, "", &[]))
            .count()
    };
    // The neighbour's router and the one after it; its three DHCP lines.
    assert_eq!(raised(&messages::ROGUE_IPV6_ROUTER), 2, "{heard:#?}");
    assert_eq!(raised(&messages::ROGUE_DHCP_SERVER), 3, "{heard:#?}");
}

/// `RTF_EXPIRES`: a route of the kernel's that ends when its lifetime
/// does (`include/uapi/linux/ipv6_route.h`).
const EXPIRES: u32 = 0x0040_0000;

/// Whether the kernel holds a default route through `router` on `card`
/// that expires, as `/proc/net/ipv6_route` lists its routes: the
/// destination and its length, the source and its length, the next hop,
/// the metric, two counts, the flags and the card.
fn default_route_through(router: Ipv6Addr, card: &str) -> bool {
    let table = std::fs::read_to_string("/proc/net/ipv6_route").expect("the kernel's routes");
    let hop = format!("{:032x}", u128::from(router));
    table.lines().any(|route| {
        let fields: Vec<&str> = route.split_whitespace().collect();
        let flags = fields
            .get(8)
            .and_then(|flags| u32::from_str_radix(flags, 16).ok())
            .unwrap_or(0);
        fields.first() == Some(&"00000000000000000000000000000000")
            && fields.get(1) == Some(&"00")
            && fields.get(4) == Some(&hop.as_str())
            && fields.get(9) == Some(&card)
            && flags & EXPIRES == EXPIRES
    })
}

/// Verifies: REQ-IDS-39. Technique: differential. Oracle: the Linux
/// kernel as a host that takes router advertisements on its card
/// (`accept_ra` 2; RFC 4861 sections 6.1.2 and 6.3.4): of three
/// advertisements on the router's wire, the one the engine says makes the
/// kernel a default route through its sender that expires, and the two it
/// says nothing of -- one of hop limit 254, sent from beyond the link, and
/// one from a global address -- make it none. And an advertisement whose
/// every lifetime is nought (attack-r68-1), telling its hosts a hop limit
/// of 1, the managed and other flags, a link MTU of 1,280 and a captive
/// portal: sent from beyond the link, the kernel keeps its card's hop
/// limit and MTU and the engine says nothing; sent on the link, the kernel
/// takes both and the engine says its router. The breaker: on a tree
/// that says an advertisement only where something in it is kept for a
/// time (695cd572984), the last is never said.
#[expect(
    clippy::too_many_lines,
    reason = "one differential scenario: each advertisement, what the kernel took of it and what the engine said"
)]
fn a_router_advertisement_the_engine_says_is_one_the_kernel_as_a_host_takes() {
    wired("k0", "k1");
    std::fs::write("/proc/sys/net/ipv6/conf/k1/accept_ra", "2").expect("the card takes them");
    let (kept, mut connection, mut child) = engine_started(None);
    let journal = &kept.journal;
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![capture_socket("k1")],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    let rogue = [2, 0, 0, 0, 0x66, 1];
    let taken = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x66);
    let beyond = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x67);
    let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x68);
    let neighbour = capture_socket("k0");
    for frame in [
        advertisement(rogue, beyond, 254, 600),
        advertisement(rogue, global, 255, 600),
        advertisement(rogue, taken, 255, 600),
    ] {
        assert_eq!(net::send(&neighbour, &frame), Ok(frame.len()));
    }
    let text = "rogue-ipv6-router: a device (heard from its own card)";
    let fields = [
        (&NETWORK, "household"),
        (&PEER_ADDRESS, "fe80::66"),
        (&PEER_HARDWARE_ADDRESS, "02:00:00:00:66:01"),
    ];
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut heard = Vec::new();
    loop {
        let entry = heard_by(journal, deadline)
            .unwrap_or_else(|| panic!("{text:?} {fields:?} not said: {heard:#?}"));
        let found = is_entry(&entry, &messages::ROGUE_IPV6_ROUTER, text, &fields);
        heard.push(entry);
        if found {
            break;
        }
    }
    while !default_route_through(taken, "k1") {
        assert!(
            Instant::now() < deadline,
            "the kernel took no route through fe80::66"
        );
        std::thread::yield_now();
    }
    assert!(!default_route_through(beyond, "k1"));
    assert!(!default_route_through(global, "k1"));
    // Of no lifetime: first from beyond the link, then a marker the
    // kernel takes after it, in order, so that it has read the first.
    let card = |setting: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/k1/{setting}"))
            .expect("the card's setting")
            .trim()
            .to_owned()
    };
    let (hop_limit, mtu) = (card("hop_limit"), card("mtu"));
    assert_eq!((hop_limit.as_str(), mtu.as_str()), ("64", "1500"));
    let nought = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x69);
    let marker = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x6a);
    let mut options = Discovered {
        kind: 5,
        body: &[0, 0, 0, 0, 0x05, 0x00],
    }
    .write();
    options.extend(
        Discovered {
            kind: 37,
            body: b"https://portal.example/capport",
        }
        .write(),
    );
    let told = (1, 0xc0, 0);
    for frame in [
        advertisement_of(rogue, nought, 254, told, &options),
        advertisement(rogue, marker, 255, 600),
    ] {
        assert_eq!(net::send(&neighbour, &frame), Ok(frame.len()));
    }
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !default_route_through(marker, "k1") {
        assert!(
            Instant::now() < deadline,
            "the kernel took no route through fe80::6a"
        );
        std::thread::yield_now();
    }
    assert_eq!((card("hop_limit"), card("mtu")), (hop_limit, mtu));
    // The finding fe80::66 raised holds: each router after it is one more.
    let one_more = "rogue-ipv6-router (one more): a device (heard from its own card)";
    let said_of = |entry: &Exported, address: &str| {
        let fields = [
            (&NETWORK, "household"),
            (&PEER_ADDRESS, address),
            (&PEER_HARDWARE_ADDRESS, "02:00:00:00:66:01"),
        ];
        is_entry(entry, &messages::ROGUE_IPV6_ROUTER, one_more, &fields)
    };
    loop {
        let entry =
            heard_by(journal, deadline).unwrap_or_else(|| panic!("fe80::6a not said: {heard:#?}"));
        let found = said_of(&entry, "fe80::6a");
        heard.push(entry);
        if found {
            break;
        }
    }
    said_nowhere(&heard, &["fe80::69"]);
    // On the link: taken, and said.
    let deadline = Instant::now() + Timeout::Answer.duration();
    let taken_nought = advertisement_of(rogue, nought, 255, told, &options);
    assert_eq!(net::send(&neighbour, &taken_nought), Ok(taken_nought.len()));
    while card("hop_limit") != "1" {
        assert!(Instant::now() < deadline, "the kernel took no hop limit");
        std::thread::yield_now();
    }
    assert_eq!(card("mtu"), "1280");
    loop {
        let entry =
            heard_by(journal, deadline).unwrap_or_else(|| panic!("fe80::69 not said: {heard:#?}"));
        let found = said_of(&entry, "fe80::69");
        heard.push(entry);
        if found {
            break;
        }
    }
    drop(connection);
    assert_eq!(ended(&mut child), Some(0));
    heard.extend(std::iter::from_fn(|| heard_by(journal, Instant::now())));
    said_nowhere(&heard, &["fe80::67", "2001:db8::68"]);
}

/// An entry a test expects the engine to say: the catalogue's message,
/// a text its own holds, and the fields it holds, each a name and its
/// value.
type Expected<'a> = (
    &'a atomos_catalogue::Entry,
    &'a str,
    Vec<(&'a FieldName, &'a str)>,
);

/// The next entry the engine said to `journal` before `deadline`, read
/// back from its datagram by the one reader of journald's native framing;
/// none where nothing more came by then.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn heard_by(journal: &UnixDatagram, deadline: Instant) -> Option<Exported> {
    let left = deadline.saturating_duration_since(Instant::now());
    let file = journal.as_fd();
    let mut ready = [PollFd::new(&file, PollFlags::IN)];
    poll(&mut ready, Some(&Timespec::from(left))).expect("waited");
    let mut datagram = vec![0; 1 << 17];
    journal
        .set_nonblocking(true)
        .expect("a socket read as it is");
    let length = journal.recv(&mut datagram).ok()?;
    Some(atomos_journal_export::native::read(&datagram[..length]).expect("one whole entry"))
}

/// Whether `entry` is an instance of the catalogue's `message` whose text
/// holds `text` and whose fields hold each of `fields`, a name and its
/// value.
fn is_entry(
    entry: &Exported,
    message: &atomos_catalogue::Entry,
    text: &str,
    fields: &[(&FieldName, &str)],
) -> bool {
    entry.text("MESSAGE_ID") == Some(atomos_journal::message::id(message).as_str())
        && entry
            .text("MESSAGE")
            .is_some_and(|said| said.contains(text))
        && fields
            .iter()
            .all(|(name, value)| entry.text(name.word()) == Some(*value))
}

/// That none of `never` is the value of a field of `heard`, nor stands in
/// a text of it.
fn said_nowhere(heard: &[Exported], never: &[&str]) {
    for entry in heard {
        for field in &entry.fields {
            for never in never {
                assert_ne!(field.value, never.as_bytes(), "{never}: {entry:#?}");
            }
        }
        let text = entry.text("MESSAGE").unwrap_or_default();
        for never in never {
            assert!(!text.contains(never), "{never} in the text: {entry:#?}");
        }
    }
}

/// Waits, within the bound of an answer, until the engine has said
/// `message` with a text holding `text` `times` times on `journal`.
fn said_times(
    journal: &UnixDatagram,
    (message, text): (&atomos_catalogue::Entry, &str),
    times: usize,
) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut heard = Vec::new();
    let mut seen = 0;
    while seen < times {
        let entry = heard_by(journal, deadline).unwrap_or_else(|| {
            panic!(
                "{} {text:?} said {seen} times of {times}: {heard:#?}",
                message.id
            )
        });
        seen += usize::from(is_entry(&entry, message, text, &[]));
        heard.push(entry);
    }
}

/// What the engine `child` said on its standard error, journald's stream,
/// to its end: each line as `atomos_journal`'s stream writes an entry.
fn stream_of(child: &mut Child) -> String {
    let mut said = String::new();
    child
        .stderr
        .take()
        .expect("its standard error")
        .read_to_string(&mut said)
        .expect("read");
    said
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
const FAULTS: [(&str, &atomos_catalogue::Entry, &str, Next); 5] = [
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
    // The kernel's counts of a capture socket, each second.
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
        let (kept, mut connection, mut child) =
            engine_with(&[(UNSUPPORTED, call)], Stdio::inherit());
        connection.send(
            &capture_call(&[network("household")]).json(),
            vec![capture_socket("m1")],
        );
        assert!(connection.flush().expect("sent"), "{call}");
        match next {
            Next::Ends(code) => {
                said_times(&kept.journal, (message, line), 1);
                assert_eq!(ended(&mut child), Some(i32::from(code)), "{call}");
            }
            Next::ServesOn => {
                said_times(&kept.journal, (message, line), 2);
                drop(connection);
                assert_eq!(ended(&mut child), Some(0), "{call}");
            }
        }
    }
}

/// Verifies: REQ-IDS-42. Technique: boundary, scenario. Oracle: the
/// engine's counts, and its journal read back.
/// A journal nobody reads -- journald busy, or restarting while its socket
/// unit holds its socket -- never holds up the capture: seventeen routers'
/// advertisements said while the journal's socket is full -- past the
/// queue a socket of the test's network namespace holds --, the engine
/// still reads and counts a client's frames whole; once the socket is read
/// again, what it dropped is said once, as a count, which with the entries
/// it took is every entry the engine said: its start, sixteen routers and
/// their finding crowded.
fn a_full_journal_never_holds_up_the_capture_and_what_it_dropped_is_counted_once() {
    // A socket of the network namespace holds this many datagrams and one
    // more unread (`net.unix.max_dgram_qlen`, the kernel's 10 in a new
    // one): fewer than the eighteen entries the engine says here.
    let queue: usize = std::fs::read_to_string("/proc/sys/net/unix/max_dgram_qlen")
        .expect("the queue's length")
        .trim()
        .parse()
        .expect("a number");
    assert!(queue + 1 < 18, "a queue of {queue}");
    wired("p0", "p1");
    let (kept, mut connection, mut child) = engine_started(None);
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![capture_socket("p1")],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    let neighbour = capture_socket("p0");
    for router in 0..=16_u8 {
        let source = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x66, u16::from(router));
        let frame = advertisement([2, 0, 0, 0, 0x66, router], source, 255, 600);
        assert_eq!(net::send(&neighbour, &frame), Ok(frame.len()));
    }
    for number in 0..BURST {
        let frame = frame(1, number);
        assert_eq!(net::send(&neighbour, &frame), Ok(frame.len()));
    }
    let counted = reply_after(&mut connection, &mut child, BURST + 17);
    assert_eq!(count(&counted, "lost"), 0, "{counted:?}");
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut heard = Vec::new();
    let dropped = loop {
        let entry = heard_by(&kept.journal, deadline)
            .unwrap_or_else(|| panic!("no count of what was dropped: {heard:#?}"));
        if is_entry(&entry, &ENTRIES_DROPPED, "entries were dropped", &[]) {
            break entry;
        }
        heard.push(entry);
    };
    let dropped: usize = dropped
        .text("ATOMOS_DROPPED")
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("a count: {dropped:#?}"));
    assert!(dropped > 0);
    assert_eq!(
        heard.len() + dropped,
        18,
        "{dropped} dropped beside {heard:#?}"
    );
    drop(connection);
    assert_eq!(ended(&mut child), Some(0));
    let rest: Vec<Exported> =
        std::iter::from_fn(|| heard_by(&kept.journal, Instant::now())).collect();
    assert!(
        rest.iter()
            .all(|entry| !is_entry(entry, &ENTRIES_DROPPED, "", &[])),
        "{rest:#?}"
    );
}

/// Verifies: REQ-IDS-42. Technique: fault-injection. Oracle: the engine's
/// end and its standard error.
/// journald's socket gone and a new one at its path -- journald's socket
/// unit stopped and started anew --: the engine's next finding is refused
/// on its journal for good and said on its standard error, journald's
/// stream, without the fields that name its sender -- the breaker of the
/// journal's socket: the stream alone says no sender --; the engine says
/// why and ends with 1, to be started anew, and the new socket at the path
/// hears nothing of the connected one.
fn a_journal_whose_socket_is_gone_ends_the_engine_said_on_its_stream() {
    wired("q0", "q1");
    let (kept, mut connection, mut child) = engine_with(&[], Stdio::piped());
    connection.send(
        &capture_call(&[network("household")]).json(),
        vec![capture_socket("q1")],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection, &mut child);
    assert_eq!(first.error, None, "{first:?}");
    let Kept {
        _directory: directory,
        journal,
    } = kept;
    let at = directory.path().join("journal");
    drop(journal);
    std::fs::remove_file(&at).expect("the socket's path removed");
    let anew = UnixDatagram::bind(&at).expect("a new socket at its path");
    let neighbour = capture_socket("q0");
    // A router a turn, each new, until the engine ends: a program another
    // test starts meanwhile holds every descriptor of the test's between
    // its fork and its exec, the gone socket too, for that moment.
    let ended_now = (0..16_u8).any(|router| {
        let source = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x66, u16::from(router));
        let frame = advertisement([2, 0, 0, 0, 0x66, router], source, 255, 600);
        assert_eq!(net::send(&neighbour, &frame), Ok(frame.len()));
        ended_within(child.id(), TURN).expect("its end waited on")
    });
    if !ended_now {
        child.kill().expect("the engine stopped");
        panic!("the engine served on: {}", stream_of(&mut child));
    }
    let said = stream_of(&mut child);
    assert_eq!(ended(&mut child), Some(1));
    // The first router said, or -- where a turn's router was heard before
    // the gone socket refused -- one more of them.
    assert!(
        [
            "rogue-ipv6-router: a device",
            "rogue-ipv6-router (one more): a device"
        ]
        .iter()
        .any(|said_so| said.contains(&format!(
            "<4>[rogue-ipv6-router] atomos-intrusion-detection: {said_so} (heard from its own \
                 card)"
        ))),
        "{said}"
    );
    for sender in ["fe80::66:", "02:00:00:00:66:"] {
        assert!(!said.contains(sender), "{sender}: {said}");
    }
    assert!(
        said.contains(
            "<3>[intrusion-detection-unheard] journald's socket refused the engine's entries \
             for good"
        ),
        "{said}"
    );
    assert!(heard_by(&anew, Instant::now()).is_none());
}

/// Verifies: REQ-IDS-42. Technique: fault-injection. Oracle: specification.
/// A journal handed that is no datagram socket -- a unit set up otherwise
/// -- ends the engine with 1 before it reads its call, said on its
/// standard error.
fn a_journal_that_is_no_datagram_socket_ends_the_engine_before_its_call() {
    let (_kept, _connection, mut child) = engine_with(&[(UNJOURNALED, "yes")], Stdio::piped());
    assert!(
        ended_within(child.id(), Timeout::Answer.duration()).expect("its end waited on"),
        "the engine served on"
    );
    let said = stream_of(&mut child);
    assert_eq!(ended(&mut child), Some(1));
    assert!(
        said.contains(
            "<3>[intrusion-detection-unheard] the journal's socket it was handed cannot be taken"
        ),
        "{said}"
    );
}

/// Verifies: REQ-IDS-19. Technique: boundary. Oracle: specification.
/// The engine holds at most 256 KiB unsent: a reconciler that reads none
/// of its answers -- the counts of 64 networks of long names, a frame on
/// their card each turn, so that each second's answer is new -- past what
/// the kernel holds of them ends it with 1, saying why.
fn a_reconciler_that_reads_no_more_ends_the_engine() {
    wired("n0", "n1");
    let (kept, mut connection, mut child) = engine_with(&[(SMALL_SEND, "yes")], Stdio::inherit());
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
        &kept.journal,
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
    let (kept, mut connection, mut child) = engine_started(None);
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
    let heard: Vec<Exported> =
        std::iter::from_fn(|| heard_by(&kept.journal, Instant::now())).collect();
    assert!(
        heard
            .iter()
            .all(|entry| !entry.text("MESSAGE").unwrap_or_default().contains("failed")),
        "{heard:#?}"
    );
}
