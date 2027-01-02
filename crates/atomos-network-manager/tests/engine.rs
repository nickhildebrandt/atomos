// SPDX-License-Identifier: Apache-2.0

//! A link's engine measured against the kernel (roadmap M21.6, "measured:
//! a packet socket can no longer reach another link"): two pairs of
//! virtual wire in a user and network namespace of each test's own, `a0`
//! to `a1` and `b0` to `b1`, and a packet socket bound to `a0` placed at
//! the engine's slot, in a process of its own for each attempt.
//!
//! Unconfined, the kernel sends a packet socket's frame by whichever card
//! the address of `sendto(2)` or `sendmsg(2)` names, and binds it again to
//! another card on `bind(2)` -- the breaker, which shows the hole the
//! confinement closes. Confined as the engine confines itself
//! (`engine::confinement`, laid by `atomos_confinement::layers::confine`),
//! each of those ends the process at the call, and `b1` hears nothing of
//! it: the first frame `b1` hears after the attempt is a sentinel sent
//! after it, by the test, along the same wire. What the engine is to do
//! still runs: a frame of its link read from its slot, a reply sent on its
//! connection, a line said to its journal.
//!
//! Confined, too, the engine maps no new memory it can run: new memory made
//! runnable ends the process at the call, while under every layer of its
//! confinement but its filter the kernel lets it.
//!
//! The target is `harness = false` (decision 0104): an attempt is a run of
//! the test's own program with [`ATTEMPT`] set, which confines itself on
//! the one thread there is and never returns to a harness.

mod common;

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::runnable::Asked;
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_interface_name::InterfaceName;
use atomos_netlink::route::{KernelKind, KernelLink, Observed, OperationalState};
use atomos_network_manager::control::Fact;
use atomos_network_manager::engine::confinement::{LIMITS, allow_list, restrictions};
use atomos_network_manager::engine::confinement::{LINE_SYSTEM_CALLS, SYSTEM_CALLS};
use atomos_network_manager::engine::interface::{REFUSED, serve_call};
use atomos_network_manager::engine::lldp::MOST_MANAGEMENT_ADDRESSES;
use atomos_network_manager::engine::neighbours::MOST;
use atomos_network_manager::engine::serve::{self, FRAMES_A_TURN};
use atomos_network_manager::engine::slot::{CONNECTION, Slot, place};
use atomos_network_manager::hosting::{Engines, Heard, Host, Machine, lldp_filter, secret};
use atomos_network_manager::netlink::{GROUPS, Socket};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::{
    self, AddressFamily, RecvFlags, SendFlags, SocketAddrLink, SocketType, Waiting, eth,
};
use atomos_syscall::ppp;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::name_to_index;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};

use common::{frame_heard, ip, name, tlv};

/// Set where a test runs inside its namespace: the test's name.
const INSIDE: &str = "ATOMOS_NETWORK_MANAGER_ENGINE_INSIDE";

/// Set where the program is an attempt: what it attempts, and whether it is
/// confined first.
const ATTEMPT: &str = "ATOMOS_NETWORK_MANAGER_ENGINE_ATTEMPT";

/// Set where the program is an engine: the socket it connects to, which
/// stands in for systemd's accepting the reconciler's connection.
const ENGINE: &str = "ATOMOS_NETWORK_MANAGER_ENGINE_SOCKET";

/// What an attempt says on its standard error once it is confined.
const CONFINED: &str = "confined";

/// What an attempt says once its call returned.
const ATTEMPTED: &str = "attempted";

/// LLDP's group address of the nearest bridge, which every frame here is
/// sent to.
const NEAREST_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];

/// `SIGSYS`: the signal a seccomp filter ends a process with.
const SIGSYS: i32 = 31;

/// A frame of LLDP's protocol to the nearest bridge, from `source`,
/// carrying `marker`: what tells the frames of a test apart.
fn marked_frame(source: u8, marker: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&NEAREST_BRIDGE);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, source]);
    frame.extend_from_slice(&0x88cc_u16.to_be_bytes());
    frame.extend_from_slice(marker);
    frame.resize(60, 0);
    frame
}

/// The frame the engine's attempt sends.
fn attempted_frame() -> Vec<u8> {
    marked_frame(1, b"the engine's frame")
}

/// The frame the test sends after an attempt.
fn sentinel() -> Vec<u8> {
    marked_frame(9, b"the sentinel")
}

/// A packet socket of LLDP's protocol on `card`, hearing every frame of it.
fn lldp_socket(card: &str, waiting: Waiting) -> OwnedFd {
    let index = index_of(card);
    let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
    net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::LLDP, index, [0; 6]),
        &everything,
        waiting,
    )
    .expect("a packet socket in the namespace, whose root the test is")
}

/// `card`'s index.
fn index_of(card: &str) -> u32 {
    let card = InterfaceName::read(card.as_bytes()).expect("a card's name");
    let asking = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
    name_to_index(&asking, &card).expect("the card")
}

/// The address of LLDP's protocol on `card`, to the nearest bridge.
fn lldp_address(card: &str) -> SocketAddrLink {
    SocketAddrLink::new(eth::LLDP, index_of(card), NEAREST_BRIDGE)
}

/// The two wires, each end up, and each card's queue the kernel's own
/// (`noqueue`) rather than the one a card has until the kernel's link
/// watch takes it up (`noop`), which drops what is sent: looked at again
/// at each of the kernel's announcements of a link, which the link watch
/// makes after it took the queue up.
fn two_wires() {
    let mut announcements = Socket::announcements(GROUPS).expect("the kernel's announcements");
    ip(&["link", "set", "lo", "up"]);
    for (card, peer) in [("a0", "a1"), ("b0", "b1")] {
        ip(&["link", "add", card, "type", "veth", "peer", "name", peer]);
        // Room for a frame longer than an LLDP frame may be.
        ip(&["link", "set", card, "mtu", "9000", "up"]);
        ip(&["link", "set", peer, "mtu", "9000", "up"]);
    }
    let until = Instant::now() + Timeout::Answer.duration();
    for card in ["a0", "a1", "b0", "b1"] {
        loop {
            let shown: atomos_json::Value =
                atomos_json::from_str(&ip(&["-json", "link", "show", card])).expect("ip's JSON");
            let link = &shown[0];
            if link["operstate"] == "UP" && link["qdisc"] != "noop" {
                break;
            }
            let left = until.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "{card} never came up: {link}");
            announcements.wait(&[], Some(left)).expect("waited");
        }
    }
}

/// An attempt started: the test's own program, `what` attempted on the
/// slot's socket, confined first where `confined`.
fn attempt_started(what: &str, confined: bool) -> Child {
    attempt_laid(what, if confined { "confined" } else { "unconfined" })
}

/// An attempt started: the test's own program, `what` attempted on the
/// slot's socket under `layers` -- `confined`, the engine's confinement;
/// `unfiltered`, every layer of it but its filter; `unconfined`, none.
fn attempt_laid(what: &str, layers: &str) -> Child {
    atomos_testkit::run::command(std::env::current_exe().expect("the test's own program"))
        .env(ATTEMPT, format!("{what} {layers}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the attempt started")
}

/// The lines an attempt said, and how it ended: read until it said
/// [`ATTEMPTED`], then ended by the test, or until it ended by itself.
fn ended(mut child: Child) -> (Vec<String>, std::process::ExitStatus) {
    let stderr = child.stderr.take().expect("its standard error");
    let mut lines = Vec::new();
    for line in BufReader::new(stderr).lines() {
        let line = line.expect("a line");
        let done = line.starts_with(ATTEMPTED);
        lines.push(line);
        if done {
            // A confined engine never ends by itself (decision 0139).
            child.kill().expect("ended");
            break;
        }
    }
    (lines, child.wait().expect("waited for"))
}

/// The process of an attempt: the slot's socket made on `a0` and placed,
/// a connection placed at its number, laid under the layers `laid` names
/// ([`attempt_laid`]), then the attempt; it says how far it came on its
/// standard error, and then waits to be ended.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "an attempt's lines on its own standard error are what the test reads of how far it came, no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's raw LLDP frame, sent with no descriptors by the system call itself (ci/raw-datagram-senders.tsv), and a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn attempt(what: &str, laid: &str) -> ! {
    // The connection first, at the lowest free number: systemd's first.
    let (connection, reconciler) =
        net::socketpair(AddressFamily::UNIX, SocketType::STREAM, None).expect("a connection");
    assert_eq!(
        connection.as_raw_fd(),
        CONNECTION,
        "the connection's number"
    );
    // A line's attempt holds its socket at a line's slot, and a unit's
    // stand-in at the unit's: the build machines' kernels have no PPP, and
    // the filter judges a call by its descriptor's number alone. An
    // unlined attempt holds them as a line's does, confined by the list of
    // an engine of neighbours.
    let unlined = what.starts_with("unlined-");
    let line = what.starts_with("line-") || unlined;
    let slot = place(
        lldp_socket("a0", Waiting::Blocks),
        if line {
            Slot::Discovery
        } else {
            Slot::Neighbours
        },
    )
    .expect("placed");
    let unit = line.then(|| {
        place(
            OwnedFd::from(std::io::pipe().expect("a pipe").0),
            Slot::Unit,
        )
        .expect("placed")
    });
    if laid == "confined" {
        let served: &[Slot] = if line && !unlined {
            &Slot::LINE
        } else {
            &[Slot::Neighbours]
        };
        let list = allow_list(served).expect("the engine's list");
        layers::confine(&Confinement {
            limits: LIMITS,
            system_calls: &list,
            beneath: &[],
        });
        eprintln!("{CONFINED}");
    } else if laid == "unfiltered" {
        layers::all_but_the_filter(&LIMITS, &[]).expect("every layer but the filter");
        eprintln!("{CONFINED}");
    }
    let frame = attempted_frame();
    let outcome = match what {
        "send" | "line-send" | "unlined-send" => net::send(&slot, &frame).map(drop),
        "unlined-random" => atomos_syscall_process::random::fill(&mut [0; 8]),
        "write" => std::io::Write::write(&mut std::fs::File::from(slot), &frame)
            .map(drop)
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO)),
        "sendto" | "line-sendto" => net::sendto(&slot, &frame, &lldp_address("b0")).map(drop),
        "sendmsg" => net::sendmsg_to(&slot, &frame, &[], &lldp_address("b0")).map(drop),
        "line-ioctl" => ppp::get_channel(unit.as_ref().expect("the unit's stand-in")).map(drop),
        "line-ioctl-elsewhere" => ppp::get_channel(&slot).map(drop),
        "bind" => {
            net::bind(&slot, &lldp_address("b0")).and_then(|()| net::send(&slot, &frame).map(drop))
        }
        "receive" => {
            let mut buffer = vec![0; 1514];
            net::recv(&slot, &mut buffer, RecvFlags::empty()).map(|came| {
                eprintln!("heard {}", came.length);
            })
        }
        "answer" => {
            net::sendmsg(&connection, b"a reply\0", &[], SendFlags::NOSIGNAL).and_then(|_| {
                let mut buffer = [0_u8; 16];
                net::recv(&reconciler, &mut buffer, RecvFlags::empty()).map(|came| {
                    eprintln!(
                        "answered {:?}",
                        String::from_utf8_lossy(&buffer[..came.length])
                    );
                })
            })
        }
        // A mapping by its word (`atomos_confinement::runnable`): the
        // engine holds no file it could map, so an `executable` one is
        // new memory.
        other => Asked::named(other)
            .unwrap_or_else(|| panic!("no attempt {other}"))
            .made(None)
            .map(drop),
    };
    eprintln!("{ATTEMPTED} {outcome:?}");
    loop {
        // Waited on nothing for ever: a confined engine does not end by
        // itself.
        let _ = poll(&mut [], None);
    }
}

/// Verifies: REQ-NET-10. Technique: scenario. Oracle: observation.
///
/// The breaker: an unconfined holder of a packet socket bound to `a0`
/// sends by `b0` where `sendto` or `sendmsg` names `b0`'s address, and
/// after a `bind` to `b0` -- `b1` hears the frame first, before the
/// sentinel.
fn an_unconfined_packet_socket_sends_by_any_card_its_holder_names() {
    two_wires();
    let observer = lldp_socket("b1", Waiting::Returns);
    let sender = lldp_socket("b0", Waiting::Blocks);
    for what in ["sendto", "sendmsg", "bind"] {
        let (lines, _) = ended(attempt_started(what, false));
        assert_eq!(
            lines.last().map(String::as_str),
            Some(format!("{ATTEMPTED} Ok(())").as_str()),
            "{what}: {lines:?}"
        );
        net::send(&sender, &sentinel()).expect("the sentinel sent");
        assert_eq!(frame_heard(&observer), attempted_frame(), "{what}");
        assert_eq!(frame_heard(&observer), sentinel(), "{what}");
    }
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: observation.
///
/// Confined as the engine confines itself, every way the slot's socket
/// could send -- `send` and `write` on a slot that only receives, `sendto`
/// and `sendmsg` naming `b0`, `bind` to `b0` -- ends the process by `SIGSYS`
/// at the call, before it returns; the first frame `b1` and `a1` hear
/// after it is the sentinel sent after it.
fn a_confined_engine_ends_at_every_way_its_slot_could_send() {
    two_wires();
    let observers = [
        lldp_socket("b1", Waiting::Returns),
        lldp_socket("a1", Waiting::Returns),
    ];
    let senders = [
        lldp_socket("b0", Waiting::Blocks),
        lldp_socket("a0", Waiting::Blocks),
    ];
    for what in ["send", "write", "sendto", "sendmsg", "bind"] {
        let (lines, status) = ended(attempt_started(what, true));
        assert_eq!(lines, [CONFINED], "{what}");
        assert_eq!(status.signal(), Some(SIGSYS), "{what}: {status:?}");
        for (sender, observer) in senders.iter().zip(&observers) {
            net::send(sender, &sentinel()).expect("the sentinel sent");
            assert_eq!(frame_heard(observer), sentinel(), "{what}");
        }
    }
}

/// Verifies: REQ-NET-179. Technique: partition. Oracle: observation.
///
/// Confined as the engine confines itself, a line's slot sends a frame by
/// the card it is bound to -- `a1` hears it --, and ends the process by
/// `SIGSYS` where `sendto` names `b0`; any `ioctl` but `PPPIOCGIDLE` ends
/// it on the unit's slot, and an `ioctl` on any other descriptor. An
/// engine of neighbours makes none of a line's calls: a socket it holds at
/// a line's slot ends it at its send, and so does drawing randomness
/// (roadmap M21.6: the filter keyed by the slots served). After each, the
/// first frame `b1` and `a1` hear is the sentinel sent after it.
fn a_confined_line_engine_sends_by_its_card_alone_and_asks_its_unit_one_request() {
    two_wires();
    let observers = [
        lldp_socket("b1", Waiting::Returns),
        lldp_socket("a1", Waiting::Returns),
    ];
    let senders = [
        lldp_socket("b0", Waiting::Blocks),
        lldp_socket("a0", Waiting::Blocks),
    ];
    let (lines, _) = ended(attempt_started("line-send", true));
    assert_eq!(
        lines,
        [CONFINED.to_owned(), format!("{ATTEMPTED} Ok(())")],
        "line-send"
    );
    assert_eq!(frame_heard(&observers[1]), attempted_frame(), "line-send");
    for what in [
        "line-sendto",
        "line-ioctl",
        "line-ioctl-elsewhere",
        "unlined-send",
        "unlined-random",
    ] {
        let (lines, status) = ended(attempt_started(what, true));
        assert_eq!(lines, [CONFINED], "{what}");
        assert_eq!(status.signal(), Some(SIGSYS), "{what}: {status:?}");
        for (sender, observer) in senders.iter().zip(&observers) {
            net::send(sender, &sentinel()).expect("the sentinel sent");
            assert_eq!(frame_heard(observer), sentinel(), "{what}");
        }
    }
}

/// Verifies: REQ-NET-10. Technique: scenario. Oracle: observation.
///
/// Confined, the engine still does its work: it reads a frame its link
/// sent from its slot, sends a reply on its connection, and says so to its
/// journal.
fn a_confined_engine_reads_its_slot_and_answers_on_its_connection() {
    two_wires();
    let neighbour = lldp_socket("a1", Waiting::Blocks);
    let child = attempt_started("receive", true);
    let stderr_lines = {
        let mut child = child;
        let stderr = child.stderr.take().expect("its standard error");
        let mut reader = BufReader::new(stderr);
        let mut first = String::new();
        reader.read_line(&mut first).expect("a line");
        assert_eq!(first.trim_end(), CONFINED);
        net::send(&neighbour, &sentinel()).expect("the neighbour's frame sent");
        let mut lines = vec![first.trim_end().to_owned()];
        for line in reader.lines() {
            let line = line.expect("a line");
            let done = line.starts_with(ATTEMPTED);
            lines.push(line);
            if done {
                break;
            }
        }
        child.kill().expect("ended");
        let status = child.wait().expect("waited for");
        assert_eq!(status.signal(), Some(9), "ended by the test: {status:?}");
        lines
    };
    assert_eq!(
        stderr_lines,
        [
            CONFINED.to_owned(),
            "heard 60".to_owned(),
            format!("{ATTEMPTED} Ok(())")
        ]
    );
    let (lines, status) = ended(attempt_started("answer", true));
    assert_eq!(
        lines,
        [
            CONFINED.to_owned(),
            "answered \"a reply\\0\"".to_owned(),
            format!("{ATTEMPTED} Ok(())")
        ]
    );
    assert_eq!(status.signal(), Some(9), "ended by the test: {status:?}");
}

/// Verifies: REQ-PERM-293. Technique: fault-injection. Oracle: mmap(2),
/// seccomp(2) -- the filter's `SIGSYS`.
///
/// Confined as the engine confines itself, an engine taken over by a frame it
/// reads maps no new memory it can run: new memory mapped to be read and
/// written is mapped -- its allocator's way, as its work maps --, while new
/// memory mapped to be run ends the process by `SIGSYS` at the call. The engine
/// holds no file it could map -- its connection and its slot's packet socket
/// alone --, so what it would run is new memory. The control: every layer of
/// its confinement but its filter, where the kernel lets it. Memory made
/// runnable after it was mapped is refused by the filter too, but asked of no
/// kernel until the owner grants `mprotect(2)` its place (mpr-1).
fn a_confined_engine_maps_no_memory_it_can_run_and_without_its_filter_the_kernel_does() {
    two_wires();
    let mapped = [CONFINED.to_owned(), format!("{ATTEMPTED} Ok(())")];
    for (under, what, said, signal) in [
        ("confined", "written", &mapped[..], 9),
        ("confined", "executable", &mapped[..1], SIGSYS),
        ("unfiltered", "executable", &mapped[..], 9),
    ] {
        let (lines, status) = ended(attempt_laid(what, under));
        assert_eq!(lines, said, "{what} under {under}");
        assert_eq!(
            status.signal(),
            Some(signal),
            "{what} under {under}: {status:?}"
        );
    }
}

/// `frame` as a switch sends it on a VLAN: each of `tags` -- a tag
/// protocol's identifier and its tag control information -- after the
/// source's address, the outermost first.
fn tagged(frame: &[u8], tags: &[(u16, u16)]) -> Vec<u8> {
    let mut out = frame[..12].to_vec();
    for (protocol, control) in tags {
        out.extend_from_slice(&protocol.to_be_bytes());
        out.extend_from_slice(&control.to_be_bytes());
    }
    out.extend_from_slice(&frame[12..]);
    out
}

/// 802.1Q's tag protocol identifier.
const C_TAG: u16 = 0x8100;

/// 802.1ad's, a service tag's.
const S_TAG: u16 = 0x88a8;

/// The last octet of the source address of each frame `socket` reads until
/// the one from `last`, each waited for within its timeout.
fn sources_until(socket: &OwnedFd, last: u8) -> Vec<u8> {
    let mut sources = Vec::new();
    loop {
        let frame = frame_heard(socket);
        sources.push(frame[11]);
        if frame[11] == last {
            return sources;
        }
    }
}

/// Verifies: REQ-NET-809. Technique: decision table -- untagged, tagged
/// for the priority alone, tagged for a VLAN the card carries, for one it
/// does not, behind a service tag -- and the breaker. Oracle: the kernel,
/// measured (measurement 0593); the coordinator's ruling of 2026-12-30
/// (D-20261230-2010-6): the program leaves a network once its sockets
/// refuse tagged frames themselves.
///
/// A link's LLDP socket, as the machine makes it, reads an untagged frame,
/// a priority-tagged one (VLAN 0, with and without its class) and one of a
/// VLAN its card carries an interface of, and none tagged for a VLAN it
/// does not or behind a service tag: the kernel hands it those with their
/// tag taken off, marked for another host. The same filter without its
/// first two instructions -- the breaker -- reads them as the link's own.
fn a_link_s_lldp_socket_reads_no_frame_tagged_for_a_vlan_its_card_does_not_carry() {
    two_wires();
    // VLAN 20 is the card's: an interface of its own above it.
    ip(&[
        "link", "add", "link", "a0", "name", "a0.20", "type", "vlan", "id", "20",
    ]);
    ip(&["link", "set", "a0.20", "up"]);
    let index = index_of("a0");
    let mut machine = Machine {
        socket: std::path::PathBuf::from("/nonexistent"),
        keyring: std::path::PathBuf::from("/nonexistent"),
        notify: None,
    };
    let refusing = machine
        .socket(Slot::Neighbours, index)
        .expect("the link's socket, as the machine makes it");
    let program = lldp_filter();
    let unrefusing = net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::LLDP, index, [0; 6]),
        &Filter::new(&program[2..]).expect("the filter without its refusal"),
        Waiting::Returns,
    )
    .expect("a packet socket in the namespace, whose root the test is");
    let neighbour = lldp_socket("a1", Waiting::Blocks);
    let sent = [
        (0x21, &[][..]),
        (0x22, &[(C_TAG, 0x0000)][..]),
        (0x23, &[(C_TAG, 0xa000)][..]),
        (0x24, &[(C_TAG, 20)][..]),
        (0x25, &[(C_TAG, 99)][..]),
        (0x26, &[(S_TAG, 30)][..]),
        (0x27, &[(C_TAG, 20), (C_TAG, 99)][..]),
        (0x28, &[][..]),
    ];
    for (source, tags) in sent {
        net::send(&neighbour, &tagged(&announced_by(source, 120), tags)).expect("sent");
    }
    assert_eq!(
        sources_until(&refusing, 0x28),
        [0x21, 0x22, 0x23, 0x24, 0x28]
    );
    assert_eq!(
        sources_until(&unrefusing, 0x28),
        [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]
    );
}

/// Verifies: REQ-NET-809. Technique: scenario. Oracle: observation -- what
/// the reconciler's engine of a link tells.
///
/// A link's engine, hosted as the reconciler hosts it, tells no neighbour
/// whose announcements come tagged for a VLAN the card does not carry or
/// behind a service tag, and tells the untagged and the priority-tagged
/// one that follow them.
fn a_link_s_engine_tells_no_neighbour_tagged_for_a_vlan_its_card_does_not_carry() {
    two_wires();
    let directory = tempfile::tempdir().expect("a directory");
    let children = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut engines = Engines::new(
        Box::new(Spawning {
            directory: directory.path().to_owned(),
            engines: std::rc::Rc::clone(&children),
        }),
        [name("a0")],
        [],
    );
    assert_eq!(
        engines.steer(&kernel_of(&["a0"]), Instant::now()),
        Heard::default()
    );
    let a1 = lldp_socket("a1", Waiting::Blocks);
    for (chassis, tags) in [
        (0x31, &[(C_TAG, 99)][..]),
        (0x32, &[(S_TAG, 30)][..]),
        (0x33, &[(C_TAG, 0x0000)][..]),
        (0x34, &[][..]),
    ] {
        net::send(&a1, &tagged(&announced_by(chassis, 120), tags)).expect("sent");
    }
    let heard = engines_heard_until(&mut engines, |heard| {
        told_present(heard, "a0", 0x33) && told_present(heard, "a0", 0x34)
    });
    for never in [0x31, 0x32] {
        assert!(!told_present(&heard, "a0", never), "{never}: {heard:?}");
    }
    // The link gone: its engine's connection ended, and the engine with it.
    engines.steer(&kernel_of(&[]), Instant::now());
    let mut engine = children.borrow_mut().remove(0);
    let status = engine.wait().expect("the engine ended");
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// Runs `inside` as root of a user and network namespace of its own: the
/// test `name` runs the program again there.
#[expect(
    clippy::print_stdout,
    reason = "a test's measured line, said inside its namespace, is shown with the test, no tool's output (CONTRIBUTING.md §6b)"
)]
fn in_namespace(name: &str) -> Result<(), Failed> {
    let out = atomos_testkit::run::command("timeout")
        .args(["120", "unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own program"))
        .env(INSIDE, name)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .map_err(|error| {
            Failed::from(format!(
                "timeout and unshare: {}",
                atomos_error::said(&error)
            ))
        })?;
    if out.status.success() {
        // What a test measured and says on its standard output, shown.
        print!("{}", String::from_utf8_lossy(&out.stdout));
        Ok(())
    } else {
        Err(Failed::from(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )))
    }
}

/// The process of an engine: its connection made to `socket` and placed
/// where systemd hands it, then served as the program serves it, and its
/// status the program's.
fn engine(socket: &str) -> ExitCode {
    // At the lowest free number, systemd's first, as systemd hands it.
    let connection = OwnedFd::from(UnixStream::connect(socket).expect("the test's socket"));
    assert_eq!(
        connection.as_raw_fd(),
        CONNECTION,
        "the connection's number"
    );
    // As the program's `engine` command keeps it: its standard error.
    atomos_journal::keep_the_stream();
    ExitCode::from(serve::serve(connection, &mut atomos_journal::Process))
}

/// A neighbour's LLDP frame from `a1` as a switch sends it (IEEE
/// 802.1AB-2016 clause 8): its chassis by its MAC address, its port by its
/// name, `time_to_live` seconds, its system's name, and the end.
fn announced(time_to_live: u16) -> Vec<u8> {
    announced_by(0x0a, time_to_live)
}

/// [`announced`] by the chassis whose MAC address ends in `chassis`.
fn announced_by(chassis: u8, time_to_live: u16) -> Vec<u8> {
    named_by(chassis, time_to_live, "core-switch")
}

/// [`announced_by`], its system named `system_name`.
fn named_by(chassis: u8, time_to_live: u16, system_name: &str) -> Vec<u8> {
    let mut frame = NEAREST_BRIDGE.to_vec();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, chassis]);
    frame.extend_from_slice(&0x88cc_u16.to_be_bytes());
    frame.extend(tlv(1, &[4, 0x02, 0, 0, 0, 0, chassis]));
    frame.extend(tlv(2, b"\x05swp7"));
    frame.extend(tlv(3, &time_to_live.to_be_bytes()));
    frame.extend(tlv(5, system_name.as_bytes()));
    frame.extend(tlv(0, &[]));
    frame.resize(frame.len().max(60), 0);
    frame
}

/// The fullest frame of the neighbour `index` for `round`: an LLDPDU of
/// all of its 1,500 octets (IEEE 802.1AB-2016 clause 8.1), its chassis and
/// port of one octet each, locally assigned, then -- where `texts` -- a
/// port's description, a system's name and a system's description of 255
/// octets each, and then as many management addresses of the fewest
/// octets, eleven, as fill it; each the round's, so that each round
/// changes every neighbour. With it, the number of its addresses.
fn fullest(index: u8, round: u8, texts: bool) -> (Vec<u8>, usize) {
    let mut lldpdu = [
        tlv(1, &[7, index]),
        tlv(2, &[7, index]),
        tlv(3, &120_u16.to_be_bytes()),
    ]
    .concat();
    if texts {
        let text = vec![b'a' + round % 26; 255];
        for kind in [4, 5, 6] {
            lldpdu.extend(tlv(kind, &text));
        }
    }
    let mut addresses = 0;
    while lldpdu.len() + 11 <= 1500 {
        // A one-octet address of IANA's family 6 (IEEE 802), its interface
        // numbered by the round, and no object identifier.
        lldpdu.extend(tlv(8, &[2, 6, index, 1, 0, 0, round, index, 0]));
        addresses += 1;
    }
    let mut frame = NEAREST_BRIDGE.to_vec();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 1, index]);
    frame.extend_from_slice(&0x88cc_u16.to_be_bytes());
    frame.extend(lldpdu);
    (frame, addresses)
}

/// The next reply on `connection`, within [`Timeout::Answer`].
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn reply(connection: &mut Connection) -> Reply {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        if let Some(received) = connection.received().expect("a message") {
            let Message::Reply(reply) = received.message else {
                panic!("a call came from the engine");
            };
            return reply;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no reply within its timeout");
        let file = connection.as_fd();
        let mut ready = [PollFd::new(&file, PollFlags::IN)];
        let _ = poll(&mut ready, Some(&Timespec::from(left)));
        assert_ne!(
            connection.fill().expect("read"),
            Filled::Ended,
            "the engine ended"
        );
    }
}

/// The facts of `reply`, which continues.
fn facts(reply: &Reply) -> Vec<atomos_json::Value> {
    assert!(reply.continues, "{reply:?}");
    assert_eq!(reply.error, None);
    reply.parameters["facts"]
        .as_array()
        .expect("a list of facts")
        .clone()
}

/// An engine started on a connection to `directory`'s socket, as systemd
/// starts one for the reconciler's connection: its process, and the
/// reconciler's end of the connection.
fn engine_connected(directory: &std::path::Path) -> (Connection, Child) {
    engine_connected_with(directory, None)
}

/// [`engine_connected`], the engine's descriptors below `descriptors`
/// where a limit is given (`prlimit(1)`).
fn engine_connected_with(
    directory: &std::path::Path,
    descriptors: Option<u32>,
) -> (Connection, Child) {
    let started = descriptors.map_or(Started::Plainly, Started::Below);
    let (stream, child) = engine_accepted(directory, started);
    (
        Connection::new(stream, 64 * 1024, Descriptors::Refused),
        child,
    )
}

/// How a test starts an engine's process.
#[derive(Debug, Clone, Copy)]
enum Started {
    /// As it is.
    Plainly,
    /// Its descriptors below the count (`prlimit(1)`).
    Below(u32),
    /// In a network namespace of its own (`unshare(1)`), as its unit's
    /// `PrivateNetwork=yes` starts it.
    OwnNetwork,
}

/// An engine started on a connection to `directory`'s socket, as systemd
/// starts one, as `started` says: the reconciler's end of the connection,
/// and the engine's process.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn engine_accepted(directory: &std::path::Path, started: Started) -> (UnixStream, Child) {
    let path = directory.join("engine");
    // The socket of an engine started before in the directory, gone.
    if path.exists() {
        std::fs::remove_file(&path).expect("the last socket removed");
    }
    let listener = UnixListener::bind(&path).expect("bound");
    let program = std::env::current_exe().expect("the test's own program");
    let mut command = match started {
        Started::Plainly => atomos_testkit::run::command(program),
        Started::Below(most) => {
            let mut limited = atomos_testkit::run::command("prlimit");
            limited.arg(format!("--nofile={most}:{most}")).arg(program);
            limited
        }
        Started::OwnNetwork => {
            let mut apart = atomos_testkit::run::command("unshare");
            apart.arg("--net").arg(program);
            apart
        }
    };
    let child = command
        .env(ENGINE, &path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the engine started");
    let (stream, _) = listener.accept().expect("its connection");
    (stream, child)
}

/// An engine started for `a0`'s neighbours, its call made with its socket:
/// the connection, the engine's process and its first reply.
fn engine_started(directory: &std::path::Path) -> (Connection, Child, Reply) {
    let (mut connection, child) = engine_connected(directory);
    let socket = lldp_socket("a0", Waiting::Returns);
    connection.send(
        &serve_call(&name("a0"), &[Slot::Neighbours], None).json(),
        vec![socket],
    );
    assert!(connection.flush().expect("sent"));
    let first = reply(&mut connection);
    (connection, child, first)
}

/// The most address space `child` has had (`VmPeak` of
/// `proc_pid_status(5)`), in bytes; none once it ended, when its status
/// holds no memory.
fn peak(child: &Child) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).ok()?;
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmPeak:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())?;
    Some(kib << 10)
}

/// What an ended engine said on its standard error.
fn engine_said(child: &mut Child) -> String {
    let mut said = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("its stderr"), &mut said)
        .expect("read");
    said
}

/// Verifies: REQ-NET-10, REQ-NET-11. Technique: scenario, state-transition. Oracle: observation.
///
/// An engine, its connection handed to it as systemd hands it, serves its
/// link's neighbours confined: first what it holds, nothing; a neighbour's
/// frame, a neighbour present; the same frame again, nothing new; two
/// frames that are no LLDP data unit, refused and said once, and a frame
/// longer than an LLDP frame may be, refused and said; the neighbour's shutdown
/// frame, the neighbour gone; and when the reconciler ends the connection,
/// the engine ends with 0.
fn an_engine_tells_its_link_s_neighbours_until_its_connection_ends() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child, first) = engine_started(directory.path());
    assert_eq!(facts(&first), Vec::<atomos_json::Value>::new());
    let neighbour = lldp_socket("a1", Waiting::Blocks);
    net::send(&neighbour, &announced(120)).expect("sent");
    let present = facts(&reply(&mut connection));
    assert_eq!(
        present,
        [atomos_json::json!({ "neighbour": {
            "chassisSubtype": "macAddress",
            "chassisIdentifier": "02000000000a",
            "portSubtype": "interfaceName",
            "portIdentifier": "73777037",
            "chassis": "02:00:00:00:00:0a",
            "port": "swp7",
            "timeToLive": 120,
            "systemName": "core-switch",
            "managementAddresses": [],
        }})]
    );
    net::send(&neighbour, &announced(120)).expect("sent again");
    net::send(&neighbour, &marked_frame(10, b"no LLDP data unit")).expect("sent");
    net::send(&neighbour, &marked_frame(11, b"no LLDP data unit")).expect("sent");
    let mut long = marked_frame(12, b"");
    long.resize(2014, 0);
    net::send(&neighbour, &long).expect("a long frame sent");
    net::send(&neighbour, &announced(0)).expect("the shutdown sent");
    // The frame told again and the refused frame changed nothing: the next
    // reply is the shutdown's.
    let gone = facts(&reply(&mut connection));
    assert_eq!(
        gone,
        [atomos_json::json!({ "neighbourGone": {
            "chassisSubtype": "macAddress",
            "chassisIdentifier": "02000000000a",
            "portSubtype": "interfaceName",
            "portIdentifier": "73777037",
        }})]
    );
    drop(connection);
    let status = child.wait().expect("the engine ended");
    let said = engine_said(&mut child);
    assert_eq!(status.code(), Some(0), "{status:?}: {said}");
    assert!(said.contains("serving a0 confined"), "{said}");
    assert_eq!(
        said.matches("is refused, as each of its kind will be: the TLV")
            .count(),
        1,
        "{said}"
    );
    assert!(
        said.contains("an LLDP frame is 14 to 1514 bytes, and this one is 2014"),
        "{said}"
    );
}

/// Verifies: REQ-NET-11. Technique: boundary, state-transition. Oracle: specification.
///
/// A neighbour whose frames stop is gone once its time to live has passed
/// (IEEE 802.1AB-2016 clause 9.2.7.7.2, `rxInfoAge`): told present with a
/// time to live of one second, it is told gone with no frame after it, no
/// sooner than that second.
fn a_neighbour_is_gone_when_its_time_to_live_passes() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child, _) = engine_started(directory.path());
    let neighbour = lldp_socket("a1", Waiting::Blocks);
    let told = Instant::now();
    net::send(&neighbour, &announced(1)).expect("sent");
    let present = facts(&reply(&mut connection));
    assert_eq!(present[0]["neighbour"]["timeToLive"], 1);
    let gone = facts(&reply(&mut connection));
    assert!(
        told.elapsed() >= Duration::from_secs(1),
        "{:?}",
        told.elapsed()
    );
    assert_eq!(gone[0]["neighbourGone"]["portIdentifier"], "73777037");
    drop(connection);
    let status = child.wait().expect("ended");
    assert_eq!(
        status.code(),
        Some(0),
        "{status:?}: {}",
        engine_said(&mut child)
    );
}

/// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
///
/// A link of one neighbour more than an engine's table holds: the first
/// 32 told present, the frames of the 33rd passed over -- said once, at
/// notice, however often they come -- until one of the 32 leaves, after
/// which the 33rd is told. What the facts tell, applied in order, is the
/// 32 the link holds then: the first gone, the 33rd in its place.
fn a_link_of_more_neighbours_than_the_table_holds_is_said_once() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child, _) = engine_started(directory.path());
    let neighbours = lldp_socket("a1", Waiting::Blocks);
    for chassis in 0..=32 {
        net::send(&neighbours, &announced_by(chassis, 120)).expect("sent");
    }
    net::send(&neighbours, &announced_by(32, 120)).expect("sent again");
    net::send(&neighbours, &announced_by(0, 0)).expect("the shutdown sent");
    net::send(&neighbours, &announced_by(32, 120)).expect("sent once more");
    let mut told = Vec::new();
    while !told
        .iter()
        .any(|fact: &atomos_json::Value| fact["neighbour"]["chassis"] == "02:00:00:00:00:20")
    {
        told.extend(facts(&reply(&mut connection)));
    }
    let mut held = std::collections::BTreeSet::new();
    for fact in &told {
        if let Some(present) = fact["neighbour"]["chassisIdentifier"].as_str() {
            held.insert(present.to_owned());
        } else {
            // Told present and gone in one turn, a neighbour is told gone
            // alone: its last change.
            let gone = fact["neighbourGone"]["chassisIdentifier"].as_str();
            assert!(gone.is_some(), "a fact: {fact}");
            held.retain(|kept| Some(kept.as_str()) != gone);
        }
    }
    let link: std::collections::BTreeSet<String> = (1..=32_u8)
        .map(|chassis| format!("0200000000{chassis:02x}"))
        .collect();
    assert_eq!(held, link, "{told:?}");
    drop(connection);
    let status = child.wait().expect("ended");
    let said = engine_said(&mut child);
    assert_eq!(status.code(), Some(0), "{status:?}: {said}");
    assert_eq!(
        said.matches("<5>atomos-network-manager engine: the link has more than 32 neighbours")
            .count(),
        1,
        "{said}"
    );
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
///
/// A connection carries one call: a message sent with it ends the engine
/// -- before it places a socket where the two come in one read, or at once
/// where the second comes after.
fn an_engine_ends_at_a_message_sent_with_its_call() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child) = engine_connected(directory.path());
    let call = serve_call(&name("a0"), &[Slot::Neighbours], None).json();
    connection.send(&call, vec![lldp_socket("a0", Waiting::Returns)]);
    connection.send(&call, Vec::new());
    assert!(connection.flush().expect("sent"));
    let status = child.wait().expect("ended");
    let said = engine_said(&mut child);
    assert_eq!(status.code(), Some(1), "{status:?}: {said}");
    assert!(said.contains("second message"), "{said}");
}

/// Verifies: REQ-NET-167, REQ-VAULT-138. Technique: fault-injection -- a
/// line's call to an engine whose slot `secret` is no file it can read, a
/// directory. Oracle: specification (decision 0145, item 1: the password
/// read before the engine is confined; decision 0032 as amended
/// 2026-12-31: handed at the slot `secret`, as the keyring answered it).
///
/// An engine called to dial a line whose password it cannot read refuses
/// the call saying why, and ends before it confines itself.
fn an_engine_that_cannot_read_its_line_s_password_refuses_its_call() {
    let directory = tempfile::tempdir().expect("a directory");
    let (mut connection, mut child) = engine_connected(directory.path());
    let line = atomos_network_manager::engine::interface::Line {
        network: name("wan"),
        hardware: [0x02, 0, 0, 0, 0, 0x01],
        account: "atomos".to_owned(),
        authentication: atomos_network_plan::Authentication::Chap,
        larger_payload: false,
        preferred: None,
        resumed: None,
        left_behind: None,
    };
    let descriptor = || OwnedFd::from(std::io::pipe().expect("a pipe").0);
    let unreadable = OwnedFd::from(std::fs::File::open(directory.path()).expect("a directory"));
    connection.send(
        &serve_call(&name("a0"), &Slot::LINE, Some(&line)).json(),
        vec![descriptor(), descriptor(), descriptor(), unreadable],
    );
    assert!(connection.flush().expect("sent"));
    let refused = reply(&mut connection);
    assert_eq!(refused.error.as_deref(), Some(REFUSED), "{refused:?}");
    let status = child.wait().expect("ended");
    let said = engine_said(&mut child);
    assert_eq!(status.code(), Some(1), "{status:?}: {said}");
    assert!(
        said.contains("the line's password cannot be read"),
        "{said}"
    );
    assert!(!said.contains("confined"), "{said}");
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
///
/// An engine with no call it can serve ends without confining itself to
/// serve: a reply where the call is awaited, a connection ended before a
/// call, no call within ten seconds, and a socket it cannot place at its
/// slot -- its descriptors limited below the slot's number --, answered
/// with `Refused`.
fn an_engine_ends_without_a_call_it_can_serve() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let ended = |child: &mut Child| {
        let status = child.wait().expect("ended");
        let said = engine_said(child);
        assert_eq!(status.code(), Some(1), "{status:?}: {said}");
        assert!(!said.contains("confined"), "{said}");
        said
    };
    let (mut connection, mut child) = engine_connected(directory.path());
    connection.send(&facts_reply(), Vec::new());
    assert!(connection.flush().expect("sent"));
    assert!(ended(&mut child).contains("a reply came where the reconciler's call was awaited"));
    let (connection, mut child) = engine_connected(directory.path());
    drop(connection);
    assert!(ended(&mut child).contains("the connection ended before a call"));
    let (_connection, mut child) = engine_connected(directory.path());
    assert!(ended(&mut child).contains("no call came within 10s"));
    let (mut connection, mut child) = engine_connected_with(directory.path(), Some(12));
    connection.send(
        &serve_call(&name("a0"), &[Slot::Neighbours], None).json(),
        vec![lldp_socket("a0", Waiting::Returns)],
    );
    assert!(connection.flush().expect("sent"));
    let refused = reply(&mut connection);
    assert_eq!(refused.error.as_deref(), Some(REFUSED), "{refused:?}");
    assert!(ended(&mut child).contains("the socket of slot neighbours cannot be placed"));
}

/// A reply, which no reconciler sends an engine.
fn facts_reply() -> Vec<u8> {
    Reply::new(atomos_json::Map::new()).json()
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
///
/// A call an engine cannot serve -- a slot named with no socket beside it --
/// is answered with the protocol's error naming the parameter, and the
/// engine ends with 1, never confined on a slot it could not place.
fn an_engine_refuses_a_call_whose_sockets_are_not_its_slots() {
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child) = engine_connected(directory.path());
    connection.send(
        &serve_call(&name("a0"), &[Slot::Neighbours], None).json(),
        Vec::new(),
    );
    assert!(connection.flush().expect("sent"));
    let refused = reply(&mut connection);
    assert_eq!(
        refused.error.as_deref(),
        Some("org.varlink.service.InvalidParameter")
    );
    assert_eq!(refused.parameters["parameter"], "slots");
    let status = child.wait().expect("ended");
    let said = engine_said(&mut child);
    assert_eq!(status.code(), Some(1), "{status:?}: {said}");
    assert!(said.contains("refused"), "{said}");
}

/// The key a fact tells, of a neighbour present or gone: its chassis's
/// and its port's identifier.
fn key_told(fact: &atomos_json::Value) -> (String, String) {
    let told = if fact["neighbour"].is_object() {
        &fact["neighbour"]
    } else {
        &fact["neighbourGone"]
    };
    (
        told["chassisIdentifier"].to_string(),
        told["portIdentifier"].to_string(),
    )
}

/// Verifies: REQ-NET-10, REQ-NET-11. Technique: scenario. Oracle: observation.
///
/// A flood on the link -- one neighbour's frames, each renaming it, sent
/// as fast as a thread of the test sends -- never keeps the engine from
/// its connection or its neighbours' ages: another neighbour, told with a
/// time to live of one second before the flood, is told gone while it
/// lasts, and each reply tells each neighbour once at most, its last
/// change.
fn a_flood_of_frames_never_keeps_an_engine_from_answering() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child, _) = engine_started(directory.path());
    let neighbour = lldp_socket("a1", Waiting::Blocks);
    net::send(&neighbour, &announced_by(0x0b, 1)).expect("sent");
    let flooding = Arc::new(AtomicBool::new(true));
    let flood = {
        let flooding = Arc::clone(&flooding);
        std::thread::spawn(move || {
            let mut sent = 0_usize;
            // Ordering: Relaxed -- a stop flag that is only polled and publishes no data: on seeing
            // it the flood only stops, reading nothing the test wrote before it.
            while flooding.load(Ordering::Relaxed) {
                // A frame the kernel could not queue is a frame of the
                // flood all the same.
                let _ = net::send(&neighbour, &named_by(0x0a, 120, &format!("flood {sent}")));
                sent += 1;
            }
            sent
        })
    };
    let mut replies = 0;
    loop {
        let told = facts(&reply(&mut connection));
        replies += 1;
        let keys: Vec<(String, String)> = told.iter().map(key_told).collect();
        let distinct: std::collections::BTreeSet<&(String, String)> = keys.iter().collect();
        assert_eq!(distinct.len(), keys.len(), "once each: {told:?}");
        if told
            .iter()
            .any(|fact| fact["neighbourGone"]["chassisIdentifier"] == "02000000000b")
        {
            break;
        }
    }
    // Ordering: Relaxed -- the flood's stop flag, publishing no data; the count of its frames comes
    // back by the join, which orders it.
    flooding.store(false, Ordering::Relaxed);
    let sent = flood.join().expect("the flood ended");
    assert!(sent > FRAMES_A_TURN, "a flood: {sent} frames");
    assert!(replies >= 2, "{replies} replies");
    drop(connection);
    let status = child.wait().expect("ended");
    assert_eq!(
        status.code(),
        Some(0),
        "{status:?}: {}",
        engine_said(&mut child)
    );
}

/// Verifies: REQ-NET-10, REQ-PERM-186. Technique: boundary. Oracle: observation.
///
/// The most an engine holds, measured against its limit
/// (`engine::confinement::LIMITS`): a full table, every one of its 32
/// neighbours told by the fullest frame there is -- first with three texts
/// of 255 octets and the addresses that still fit, then with the most
/// management addresses a frame holds --, and then its replies left
/// unread, the neighbours told otherwise round after round, until what it
/// holds unsent passes `serve::UNSENT` and it ends, saying so. Its address
/// space, sampled after each round, stays below half its limit. The
/// sampling misses at most the last round's growth -- one reply, and the
/// queue's last doubling, below a MiB --, well inside the other half.
///
/// The rounds go on until the engine ends, not for a number of them: its
/// socket holds about two rounds, the kernel drops the frames beyond, and
/// an engine slower than the test reads what its socket held and tells it
/// in one reply a turn. So how many rounds it takes to pass `serve::UNSENT`
/// depends on its pace; that it passes it does not. An engine still
/// serving after [`Timeout::Answer`] fails the test with what it was sent.
#[expect(
    clippy::print_stdout,
    reason = "the measured peak is the test's own line, which the harness shows with the test, no tool's output (CONTRIBUTING.md §6b)"
)]
fn an_engine_holding_its_most_stays_below_half_its_address_space() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let (mut connection, mut child, _) = engine_started(directory.path());
    let neighbours = lldp_socket("a1", Waiting::Blocks);
    let most = u8::try_from(MOST).expect("a few");
    let mut longest = 0;
    for (round, texts) in [(0, true), (1, false)] {
        for index in 0..most {
            let (frame, addresses) = fullest(index, round, texts);
            if !texts {
                assert_eq!(addresses, MOST_MANAGEMENT_ADDRESSES);
            }
            net::send(&neighbours, &frame).expect("sent");
        }
        let mut told = 0;
        while told < MOST {
            let answered = reply(&mut connection);
            longest = longest.max(answered.json().len());
            told += facts(&answered).len();
        }
        assert_eq!(told, MOST, "every neighbour told once");
    }
    let mut held = peak(&child).expect("the engine serving");
    let began = Instant::now();
    let mut round = 2_u8;
    let mut rounds = 0_u32;
    let status = loop {
        if let Some(status) = child.try_wait().expect("asked") {
            break status;
        }
        assert!(
            began.elapsed() < Timeout::Answer.duration(),
            "the engine still serves {:?} after its replies were left unread: {rounds} rounds of \
             {MOST} frames sent, its address space at most {held} bytes",
            began.elapsed()
        );
        for index in 0..most {
            net::send(&neighbours, &fullest(index, round, round % 2 == 0).0).expect("sent");
        }
        rounds += 1;
        // Each round tells every neighbour otherwise than the one before.
        round = round.wrapping_add(1);
        if let Some(now) = peak(&child) {
            held = held.max(now);
        }
    };
    let said = engine_said(&mut child);
    assert_eq!(status.code(), Some(1), "{status:?}: {said}");
    assert!(said.contains("reads no more"), "{said}");
    println!(
        "the engine's address space at its peak: {} KiB; its longest reply {longest} bytes; \
         {rounds} rounds until it ended",
        held >> 10
    );
    assert!(
        held <= LIMITS.address_space / 2,
        "{held} bytes, above half the engine's limit"
    );
    drop(connection);
}

/// The engines' host of the namespace tests: systemd's part played by the
/// test -- each connection the reconciler makes accepted, and an engine,
/// the test's own program, started for it in a network namespace of its
/// own, as its unit's `PrivateNetwork=yes` starts it --, and the links'
/// sockets made as the machine makes them, in the reconciler's namespace.
struct Spawning {
    directory: std::path::PathBuf,
    engines: std::rc::Rc<std::cell::RefCell<Vec<Child>>>,
}

impl Spawning {
    /// The machine's host where the test plays no part of it: nothing at
    /// its places.
    fn machine(&self) -> Machine {
        Machine {
            socket: self.directory.join("unused"),
            keyring: self.directory.join("keyring"),
            notify: None,
        }
    }
}

impl Host for Spawning {
    fn connect(&mut self) -> Result<UnixStream, std::io::Error> {
        let (stream, child) = engine_accepted(&self.directory, Started::OwnNetwork);
        // Connected, so past its unshare: in a namespace that holds none of
        // the links it is to hear.
        let namespace = |process: &str| {
            std::fs::read_link(format!("/proc/{process}/ns/net")).expect("its network namespace")
        };
        assert_ne!(namespace(&child.id().to_string()), namespace("self"));
        self.engines.borrow_mut().push(child);
        Ok(stream)
    }

    fn socket(&mut self, slot: Slot, index: u32) -> Result<OwnedFd, Errno> {
        self.machine().socket(slot, index)
    }

    fn keyring(&mut self) -> Result<UnixStream, std::io::Error> {
        // The namespace tests dial no line, so ask no line's secret.
        self.machine().keyring()
    }

    fn keyring_watched(&mut self) -> Result<Box<dyn secret::Watch>, secret::Unwatched> {
        self.machine().keyring_watched()
    }

    fn line(
        &mut self,
        _: &str,
    ) -> Result<Box<dyn atomos_network_manager::hosting::line::Line>, Errno> {
        // The namespace tests dial no line: the build machines' kernels
        // have no PPP.
        Err(Errno::NOENT)
    }

    fn kept_line(
        &mut self,
        card: &str,
        _: OwnedFd,
        _: Option<(atomos_network_pppoe::Established, OwnedFd)>,
    ) -> Result<Box<dyn atomos_network_manager::hosting::line::Line>, Errno> {
        self.line(card)
    }

    fn keep(
        &mut self,
        _: &str,
        _: Option<std::os::fd::BorrowedFd<'_>>,
    ) -> Result<(), std::io::Error> {
        // No line, nothing of one kept.
        Ok(())
    }
}

/// The kernel as the reconciler's engines read it: `cards`, each by its
/// index, up.
fn kernel_of(cards: &[&str]) -> Observed {
    Observed {
        links: cards
            .iter()
            .map(|card| KernelLink {
                index: index_of(card),
                name: (*card).to_owned(),
                hardware: None,
                kind: KernelKind::Veth,
                master: None,
                parent: None,
                up: true,
                carrier: true,
                state: OperationalState::Up,
                multicast: true,
                medium: atomos_netlink::route::Medium::Shared,
                inet: None,
                port: None,
                address: None,
                permanent_address: None,
                bond_address: None,
            })
            .collect(),
        ..Observed::default()
    }
}

/// What `engines` heard until `enough` holds of it, each connection waited
/// on as the reconciler's loop waits, within [`Timeout::Answer`].
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn engines_heard_until(engines: &mut Engines, enough: impl Fn(&Heard) -> bool) -> Heard {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut heard = Heard::default();
    loop {
        let read = engines.read(Instant::now());
        heard.facts.extend(read.facts);
        heard.said.extend(read.said);
        if enough(&heard) {
            return heard;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "not heard within its timeout: {heard:?}");
        // A reply read whole and not yet taken is taken at once, as the
        // reconciler's loop takes it.
        if engines.ready() {
            continue;
        }
        // The engines' connections, until their next deadline -- a
        // restart, or a link's neighbours handed over a pace after the
        // last -- as the reconciler's loop waits on them.
        let wait = engines.due().map_or(left, |due| {
            due.saturating_duration_since(Instant::now()).min(left)
        });
        let watched = engines.watched();
        let mut ready: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events))
            .collect();
        let _ = poll(&mut ready, Some(&Timespec::from(wait)));
    }
}

/// Whether `heard` told the neighbour whose chassis's MAC address ends in
/// `chassis` present on `card`.
fn told_present(heard: &Heard, card: &str, chassis: u8) -> bool {
    heard.facts.iter().any(|fact| {
        matches!(fact, Fact::Neighbour { link, neighbour }
            if link.word() == card
                && neighbour.key.chassis_identifier == format!("0200000000{chassis:02x}"))
    })
}

/// Verifies: REQ-NET-809, REQ-NET-810, REQ-NET-10, REQ-PERM-267. Technique: scenario, state-transition. Oracle: observation.
///
/// The reconciler's engines on the kernel: an engine started for `a0`, the
/// one link that hears neighbours, in a network namespace of its own as its
/// unit starts it, its LLDP socket made, filtered and bound to `a0`'s card
/// by the reconciler in its own and handed beside its call -- a socket
/// keeps the namespace it was made in --; neighbours' frames on `a0`'s
/// wire to each of LLDP's three group addresses told as `a0`'s; a
/// neighbour's frame on `b0`'s wire, and frames on `a0`'s to a unicast
/// address and to another group of the bridges', never reaching it -- the
/// filter keeps them from its queue, so the engine never refuses one --;
/// the link gone ending the engine with 0 and taking
/// its neighbours away; and an engine killed said, its neighbours gone,
/// and another started after its wait that hears the link again.
fn a_reconciler_hosts_an_engine_that_hears_its_link_alone() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let children = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut engines = Engines::new(
        Box::new(Spawning {
            directory: directory.path().to_owned(),
            engines: std::rc::Rc::clone(&children),
        }),
        [name("a0")],
        [],
    );
    let both = kernel_of(&["a0", "b0"]);
    assert_eq!(engines.steer(&both, Instant::now()), Heard::default());
    assert_eq!(engines.serving(), [&name("a0")]);
    let a1 = lldp_socket("a1", Waiting::Blocks);
    let b1 = lldp_socket("b1", Waiting::Blocks);
    net::send(&b1, &announced_by(0x0b, 120)).expect("sent on b's wire");
    // Sent to `group`'s address by the chassis ending in `chassis`.
    let to = |group: [u8; 6], chassis: u8| {
        let mut frame = announced_by(chassis, 120);
        frame[..6].copy_from_slice(&group);
        frame
    };
    net::send(&a1, &to([0x02, 0, 0, 0, 0, 0x99], 0x0d)).expect("sent to no group");
    net::send(&a1, &to([0x01, 0x80, 0xc2, 0, 0, 0x02], 0x09)).expect("sent to another group");
    net::send(&a1, &to([0x01, 0x80, 0xc2, 0, 0, 0x03], 0x0c)).expect("sent to non-TPMR bridges");
    net::send(&a1, &to([0x01, 0x80, 0xc2, 0, 0, 0x00], 0x0e)).expect("sent to customer bridges");
    net::send(&a1, &announced(120)).expect("sent on a's wire");
    let heard = engines_heard_until(&mut engines, |heard| {
        [0x0a, 0x0c, 0x0e]
            .iter()
            .all(|chassis| told_present(heard, "a0", *chassis))
    });
    for never in [0x0b, 0x0d, 0x09] {
        assert!(!told_present(&heard, "a0", never), "{never}: {heard:?}");
    }
    assert_eq!(heard.said, Vec::new());
    // The link gone: its engine ends, and its neighbours with it, handed
    // over a pace after the last.
    let steered = engines.steer(&kernel_of(&["b0"]), Instant::now());
    assert_eq!(engines.serving().len(), 0);
    let gone = if steered.facts.is_empty() {
        engines_heard_until(&mut engines, |heard| !heard.facts.is_empty())
    } else {
        steered
    };
    assert_eq!(gone.facts.len(), 3, "{gone:?}");
    assert!(
        gone.facts
            .iter()
            .all(|fact| matches!(fact, Fact::NeighbourGone { link, .. } if link.word() == "a0")),
        "{gone:?}"
    );
    let mut first = children.borrow_mut().remove(0);
    let status = first.wait().expect("the engine ended");
    let said = engine_said(&mut first);
    assert_eq!(status.code(), Some(0), "{status:?}: {said}");
    assert!(said.contains("serving a0 confined"), "{said}");
    assert!(
        !said.contains("refused"),
        "the filter let a frame through: {said}"
    );
    // Back, and killed: said, its neighbour gone, another after its wait.
    engines.steer(&both, Instant::now());
    net::send(&a1, &announced(120)).expect("sent again");
    engines_heard_until(&mut engines, |heard| told_present(heard, "a0", 0x0a));
    let mut second = children.borrow_mut().remove(0);
    second.kill().expect("killed");
    second.wait().expect("ended");
    let ended = engines_heard_until(&mut engines, |heard| {
        !heard.said.is_empty() && !heard.facts.is_empty()
    });
    assert!(
        ended.said[0].0.2.starts_with("the engine of a0 ended") && ended.said[0].1 == name("a0"),
        "{ended:?}"
    );
    assert!(
        matches!(&ended.facts[..], [Fact::NeighbourGone { .. }]),
        "{ended:?}"
    );
    let due = engines.due().expect("a restart due");
    engines.steer(&both, due);
    net::send(&a1, &announced(120)).expect("sent once more");
    engines_heard_until(&mut engines, |heard| told_present(heard, "a0", 0x0a));
    drop(engines);
    let mut third = children.borrow_mut().remove(0);
    assert_eq!(third.wait().expect("ended").code(), Some(0));
}

/// Where the engine's list of system calls is kept, beside the crate.
const LIST_FILE: &str = "data/engine-system-calls";

/// Where the list of every call the engine makes from its start is kept,
/// beside the crate.
const START_FILE: &str = "data/engine-start-system-calls";

/// Every system call the engine makes from its start -- its program
/// loaded, its confinement laid, and then its list's -- as its trace shows
/// them, one name a line: what its unit's filter is held to allow. Traced
/// on the test's own program in the engine's mode, which connects to its
/// socket by path where systemd hands the program its connection, so that
/// `socket` and `connect` stand beside the program's own. Not compiled
/// into what the engine runs; its unit's oracle reads it.
const START_SYSTEM_CALLS: &str = include_str!("../data/engine-start-system-calls");

/// Verifies: REQ-NET-10, REQ-PERM-186, REQ-PERM-267. Technique: scenario.
/// Oracle: observation (the trace).
///
/// The engine's list is its trace (decision 0139): an engine traced by
/// `atomos_confinement::trace` as it serves -- its call, a neighbour told,
/// a frame refused, one too long, a neighbour's time to live passing, a
/// neighbour leaving, its connection's end -- made no call its list does
/// not hold once it confined itself, and the list holds no call without a
/// reason that the work did not make; and every call it made from its
/// program's start on -- started holding no capability, as its unit
/// starts it --, which its unit's filter is held to allow, is the start
/// list's. `ATOMOS_BLESS=1` writes both from the trace, keeping the
/// margins' reasons.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_engine_s_list_is_its_trace() {
    two_wires();
    let directory = atomos_testkit::shallow::directory("network-engine")
        .expect("a directory of the test's own");
    let path = directory.path().join("engine");
    let listener = UnixListener::bind(&path).expect("bound");
    let program = std::env::current_exe().expect("the test's own program");
    let arguments = [program.as_os_str()];
    let setting = std::ffi::OsString::from(format!("{ENGINE}={}", path.display()));
    // Nothing of the test's but where a measurement of coverage counts it
    // (LLVM's continuous mode, decision 0139, "Coverage").
    let profile = measured_for_coverage().then(|| {
        let mut variable = std::ffi::OsString::from("LLVM_PROFILE_FILE=");
        variable.extend(std::env::var_os("LLVM_PROFILE_FILE"));
        variable
    });
    let environment: Vec<&std::ffi::OsStr> = std::iter::once(setting.as_os_str())
        .chain(profile.as_deref())
        .collect();
    // Its standard streams nowhere: what it says on the journal's number
    // is a call of its list, wherever it goes.
    let nothing = std::fs::File::open("/dev/null").expect("/dev/null");
    let descriptors = [
        (nothing.as_fd(), 0),
        (nothing.as_fd(), 1),
        (nothing.as_fd(), 2),
    ];
    // The card's socket and the neighbour's, made while the test holds the
    // namespace's capabilities; then none held, so that the engine starts
    // as its unit starts it, with no capability to drop.
    let card = lldp_socket("a0", Waiting::Returns);
    let neighbour = lldp_socket("a1", Waiting::Blocks);
    let none = atomos_syscall::thread::CapabilitySet::empty();
    #[expect(
        clippy::disallowed_methods,
        reason = "the engine's trace taken with no capability to drop: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
    )]
    atomos_syscall::thread::set_capabilities(atomos_syscall::thread::CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .expect("the test's capabilities dropped");
    let traced = trace::traced(&atomos_confinement::launch::Program {
        path: &program,
        arguments: &arguments,
        descriptors: &descriptors,
        environment: &environment,
    })
    .expect("the engine traced");
    let (stream, _) = listener.accept().expect("its connection");
    let mut connection = Connection::new(stream, 64 * 1024, Descriptors::Refused);
    connection.send(
        &serve_call(&name("a0"), &[Slot::Neighbours], None).json(),
        vec![card],
    );
    assert!(connection.flush().expect("sent"));
    assert_eq!(
        facts(&reply(&mut connection)),
        Vec::<atomos_json::Value>::new()
    );
    net::send(&neighbour, &marked_frame(10, b"no LLDP data unit")).expect("sent");
    let mut long = marked_frame(12, b"");
    long.resize(2014, 0);
    net::send(&neighbour, &long).expect("sent");
    net::send(&neighbour, &announced_by(0x0b, 1)).expect("sent");
    net::send(&neighbour, &announced(120)).expect("sent");
    let mut told = 0;
    while told < 2 {
        told += facts(&reply(&mut connection)).len();
    }
    // The first neighbour's second passes; the other leaves.
    assert_eq!(facts(&reply(&mut connection)).len(), 1);
    net::send(&neighbour, &announced(0)).expect("the shutdown sent");
    assert_eq!(facts(&reply(&mut connection)).len(), 1);
    drop(connection);
    let trace = traced
        .finish(Timeout::Answer.duration())
        .expect("the trace");
    let made = trace.after_confinement().expect("its confined calls");
    assert!(!made.is_empty(), "no confinement in {:?}", trace.numbers());
    let started = from_its_start(&trace.numbers());
    // The list: every call the trace shows, the margin's kept with their
    // reasons -- the calls a run may make or not, as the connection's end
    // meets the engine reading or waiting. Alike where the file holds the
    // same calls, written as the engine's list is.
    let list = AllowList::read(SYSTEM_CALLS).expect("the list");
    atomos_testkit::golden::held_by(
        beside(LIST_FILE),
        list_text(&list.regenerated(&made), LIST_HEADING),
        |golden| {
            let text = std::str::from_utf8(golden).ok()?;
            let golden = AllowList::read(text).ok()?;
            let comparison = golden.compared(&made);
            Some(if !comparison.agrees() {
                Judged::Differs(format!(
                    "the engine made calls {LIST_FILE} does not hold: {:?}; and it holds calls \
                     the engine no longer made: {:?}",
                    call_words(&comparison.new),
                    call_words(&comparison.unused),
                ))
            } else if text != list_text(&golden, LIST_HEADING) {
                Judged::Differs(format!(
                    "{LIST_FILE} is not written as the engine's list is: under its heading, \
                     each restricted call's restriction above it"
                ))
            } else {
                Judged::Alike("the same calls, the margin's made or not".to_owned())
            })
        },
    );
    start_list_held(&started);
}

/// The start list held to the calls `started` made from the program's
/// start: it holds every one of them, and no other. A build measured for
/// coverage makes calls of LLVM's profile runtime before `main` (decision
/// 0139, "Coverage") which the program as shipped never makes, `getpid`
/// among them: there the trace is held to make every call listed, and the
/// plain run holds that it makes no other.
fn start_list_held(started: &[SystemCall]) {
    let measured = measured_for_coverage();
    let listed = start_listed(START_SYSTEM_CALLS);
    let made: BTreeSet<&str> = started
        .iter()
        .map(|call| call.word())
        .filter(|call| !measured || listed.contains(call))
        .collect();
    let mut lines: Vec<&str> = START_SYSTEM_CALLS
        .lines()
        .take_while(|line| line.starts_with('#'))
        .collect();
    lines.extend(&made);
    atomos_testkit::golden::held_by(
        beside(START_FILE),
        format!("{}\n", lines.join("\n")),
        |golden| {
            let listed = start_listed(std::str::from_utf8(golden).ok()?);
            let unlisted: Vec<&&str> = made.difference(&listed).collect();
            let unmade: Vec<&&str> = listed.difference(&made).collect();
            Some(if unlisted.is_empty() && unmade.is_empty() {
                Judged::Alike("the same calls".to_owned())
            } else {
                Judged::Differs(format!(
                    "the engine made calls from its start {START_FILE} does not hold: \
                     {unlisted:?}; and it holds calls the engine no longer made: {unmade:?}",
                ))
            })
        },
    );
}

/// The calls a start list holds: each line but its comments.
fn start_listed(text: &str) -> BTreeSet<&str> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::trim)
        .filter(|call| !call.is_empty())
        .collect()
}

/// The first lines of the engine's list: what it is, of which helper.
const LIST_HEADING: &str = "# The system calls a link's engine makes once it is confined, \
@generated from its trace (decision 0139; roadmap M21.6).
# A call with a reason after it is the margin, allowed though the trace need not show it.
";

/// The heading of a line's list, `data/engine-line-system-calls`.
const LINE_HEADING: &str =
    "# The calls a PPPoE line's engine makes beside data/engine-system-calls'
# (decision 0145, item 8): added to the engine's list only where its call
# hands it a line's three slots, so that an engine of a link's neighbours
# may make none of them. Each is a line engine's trace's, taken in a guest
# whose kernel has PPP (atomos-testkit's qemu::pppoe_line, 2026-12-30).
";

/// Each call the engine runs restricted, as its list says why above it:
/// the conditions themselves are the program's
/// (`engine::confinement::restrictions`), which the list's file never
/// holds.
const RESTRICTED: [(&str, &str); 5] = [
    (
        "fcntl",
        "fcntl runs only as F_GETFD (restricted to its second argument's value)",
    ),
    (
        "ioctl",
        "ioctl runs only as PPPIOCGIDLE on a line's unit (restricted to its number and its \
         request)",
    ),
    (
        "sendto",
        "sendto: a PPPoE line's frame sent on its discovery or session slot, by the card the \
         socket is bound to (restricted to their numbers, and to no address named)",
    ),
    (
        "sendmsg",
        "sendmsg: a reply sent on the connection alone (restricted to its number)",
    ),
    (
        "write",
        "write: a line said to the journal on the standard error alone (restricted to its \
         number)",
    ),
];

/// `list` as an engine's file holds it: its calls under `heading` -- the
/// engine's ([`LIST_HEADING`]) or a line's ([`LINE_HEADING`]) --, each
/// restricted call's restriction on the line above it ([`RESTRICTED`]).
fn list_text(list: &AllowList, heading: &str) -> String {
    let mut text = String::from(heading);
    for line in list
        .to_string()
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let call = line.split_whitespace().next();
        for (_, why) in RESTRICTED
            .iter()
            .filter(|(restricted, _)| call == Some(*restricted))
        {
            text.push_str("# ");
            text.push_str(why);
            text.push('\n');
        }
        text.push_str(line);
        text.push('\n');
    }
    text
}

/// Verifies: REQ-PERM-186. Technique: specification-based. Oracle: the
/// program's own restrictions.
///
/// The calls the engine's lists say are restricted are those a line's
/// engine restricts, each once, each said in the list that holds it; the
/// line's list is written as the engine's is, under its own heading.
fn the_list_says_the_restriction_of_every_call_the_engine_restricts() {
    let restricted: BTreeSet<&str> = restrictions(&Slot::LINE)
        .expect("the restrictions")
        .iter()
        .map(|restriction| restriction.call.word())
        .collect();
    let said: BTreeSet<&str> = RESTRICTED.iter().map(|(call, _)| *call).collect();
    assert_eq!(said, restricted);
    for (text, heading) in [
        (SYSTEM_CALLS, LIST_HEADING),
        (LINE_SYSTEM_CALLS, LINE_HEADING),
    ] {
        let list = AllowList::read(text).expect("the list");
        assert_eq!(text, list_text(&list, heading));
        for (call, why) in RESTRICTED {
            let listed = list.entries().iter().any(|entry| entry.call.word() == call);
            let above = format!("# {why}\n{call}");
            assert_eq!(
                text.contains(&above),
                listed,
                "{call} without its restriction"
            );
        }
    }
}

/// Whether this run is a build measured for coverage, whose processes count
/// where `LLVM_PROFILE_FILE` says.
fn measured_for_coverage() -> bool {
    std::env::var_os("LLVM_PROFILE_FILE").is_some()
}

/// The words of `calls`.
fn call_words(calls: &BTreeSet<SystemCall>) -> Vec<&'static str> {
    calls.iter().map(|call| call.word()).collect()
}

/// Where `file`, a path of the crate's, is.
fn beside(file: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(file)
}

/// The calls of a trace from the program's start on: from its last
/// `execve`, which systemd makes under the unit's filter as the tracer's
/// launcher does, each named.
fn from_its_start(numbers: &[i32]) -> Vec<SystemCall> {
    let named = |number: i32| {
        u32::try_from(number)
            .ok()
            .and_then(SystemCall::from_number)
            .unwrap_or_else(|| panic!("the call numbered {number} has no name"))
    };
    let start = numbers
        .iter()
        .rposition(|&number| named(number).word() == "execve")
        .expect("the program executed");
    numbers[start..]
        .iter()
        .map(|&number| named(number))
        .collect()
}

/// The tests, by name.
const TESTS: [(&str, fn()); 19] = [
    (
        "a_reconciler_hosts_an_engine_that_hears_its_link_alone",
        a_reconciler_hosts_an_engine_that_hears_its_link_alone,
    ),
    (
        "the_engine_s_list_is_its_trace",
        the_engine_s_list_is_its_trace,
    ),
    (
        "the_list_says_the_restriction_of_every_call_the_engine_restricts",
        the_list_says_the_restriction_of_every_call_the_engine_restricts,
    ),
    (
        "a_flood_of_frames_never_keeps_an_engine_from_answering",
        a_flood_of_frames_never_keeps_an_engine_from_answering,
    ),
    (
        "an_engine_holding_its_most_stays_below_half_its_address_space",
        an_engine_holding_its_most_stays_below_half_its_address_space,
    ),
    (
        "an_engine_ends_without_a_call_it_can_serve",
        an_engine_ends_without_a_call_it_can_serve,
    ),
    (
        "an_engine_ends_at_a_message_sent_with_its_call",
        an_engine_ends_at_a_message_sent_with_its_call,
    ),
    (
        "an_engine_that_cannot_read_its_line_s_password_refuses_its_call",
        an_engine_that_cannot_read_its_line_s_password_refuses_its_call,
    ),
    (
        "a_link_of_more_neighbours_than_the_table_holds_is_said_once",
        a_link_of_more_neighbours_than_the_table_holds_is_said_once,
    ),
    (
        "an_engine_tells_its_link_s_neighbours_until_its_connection_ends",
        an_engine_tells_its_link_s_neighbours_until_its_connection_ends,
    ),
    (
        "a_neighbour_is_gone_when_its_time_to_live_passes",
        a_neighbour_is_gone_when_its_time_to_live_passes,
    ),
    (
        "an_engine_refuses_a_call_whose_sockets_are_not_its_slots",
        an_engine_refuses_a_call_whose_sockets_are_not_its_slots,
    ),
    (
        "an_unconfined_packet_socket_sends_by_any_card_its_holder_names",
        an_unconfined_packet_socket_sends_by_any_card_its_holder_names,
    ),
    (
        "a_confined_engine_ends_at_every_way_its_slot_could_send",
        a_confined_engine_ends_at_every_way_its_slot_could_send,
    ),
    (
        "a_confined_engine_reads_its_slot_and_answers_on_its_connection",
        a_confined_engine_reads_its_slot_and_answers_on_its_connection,
    ),
    (
        "a_confined_line_engine_sends_by_its_card_alone_and_asks_its_unit_one_request",
        a_confined_line_engine_sends_by_its_card_alone_and_asks_its_unit_one_request,
    ),
    (
        "a_confined_engine_maps_no_memory_it_can_run_and_without_its_filter_the_kernel_does",
        a_confined_engine_maps_no_memory_it_can_run_and_without_its_filter_the_kernel_does,
    ),
    (
        "a_link_s_lldp_socket_reads_no_frame_tagged_for_a_vlan_its_card_does_not_carry",
        a_link_s_lldp_socket_reads_no_frame_tagged_for_a_vlan_its_card_does_not_carry,
    ),
    (
        "a_link_s_engine_tells_no_neighbour_tagged_for_a_vlan_its_card_does_not_carry",
        a_link_s_engine_tells_no_neighbour_tagged_for_a_vlan_its_card_does_not_carry,
    ),
];

fn main() -> ExitCode {
    if let Ok(socket) = std::env::var(ENGINE) {
        return engine(&socket);
    }
    if let Ok(attempted) = std::env::var(ATTEMPT) {
        let (what, laid) = attempted
            .split_once(' ')
            .expect("what and under which layers");
        attempt(what, laid);
    }
    if let Ok(name) = std::env::var(INSIDE) {
        let (_, inside) = TESTS
            .iter()
            .find(|(test, _)| *test == name)
            .expect("one of the tests");
        inside();
        return ExitCode::SUCCESS;
    }
    let trials = TESTS
        .iter()
        .map(|&(name, _)| Trial::test(name, move || in_namespace(name)))
        .collect();
    atomos_test_harness::main(Threads::Asked, |_| trials)
}
