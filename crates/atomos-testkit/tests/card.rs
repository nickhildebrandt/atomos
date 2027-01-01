// SPDX-License-Identifier: Apache-2.0

//! The cards of a network of the test process's own, as
//! `atomos_testkit::card` makes them and waits for them: a wire's end
//! brought up first transmits once waited for, and the frame it sends then
//! arrives at the other end; a dummy card and a `WireGuard` card transmit in
//! the unknown state they keep; a card whose peer is down never transmits,
//! and the wait says the state it last saw; a card not there, a name taken
//! and a kind the kernel does not have are refused with the kernel's word.
//! Each test's cards are of names of its own: the tests share the network.

use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::Duration;

use atomos_netlink::attributes::Writer;
use atomos_netlink::route::{KernelKind, OperationalState, macvlan, vlan};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketAddrLink, SocketType, eth};
use atomos_syscall::time::Timespec;
use atomos_testkit::card::{self, Error};
use atomos_testkit::namespaces::Test;
use atomos_testkit::timeout::Timeout;

fn main() -> ExitCode {
    if let Some(named) = std::env::var_os(PART) {
        let part = Part::ALL
            .into_iter()
            .find(|part| named.to_str() == Some(part.name().as_str()))
            .expect("a part this program plays");
        return script(part);
    }
    atomos_testkit::network_namespace::administered(&[
        Test {
            name: "a_wire_s_end_brought_up_first_transmits_once_waited_for_and_its_frame_arrives",
            body: a_wire_s_end_brought_up_first_transmits_once_waited_for_and_its_frame_arrives,
        },
        Test {
            name: "a_dummy_and_a_wireguard_card_transmit_in_the_unknown_state_they_keep",
            body: a_dummy_and_a_wireguard_card_transmit_in_the_unknown_state_they_keep,
        },
        Test {
            name: "every_kind_the_rule_names_comes_to_transmit_in_the_state_its_driver_keeps",
            body: every_kind_the_rule_names_comes_to_transmit_in_the_state_its_driver_keeps,
        },
        Test {
            name: "a_card_whose_peer_is_down_never_transmits_and_the_wait_says_what_it_saw",
            body: a_card_whose_peer_is_down_never_transmits_and_the_wait_says_what_it_saw,
        },
        Test {
            name: "a_card_that_comes_to_transmit_while_it_is_waited_for_is_answered_by_its_announcement",
            body:
                a_card_that_comes_to_transmit_while_it_is_waited_for_is_answered_by_its_announcement,
        },
        Test {
            name: "a_card_not_there_a_name_taken_and_a_kind_unknown_are_refused",
            body: a_card_not_there_a_name_taken_and_a_kind_unknown_are_refused,
        },
        Test {
            name: "a_script_s_cards_are_waited_for_where_it_asks_and_it_is_answered",
            body: a_script_s_cards_are_waited_for_where_it_asks_and_it_is_answered,
        },
    ])
}

/// A packet socket of every protocol on the card `name`, whose calls do
/// not wait.
fn packet_socket(name: &str) -> (OwnedFd, SocketAddrLink) {
    let socket = net::socket(AddressFamily::PACKET, SocketType::RAW, Some(eth::ALL))
        .expect("a packet socket, with the namespace's CAP_NET_RAW");
    let index = card::observed(name).expect("the card").index;
    let link = SocketAddrLink::new(eth::ALL, index, [0xff; 6]);
    net::bind(&socket, &link).expect("bound to its card");
    atomos_syscall::fs::fcntl_setfl(&socket, atomos_syscall::fs::OFlags::NONBLOCK)
        .expect("made not to wait");
    (socket, link)
}

/// Verifies: REQ-NETLINK-9, STD-TEST-12. Technique: scenario. Oracle: observation.
/// The end brought up first is the one whose queue the kernel's link watch
/// gives: once [`card::transmitting`] has answered, it transmits as the
/// kernel says it, its state up, and a frame sent out of it arrives at the
/// other end -- the frame a test sends at once, never dropped.
#[expect(
    clippy::disallowed_methods,
    reason = "its test sends a frame out of one end of a wire (ci/raw-datagram-senders.tsv), and waits for it as a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_wire_s_end_brought_up_first_transmits_once_waited_for_and_its_frame_arrives() {
    card::wire("first0", "second0").expect("the wire made");
    for end in ["first0", "second0"] {
        card::up(end).expect("brought up");
    }
    let (hearing, _) = packet_socket("second0");
    card::transmitting("first0").expect("the first end transmits");
    let first = card::observed("first0").expect("the first end");
    assert_eq!(
        (first.kind.clone(), first.state, first.transmits()),
        (KernelKind::Veth, OperationalState::Up, true),
        "{first:?}"
    );
    let (sending, link) = packet_socket("first0");
    let mut frame = vec![0xff; 6];
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 0x88, 0xb5]);
    frame.extend_from_slice(b"one frame, sent once");
    net::sendto(&sending, &frame, &link).expect("sent");
    let mut watched = [PollFd::new(&hearing, PollFlags::IN)];
    let bound = Timespec::from(Timeout::Answer.duration());
    loop {
        assert_eq!(
            atomos_syscall::event::poll(&mut watched, Some(&bound)),
            Ok(1),
            "the frame never arrived"
        );
        let mut heard = vec![0; 2048];
        let (size, _) = net::recv(&hearing, &mut heard, RecvFlags::empty()).expect("a frame");
        // What else the namespace says on the wire -- a router
        // solicitation of IPv6 -- is passed over.
        if heard[..size] == frame[..] {
            break;
        }
    }
}

/// Verifies: REQ-NETLINK-9. Technique: partition. Oracle: specification.
/// The kernel's documentation (`operstates.rst`): a link whose driver sets
/// no state stays unknown, and is to be used; a dummy card and a
/// `WireGuard` card are such links, and transmit at once.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_dummy_and_a_wireguard_card_transmit_in_the_unknown_state_they_keep() {
    for (name, kind, read) in [
        ("dummy0", "dummy", KernelKind::Dummy),
        ("wireguard0", "wireguard", KernelKind::Wireguard),
    ] {
        card::made(name, kind)
            .and_then(|()| card::up(name))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        card::transmitting_within(name, Duration::ZERO)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let found = card::observed(name).expect("the card");
        assert_eq!(
            (found.kind.clone(), found.state, found.carrier),
            (read, OperationalState::Unknown, true),
            "{found:?}"
        );
    }
    // An address of each family, put on a card once, and what is sent to
    // it the moment it is there delivered here: of IPv6 too, whose local
    // route the kernel makes after the request was answered.
    for (address, length) in [("10.9.0.1", 24), ("fd00:9::1", 64)] {
        let address: std::net::IpAddr = address.parse().expect("an address");
        card::addressed("dummy0", address, length).expect("put on");
        let here = std::net::UdpSocket::bind((address, 0)).expect("bound to it");
        let sender = std::net::UdpSocket::bind((address, 0)).expect("a sender");
        let to = here.local_addr().expect("its port");
        assert_eq!(sender.send_to(b"here", to).expect("sent"), 4);
        let mut watched = [PollFd::new(&here, PollFlags::IN)];
        assert_eq!(
            atomos_syscall::event::poll(
                &mut watched,
                Some(&Timespec::from(Timeout::Answer.duration()))
            ),
            Ok(1),
            "nothing delivered to {address}"
        );
        let mut heard = [0_u8; 8];
        let (got, from) = here.recv_from(&mut heard).expect("delivered");
        assert_eq!(
            (&heard[..got], from),
            (&b"here"[..], sender.local_addr().expect("its port"))
        );
        let twice = card::addressed("dummy0", address, length).expect_err("there already");
        assert!(twice.why.contains("os error 17"), "{twice:?}");
    }
}

/// Verifies: REQ-NETLINK-9. Technique: scenario. Oracle: observation.
/// The kind table of the rule (`KernelKind::states_its_operation`), held
/// to real links made as a network makes them: a bridge with a port, a
/// bond with a member, and a VLAN device and a macvlan link each over a
/// wire's end and over a dummy card -- a lower card whose carrier was on
/// before they were made. Each comes to transmit, in the state its driver
/// keeps: up for a kind that states its operation, unknown for one that
/// keeps the state it was made in, its carrier on.
fn every_kind_the_rule_names_comes_to_transmit_in_the_state_its_driver_keeps() {
    let fine = |done: Result<(), Error>| {
        done.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    // The lower cards, transmitting before anything is made over them.
    fine(card::wire("lowerw0", "lowerw1"));
    fine(card::made("lowerd0", "dummy"));
    let lowers = ["lowerw0", "lowerw1", "lowerd0"];
    for lower in lowers {
        fine(card::up(lower));
    }
    for lower in lowers {
        fine(card::transmitting(lower));
    }
    // A bridge's port and a bond's member: a wire's end each, joined down.
    for (controller, kind, member, peer) in [
        ("bridge0", "bridge", "port0", "port1"),
        ("bond0", "bond", "member0", "member1"),
    ] {
        fine(card::made(controller, kind));
        fine(card::wire(member, peer));
        fine(card::attached(member, controller));
        for each in [peer, member, controller] {
            fine(card::up(each));
        }
    }
    // A VLAN device of id 5, and a macvlan link in bridge mode.
    let mut vlan_data = Writer::new();
    vlan_data.u16(vlan::ID, 5);
    let vlan_data = vlan_data.bytes().expect("written");
    let mut macvlan_data = Writer::new();
    macvlan_data.u32(macvlan::MODE, macvlan::BRIDGE);
    let macvlan_data = macvlan_data.bytes().expect("written");
    for (name, lower, kind, data) in [
        ("vlanw0", "lowerw0", "vlan", &vlan_data),
        ("vland0", "lowerd0", "vlan", &vlan_data),
        ("macw0", "lowerw0", "macvlan", &macvlan_data),
        ("macd0", "lowerd0", "macvlan", &macvlan_data),
    ] {
        fine(card::made_over(name, lower, kind, data));
        fine(card::up(name));
    }
    let mut seen = Vec::new();
    for name in ["bridge0", "bond0", "vlanw0", "vland0", "macw0", "macd0"] {
        let came = card::transmitting(name).map_err(|error| atomos_error::said(&error));
        let card = card::observed(name).expect("the card");
        let kept = if card.kind.states_its_operation() {
            OperationalState::Up
        } else {
            OperationalState::Unknown
        };
        seen.push((
            name,
            card.kind.clone(),
            card.state,
            card.carrier,
            came.clone(),
            came.is_ok() && card.state == kept && card.carrier,
        ));
    }
    assert!(
        seen.iter().all(|(.., held)| *held),
        "each kind as the rule names it: {seen:#?}"
    );
}

/// Verifies: REQ-NETLINK-9. Technique: partition. Oracle: observation.
/// A wire's end whose peer stays down has no carrier: it never transmits,
/// is not coming up, and the wait for it ends at its bound -- here none,
/// the card asked once -- saying the state it last saw.
fn a_card_whose_peer_is_down_never_transmits_and_the_wait_says_what_it_saw() {
    // A wire made with no peer named: the kernel names the peer itself and
    // leaves it down.
    card::made("lonely0", "veth")
        .and_then(|()| card::up("lonely0"))
        .expect("a wire's end, its peer down");
    let waited = card::transmitting_within("lonely0", Duration::ZERO).expect_err("never transmits");
    assert_eq!(
        (waited.card.as_str(), waited.step.as_str()),
        ("lonely0", "transmitting within 0ns"),
        "{waited:?}"
    );
    assert!(
        waited
            .why
            .starts_with("up, its carrier off, its operational state "),
        "{waited:?}"
    );
    let lonely = card::observed("lonely0").expect("the card");
    assert!(!lonely.transmits() && !lonely.coming_up(), "{lonely:?}");
}

/// Verifies: REQ-NETLINK-9. Technique: scenario. Oracle: observation.
/// A card that does not transmit when first asked -- a wire's end whose
/// peer is down -- and comes to while [`card::transmitting`] waits is
/// answered by the kernel's announcement of it, not by the wait's bound:
/// the peer is brought up only once the waiting thread sleeps on the
/// announcements, as its wait channel says, so that the first answer is
/// always "not yet".
fn a_card_that_comes_to_transmit_while_it_is_waited_for_is_answered_by_its_announcement() {
    card::wire("late0", "late1").expect("the wire made");
    card::up("late0").expect("brought up, its peer down");
    let (told, thread) = std::sync::mpsc::channel();
    let waiting = std::thread::spawn(move || {
        told.send(atomos_syscall::thread::gettid().expect("its ID"))
            .expect("told");
        card::transmitting("late0")
    });
    let thread = thread.recv().expect("its ID");
    let channel = format!("/proc/self/task/{}/wchan", thread.as_raw_nonzero());
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    // The waiting thread's wait channel names the kernel's poll once it
    // sleeps on the announcements; before, it asks the card.
    while !std::fs::read_to_string(&channel).is_ok_and(|said| said.contains("poll")) {
        assert!(
            std::time::Instant::now() < until && !waiting.is_finished(),
            "the waiting thread never slept on the announcements"
        );
        std::thread::yield_now();
    }
    card::up("late1").expect("the peer brought up");
    waiting
        .join()
        .expect("the waiting thread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let late = card::observed("late0").expect("the card");
    assert!(late.transmits(), "{late:?}");
}

/// Verifies: STD-TEST-12. Technique: partition. Oracle: specification.
/// What the kernel refuses is said with its word: a card not there
/// (`ENODEV`), a name taken (`EEXIST`) and a kind it has no driver for
/// (`EOPNOTSUPP`).
fn a_card_not_there_a_name_taken_and_a_kind_unknown_are_refused() {
    let absent = card::transmitting("absent0").expect_err("not there");
    assert_eq!(
        absent.to_string(),
        "the card absent0: its state asked: No such device (os error 19)"
    );
    for refused in [
        card::up("absent0"),
        card::addressed("absent0", "10.9.1.1".parse().expect("an address"), 24),
    ] {
        assert!(
            matches!(&refused, Err(Error { step, .. }) if step == "its state asked"),
            "{refused:?}"
        );
    }
    card::made("taken0", "dummy").expect("a dummy card");
    for refused in [
        card::made("taken0", "dummy"),
        card::wire("taken0", "taken1"),
    ] {
        assert!(
            matches!(&refused, Err(Error { card, step, why })
                if card == "taken0" && step == "made" && why.contains("os error 17")),
            "{refused:?}"
        );
    }
    let unknown = card::made("odd0", "atomos-none").expect_err("no such kind");
    assert!(unknown.why.contains("os error 95"), "{unknown:?}");
}

/// Verifies: STD-TEST-12. Technique: scenario. Oracle: specification.
/// A script that asks for its cards is answered once they transmit, and
/// goes on: what it says otherwise is its output, the line it asked by is
/// not, and its standard error is kept. A script that asks for a card not
/// there is ended with what it started, and the wait says why; one that
/// cannot be started is refused. The scripts are this test program, run
/// again in a part of its own ([`script`]).
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_script_s_cards_are_waited_for_where_it_asks_and_it_is_answered() {
    card::made("script0", "dummy")
        .and_then(|()| card::up("script0"))
        .expect("a card of the script's");
    let ran = card::scripted(&mut scripting(Part::Asks)).expect("the script ran");
    assert!(ran.status.success(), "{ran:?}");
    assert_eq!(
        (ran.stdout.as_slice(), ran.stderr.as_slice()),
        (&b"before\nafter\n"[..], &b"said\n"[..])
    );
    let absent = card::scripted(&mut scripting(Part::AsksForNone)).expect_err("no such card");
    let absent = atomos_error::said(&absent);
    assert!(
        absent.starts_with("the card absent2: its state asked:"),
        "{absent}"
    );
    // What a script that fails started ends with it: its group is ended.
    let noted = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("card-scripted-{}", std::process::id()));
    let failed =
        card::scripted(scripting(Part::Starts).env(NOTED, &noted)).expect_err("no such card");
    let failed = atomos_error::said(&failed);
    assert!(failed.starts_with("the card absent3:"), "{failed}");
    let started = std::fs::read_to_string(&noted).expect("the script noted what it started");
    std::fs::remove_file(&noted).expect("the note removed");
    let started = atomos_syscall_process::process::Pid::from_raw(
        started.trim().parse().expect("a process ID"),
    )
    .expect("a process ID above zero");
    // What it started ended: gone and reaped already -- its parent, the
    // script, ended too, and whoever took it over reaped it -- or a
    // descriptor of it, ready once it ended, within the bound. Its ID is
    // freed as it is reaped: asked meanwhile, the ID is there but names no
    // process any more, which pidfd_open(2) answers `EINVAL`, as it answers
    // an ID no process has `ESRCH` (the kernel's `pidfd_prepare`).
    let ended = match atomos_syscall::process::pidfd_open(
        started,
        atomos_syscall::process::PidfdFlags::empty(),
    ) {
        Err(atomos_syscall_process::Errno::SRCH | atomos_syscall_process::Errno::INVAL) => Ok(1),
        taken => {
            let process = taken.expect("a descriptor of what the script started");
            let mut ended = [PollFd::new(&process, PollFlags::IN)];
            atomos_syscall::event::poll(
                &mut ended,
                Some(&Timespec::from(Timeout::Answer.duration())),
            )
        }
    };
    assert_eq!(ended, Ok(1), "what the script started ended with it");
    let unstarted = card::scripted(&mut atomos_testkit::run::command("/atomos/no-such-program"))
        .expect_err("no such program");
    assert_eq!(unstarted.kind(), std::io::ErrorKind::NotFound);
}

/// Where this program runs as a part of a script's test, which one.
const PART: &str = "ATOMOS_TESTKIT_CARD_PART";

/// Where the part that starts a program notes its process ID.
const NOTED: &str = "ATOMOS_TESTKIT_CARD_NOTED";

/// The parts this program plays for [`a_script_s_cards_are_waited_for_where_it_asks_and_it_is_answered`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Says a line, asks for its cards, says another once answered, and
    /// one on its standard error.
    Asks,
    /// Asks for a card not there.
    AsksForNone,
    /// Starts [`Part::Holds`], notes its process ID, and asks for a card
    /// not there.
    Starts,
    /// Waits until it is ended.
    Holds,
}

impl Part {
    const ALL: [Self; 4] = [Self::Asks, Self::AsksForNone, Self::Starts, Self::Holds];

    fn name(self) -> String {
        format!("{self:?}")
    }
}

/// This program, run again as `part`.
fn scripting(part: Part) -> std::process::Command {
    let mut command =
        atomos_testkit::run::command(std::env::current_exe().expect("the test's own program"));
    command.env(PART, part.name());
    command
}

/// The part this program was run again as, played: what [`main`] does
/// before anything else, where it was.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn script(part: Part) -> ExitCode {
    use std::io::{BufRead as _, Write as _};
    let answered = || {
        let mut answer = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut answer)
            .expect("the answer read");
    };
    // The part's standard output and error, opened by their names: what
    // `card::scripted` reads, each line written whole at once.
    let stream = |number: u8| {
        std::fs::OpenOptions::new()
            .append(true)
            .open(format!("/proc/self/fd/{number}"))
            .expect("a standard stream")
    };
    let mut out = stream(1);
    match part {
        Part::Asks => {
            writeln!(out, "before\n{}script0 lo", card::ASKED).expect("said");
            answered();
            writeln!(out, "after").expect("said");
            writeln!(stream(2), "said").expect("said");
        }
        Part::AsksForNone => {
            writeln!(out, "{}absent2", card::ASKED).expect("said");
            answered();
            writeln!(out, "never").expect("said");
        }
        Part::Starts => {
            let holding = scripting(Part::Holds)
                .stdin(std::process::Stdio::null())
                .spawn()
                .expect("the holder started");
            let noted = std::env::var_os(NOTED).expect("where to note it");
            std::fs::write(noted, holding.id().to_string()).expect("noted");
            writeln!(out, "{}absent3", card::ASKED).expect("said");
            answered();
            drop(holding);
        }
        Part::Holds => {
            // No descriptor, no bound: a wait only a signal ends.
            let mut nothing: [PollFd<'_>; 0] = [];
            let _ = atomos_syscall::event::poll(&mut nothing, None);
        }
    }
    ExitCode::SUCCESS
}
