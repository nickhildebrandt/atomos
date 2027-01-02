// SPDX-License-Identifier: Apache-2.0

//! A card that comes up while a browse runs, in a network of the test
//! process's own (`atomos_testkit::network_namespace::administered`): the
//! browse asks it once it transmits, and its query leaves it -- the frame
//! a card just brought up would have dropped, its send succeeding, had the
//! browse asked it as soon as it said `IFF_RUNNING`. A process of its own,
//! so that its datagrams share their pace with no other file's.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::sync::mpsc;

use atomos_error::said;
use atomos_mdns::browse::{Browse, MULTICAST};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketAddrLink, SocketType, eth};
use atomos_syscall::time::Timespec;
use atomos_testkit::card;
use atomos_testkit::namespaces::Test;
use atomos_testkit::timeout::Timeout;

use common::{Card, Responder, complete, reply, sent, uscan};

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[Test {
        name: "a_card_that_comes_up_while_a_browse_runs_is_asked_once_it_transmits",
        body: a_card_that_comes_up_while_a_browse_runs_is_asked_once_it_transmits,
    }])
}

/// The address of the card that comes up.
const LATE: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);

/// Whether `frame`, as a packet socket of every protocol reads it, is a
/// query of the browse's sent by IPv4 from `from` to the mDNS group's
/// port: an Ethernet header, IPv4 (`0x0800`) of UDP (17), to 224.0.0.251
/// and port 5353.
fn a_query_from(frame: &[u8], from: Ipv4Addr) -> bool {
    let Some(ip) = frame.get(14..) else {
        return false;
    };
    let header = usize::from(ip.first().map_or(0, |first| first & 0x0f)) * 4;
    frame.get(12..14) == Some(&[0x08, 0x00])
        && ip.get(9) == Some(&17)
        && ip.get(12..16) == Some(&from.octets())
        && ip.get(16..20) == Some(&[224, 0, 0, 251])
        && ip.get(header + 2..header + 4) == Some(&5353_u16.to_be_bytes())
}

/// Verifies: REQ-NETLINK-9. Technique: scenario. Oracle: observation.
/// A browse asks on the one card that transmits at its start; once its
/// first query is heard there, a wire is made and its end the browse is to
/// ask on is brought up first -- the end whose queue the kernel's link
/// watch gives, a moment after it says `IFF_RUNNING` --, its peer after
/// it. The browse hears the kernel announce the end, asks on it once it
/// transmits, and the query leaves it: a packet socket of the network sees
/// the frame. Before, the card it asked at its start is changed -- its MTU
/// set -- and the kernel's first announcement of it since, saying it
/// transmits, has the browse ask on it once more: a query leaves it again.
/// Only then is the first query answered, which lets the browse end for
/// quiet with the instance found.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_card_that_comes_up_while_a_browse_runs_is_asked_once_it_transmits() {
    // A wire's end carries multicast, as a dummy card does not; it is
    // waited for until it transmits, before the browse starts.
    card::wire("ready0", "echo0")
        .and_then(|()| card::addressed("ready0", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24))
        .and_then(|()| card::up("echo0"))
        .and_then(|()| card::up("ready0"))
        .and_then(|()| card::transmitting("ready0"))
        .and_then(|()| card::transmitting("echo0"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let ready = Card {
        index: card::observed("ready0").expect("the card").index,
        address: Ipv4Addr::new(10, 0, 0, 1),
    };
    let (heard, first_heard) = mpsc::channel();
    let (answer, answer_now) = mpsc::channel::<()>();
    let mut first = true;
    let responder = Responder::joined(MULTICAST, ready, move |query, from, socket| {
        // The first query is answered only once the late card's has left
        // it: until then nothing lets the browse end for quiet.
        if first {
            first = false;
            let _ = heard.send(());
            let _ = answer_now.recv_timeout(Timeout::Answer.duration());
        }
        sent(
            socket,
            &reply(query, complete("Ready", "ready.local", 1), Vec::new()),
            from,
        );
    });
    let browsing =
        std::thread::spawn(|| Browse::new(vec![uscan()], Timeout::Answer.duration()).run());
    first_heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("the browse asked on the card that transmits");
    // Every frame of the network, from before the late card comes up.
    let frames = net::socket(AddressFamily::PACKET, SocketType::RAW, Some(eth::ALL))
        .expect("a packet socket, with the namespace's CAP_NET_RAW");
    net::bind(&frames, &SocketAddrLink::new(eth::ALL, 0, [0; 6])).expect("every card's frames");
    let mut watched = [PollFd::new(&frames, PollFlags::IN)];
    let bound = Timespec::from(Timeout::Answer.duration());
    let mut frame = vec![0; 9_000];
    card::mtu("ready0", 1400).unwrap_or_else(|error| panic!("{}", said(&error)));
    loop {
        assert_eq!(
            atomos_syscall::event::poll(&mut watched, Some(&bound)),
            Ok(1),
            "no query left the card asked at the start once it was announced"
        );
        let size = net::recv(&frames, &mut frame, RecvFlags::empty())
            .expect("a frame")
            .length;
        if a_query_from(&frame[..size], Ipv4Addr::new(10, 0, 0, 1)) {
            break;
        }
    }
    card::wire("late1", "peer1")
        .and_then(|()| card::addressed("late1", IpAddr::V4(LATE), 24))
        .and_then(|()| card::addressed("peer1", IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)), 24))
        .and_then(|()| card::up("late1"))
        .and_then(|()| card::up("peer1"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    loop {
        assert_eq!(
            atomos_syscall::event::poll(&mut watched, Some(&bound)),
            Ok(1),
            "no query ever left the card that came up"
        );
        let size = net::recv(&frames, &mut frame, RecvFlags::empty())
            .expect("a frame")
            .length;
        if a_query_from(&frame[..size], LATE) {
            break;
        }
    }
    answer.send(()).expect("the responder waits");
    let found = browsing
        .join()
        .expect("the browse ran")
        .unwrap_or_else(|error| panic!("the browse failed: {}", said(&error)));
    let _ = responder.ended();
    let names: Vec<&str> = found
        .instances
        .iter()
        .map(|found| found.instance.as_str())
        .collect();
    assert_eq!(names, ["Ready"], "{found:?}");
}
