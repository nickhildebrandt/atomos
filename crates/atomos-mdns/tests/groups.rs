// SPDX-License-Identifier: Apache-2.0

//! The browse of the mDNS groups, out of each network card: two responders
//! joined to the IPv4 group on the loopback, at a port of the test's --
//! never the network's 5353 --, asked out of it and out of a card no
//! machine has; a query that reaches no card, and no card to ask. And an
//! oracle, in a network namespace of its own: two cards, a responder of
//! each family on each, and the browse of every card, at the port of mDNS,
//! which finds all four. A process of its own, so that the datagrams of
//! these tests -- one for each card and family -- share their pace with
//! no other file's.

mod common;

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Instant;

use atomos_dns::message::{Message, TYPE_PTR};
use atomos_error::said;
use atomos_interface_name::InterfaceName;
use atomos_mdns::browse::{Browse, MULTICAST, MULTICAST_V6, Unasked, WINDOW};
use atomos_syscall_process::netdevice;
use atomos_testkit::timeout::Timeout;

use common::{Card, LOOPBACK, Responder, complete, question, reply, sent, uscan};

/// A card's index no machine has.
const ABSENT: u32 = 0x7fff_fff0;

#[test]
fn the_groups_are_asked_out_of_each_card_and_a_send_that_fails_is_passed_over() {
    // Two responders joined to the IPv4 group on the loopback, at a port the
    // kernel picks for the first: each answers one instance of its own.
    let group = SocketAddr::from((Ipv4Addr::new(224, 0, 0, 251), 0));
    let answering = |label: &'static str| {
        move |query: &Message, from: SocketAddr, socket: &UdpSocket| {
            sent(
                socket,
                &reply(
                    query,
                    complete(label, &format!("{label}.local"), 1),
                    Vec::new(),
                ),
                from,
            );
        }
    };
    let first = Responder::joined(group, LOOPBACK, answering("First"));
    let port = first.address.port();
    let second = Responder::joined(
        SocketAddr::from((Ipv4Addr::new(224, 0, 0, 251), port)),
        LOOPBACK,
        answering("Second"),
    );
    // A window no load runs a browse to while it ends for quiet (as
    // `tests/browse.rs` holds it).
    let window = Timeout::Answer.duration();
    let started = Instant::now();
    let found = Browse::new(vec![uscan()], window)
        .on(vec![LOOPBACK.index, ABSENT], port)
        .run()
        .unwrap_or_else(|error| panic!("the browse failed: {}", said(&error)));
    let took = started.elapsed();
    let heard = [first.ended(), second.ended()];
    let names: Vec<&str> = found
        .instances
        .iter()
        .map(|found| found.instance.as_str())
        .collect();
    assert_eq!(names, ["First", "Second"], "{found:?}");
    // Out of the loopback by IPv4 alone: IPv6's group is unreachable there,
    // and neither family's out of a card no machine has.
    assert_eq!(found.unsent, 3, "{found:?}");
    assert_eq!(found.passed_over, 0, "{found:?}");
    assert!(
        took < window,
        "ended for quiet, before its window: {took:?}"
    );
    for each in &heard {
        assert_eq!(each.len(), 1, "one query, one card: {each:?}");
        assert_eq!(each[0].0.questions, [question(&uscan(), TYPE_PTR)]);
    }
    assert_eq!(heard[0][0], heard[1][0], "the one query, heard by both");
}

#[test]
fn a_query_that_reaches_no_card_ends_the_browse_with_its_cause() {
    // The groups out of a card no machine has, which neither family's
    // socket takes.
    let error = Browse::new(vec![uscan()], WINDOW)
        .on(vec![ABSENT], 9)
        .run()
        .expect_err("no query sent");
    assert!(matches!(error, Unasked::Unsent { .. }), "{}", said(&error));
    let whole = said(&error);
    let message = "a query could not be sent: ";
    assert!(
        whole.starts_with(message) && whole.len() > message.len(),
        "the kernel's cause said with it: {whole}"
    );
}

#[test]
fn a_browse_with_no_card_to_ask_on_says_so() {
    let error = Browse::new(vec![uscan()], WINDOW)
        .on(Vec::new(), 9)
        .run()
        .expect_err("nothing to ask");
    assert!(matches!(error, Unasked::Unreachable), "{}", said(&error));
    assert_eq!(said(&error), "no network: no card carries multicast to one");
}

/// Set where the oracle runs inside its namespace.
const INSIDE: &str = "ATOMOS_MDNS_GROUPS_INSIDE";

/// The oracle's name, which it runs itself by inside the namespace.
const ORACLE: &str = "every_card_is_asked_by_both_families_and_each_answers";

#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn every_card_is_asked_by_both_families_and_each_answers() {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args(["unshare", "--user", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            ORACLE,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
    println!("{said}");
}

/// What runs as root of the namespace: the loopback up, two dummy cards
/// that carry multicast, each with an IPv4 address and an IPv6 one, a
/// responder of each family on each that answers only what came by its
/// card, each with an instance of its own; and the browse of every card,
/// at the port of mDNS -- the namespace's own -- which must find all four.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn inside() {
    let run = |arguments: &[&str]| {
        let out = atomos_testkit::run::command("ip")
            .args(arguments)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .expect("ip is installed");
        assert!(
            out.status.success(),
            "ip {arguments:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["link", "set", "lo", "up"]);
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket to ask by");
    let mut cards = Vec::new();
    for name in ["atomos0", "atomos1"] {
        run(&["link", "add", name, "type", "dummy"]);
        run(&["link", "set", name, "multicast", "on", "up"]);
        let card = InterfaceName::read(name.as_bytes()).expect("a card's name");
        let index = netdevice::name_to_index(&probe, &card)
            .unwrap_or_else(|error| panic!("{name}'s index: {}", said(&error)));
        let address = Ipv4Addr::new(10, 0, u8::try_from(index).expect("a card of few"), 1);
        run(&["address", "add", &format!("{address}/24"), "dev", name]);
        run(&[
            "address",
            "add",
            &format!("fd00:{index}::1/64"),
            "dev",
            name,
            "nodad",
        ]);
        cards.push((name, Card { index, address }));
    }
    let responders: Vec<Responder> = cards
        .iter()
        .flat_map(|(name, card)| {
            let card = *card;
            [(MULTICAST, "IPv4"), (MULTICAST_V6, "IPv6")].map(|(group, family)| {
                let label = format!("{family} on {name}");
                Responder::joined(group, card, move |query, from, socket| {
                    let by_card = match from {
                        SocketAddr::V4(from) => *from.ip() == card.address,
                        SocketAddr::V6(from) => from.scope_id() == card.index,
                    };
                    if by_card {
                        let host = format!("{}.local", label.replace(' ', "-"));
                        sent(
                            socket,
                            &reply(query, complete(&label, &host, 1), Vec::new()),
                            from,
                        );
                    }
                })
            })
        })
        .collect();
    let found = Browse::new(vec![uscan()], WINDOW * 2)
        .run()
        .unwrap_or_else(|error| panic!("the browse failed: {}", said(&error)));
    let heard: Vec<Vec<common::Heard>> = responders.into_iter().map(Responder::ended).collect();
    let names: Vec<&str> = found
        .instances
        .iter()
        .map(|found| found.instance.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "IPv4 on atomos0",
            "IPv4 on atomos1",
            "IPv6 on atomos0",
            "IPv6 on atomos1"
        ],
        "{found:?}\n{heard:?}"
    );
    assert_eq!((found.passed_over, found.unsent), (0, 0), "{found:?}");
    let sources: Vec<Vec<SocketAddr>> = heard
        .iter()
        .map(|each| each.iter().map(|(_, from)| *from).collect())
        .collect();
    println!("found {names:?}; each responder heard queries from {sources:?}");
}
