// SPDX-License-Identifier: Apache-2.0

//! The Network Monitor portal following the kernel: a card of the test's
//! own network namespace given an address and a default route, then
//! brought down, and the portal saying `changed` and answering the network
//! available, then not -- as a GLib program's
//! `g_network_monitor_get_network_available` in an environment follows a
//! link going down. The target is `harness = false`: its `main` enters a
//! network it administers before any thread is made
//! (`atomos_testkit::network_namespace::administered`), which libtest's
//! harness, starting its threads first, could not.

mod common;

use std::net::IpAddr;
use std::process::ExitCode;

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::Kind;
use atomos_dbus::value::Value;
use atomos_netlink::InfoKind;
use atomos_portal::network;
use atomos_testkit::card;
use atomos_testkit::network_namespace::Test;
use atomos_testkit::timeout::Timeout;

use common::bus::{Bus, PATIENCE};
use common::portal::{answer, call, directory, places, serving};

/// The card the test makes.
const CARD: &str = "uplink0";

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[Test {
        name: "the_network_is_available_while_a_default_route_leaves_by_a_card_that_is_up",
        body: the_network_is_available_while_a_default_route_leaves_by_a_card_that_is_up,
    }])
}

/// Waits for the portal's next `changed` on `client`.
fn network_changed(client: &mut Connection) {
    loop {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("`changed` in time");
        if message
            .member()
            .is_some_and(|member| **member == *"changed")
        {
            assert!(message.body().expect("a body").is_empty(), "no arguments");
            return;
        }
    }
}

/// Verifies: REQ-ENV-39. Technique: state transition -- no route, a
/// default route by a card that is up, its carrier taken and given back,
/// the card down. Oracle:
/// specification -- the Network Monitor portal (version 3): `changed` at
/// each change, the network available with a way out and its connectivity
/// "full network" (4), not without and "local only" (1); the kernel's
/// word whether an address on the card's network is reached.
fn the_network_is_available_while_a_default_route_leaves_by_a_card_that_is_up() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(network::INTERFACE.word())
        .and_then(|rule| rule.member("changed"))
        .expect("a rule");
    client.add_match(&rule, PATIENCE).expect("matched");
    let ask = |client: &mut Connection, member: &str| {
        answer(client, &call(network::INTERFACE, member, Vec::new()))
    };
    let reach = |client: &mut Connection, host: &str| {
        answer(
            client,
            &call(
                network::INTERFACE,
                "CanReach",
                vec![host.into(), 80_u32.into()],
            ),
        )
    };
    // The loopback alone: no way out.
    assert_eq!(ask(&mut client, "GetAvailable"), Value::Boolean(false));
    assert_eq!(ask(&mut client, "GetConnectivity"), Value::Uint32(1));
    assert_eq!(reach(&mut client, "192.0.2.9"), Value::Boolean(false));
    assert_eq!(reach(&mut client, "example.org"), Value::Boolean(false));
    card::made(CARD, InfoKind::Dummy).expect("made");
    card::up(CARD).expect("up");
    let address: IpAddr = "192.0.2.2".parse().expect("an address");
    card::addressed(CARD, address, 24).expect("addressed");
    card::routed(
        CARD,
        "0.0.0.0/0",
        Some("192.0.2.1".parse().expect("an address")),
    )
    .expect("routed");
    network_changed(&mut client);
    // Each announcement is told as it comes; the last state is the one
    // asked.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut client, "GetAvailable") != Value::Boolean(true) {
        assert!(std::time::Instant::now() < deadline, "available in time");
        network_changed(&mut client);
    }
    assert_eq!(ask(&mut client, "GetConnectivity"), Value::Uint32(4));
    assert_eq!(reach(&mut client, "192.0.2.9"), Value::Boolean(true));
    assert_eq!(reach(&mut client, "example.org"), Value::Boolean(true));
    // The cable pulled: the card stays up, its routes stay, marked
    // `linkdown`, and nothing is reached by them.
    card::carrier(CARD, false).expect("its carrier taken");
    network_changed(&mut client);
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut client, "GetAvailable") != Value::Boolean(false) {
        assert!(std::time::Instant::now() < deadline, "unavailable in time");
        network_changed(&mut client);
    }
    assert_eq!(reach(&mut client, "192.0.2.9"), Value::Boolean(false));
    card::carrier(CARD, true).expect("given its carrier");
    network_changed(&mut client);
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut client, "GetAvailable") != Value::Boolean(true) {
        assert!(std::time::Instant::now() < deadline, "available in time");
        network_changed(&mut client);
    }
    assert_eq!(reach(&mut client, "192.0.2.9"), Value::Boolean(true));
    // The link goes down: the kernel takes its routes away with it.
    card::down(CARD).expect("down");
    network_changed(&mut client);
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while ask(&mut client, "GetAvailable") != Value::Boolean(false) {
        assert!(std::time::Instant::now() < deadline, "unavailable in time");
        network_changed(&mut client);
    }
    assert_eq!(ask(&mut client, "GetConnectivity"), Value::Uint32(1));
    assert_eq!(reach(&mut client, "192.0.2.9"), Value::Boolean(false));
    bus.stop();
    portal.join().expect("the portal ended");
}
