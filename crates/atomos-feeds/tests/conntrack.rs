// SPDX-License-Identifier: Apache-2.0

//! The kernel's connection tracker, told to forget what a set holds
//! (decision 0092): in a user and network namespace of the test's own,
//! where it is root and the tracker is the namespace's, the test makes two
//! connections the tracker follows, forgets those to one network, and finds
//! the other still tracked -- the netlink conversation as a machine has it,
//! against the kernel the tests run on.

use std::net::{Ipv4Addr, UdpSocket};

use atomos_feeds::conntrack::forget;
use atomos_feeds::networks::cover;

/// Set where the test runs inside its namespace.
const INSIDE: &str = "ATOMOS_FEEDS_CONNTRACK_INSIDE";

/// The test's name, which it runs itself by inside the namespace.
const NAME: &str = "the_connections_to_a_set_s_networks_are_forgotten_and_the_rest_kept";

/// Verifies: REQ-NETLINK-7. Technique: scenario. Oracle: observation.
#[test]
fn the_connections_to_a_set_s_networks_are_forgotten_and_the_rest_kept() {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(INSIDE, "1")
        // `timeout` ends it within 90 s, past the testkit's strictest bound.
        .timeout(atomos_testkit::timeout::Timeout::Boot)
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// What runs as root of the namespace: the loopback up with two addresses
/// of documentation's, a ruleset that has the tracker follow what leaves,
/// two conversations, and the tracker told.
fn inside() {
    let run = |program: &str, arguments: &[&str]| {
        let out = atomos_testkit::run::command(program)
            .args(arguments)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .expect("ip and nft are installed");
        assert!(
            out.status.success(),
            "{program} {arguments:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    run("ip", &["address", "add", "198.51.100.7/32", "dev", "lo"]);
    run(
        "nft",
        &[
            "add table inet tracked; add chain inet tracked leaving { type filter hook output \
           priority 0; }; add rule inet tracked leaving ct state new counter",
        ],
    );
    let send = |from: Ipv4Addr, to: Ipv4Addr| {
        let socket = UdpSocket::bind((from, 0)).expect("bound");
        socket.send_to(b"hello", (to, 9)).expect("sent");
    };
    send(Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(198, 51, 100, 7));
    send(Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 0, 0, 2));
    let listed = cover([(
        Ipv4Addr::new(198, 51, 100, 0),
        Ipv4Addr::new(198, 51, 100, 255),
    )]);
    assert_eq!(forget(&listed).expect("the tracker answers"), 1);
    // Forgotten: asked again, there is nothing of it.
    assert_eq!(forget(&listed).expect("the tracker answers"), 0);
    // The other conversation is tracked still, and is found by its sender.
    let loopback = cover([(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)]);
    assert_eq!(forget(&loopback).expect("the tracker answers"), 1);
}
