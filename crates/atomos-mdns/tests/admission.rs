// SPDX-License-Identifier: Apache-2.0

//! The admission's word on this machine's own addresses (M12.75), in a
//! network of the target's own (`atomos_testkit_network::network_namespace`,
//! CONTRIBUTING §5d rule 33): the loopback, and on it the addresses the
//! test gives the machine -- one IPv4 and one IPv6 address of the local
//! network, as a machine holds its card's. No route leads out of it, so the
//! machine's own addresses are the ones the test names, never one the
//! kernel's route to the world would show.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;

use atomos_mdns::admission::{admits, is_local, is_own};
use atomos_testkit_network::namespaces::Test;

/// The machine's own addresses in the test's network: a private IPv4
/// address (RFC 1918) and a unique local IPv6 one (RFC 4193), both of the
/// local network.
const OWN: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 168, 100, 15)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xdb8, 1, 0, 0, 0, 0, 0x15)),
];

/// `text` as an address, which it is.
fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// Requirement: this machine's own addresses are never reached through
/// what a browse found (M12.75). Technique: partitions -- the loopback,
/// the machine's addresses on the local network, and documentation's
/// addresses. Oracle: the addresses the test gave the machine's network,
/// and RFC 5737's and RFC 3849's ranges, which no machine holds.
fn this_machine_s_own_addresses_are_its_own_and_no_other_is() {
    assert!(is_own(address("127.0.0.1")));
    assert!(
        is_own(address("127.0.0.2")),
        "all of 127/8 is the loopback's"
    );
    for own in OWN {
        assert!(is_own(own), "{own}");
    }
    // Documentation's addresses (RFC 5737, RFC 3849) are nobody's.
    assert!(!is_own(address("192.0.2.1")));
    assert!(!is_own(address("2001:db8::1")));
}

/// Requirement: an admitted address is local and not the machine's own
/// (M12.75). Technique: partitions -- a public address, the loopback, a
/// local address nobody holds, and the machine's own local addresses.
/// Oracle: the rule as M12.75 states it, over the addresses the test gave
/// the machine's network.
fn an_address_is_admitted_where_it_is_local_and_not_the_machine_s_own() {
    assert!(!admits(address("8.8.8.8")), "public");
    assert!(!admits(address("127.0.0.1")), "the loopback");
    // Local addresses of the same networks as the machine's, which nobody
    // in the test's network holds.
    assert!(admits(address("192.168.100.16")), "local and nobody's");
    assert!(admits(address("fd00:db8::9")), "local and nobody's");
    for own in OWN {
        assert!(is_local(own), "{own} is of the local network");
        assert!(!admits(own), "the machine's own, {own}");
    }
}

fn main() -> ExitCode {
    atomos_testkit_network::network_namespace::run_holding(&[], &OWN, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "this_machine_s_own_addresses_are_its_own_and_no_other_is",
        body: this_machine_s_own_addresses_are_its_own_and_no_other_is,
    },
    Test {
        name: "an_address_is_admitted_where_it_is_local_and_not_the_machine_s_own",
        body: an_address_is_admitted_where_it_is_local_and_not_the_machine_s_own,
    },
];
