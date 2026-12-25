// SPDX-License-Identifier: Apache-2.0

//! The multicast groups a reach is held to, each made only where it is read
//! as what it says. The networks beside them are atomos-ip-address's
//! prefixes, held by its own tests.

use std::net::IpAddr;
use std::str::FromStr as _;

use atomos_program_manifest::Group;

/// Requirement: no group is made of an address that is no multicast
/// one. Technique: boundary -- the last address before and the first
/// after each family's multicast range. Oracle: specification, RFC 5771
/// section 3 and RFC 4291 section 2.7.
#[test]
fn a_group_is_a_multicast_address_and_nothing_else() {
    for group in ["224.0.0.0", "239.255.255.255", "ff00::"] {
        let address = IpAddr::from_str(group).expect("an address");
        assert_eq!(Group::new(address).address(), address);
    }
    for address in [
        "223.255.255.255",
        "240.0.0.0",
        "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        let address = IpAddr::from_str(address).expect("an address");
        let refused = std::panic::catch_unwind(|| Group::new(address)).expect_err("no group");
        assert_eq!(
            refused.downcast_ref::<&str>().copied(),
            Some("a group's address is a multicast address"),
            "{address}"
        );
    }
}
