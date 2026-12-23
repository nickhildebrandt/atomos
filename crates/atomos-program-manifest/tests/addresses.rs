// SPDX-License-Identifier: Apache-2.0

//! The addresses a reach is held to: a network by its prefix and a
//! multicast group, each made only where it is read as what it says, and a
//! network holding its own addresses alone.

use std::net::IpAddr;
use std::str::FromStr as _;

use atomos_program_manifest::{Group, Prefix};

/// Requirement: a prefix as long as its address is that address alone,
/// and a network holds no address of the other family. Technique:
/// boundary -- the longest prefix of each family, and the address
/// beside it -- and partition by family. Oracle: specification, RFC
/// 4632 section 3.1 and RFC 4291 section 2.3.
#[test]
fn a_prefix_holds_its_own_bits_alone_and_no_address_of_the_other_family() {
    let one =
        |address: &str, length| Prefix::new(IpAddr::from_str(address).expect("an address"), length);
    let host = one("192.168.1.20", 32);
    assert_eq!(host.to_string(), "192.168.1.20/32");
    assert!(host.contains(IpAddr::from_str("192.168.1.20").expect("an address")));
    assert!(!host.contains(IpAddr::from_str("192.168.1.21").expect("an address")));
    let host = one("fd00::5", 128);
    assert_eq!(host.to_string(), "fd00::5/128");
    assert!(host.contains(IpAddr::from_str("fd00::5").expect("an address")));
    assert!(!host.contains(IpAddr::from_str("fd00::4").expect("an address")));
    // The shortest prefix there is: half of every address of its family.
    let half = one("128.0.0.0", 1);
    assert!(half.contains(IpAddr::from_str("255.255.255.255").expect("an address")));
    assert!(!half.contains(IpAddr::from_str("127.255.255.255").expect("an address")));
    // `::ffff:10.0.0.1` is IPv6's, whatever IPv4 address it carries.
    let private = one("10.0.0.0", 8);
    assert!(!private.contains(IpAddr::from_str("::ffff:10.0.0.1").expect("an address")));
    assert!(!one("::", 1).contains(IpAddr::from_str("0.0.0.1").expect("an address")));
}

/// Requirement: no prefix is made that systemd or nftables would read
/// as another network, or as every address. Technique: boundary -- a
/// length of nought, one past each family's bits, and the last bit past
/// a prefix set. Oracle: specification, RFC 4632 section 3.1 and RFC
/// 4291 section 2.3; the panic is the compiler's error in a constant,
/// which `Prefix`'s `compile_fail` examples show.
#[test]
fn a_prefix_that_would_be_read_otherwise_is_never_made() {
    for (address, length, said) in [
        ("10.0.0.0", 0, "a prefix of no bits holds every address"),
        ("::", 0, "a prefix of no bits holds every address"),
        ("10.0.0.0", 33, "at most as long as its address"),
        ("fc00::", 129, "at most as long as its address"),
        ("10.0.0.1", 8, "sets no bit past its prefix"),
        ("10.0.0.1", 31, "sets no bit past its prefix"),
        ("fc00::1", 7, "sets no bit past its prefix"),
    ] {
        let address = IpAddr::from_str(address).expect("an address");
        let refused =
            std::panic::catch_unwind(|| Prefix::new(address, length)).expect_err("no prefix");
        let refused = refused.downcast_ref::<&str>().copied().expect("a message");
        assert!(refused.contains(said), "{address}/{length}: {refused}");
    }
}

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
