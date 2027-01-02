// SPDX-License-Identifier: Apache-2.0

//! A unit the boot waits for, and the network (REQ-UPDATE-242); what a
//! service may reach, and the families of sockets it may open by it.

use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::Prefix;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service, Stage};
use atomos_program_manifest::{Group, Network, ProgramManifest};

use crate::common::units::{directives, plain, plain_service, unit_of};

/// Verifies: REQ-UPDATE-242. Technique: scenario. Oracle: specification.
///
/// No unit `multi-user.target` waits for may wait for the network: the
/// refused form beside the form that mends it -- the unit module's
/// refusal, naming the service and the target, nothing written; the
/// mended unit written.
#[test]
fn a_service_the_boot_waits_for_and_ordered_after_the_network_is_refused() {
    let mut waiting = plain_service().at_boot(Stage::MultiUser, "an example");
    waiting.after = vec!["network-online.target".to_owned()];
    let mut rootfs = Rootfs::new();
    let refused = systemd::install(&mut rootfs, systemd::ID, &waiting).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains(
            "the thing service: it is wanted by multi-user.target, which waits for it, and \
             ordered after network-online.target"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(rootfs.read("/etc/systemd/system/thing.service").is_none());
    let unit = unit_of(&waiting.waited_for_by_no_target());
    assert!(unit.contains("\nDefaultDependencies=no\n"), "{unit}");
    assert!(
        unit.contains("\nAfter=basic.target network-online.target\n"),
        "{unit}"
    );
}

#[test]
fn a_service_that_reaches_nothing_gets_a_network_of_its_own() {
    let rendered = directives(&unit_of(&plain_service()));
    assert_eq!(
        rendered.get("PrivateNetwork").map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        rendered.get("RestrictAddressFamilies").map(String::as_str),
        Some("none"),
        "empty rather than absent: an absent directive allows everything"
    );
}

/// A local network, `10.0.0.0/8`, and a group, multicast DNS's.
const PRIVATE: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
const MDNS: Group = Group::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)));

#[test]
fn what_a_service_may_reach_decides_the_families_it_may_open() {
    for (network, families, private) in [
        (Network::None, "none", true),
        (Network::Unix, "AF_UNIX", true),
        (Network::Internet, "AF_UNIX AF_INET AF_INET6", false),
        // The network over IPv4 alone, as atomos's networks are (Q-570):
        // local sockets and IPv4's, in the machine's network namespace.
        (Network::Ipv4, "AF_UNIX AF_INET", false),
        // The machine's own interfaces, and no socket to reach anything on
        // them with (decision 0086).
        (Network::Interfaces, "none", false),
        // The kernel's tables over netlink, and systemd and the journal
        // told over local sockets, in the machine's own namespace: the
        // observer of the networks kept apart (roadmap M5.74).
        (Network::KernelAndUnix, "AF_UNIX AF_NETLINK", false),
        // The same and the links' frames, nothing over IP: the atomos
        // Network Manager's reconciler, which makes each link's packet
        // socket for that link's engine (decision 0139).
        (
            Network::KernelUnixAndFrames,
            "AF_UNIX AF_NETLINK AF_PACKET",
            false,
        ),
        // A resolver: IPv4 and the local sockets, and nothing of IPv6's,
        // which every machine has off as a stack.
        (Network::Ipv4, "AF_UNIX AF_INET", false),
        // The local networks, on the machine's own cards (decision 0224).
        (
            Network::Local {
                networks: &[PRIVATE],
                groups: &[],
            },
            "AF_UNIX AF_INET AF_INET6",
            false,
        ),
    ] {
        let rendered = directives(&unit_of(&Service::declared(plain().reaching(network))));
        assert_eq!(
            rendered.get("RestrictAddressFamilies").map(String::as_str),
            Some(families)
        );
        assert_eq!(
            rendered.contains_key("PrivateNetwork"),
            private,
            "{families}"
        );
    }
    // Netlink is the kernel's, beside whatever the network says: a service
    // that reaches nothing keeps its network of its own, and asks the kernel
    // of that one.
    for (network, families, private) in [
        (Network::None, "AF_NETLINK", true),
        (
            Network::Internet,
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            false,
        ),
        (Network::Ipv4, "AF_UNIX AF_INET AF_NETLINK", false),
        // The scan service's, whose browse asks glibc the interfaces'
        // names, which glibc asks the kernel over netlink.
        (
            Network::Local {
                networks: &[PRIVATE],
                groups: &[MDNS],
            },
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            false,
        ),
    ] {
        let service = Service::declared(ProgramManifest {
            families: vec![atomos_program_manifest::AddressFamily::Netlink],
            ..plain().reaching(network)
        });
        let rendered = directives(&unit_of(&service));
        assert_eq!(
            rendered.get("RestrictAddressFamilies").map(String::as_str),
            Some(families)
        );
        assert_eq!(rendered.contains_key("PrivateNetwork"), private);
    }
}
