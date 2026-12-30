// SPDX-License-Identifier: Apache-2.0

//! The machine under test arrived on each wire before anything is asked of
//! it there: the prober's first pass, and the settling window after it,
//! count from a machine that is on the network -- never from the moment the
//! prober itself came up.
//!
//! A machine with a fixed address on a network the prober stands beside it
//! on -- at an address of its own, or as a client of the router another
//! machine of the project runs there -- is there once it answers for that
//! address on the wire, as the kernel of a neighbour finds it: by ARP, which
//! no firewall of the machine's filters. Before, the prober asked as soon as
//! it stood, and on a machine that took 95 s to give its card its address
//! (an encrypted pool and its vault before it) its window closed 150 ms
//! before the address was there:
//! the receiver of pushed versions, listening for three seconds already,
//! was found answering nowhere, and every claim that nothing answers --
//! ports closed, no echo -- held of a machine that was not there at all
//! (M0.58's review, H1, 2026-12-17).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_monotonic::Clock;

use super::crossing::received;
use super::dhcp::leases;
use super::{Address, PATIENCE, Side, Stand};
use crate::answer::output_within;

/// How often a machine not yet there is looked for again.
pub(super) const LOOKED_FOR: Duration = Duration::from_secs(1);

/// Each network whose machine is waited for, by name, and whether it has
/// arrived: looked at with `there` until each has, or until `within` has
/// passed since now. What did not arrive, by network, and why -- which every
/// claim asked there answers with, rather than with what an absent machine
/// seems to say.
pub(super) fn waited<'a>(
    networks: impl IntoIterator<Item = (&'a str, Option<Ipv4Addr>)>,
    mut there: impl FnMut(&str) -> bool,
    clock: &impl Clock,
    within: Duration,
) -> BTreeMap<String, String> {
    let until = clock.now() + within;
    let mut absent = BTreeMap::new();
    for (network, address) in networks {
        loop {
            if there(network) {
                break;
            }
            if clock.now() >= until {
                let at = address.map_or_else(String::new, |address| format!(" at {address}"));
                absent.insert(
                    network.to_owned(),
                    format!(
                        "the machine was not there{at} on {network} within {}s of the prober \
                         standing there",
                        within.as_secs()
                    ),
                );
                break;
            }
            clock.pause(LOOKED_FOR, atomos_monotonic::Pausing::RemoteBackoff);
        }
    }
    absent
}

/// Whether the machine has arrived where the prober stands on `side`, at
/// `address` where it is known there: on a network the prober runs, once
/// it has taken the address it is handed; beyond a provider, once anything
/// of its session arrived -- the provider puts nothing on the world's wire
/// until the session carries something, and a machine asks the world for a
/// name or the time within seconds of being on it; beside it at its fixed
/// address -- the prober at an address of its own, or a client of the
/// router another machine runs there -- once it answers ARP for it
/// ([`arping`]). Anywhere else, as a client the machine hands an address
/// to, or of a router that hands the machine its own -- found by its name
/// there, already there --, it is there once the prober has one: where
/// none came, the lease said the network absent already
/// ([`super::Prober::leased_by`]).
pub(super) fn arrived(side: &Side, address: Option<Ipv4Addr>) -> bool {
    match (side.stand, side.network.address) {
        (Stand::Server { .. }, _) => !std::fs::read_to_string(leases(&side.namespace))
            .unwrap_or_default()
            .trim()
            .is_empty(),
        (Stand::Beyond { .. }, _) => received(&side.namespace) > 0,
        (Stand::Beside { .. }, _) | (Stand::Leased, Address::Static { .. }) => {
            address.is_none_or(|address| {
                let argv = arping(&side.namespace, address);
                let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                output_within(&argv, PATIENCE).is_ok_and(|ran| ran.worked)
            })
        }
        _ => true,
    }
}

/// How a neighbour asks whether the machine is at `address` on the wire
/// in `namespace`: one ARP request, answered within a second -- busybox's
/// `arping`, which exits 0 on a reply.
pub(super) fn arping(namespace: &str, address: Ipv4Addr) -> Vec<String> {
    [
        "ip", "netns", "exec", namespace, "busybox", "arping", "-q", "-f", "-c", "1", "-w", "1",
        "-I", "wire",
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .chain([address.to_string()])
    .collect()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::Ipv4Addr;

    use atomos_monotonic::{Moved, Now as _};

    use super::super::{ARRIVING, Address, Internet, Network, Stand};
    use super::{LOOKED_FOR, Side, arping, arrived, waited};

    const MACHINE: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 20);

    #[test]
    fn the_machine_is_looked_for_until_it_is_there_and_no_longer() {
        // The lab's machine arrives on the fourth look, the office's at
        // once: each looked for until it is there, a second apart.
        let clock = Moved::new();
        let start = clock.now();
        let looked = RefCell::new(Vec::new());
        let absent = waited(
            [("lab", Some(MACHINE)), ("office", None)],
            |network| {
                looked.borrow_mut().push(network.to_owned());
                network == "office" || looked.borrow().len() == 4
            },
            &clock,
            ARRIVING,
        );
        assert!(absent.is_empty(), "{absent:?}");
        assert_eq!(looked.into_inner(), ["lab", "lab", "lab", "lab", "office"]);
        assert_eq!(clock.now() - start, LOOKED_FOR * 3);
    }

    #[test]
    fn a_machine_that_never_arrives_is_said_absent_once_the_time_is_over() {
        // The lab's never comes: looked for for the whole window, and said
        // absent with its address. The office's, looked for after the
        // window is over, is looked at once and found.
        let clock = Moved::new();
        let start = clock.now();
        let absent = waited(
            [("lab", Some(MACHINE)), ("office", None), ("shop", None)],
            |network| network == "office",
            &clock,
            LOOKED_FOR * 5,
        );
        assert_eq!(clock.now() - start, LOOKED_FOR * 5);
        assert_eq!(
            absent.get("lab").map(String::as_str),
            Some(
                "the machine was not there at 10.9.0.20 on lab within 5s of the prober standing there"
            )
        );
        assert!(!absent.contains_key("office"));
        // Without an address known, said without one.
        assert_eq!(
            absent.get("shop").map(String::as_str),
            Some("the machine was not there on shop within 5s of the prober standing there")
        );
    }

    #[test]
    fn a_machine_nothing_of_is_heard_has_not_arrived_wherever_the_prober_stands() {
        // In a namespace that is not there, as on a wire nothing arrived on:
        // no lease handed, nothing of a session received, no answer to ARP.
        // Where the prober is the machine's client, or knows no address of a
        // machine beside it -- at its own address or as a client of the
        // router another machine runs --, or found by its name the machine
        // the router handed an address, there is nothing to wait for.
        let side = |stand: Stand, address: Address| Side {
            network: Network {
                name: "lab".to_owned(),
                provider: false,
                address,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "atomos-test-nowhere".to_owned(),
            stand,
            named: None,
            another: None,
        };
        let own = Ipv4Addr::new(10, 9, 0, 254);
        let written = Address::Static {
            address: MACHINE,
            prefix: 24,
        };
        for (stand, on, address, there) in [
            (
                Stand::Server {
                    own,
                    target: MACHINE,
                    prefix: 24,
                },
                Address::Dhcp,
                Some(MACHINE),
                false,
            ),
            (
                Stand::Beyond {
                    own,
                    target: MACHINE,
                },
                Address::Dhcp,
                Some(MACHINE),
                false,
            ),
            (Stand::Beside { own }, written, Some(MACHINE), false),
            (Stand::Beside { own }, written, None, true),
            (Stand::Leased, written, Some(MACHINE), false),
            (Stand::Leased, Address::Dhcp, Some(MACHINE), true),
            (Stand::Leased, Address::Dhcp, None, true),
            (Stand::Client, Address::Dhcp, None, true),
        ] {
            assert_eq!(
                arrived(&side(stand, on), address),
                there,
                "{stand:?} on {on:?}"
            );
        }
    }

    #[test]
    fn the_machine_is_asked_for_by_arp_on_the_wire_of_its_network() {
        assert_eq!(
            arping("lab", MACHINE).join(" "),
            "ip netns exec lab busybox arping -q -f -c 1 -w 1 -I wire 10.9.0.20"
        );
    }
}
