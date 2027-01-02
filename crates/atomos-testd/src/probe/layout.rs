// SPDX-License-Identifier: Apache-2.0

//! How the prober stands on each network: the networks, the wires and the
//! networks another machine of the project runs, read as `atomos test` hands
//! them, and the plan of a side for each wire made of them.

use std::net::Ipv4Addr;

use atomos_ip_address::Prefix;
use atomos_test_answer::unescape;

use super::{
    Address, BEYOND, DIALLED, Internet, LEASED, Network, PROVIDING, Provided, Side, Stand, Wire,
};

/// The networks, as the file a test image carries says them.
///
/// # Errors
///
/// The first line that is not one, by its number.
pub(crate) fn networks(text: &str) -> Result<Vec<Network>, String> {
    let mut out = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(unescape).collect();
        let [
            name,
            role,
            address,
            vlan,
            internet,
            range,
            _socket,
            _tagged,
            subnet,
            priority,
        ] = &fields[..]
        else {
            return Err(format!(
                "networks, line {}: {} field(s), and a network is ten",
                index + 1,
                fields.len()
            ));
        };
        let bad = |what: &str| format!("networks, line {}: {what}", index + 1);
        // Its place among several ways out (Q-272): the test's to fail the
        // first of, and nothing the prober stands differently for.
        if priority != "-" && !priority.parse::<u8>().is_ok_and(|place| place > 0) {
            return Err(bad(&format!("{priority:?} is no place among ways out")));
        }
        out.push(Network {
            name: name.clone(),
            provider: match role.as_str() {
                "provider" => true,
                "consumer" => false,
                other => return Err(bad(&format!("{other:?} is no role"))),
            },
            address: match address.as_str() {
                "dhcp" => Address::Dhcp,
                "pppoe" => Address::Pppoe,
                written => {
                    let (address, prefix) = written
                        .split_once('/')
                        .and_then(|(address, prefix)| {
                            Some((address.parse().ok()?, prefix.parse().ok()?))
                        })
                        .filter(|(_, prefix): &(Ipv4Addr, u8)| *prefix <= 32)
                        .ok_or_else(|| bad(&format!("{written:?} is no address")))?;
                    Address::Static { address, prefix }
                }
            },
            vlan: match vlan.as_str() {
                "-" => None,
                id => Some(
                    id.parse()
                        .map_err(|_| bad(&format!("{id:?} is no VLAN id")))?,
                ),
            },
            internet: match internet.as_str() {
                "-" => Internet::None,
                "outbound" => Internet::Outbound,
                "exposed" => Internet::Exposed,
                other => return Err(bad(&format!("{other:?} is not what the internet is"))),
            },
            range: match range.as_str() {
                "-" => None,
                written => Some(
                    written
                        .split_once('-')
                        .and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)))
                        .ok_or_else(|| bad(&format!("{written:?} is no range")))?,
                ),
            },
            subnet: match subnet.as_str() {
                "-" => None,
                written => Some(
                    written
                        .split_once('/')
                        .and_then(|(first, prefix)| {
                            Some((first.parse().ok()?, prefix.parse().ok()?))
                        })
                        .filter(|(_, prefix): &(Ipv4Addr, u8)| (1..=30).contains(prefix))
                        .ok_or_else(|| bad(&format!("{written:?} is no network's range")))?,
                ),
            },
        });
    }
    Ok(out)
}

/// The wires: a line each, the network, the card's hardware address, and
/// `tagged` or `untagged`.
///
/// # Errors
///
/// The first line that is not one.
pub(crate) fn wires(text: &str) -> Result<Vec<Wire>, String> {
    let mut out = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(unescape).collect();
        let [network, mac, how] = &fields[..] else {
            return Err(format!(
                "wires, line {}: {} field(s), and a wire is a network, a hardware address \
                 and whether it is tagged",
                index + 1,
                fields.len()
            ));
        };
        out.push(Wire {
            network: network.clone(),
            mac: mac.to_ascii_lowercase(),
            tagged: match how.as_str() {
                "tagged" => true,
                "untagged" => false,
                other => {
                    return Err(format!(
                        "wires, line {}: {other:?} is neither tagged nor untagged",
                        index + 1
                    ));
                }
            },
        });
    }
    Ok(out)
}

/// How the prober stands on each wire.
///
/// # Errors
///
/// A wire on a network the machine does not declare.
pub(crate) fn plan(
    networks: &[Network],
    wires: &[Wire],
    provided: &[Provided],
) -> Result<Vec<Side>, String> {
    wires
        .iter()
        .enumerate()
        .map(|(index, wire)| {
            let network = networks
                .iter()
                .find(|network| network.name == wire.network)
                .ok_or_else(|| {
                    format!(
                        "a wire is on {:?}, which the machine does not declare",
                        wire.network
                    )
                })?;
            let handed = provided
                .iter()
                .find(|handed| handed.network == network.name);
            let named = handed.map(|handed| handed.found_by.clone());
            Ok(Side {
                network: network.clone(),
                wire: Some(wire.clone()),
                namespace: format!("probe{index}"),
                stand: match (&named, network.provider, network.address) {
                    (Some(_), false, Address::Dhcp) => Stand::Leased,
                    _ => stand(network, index),
                },
                named,
                another: handed.and_then(|handed| handed.another.clone()),
            })
        })
        .collect()
}

/// On a way out the machine is on at a fixed address, the prober stands as
/// the world at the router that address leaves through (Q-275): where the
/// machine sends what is for anywhere else.
pub(super) fn at_the_gateways(sides: &mut [Side], gateways: &[(String, Ipv4Addr)]) {
    for side in sides.iter_mut().filter(|side| side.network.way_out()) {
        if let (Address::Static { .. }, Some((_, gateway))) = (
            side.network.address,
            gateways
                .iter()
                .find(|(network, _)| *network == side.network.name),
        ) {
            side.stand = Stand::Beside { own: *gateway };
        }
    }
}

/// The networks another machine of the project runs, as `atomos test` hands
/// them: a network and the name the machine under test is answered by there
/// -- or, for a class's device, its card's hardware address there, and the
/// card of another device of its class beside it -- a line each.
///
/// # Errors
///
/// A line that is not two fields or three.
pub(crate) fn provided(text: &str) -> Result<Vec<Provided>, String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            match &fields[..] {
                [network, found_by, another @ ..] if another.len() <= 1 => Ok(Provided {
                    network: network.clone(),
                    found_by: found_by.clone(),
                    another: another.first().cloned(),
                }),
                _ => Err(format!(
                    "provided, line {}: {} field(s), and a network another machine runs is a \
                     network, a name or a card, and another device's card",
                    index + 1,
                    fields.len()
                )),
            }
        })
        .collect()
}

/// How the prober stands on a network: the `index`th wire.
fn stand(network: &Network, index: usize) -> Stand {
    match (network.provider, network.address) {
        (_, Address::Pppoe) => Stand::Beyond {
            own: BEYOND,
            target: DIALLED,
        },
        (true, Address::Static { .. }) if network.range.is_some() => Stand::Client,
        (_, Address::Static { address, prefix }) => beside(address, prefix, network.range).map_or(
            Stand::Not("the network has no address beside the machine's"),
            |own| Stand::Beside { own },
        ),
        (false, Address::Dhcp) if network.exposed() => Stand::Server {
            own: PROVIDING,
            target: LEASED,
            prefix: 24,
        },
        // Out of the range the network says it has: the router of
        // somebody else's that the prober stands for hands out of it, and
        // the machine accepts its inward services from it alone (Q-330).
        (false, Address::Dhcp) if network.subnet.is_some() => {
            let (first, prefix) = network.subnet.unwrap_or((Ipv4Addr::UNSPECIFIED, 24));
            let (base, last) = ends(first, prefix);
            let hosts = (last - base).saturating_sub(1);
            Stand::Server {
                own: Ipv4Addr::from(base + 1),
                target: Ipv4Addr::from(base + hosts.min(10)),
                prefix,
            }
        }
        (false, Address::Dhcp) => {
            // A network of its own for each wire the prober runs, out of the
            // way of anything a configuration is likely to declare.
            let third = u8::try_from(index).map_or(255, |index| 100u8.saturating_add(index));
            Stand::Server {
                own: Ipv4Addr::new(10, third, 0, 1),
                target: Ipv4Addr::new(10, third, 0, 10),
                prefix: 24,
            }
        }
        (true, Address::Dhcp) => Stand::Not("a network the machine runs has an address of its own"),
    }
}

/// An address in the network `address`/`prefix` that is neither the
/// machine's nor one it hands out: the highest host address there is that is
/// free.
fn beside(address: Ipv4Addr, prefix: u8, range: Option<(Ipv4Addr, Ipv4Addr)>) -> Option<Ipv4Addr> {
    free((address, prefix), &[address], range)
}

/// An address in the network of `address`/`prefix` that is none of
/// `taken` and none `range` hands out: the highest host address there is
/// that is free -- none in a network of two hosts or fewer.
pub(super) fn free(
    (address, prefix): (Ipv4Addr, u8),
    taken: &[Ipv4Addr],
    range: Option<(Ipv4Addr, Ipv4Addr)>,
) -> Option<Ipv4Addr> {
    if prefix > 30 {
        return None;
    }
    let (base, broadcast) = ends(address, prefix);
    let handed = |candidate: u32| {
        range.is_some_and(|(first, last)| (u32::from(first)..=u32::from(last)).contains(&candidate))
    };
    (base + 1..broadcast)
        .rev()
        .find(|candidate| !taken.contains(&Ipv4Addr::from(*candidate)) && !handed(*candidate))
        .map(Ipv4Addr::from)
}

/// The network an address with this prefix is in.
pub(super) fn network_of(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(ends(address, prefix).0)
}

/// The first and the last address of the network an address with this
/// prefix is in, by the one vocabulary's prefix (decision 0364): a prefix
/// longer than an address's is the address alone.
fn ends(address: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let link = Prefix::new(address.into(), prefix).unwrap_or(Prefix::host(address.into()));
    let number = |end| u32::try_from(atomos_ip_address::number(end)).unwrap_or(u32::MAX);
    (number(link.network().address()), number(link.last()))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{beside, networks, plan, wires};
    use crate::probe::tests::ROUTER;
    use crate::probe::{Address, Internet, Stand, Wire};

    #[test]
    fn the_networks_are_read_as_the_build_writes_them() {
        let read = networks(ROUTER).expect("read");
        assert_eq!(read.len(), 5);
        assert_eq!(read[0].address, Address::Dhcp);
        assert!(read[1].provider);
        assert_eq!(read[1].vlan, Some(10));
        assert_eq!(
            read[1].range,
            Some((
                Ipv4Addr::new(192, 168, 10, 100),
                Ipv4Addr::new(192, 168, 10, 200)
            ))
        );
        assert_eq!(read[4].address, Address::Pppoe);
        assert!(read[0].exposed() && read[0].way_out());
        assert!(!read[1].exposed() && !read[1].way_out());
        assert_eq!(read[0].subnet, None);
        // Behind somebody else's router, with the range it hands out of.
        let behind = networks("home\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0/24\t-\n")
            .expect("read");
        assert_eq!(behind[0].internet, Internet::Outbound);
        assert!(behind[0].way_out() && !behind[0].exposed());
        assert_eq!(behind[0].subnet, Some((Ipv4Addr::new(192, 168, 1, 0), 24)));
        for bad in [
            "a\tprovider\t10.0.0.1/24\t-\t-\t-\t-\t-",
            "a\trouter\t10.0.0.1/24\t-\t-\t-\t-\t-\t-\t-",
            "a\tprovider\t10.0.0.1/33\t-\t-\t-\t-\t-\t-\t-",
            "a\tprovider\t10.0.0.1/24\tten\t-\t-\t-\t-\t-\t-",
            "a\tprovider\t10.0.0.1/24\t-\t-\t10.0.0.5\t-\t-\t-\t-",
            "a\tconsumer\tdhcp\t-\tpublic\t-\t-\t-\t-\t-",
            "a\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0\t-",
            "a\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0/31\t-",
            "a\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\tfirst",
        ] {
            assert!(networks(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_wire_is_a_network_a_card_and_whether_it_is_tagged() {
        assert_eq!(
            wires("private\t52:54:00:AA:00:01\ttagged\n").expect("read"),
            [Wire {
                network: "private".to_owned(),
                mac: "52:54:00:aa:00:01".to_owned(),
                tagged: true
            }]
        );
        assert!(wires("private\t52:54:00:aa:00:01").is_err());
        assert!(wires("private\t52:54:00:aa:00:01\tmaybe").is_err());
    }

    #[test]
    fn the_prober_stands_on_each_network_as_the_network_is() {
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(
            &networks,
            &[
                wire("uplink"),
                wire("private"),
                wire("dmz"),
                wire("office"),
                wire("isp"),
            ],
            &[],
        )
        .expect("planned");
        // The world, on the exposed network the machine joins by DHCP: an
        // address nobody counts private, the machine handed the tenth.
        assert_eq!(
            sides[0].stand,
            Stand::Server {
                own: Ipv4Addr::new(198, 18, 0, 1),
                target: Ipv4Addr::new(198, 18, 0, 10),
                prefix: 24,
            }
        );
        assert_eq!(sides[0].target(), Some(Ipv4Addr::new(198, 18, 0, 10)));
        assert_eq!(sides[0].subnet().as_deref(), Some("198.18.0.0/24"));
        // And on one it joins by DHCP that is not the way out: a network of
        // its own, private as such a network is, one for each wire.
        let mut inner = networks[0].clone();
        inner.internet = Internet::None;
        assert_eq!(
            super::stand(&inner, 2),
            Stand::Server {
                own: Ipv4Addr::new(10, 102, 0, 1),
                target: Ipv4Addr::new(10, 102, 0, 10),
                prefix: 24,
            }
        );
        // On one the internet is behind and does not reach into: the router
        // of somebody else's, out of the range the network says it has --
        // the machine's tenth host, or its last where it has fewer.
        let mut behind = inner.clone();
        behind.internet = Internet::Outbound;
        behind.subnet = Some((Ipv4Addr::new(192, 168, 1, 0), 24));
        let stood = Stand::Server {
            own: Ipv4Addr::new(192, 168, 1, 1),
            target: Ipv4Addr::new(192, 168, 1, 10),
            prefix: 24,
        };
        assert_eq!(super::stand(&behind, 2), stood);
        behind.subnet = Some((Ipv4Addr::new(10, 0, 0, 8), 30));
        assert_eq!(
            super::stand(&behind, 2),
            Stand::Server {
                own: Ipv4Addr::new(10, 0, 0, 9),
                target: Ipv4Addr::new(10, 0, 0, 10),
                prefix: 30,
            }
        );
        let mut beside_it = sides[0].clone();
        beside_it.stand = stood;
        assert_eq!(beside_it.subnet().as_deref(), Some("192.168.1.0/24"));
        // A client where the machine hands out addresses.
        assert_eq!(sides[1].stand, Stand::Client);
        assert_eq!(sides[1].target(), Some(Ipv4Addr::new(192, 168, 10, 1)));
        assert_eq!(sides[1].subnet().as_deref(), Some("192.168.10.0/24"));
        // A neighbour where it does not: the highest address free.
        assert_eq!(
            sides[2].stand,
            Stand::Beside {
                own: Ipv4Addr::new(172, 16, 0, 14)
            }
        );
        assert_eq!(
            sides[3].stand,
            Stand::Beside {
                own: Ipv4Addr::new(10, 20, 255, 254)
            }
        );
        // Beyond the provider of a network the machine dials: the
        // specification's addresses, which the provider has too.
        assert_eq!(
            sides[4].stand,
            Stand::Beyond {
                own: Ipv4Addr::new(203, 0, 113, 254),
                target: Ipv4Addr::new(203, 0, 113, 2)
            }
        );
        assert_eq!(sides[4].target(), Some(Ipv4Addr::new(203, 0, 113, 2)));
        assert_eq!(sides[4].subnet().as_deref(), Some("203.0.113.0/24"));
        assert_ne!(sides[0].namespace, sides[1].namespace);
        // A wire on a network nobody declared is a mistake in the wiring.
        assert!(plan(&networks, &[wire("guests")], &[]).is_err());
    }

    #[test]
    fn at_a_fixed_public_address_the_prober_stands_at_the_router_it_leaves_through() {
        // Q-275: the world, where the machine sends what is for anywhere
        // else -- and only on a way out at a fixed address.
        let networks = networks(
            "uplink\tconsumer\t198.51.100.20/24\t-\texposed\t-\t-\t-\t-\t-\n\
             lan\tconsumer\t192.168.10.5/24\t-\t-\t-\t-\t-\t-\t-\n",
        )
        .expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let mut sides = plan(&networks, &[wire("uplink"), wire("lan")], &[]).expect("planned");
        let gateways = [
            ("uplink".to_owned(), Ipv4Addr::new(198, 51, 100, 1)),
            ("lan".to_owned(), Ipv4Addr::new(192, 168, 10, 1)),
        ];
        super::at_the_gateways(&mut sides, &gateways);
        assert_eq!(
            sides[0].stand,
            Stand::Beside {
                own: Ipv4Addr::new(198, 51, 100, 1)
            }
        );
        assert_eq!(
            sides[1].stand,
            Stand::Beside {
                own: Ipv4Addr::new(192, 168, 10, 254)
            },
            "not the world's on a network that is not the way out"
        );
    }

    #[test]
    fn on_a_network_another_machine_runs_the_prober_takes_a_lease_and_finds_the_machine() {
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let provided = super::provided("uplink\trouter\noffice\trouter\n").expect("read");
        let sides = plan(&networks, &[wire("uplink"), wire("office")], &provided).expect("planned");
        // Joined by DHCP: a lease from the network's provider, which answers
        // the machine's name -- whose address nobody knows before.
        assert_eq!(sides[0].stand, Stand::Leased);
        assert_eq!(sides[0].named.as_deref(), Some("router"));
        assert_eq!(sides[0].target(), None);
        // At an address of its own: beside it, as alone.
        assert!(
            matches!(sides[1].stand, Stand::Beside { .. }),
            "{:?}",
            sides[1].stand
        );
        let alone = plan(&networks, &[wire("uplink")], &[]).expect("planned");
        assert!(matches!(alone[0].stand, Stand::Server { .. }));
        assert!(super::provided("uplink\n").is_err());
        // A class's device, by its card, with another beside it.
        let class = super::provided("lan\t52:54:00:7a:10:02\t52:54:00:7a:10:03\n").expect("read");
        assert_eq!(class[0].found_by, "52:54:00:7a:10:02");
        assert_eq!(class[0].another.as_deref(), Some("52:54:00:7a:10:03"));
        assert!(super::provided("lan\ta\tb\tc\n").is_err());
    }

    #[test]
    fn a_neighbour_takes_neither_the_machine_s_address_nor_one_it_hands_out() {
        let machine = Ipv4Addr::new(192, 168, 1, 254);
        assert_eq!(
            beside(machine, 24, None),
            Some(Ipv4Addr::new(192, 168, 1, 253))
        );
        let range = Some((
            Ipv4Addr::new(192, 168, 1, 200),
            Ipv4Addr::new(192, 168, 1, 253),
        ));
        assert_eq!(
            beside(machine, 24, range),
            Some(Ipv4Addr::new(192, 168, 1, 199))
        );
        // Too small to stand beside.
        assert_eq!(beside(Ipv4Addr::new(10, 0, 0, 1), 31, None), None);
        assert_eq!(
            beside(Ipv4Addr::new(10, 0, 0, 1), 30, None),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The wires file says per wire whether the network is carried tagged or untagged
    /// (docs/boot/testd.md).
    ///
    /// The cases: the two words.
    ///
    /// Decided by: `untagged` reads as a wire not tagged.
    #[test]
    fn an_untagged_wire_is_read_as_not_tagged() {
        assert_eq!(
            wires("lan\t52:54:00:aa:00:02\tuntagged\n").expect("read"),
            [Wire {
                network: "lan".to_owned(),
                mac: "52:54:00:aa:00:02".to_owned(),
                tagged: false
            }]
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober stands at a way out's router only where the machine is on it at a fixed
    /// address and its router is known (Q-275).
    ///
    /// The cases: a way out the machine joins by DHCP and one at a fixed address whose router
    /// nobody named.
    ///
    /// Decided by: each keeps the stand `plan` gave it.
    #[test]
    fn a_way_out_without_a_known_router_keeps_its_stand() {
        let networks = networks(
            "uplink\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t-\n\
             wan\tconsumer\t198.51.100.20/24\t-\texposed\t-\t-\t-\t-\t-\n",
        )
        .expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let planned = plan(&networks, &[wire("uplink"), wire("wan")], &[]).expect("planned");
        let mut sides = planned.clone();
        super::at_the_gateways(
            &mut sides,
            &[("uplink".to_owned(), Ipv4Addr::new(198, 18, 0, 254))],
        );
        assert_eq!(sides, planned);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// On a network the machine runs it has an address of its own (the networks' format); one
    /// said to be run by DHCP is none the prober can stand on.
    ///
    /// The cases: the one combination the format does not make.
    ///
    /// Decided by: the prober does not stand there, and says why.
    #[test]
    fn a_network_the_machine_runs_by_dhcp_is_not_stood_on() {
        let mut run_by_dhcp = networks(ROUTER).expect("read")[1].clone();
        assert!(run_by_dhcp.provider);
        run_by_dhcp.address = Address::Dhcp;
        assert_eq!(
            super::stand(&run_by_dhcp, 1),
            Stand::Not("a network the machine runs has an address of its own")
        );
    }
}
