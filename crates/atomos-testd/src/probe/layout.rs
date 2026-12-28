// SPDX-License-Identifier: Apache-2.0

//! How the prober stands on each network: the networks, the wires and the
//! networks another machine of the project runs, read as `atomos test` hands
//! them, and the plan of a side for each wire made of them.

use std::net::Ipv4Addr;

use atomos_ip_address::Prefix;

use super::{
    Address, BEYOND, DIALLED, Internet, LEASED, Network, PROVIDING, Provided, Side, Stand, Wire,
};
use crate::claim::unescape;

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
                    let (address, prefix) = with_prefix(written)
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
                    self::range(written).ok_or_else(|| bad(&format!("{written:?} is no range")))?,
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

/// How the prober stands on each wire, from what the test boots: the
/// networks another machine booted beside runs, `provided`, and each way out
/// the machine is on at a fixed address with the router it leaves through,
/// `gateways` (Q-275) -- the world's [`super::world::Beyond::gateways`].
///
/// # Errors
///
/// A wire on a network the machine does not declare.
pub(crate) fn plan(
    networks: &[Network],
    wires: &[Wire],
    provided: &[Provided],
    gateways: &[(String, Ipv4Addr)],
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
            let gateway = gateways
                .iter()
                .find(|(on, _)| *on == network.name)
                .map(|(_, router)| *router);
            Ok(Side {
                network: network.clone(),
                wire: Some(wire.clone()),
                namespace: format!("probe{index}"),
                stand: stood(network, index, handed, gateway),
                named: handed.map(|handed| handed.found_by.clone()),
                another: handed.and_then(|handed| handed.another.clone()),
            })
        })
        .collect()
}

/// How the prober stands on the `index`th wire's network, which `handed`
/// says another machine booted beside runs, or nobody does, and which leaves
/// for anywhere else through `gateway`, where the machine is on it at a
/// fixed address.
///
/// - **Where a machine beside runs it**, that machine is its router and the
///   prober one of its clients: it takes an address from it where it hands
///   them out -- whatever address the machine under test has there -- and
///   stands beside the machine at a static address of its own where it hands
///   out none, the highest free that is neither the machine's, nor the
///   router's, nor one another machine beside is written with there. It
///   never stands at the router's address, which the router then could not
///   take.
/// - **Where nobody beside runs a way out** the machine is on at a fixed
///   address, it stands as the world at the router that address leaves
///   through (Q-275): where the machine sends what is for anywhere else.
/// - **Elsewhere** as the network asks of whoever is the other end of the
///   wire ([`stand`]).
fn stood(
    network: &Network,
    index: usize,
    handed: Option<&Provided>,
    gateway: Option<Ipv4Addr>,
) -> Stand {
    match (handed, network.provider, network.address) {
        (Some(_), false, Address::Dhcp) => Stand::Leased,
        (Some(handed), false, Address::Static { .. }) if handed.hands_out => Stand::Leased,
        (Some(handed), false, Address::Static { address, prefix }) => {
            let taken: Vec<Ipv4Addr> = std::iter::once(handed.router)
                .chain(handed.taken.iter().copied())
                .collect();
            beside(address, prefix, network.range, &taken).map_or(
                Stand::Not("the network has no address beside the machine's and its neighbours'"),
                |own| Stand::Beside { own },
            )
        }
        (None, _, Address::Static { .. }) if network.way_out() => {
            gateway.map_or_else(|| stand(network, index), |own| Stand::Beside { own })
        }
        _ => stand(network, index),
    }
}

/// The networks another machine of the project runs, as `atomos test` hands
/// them, a line each: the network; the name the machine under test is
/// answered by there -- or, for a class's machine, its card's hardware
/// address there; the card of another machine of its class beside it, or
/// `-`; the address of the machine that runs it, with its prefix length; the
/// first and the last address it hands out there, or `-` where it hands out
/// none; and the addresses the project's other machines beside are written
/// with there, a comma between, or `-`.
///
/// # Errors
///
/// A line that is not six fields, or whose addresses or range are none.
pub(crate) fn provided(text: &str) -> Result<Vec<Provided>, String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            let [network, found_by, another, router, handed_out, others] = &fields[..] else {
                return Err(format!(
                    "provided, line {}: {} field(s), and a network another machine runs is \
                     six: the network, a name or a card, another machine's card or -, its \
                     router's address, the range it hands out or -, and the other machines' \
                     addresses there or -",
                    index + 1,
                    fields.len()
                ));
            };
            let bad = |what: &str| format!("provided, line {}: {what}", index + 1);
            let Some((router, _)) = with_prefix(router) else {
                return Err(bad(&format!("{router:?} is no address with a prefix")));
            };
            let hands_out = match handed_out.as_str() {
                "-" => false,
                written if range(written).is_some() => true,
                written => return Err(bad(&format!("{written:?} is no range"))),
            };
            let taken = match others.as_str() {
                "-" => Vec::new(),
                written => written
                    .split(',')
                    .map(|address| {
                        address
                            .parse()
                            .map_err(|_| bad(&format!("{address:?} is no address")))
                    })
                    .collect::<Result<_, _>>()?,
            };
            Ok(Provided {
                network: network.clone(),
                found_by: found_by.clone(),
                another: (another != "-").then(|| another.clone()),
                router,
                hands_out,
                taken,
            })
        })
        .collect()
}

/// An address with its prefix length, as `192.168.10.1/24` writes it.
fn with_prefix(written: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = written.split_once('/')?;
    Some((address.parse().ok()?, prefix.parse().ok()?)).filter(|(_, prefix)| *prefix <= 32)
}

/// The first and the last address of a range, as
/// `192.168.10.100-192.168.10.200` writes it.
fn range(written: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (first, last) = written.split_once('-')?;
    Some((first.parse().ok()?, last.parse().ok()?))
}

/// How the prober stands on a network: the `index`th wire.
fn stand(network: &Network, index: usize) -> Stand {
    match (network.provider, network.address) {
        (_, Address::Pppoe) => Stand::Beyond {
            own: BEYOND,
            target: DIALLED,
        },
        (true, Address::Static { .. }) if network.range.is_some() => Stand::Client,
        (_, Address::Static { address, prefix }) => beside(address, prefix, network.range, &[])
            .map_or(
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
/// machine's, nor one it hands out, nor one `taken` by another machine there
/// -- the router's that runs the network where another machine does, and
/// any other's beside: the highest host address there is that is free.
fn beside(
    address: Ipv4Addr,
    prefix: u8,
    range: Option<(Ipv4Addr, Ipv4Addr)>,
    taken: &[Ipv4Addr],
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
        .find(|candidate| {
            *candidate != u32::from(address)
                && !taken.contains(&Ipv4Addr::from(*candidate))
                && !handed(*candidate)
        })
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
        assert!(plan(&networks, &[wire("guests")], &[], &[]).is_err());
    }

    /// Verifies: REQ-TEST-899. Technique: partition. Oracle: specification.
    #[test]
    fn at_a_fixed_public_address_the_prober_stands_at_the_router_it_leaves_through() {
        // Q-275: the world, where the machine sends what is for anywhere
        // else -- and only on a way out at a static address nobody booted
        // beside runs.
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
        let gateways = [
            ("uplink".to_owned(), Ipv4Addr::new(198, 51, 100, 1)),
            ("lan".to_owned(), Ipv4Addr::new(192, 168, 10, 1)),
        ];
        let sides =
            plan(&networks, &[wire("uplink"), wire("lan")], &[], &gateways).expect("planned");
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

    /// Verifies: REQ-TEST-899. Technique: partition. Oracle: specification.
    #[test]
    fn on_a_network_another_machine_runs_the_prober_takes_a_lease_and_finds_the_machine() {
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let provided = super::provided(
            "uplink\trouter\t-\t10.9.0.1/24\t10.9.0.100-10.9.0.200\t-\n\
             office\trouter\t-\t10.20.0.1/16\t10.20.1.0-10.20.1.255\t-\n",
        )
        .expect("read");
        let sides =
            plan(&networks, &[wire("uplink"), wire("office")], &provided, &[]).expect("planned");
        // Joined by DHCP: a lease from the network's provider, which answers
        // the machine's name -- whose address nobody knows before.
        assert_eq!(sides[0].stand, Stand::Leased);
        assert_eq!(sides[0].named.as_deref(), Some("router"));
        assert_eq!(sides[0].target(), None);
        // At an address of its own, on a network whose provider hands
        // addresses out: a lease too, as any client of it takes one -- the
        // machine's address known before anything runs.
        assert_eq!(sides[1].stand, Stand::Leased);
        assert_eq!(sides[1].target(), Some(Ipv4Addr::new(10, 20, 0, 5)));
        // Where the provider hands out none: beside the machine, at the
        // highest address free, which is neither the machine's, nor the
        // provider's -- here the provider's own is that highest --, nor
        // another machine's written there.
        let unpooled =
            super::provided("office\trouter\t-\t10.20.255.254/16\t-\t10.20.255.253,10.20.0.9\n")
                .expect("read");
        assert!(!unpooled[0].hands_out);
        assert_eq!(
            unpooled[0].taken,
            [Ipv4Addr::new(10, 20, 255, 253), Ipv4Addr::new(10, 20, 0, 9)]
        );
        let sides = plan(&networks, &[wire("office")], &unpooled, &[]).expect("planned");
        assert_eq!(
            sides[0].stand,
            Stand::Beside {
                own: Ipv4Addr::new(10, 20, 255, 252)
            }
        );
        let alone = plan(&networks, &[wire("uplink")], &[], &[]).expect("planned");
        assert!(matches!(alone[0].stand, Stand::Server { .. }));
        // A class's machine, by its card, with another beside it.
        let class = super::provided(
            "lan\t52:54:00:7a:10:02\t52:54:00:7a:10:03\t192.168.10.1/24\t\
             192.168.10.100-192.168.10.200\t-\n",
        )
        .expect("read");
        assert_eq!(class[0].found_by, "52:54:00:7a:10:02");
        assert_eq!(class[0].another.as_deref(), Some("52:54:00:7a:10:03"));
        assert_eq!(class[0].router, Ipv4Addr::new(192, 168, 10, 1));
        assert!(class[0].hands_out);
        assert_eq!(class[0].taken, Vec::<Ipv4Addr>::new());
    }

    /// Verifies: REQ-TEST-899. Technique: partition. Oracle: specification.
    ///
    /// Over each field's forms -- too few fields and too many, an address
    /// without its prefix and one past 32, a range of one end and of a
    /// name, another machine's address that is none -- as docs/boot/testd.md,
    /// "On a network another machine of the project runs", says the line.
    #[test]
    fn a_line_of_the_networks_run_beside_is_six_fields_its_addresses_and_range_as_written() {
        assert_eq!(super::provided("\n\n").expect("empty"), []);
        for (line, wanted) in [
            ("uplink\n", "1 field(s)"),
            ("lan\tgw\t-\t192.168.10.1/24\t-\n", "5 field(s)"),
            ("lan\tgw\t-\t192.168.10.1/24\t-\t-\t-\n", "7 field(s)"),
            (
                "lan\tgw\t-\t192.168.10.1\t-\t-\n",
                "\"192.168.10.1\" is no address",
            ),
            ("lan\tgw\t-\t192.168.10.1/33\t-\t-\n", "is no address"),
            ("lan\tgw\t-\tgw/24\t-\t-\n", "is no address"),
            (
                "lan\tgw\t-\t192.168.10.1/24\t192.168.10.100\t-\n",
                "is no range",
            ),
            (
                "lan\tgw\t-\t192.168.10.1/24\tfirst-last\t-\n",
                "is no range",
            ),
            (
                "lan\tgw\t-\t192.168.10.1/24\t-\t192.168.10.7,desk\n",
                "\"desk\" is no address",
            ),
        ] {
            let why = super::provided(line).expect_err(line);
            assert!(
                why.starts_with("provided, line 1: ") && why.contains(wanted),
                "{line:?}: {why}"
            );
        }
        let read = super::provided("lan\tfiles\t-\t192.168.10.1/24\t-\t-\n").expect("read");
        assert_eq!(read[0].another, None);
        assert!(!read[0].hands_out);
        assert_eq!(read[0].taken, Vec::<Ipv4Addr>::new());
    }

    /// Verifies: REQ-TEST-899. Technique: scenario. Oracle: specification.
    #[test]
    fn the_office_s_file_server_is_leased_to_as_a_client_of_its_router_never_at_its_address() {
        // The office of realuse-r2 and examples/office: a file server at a
        // fixed address on the network the router booted beside runs and
        // leaves for the internet through -- its gateway the router's own
        // address. The prober takes a lease from the router, as a client of
        // the office does, and the router keeps its address.
        let networks = networks(
            "private\tconsumer\t192.168.10.5/24\t10\toutbound\t-\t-\t-\t192.168.10.0/24\t-\n",
        )
        .expect("read");
        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:a1:00:00".to_owned(),
            tagged: false,
        };
        let router = Ipv4Addr::new(192, 168, 10, 1);
        let gateways = [("private".to_owned(), router)];
        let provided = super::provided(
            "private\tfiles\t-\t192.168.10.1/24\t192.168.10.100-192.168.10.200\t-\n",
        )
        .expect("read");
        let beside_the_router =
            plan(&networks, std::slice::from_ref(&wire), &provided, &gateways).expect("planned");
        assert_eq!(beside_the_router[0].stand, Stand::Leased);
        assert_eq!(beside_the_router[0].named.as_deref(), Some("files"));
        assert_eq!(
            beside_the_router[0].target(),
            Some(Ipv4Addr::new(192, 168, 10, 5))
        );
        // Tested alone, nobody runs the network: the prober is its router.
        let alone = plan(&networks, &[wire], &[], &gateways).expect("planned");
        assert_eq!(alone[0].stand, Stand::Beside { own: router });
    }

    /// How the prober is to stand, said apart from [`super::stood`]: a
    /// client of the machine beside that runs the network -- a lease where
    /// it hands them out, else the highest host neither the machine's, nor
    /// the router's, nor `other`'s, a machine written there beside --; the
    /// world at the gateway on a way out at a fixed address nobody beside
    /// runs; the network's server where the machine takes its address by
    /// DHCP from nobody beside; a neighbour at the highest host not the
    /// machine's elsewhere.
    fn expected(
        machine: Option<u8>,
        way_out: bool,
        (run_beside, other): (Option<(u8, bool)>, Option<u8>),
        gateway: Option<u8>,
    ) -> Stand {
        let host = |last: u8| Ipv4Addr::new(192, 168, 7, last);
        let highest = |taken: &[u8]| {
            (1..=254u8)
                .rev()
                .find(|last| !taken.contains(last))
                .map(host)
        };
        match (run_beside, machine) {
            (Some((_, true)), _) | (Some(_), None) => Stand::Leased,
            // No host is 0: no other machine, none taken.
            (Some((router, false)), Some(own)) => highest(&[own, router, other.unwrap_or(0)])
                .map_or(Stand::Not("none"), |own| Stand::Beside { own }),
            (None, None) => Stand::Server {
                own: Ipv4Addr::new(10, 100, 0, 1),
                target: Ipv4Addr::new(10, 100, 0, 10),
                prefix: 24,
            },
            (None, Some(own)) => match gateway.filter(|_| way_out) {
                Some(router) => Stand::Beside { own: host(router) },
                None => highest(&[own]).map_or(Stand::Not("none"), |own| Stand::Beside { own }),
            },
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-899. Technique: property. Oracle: relation.
        ///
        /// Every combination of a fixed address or DHCP, a way out or not,
        /// the network run beside -- handing addresses out or not, another
        /// machine written there or not -- or by nobody, and a gateway known
        /// or not, over drawn hosts of one /24, held to [`expected`],
        /// written apart; and the prober never at the router's address nor
        /// at the other machine's (realuse-r2).
        #[test]
        fn the_prober_stands_as_what_the_test_boots_beside_it_asks(
            machine in proptest::option::of(1u8..=254),
            way_out in proptest::bool::ANY,
            run_beside in proptest::option::of((1u8..=254, proptest::bool::ANY)),
            other in proptest::option::of(1u8..=254),
            gateway in proptest::option::of(1u8..=254),
        ) {
            let address =
                machine.map_or_else(|| "dhcp".to_owned(), |own| format!("192.168.7.{own}/24"));
            let internet = if way_out { "outbound" } else { "-" };
            let networks = networks(&format!(
                "lan\tconsumer\t{address}\t-\t{internet}\t-\t-\t-\t-\t-\n"
            ))
            .expect("read");
            let provided: Vec<_> = run_beside
                .iter()
                .map(|(router, hands_out)| {
                    let pool = if *hands_out { "192.168.7.100-192.168.7.200" } else { "-" };
                    let other =
                        other.map_or_else(|| "-".to_owned(), |last| format!("192.168.7.{last}"));
                    format!("lan\tfiles\t-\t192.168.7.{router}/24\t{pool}\t{other}\n")
                })
                .collect();
            let provided = super::provided(&provided.concat()).expect("read");
            let gateways: Vec<_> = gateway
                .iter()
                .map(|router| ("lan".to_owned(), Ipv4Addr::new(192, 168, 7, *router)))
                .collect();
            let wire = Wire {
                network: "lan".to_owned(),
                mac: "52:54:00:00:00:01".to_owned(),
                tagged: false,
            };
            let sides = plan(&networks, &[wire], &provided, &gateways).expect("planned");
            let stood = sides[0].stand;
            if let (Some((router, _)), Stand::Beside { own }) = (run_beside, stood) {
                proptest::prop_assert_ne!(own, Ipv4Addr::new(192, 168, 7, router));
                proptest::prop_assert!(
                    other.is_none_or(|last| own != Ipv4Addr::new(192, 168, 7, last))
                );
            }
            match (expected(machine, way_out, (run_beside, other), gateway), stood) {
                (Stand::Not(_), Stand::Not(_)) => {}
                (wanted, _) => proptest::prop_assert_eq!(stood, wanted),
            }
        }
    }

    #[test]
    fn a_neighbour_takes_neither_the_machine_s_address_nor_one_it_hands_out() {
        let machine = Ipv4Addr::new(192, 168, 1, 254);
        assert_eq!(
            beside(machine, 24, None, &[]),
            Some(Ipv4Addr::new(192, 168, 1, 253))
        );
        let range = Some((
            Ipv4Addr::new(192, 168, 1, 200),
            Ipv4Addr::new(192, 168, 1, 253),
        ));
        assert_eq!(
            beside(machine, 24, range, &[]),
            Some(Ipv4Addr::new(192, 168, 1, 199))
        );
        // Nor the router's, where another machine runs the network.
        assert_eq!(
            beside(machine, 24, None, &[Ipv4Addr::new(192, 168, 1, 253)]),
            Some(Ipv4Addr::new(192, 168, 1, 252))
        );
        // Nor any other machine's written there.
        let taken = [
            Ipv4Addr::new(192, 168, 1, 253),
            Ipv4Addr::new(192, 168, 1, 251),
            Ipv4Addr::new(192, 168, 1, 252),
        ];
        assert_eq!(
            beside(machine, 24, None, &taken),
            Some(Ipv4Addr::new(192, 168, 1, 250))
        );
        // Too small to stand beside.
        assert_eq!(beside(Ipv4Addr::new(10, 0, 0, 1), 31, None, &[]), None);
        assert_eq!(
            beside(Ipv4Addr::new(10, 0, 0, 1), 30, None, &[]),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
    }
}
