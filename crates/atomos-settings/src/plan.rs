// SPDX-License-Identifier: Apache-2.0

//! The network plan a machine's networks become once it is known which
//! socket each one is on (roadmap M21.1): what [`crate::profiles`] derives
//! as NetworkManager's keyfiles and udev's `.link` files, derived from the
//! same two inputs as the typed entities the atomos Network Manager's
//! reconciler reads.
//!
//! Both are made from one reading of the wiring ([`crate::profiles`]'s
//! `bound`), so that a network the profiles refuse is one the plan refuses
//! with the same [`Unbound`], and a network both take is where both say it
//! is. What the plan adds is that every value is of its protocol's type: an
//! address with its prefix length, a link's name the kernel takes, a VLAN id
//! IEEE 802.1Q allows, a vault entry's name -- and a value of the
//! configuration that is none is refused here, naming the network and the
//! value, rather than by the reconciler at the machine's next boot.
//!
//! Four decisions the keyfiles leave to NetworkManager, the plan makes:
//!
//! - **A bond's members have names.** NetworkManager finds each by its
//!   hardware address or its slot; the reconciler names links, so each
//!   member is the bond's device's name and its place among the bond's
//!   sockets, in the order of their text -- `private_0`, `private_1` --
//!   shortened as a session's port is, to the kernel's fifteen bytes.
//! - **A way out with a router of its own has its default route**, in its
//!   place's table at its place's metric, or the main table's at 0 -- a
//!   learnt network's and a session's are its lease's and its session's.
//! - **A way out's place is its three rules**, at the priorities its place
//!   gives: its neighbours, what the firewall marked as its own, and its
//!   table whole.
//! - **A tunnel's prefixes are routes of its table**, asked by its rule
//!   before `main` ([`crate::Routing`]): the same routes and rule the
//!   keyfile gives NetworkManager, so that no DHCP lease's route takes a
//!   tunnel's traffic on either path (attack-r7-1).
//! - **Every table is in an order of its own**, so that the plan is the
//!   same whatever order the image declares its networks in, or the
//!   settings bind them in (§13).

use std::net::IpAddr;

use atomos_ip_address::{Family, Prefix};
use atomos_network_plan::{
    Addressing, BondMode, Country, InterfaceName, Link, LinkKind, MacvlanMode, Network, Plan,
    Route, Rule, SecretReference, Session, Veto, VlanId, WayOut, derived, pppoe_vlan,
};

use crate::profiles::{
    Address, Bound, Declared, File, KEEPALIVE, Peer, Routed, Tunnel, Unbound, bound, device_of,
    dialled, first_on, identified, link as link_file, named, routed, sessions_only,
};
use crate::{Bond, Mode, Settings};

/// The main routing table, whose default route a machine's one way out has.
const MAIN_TABLE: u32 = 254;

/// What a network plan holds where the configuration gave something else:
/// the shape of each value, in the words of the plan's own refusals.
const AN_ADDRESS_WITH_ITS_PREFIX: &str =
    "an address with its prefix length, as `192.0.2.1/24` or `2001:db8::1/64`";
const AN_ADDRESS: &str = "an address, as `192.0.2.1` or `2001:db8::1`";
const A_LINK_S_NAME: &str = "a link's name: 1 to 15 bytes, none of them a slash, a colon, white \
                             space or a zero, and neither `.` nor `..` (the kernel's \
                             dev_valid_name)";
const A_VAULT_ENTRY: &str =
    "the name of a vault entry: 1 to 64 characters of a-z, 0-9, underscore and hyphen";
const A_VLAN_ID: &str = "a VLAN id, 1 to 4094 (IEEE 802.1Q reserves 0 and 4095)";

/// The network plan that binds these networks to this machine: its links,
/// networks, addresses, routes, rules, sessions and wireless networks, and
/// `vetoes`, the units of the image whose run defers a session's renewal
/// (roadmap M21.33) -- each table in an order of its own; and the machine's
/// `country`, whose regulatory domain its radios obey -- what the
/// configuration derives, `atomos_config::country::of`, made one by
/// [`atomos_network_plan::Country::of_domain`]: none for the world's.
///
/// # Errors
///
/// [`Unbound`]: every refusal [`crate::profiles`] makes, in the same
/// situations, [`Unbound::Unplannable`] for a value of the configuration
/// that is not of the shape the plan holds it in, and [`Unbound::Unheld`]
/// for a plan the Network Manager's reader refuses.
pub fn plan(
    declared: &[Declared],
    vetoes: &[Veto],
    settings: &Settings,
    country: Option<Country>,
) -> Result<Plan, Unbound> {
    let machine = named(declared, settings)?;
    // Every network bound before any is planned: a binding the profiles
    // refuse is refused here first, as they refuse it.
    let bindings = declared
        .iter()
        .map(|network| bound(declared, settings, network).map(|binding| (network, binding)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut plan = Plan {
        machine: machine.to_owned(),
        vetoes: vetoes.to_vec(),
        country,
        ..Plan::default()
    };
    for (network, binding) in bindings {
        planned(&mut plan, network, binding)?;
    }
    for each in routed(declared)? {
        carried(&mut plan, &each)?;
    }
    // A socket that carries only sessions is named after the first of them
    // the image declares, which the settings put there.
    let carriers = sessions_only(settings)
        .into_iter()
        .filter_map(|socket| Some((socket, first_on(declared, settings, socket)?)));
    for (socket, first) in carriers {
        let device = interface(&first.name, &device_of(declared, settings, socket))?;
        match settings.bond(socket) {
            Some(bond) => bonded(&mut plan, &first.name, device, bond)?,
            None => plan.links.push(link(
                device,
                LinkKind::Ethernet {
                    card: identified(&first.name, socket)?,
                },
            )),
        }
    }
    canonical(&mut plan);
    // Held to the reader the machine reads it with: a plan it would refuse
    // is refused here, at the build, not at the machine's boot.
    atomos_network_plan::read(plan.json().as_bytes()).map_err(|refused| Unbound::Unheld {
        why: atomos_error::said(&refused),
    })
}

/// The link a network's frames are on, untagged on `device`: the device, or,
/// where the network is `above` it, a `passthru` macvlan link of the
/// network's own name on it, added to `plan` -- the link the kernel hands
/// no frame a VLAN of the device takes ([`Settings::carries_vlans`]).
fn above_it(
    plan: &mut Plan,
    own: &InterfaceName,
    device: InterfaceName,
    above: bool,
) -> InterfaceName {
    if !above {
        return device;
    }
    plan.links.push(link(
        own.clone(),
        LinkKind::Macvlan {
            parent: device,
            mode: MacvlanMode::Passthru,
        },
    ));
    own.clone()
}

/// Every file that binds these networks to this machine for the atomos
/// Network Manager ([decision
/// 0338](../../../docs/decisions/0338-the-network-manager-s-preview-is-a-parameter-of-the-test-world.md)),
/// in the order of their paths: its network plan, where the image holds one
/// ([`atomos_network_plan::PLACE`]), and a `.link` file for each card of
/// the plan, which gives the card the plan's name for it -- a bond's
/// members too, which NetworkManager found by their addresses and the
/// reconciler finds by their names. Never a keyfile: no image carries two
/// subsystems.
///
/// The plan is no secret's: it names the vault's entries, never what is in
/// them, so that it is everyone's to read, as the `.link` files are, and
/// the Network Manager reads it as an account of its own.
///
/// The plan holds `vetoes`, the works that hold off a session's renewal,
/// as [`plan`] takes them.
///
/// # Errors
///
/// As [`plan`].
pub fn plan_files(
    declared: &[Declared],
    vetoes: &[Veto],
    settings: &Settings,
    country: Option<Country>,
) -> Result<Vec<File>, Unbound> {
    let plan = plan(declared, vetoes, settings, country)?;
    let mut files: Vec<File> = plan
        .links
        .iter()
        .filter_map(|link| match &link.kind {
            LinkKind::Ethernet { card } | LinkKind::Wireless { card } => {
                Some(link_file(link.name.word(), card))
            }
            _ => None,
        })
        .collect();
    files.push(File {
        path: atomos_network_plan::PLACE
            .trim_start_matches('/')
            .to_owned(),
        mode: 0o644,
        contents: plan.json(),
    });
    files.sort_by(|one, other| one.path.cmp(&other.path));
    Ok(files)
}

/// The link `network`'s frames are on, bound as `binding`, with the links
/// beneath it added to `plan`: for a session, the link it is dialled over.
fn carrier(
    plan: &mut Plan,
    network: &Declared,
    binding: Bound<'_>,
    own: &InterfaceName,
) -> Result<InterfaceName, Unbound> {
    let name = &network.name;
    let dialled = dialled(&network.address);
    Ok(match binding {
        Bound::Tunnel(tunnel) => tunnelled(plan, name, tunnel, None)?,
        Bound::Tagged { id, parent } => {
            let id =
                VlanId::try_from(id).map_err(|_| unplannable(name, &id.to_string(), A_VLAN_ID))?;
            let parent = interface(name, &parent)?;
            let device = match dialled {
                Some(_) => interface(name, &pppoe_vlan(name))?,
                None => own.clone(),
            };
            plan.links
                .push(link(device.clone(), LinkKind::Vlan { parent, id }));
            device
        }
        Bound::Bonded {
            bond,
            device,
            above,
        } => {
            let device = interface(name, &device)?;
            bonded(plan, name, device.clone(), bond)?;
            above_it(plan, own, device, above)
        }
        Bound::Socket {
            socket,
            device,
            above,
        } => {
            let device = interface(name, &device)?;
            let card = identified(name, socket)?;
            let kind = match network.wlan {
                Some(_) => LinkKind::Wireless { card },
                None => LinkKind::Ethernet { card },
            };
            plan.links.push(link(device.clone(), kind));
            above_it(plan, own, device, above)
        }
    })
}

/// What `network`, bound as `binding`, adds to `plan`: its link, or the
/// links under it, the network itself, and what it needs beside them.
fn planned(plan: &mut Plan, network: &Declared, binding: Bound<'_>) -> Result<(), Unbound> {
    let name = &network.name;
    let own = interface(name, name)?;
    let carrier = carrier(plan, network, binding, &own)?;
    let addressing = match &network.address {
        Address::Manual(address) => {
            plan.addresses.push(atomos_network_plan::Address {
                link: carrier.clone(),
                local: prefix(name, address)?,
            });
            Addressing::Fixed
        }
        Address::Tunnel(_) => Addressing::Fixed,
        Address::Dhcp => Addressing::Learnt,
        Address::Pppoe {
            username,
            authentication,
            entry,
            renewal,
        } => {
            plan.sessions.push(Session {
                network: own.clone(),
                over: carrier.clone(),
                username: username.clone(),
                authentication: *authentication,
                password: secret(name, entry)?,
                renewal: *renewal,
            });
            Addressing::Session
        }
    };
    // A session's addresses are on a link of its own, named after the
    // network and made when it is dialled.
    let link = match addressing {
        Addressing::Session => own.clone(),
        Addressing::Fixed | Addressing::Learnt => carrier,
    };
    if let Some(wlan) = &network.wlan {
        plan.wlans.push(atomos_network_plan::Wlan {
            network: own.clone(),
            link: link.clone(),
            ssid: wlan.ssid.clone(),
            passphrase: secret(name, &wlan.entry)?,
        });
    }
    if let Some(tunnel) = &network.joined {
        tunnelled(plan, name, tunnel, Some(link.clone()))?;
    }
    let way_out = if network.way_out {
        Some(way_out(plan, network, addressing, &link)?)
    } else {
        None
    };
    // Resolvers beside an address of its own: a learnt network and a
    // session are told theirs.
    let resolvers = match addressing {
        Addressing::Fixed => network
            .resolvers
            .iter()
            .map(|resolver| address(name, resolver))
            .collect::<Result<_, _>>()?,
        Addressing::Learnt | Addressing::Session => Vec::new(),
    };
    plan.networks.push(Network {
        name: own,
        link,
        addressing,
        way_out,
        resolvers,
    });
    Ok(())
}

/// A way out: its place, its place's three rules, and -- with an address of
/// its own and a router beside it -- its default route, through the router
/// on `link`; its default routes naming the ways out's congestion control
/// ([`atomos_network_plan::WAY_OUT_CONGESTION`]), which every image's
/// kernel carries -- the build's kernel step proves its module there.
fn way_out(
    plan: &mut Plan,
    network: &Declared,
    addressing: Addressing,
    link: &InterfaceName,
) -> Result<WayOut, Unbound> {
    let place = network.place.map(|place| {
        let table = place.table;
        // IPv4's: a machine's networks are of IPv4 alone, IPv6 disabled in
        // every one, as the profiles disable it.
        plan.rules.extend([
            Rule {
                family: Family::Ipv4,
                priority: place.neighbours,
                table,
                mark: None,
                suppress_prefix_length: Some(0),
            },
            Rule {
                family: Family::Ipv4,
                priority: place.marked,
                table,
                mark: Some(table),
                suppress_prefix_length: None,
            },
            Rule {
                family: Family::Ipv4,
                priority: place.in_its_place,
                table,
                mark: None,
                suppress_prefix_length: None,
            },
        ]);
        atomos_network_plan::Place {
            metric: place.metric,
            table,
        }
    });
    if let (Addressing::Fixed, Some(gateway)) = (addressing, &network.gateway) {
        let gateway = address(&network.name, gateway)?;
        // Everything, of the router's family.
        let everything = match gateway {
            IpAddr::V4(_) => "0.0.0.0/0",
            IpAddr::V6(_) => "::/0",
        };
        plan.routes.push(Route {
            destination: prefix(&network.name, everything)?,
            gateway: Some(gateway),
            link: link.clone(),
            table: place.map_or(MAIN_TABLE, |place| place.table),
            metric: place.map_or(0, |place| place.metric),
        });
    }
    Ok(WayOut {
        place,
        congestion: Some(atomos_network_plan::WAY_OUT_CONGESTION),
    })
}

/// A `WireGuard` link (Q-132), with the machine's address on it: a network
/// of its own, or `beside` the wire of the network `name`, which answers
/// ARP for its peers. Its interface's name, which a network of its own is
/// on.
fn tunnelled(
    plan: &mut Plan,
    name: &str,
    tunnel: &Tunnel,
    beside: Option<InterfaceName>,
) -> Result<InterfaceName, Unbound> {
    let interface_name = interface(name, &tunnel.interface)?;
    let peers = tunnel
        .peers
        .iter()
        .map(|peer| peered(name, peer))
        .collect::<Result<_, _>>()?;
    plan.addresses.push(atomos_network_plan::Address {
        link: interface_name.clone(),
        local: prefix(name, &tunnel.address)?,
    });
    plan.links.push(link(
        interface_name.clone(),
        LinkKind::Wireguard {
            port: tunnel.port,
            key: secret(name, &tunnel.entry)?,
            peers,
            beside,
        },
    ));
    Ok(interface_name)
}

/// What a tunnel carries, where its [`Routing`](crate::Routing) puts it: a
/// route of each prefix on its interface in its table, and the rule that
/// asks the table before `main` -- the keyfile's `routeN`, `route-table`
/// and `routing-rule1`, as the plan holds them. IPv4's rule: a machine's
/// networks are of IPv4 alone.
fn carried(plan: &mut Plan, routed: &Routed<'_>) -> Result<(), Unbound> {
    let link = interface(routed.network, &routed.tunnel.interface)?;
    let routing = routed.routing;
    plan.routes
        .extend(routing.routes.iter().map(|destination| Route {
            destination: *destination,
            gateway: None,
            link: link.clone(),
            table: routing.table,
            metric: 0,
        }));
    plan.rules.push(Rule {
        family: Family::Ipv4,
        priority: routing.priority,
        table: routing.table,
        mark: None,
        suppress_prefix_length: None,
    });
    Ok(())
}

/// One peer of a tunnel of the network `name`, as the plan holds it.
fn peered(name: &str, peer: &Peer) -> Result<atomos_network_plan::Peer, Unbound> {
    Ok(atomos_network_plan::Peer {
        public: peer.public.clone(),
        allowed: peer
            .allowed
            .iter()
            .map(|allowed| prefix(name, allowed))
            .collect::<Result<_, _>>()?,
        endpoint: peer.endpoint.clone(),
        keepalive: peer.keepalive.then_some(KEEPALIVE),
    })
}

/// A bond of the network `name`, of the device `device`, and its members:
/// a wired card each, one for each of the bond's sockets, known by the
/// socket and named after the bond and a number.
fn bonded(plan: &mut Plan, name: &str, device: InterfaceName, bond: &Bond) -> Result<(), Unbound> {
    for (place, socket) in bond.sockets.iter().enumerate() {
        let mut member = link(
            interface(name, &member_of(device.word(), place))?,
            LinkKind::Ethernet {
                card: identified(name, socket)?,
            },
        );
        member.master = Some(device.clone());
        plan.links.push(member);
    }
    plan.links.push(link(
        device,
        LinkKind::Bond {
            mode: bonding(bond.mode),
        },
    ));
    Ok(())
}

/// The name of the bond `device`'s member at `place`, from 0: the bond's
/// name and the number, the name shortened rather than the number, as a
/// session's port is, so that the whole fits the kernel's fifteen.
fn member_of(device: &str, place: usize) -> String {
    derived(device, &format!("_{place}"))
}

/// A link of the plan's own, of no bond or bridge.
fn link(name: InterfaceName, kind: LinkKind) -> Link {
    Link {
        name,
        kind,
        master: None,
    }
}

/// Every table in an order of its own, whatever the order of the networks
/// it was made from.
fn canonical(plan: &mut Plan) {
    plan.networks
        .sort_by(|one, other| one.name.cmp(&other.name));
    plan.links.sort_by(|one, other| one.name.cmp(&other.name));
    plan.addresses
        .sort_by(|one, other| (&one.link, one.local).cmp(&(&other.link, other.local)));
    plan.routes.sort_by(|one, other| {
        (
            one.table,
            one.destination,
            one.metric,
            &one.link,
            one.gateway,
        )
            .cmp(&(
                other.table,
                other.destination,
                other.metric,
                &other.link,
                other.gateway,
            ))
    });
    plan.rules.sort_by(|one, other| {
        (
            one.priority,
            one.family,
            one.table,
            one.mark,
            one.suppress_prefix_length,
        )
            .cmp(&(
                other.priority,
                other.family,
                other.table,
                other.mark,
                other.suppress_prefix_length,
            ))
    });
    plan.sessions
        .sort_by(|one, other| one.network.cmp(&other.network));
    plan.wlans
        .sort_by(|one, other| one.network.cmp(&other.network));
    plan.vetoes.sort_by(|one, other| one.unit.cmp(&other.unit));
}

/// How a bond's sockets share the traffic, as the plan says it.
fn bonding(mode: Mode) -> BondMode {
    match mode {
        Mode::Lacp => BondMode::Lacp,
        Mode::ActiveBackup => BondMode::ActiveBackup,
        Mode::BalanceRr => BondMode::BalanceRr,
        Mode::BalanceXor => BondMode::BalanceXor,
        Mode::BalanceTlb => BondMode::BalanceTlb,
        Mode::BalanceAlb => BondMode::BalanceAlb,
    }
}

/// `value`, a link's name the network `network` gives.
fn interface(network: &str, value: &str) -> Result<InterfaceName, Unbound> {
    InterfaceName::try_from(value.to_owned())
        .map_err(|_| unplannable(network, value, A_LINK_S_NAME))
}

/// `value`, a vault entry's name the network `network` gives.
fn secret(network: &str, value: &str) -> Result<SecretReference, Unbound> {
    SecretReference::try_from(value.to_owned())
        .map_err(|_| unplannable(network, value, A_VAULT_ENTRY))
}

/// `value`, an address with its prefix length the network `network` gives.
fn prefix(network: &str, value: &str) -> Result<Prefix, Unbound> {
    value
        .parse()
        .map_err(|_| unplannable(network, value, AN_ADDRESS_WITH_ITS_PREFIX))
}

/// `value`, an address the network `network` gives.
fn address(network: &str, value: &str) -> Result<IpAddr, Unbound> {
    value
        .parse()
        .map_err(|_| unplannable(network, value, AN_ADDRESS))
}

/// The refusal of `value`, which the network `network` gives where its plan
/// needs `expected`.
fn unplannable(network: &str, value: &str, expected: &'static str) -> Unbound {
    Unbound::Unplannable {
        network: network.to_owned(),
        value: value.to_owned(),
        expected,
    }
}
