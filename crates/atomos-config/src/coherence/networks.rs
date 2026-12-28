// SPDX-License-Identifier: Apache-2.0

//! Contradictions inside and between network declarations.

use std::collections::BTreeMap;

use atomos_ip_address::{Prefix, WIDEST_LEASE_ROUTE};
use atomos_network_plan::{pppoe_port, pppoe_vlan};
use atomos_yaml::Spanned;

use super::{Anchor, Contradiction, location};
use crate::error::{Error, Location};
use crate::schema::hardware::Hardware;
use crate::schema::networks::{Addressing, Fixed, Internet, Network, Role, parse_range};
use crate::schema::{Config, NameInUse};

/// Every network check, in the order a reader would ask the questions.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    named_once(path, config)?;
    sessions_run_over_devices_named_apart(path, config)?;
    vlan_ids_are_unique(path, config)?;
    the_internet_is_behind_a_network_we_join(path, config)?;
    exposed_networks_say_their_order(path, config)?;
    ways_out_say_their_order(path, config)?;
    providers_have_a_fixed_address(path, config)?;
    providers_have_room_for_clients(path, config)?;
    networks_do_not_overlap(path, config)?;
    a_range_aside_is_no_wider_than_a_lease_route(path, config)?;
    a_served_network_needs_a_domain(path, config)?;
    subdomains_hide_no_name(path, config)?;
    dhcp_ranges_do_not_include_us(path, config)?;
    wifi_belongs_to_networks_we_join(path, config)?;
    wifi_needs_a_wireless_card(path, config)?;
    crate::ingress::room(path, config)?;
    Ok(())
}

fn named_once(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for network in &config.networks {
        let name = network.name.value.as_str();
        if let Some(there) = seen.get(name) {
            return Err(two_of_a_kind(
                path,
                format!("two networks are both called {name:?}"),
                (
                    location(&network.name),
                    "networks.name",
                    format!("declares {name:?}"),
                ),
                (*there, "networks.name", "already declared here".to_owned()),
                "every reference to this name would mean one of the two, and which one is not \
                 something a reader can tell",
            ));
        }
        seen.insert(name, location(&network.name));
    }
    Ok(())
}

/// The devices a `PPPoE` session runs over have names of their own -- the
/// network's, shortened, with `_port` or `_vlan` -- and a name is one device's
/// (Q-112): one that is another network's, or another session's device, is
/// refused rather than given to two.
fn sessions_run_over_devices_named_apart(path: &str, config: &Config) -> Result<(), Error> {
    let mut taken: BTreeMap<String, (&Network, &str)> = config
        .networks
        .iter()
        .map(|network| {
            (
                network.name.value.clone(),
                (network, "is the network's name"),
            )
        })
        .collect();
    for network in config.networks.iter().filter(|network| network.dials()) {
        let mut devices = vec![(pppoe_port(&network.name.value), "is its port")];
        if network.vlan.is_some() {
            devices.push((pppoe_vlan(&network.name.value), "is its VLAN device"));
        }
        for (device, what) in devices {
            if let Some((other, theirs)) = taken.get(&device) {
                return Err(two_of_a_kind(
                    path,
                    format!(
                        "the PPPoE session {:?} runs over {device:?}, which {:?} already has",
                        network.name.value, other.name.value
                    ),
                    (
                        location(&network.name),
                        "networks.name",
                        format!("{device} {what}"),
                    ),
                    (
                        location(&other.name),
                        "networks.name",
                        format!("{device} {theirs}"),
                    ),
                    "a device has one name and a name one device: call one of the two networks \
                     something else",
                ));
            }
            taken.insert(device, (network, what));
        }
    }
    Ok(())
}

/// Two networks on one VLAN id are one broadcast domain wearing two names.
fn vlan_ids_are_unique(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: BTreeMap<u16, (Location, &str)> = BTreeMap::new();
    for network in &config.networks {
        let Some(vlan) = &network.vlan else { continue };
        if let Some((there, other)) = seen.get(&vlan.value) {
            return Err(two_of_a_kind(
                path,
                format!("VLAN {} is used by two networks", vlan.value),
                (
                    location(vlan),
                    "networks.vlan",
                    format!("on {:?}", network.name.value),
                ),
                (*there, "networks.vlan", format!("and on {other:?}")),
                "one VLAN id is one broadcast domain; two networks sharing it are one network \
                 with two names, and the firewall between them would not exist",
            ));
        }
        seen.insert(vlan.value, (location(vlan), network.name.value.as_str()));
    }
    Ok(())
}

/// Two networks the internet reaches into are two places a public address
/// comes from: which one a firewall opening, a certificate or a peer's
/// endpoint means is decided by their `priority` (Q-272, multi-WAN) -- the
/// way out taken first -- and never by the order the file lists them in.
/// Refused where either says none.
fn exposed_networks_say_their_order(path: &str, config: &Config) -> Result<(), Error> {
    let public: Vec<(&Network, &Spanned<Internet>)> = config
        .networks
        .iter()
        .filter_map(|n| Some((n, n.marked_exposed()?)))
        .collect();
    let Some(((first, first_at), (second, second_at))) = public
        .iter()
        .enumerate()
        .flat_map(|(index, one)| public[index + 1..].iter().map(move |other| (one, other)))
        .find(|((one, _), (other, _))| one.priority.is_none() || other.priority.is_none())
    else {
        return Ok(());
    };
    Err(two_of_a_kind(
        path,
        "two networks the internet reaches into, and no priority says which one the machine \
         goes out by first"
            .to_owned(),
        (
            location(*second_at),
            "networks.internet",
            format!("{:?}", second.name.value),
        ),
        (
            location(*first_at),
            "networks.internet",
            format!("and {:?}", first.name.value),
        ),
        "the public address comes from the way out taken first: write `priority:` on each, 1 \
         on the one the machine goes out by while it can -- fibre before DSL before LTE -- and \
         the next takes over when it fails. Or take `internet: exposed` off the one the \
         internet does not reach into",
    ))
}

/// A machine's ways out -- the networks of somebody else's the internet is
/// behind (Q-330) -- in the order their `priority` says (Q-272, multi-WAN):
/// one way out says none, as it has nothing to come before; several say
/// each, each its own place, from 1.
fn ways_out_say_their_order(path: &str, config: &Config) -> Result<(), Error> {
    let ways = config.ways_out();
    for network in &config.networks {
        let Some(priority) = &network.priority else {
            continue;
        };
        let (problem, remedy) = if !network.is_way_out() {
            (
                format!(
                    "a priority on {:?}, which is no way out",
                    network.name.value
                ),
                "take it out: a priority orders the networks the internet is behind, which the \
                 machine goes out by",
            )
        } else if priority.value == 0 {
            (
                format!("priority 0 on {:?}", network.name.value),
                "count from 1, the way out taken while it can be",
            )
        } else if ways.len() == 1 {
            (
                format!(
                    "a priority on {:?}, the machine's one way out",
                    network.name.value
                ),
                "take it out: a way out with no other has nothing to come before",
            )
        } else {
            continue;
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: location(priority),
            field: "networks.priority".to_owned(),
            problem,
            expected: "a priority from 1 on each of several ways out, and on nothing else"
                .to_owned(),
            found: format!("priority: {}", priority.value),
            remedy: remedy.to_owned(),
        }
        .at());
    }
    each_way_out_has_its_own_place(path, &ways)
}

/// Of several ways out, each says its place, and no two say one.
fn each_way_out_has_its_own_place(path: &str, ways: &[&Network]) -> Result<(), Error> {
    // A way out a machine's file of a project says (`way_out`) is said only
    // where none is derived, and beside one is refused as said twice, at
    // its line, by the project that knows the other (Q-272).
    if ways.len() < 2 || ways.iter().any(|network| network.way_out.is_some()) {
        return Ok(());
    }
    if let Some(unordered) = ways.iter().find(|network| network.priority.is_none()) {
        let other = ways
            .iter()
            .find(|other| other.name.value != unordered.name.value)
            .unwrap_or(unordered);
        return Err(two_of_a_kind(
            path,
            format!(
                "{} ways out, and no priority says which one the machine goes out by first",
                ways.len()
            ),
            (
                location(&unordered.name),
                "networks.name",
                format!("{:?}, a way out with no priority", unordered.name.value),
            ),
            (
                location(&other.name),
                "networks.name",
                format!("and {:?}", other.name.value),
            ),
            "write `priority:` on each way out, 1 on the one the machine goes out by while it \
             can -- fibre before DSL before LTE: the default route follows it, and the next \
             takes over when it fails",
        ));
    }
    // Each says its place by now.
    let placed: Vec<(&Network, &Spanned<u8>)> = ways
        .iter()
        .filter_map(|network| Some((*network, network.priority.as_ref()?)))
        .collect();
    for (index, (network, priority)) in placed.iter().enumerate() {
        let Some((twin, theirs)) = placed[..index]
            .iter()
            .find(|(_, theirs)| theirs.value == priority.value)
        else {
            continue;
        };
        return Err(two_of_a_kind(
            path,
            format!("two ways out at priority {}", priority.value),
            (
                location(priority),
                "networks.priority",
                format!("{:?}", network.name.value),
            ),
            (
                location(theirs),
                "networks.priority",
                format!("and {:?}", twin.name.value),
            ),
            "give each its own place: the default route is one, and two at one place would \
             leave which is taken to whichever came up first",
        ));
    }
    Ok(())
}

/// A network we serve has the address we gave it, and is behind this
/// machine. The internet is behind a network somebody else runs, whose
/// router gives us our way out (Q-330): never one this machine provides.
fn the_internet_is_behind_a_network_we_join(path: &str, config: &Config) -> Result<(), Error> {
    for network in &config.networks {
        let Some(internet) = network.reaches_internet() else {
            continue;
        };
        if network.role.value == Role::Consumer {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} is a network this machine runs, and says the internet is behind it",
                network.name.value
            ),
            primary: Anchor {
                file: None,
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: we hand out the addresses on this network".to_owned(),
            },
            related: vec![Anchor {
                file: None,
                location: location(internet),
                field: "networks.internet".to_owned(),
                note: format!(
                    "{}: and this machine would go out by it",
                    internet.value.word()
                ),
            }],
            remedy: "a network this machine runs is behind it, and the internet is behind the \
                     network somebody else runs -- the uplink, with pppoe or dhcp on it: say \
                     `internet` there, and route this network to it under `firewall.routes`"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

fn providers_have_a_fixed_address(path: &str, config: &Config) -> Result<(), Error> {
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        if network.written_address() {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "network {:?} serves the network and also asks it for an address",
                network.name.value
            ),
            primary: Anchor {
                file: None,
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: we are this network, and we run its DHCP server".to_owned(),
            },
            related: vec![Anchor {
                file: None,
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!(
                    "{}: we ask somebody else for an address",
                    network.address.value
                ),
            }],
            remedy: "give it a static address with a prefix length, such as 192.168.10.1/24; \
                     there is nobody else on this network to ask"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A provider hands addresses out, so its network has room for somebody
/// besides itself. That the address is a host's at all is the schema's
/// question, asked of every network.
fn providers_have_room_for_clients(path: &str, config: &Config) -> Result<(), Error> {
    let providers = config
        .networks
        .iter()
        .filter(|n| n.role.value == Role::Provider)
        .filter_map(|n| {
            n.address
                .value
                .fixed()
                .map(Fixed::cidr)
                .map(|(_, prefix)| (n, prefix))
        });

    for (network, prefix) in providers {
        if prefix < 31 {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "network {:?} cannot serve from {}",
                network.name.value, network.address.value
            ),
            primary: Anchor {
                file: None,
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!("a /{prefix} has no room for anyone to be handed an address"),
            },
            related: vec![Anchor {
                file: None,
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: this address is where clients look for us".to_owned(),
            }],
            remedy: "give the network room for its clients, such as a /24, and the interface \
                     a host address inside it, conventionally the first one"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// No two networks of the machine share an address: each static address's
/// network -- a way out's router among its addresses (Q-275) -- and each
/// written `range`, which a network somebody else runs numbers its leases
/// from and, on a network that is no way out, its lease's table answers for
/// (finding acts-r5-1, the study leasewayout's G1). A range that shared an
/// address with another network -- the way out's own subnet and router
/// above all -- would have that address answered by the side network's
/// lease.
fn networks_do_not_overlap(path: &str, config: &Config) -> Result<(), Error> {
    let ranges: Vec<(&Network, Prefix, (Location, &str, String))> = config
        .networks
        .iter()
        .flat_map(|network| {
            let fixed = network.address.value.fixed().map(|fixed| {
                (
                    network,
                    fixed.network(),
                    (
                        location(&network.address),
                        "networks.address",
                        network.address.value.to_string(),
                    ),
                )
            });
            // A range as its network, read in its form already (its own
            // check, `networks.range`).
            let range = network.range.as_ref().and_then(|range| {
                Some((
                    network,
                    range.value.parse::<Prefix>().ok()?.network(),
                    (location(range), "networks.range", range.value.clone()),
                ))
            });
            fixed.into_iter().chain(range)
        })
        .collect();

    for (index, (network, prefix, here)) in ranges.iter().enumerate() {
        for (other, other_prefix, there) in ranges.iter().take(index) {
            // Whether either holds the other: a subnet sitting inside a
            // larger one overlaps it as much as an equal one. A network's
            // own router lies in its own subnet.
            if !prefix.overlaps(*other_prefix) || network.name.value == other.name.value {
                continue;
            }
            return Err(two_of_a_kind(
                path,
                format!(
                    "networks {:?} and {:?} cover the same addresses",
                    other.name.value, network.name.value
                ),
                here.clone(),
                there.clone(),
                "an address in the overlap belongs to both networks, so which one carries it \
                 is decided by routing order rather than by this file",
            ));
        }
    }
    Ok(())
}

/// A network that is no way out, learnt by DHCP, says no `range` wider than
/// a /8 (finding acts-r5-1): its lease's table answers every address of
/// it, so a range of `0.0.0.0/1` or wider would answer the internet by its
/// lease's routes -- the way out made of a network that is none.
fn a_range_aside_is_no_wider_than_a_lease_route(path: &str, config: &Config) -> Result<(), Error> {
    for network in &config.networks {
        if network.is_way_out() || network.address.value != Addressing::Dhcp {
            continue;
        }
        // A range is read in its form already (its own check,
        // `networks.range`).
        let Some((range, prefix)) = network.range.as_ref().and_then(|range| {
            let prefix = range.value.parse::<Prefix>().ok()?;
            Some((range, prefix))
        }) else {
            continue;
        };
        if prefix.length() >= WIDEST_LEASE_ROUTE {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the range of {:?}, which is no way out, is wider than a /{WIDEST_LEASE_ROUTE}",
                network.name.value
            ),
            primary: Anchor {
                file: None,
                location: location(range),
                field: "networks.range".to_owned(),
                note: format!(
                    "{}: its lease's routes would answer every address of it",
                    range.value
                ),
            },
            related: Vec::new(),
            remedy: format!(
                "write the subnet the network's server numbers it from, a /{WIDEST_LEASE_ROUTE} or \
                 narrower; where the internet is behind the network, say so with `internet:`"
            ),
        }
        .at());
    }
    Ok(())
}

/// No served network's own subdomain hides a name this machine serves or
/// reaches (decision 0076): the subdomain is a zone its resolver holds as
/// its own, whose names are its clients' leases or none, so a name at it --
/// `www`, under `example.com`, where the public `www.example.com` is -- is
/// hidden from the network's clients, and one the machine serves below it is
/// unanswered, or a client's to take. Only the machine's own name there is
/// the zone's to answer. Below the subdomain it sits only under the
/// instance's domain, which every subdomain is under by design.
fn subdomains_hide_no_name(path: &str, config: &Config) -> Result<(), Error> {
    let Some(domain) = &config.domain else {
        return Ok(());
    };
    let used = config.names_in_use(Some(&domain.value));
    let host = config.host_name();
    for network in config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
        let Some(own) = network.own_subdomain() else {
            continue;
        };
        let zone = format!("{}.{}", own.value, domain.value);
        let answered = format!("{host}.{zone}");
        let Some(hidden) = used
            .iter()
            .find(|used| used.hidden_by(&zone, Some(&answered)))
        else {
            continue;
        };
        return Err(a_subdomain_hides(
            path,
            (&network.name.value, own, subdomain_field(network)),
            &zone,
            hidden,
            (None, hidden.field.to_owned()),
        ));
    }
    Ok(())
}

/// A network whose own subdomain, `own` in `field`, hides `hidden`, said of
/// both lines and of the fix -- at a machine's file and across a project's,
/// where `hidden_field` is said with the file it is in.
pub(crate) fn a_subdomain_hides(
    path: &str,
    (network, own, field): (&str, &Spanned<String>, &'static str),
    zone: &str,
    hidden: &NameInUse,
    (hidden_file, hidden_field): (Option<String>, String),
) -> Error {
    // The zone is the name, or holds it: the name is under the zone.
    let (holds, relation) = if hidden.name == zone {
        ("is", "is")
    } else {
        ("holds", "is under")
    };
    // The subdomain suggested: `lan`, or `private` where `lan` is the one
    // refused.
    let instead = if own.value == "lan" { "private" } else { "lan" };
    let fix = if field == "networks.subdomain" {
        format!("give the network another `subdomain`, such as `subdomain: {instead}`")
    } else {
        format!(
            "give the network a `subdomain` that is no name in use, such as `subdomain: \
             {instead}`, or another name"
        )
    };
    Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{network:?} names its clients under {zone}, which {holds} {}: {}",
            hidden.what, hidden.name
        ),
        primary: Anchor {
            file: None,
            location: location(own),
            field: field.to_owned(),
            note: format!("its clients' names are under {zone}"),
        },
        related: vec![Anchor {
            file: hidden_file,
            location: hidden.at,
            field: hidden_field,
            note: format!("{} {relation} {zone}", hidden.name),
        }],
        remedy: format!(
            "the network's resolver holds {zone} as its own, answering in it its clients' \
             leases and nothing else: {} is hidden from the network's clients, or a client's \
             to take -- {fix}",
            hidden.name
        ),
    }
    .at()
}

/// Where a served network's own subdomain is written: its `subdomain`, or its
/// name where that is the subdomain.
fn subdomain_field(network: &Network) -> &'static str {
    if network.subdomain.is_some() {
        "networks.subdomain"
    } else {
        "networks.name"
    }
}

/// A network this machine serves needs the instance's domain (Q-278): the
/// names it hands out there, its own and its clients', and the certificates
/// the internal CA issues for them, are under it -- a name made up on the
/// side would be one nobody owns.
fn a_served_network_needs_a_domain(path: &str, config: &Config) -> Result<(), Error> {
    if config.domain.is_some() {
        return Ok(());
    }
    let Some(served) = config
        .networks
        .iter()
        .find(|network| network.role.value == Role::Provider)
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "this machine serves {:?}, and the instance has no domain",
            served.name.value
        ),
        primary: Anchor {
            file: None,
            location: location(&served.role),
            field: "networks.role".to_owned(),
            note: "provider: the names on it are this instance's".to_owned(),
        },
        related: Vec::new(),
        remedy: "write `domain:`, the one name of the instance: `home.arpa` (RFC 8375) for a \
                 home, a subdomain of the company's own for an office"
            .to_owned(),
    }
    .at())
}

fn dhcp_ranges_do_not_include_us(path: &str, config: &Config) -> Result<(), Error> {
    for (network, dhcp, (octets, _), (first, last)) in serving_networks(config) {
        let ours = u32::from_be_bytes(octets);
        if ours < first || ours > last {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the range handed out on {:?} contains this machine's own address",
                network.name.value
            ),
            primary: Anchor {
                file: None,
                location: location(&dhcp.range),
                field: "networks.dhcp.range".to_owned(),
                note: dhcp.range.value.clone(),
            },
            related: vec![Anchor {
                file: None,
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!("we are {}", network.address.value),
            }],
            remedy: "some client would be handed the gateway's address and the network would \
                     work until it did not"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Joining a wireless network is supported. Being the access point is not, and
/// saying so is better than accepting the field and ignoring it.
fn wifi_belongs_to_networks_we_join(path: &str, config: &Config) -> Result<(), Error> {
    for network in &config.networks {
        let Some(wifi) = &network.wifi else { continue };
        if network.role.value == Role::Consumer {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} would be a wireless network we run, which is not supported",
                network.name.value
            ),
            primary: Anchor {
                file: None,
                location: location(&wifi.ssid),
                field: "networks.wifi.ssid".to_owned(),
                note: format!("joining {:?}", wifi.ssid.value),
            },
            related: vec![Anchor {
                file: None,
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: we would have to be the access point".to_owned(),
            }],
            remedy: "atomos joins a wireless network; it does not run one. Attach an access \
                     point to a wired network instead"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A wireless network needs a wireless card, and which hardware a machine has
/// is something the configuration says -- `drivers` -- never something a
/// module works out from another block (Q-096). Without `wifi` nothing
/// installs what authenticates, the firmware, or the table of where a card may
/// transmit, and no wireless country is derived.
fn wifi_needs_a_wireless_card(path: &str, config: &Config) -> Result<(), Error> {
    if config
        .hardware
        .iter()
        .any(|driver| driver.value == Hardware::Wifi)
    {
        return Ok(());
    }
    let Some((network, wifi)) = config
        .networks
        .iter()
        .find_map(|network| network.wifi.as_ref().map(|wifi| (network, wifi)))
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} joins a wireless network, and `drivers` does not say the machine has a \
             wireless card",
            network.name.value
        ),
        primary: Anchor {
            file: None,
            location: location(&wifi.ssid),
            field: "networks.wifi.ssid".to_owned(),
            note: format!("joining {:?}", wifi.ssid.value),
        },
        // Where `drivers` is written, the line that would say it; where it is
        // not, there is no line to point at.
        related: config
            .hardware
            .first()
            .map(|first| Anchor {
                file: None,
                location: location(first),
                field: "hardware".to_owned(),
                note: "names the machine's hardware, without wifi".to_owned(),
            })
            .into_iter()
            .collect(),
        remedy: "add `wifi` to `drivers`: it brings the firmware, what authenticates with the \
                 network, and the table of where a card may transmit. Which hardware a machine \
                 has is something the configuration says"
            .to_owned(),
    }
    .at())
}

/// Networks that hand out addresses, with everything already parsed.
///
/// By the time these run, level one has accepted the address and the range,
/// and `dhcp_belongs_to_networks_we_serve` and `providers_have_a_fixed_address`
/// have rejected the cases where either is missing. Selecting here rather than
/// guarding inside each loop keeps that from becoming a branch nothing can
/// reach.
type Serving<'a> = (
    &'a crate::schema::networks::Network,
    &'a crate::schema::networks::Dhcp,
    ([u8; 4], u8),
    (u32, u32),
);

fn serving_networks(config: &Config) -> impl Iterator<Item = Serving<'_>> {
    config.networks.iter().filter_map(|network| {
        let dhcp = network.dhcp.as_ref()?;
        let cidr = network.address.value.fixed().map(Fixed::cidr)?;
        let range = parse_range(&dhcp.range.value)?;
        Some((network, dhcp, cidr, range))
    })
}

/// The shape most of these take: this one here, that one there, and why they
/// cannot both hold.
fn two_of_a_kind(
    path: &str,
    problem: String,
    here: (Location, &str, String),
    there: (Location, &str, String),
    remedy: &str,
) -> Error {
    Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            file: None,
            location: here.0,
            field: here.1.to_owned(),
            note: here.2,
        },
        related: vec![Anchor {
            file: None,
            location: there.0,
            field: there.1.to_owned(),
            note: there.2,
        }],
        remedy: remedy.to_owned(),
    }
    .at()
}
