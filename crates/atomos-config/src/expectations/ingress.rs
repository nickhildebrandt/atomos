// SPDX-License-Identifier: Apache-2.0

//! What the XDP ingress program claims (decision 0086), on a machine
//! [`crate::ingress::attachments`] attaches it on:
//!
//! - `ingress:verdicts`: the kernel, running the image's own program on
//!   frames the daemon makes, drops what the ruleset's early chain drops
//!   and lets the rest through -- a client's DHCP message from the
//!   unspecified address among it -- reads a frame behind a priority tag,
//!   judges a VLAN's frames on its port as the VLAN's, holds a client with a
//!   lease and a flood of newcomers to their budgets, never makes a newcomer
//!   known however often it is seen, under a flood of 300,000 made-up
//!   sources keeps every record it had, and lets an owner whose address a
//!   flood borrowed through again within one of its budget's intervals and
//!   a second time within two -- and says what a frame costs it and when
//!   each owner was let through. Broken by the object hidden.
//! - `ingress:attached/<network>`: on every interface the network's frames
//!   are judged on -- its port, the network's interface or the one its VLAN
//!   is on, or each card of the bond it is on -- the program the kernel
//!   runs is the image's: its tag is the one the kernel gives the image's
//!   object, whose digest is the pinned one. Broken by the links' pins
//!   taken away, which takes the program off; mended by the network's unit
//!   started again, which attaches anew.
//! - `ingress:judged/<network>`, for each network that arrives tagged and
//!   whose newcomers or broadcasters the program holds to budgets: the live
//!   program judges a DHCP discovery tagged with the network's VLAN,
//!   arriving on each interface its frames are judged on, as the network's
//!   -- a record under its number. On a bond that is each card,
//!   where the tag is still in the frame: the bond itself is handed the
//!   frame with its tag taken off. Broken by the network's unit started
//!   again attaching it under the next VLAN.
//! - `ingress:uncarried/<network>`, for each network that arrives
//!   untagged: the live program drops a DHCP server's offer to a client and
//!   a client's discovery, each tagged for a VLAN no network of the
//!   machine's is declared with -- the highest such -- arriving on each
//!   interface the network's frames are judged on, and lets the offer
//!   through untagged. The program runs on the port before every packet
//!   socket (measurement 0095), and such a frame reaches the network's own
//!   packet sockets -- its DHCP client's, its DHCP server's -- with its tag
//!   in the frame's metadata: a host on a VLAN the switch trunks to the
//!   port and the machine does not carry would hand the network's client
//!   an address, a gateway and resolvers of its own, or take its server's
//!   addresses (measurement 0487, roadmap M5.270). Broken by an entry for
//!   that VLAN made beside each of the network's in the live table,
//!   naming the network -- the test daemon's `xdp-carry` -- which lets the
//!   offer through as the network's; mended by each taken away again.
//! - `ingress:served/<network>`, for each network Kea serves: the network's
//!   own Kea serves it exactly as the program protects it -- started after
//!   the network's unit attached the program, a packet socket on the
//!   interface where the kernel has it, the network's statement naming its
//!   port -- and where the kernel has it not, its Kea does not run and the
//!   boot's assessment said the interface missing, critically: a fault of
//!   the hardware, never a failed boot (the owner's decision of
//!   2026-12-16). Broken by the network's Kea told to serve no interface,
//!   and started again -- or, where the interface is not there, one of its
//!   name made, a dummy, so that the network is there and unserved.
//! - `ingress:dhcp_held_back/<network>`, once a machine where Kea serves a
//!   network: on the first that arrives tagged, or else the first, the
//!   network's Kea's unit is bound to the network's unit (`BindsTo=`), so
//!   that it does not run while the program does not protect the network.
//!   Read, never tried: holding the program back to see the Kea fall
//!   silent takes it off the network, which the QEMU test of the gateway
//!   alone asks, by the test daemon's `held-back`. Broken by the Kea's
//!   binding to the network's unit taken out of its unit file.
//! - `ingress:dhcp_restarted/<network>`, once a machine where Kea serves a
//!   VLAN beside a network with an address of the machine's own: on the
//!   first that arrives tagged, the state in which Kea 2.6.3 took the
//!   gateway's `voice` VLAN made on purpose (keavlan) -- the VLAN taken
//!   down, the other network's Kea started and kept trying its sockets,
//!   its DHCP port held by the daemon, the VLAN brought up after it tried,
//!   and the VLAN's Kea stopped for longer than a Kea waits between
//!   tries: no other network's
//!   Kea takes a socket on the VLAN's interface meanwhile. Both put back
//!   whether it held or not, each Kea on its own interface alone again,
//!   every other one undisturbed. Broken by the other network's Kea told to
//!   serve the interface beside its own and to try its sockets again every
//!   half second: started beside the VLAN's own Kea, it holds a packet
//!   socket on the VLAN's interface and tries its port, as Kea 2.6.3's
//!   retry held one it was never told to serve -- a Kea on another's
//!   interface, which the claim finds before it makes anything.
//! - `ingress:late_port/<network>`, once a machine where Kea serves a
//!   network on a card of its own, on the first: its card taken off its bus
//!   and found again -- a card plugged in while the machine runs, and every
//!   VLAN on it made anew -- the Kea of each network on the card stops
//!   while it is gone and every other network's runs on undisturbed; once
//!   the card is back the program runs on its new port, and each network's
//!   Kea, started again after the network's unit attached it, holds a socket
//!   there. Broken by each network's device's upholding of its unit, which
//!   starts the unit as its interface appears, held aside.
//! - `ingress:vlan_remade/<network>`, once a machine, on the first network
//!   Kea serves that arrives tagged: NetworkManager takes the VLAN down and
//!   makes it again, its port staying -- the network's unit starts again as
//!   the new interface appears, and its Kea after it, on the new interface.
//!   Broken as `late_port` is.
//! - `ingress:privilege_unheld`: once the machine has settled, no process of
//!   atomos's units but the daemon's holds a right to the `bpf` call --
//!   `CAP_BPF`, or `CAP_SYS_ADMIN`, which permits it too -- Kea's units
//!   among them, which run as atomos's; and the units that load and attach
//!   the program have no process left. Broken by a unit of atomos's name
//!   started holding `CAP_BPF`.
//! - `ingress:dhcp_flood/<network>`: a starvation -- every made-up hardware
//!   address asking twice, and taking each address it is offered -- takes
//!   no more leases, and is answered with no more offers, than the
//!   newcomers' budgets let through, while a
//!   client with a lease is leased again within a minute and a new client
//!   after the flood still finds a free address. Broken by the limit
//!   lifted on the network -- its unit started again with an attachment
//!   limiting no DHCP, which lets the whole flood through and empties the
//!   pool, the network's Kea still serving behind the program, which still
//!   protects the network -- mended by that Kea's leases put back as they
//!   were before the break, the flood's gone and every holder's kept, and
//!   both started again.
//! - `ingress:dhcp_flood_spoofed_source/<network>`: the same starvation
//!   sent from the hardware address of the client that holds a lease --
//!   its source borrowed, the address asked for made up -- is held to one
//!   newcomer's budget, and the client, asking for itself, keeps its own.
//!   Each of the three floods has a client of its own that holds a lease,
//!   so that the one whose source a flood borrows is no other's.
//!   Broken as `dhcp_flood` is.
//! - `ingress:dhcp_flood_double_tagged/<network>`, on a network that
//!   arrives tagged: the same starvation with a priority tag within the
//!   VLAN's tag -- which the VLAN's interface strips once more and hands
//!   Kea's packet socket as its own -- is held to the VLAN's newcomers'
//!   budget. Broken as `dhcp_flood` is.
//! - `ingress:dhcp_alone/<network>/<vlan>`, for each network Kea serves
//!   that arrives untagged on a port and each VLAN Kea serves on the same
//!   port: a discovery and a request naming the network's server, sent
//!   tagged with the VLAN's id as a host on the VLAN sends them, are never
//!   answered by the network's server, which answers a discovery sent
//!   untagged from the same card, and are answered by the VLAN's own -- a
//!   host on a VLAN otherwise takes the network's addresses, its whole
//!   pool, and releases or declines its clients' leases (measurement 0487).
//!   A VLAN Kea does not serve is as exposed, and unclaimed: nothing on it
//!   answers to show that what was sent there reached the machine.
//!   Held by the network's own link above such a port, which the kernel
//!   hands none of the VLANs' frames, where a packet socket on the port
//!   itself has every one of them first (roadmap M5.270). Broken by the VLAN's DHCP messages heard on the port untagged as
//!   well: at the port's `tc` ingress, which the kernel runs after the
//!   port's packet sockets and before the VLAN's interface and any link
//!   above the port, a copy of each without its tag handed to the port
//!   again, the message itself passed on tagged.
//!
//! A card of a bond plugged in again while the machine runs is no claim's:
//! that its own unit judges it for the bond's networks as it comes back --
//! first while the kernel refuses its unit's run, then with nothing refused
//! -- is asked by the test daemon's `card-returned`, which a test of the
//! machine's own runs in the QEMU test of the router alone
//! ([`card_returning`] its arguments): the refusal takes the program off the
//! card, and atomos never takes a protection away to see whether it may
//! (D-20261224-1421, decision 0086 as amended 2026-12-24).
//!
//! What the spoofed and the double-tagged flood show from the wire,
//! `ingress:verdicts` shows of the program itself, frame by frame: a third
//! tag dropped, every way a tag within a tag reads judged as the kernel
//! strips it, and a known client's source that names another hardware
//! address a newcomer.
//!
//! A breaker changes what the image wrote under `/etc` in place, keeping
//! the original under `/run` until the mend puts it back, or lays a drop-in
//! under `/run`: a whole file of the same name under `/run` is overridden by
//! the image's under `/etc` and would break nothing.

use atomos_ingress_definition::attachment::{Attachment, Protection};
use atomos_ingress_definition::layout::{LINKS, PINS};
use atomos_ingress_definition::leases;
use atomos_ingress_definition::units::{PROGRAM, instance, network_words, upholding};

use super::networks::{KEA_SOCKETS, kea_configuration, kea_interfaces, kea_unit};
use super::{
    Beside, Breaker, Check, DropIn, Expectation, Flood, Level, Origin, Outcome, Restart, Section,
    quoted,
};
use crate::schema::Config;
use crate::schema::networks::{Dhcp, Network};

/// The unit of atomos's name the privilege's breaker starts holding
/// `CAP_BPF`.
const HOLDING: &str = "atomos-held-bpf.service";

/// Every claim of the ingress program on `config`'s machine.
#[must_use]
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let attachments = crate::ingress::attachments(config);
    let Some(first) = config.networks.first() else {
        return Vec::new();
    };
    if attachments.is_empty() {
        return Vec::new();
    }
    let object = atomos_ingress_definition::layout::OBJECT;
    let mut out = vec![
        Expectation {
            id: "ingress:verdicts".to_owned(),
            level: Level::Two,
            origin: Origin::placed("networks.role", &first.role),
            check: Check::IngressVerdicts,
            breaker: Breaker::Commands {
                breaks: format!("mount --bind /dev/null {object}"),
                mends: format!("umount {object}"),
                outcome: Outcome::Otherwise,
            },
        },
        Expectation {
            id: "ingress:privilege_unheld".to_owned(),
            level: Level::Three,
            origin: Origin::placed("networks.role", &first.role),
            check: Check::IngressPrivilegeUnheld,
            breaker: Breaker::Commands {
                breaks: format!(
                    "systemd-run --unit={HOLDING} -p DynamicUser=yes -p \
                     AmbientCapabilities=CAP_BPF -p CapabilityBoundingSet=CAP_BPF \
                     /usr/bin/sleep infinity"
                ),
                mends: format!("systemctl stop {HOLDING}"),
                outcome: Outcome::Otherwise,
            },
        },
    ];
    out.extend(attached(config));
    let served = served(config, &attachments);
    let names: Vec<&str> = served
        .iter()
        .map(|(network, _)| network.name.value.as_str())
        .collect();
    for (network, dhcp) in &served {
        out.push(Expectation {
            id: format!("ingress:served/{}", network.name.value),
            level: Level::Three,
            origin: Origin::placed("networks.dhcp", &dhcp.range),
            check: Check::IngressServed {
                interface: network.name.value.clone(),
            },
            breaker: unserved(&network.name.value),
        });
    }
    let every: Vec<&str> = attachments
        .iter()
        .map(|attachment| attachment.interface.as_str())
        .collect();
    out.extend(held_back(config, &served));
    out.extend(restarted(config, &served));
    out.extend(late(config, &served, (&names, &every)));
    out.extend(remade(config, &served, &every));
    out.extend(floods(config, &served, &attachments));
    out.extend(alone(&served, &attachments));
    out
}

/// Each network of `attachments` the program limits DHCP on: one this
/// machine serves by DHCP, whose range its claims are placed at.
fn served<'a>(config: &'a Config, attachments: &[Attachment]) -> Vec<(&'a Network, &'a Dhcp)> {
    config
        .networks
        .iter()
        .filter_map(|network| {
            let dhcp = network.dhcp.as_ref()?;
            attachments
                .iter()
                .any(|attachment| {
                    attachment.interface == network.name.value
                        && attachment.protections.contains(&Protection::Dhcp)
                })
                .then_some((network, dhcp))
        })
        .collect()
}

/// Each network of `served` that arrives untagged on a port claimed to
/// hear nothing of each VLAN of `served` on the same port -- one of
/// `attachments` with a VLAN sharing a socket with it -- placed at its
/// range: a VLAN Kea serves, whose own server's answer shows that what was
/// sent on it reached the machine. Broken by the VLAN's DHCP messages heard
/// on the port untagged as well, and as tagged as before
/// ([`heard_untagged`]).
fn alone(served: &[(&Network, &Dhcp)], attachments: &[Attachment]) -> Vec<Expectation> {
    let attachment = |name: &str| {
        attachments
            .iter()
            .find(|attachment| attachment.interface == name)
    };
    let mut out = Vec::new();
    for (network, dhcp) in served {
        let name = &network.name.value;
        let Some(port) = attachment(name).filter(|port| port.vlan.is_none()) else {
            continue;
        };
        for (from, vlan) in served.iter().filter_map(|(other, _)| {
            let from = attachment(&other.name.value)?;
            let vlan = from.vlan?;
            from.sockets
                .iter()
                .any(|socket| port.sockets.contains(socket))
                .then_some((&from.interface, vlan))
        }) {
            out.push(Expectation {
                id: format!("ingress:dhcp_alone/{name}/{from}"),
                level: Level::Four,
                origin: Origin::placed("networks.dhcp", &dhcp.range),
                check: Check::DhcpAlone {
                    from: from.clone(),
                    served: name.clone(),
                },
                breaker: heard_untagged(from, vlan),
            });
        }
    }
    out
}

/// The DHCP messages of `from`, the VLAN `vlan`, heard on its port untagged
/// as well: at the port's `tc` ingress -- which the kernel runs after the
/// port's packet sockets and before the VLAN's interface and any link above
/// the port -- each has its tag taken off, a copy of it handed to the port
/// again as a frame that arrived untagged, which every server of the
/// network the port carries untagged hears, and the tag put back, so that
/// the VLAN's own server still answers the message. The port is found as
/// the VLAN's interface's lower one. Mended by the ingress queueing
/// discipline taken away. Measured in namespaces with the port's network
/// on a `passthru` link (measurement 0487): broken, the
/// network's Kea offered its address to a discovery sent on the VLAN, and
/// the VLAN's Kea answered it too; mended, the VLAN's alone. Its claim
/// meets another answer: a server of another network answers the message.
fn heard_untagged(from: &str, vlan: u16) -> Breaker {
    let port = format!(
        "port=$(basename /sys/class/net/{}/lower_* | cut -c7-)",
        quoted(from)
    );
    Breaker::Commands {
        breaks: format!(
            "{port} && tc qdisc add dev \"$port\" handle ffff: ingress && tc filter add dev \
             \"$port\" parent ffff: protocol 802.1Q flower vlan_id {vlan} vlan_ethtype ipv4 \
             ip_proto udp dst_port 67 action vlan pop pipe action mirred ingress mirror dev \
             \"$port\" pipe action vlan push id {vlan}"
        ),
        mends: format!("{port} && tc qdisc del dev \"$port\" handle ffff: ingress"),
        outcome: Outcome::Otherwise,
    }
}

/// The claims of every network the program is attached for, placed at its
/// role, which decides what it does there.
fn attached(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    // Every network the program is attached for, placed at its role, which
    // decides what it does there: what the running kernel does, which
    // settles -- a VLAN's interface NetworkManager makes is attached for
    // once it appears.
    for (network, attachment) in crate::ingress::attached(config) {
        let name = &network.name.value;
        let origin = Origin::placed("networks.role", &network.role);
        out.push(Expectation {
            id: format!("ingress:attached/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::IngressAttached {
                interface: name.clone(),
            },
            breaker: Breaker::Commands {
                breaks: unlinked(config, name),
                mends: super::restarted(&instance(name), super::Restart::Waited),
                outcome: Outcome::Otherwise,
            },
        });
        // What arrives untagged on a port: a DHCP message tagged for a VLAN
        // the port does not carry dropped before a packet socket of the
        // network's reads it as its own.
        if attachment.vlan.is_none()
            && let Some(vlan) = uncarried(config)
        {
            out.push(Expectation {
                id: format!("ingress:uncarried/{name}"),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::IngressUncarried {
                    interface: name.clone(),
                    vlan,
                },
                breaker: carried(name, vlan),
            });
        }
        // A frame judged as the network's is one the program records under
        // its number: where it holds newcomers or broadcasters to budgets.
        if let Some(vlan) = attachment.vlan
            && (attachment.protections.contains(&Protection::Dhcp)
                || attachment.protections.contains(&Protection::Storm))
        {
            out.push(Expectation {
                id: format!("ingress:judged/{name}"),
                level: Level::Three,
                origin,
                check: Check::IngressJudged {
                    interface: name.clone(),
                    number: attachment.number,
                    vlan,
                },
                breaker: misjudged(&attachment, vlan, &crate::ingress::cards(config)),
            });
        }
    }
    out
}

/// The highest VLAN no network of `config`'s is declared with: one no port
/// of the machine's carries for a network of its own.
fn uncarried(config: &Config) -> Option<u16> {
    (1..=4094).rev().find(|vid| {
        !config
            .networks
            .iter()
            .any(|network| network.vlan.as_ref().is_some_and(|vlan| vlan.value == *vid))
    })
}

/// `vlan` made one the program judges as the network `name`'s on each
/// interface its frames arrive on: an entry for it in the live table of
/// interfaces beside each the network's own frames are judged by, naming
/// the network -- the test daemon's `xdp-carry`, under the pins' lock -- so
/// that a DHCP message tagged `vlan` is let through as the network's.
/// Mended by each such entry taken away, `xdp-uncarry`. Its claim meets
/// another answer: the message let through.
fn carried(name: &str, vlan: u16) -> Breaker {
    let testd = super::reading::TESTD;
    let interface = quoted(name);
    Breaker::Commands {
        breaks: format!("{testd} xdp-carry {interface} {vlan}"),
        mends: format!("{testd} xdp-uncarry {interface} {vlan}"),
        outcome: Outcome::Otherwise,
    }
}

/// The links that run the program for the network `name` taken away, each
/// by its pin -- the kernel takes a link off as its last pin goes: on a
/// bond, each card's the bond holds -- the bond by the name its untagged
/// network gives it ([`Config::socket_device`]); else the port's, the
/// interface's own or the one its VLAN or its link is on. A pin not there
/// fails the breaker.
fn unlinked(config: &Config, name: &str) -> String {
    let links = format!("{PINS}/{LINKS}");
    match config
        .machine
        .as_ref()
        .and_then(|machine| machine.bond_of(name))
    {
        Some(bond) => format!(
            "for card in /sys/class/net/{}/lower_*; do rm {links}/\"$(cat \"$card/ifindex\")\" || \
             exit 1; done",
            quoted(&config.socket_device(&bond.network))
        ),
        None => format!("rm {links}/$(cat /sys/class/net/{}/iflink)", quoted(name)),
    }
}

/// The network of `attachment` judged as another VLAN's: its unit started
/// again with the attachment naming the VLAN after `vlan`, so that a frame
/// tagged `vlan` finds no entry of the network's -- judged as the port's
/// untagged network's, or as nobody's -- told of `cards` what the unit is
/// told ([`network_words`]). Mended by the drop-in taken away and the unit
/// started again. Its claim meets another answer: the frame recorded under
/// another number, or under none.
fn misjudged(attachment: &Attachment, vlan: u16, cards: &[String]) -> Breaker {
    let mut moved = attachment.clone();
    moved.vlan = Some(vlan % 4094 + 1);
    let unit = instance(&attachment.interface);
    let start = format!(
        "ExecStart=\nExecStart={PROGRAM} {}\n",
        network_words("attach", &moved, cards).join(" ")
    );
    let drop_in = super::DropIn::new(&unit, super::BROKEN_DROP_IN);
    let (breaks, mends) = (
        drop_in.laid(&[(super::Section::Service, &start)]),
        drop_in.taken(),
    );
    Breaker::Commands {
        breaks: format!(
            "{breaks} && {}",
            super::restarted(&unit, super::Restart::Waited)
        ),
        mends: format!(
            "{mends} && {}",
            super::restarted(&unit, super::Restart::Waited)
        ),
        outcome: Outcome::Otherwise,
    }
}

/// The breaker of `ingress:served/<name>`, which bites whichever way the
/// claim holds: the network's Kea told to serve no interface, its
/// configuration kept under `/run` and its interface list emptied -- the
/// edit held to the line it makes, so that a file whose format drifted
/// stops the breaker rather than break nothing; and then, where the interface is there,
/// that Kea started again -- it holds no socket on it -- and where it is
/// not, an interface of its name made, a dummy, so that the network is
/// there and its Kea, started by the network's unit as the interface
/// appears, serves it not. Starting the Kea of a network whose interface is
/// not there would wait for a device that never comes (the flagship's
/// breaking boot, on a machine without the network's card). Mended by the
/// configuration put back and, as the break went, that Kea started again
/// or the dummy taken away, which stops the network's unit and its Kea
/// with it. Its claim meets another answer: a Kea that holds no socket on
/// the interface.
fn unserved(name: &str) -> Breaker {
    let configuration = kea_configuration(name);
    let kept = format!("/run/atomos-broken-kea-{name}.conf");
    let made = quoted(&format!("/run/atomos-broken-kea-{name}.made"));
    let serving = kea_interfaces(&[name]).replace('[', "\\[");
    let none = kea_interfaces(&[]);
    let unit = quoted(&kea_unit(name));
    let interface = quoted(name);
    Breaker::Commands {
        breaks: format!(
            "cp -p {configuration} {kept} && sed -i {} {configuration} && grep -qF {} \
             {configuration} && if ip link show dev {interface} > /dev/null 2>&1; then \
             systemctl restart {unit}; else ip link add name {interface} type dummy && touch \
             {made}; fi",
            quoted(&format!("s/{serving}/{none}/")),
            quoted(&none),
            configuration = quoted(&configuration),
            kept = quoted(&kept),
        ),
        mends: format!(
            "mv {} {} && if [ -e {made} ]; then rm {made} && ip link delete {interface}; else \
             systemctl restart {unit}; fi",
            quoted(&kept),
            quoted(&configuration),
        ),
        outcome: Outcome::Otherwise,
    }
}

/// What starts a network's unit as its interface appears anew held aside
/// under `/run`, out of every place systemd reads: each of `networks`'
/// device's upholding drop-in -- every network the program is attached for
/// -- systemd told. Mended by each put back, systemd told, and each
/// network's unit started again: whichever appeared anew while they were
/// aside, nothing started. Its claim meets a stopped unit: once the
/// interface is back, the network's unit is not active and its Kea does not
/// run.
fn upholding_held_aside(networks: &[&str]) -> Breaker {
    held_aside(networks.iter().map(|network| {
        (
            upholding(network),
            format!("/run/atomos-held-upholds-{network}.conf"),
            instance(network),
        )
    }))
}

/// Each drop-in of `aside` -- its path, where it is kept while it is
/// broken, and the unit it upholds -- held aside, systemd told; mended by
/// each put back, systemd told, and each unit started again, its refusal
/// of a restart by hand lifted for that restart alone (`restarted` of the
/// claims' module): a network's unit holds a protection and is kept on
/// while the machine runs (decision 0086 as amended 2026-12-24).
fn held_aside(aside: impl Iterator<Item = (String, String, String)>) -> Breaker {
    let (mut breaks, mut mends, mut restarts) = (Vec::new(), Vec::new(), Vec::new());
    for (drop_in, kept, unit) in aside {
        breaks.push(format!("mv {} {}", quoted(&drop_in), quoted(&kept)));
        mends.push(format!("mv {} {}", quoted(&kept), quoted(&drop_in)));
        restarts.push(super::restarted(&unit, super::Restart::Waited));
    }
    Breaker::Commands {
        breaks: format!("{} && systemctl daemon-reload", breaks.join(" && ")),
        mends: format!(
            "{} && systemctl daemon-reload && {}",
            mends.join(" && "),
            restarts.join(" && ")
        ),
        outcome: Outcome::Stopped,
    }
}

/// The starvations claimed on each network of `served`, each broken by the
/// limit lifted on its network alone.
fn floods(
    config: &Config,
    served: &[(&Network, &Dhcp)],
    attachments: &[Attachment],
) -> Vec<Expectation> {
    let mut out = Vec::new();
    for (network, dhcp) in served {
        let name = &network.name.value;
        let floods = [
            Some(("dhcp_flood", Flood::MadeUp)),
            Some(("dhcp_flood_spoofed_source", Flood::SpoofedSource)),
            config
                .tagged_vlan(network)
                .map(|_| ("dhcp_flood_double_tagged", Flood::DoubleTagged)),
        ];
        for (claim, flood) in floods.into_iter().flatten() {
            out.push(Expectation {
                id: format!("ingress:{claim}/{name}"),
                level: Level::Four,
                origin: Origin::placed("networks.dhcp", &dhcp.range),
                check: Check::DhcpFloodWithstood {
                    network: name.clone(),
                    flood,
                },
                breaker: unlimited(attachments, name, &crate::ingress::cards(config)),
            });
        }
    }
    out
}

/// A network's Kea held back where the program does not protect: once, on
/// the first of `served` that arrives tagged -- the interface made last --
/// or else the first, the Kea's unit read to be bound to the network's unit
/// (`BindsTo=`), so that it stops with it and starts only once it attached
/// the program. Read, never tried: holding the program back takes it off
/// the network, which no claim an image carries does (D-20261224-1421, the
/// coordinator's ruling of 2026-12-25); the QEMU test of the gateway asks
/// that by the test daemon's `held-back`. Broken by the Kea's binding to
/// the network's unit -- its `BindsTo=` and `After=` -- taken out of its
/// unit file, the file kept under `/run`: a dependency is one no drop-in
/// can take away.
fn held_back(config: &Config, served: &[(&Network, &Dhcp)]) -> Option<Expectation> {
    let (network, dhcp) = served
        .iter()
        .find(|(network, _)| config.tagged_vlan(network).is_some())
        .or_else(|| served.first())?;
    let name = &network.name.value;
    let unit = format!("/etc/systemd/system/{}", kea_unit(name));
    let kept = format!("/run/atomos-broken-{}", kea_unit(name));
    let binding = instance(name);
    let escaped = binding.replace('.', "\\.");
    Some(Expectation {
        id: format!("ingress:dhcp_held_back/{name}"),
        level: Level::Three,
        origin: Origin::placed("networks.dhcp", &dhcp.range),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=BindsTo".to_owned(),
                kea_unit(name),
            ],
            needle: binding,
        },
        breaker: Breaker::Commands {
            breaks: format!(
                "cp -p {unit} {kept} && sed -i {bound} {unit} && ! grep -qE {bound_lines} {unit} && \
                 systemctl daemon-reload",
                bound = quoted(&format!("/^\\(BindsTo\\|After\\)=.*{escaped}/d")),
                bound_lines = quoted(&format!("^(BindsTo|After)=.*{escaped}")),
                unit = quoted(&unit),
                kept = quoted(&kept)
            ),
            mends: format!(
                "mv {} {} && systemctl daemon-reload",
                quoted(&kept),
                quoted(&unit),
            ),
            outcome: Outcome::Otherwise,
        },
    })
}

/// A VLAN's Kea stopped and started again, as after a fault, in the state
/// in which Kea 2.6.3 took another network's interface: once, on the first
/// of `served` that arrives tagged -- an interface NetworkManager takes
/// down and brings up again, made after a Kea started -- beside the first
/// other of `served` with an address of the machine's own, whose Kea the
/// daemon keeps trying its sockets. None where no network arrives tagged,
/// or none other has such an address. Broken by [`adopting`] on that
/// other.
fn restarted(config: &Config, served: &[(&Network, &Dhcp)]) -> Option<Expectation> {
    let (network, dhcp) = served
        .iter()
        .find(|(network, _)| config.tagged_vlan(network).is_some())?;
    let name = &network.name.value;
    let (other, address) = served.iter().find_map(|(other, _)| {
        let address = other.address.value.fixed()?.host().to_string();
        (other.name.value != *name).then_some((&other.name.value, address))
    })?;
    let (unit, other_unit) = (quoted(&kea_unit(name)), quoted(&kea_unit(other)));
    Some(Expectation {
        id: format!("ingress:dhcp_restarted/{name}"),
        level: Level::Three,
        origin: Origin::placed("networks.dhcp", &dhcp.range),
        check: Check::DhcpRestarted {
            interface: name.clone(),
            taking_down: connection("down", name),
            bringing_up: connection("up", name),
            stopping: format!("systemctl stop {unit}"),
            starting: format!("systemctl start {unit}"),
            beside: Beside {
                network: other.clone(),
                address,
                stopping: format!("systemctl stop {other_unit}"),
                starting: format!("systemctl start {other_unit}"),
            },
        },
        breaker: adopting(other, name),
    })
}

/// The script that has NetworkManager take the VLAN `name`'s interface down
/// and make it again: another interface, with another index.
fn remaking(name: &str) -> String {
    format!("{} && {}", connection("down", name), connection("up", name))
}

/// The script that has NetworkManager take the connection `name` `down`
/// or bring it `up`.
fn connection(verb: &str, name: &str) -> String {
    format!("nmcli connection {verb} id {}", quoted(name))
}

/// The breaker of `ingress:dhcp_restarted/<taken>`: the Kea of `other` told
/// to serve `taken`'s interface beside its own, and to try the sockets it
/// could not open again every half second, for as long as it runs -- its
/// configuration kept under `/run`, the edit held to the lines it makes --
/// and started again. At its start the port of `taken` is held by `taken`'s
/// own Kea; the Kea of `other` holds a packet socket on `taken`'s interface
/// beside it and tries the port every half second -- configured to, where
/// Kea 2.6.3's retry opened an interface made since it started
/// unconfigured: another network's Kea on the interface, the symptom the
/// claim sees before it makes anything (measurement 0352 §6; the oracle
/// `each_network_s_kea_holds_its_own_interface_s_port_and_no_other_s` shows
/// the retry's own path). Mended by the configuration put back and the Kea
/// of `other` started again, and then `taken`'s, which found its port held.
/// Its claim meets another answer: another network's Kea on the interface.
fn adopting(other: &str, taken: &str) -> Breaker {
    let configuration = quoted(&kea_configuration(other));
    let kept = quoted(&format!("/run/atomos-broken-kea-{other}-adopting.conf"));
    let own = kea_interfaces(&[other]).replace('[', "\\[");
    let both = kea_interfaces(&[other, taken]);
    let retrying = "\"service-sockets-require-all\": false, \"service-sockets-max-retries\": \
                    4294967295, \"service-sockets-retry-wait-time\": 500";
    let (unit, taken_unit) = (quoted(&kea_unit(other)), quoted(&kea_unit(taken)));
    Breaker::Commands {
        breaks: format!(
            "cp -p {configuration} {kept} && sed -i -e {} -e {} {configuration} && grep -qF {} \
             {configuration} && grep -qF {} {configuration} && systemctl restart {unit}",
            quoted(&format!("s/{own}/{both}/")),
            quoted(&format!("s/{KEA_SOCKETS}/{retrying}/")),
            quoted(&both),
            quoted(retrying),
        ),
        mends: format!(
            "mv {kept} {configuration} && systemctl restart {unit} && systemctl restart \
             {taken_unit}"
        ),
        outcome: Outcome::Otherwise,
    }
}

/// A card plugged in while the machine runs: once, on the first of
/// `served` whose port is a card of its own -- a bond's is the kernel's,
/// which no bus gives back ([`card_returning`] is a bond's card's) -- the claim
/// naming every network of `names`, the networks Kea serves, that arrives
/// on the card. Broken by every network's upholding held aside, so that
/// nothing starts the networks' units as their interfaces appear anew;
/// mended by every unit of `every` network the program is attached for
/// started again.
fn late(
    config: &Config,
    served: &[(&Network, &Dhcp)],
    (names, every): (&[&str], &[&str]),
) -> Option<Expectation> {
    let (network, dhcp) = served
        .iter()
        .find(|(network, _)| !on_a_bond(config, &network.name.value))?;
    let name = &network.name.value;
    let networks: Vec<&str> = names
        .iter()
        .copied()
        .filter(|other| *other == name || on_one_card(config, name, other))
        .collect();
    Some(Expectation {
        id: format!("ingress:late_port/{name}"),
        level: Level::Four,
        origin: Origin::placed("networks.dhcp", &dhcp.range),
        check: Check::IngressLatePort {
            interface: name.clone(),
            networks: networks
                .iter()
                .map(|network| (*network).to_owned())
                .collect(),
        },
        breaker: upholding_held_aside(every),
    })
}

/// What the test daemon's `card-returned` is asked on `config`'s machine,
/// by a test of the machine's own in the QEMU test of the router alone --
/// no claim an image carries asks it, since it has the kernel refuse a
/// card's unit's run, which takes the program off the card: the first
/// network Kea serves that arrives on a bond of two cards or more -- one
/// card taken off, the bond stays on the cards left -- its number, the VLAN
/// it arrives tagged with or 0, and the bond's first card the program judges
/// ([`crate::ingress::cards`]), by its socket and by the name its unit is
/// known by ([`card_name`](atomos_ingress_definition::units::card_name)).
/// None where no network served is on such a bond.
#[must_use]
pub(super) fn card_returning(config: &Config) -> Option<[String; 5]> {
    let machine = config.machine.as_ref()?;
    let attachments = crate::ingress::attachments(config);
    let served = served(config, &attachments);
    let (network, bond) = served.iter().find_map(|(network, _)| {
        machine
            .bond_of(&network.name.value)
            .filter(|bond| bond.sockets.len() >= 2)
            .map(|bond| (network, bond))
    })?;
    let name = &network.name.value;
    let socket = crate::ingress::cards(config)
        .into_iter()
        .find(|socket| bond.sockets.contains(socket))?;
    let attachment = attachments
        .iter()
        .find(|attachment| attachment.interface == *name)?;
    let card = atomos_ingress_definition::units::card_name(&attachments, &socket)?;
    Some([
        name.clone(),
        attachment.number.to_string(),
        attachment.vlan.unwrap_or(0).to_string(),
        socket,
        card,
    ])
}

/// A VLAN made again by NetworkManager while its port stays: once, on the
/// first of `served` that arrives tagged. Broken as [`late`] is.
fn remade(config: &Config, served: &[(&Network, &Dhcp)], every: &[&str]) -> Option<Expectation> {
    let (network, dhcp) = served
        .iter()
        .find(|(network, _)| config.tagged_vlan(network).is_some())?;
    let name = &network.name.value;
    Some(Expectation {
        id: format!("ingress:vlan_remade/{name}"),
        level: Level::Four,
        origin: Origin::placed("networks.dhcp", &dhcp.range),
        check: Check::IngressVlanRemade {
            interface: name.clone(),
            remaking: remaking(name),
        },
        breaker: upholding_held_aside(every),
    })
}

/// Whether the networks `one` and `other` arrive on one socket of a bound
/// machine, by the one reader of a network's port the rule of where the
/// program is attached asks too ([`crate::ingress::port_of`]).
fn on_one_card(config: &Config, one: &str, other: &str) -> bool {
    let port = |name: &str| {
        config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .and_then(|network| crate::ingress::port_of(config, network))
    };
    config.machine.is_some() && port(one).is_some() && port(one) == port(other)
}

/// Whether the network `name` arrives on a bond: one bonded itself, or a
/// VLAN on the bond, as the machine's binding names its socket.
fn on_a_bond(config: &Config, name: &str) -> bool {
    config
        .machine
        .as_ref()
        .is_some_and(|machine| machine.bond_of(name).is_some())
}

/// The DHCP limit lifted on the network `name`: its unit started again
/// with its attachment among `attachments` limiting no DHCP, so that the
/// program still protects the network -- its Kea, bound to the unit,
/// serves it -- and a flood reaches Kea unlimited. An unlimited starvation
/// leaves the pool empty: the mend gives the network's Kea back its leases
/// as they were before the break, and starts both again. Every file of
/// them is kept by its name under `/run` while Kea is stopped, before the
/// limit is lifted, and put back in its place -- or the file taken away,
/// where there was none -- while Kea is stopped again: the flood's leases
/// go, and every lease a client of the network held before the break is
/// held again, which forgetting them all would hand the next client that
/// asks -- a starvation's own new client among them, which declines an
/// address it finds answering (RFC 2131, 4.4.1) and so takes it from its
/// holder for as long as Kea holds it declined. The unit is told of
/// `cards` what it is told ([`network_words`]) Its claim meets another
/// answer: the flood took more leases than the budget lets be taken --
/// what the fault does whatever the pool's size, and what the claim judges
/// first.
fn unlimited(attachments: &[Attachment], name: &str, cards: &[String]) -> Breaker {
    let lifted = attachments
        .iter()
        .find(|attachment| attachment.interface == name)
        .map_or_default(|attachment| {
            let mut lifted = attachment.clone();
            lifted.protections.remove(&Protection::Dhcp);
            lifted.subnet = None;
            network_words("attach", &lifted, cards).join(" ")
        });
    let unit = instance(name);
    let start = format!("ExecStart=\nExecStart={PROGRAM} {lifted}\n");
    let drop_in = super::DropIn::new(&unit, super::BROKEN_DROP_IN);
    let (breaks, mends) = (
        drop_in.laid(&[(super::Section::Service, &start)]),
        drop_in.taken(),
    );
    let file = leases::of(std::path::Path::new(leases::STATE), name);
    let (kept, put_back): (Vec<String>, Vec<String>) = ["", ".2", ".1", ".completed"]
        .iter()
        .map(|suffix| {
            let held = format!("{}{suffix}", file.display());
            let aside = quoted(&format!(
                "/run/atomos-broken-{}",
                held.rsplit('/').next().unwrap_or_default()
            ));
            let held = quoted(&held);
            (
                format!("rm -f {aside} && {{ [ ! -e {held} ] || cp -p {held} {aside}; }}"),
                format!("if [ -e {aside} ]; then mv -f {aside} {held}; else rm -f {held}; fi"),
            )
        })
        .unzip();
    let kea = quoted(&kea_unit(name));
    let restarted = super::restarted(&unit, super::Restart::Waited);
    Breaker::Commands {
        breaks: format!(
            "systemctl stop {kea} && {} && {breaks} && {restarted} && systemctl start {kea}",
            kept.join(" && ")
        ),
        mends: format!(
            "{mends} && systemctl stop {kea} && {} && {restarted} && systemctl start {kea}",
            put_back.join(" && ")
        ),
        outcome: Outcome::Otherwise,
    }
}

/// The script that holds the ingress program back from `interface`, which
/// the test daemon's `held-back` runs (decision 0086) -- asked by the QEMU
/// test of the gateway alone, never by a claim an image carries, since it
/// takes the program off the network (D-20261224-1421, the coordinator's
/// ruling of 2026-12-25): a runtime drop-in of its own
/// name -- beside a breaker's, `atomos-broken.conf` -- has the network's
/// unit wait, in place of its attach, for as long as it is not stopped;
/// then the unit is started again without waiting for it: it stops as ever
/// -- the network's entries and statement taken away, its Kea, bound to it,
/// stopped first -- and stays in its start, attaching nothing, its Kea's
/// start waiting behind it. Laid by the breakers' own drop-ins' writer
/// (`unit_files::DropIn`), the one place a unit's section is laid over a
/// machine under test.
#[must_use]
pub fn holding_back(interface: &str) -> String {
    let unit = atomos_ingress_definition::units::instance(interface);
    let laid = DropIn::new(&unit, HELD_BACK_DROP_IN).laid(&[(
        Section::Service,
        "ExecStart=\nExecStart=/usr/bin/sleep infinity\nTimeoutStartSec=infinity\n",
    )]);
    format!("{laid} && {}", super::restarted(&unit, Restart::Queued))
}

/// The script that releases the program again over `interface`: the
/// drop-in of [`holding_back`] taken away, whether it was laid or not, and
/// the network's unit started again -- its Kea with it.
#[must_use]
pub fn releasing(interface: &str) -> String {
    let unit = atomos_ingress_definition::units::instance(interface);
    format!(
        "rm -f {} && {}",
        DropIn::new(&unit, HELD_BACK_DROP_IN).file(),
        super::restarted(&unit, Restart::Waited)
    )
}

/// What [`holding_back`]'s drop-in is named.
const HELD_BACK_DROP_IN: &str = "atomos-held-back";
