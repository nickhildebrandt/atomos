// SPDX-License-Identifier: Apache-2.0

//! What the XDP ingress program claims (decision 0086), on a machine
//! [`crate::ingress::attachments`] attaches it on:
//!
//! - `ingress:verdicts`: the kernel, running the image's own program on
//!   frames the daemon makes, drops what the ruleset's early chain drops
//!   and lets the rest through -- a client's DHCP message from the
//!   unspecified address among it -- reads a frame behind a priority tag,
//!   lets a frame tagged for a VLAN pass, holds a client with a lease and a
//!   flood of newcomers to their budgets, never makes a newcomer known
//!   however often it is seen, and under a flood of 300,000 made-up sources
//!   keeps every record it had -- and says what a frame costs it. Broken by
//!   the object hidden.
//! - `ingress:reattached`: `atomos-node`'s own round, over an instance of
//!   the image's program attached by links to an interface the daemon
//!   makes and a VLAN on it, attaches it again once the kernel has taken
//!   the links off under it -- both gone and made again at the same
//!   indices, so that nothing but the kernel's word on a link tells it --
//!   and says it in the journal; and through the loader's detach and the
//!   round's reattach of each, the program judges a frame for the VLAN at
//!   every step. Broken by the object hidden, which nothing attaches.
//! - `ingress:attached/<interface>`: on every interface the program is
//!   attached to, the program the kernel runs there is the image's: its tag
//!   is the one the kernel gives the image's object, whose digest is the
//!   pinned one. Broken while the unit runs: its restart held back by a
//!   drop-in, its process killed -- no shutdown of its own, the kernel
//!   closing its links -- which the claim, asking the kernel rather than
//!   the unit, sees within the breaker's patience; mended by the drop-in
//!   taken away and the unit started again, which attaches anew.
//! - `ingress:dhcp_flood/<network>`: a starvation -- every made-up hardware
//!   address asking twice, and taking each address it is offered -- takes
//!   no more leases, and is answered with no more offers, than the
//!   newcomers' budgets let through, while a
//!   client with a lease is leased again within a minute and a new client
//!   after the flood still finds a free address. Broken by `atomos-node`
//!   stopped, which lets the whole flood through and empties the pool;
//!   mended by Kea's leases forgotten -- the flood's with them -- and both
//!   started again.
//! - `ingress:dhcp_flood_spoofed_source/<network>`: the same starvation
//!   sent from the hardware address of the client that holds a lease --
//!   its source borrowed, the address asked for made up -- is held to one
//!   newcomer's budget, and the client, asking for itself, keeps its own.
//!   Broken as `dhcp_flood` is.
//! - `ingress:dhcp_flood_double_tagged/<network>`, on a network that
//!   arrives tagged: the same starvation with a priority tag within the VLAN's tag --
//!   which the VLAN's interface strips once more and hands Kea's packet
//!   socket as its own -- is held to the VLAN's newcomers' budget. Broken
//!   as `dhcp_flood` is.
//!
//! What the two last show from the wire, `ingress:verdicts` shows of the
//! program itself, frame by frame: a third tag dropped, every way a tag
//! within a tag reads judged as the kernel strips it, and a known client's
//! source that names another hardware address a newcomer.

use atomos_node::program::UNIT;
use atomos_node::xdp::Protection;
use atomos_node::xdp::leases::LEASES;

use super::{Breaker, Check, Expectation, Flood, Level, Origin};
use crate::schema::Config;

/// Kea's unit, which hands the leases out.
const DHCP_SERVER: &str = "kea-dhcp4-server.service";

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
    let killed = super::dropped_in_sections(
        UNIT,
        &[(super::Section::Service, "Restart=no\n")],
        Some((
            &format!("systemctl kill --signal=KILL {}", super::quoted(UNIT)),
            &format!("systemctl start {}", super::quoted(UNIT)),
        )),
    );
    let object = atomos_node::xdp::layout::OBJECT;
    let hidden = Breaker::Commands {
        breaks: format!("mount --bind /dev/null {object}"),
        mends: format!("umount {object}"),
    };
    let mut out = vec![
        Expectation {
            id: "ingress:verdicts".to_owned(),
            level: Level::Two,
            origin: Origin::placed("networks.role", &first.role),
            check: Check::IngressVerdicts,
            breaker: hidden.clone(),
        },
        Expectation {
            id: "ingress:reattached".to_owned(),
            level: Level::Two,
            origin: Origin::placed("networks.role", &first.role),
            check: Check::IngressReattached,
            breaker: hidden,
        },
    ];
    // Every interface the program is attached to, placed at its network's
    // role, which decides what it does there.
    let attached = config.networks.iter().filter(|network| {
        attachments
            .iter()
            .any(|attachment| attachment.interface == network.name.value)
    });
    for network in attached {
        out.push(Expectation {
            id: format!("ingress:attached/{}", network.name.value),
            level: Level::Two,
            origin: Origin::placed("networks.role", &network.role),
            check: Check::IngressAttached {
                interface: network.name.value.clone(),
            },
            breaker: killed.clone(),
        });
    }
    // Each network the program limits DHCP on: one this machine serves by
    // DHCP, whose range the claim is placed at.
    let limited = config.networks.iter().filter_map(|network| {
        let dhcp = network.dhcp.as_ref()?;
        attachments
            .iter()
            .any(|attachment| {
                attachment.interface == network.name.value
                    && attachment.protections.contains(&Protection::Dhcp)
            })
            .then_some((
                &network.name.value,
                config.tagged_vlan(network).is_some(),
                Origin::placed("networks.dhcp", &dhcp.range),
            ))
    });
    // An unlimited starvation leaves the pool empty: the mend forgets
    // Kea's leases, every file of them by its name, and starts both again
    // (systemd's count of their starts is the breaking run's to forget).
    let forgotten: Vec<String> = ["", ".2", ".1", ".completed"]
        .iter()
        .map(|suffix| format!("{LEASES}{suffix}"))
        .collect();
    let starved = Breaker::Commands {
        breaks: format!("systemctl stop {UNIT}"),
        mends: format!(
            "systemctl stop {DHCP_SERVER} && rm -f {} && systemctl start {DHCP_SERVER} && \
             systemctl start {UNIT}",
            forgotten.join(" ")
        ),
    };
    for (name, vlan, origin) in limited {
        let floods = [
            Some(("dhcp_flood", Flood::MadeUp)),
            Some(("dhcp_flood_spoofed_source", Flood::SpoofedSource)),
            vlan.then_some(("dhcp_flood_double_tagged", Flood::DoubleTagged)),
        ];
        for (claim, flood) in floods.into_iter().flatten() {
            out.push(Expectation {
                id: format!("ingress:{claim}/{name}"),
                level: Level::Four,
                origin: origin.clone(),
                check: Check::DhcpFloodWithstood {
                    network: name.clone(),
                    flood,
                },
                breaker: starved.clone(),
            });
        }
    }
    out
}
