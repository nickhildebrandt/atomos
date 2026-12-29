// SPDX-License-Identifier: Apache-2.0

//! What crosses between networks: the forward chain -- each route a
//! permission, the links between sites, a cluster's pods, a network's
//! clients kept apart or not -- and the address translation a route to the
//! outside needs.

use std::fmt::Write as _;

use atomos_config::filtering;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::peer_attempts_set;
use atomos_config::schema::networks::Role;

use super::{
    Carriage, POD_RANGE, PODS_BRIDGE, TRANSLATED, interfaces, named, pairs, pods_crossings,
};

/// What each link between sites (Q-274) forwards, written to `out`: what
/// this end's networks send to the other site's, and what the other site's
/// send to them -- by address, as the tunnel lets in nothing else from the
/// other end.
fn links_forwarding(config: &Config, out: &mut String) {
    for link in &config.links {
        let theirs = link.peer.carries.join(", ");
        let _ = writeln!(
            out,
            "\n\t\t# The link {} to {}: its networks and these, both ways.",
            link.name, link.peer.name
        );
        for own in &link.sends {
            let _ = writeln!(
                out,
                "\t\tiifname \"{own}\" oifname \"{}\" ip daddr {{ {theirs} }} accept\n\
                 \t\tiifname \"{}\" oifname \"{own}\" ip saddr {{ {theirs} }} accept",
                link.name, link.name
            );
        }
    }
}

/// What a member of a cluster (decision 0148) forwards, written to `out`:
/// its pods reach each other -- on this machine, across its bridge, and on
/// the others, through the pods' tunnel -- and the API servers of the other
/// members, which a pod asks by the cluster's own service address. Nothing
/// else: where else a pod may go is a policy of the cluster's (roadmap
/// M5.13). Nothing for a machine of no cluster.
fn pods_forwarding(config: &Config, out: &mut String) {
    if let Some(cluster) = &config.cluster {
        let others: Vec<&str> = cluster
            .others(config.name.value.as_reference())
            .map(|member| member.address.as_str())
            .collect();
        // Across the pods' interfaces alone -- their bridge, their own and
        // their tunnel -- each pair its rule: a pattern in an anonymous set
        // is no form every nft of a member reads.
        let said = |names: &[String]| match names {
            [one] => format!("\"{one}\""),
            several => {
                let several: Vec<&str> = several.iter().map(String::as_str).collect();
                named(&several)
            }
        };
        let _ = writeln!(
            out,
            "\n\t\t# The cluster {}'s pods, to each other.",
            cluster.name
        );
        for (from, to) in pods_crossings() {
            let _ = writeln!(
                out,
                "\t\tiifname {} oifname {} ip saddr {POD_RANGE} ip daddr {POD_RANGE} accept",
                said(&from),
                said(&to)
            );
        }
        if !others.is_empty() {
            let _ = writeln!(
                out,
                "\t\t# And to the other members' API servers.\n\
                 \t\tiifname \"{PODS_BRIDGE}\" oifname \"{}\" ip saddr {POD_RANGE} ip daddr {{ {} }} \
                 tcp dport {} accept",
                cluster.network,
                others.join(", "),
                atomos_config::project::API_PORT
            );
        }
    }
}

/// What may cross between networks, as the forward chain says it.
///
/// Every route is a **permission** and nothing here denies (§11b, and the
/// schema's own argument): an entry naming `ports` permits less than one that
/// does not, and cannot permit more. So there is no precedence to get
/// wrong and nothing to reconcile while debugging.
pub(super) fn forwarding(config: &Config) -> String {
    let mut out = String::new();

    // A connection forwarded out over a PPPoE session is told how large a
    // segment fits the line, as it starts: the session carries eight bytes of
    // its own in every frame, so a full Ethernet segment does not fit, and a
    // path that drops the message saying so stalls the connection instead
    // (Q-112: what the provider's line needs, done without being asked).
    let mut clamped: Vec<&str> = Vec::new();
    for route in &config.firewall.routes {
        let to = route.to.value.as_str();
        let dials = config
            .networks
            .iter()
            .any(|network| network.name.value == to && network.dials());
        if dials && !clamped.contains(&to) {
            clamped.push(to);
            let _ = writeln!(
                out,
                "\n\t\t# Out over the PPPoE session {to}: segments that fit its line.\n\
                 \t\toifname \"{to}\" tcp flags syn tcp option maxseg size set rt mtu"
            );
        }
    }

    for route in &config.firewall.routes {
        let (from, to) = (&route.from.value, &route.to.value);
        let _ = writeln!(out, "\n\t\t# {from} to {to}, and only what this says.");

        for (from, to) in pairs(config, from, to) {
            for carried in Carriage::of(route).sent() {
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{}\" oifname \"{}\" {carried} accept",
                    from.name, to.name
                );
            }
        }
    }

    links_forwarding(config, &mut out);
    pods_forwarding(config, &mut out);

    // A network's clients are kept apart (Q-492) -- WireGuard's peers among
    // them, on the network's own interface or beside its wire (Q-017): one
    // reaches another through this machine only on what a machine of the
    // project there opens to the network, at its address; everything else
    // one sends another is dropped, its sender counted. What a wire's switch
    // carries between them never comes here.
    let hairpins = atomos_config::openings::hairpins(config);
    for network in config
        .networks
        .iter()
        .filter(|network| network.keeps_clients_apart())
    {
        let own = &network.name.value;
        let on = interfaces(config, &[network]);
        let _ = writeln!(out, "\n\t\t# {own}'s clients are kept apart.");
        let mut let_through = false;
        for hairpin in hairpins.iter().filter(|hairpin| &hairpin.network == own) {
            let_through = true;
            let _ = writeln!(
                out,
                "\t\t# {} at {}: {}.\n\t\tiifname {on} oifname \"{own}\" {} accept",
                hairpin.machine,
                hairpin.address,
                hairpin.because,
                hairpin.matched()
            );
        }
        let _ = writeln!(
            out,
            "\t\t# {} from one client to another: dropped, its sender counted.\n\
             \t\tiifname {on} oifname {on} update @{} {{ ip saddr counter }} drop",
            if let_through {
                "Anything else"
            } else {
                "Anything"
            },
            peer_attempts_set(own)
        );
    }
    // Where the network says its clients reach each other, `isolation: none`
    // (Q-199), they do.
    for network in &config.networks {
        if network.role.value != Role::Provider || network.keeps_clients_apart() {
            continue;
        }
        let own = &network.name.value;
        let _ = writeln!(
            out,
            "\n\t\t# {own}'s clients reach each other.\n\
             \t\tiifname \"{own}\" oifname \"{own}\" accept"
        );
        if let Some(tunnel) = config.beside(network) {
            let _ = writeln!(
                out,
                "\t\t# And its WireGuard peers, beside its wire, are among them.\n\
                 \t\tiifname \"{tunnel}\" oifname \"{tunnel}\" accept\n\
                 \t\tiifname \"{tunnel}\" oifname \"{own}\" accept\n\
                 \t\tiifname \"{own}\" oifname \"{tunnel}\" accept"
            );
        }
    }
    out
}

/// The address translation a route to the outside needs.
///
/// A machine that routes to a network the internet is behind has to
/// translate, reaching in or not (Q-330): the router beyond it knows nothing
/// of the networks behind this machine. The rule names the interface rather
/// than an address: a public address changes, and a rule that named one
/// would be stale the moment it did (master prompt section 12).
pub(super) fn translation(config: &Config) -> String {
    let mut out = String::new();
    let outward = filtering::translated(config);

    if outward.is_empty() {
        return out;
    }

    let _ = writeln!(out, "\n\tchain translation {{");
    let _ = writeln!(
        out,
        "\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
    );
    // Here, not before the tracker: the timeout object binds only to an
    // entry the tracker has made and not yet confirmed, and a chain of
    // this hook sees each new connection once, whichever path it took.
    let _ = writeln!(
        out,
        "\t\t# A connection that leaves as this machine, remembered idle for as\n\
         \t\t# long as RFC 5382 asks of a translator; every other connection the\n\
         \t\t# kernel's five days.\n\
         \t\toifname {} ct timeout set \"{TRANSLATED}\"\n",
        named(&outward)
    );
    for network in outward {
        let _ = writeln!(
            out,
            "\t\t# What leaves through {network} leaves as this machine.",
        );
        let _ = writeln!(out, "\t\toifname \"{network}\" masquerade");
    }
    let _ = writeln!(out, "\t}}");
    out
}
