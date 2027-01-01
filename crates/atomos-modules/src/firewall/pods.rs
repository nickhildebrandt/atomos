// SPDX-License-Identifier: Apache-2.0

//! What the ruleset says of k3s's pods on a member of a cluster (decision
//! 0148): the interfaces their packets cross, their addresses, the set of
//! the member's own, and what they ask of the member itself.

use atomos_config::schema::Config;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT};
use atomos_ruleset::rules::{Field, Rule, Term};

use super::ipv4;

/// The bridge k3s's pods are on, a member of a cluster's: flannel's.
pub(super) const PODS_BRIDGE: &str = atomos_config::project::POD_BRIDGE;

/// The tunnel the pods' packets cross between members by: flannel's.
pub(super) const PODS_TUNNEL: &str = atomos_config::project::POD_TUNNEL;

/// The interfaces a pod's packet to another pod crosses a member by, each
/// as the ruleset names it, and the pairs a pod's packet goes in and out
/// by: in on its bridge, its own interface -- a frame bridged from it -- or
/// the tunnel, and out by any of them alike (decision 0148).
pub(super) fn pods_crossings() -> Vec<(Vec<String>, Vec<String>)> {
    let exact = vec![PODS_BRIDGE.to_owned(), PODS_TUNNEL.to_owned()];
    let own = vec![format!("{PODS_PREFIX}*")];
    let mut out = Vec::new();
    for from in [&exact, &own] {
        for to in [&exact, &own] {
            out.push((from.clone(), to.clone()));
        }
    }
    out
}

/// What the names of the interfaces k3s's pods are on begin with, one each,
/// which nftables matches with a `*` after it: every interface so named is
/// a pod's, as the configuration names none so.
pub(super) const PODS_PREFIX: &str = atomos_config::project::POD_INTERFACE_PREFIX;

/// The pods' addresses, as the ruleset says them.
pub(super) const POD_RANGE: &str = atomos_config::project::POD_RANGE;

/// The set of the addresses this member's own pods send from, which k3s's
/// unit fills ([`atomos_node::pods`]).
pub(super) const PODS_OWN: &str = atomos_node::pods::SET;

/// What a member of a cluster's pods ask of the member itself, on its
/// address on the cluster's network, as their packet arrives on their
/// bridge -- where the address is no local one of the bridge's, and the
/// check after it would drop the packet: its API server (decision 0148),
/// which the cluster's service address is translated to, and its resolver,
/// where it runs one (roadmap M5.245), which the kubelet tells them of.
/// Nothing for any other machine.
///
/// # Errors
///
/// [`Error::Unsupported`]: an address the configuration gives that is none
/// -- which its validation refuses before.
pub(super) fn pods_to_their_member(config: &Config) -> Result<Vec<Rule>, Error> {
    let Some(cluster) = &config.cluster else {
        return Ok(Vec::new());
    };
    let from_pods = || -> Result<[Term; 2], Error> {
        Ok([
            make::names(Field::InputInterface, &[PODS_BRIDGE]),
            make::is(Field::Ipv4Source, &[ipv4(POD_RANGE)?]),
        ])
    };
    let mut server = Vec::from(from_pods()?);
    server.extend([
        make::is(Field::Ipv4Destination, &[ipv4(&cluster.address)?]),
        make::port(Field::TcpDestinationPort, atomos_config::project::API_PORT),
        ACCEPT,
    ]);
    let mut out = vec![Rule::of(server).headed(format!(
        "The cluster {}'s pods, to this member's API server.",
        cluster.name
    ))];
    if let Some(address) = config.pods_resolver() {
        let mut resolver = Vec::from(from_pods()?);
        resolver.extend([
            make::is(Field::Ipv4Destination, &[ipv4(address)?]),
            make::tcp_or_udp(),
            make::port(Field::TransportDestinationPort, atomos_dns::PORT),
            ACCEPT,
        ]);
        out.push(
            Rule::of(resolver).headed("And to its resolver, which the kubelet tells them of."),
        );
    }
    Ok(out)
}
