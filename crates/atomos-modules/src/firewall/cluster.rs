// SPDX-License-Identifier: Apache-2.0

//! What the ruleset says of a member of a cluster's pods (decision 0148):
//! the interfaces they cross a member by, the set of the addresses its own
//! pods send from, what they ask of the member itself, and what it
//! forwards for them. Nothing for a machine of no cluster.

use std::fmt::Write as _;

use atomos_config::schema::Config;

use super::named;

/// The bridge k3s's pods are on, a member of a cluster's: flannel's.
pub(super) const PODS_BRIDGE: &str = "cni0";

/// The tunnel the pods' packets cross between members by: flannel's
/// `wireguard-native` backend's interface, of the name flannel gives it.
const PODS_TUNNEL: &str = "flannel-wg";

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
const POD_RANGE: &str = atomos_config::project::POD_RANGE;

/// The set of the addresses this member's own pods send from, which k3s's
/// unit fills ([`atomos_node::pods`]).
pub(super) const PODS_OWN: &str = atomos_node::pods::SET;

/// What every load of a member's ruleset includes after its table: the
/// set's element as k3s's unit last wrote it -- nothing before k3s's first
/// start, when no pod exists to send. None for any other machine.
pub(super) fn pods(config: &Config) -> String {
    if config.cluster.is_none() {
        return String::new();
    }
    format!(
        "\n# The addresses this member's own pods send from, as k3s's unit last\n\
         # wrote them (decision 0148); none before its first start.\n\
         include \"{}/*.nft\"\n",
        atomos_node::pods::DIRECTORY
    )
}

/// What a member of a cluster's pods ask of the member itself, on its
/// address on the cluster's network, as their packet arrives on their
/// bridge -- where the address is no local one of the bridge's, and the
/// check after it would drop the packet: its API server (decision 0148),
/// which the cluster's service address is translated to, and its resolver,
/// where it runs one (roadmap M5.245), which the kubelet tells them of.
/// Nothing for any other machine.
pub(super) fn pods_to_their_member(config: &Config) -> String {
    let Some(cluster) = &config.cluster else {
        return String::new();
    };
    let mut out = format!(
        "\t\t# The cluster {}'s pods, to this member's API server.\n\
         \t\tiifname \"{PODS_BRIDGE}\" ip saddr {POD_RANGE} ip daddr {} tcp dport {} accept\n",
        cluster.name,
        cluster.address,
        atomos_config::project::API_PORT
    );
    if let Some(address) = config.pods_resolver() {
        let _ = writeln!(
            out,
            "\t\t# And to its resolver, which the kubelet tells them of.\n\
             \t\tiifname \"{PODS_BRIDGE}\" ip saddr {POD_RANGE} ip daddr {address} meta l4proto \
             {{ tcp, udp }} th dport 53 accept"
        );
    }
    out
}

/// What a member of a cluster (decision 0148) forwards, written to `out`:
/// its pods reach each other -- on this machine, across its bridge, and on
/// the others, through the pods' tunnel -- and the API servers of the other
/// members, which a pod asks by the cluster's own service address. Nothing
/// else: where else a pod may go is a policy of the cluster's (roadmap
/// M5.13). Nothing for a machine of no cluster.
pub(super) fn pods_forwarding(config: &Config, out: &mut String) {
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
