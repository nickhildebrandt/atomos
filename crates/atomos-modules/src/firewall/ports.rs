// SPDX-License-Identifier: Apache-2.0

//! The pods' bridge, held where it sees each pod's port (decision 0148 as
//! amended 2026-12-31, roadmap M5.157; attack-r26).
//!
//! k3s's `br_netfilter` hands what a bridge forwards to the hooks of IPv4
//! and IPv6 with the bridge as its interface: a rule of `inet atomos`
//! never sees which pod's port a frame came by, and sees no ARP, no tagged
//! frame and no other ethertype at all (`bridge-nf-filter-vlan-tagged` is
//! 0). So a pod could send as another pod, answer ARP for it, teach the
//! bridge another pod's hardware address, or slip a forged source past
//! every rule in a priority-tagged frame (attack-r26's T1, T3, T5). The
//! table here, of the `bridge` family, sees the frame on its port before
//! `br_netfilter` does (its hook runs at the bridge's priority 0, this one
//! at `filter`, -200), and holds every frame of a pod's port to that pod:
//!
//! - IPv4 and ARP alone: no 802.1Q or 802.1ad tag -- a tag the receive path
//!   moved into the frame's metadata reads as `8021q` here all the same
//!   (measured on Linux 6.12, the lab of the block podbridge) --, no IPv6,
//!   no other ethertype: no pod needs one on the pods' network;
//! - an IPv4 frame's Ethernet source and IPv4 source the pod's own, as one
//!   element of [`atomos_pod_ports_definition::SET`] keyed by the port, the hardware
//!   address and the IPv4 address -- so a pod sending from its own address
//!   with another pod's hardware address teaches the bridge nothing;
//! - an ARP frame Ethernet's and IPv4's, its sender's address and hardware
//!   address and its Ethernet source the pod's own: no port says the
//!   gateway's address, which no element holds.
//!
//! The same chain at the bridge's input hook: a frame to one of IEEE
//! 802.1D's reserved group addresses but the spanning tree's (`01:80:c2:00:00:0X`)
//! reaches the bridge's input without passing its prerouting hook
//! (measured: `:03` at input alone), and LLDP's (`:0e`) passes neither --
//! the bridge hands it up on the port itself, where the strict reverse-path
//! check of `inet atomos` drops it, as no route leads back by a port. The
//! bridge would learn its source before either hook; the plugin turns that
//! learning off at every pod's start (`no_linklocal_learn`).
//!
//! The elements are the CNI plugin's, `atomos-pod-ports`, which records
//! each pod's port, hardware and IPv4 address at the pod's start and takes
//! them away at its end, and writes each in a file below
//! [`atomos_pod_ports_definition::DIRECTORY`] that every load of the table includes
//! again. The table stands beside `inet atomos`, outside the proof before
//! the version, which never sees a bridge's frames: its chains drop and
//! accept nothing beyond their policy, so every fate the proof says of an
//! IPv4 or IPv6 packet it may narrow, never widen (decision 0309 as amended
//! 2026-12-31).

use atomos_config::project::POD_BRIDGE;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{RULESET_FILE, RULESET_UNIT};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use crate::systemd::{self, Changed};
use crate::threats::NFT;

/// util-linux's `flock(1)`: the lock taken, then the command run.
const FLOCK: &str = "/usr/bin/flock";

/// How long a load of the ruleset waits, in seconds, for a command of the
/// plugin that holds the pods' directory: three times as long as a command
/// waits for its own turn (`atomos_pod_ports::directory::WAIT`, 10 s), so
/// that a load comes after the commands of pods starting together. A
/// command held longer is a fault, and the load fails rather than drop a
/// pod's element: the boot check and the network's wait on the ruleset see
/// it.
const LOAD_WAIT: &str = "30";

/// The drop-in over [`RULESET_UNIT`] by which its start and its reload hold
/// the pods' directory ([`held_while_loading`]): read before the feeds'
/// sets' drop-in, whose reload it keeps after its own.
pub(super) const HELD_WHILE_LOADING: &str = "15-atomos-ruleset-held";

/// The table of the bridge family that holds each pod's port to its pod,
/// on a member of a cluster; nothing for any other machine.
pub(super) fn pod_ports(config: &Config) -> String {
    if config.cluster.is_none() {
        return String::new();
    }
    let table = atomos_pod_ports_definition::TABLE;
    let set = atomos_pod_ports_definition::SET;
    let directory = atomos_pod_ports_definition::DIRECTORY;
    let plugin = atomos_pod_ports_definition::PLUGIN;
    format!(
        "table bridge {table} {{
\t# Each pod's port on the bridge {POD_BRIDGE}, with its pod's hardware and IPv4
\t# address, as the CNI plugin {plugin} recorded them at the pod's
\t# start, and wrote in {directory} for every load of
\t# this table to include again.
\tset {set} {{
\t\ttype ifname . ether_addr . ipv4_addr
\t}}

\tchain pod_port {{
\t\t# IPv4 and ARP alone: no tag, which reads as 8021q here where the
\t\t# kernel moved it into the frame's metadata too, no IPv6, nothing else.
\t\tether type != {{ ip, arp }} counter drop
\t\t# An IPv4 frame from the pod's own hardware and IPv4 address.
\t\tether type ip iifname . ether saddr . ip saddr != @{set} counter drop
\t\t# ARP over Ethernet for IPv4, as the fields below are read.
\t\tether type arp arp htype != 1 counter drop
\t\tether type arp arp ptype != ip counter drop
\t\tether type arp arp hlen != 6 counter drop
\t\tether type arp arp plen != 4 counter drop
\t\t# Its sender the pod, by its frame's source and by what it says.
\t\tether type arp iifname . ether saddr . arp saddr ip != @{set} counter drop
\t\tether type arp iifname . arp saddr ether . arp saddr ip != @{set} counter drop
\t}}

\tchain prerouting {{
\t\ttype filter hook prerouting priority filter; policy accept;
\t\tmeta ibrname \"{POD_BRIDGE}\" jump pod_port
\t}}

\t# What reaches the bridge itself by a reserved group address passes no
\t# prerouting hook.
\tchain input {{
\t\ttype filter hook input priority filter; policy accept;
\t\tmeta ibrname \"{POD_BRIDGE}\" jump pod_port
\t}}
}}

# Each pod's element, as its plugin last wrote it; none before the first pod.
include \"{directory}/*.nft\"
"
    )
}

/// `nftables.service`'s start and its reload made to run `nft -f` holding
/// the pods' directory, the lock the plugin's every command holds
/// ([`atomos_pod_ports_definition::DIRECTORY`]), where the ruleset has the
/// table of the pods' bridge: `nft -f` reads the directory's files the
/// ruleset includes, then commits the ruleset whole, so a pod's element
/// the plugin added between the two would stand in the old table alone,
/// gone at the commit with every frame of its pod dropped and nothing to
/// put it back. The directory is the unit's runtime directory: systemd
/// makes it before the first load, root's alone (0700), and keeps it across
/// a stop, so that no other user can open it to hold it -- which would stop
/// every pod's start and every load -- and it is a directory before
/// util-linux's flock, which makes a file where it finds nothing, asks.
///
/// # Errors
///
/// [`Error::Tree`]: the drop-in cannot be written.
pub(super) fn held_while_loading(rootfs: &mut Rootfs) -> Result<(), Error> {
    let load: &[&str] = &[
        FLOCK,
        "--wait",
        LOAD_WAIT,
        atomos_pod_ports_definition::DIRECTORY,
        NFT,
        "-f",
        RULESET_FILE,
    ];
    systemd::change(
        rootfs,
        &Changed {
            unit: RULESET_UNIT,
            name: HELD_WHILE_LOADING,
            slice: None,
            because: &[
                "A load of the ruleset holds the pods' directory, as the CNI plugin",
                "atomos-pod-ports holds it while it adds or takes away a pod's element:",
                "never between nft's reading of the pods' files and its commit. The",
                "directory is root's alone, made here before the first load (decision 0148).",
            ],
            description: None,
            requires: &[],
            after: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            start: load,
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            stop: &[],
            reloaded: &[],
            reload: load,
            runtime_directory: Some(atomos_pod_ports_definition::RUNTIME),
        },
    )
}
