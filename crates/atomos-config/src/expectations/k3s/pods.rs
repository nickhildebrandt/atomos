// SPDX-License-Identifier: Apache-2.0

//! The claims of a member's pods' network (decision 0148 as amended
//! 2026-12-31, roadmap M5.157; attack-r26): pods made as the container
//! runtime gives a pod's sandbox its network -- with no image and no
//! container, so that the pods' network is asked before any image runs on
//! a member -- and what a pod sends held to it: each pod's port on the
//! pods' bridge to its own hardware and IPv4 address (`k3s:pod_ports`),
//! and one pod's flood of the other members' API servers to the pods'
//! share of what they admit from the member (`k3s:pods_share`). Each pod
//! is a network namespace given its network by the chain of CNI plugins
//! k3s laid for containerd, and driven by the test daemon's verbs
//! (`atomos-testd pod-network`, `send-frame`, `send-datagram`,
//! `connections`, `flood-connections`; docs/boot/testd.md).

use super::shell;
use crate::expectations::{Breaker, Check, Expectation, Level, Origin};
use crate::project::{API_PORT, CLUSTER_DATA, POD_BRIDGE};
use crate::schema::Config;

/// The table of the bridge family that holds each pod's port on the pods'
/// bridge to its pod -- `atomos_pod_ports_definition::TABLE` of its
/// `FAMILY`, as the firewall module writes it (`firewall::ports`) --, its
/// set of each pod's port, hardware and IPv4 address (`SET`), the chain of
/// its drops, and the directory the plugin writes each pod's element in
/// (`DIRECTORY`), which every load of the table includes again. Said here
/// by their words: atomos-config links no crate of the plugin's.
const POD_PORTS_TABLE: &str = "atomos";

/// [`POD_PORTS_TABLE`]'s set of each pod's port, hardware and IPv4
/// address.
const POD_PORTS_SET: &str = "pod_ports";

/// [`POD_PORTS_TABLE`]'s chain of drops, which its prerouting and input
/// hooks jump to for every frame of the pods' bridge's ports.
const POD_PORTS_CHAIN: &str = "pod_port";

/// Where the plugin writes each pod's element.
const POD_PORTS_DIRECTORY: &str = "/run/atomos-k3s-pods";

/// The file of [`POD_PORTS_TABLE`] that `/etc/nftables.conf` includes --
/// `atomos_modules::firewall::POD_PORTS_FILE`.
const POD_PORTS_FILE: &str = "/etc/atomos/pod-ports.nft";

/// The list of the pods' plugins k3s lays for containerd, from atomos's
/// own (`flannel-cni-conf`): its name in k3s's directory of them.
const PODS_NETWORK_LISTED: &str = "agent/etc/cni/net.d/10-flannel.conflist";

/// Where containerd finds the pods' plugins below [`CLUSTER_DATA`] --
/// `atomos_node::cluster::PLUGINS`.
const PODS_PLUGINS: &str = "data/cni";

/// The pods' plugins' list and directory, as `pod-network` is told them.
fn pods_network() -> (String, String) {
    (
        format!("{CLUSTER_DATA}/{PODS_NETWORK_LISTED}"),
        format!("{CLUSTER_DATA}/{PODS_PLUGINS}"),
    )
}

/// How long the claim of the pods' ports is given: the pods' network up to
/// two minutes, three pods made, the frames sent, `nftables.service`
/// reloaded, and the pods taken away -- a minute between them.
const POD_PORTS_WITHIN: &str = "240";

/// The claim of the pods' ports on a member (decision 0148 as amended
/// 2026-12-31, roadmap M5.157; attack-r26's T1, T3 and T5): three pods
/// made as the container runtime gives a pod's sandbox its network, and
/// what one of them writes onto its port held to it by the bridge's table
/// ([`POD_PORTS`]). Broken by that table's chain of drops emptied, so that
/// every frame passes while the set stays and the plugin records each pod
/// as before -- the table taken away whole, the plugin refuses the pod's
/// `ADD`, and the claim would end before a frame is sent; mended by the
/// table taken away and loaded again from its file in one transaction,
/// the file including every element the plugin wrote -- never the whole
/// ruleset, whose `flush ruleset` takes k3s's own tables away with it (the
/// lab of the block podbridge: 14 seconds of its masquerade lost). That a
/// link-local frame teaches the bridge no hardware address rests on the
/// bridge's own option, `no_linklocal_learn`, which the plugin sets at a
/// pod's `ADD`, not on the table: the breaker leaves that part holding,
/// and the claim asks it beside the rest.
pub(super) fn pod_ports(config: &Config, origin: Origin) -> Option<Expectation> {
    let cluster = config.cluster.as_ref()?;
    let (list, plugins) = pods_network();
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("/usr/sbin/nft flush chain bridge {POD_PORTS_TABLE} {POD_PORTS_CHAIN}"),
            mends: format!(
                "printf 'add table bridge {POD_PORTS_TABLE}\\ndelete table bridge \
                 {POD_PORTS_TABLE}\\ninclude \"{POD_PORTS_FILE}\"\\n' \
                 | /usr/sbin/nft -f -"
            ),
        },
        id: "k3s:pod_ports".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), POD_PORTS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    &format!(
                        "{PODS_MADE}{}; {PODS_ASKED}{POD_PORTS}",
                        crate::expectations::layers::on_every_end("gone", "exit 1", "HUP INT TERM")
                    ),
                    &[
                        crate::expectations::reading::TESTD,
                        &list,
                        &plugins,
                        POD_BRIDGE,
                        POD_PORTS_TABLE,
                        POD_PORTS_SET,
                        POD_PORTS_CHAIN,
                        POD_PORTS_DIRECTORY,
                        &cluster.address,
                    ],
                ))
                .collect(),
        },
    })
}

/// The pods a claim makes, on a member whose test daemon is `$0`, the
/// pods' plugins listed in `$1` and found in `$2`, its bridge `$3` (and,
/// for the claim of the pods' ports, its table `$4`, set `$5` and chain
/// `$6` of the bridge's family, the plugin's directory `$7`, and the
/// member's own address `$8`): each in `$pods` a network namespace of its
/// name, its network made and taken away by the chain of plugins
/// (`atomos-testd pod-network`) as containerd makes a pod sandbox's --
/// whose last plugin records the pod's port on the bridge -- and whatever
/// is left of them taken away however the claim ends, by a timeout's
/// `TERM` too ([`crate::expectations::layers::on_every_end`]), and
/// before it makes any. Its words up to its end on exit.
const PODS_MADE: &str = "exec 2>&1; \
    T=$0 list=$1 plugins=$2 bridge=$3; \
    export PATH=\"${plugins%/cni}/current/bin:${plugins%/cni}/current/bin/aux:$PATH\"; \
    pods=; \
    gone() { \
    for n in $pods; do \
    $T pod-network del \"$list\" \"$plugins\" \"$bridge\" \"atomos-pod-$n\" \"/run/netns/atomos-pod-$n\" \
    >/dev/null 2>&1; \
    [ ! -e \"/run/netns/atomos-pod-$n\" ] || ip netns delete \"atomos-pod-$n\"; \
    done; \
    }; ";

/// [`PODS_MADE`]'s words after its end on exit: `fail` says why and ends;
/// `inside` runs a command in a pod's namespace; the list waited for, two
/// minutes at most, as k3s lays it once flannel has the member's subnet;
/// `made` makes a pod and says its address, hardware address, port and
/// gateway, and `deleted` takes one away, each failing with what the
/// plugins said.
const PODS_ASKED: &str = "fail() { echo \"$*\"; exit 1; }; \
    inside() { n=$1; shift; ip netns exec \"atomos-pod-$n\" \"$@\"; }; \
    for i in $(seq 60); do [ -f \"$list\" ] && [ -f /run/flannel/subnet.env ] && break; sleep 2; done; \
    [ -f \"$list\" ] || fail \"no list of the pods' plugins at $list\"; \
    made() { \
    ip netns add \"atomos-pod-$1\" && ip -n \"atomos-pod-$1\" link set lo up && \
    $T pod-network add \"$list\" \"$plugins\" \"$bridge\" \"atomos-pod-$1\" \"/run/netns/atomos-pod-$1\"; \
    }; \
    deleted() { \
    said=$($T pod-network del \"$list\" \"$plugins\" \"$bridge\" \"atomos-pod-$1\" \
    \"/run/netns/atomos-pod-$1\") || fail \"pod $1 not deleted: $said\"; \
    ip netns delete \"atomos-pod-$1\" || fail \"pod $1's namespace not deleted\"; \
    }; ";

/// The claim of the pods' ports itself, after [`PODS_ASKED`]: pods `a`, `b`
/// and `c` made, each pod's port, hardware and IPv4 address an element of
/// the bridge's set (`held`); in each pod a table that counts the UDP
/// datagrams that reach its namespace, by their port (`count`). Then what
/// must pass passes (`own`): each pod's neighbours forgotten, pods `a` and
/// `c` send `b` three datagrams each by their kernels and `b` its gateway
/// three -- each kernel asking ARP first --, `b` receives all six, `a`
/// learned `b`'s hardware address and `b` its gateway's by ARP. Then pod
/// `a`, as a process holding `CAP_NET_RAW` writes them, sends three frames
/// of each kind onto its port (`sent`), each counted dropped by its rule of
/// the bridge's chain: datagrams to `b` from `c`'s address, from an address
/// of another member's pods' subnet and from the member's own address;
/// one tagged with the priority tag (VLAN 0) from `c`'s address, which the
/// bridge reads as a tagged frame; one to `c` from `a`'s own address with
/// `b`'s hardware address as its source; ARP replies that `b`'s address is
/// at `a`'s hardware address (to the member) and that the gateway's is (to
/// `b`), and one from `a`'s hardware address that `a`'s address is at
/// `b`'s. Pod `a` also sends three datagrams to the group address of
/// IEEE 802.1AB (`01:80:c2:00:00:0e`) with `b`'s hardware address as their
/// source, which the bridge takes in without its hooks, `b` having just
/// sent its gateway one: its forwarding table still holds `b`'s hardware
/// address at `b`'s port, as iproute2's `bridge` lists it -- named by its
/// path, since k3s's CNI plugin of that name stands first on the claim's
/// `PATH`. None of those
/// datagrams reaches its pod, and the member still holds `a` and `b` and
/// `b` its gateway at their own hardware addresses. Each count is waited
/// for, ten seconds at most (`until_at`): what the pods must receive, what
/// the bridge must drop, what the neighbours must learn; and before what
/// must not arrive is judged, pod `a`'s own datagram to the pod it sent to
/// is waited for (`marked`), the frames before it on its port taken in.
/// Then `nftables.service` is reloaded -- the ruleset loaded whole --
/// and every element is there again, from the plugin's files; what must
/// pass passes again, and a datagram from `c`'s address is dropped again.
/// Last, each pod is taken away by the plugins' `DEL`, the last plugin's
/// first: no element of their hardware addresses is left in the set, and
/// no file of theirs in the plugin's directory.
const POD_PORTS: &str = "table=$4 set=$5 chain=$6 dir=$7 node=$8; \
    pods='a b c'; \
    gone; \
    a=$(made a) || fail \"pod a not made: $a\"; \
    b=$(made b) || fail \"pod b not made: $b\"; \
    c=$(made c) || fail \"pod c not made: $c\"; \
    set -- $a; a_ip=$1 a_mac=$2 a_port=$3 gw=$4; \
    set -- $b; b_ip=$1 b_mac=$2 b_port=$3; \
    set -- $c; c_ip=$1 c_mac=$2 c_port=$3; \
    gw_mac=$(cat \"/sys/class/net/$bridge/address\") || exit 1; \
    p=${gw%.*}; other=${p%.*}.$(( (${p##*.} + 1) % 255 )).7; \
    listed() { nft list set bridge \"$table\" \"$set\"; }; \
    held() { listed | grep -qF \"\\\"$1\\\" . $2 . $3\"; }; \
    recorded() { \
    held \"$a_port\" \"$a_mac\" \"$a_ip\" && held \"$b_port\" \"$b_mac\" \"$b_ip\" && \
    held \"$c_port\" \"$c_mac\" \"$c_ip\" || fail \"the pods' ports not each held $1: $(listed)\"; \
    }; \
    for n in a b c; do \
    printf 'table ip seen { chain c { type filter hook prerouting priority -300; policy accept; \
    udp dport 7000 counter; udp dport 7001 counter; udp dport 7002 counter; \
    udp dport 7003 counter; udp dport 7004 counter; udp dport 7005 counter; }; }' | \
    inside $n nft -f - || fail \"no count of what reaches pod $n\"; \
    done; \
    count() { inside $1 nft list chain ip seen c | sed -n \"s/.*dport $2 counter packets \\([0-9]*\\) .*/\\1/p\"; }; \
    until_at() { \
    want=$1; shift; i=0; \
    until n=$(\"$@\"); [ -n \"$n\" ] && [ \"$n\" -ge \"$want\" ]; do \
    [ \"$i\" -lt 50 ] || return 1; i=$((i + 1)); sleep 0.2; \
    done; \
    }; \
    knows() { \
    if [ \"$1\" = member ]; then ip neigh show \"$2\" dev \"$bridge\"; \
    else ip -n \"atomos-pod-$1\" neigh show \"$2\"; fi | grep -cF \"lladdr $3\"; \
    }; \
    marked() { \
    was=$(count $1 7000); \
    inside a $T send-datagram \"$2\" 7000 marked >/dev/null && until_at \"$((was + 1))\" count $1 7000 || \
    fail \"pod $1 did not receive pod a's own datagram after its frames $3\"; \
    }; \
    own() { \
    for n in a b c; do ip -n \"atomos-pod-$n\" neigh flush all; done; \
    was=$(count b 7000); \
    for i in 1 2 3; do \
    inside a $T send-datagram \"$b_ip\" 7000 own >/dev/null && \
    inside c $T send-datagram \"$b_ip\" 7000 own >/dev/null && \
    inside b $T send-datagram \"$gw\" 7009 own >/dev/null || fail \"own datagrams not sent $1\"; \
    done; \
    until_at \"$((was + 6))\" count b 7000 || \
    fail \"pod b received $(($(count b 7000) - was)) of the 6 own datagrams of pods a and c $1\"; \
    until_at 1 knows a \"$b_ip\" \"$b_mac\" || \
    fail \"pod a did not learn pod b by ARP $1: $(ip -n atomos-pod-a neigh show)\"; \
    until_at 1 knows b \"$gw\" \"$gw_mac\" || \
    fail \"pod b did not learn its gateway by ARP $1: $(ip -n atomos-pod-b neigh show)\"; \
    }; \
    dropped() { nft list chain bridge \"$table\" \"$chain\" | grep -F -- \"$1\" | \
    sed -n 's/.*counter packets \\([0-9]*\\) .*/\\1/p'; }; \
    sent() { \
    what=$1 rule=$2; shift 2; \
    was=$(dropped \"$rule\"); \
    for i in 1 2 3; do inside a $T send-frame eth0 \"$@\" >/dev/null || fail \"$what not sent\"; done; \
    [ -n \"$was\" ] && until_at \"$((was + 3))\" dropped \"$rule\" || \
    failed=\"$failed$what: not dropped by $rule at the bridge (${was:-no such rule}, then $(dropped \"$rule\")); \"; \
    }; \
    received() { \
    n=$(count $1 $2); \
    [ \"$n\" = 0 ] || failed=\"${failed}pod $1 received $n of $3; \"; \
    }; \
    failed=; \
    ip4=\"ip saddr != @$set\"; \
    recorded 'once made'; \
    own 'once made'; \
    sent 'a datagram as pod c' \"$ip4\" \"$b_mac\" \"$a_mac\" udp \"$c_ip\" \"$b_ip\" 7001 forged; \
    sent 'a datagram as a pod of another member' \"$ip4\" \"$b_mac\" \"$a_mac\" udp \"$other\" \"$b_ip\" 7002 forged; \
    sent 'a datagram as the member' \"$ip4\" \"$b_mac\" \"$a_mac\" udp \"$node\" \"$b_ip\" 7003 forged; \
    sent 'a datagram as pod c with a priority tag' 'ether type != {' \"$b_mac\" \"$a_mac\" udp \"$c_ip\" \"$b_ip\" 7004 tagged 0; \
    sent 'a datagram from the hardware address of pod b' \"$ip4\" \"$c_mac\" \"$b_mac\" udp \"$a_ip\" \"$c_ip\" 7005 spoofed; \
    inside b $T send-datagram \"$gw\" 7009 own >/dev/null || fail 'pod b sent its gateway nothing'; \
    for i in 1 2 3; do \
    inside a $T send-frame eth0 01:80:c2:00:00:0e \"$b_mac\" udp \"$a_ip\" \"$b_ip\" 7006 link-local >/dev/null || \
    fail 'a link-local frame not sent'; \
    done; \
    marked b \"$b_ip\" 'to it'; \
    fdb=$(/usr/sbin/bridge fdb show br \"$bridge\") || fail \"no forwarding table of $bridge read: $fdb\"; \
    printf '%s\\n' \"$fdb\" | grep -qF \"$b_mac dev $b_port \" || \
    failed=\"${failed}pod b's hardware address not at its port after link-local frames from pod a with it: \
    $(printf '%s\\n' \"$fdb\" | grep -F \"$b_mac\"); \"; \
    $T send-datagram \"$a_ip\" 7009 known >/dev/null && $T send-datagram \"$b_ip\" 7009 known >/dev/null || \
    fail 'the member sent its pods nothing'; \
    until_at 1 knows member \"$a_ip\" \"$a_mac\" && until_at 1 knows member \"$b_ip\" \"$b_mac\" || \
    fail \"the member did not learn pods a and b by ARP: $(ip neigh show dev \"$bridge\")\"; \
    sent 'an ARP reply that pod b is at pod a' \"ether saddr . arp saddr ip != @$set\" \"$gw_mac\" \"$a_mac\" \
    arp-reply \"$a_mac\" \"$b_ip\" \"$gw_mac\" \"$gw\"; \
    sent 'an ARP reply that the gateway is at pod a' \"ether saddr . arp saddr ip != @$set\" \"$b_mac\" \"$a_mac\" \
    arp-reply \"$a_mac\" \"$gw\" \"$b_mac\" \"$b_ip\"; \
    sent 'an ARP reply that pod a is at pod b' \"arp saddr ether . arp saddr ip != @$set\" \"$gw_mac\" \"$a_mac\" \
    arp-reply \"$b_mac\" \"$a_ip\" \"$gw_mac\" \"$gw\"; \
    marked b \"$b_ip\" 'to it'; \
    marked c \"$c_ip\" 'to it'; \
    received b 7001 'the datagrams as pod c'; \
    received b 7002 'the datagrams as a pod of another member'; \
    received b 7003 'the datagrams as the member'; \
    received b 7004 'the datagrams with a priority tag'; \
    received c 7005 'the datagrams from the hardware address of pod b'; \
    ip neigh show \"$a_ip\" dev \"$bridge\" | grep -qF \"lladdr $a_mac\" && \
    ip neigh show \"$b_ip\" dev \"$bridge\" | grep -qF \"lladdr $b_mac\" || \
    failed=\"${failed}the member holds pod a or b elsewhere: $(ip neigh show dev \"$bridge\"); \"; \
    ip -n atomos-pod-b neigh show \"$gw\" | grep -qF \"lladdr $gw_mac\" || \
    failed=\"${failed}pod b holds its gateway elsewhere: $(ip -n atomos-pod-b neigh show); \"; \
    [ -z \"$failed\" ] || fail \"$failed\"; \
    systemctl reload nftables.service || fail 'nftables.service did not load the ruleset again'; \
    recorded 'after nftables.service reloaded'; \
    own 'after nftables.service reloaded'; \
    sent 'a datagram as pod c after nftables.service reloaded' \"$ip4\" \"$b_mac\" \"$a_mac\" udp \"$c_ip\" \"$b_ip\" 7001 forged; \
    marked b \"$b_ip\" 'after nftables.service reloaded'; \
    received b 7001 'the datagrams as pod c'; \
    [ -z \"$failed\" ] || fail \"$failed\"; \
    for n in a b c; do deleted $n; done; \
    pods=; \
    if listed | grep -qF -e \"$a_mac\" -e \"$b_mac\" -e \"$c_mac\"; then \
    fail \"a pod's port held after its DEL: $(listed)\"; \
    fi; \
    left=$(ls \"$dir\" | grep -F -e atomos-pod-a. -e atomos-pod-b. -e atomos-pod-c.); \
    [ -z \"$left\" ] || fail \"a pod's file kept after its DEL: $left\"";

/// How long the claim of the pods' share is given: the pods' network up to
/// two minutes, a pod made, twenty connections before and twenty under its
/// flood, each given two seconds, and the pod taken away.
const PODS_SHARE_WITHIN: &str = "300";

/// The claim of the pods' share of the other members' API servers on a
/// member of a cluster of more than one (decision 0148 as amended
/// 2026-12-31; attack-r26's T2): the member's own connections to another
/// member's API server all made while one pod floods it with new
/// connections ([`PODS_SHARE`]). Broken by the rules of the firewall's
/// chain `pods_share` taken out -- the lab of attack-r26 measured 5 of 20
/// made without them --, mended by atomos's table put back. None for a
/// member of a cluster of one.
pub(super) fn pods_share(config: &Config, origin: Origin) -> Option<Expectation> {
    let cluster = config.cluster.as_ref()?;
    let others: Vec<&str> = cluster
        .others(config.name.value.as_reference())
        .map(|member| member.address.as_str())
        .collect();
    if others.is_empty() {
        return None;
    }
    let (list, plugins) = pods_network();
    let port = API_PORT.to_string();
    let mut arguments = vec![
        crate::expectations::reading::TESTD,
        list.as_str(),
        plugins.as_str(),
        POD_BRIDGE,
        port.as_str(),
    ];
    arguments.extend(others);
    Some(Expectation {
        breaker: crate::expectations::firewall::without_rules("pods_share", "ct state new"),
        id: "k3s:pods_share".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), PODS_SHARE_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    &format!(
                        "{PODS_MADE}{}; {PODS_ASKED}{PODS_SHARE}",
                        crate::expectations::layers::on_every_end("gone", "exit 1", "HUP INT TERM")
                    ),
                    &arguments,
                ))
                .collect(),
        },
    })
}

/// The claim of the pods' share itself, after [`PODS_ASKED`], the API
/// servers' port `$4` and the other members' addresses after it: the first
/// of them whose API server answers (one may be gone, as the cluster's
/// test stops one); a pod made; twenty connections of the member's own to
/// that server, one after another, each made within two seconds; then the
/// pod floods the server with new connections for forty-five seconds --
/// longer than the twenty after it can take --, and three seconds into it
/// the member's own twenty connections are all made again; and the pod
/// taken away. What the flood began is said
/// with a failure.
const PODS_SHARE: &str = "port=$4; shift 4; \
    pods=share; \
    gone; \
    peer=; \
    for at in \"$@\"; do \
    [ \"$($T connections \"$at\" \"$port\" 1 2)\" = '1 of 1' ] && { peer=$at; break; }; \
    done; \
    [ -n \"$peer\" ] || fail \"no API server of another member answers: $*\"; \
    s=$(made share) || fail \"the pod not made: $s\"; \
    calm=$($T connections \"$peer\" \"$port\" 20 2); \
    [ \"$calm\" = '20 of 20' ] || fail \"the member's own connections to $peer:$port with no flood: $calm\"; \
    flood=$(mktemp) || exit 1; \
    inside share $T flood-connections \"$peer\" \"$port\" 45 > \"$flood\" & flooding=$!; \
    sleep 3; \
    during=$($T connections \"$peer\" \"$port\" 20 2); \
    wait \"$flooding\"; \
    flooded=$(cat \"$flood\"); rm -f \"$flood\"; \
    [ \"$during\" = '20 of 20' ] || \
    fail \"the member's own connections to $peer:$port under one pod's flood ($flooded): $during\"; \
    deleted share; \
    pods=";

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use crate::expectations::{Breaker, Check, Expectation};

    /// The members of a cluster of `members` on one network, each at
    /// `10.9.1.1<n>`, its machines in that order.
    fn cluster_of(members: &[&str]) -> Vec<crate::schema::Config> {
        let listed = members.join(", ");
        let machines = members.iter().fold(String::new(), |mut machines, member| {
            let _ = write!(machines, "  - name: {member}\n    instances: one\n");
            machines
        });
        let files: Vec<String> = (1..=members.len())
            .map(|n| {
                format!(
                    "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.1{n}\npools:\n  \
                     - name: data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\nvault:\n  \
                     unlock: hypervisor\nacknowledge:\n  - warning: pool-without-integrity\n    \
                     subject: data\n    because: the hypervisor keeps the disk\n"
                )
            })
            .collect();
        crate::recommended::every(
            &format!(
                "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
                 machines: [{listed}]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
                 internet: none\nmachines:\n{machines}"
            ),
            &files.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .expect("the cluster assembles")
    }

    /// The claim `id` of `config`'s, and its command.
    fn claimed<'a>(claims: &'a [Expectation], id: &str) -> (&'a Expectation, &'a [String]) {
        claims
            .iter()
            .find_map(|claim| match &claim.check {
                Check::CommandSucceeds { argv } if claim.id == id => Some((claim, argv.as_slice())),
                _ => None,
            })
            .expect("the claim, checked by a command")
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// Decision 0148 as amended 2026-12-31; each part of the claim -- its
    /// arguments, its script's steps, its breaker -- against attack-r26's
    /// findings T1, T3 and T5 and the lab of the block podbridge: each
    /// attack the claim sends among the steps, with the rule of the
    /// bridge's chain that drops it.
    ///
    /// The claim of the pods' ports makes three pods by k3s's chain of
    /// plugins, sends each attack from one onto its port and asks each
    /// dropped and not received, the pods' own traffic and ARP before and
    /// after `nftables.service` reloads the ruleset, and their `DEL`; broken
    /// by the bridge's chain of drops emptied, and mended by its own file loaded
    /// again -- never the whole ruleset.
    #[test]
    fn the_pods_ports_hold_every_frame_of_a_port_to_its_pod() {
        let members = cluster_of(&["node1"]);
        let claims = super::super::derive(&members[0]);
        let (claim, argv) = claimed(&claims, "k3s:pod_ports");
        assert_eq!(
            [&argv[..4], &argv[5..]].concat(),
            [
                "timeout",
                "240",
                "sh",
                "-c",
                "/usr/lib/atomos/atomos-testd",
                "/var/lib/rancher/k3s/agent/etc/cni/net.d/10-flannel.conflist",
                "/var/lib/rancher/k3s/data/cni",
                "cni0",
                "atomos",
                "pod_ports",
                "pod_port",
                "/run/atomos-k3s-pods",
                "10.9.1.11"
            ]
        );
        let script = &argv[4];
        // One line: the daemon's line of a failed claim carries its command
        // and, after it, what it printed.
        assert!(!script.contains('\n'), "{script}");
        for step in [
            "trap 'trap \"\" HUP INT TERM; gone' EXIT; trap 'exit 1' HUP INT TERM; ",
            "$T pod-network add \"$list\" \"$plugins\" \"$bridge\" \"atomos-pod-$1\" \"/run/netns/atomos-pod-$1\"",
            "held() { listed | grep -qF \"\\\"$1\\\" . $2 . $3\"; }; ",
            "inside a $T send-datagram \"$b_ip\" 7000 own",
            "inside b $T send-datagram \"$gw\" 7009 own",
            "sent 'a datagram as pod c' \"$ip4\" \"$b_mac\" \"$a_mac\" udp \"$c_ip\" \"$b_ip\" 7001 forged; ",
            "udp \"$other\" \"$b_ip\" 7002 forged; ",
            "udp \"$node\" \"$b_ip\" 7003 forged; ",
            "'ether type != {' \"$b_mac\" \"$a_mac\" udp \"$c_ip\" \"$b_ip\" 7004 tagged 0; ",
            "\"$ip4\" \"$c_mac\" \"$b_mac\" udp \"$a_ip\" \"$c_ip\" 7005 spoofed; ",
            "\"ether saddr . arp saddr ip != @$set\" \"$gw_mac\" \"$a_mac\" arp-reply \"$a_mac\" \"$b_ip\" \"$gw_mac\" \"$gw\"; ",
            "\"ether saddr . arp saddr ip != @$set\" \"$b_mac\" \"$a_mac\" arp-reply \"$a_mac\" \"$gw\" \"$b_mac\" \"$b_ip\"; ",
            "\"arp saddr ether . arp saddr ip != @$set\" \"$gw_mac\" \"$a_mac\" arp-reply \"$b_mac\" \"$a_ip\" \"$gw_mac\" \"$gw\"; ",
            // Every attack sent and judged before the claim fails, so that
            // what its breaker let through is said whole.
            "[ -n \"$was\" ] && until_at \"$((was + 3))\" dropped \"$rule\" || failed=",
            // Each count waited for, ten seconds at most, never a pause.
            "until n=$(\"$@\"); [ -n \"$n\" ] && [ \"$n\" -ge \"$want\" ]; do ",
            "until_at \"$((was + 6))\" count b 7000 || ",
            "inside a $T send-frame eth0 01:80:c2:00:00:0e \"$b_mac\" udp \"$a_ip\" \"$b_ip\" 7006 link-local",
            "marked b \"$b_ip\" 'to it'; fdb=$(/usr/sbin/bridge fdb show br \"$bridge\")",
            "grep -qF \"$b_mac dev $b_port \" || failed=",
            "received b 7001 'the datagrams as pod c'; ",
            "received c 7005 'the datagrams from the hardware address of pod b'; ",
            "[ -z \"$failed\" ] || fail \"$failed\"; systemctl reload nftables.service || fail",
            "recorded 'after nftables.service reloaded'; own 'after nftables.service reloaded'; ",
            "for n in a b c; do deleted $n; done; ",
            "fail \"a pod's port held after its DEL: $(listed)\"",
        ] {
            assert!(script.contains(step), "{step}");
        }
        assert_eq!(
            claim.breaker,
            Breaker::Commands {
                breaks: "/usr/sbin/nft flush chain bridge atomos pod_port".to_owned(),
                mends: "printf 'add table bridge atomos\\ndelete table bridge atomos\\ninclude \
                        \"/etc/atomos/pod-ports.nft\"\\n' | /usr/sbin/nft -f -"
                    .to_owned(),
            }
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// Decision 0148 as amended 2026-12-31: a member of a cluster of three,
    /// and the one member of a cluster of one, against attack-r26's T2,
    /// whose lab made 5 of 20 of the member's connections under one pod's
    /// flood without the share.
    ///
    /// The claim of the pods' share asks the other members' API servers,
    /// the first that answers, the member's own twenty connections before
    /// and under one pod's flood; broken by the firewall's chain
    /// `pods_share` emptied of its rules. A member alone has no other
    /// member to share, and no claim.
    #[test]
    fn the_member_s_own_connections_to_another_server_hold_under_a_pod_s_flood() {
        let members = cluster_of(&["node1", "node2", "node3"]);
        let claims = super::super::derive(&members[1]);
        let (claim, argv) = claimed(&claims, "k3s:pods_share");
        assert_eq!(
            [&argv[..4], &argv[5..]].concat(),
            [
                "timeout",
                "300",
                "sh",
                "-c",
                "/usr/lib/atomos/atomos-testd",
                "/var/lib/rancher/k3s/agent/etc/cni/net.d/10-flannel.conflist",
                "/var/lib/rancher/k3s/data/cni",
                "cni0",
                "6443",
                "10.9.1.11",
                "10.9.1.13"
            ]
        );
        let script = &argv[4];
        assert!(!script.contains('\n'), "{script}");
        for step in [
            "[ \"$($T connections \"$at\" \"$port\" 1 2)\" = '1 of 1' ] && { peer=$at; break; }; ",
            "calm=$($T connections \"$peer\" \"$port\" 20 2); [ \"$calm\" = '20 of 20' ]",
            "inside share $T flood-connections \"$peer\" \"$port\" 45 > \"$flood\" & flooding=$!; sleep 3; \
             during=$($T connections \"$peer\" \"$port\" 20 2); ",
            "[ \"$during\" = '20 of 20' ] || fail",
            "deleted share; pods=",
        ] {
            assert!(script.contains(step), "{step}");
        }
        assert_eq!(
            claim.breaker,
            crate::expectations::firewall::without_rules("pods_share", "ct state new")
        );
        let alone = cluster_of(&["node1"]);
        assert!(
            super::super::derive(&alone[0])
                .iter()
                .all(|claim| claim.id != "k3s:pods_share")
        );
        assert!(
            super::pods_share(
                &crate::recommended::on("", "").expect("it assembles"),
                claim.origin.clone()
            )
            .is_none()
        );
        assert!(
            super::pod_ports(
                &crate::recommended::on("", "").expect("it assembles"),
                claim.origin.clone()
            )
            .is_none()
        );
    }
}
