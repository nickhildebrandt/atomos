// SPDX-License-Identifier: Apache-2.0

//! Expectations of a member of a site's cluster (roadmap M5.1, decision
//! 0148): k3s runs the release atomos pins, its control plane answers
//! ready, this member is a node of it and ready, every member of the
//! site's block is a voter of its etcd, and its API server answers TLS 1.3
//! alone, the key agreed in the hybrid group, with a certificate the
//! cluster's own servers' authority issued -- the vault's, which the
//! member laid down before k3s's first start.
//!
//! Each holds with one other member gone, as a cluster of three keeps its
//! quorum with two: the control plane is asked of this member's API server,
//! which answers ready where etcd has its quorum, and the members are asked
//! as the cluster knows them, a node gone a while among them. The
//! disturbance that takes one away asks them all again while it is gone
//! (`atomos test`, a member of its cluster beside it).

use atomos_feeds::sets::TABLE;

use super::{
    Breaker, Check, DropIn, Expectation, Guarded, Level, Origin, Outcome, Section, Stopped, Takes,
    Why, dropped_in_sections, quoted, taking_the_voter,
};
use crate::layers::WORKLOAD;
use crate::project::{
    API_PORT, AUTHORITIES_CREDENTIAL, AUTHORITIES_UNIT, CLUSTER_DATA, Cluster,
    DELEGATED_CONTROLLERS, ETCD_CLIENT_PORT, ETCD_PEER_PORT, K3S_ALONE, K3S_PARTS, K3S_PER_POD,
    K3S_PROGRAM, K3S_SETTINGS, K3S_SETTINGS_DROP_INS, K3S_SHA256, K3S_SUBGROUP, K3S_TLS, K3S_UNIT,
    KUBELET_PORT, MOST_PODS, POD_PARTS, PODS_FILE, PODS_GROUP, PODS_RESOLVER, PODS_ROOT, PODS_SET,
    POLICY_MANIFEST, UNMANAGED_CONTROLLER, WORKLOAD_OBJECTS_MANIFEST,
};
use crate::requirements::K3S;
use crate::schema::Config;
use crate::workload::admission::{
    APPLIER, CONTROLLERS, MANAGED_BY, MANAGER, POLICY as OBJECTS_POLICY, REFUSAL,
};
use crate::workload::objects::{Labels, Metadata, autoscaler};

/// What a member's kernel command line says beyond every image's line
/// (decision 0148): the one controller of the kubelet's list that systemd
/// does not manage ([`UNMANAGED_CONTROLLER`]) is off. The kubelet requires
/// every controller of its list that the kernel has, and systemd is the one
/// writer of the root and of the slices it made. With the controller off,
/// the kubelet requires only what k3s's unit is delegated, and nothing but
/// systemd has to write a control group systemd made (`CGROUP_DELEGATION.md`;
/// D-20261223-0720). The kernel takes the word for any controller, on
/// cgroup v2 too (`cgroup_disable=`, `kernel/cgroup/cgroup.c`), and lists
/// the controller nowhere after that. `k3s:controllers` asks whether it
/// took the word.
pub const CLUSTER_COMMAND_LINE: &[&str] = &["cgroup_disable=hugetlb"];

/// A listener of a member's k3s, as a claim asks it.
struct Listener {
    /// Its claim.
    id: &'static str,
    /// Its port.
    port: u16,
    /// The authority that issued its certificate, under [`K3S_TLS`].
    authority: &'static str,
    /// The certificate and key a client of it shows, under
    /// [`K3S_TLS`]: none where it asks for none.
    shown: Option<(&'static str, &'static str)>,
}

/// Each listener of a member's k3s. The API server's and the kubelet's
/// certificates are the servers' authority's; etcd asks every client and
/// every peer for a certificate of one of its own authorities.
const LISTENERS: [Listener; 4] = [
    Listener {
        id: "k3s:tls/api",
        port: API_PORT,
        authority: "server-ca.crt",
        shown: None,
    },
    Listener {
        id: "k3s:tls/kubelet",
        port: KUBELET_PORT,
        authority: "server-ca.crt",
        shown: None,
    },
    Listener {
        id: "k3s:tls/etcd",
        port: ETCD_CLIENT_PORT,
        authority: "etcd/server-ca.crt",
        shown: Some(("etcd/client.crt", "etcd/client.key")),
    },
    Listener {
        id: "k3s:tls/etcd_peers",
        port: ETCD_PEER_PORT,
        authority: "etcd/peer-ca.crt",
        shown: Some(("etcd/peer-server-client.crt", "etcd/peer-server-client.key")),
    },
];

/// The breaker of every claim of the running cluster: k3s stopped, and
/// started again. The containers it started run on (`KillMode=process`);
/// the API server, etcd and the kubelet do not -- this server's voter goes
/// with them, so that it is broken only while the other voters keep the
/// quorum without it. Its claims, commands that ask k3s or systemd, meet
/// another answer: the command ends failing.
fn stopped() -> Breaker {
    Breaker::TakesAVoter(Guarded::Stopped(Stopped::units(
        [K3S_UNIT],
        Outcome::Otherwise,
    )))
}

/// What an attack on the machine `config` describes takes besides the
/// workload (decision 0148, amended 2026-12-26): on a member of a site's
/// cluster, its voter of the cluster's etcd -- k3s runs in the workload
/// (decision 0152), which every attack freezes, kills or starves, and k3s
/// with it; on any other machine, the workload alone.
pub(super) fn taken_by_an_attack(config: &Config) -> Takes {
    if config.cluster.is_some() {
        Takes::Voter
    } else {
        Takes::Workload
    }
}

/// `script`, run by the shell with `arguments` after it as `$0`, `$1`...
fn shell(script: &str, arguments: &[&str]) -> Vec<String> {
    ["sh", "-c", script]
        .into_iter()
        .chain(arguments.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// k3s's own client, asked as root with the kubeconfig k3s writes for it
/// under `/run` (`crate::project::K3S_KUBECONFIG`), each request given up
/// after [`REQUEST_TIMEOUT`].
fn kubectl(arguments: &str) -> String {
    format!(
        "{K3S_PROGRAM} kubectl --kubeconfig={} {REQUEST_TIMEOUT} {arguments}",
        crate::project::K3S_KUBECONFIG
    )
}

/// How long a claim's request to the API server is waited for: kubectl
/// waits for ever by default, and an API server that accepts a connection
/// and never answers -- k3s frozen -- would hold the claim, and every
/// claim after it, until the machine is stopped (the QEMU test,
/// 2026-12-21). Every kubectl of the claims carries it, as the scripts'
/// own say it too.
const REQUEST_TIMEOUT: &str = "--request-timeout=30s";

/// Every member of `cluster` a voter of its etcd, as the cluster knows its
/// nodes: `$0` and after, each a node with etcd's role.
const VOTERS: &str = "\
listed=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get nodes -l node-role.kubernetes.io/etcd=true -o name) || exit 1
for member in \"$0\" \"$@\"; do
  printf '%s\\n' \"$listed\" | grep -qx \"node/$member\" || { echo \"not a voter: $member\"; exit 1; }
done";

/// The listener at `$0`, port `$1`: TLS 1.3 in each hybrid group asked
/// alone -- the highest, which atomos's own clients of it ask for alone
/// (decision 0066 as amended 2026-12-28), and the middle one, which k3s's
/// members agree among themselves (EX-6) -- its certificate the
/// authority's at `$2`, the client showing the certificate `$3` with its
/// key `$4` where it is asked for one; and TLS 1.2 refused, to a client that shows the same: refused for its version,
/// never for a certificate it lacks. Asked once the port is listened on,
/// as k3s may be starting again -- after `k3s:below_the_base` killed it.
const TLS: &str = "\
for i in $(seq 45); do ss -H -l -t -n \"sport = :$1\" | grep -q . && break; sleep 2; done
shown=; [ -n \"$3\" ] && shown=\"-cert $3 -key $4\"
for group in SecP384r1MLKEM1024 X25519MLKEM768; do
said=$(echo | timeout 20 openssl s_client -connect \"$0:$1\" -tls1_3 -groups $group \
-CAfile \"$2\" $shown -no-CApath -no-CAstore -verify_return_error -brief 2>&1)
case $said in *\"Negotiated TLS1.3 group: $group\"*) ;; *) echo \"$said\"; exit 1 ;; esac
case $said in *'CONNECTION ESTABLISHED'*) ;; *) echo \"$said\"; exit 1 ;; esac
done
if echo | timeout 20 openssl s_client -connect \"$0:$1\" -tls1_2 $shown -no-CApath -no-CAstore \
-brief >/dev/null 2>&1; then echo 'TLS 1.2 answered'; exit 1; fi";

/// k3s and its pods in the workload's slice, below the base (decision
/// 0152) -- `$0` the slice, k3s's own processes in the subgroup `$3` of its
/// unit's group, `$1` the pods' group beside them, bounded by what the
/// kubelet keeps for the base and for k3s -- and the base serving while
/// k3s is frozen, its pods with it, and after its own processes are killed
/// -- its subgroup's `cgroup.kill`: k3s, containerd and the containers'
/// shims, as `systemctl kill` killed them while the pods were outside its
/// unit, and not the pods' groups: the journal takes a line with k3s
/// frozen, and the journal's and the network's daemons, and the ruleset,
/// are the same before and after -- atomos's own table of the ruleset,
/// without its counters and its sets' elements, which traffic moves. k3s,
/// started again by its recovery, answers ready again and its kubelet
/// listens on `$2` again, as before the claim began: a claim asked again
/// starts from a k3s that is there.
///
/// k3s is frozen and thawed the one way the claims freeze a unit
/// ([`super::layers::freezing`], which says why a freeze is asked until
/// systemd says the unit frozen), and thawed again on the claim's every
/// end -- failed, or its time out -- which fails where k3s's freeze is
/// still written.
fn below_the_base() -> String {
    format!(
        "\
{freezing}
thawed() {{ thaw_unit k3s.service || exit 1; }}
{ended}
port=$2
ready() {{ for i in $(seq \"$1\"); do /usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw=/readyz >/dev/null 2>&1 \
&& ss -H -l -t -n \"sport = :$port\" | grep -q . && return 0; sleep 2; done; return 1; }}
ready 60 || {{ echo 'k3s was not ready before the claim'; exit 1; }}
pid=$(systemctl show -p MainPID --value k3s.service)
group=$(cat /proc/$pid/cgroup 2>/dev/null)
case $group in *\"/$0/k3s.service/$3\") ;; *) echo \"k3s is not in $0, in its subgroup $3: $group\"; exit 1 ;; esac
[ -d \"/sys/fs/cgroup/$1\" ] || {{ echo \"the pods are not in $1\"; exit 1; }}
bound=$(cat \"/sys/fs/cgroup/$1/memory.max\")
[ \"$bound\" != max ] || {{ echo \"the pods are not bounded: $1 may take all the memory\"; exit 1; }}
base() {{ systemctl show -p MainPID --value systemd-journald.service NetworkManager.service; \
nft -s -t list table {TABLE} | sha256sum; }}
before=$(base)
freeze_unit k3s.service || exit 1
line=\"the base serves, k3s frozen ($$)\"
echo \"$line\" | systemd-cat -t atomos-claim
taken=
{says} && taken=1
thaw_unit k3s.service || exit 1
[ -n \"$taken\" ] || {{ echo 'the journal took no line with k3s frozen'; exit 1; }}
echo 1 > \"/sys/fs/cgroup/$0/k3s.service/$3/cgroup.kill\" || exit 1
sleep 2
after=$(base)
[ \"$before\" = \"$after\" ] || {{ printf 'the base changed:\\n%s\\n%s\\n' \"$before\" \"$after\"; exit 1; }}
ready 120 && exit 0
echo 'k3s did not answer ready again, its kubelet listening'; exit 1",
        freezing = super::layers::freezing(),
        ended = super::layers::on_every_end("thawed", "exit 124", "TERM"),
        says = super::reading::says_line(
            "-b -t atomos-claim -o cat",
            "\"$line\"",
            TAKEN_WITHIN
        )
    )
}

/// How long the journal is given to take the line written with k3s
/// frozen, in seconds.
const TAKEN_WITHIN: u32 = 20;

/// How k3s started at this boot, as `atomos-node` said it in the journal:
/// the authorities laid down, and how it joined.
fn started() -> String {
    format!(
        "{} | grep -m1 \"the cluster's authorities: \" || exit 1\n{} | grep -m1 'k3s starts: '",
        super::reading::read(&format!("-b -o cat -u {AUTHORITIES_UNIT}")),
        super::reading::read(&format!("-b -o cat -u {K3S_UNIT}")),
    )
}

/// The claims of a member of a site's cluster; none for another machine.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(cluster) = &config.cluster else {
        return Vec::new();
    };
    // Each claim of the field it comes of: the block, its members, or the
    // network they speak on.
    let origin = |field: &str| Origin::in_the_project(field, Some(cluster.entered));
    // The network where the block writes it; the block where the network is
    // the one every member shares.
    let network = cluster.network_at.map_or_else(
        || origin("sites.cluster"),
        |at| Origin::in_the_project("sites.cluster.advertised_on", Some(at)),
    );
    let name = config.name.value.host_name();
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Elsewhere,
                "the binary is in the verified image, which nothing on the machine writes; a \
                 build refuses one that is not the release's, as its tests show",
            ),
            id: "k3s:release".to_owned(),
            level: Level::Two,
            origin: origin("sites.cluster"),
            check: Check::CommandOutputContains {
                argv: vec!["sha256sum".to_owned(), K3S_PROGRAM.to_owned()],
                needle: format!("{K3S_SHA256}  {K3S_PROGRAM}"),
            },
        },
        Expectation {
            breaker: stopped(),
            id: "k3s:running".to_owned(),
            level: Level::Three,
            origin: origin("sites.cluster"),
            check: Check::unit_active(K3S_UNIT),
        },
        // Ready as the API server says it: etcd answering with its quorum,
        // and every check of the server's own.
        Expectation {
            breaker: stopped(),
            id: "k3s:ready".to_owned(),
            level: Level::Three,
            origin: origin("sites.cluster"),
            check: Check::CommandSucceeds {
                argv: shell(&kubectl("get --raw=/readyz"), &[]),
            },
        },
        Expectation {
            breaker: stopped(),
            id: "k3s:node".to_owned(),
            level: Level::Four,
            origin: origin("sites.cluster"),
            check: Check::CommandOutputContains {
                argv: shell(
                    &kubectl(
                        "get node \"$0\" -o \
                         'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}'",
                    ),
                    &[name],
                ),
                needle: "True".to_owned(),
            },
        },
        voters(
            cluster,
            Origin::in_the_project("sites.cluster.machines", cluster.members_at),
        ),
        // Its memory within what the image's requirements carry for it at
        // the least, k3s itself before anyone's applications: what a member
        // is sized by, measured on every run, so that a figure too low shows
        // here and not at a person's (measurement 0136) -- k3s's own
        // processes', in its subgroup, whose controllers `atomos-node
        // cluster-join` enables before k3s starts (roadmap M11.22,
        // measurement 0408 run 7); the pods beside them are bounded by the
        // workload's slice instead.
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Elsewhere,
                "a peak is what the unit took, which nothing undoes on a running machine; the \
                 daemon's tests show one above the most fail",
            ),
            id: "k3s:memory".to_owned(),
            level: Level::Three,
            origin: origin("sites.cluster"),
            check: Check::MemoryPeak {
                unit: K3S_UNIT.to_owned(),
                subgroup: Some(K3S_SUBGROUP.to_owned()),
                most: K3S.share(1),
            },
        },
    ]
    .into_iter()
    // The claim of the start before the layer's: each attack on k3s leaves
    // it freshly ready, and the layers' kill claim, asked next, freezes the
    // workload k3s runs in -- as on every member before 2026-12-27, it
    // follows the layer's attack, never the start's (the review of block
    // k3sordered, finding 2).
    .chain(ordered(origin("sites.cluster")))
    .chain(started_below_the_base(origin("sites.cluster")))
    .chain([controllers(name, origin("sites.cluster"))])
    .chain(
        LISTENERS
            .iter()
            .map(|listener| tls(cluster, listener, network.clone())),
    )
    .chain([
        pod_security(origin("sites.cluster")),
        workload_objects(name, origin("sites.cluster")),
        workload_bounds(name, origin("sites.cluster")),
        pod_sources(name, origin("sites.cluster")),
        pods_resolver(name, config.pods_resolver(), origin("sites.cluster")),
        granted_devices(name, origin("sites.cluster")),
        pods_tasks(name, origin("sites.cluster")),
    ])
    .chain(sealed(config, origin("sites.cluster")))
    .collect()
}

/// The pods' range refused on the member's first way out, whether flannel's
/// tunnel is up or not (the coordinator's ruling on attack-r7-1's finding,
/// 2026-12-30, form (c)): flannel routes the range in `main` itself, where a
/// lease's narrower route would take it out in the clear, so a datagram to
/// a pod's address, sent out of the way out by force, is dropped by the
/// firewall's rule that lets the range leave by the pods' tunnel, their
/// bridge and their own interfaces alone -- the range's last host, no
/// member's own -- and the sender is told so. Sent by the way out, or by
/// the device a dial runs over, which is there while the dial is not
/// ([`super::networks::sent_by`]). None for a member with no way out.
/// Broken by that rule taken out of the `output` chain.
fn sealed(config: &Config, origin: Origin) -> Option<Expectation> {
    let way_out = super::networks::sent_by(config)?;
    let destination = match crate::project::POD_PREFIX.last() {
        std::net::IpAddr::V4(last) => std::net::Ipv4Addr::from(u32::from(last) - 1),
        std::net::IpAddr::V6(_) => return None,
    };
    Some(Expectation {
        id: "k3s:sealed".to_owned(),
        level: Level::Two,
        origin,
        check: Check::SentRefused {
            link: way_out,
            destination,
        },
        // The one rule of `output` that names the pods' own interfaces as
        // a way out: nftables may print the range and the set apart.
        breaker: super::firewall::without_rules(
            "output",
            &format!("oifname != \"{}*\"", crate::project::POD_INTERFACE_PREFIX),
        ),
    })
}

/// The claim of a device granted to a running container as `KubeVirt`'s
/// `virt-handler` grants a virtual machine's launcher a volume hotplugged
/// into it (roadmap M11.22, measurement 0408): the grant holds through
/// what makes systemd apply its units' control groups again -- a reload, a
/// property set on the container's own unit where it is one (the way runc
/// updates a container's resources under systemd's driver), a property set
/// on the workload's slice, a unit run in it -- and a restart of k3s.
/// Broken by putting k3s back on systemd's driver -- `INVOCATION_ID`
/// handed to it again, and the kubelet's root a slice again, as that
/// driver names one -- under which the container is a scope of systemd's
/// and the property set on it loses the grant; mended by taking both away
/// again.
fn granted_devices(name: &str, origin: Origin) -> Expectation {
    let settings = format!("{K3S_SETTINGS_DROP_INS}/{BREAKER_SETTINGS}");
    let root = WORKLOAD.trim_end_matches(".slice");
    let restarted = format!("systemctl restart {K3S_UNIT}");
    Expectation {
        // k3s started again under the breaker and the mend: the voter taken
        // (decision 0148, amended 2026-12-26).
        breaker: taking_the_voter(dropped_in_sections(
            K3S_UNIT,
            &[(Section::Service, "UnsetEnvironment=\n")],
            Some((
                &format!(
                    "mkdir -p {} && printf %s {} > {} && {restarted}",
                    quoted(K3S_SETTINGS_DROP_INS),
                    quoted(&format!("kubelet-arg+:\n  - cgroup-root=/{root}\n")),
                    quoted(&settings)
                ),
                &format!("rm {} && {restarted}", quoted(&settings)),
            )),
        )),
        id: "k3s:granted_devices".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), GRANTED_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    &format!(
                        "{GRANTED_DEVICES}{}; {GRANTED_DEVICES_ASKED}",
                        super::layers::on_every_end("gone", "exit 1", "HUP INT TERM")
                    ),
                    &[
                        name,
                        K3S_PROGRAM,
                        K3S_UNIT,
                        WORKLOAD,
                        super::reading::TESTD,
                        &runc(),
                    ],
                ))
                .collect(),
        },
    }
}

/// The runc k3s runs its containers with, in its data's directory, where
/// k3s unpacks the binaries it carries (`data/current`).
fn runc() -> String {
    format!("{CLUSTER_DATA}/data/current/bin/runc")
}

/// The breaker's drop-in of k3s's settings, which k3s reads after its own
/// file: the kubelet's root a slice again, as systemd's driver names one.
const BREAKER_SETTINGS: &str = "atomos-broken.yaml";

/// How long the claim of a granted device is given: the node ready, up to
/// two minutes, the volume made and the container run, a few seconds, and
/// k3s started again and ready, up to two minutes more.
const GRANTED_WITHIN: &str = "300";

/// The claim of a granted device on the member `$0`, k3s `$1`, its unit
/// `$2`, in the slice `$3`, granted by the test daemon `$4`, updated by
/// k3s's runc `$5`: a volume of 16 MiB made on the member's pool
/// (a zvol, as a virtual machine's disk is), a container run by k3s's
/// containerd where the kubelet puts a best-effort pod's, by the driver and
/// below the root the kubelet says it uses, its root the machine's `/usr`
/// read only, the volume's node made in its `/dev`: refused before it is
/// granted, opened once `atomos-testd grant-device` granted it, and opened
/// still after each event, each of which must have happened -- one that
/// fails ends the claim, saying so. The events: a reload of systemd, a
/// property set on the container's own unit where it is one (a scope of
/// systemd's driver), its resources updated by runc as the container
/// runtime updates them (`runc update`, what containerd's shim runs for
/// the kubelet's resize: measurement 0408, run 9), a property of the
/// workload's slice set again, a unit run there, and a restart of k3s.
/// What it found and each event it held through go to the journal
/// (`atomos-claim`); what it prints is why it failed, alone, and the
/// script is one line, so that the daemon's one line of a failed claim
/// carries it -- its command, then what it printed. Everything it made is taken away
/// however it ends, by a timeout's `SIGTERM` too, which the shell turns
/// into an exit and holds off while it takes them away
/// ([`super::layers::on_every_end`]), and whatever an ask cut short left
/// -- k3s's containerd down at that moment, say -- is taken away before
/// the next one makes anything; the bound `/usr` is never walked into.
/// Its words up to its end on exit.
const GRANTED_DEVICES: &str = "exec 2>&1; \
    node=$0 K=$1 k3s=$2 slice=$3 T=$4 R=$5; \
    at=/run/atomos-granted; \
    id=atomos-granted; \
    weighed=/run/systemd/system.control/$slice.d/50-CPUWeight.conf; \
    pool= weight=; \
    note() { echo \"$*\" | systemd-cat -t atomos-claim; }; \
    c() { $K ctr -n atomos-claims \"$@\"; }; \
    gone() { \
    c task kill -s KILL \"$id\" >/dev/null 2>&1; \
    sleep 1; \
    c task rm -f \"$id\" >/dev/null 2>&1; \
    c container rm \"$id\" >/dev/null 2>&1; \
    umount \"$at/root/usr\" 2>/dev/null; \
    [ -z \"$pool\" ] || zfs destroy \"$pool/$id\" 2>/dev/null; \
    [ -z \"$weight\" ] || { rm -f \"$weighed\"; systemctl daemon-reload; }; \
    rm -rf --one-file-system \"$at\" 2>/dev/null; \
    }; ";

/// [`GRANTED_DEVICES`]'s words after its end on exit, `gone`'s
/// ([`super::layers::on_every_end`]).
const GRANTED_DEVICES_ASKED: &str = "run() { said=$(\"$@\" 2>&1) || { echo \"failed: $*: $said\"; exit 1; }; }; \
    ready() { \
    for i in $(seq 60); do \
    s=$($K kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get node \"$node\" \
    -o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}' 2>/dev/null) && [ \"$s\" = \
    True ] && return 0; \
    sleep 2; \
    done; \
    echo \"the node $node is not Ready\"; \
    return 1; \
    }; \
    ready || exit 1; \
    pool=$(zpool list -H -o name | head -n 1) && [ -n \"$pool\" ] || { echo 'no pool'; exit 1; \
    }; \
    gone; \
    configz=$($K kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw \
    \"/api/v1/nodes/$node/proxy/configz\") || exit 1; \
    root=${configz#*\\\"cgroupRoot\\\":\\\"}; \
    root=${root%%\\\"*}; \
    case $configz in \
    *'\"cgroupDriver\":\"cgroupfs\"'*) driver=; group=\"$root/kubepods/besteffort/$id\" ;; \
    *'\"cgroupDriver\":\"systemd\"'*) driver=--runc-systemd-cgroup; group=\"$(printf '%s' \
    \"${root#/}\" | tr / -)-kubepods-besteffort.slice:atomos-claims:$id\" ;; \
    *) echo \"the kubelet says no driver: $configz\"; exit 1 ;; \
    esac; \
    note \"the kubelet's driver: ${driver:-cgroupfs}, its root $root\"; \
    run mkdir -p \"$at/root/usr\" \"$at/root/dev\" \"$at/root/proc\" \"$at/root/sys\"; \
    for l in bin lib lib64 sbin; do run ln -sfn \"usr/$l\" \"$at/root/$l\"; done; \
    run mount --bind /usr \"$at/root/usr\"; \
    run mount -o remount,bind,ro \"$at/root/usr\"; \
    printf '{\"cpu\":{\"shares\":512}}' > \"$at/resources.json\" || exit 1; \
    run zfs create -V 16M \"$pool/$id\"; \
    run udevadm settle; \
    volume=$(readlink -f \"/dev/zvol/$pool/$id\") && [ -b \"$volume\" ] || { echo \"no volume \
    at $volume\"; exit 1; }; \
    run c run -d $driver --cgroup \"$group\" --rootfs \"$at/root\" \"$id\" /usr/bin/sleep \
    infinity; \
    for i in $(seq 20); do \
    pid=$(c task ls 2>/dev/null | awk -v id=\"$id\" '$1 == id && $3 == \"RUNNING\" { print $2 \
    }'); \
    [ -n \"$pid\" ] && break; \
    sleep 1; \
    done; \
    [ -n \"$pid\" ] || { echo 'the container is not running'; exit 1; }; \
    note \"the container: $(cat \"/proc/$pid/cgroup\")\"; \
    set -- $(stat -L -c '0x%t 0x%T' \"$volume\"); \
    run mknod \"/proc/$pid/root/dev/volume\" b \"$1\" \"$2\"; \
    n=0; \
    opened() { \
    n=$((n + 1)); \
    c task exec --exec-id \"open$n\" \"$id\" /usr/bin/dd if=/dev/volume of=/dev/null bs=512 \
    count=1 >/dev/null 2>&1; \
    }; \
    opened && { echo 'the volume was opened before it was granted'; exit 1; }; \
    run $T grant-device \"$pid\" \"$volume\"; \
    note \"$said\"; \
    opened || { echo 'the volume was refused once granted'; exit 1; }; \
    held() { opened || { note \"the grant was lost after $1\"; echo \"the grant was lost after \
    $1\"; exit 1; }; note \"held after $1\"; }; \
    run systemctl daemon-reload; \
    held 'a reload of systemd'; \
    unit=$(sed -n 's|^0::.*/||p' \"/proc/$pid/cgroup\"); \
    case $unit in \
    *.scope) run systemctl set-property --runtime \"$unit\" CPUWeight=100; held 'a property of \
    its own unit set' ;; \
    esac; \
    run $R --root /run/containerd/runc/atomos-claims update --resources \"$at/resources.json\" \
    \"$id\"; \
    held 'its resources updated by runc'; \
    [ -e \"$weighed\" ] || weight=1; \
    run systemctl set-property --runtime \"$slice\" \"CPUWeight=$(systemctl show -P CPUWeight \
    \"$slice\")\"; \
    held \"a property of $slice set again\"; \
    run systemd-run --wait --quiet --slice=\"$slice\" /usr/bin/true; \
    held \"a unit run in $slice\"; \
    run systemctl restart \"$k3s\"; \
    ready || exit 1; \
    held 'a restart of k3s'";

/// The policy's name, of its binding's too, as the module ships it.
const POLICY: &str = "atomos-pod-security-labels";

/// No namespace labelled with less than the restricted standard (decision
/// 0148), each asked of the API server as a create it admits or refuses and
/// never makes (`--dry-run=server`, every admission run): a namespace
/// labelled `privileged` refused by the policy, and one named as
/// `KubeVirt`'s is -- a name is anybody's to give -- one with no label admitted,
/// and a privileged pod refused in `default`, which has none -- held to the
/// restricted standard by default. Asked once the policy's binding is
/// there, which k3s applies at its start.
const POD_SECURITY: &str = "\
k=/usr/bin/k3s
for i in $(seq 60); do $k kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get validatingadmissionpolicybinding \"$0\" >/dev/null 2>&1 \
&& break; sleep 2; done
made() { $k kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s create --dry-run=server -f - 2>&1; }
namespace() { printf 'apiVersion: v1\\nkind: Namespace\\nmetadata:\\n  name: %s\\n' \"$1\"; \
[ -z \"$2\" ] || printf '  labels:\\n    pod-security.kubernetes.io/enforce: %s\\n' \"$2\"; }
said=$(namespace atomos-claim privileged | made) && { echo \"admitted: $said\"; exit 1; }
case $said in *'restricted standard of the latest version'*) ;; *) echo \"$said\"; exit 1 ;; esac
said=$(namespace kubevirt privileged | made) && { echo \"admitted by its name: $said\"; exit 1; }
case $said in *'restricted standard of the latest version'*) ;; *) echo \"$said\"; exit 1 ;; esac
said=$(namespace atomos-claim '' | made) || { echo \"one with no label refused: $said\"; exit 1; }
said=$(printf 'apiVersion: v1\\nkind: Pod\\nmetadata:\\n  name: atomos-claim\\n  namespace: default\\n\
spec:\\n  containers:\\n    - name: claim\\n      image: atomos.invalid/claim\\n      \
securityContext:\\n        privileged: true\\n' | made) && { echo \"admitted: $said\"; exit 1; }
case $said in *'violates PodSecurity \"restricted:latest\"'*) ;; *) echo \"$said\"; exit 1 ;; esac";

/// How long the claim of the policy is given: two minutes for its binding,
/// as k3s applies it at a start, and four creates asked.
const POD_SECURITY_WITHIN: &str = "200";

/// The claim of the Pod Security labels' policy: broken by binding it to
/// warn of what it refuses, mended by binding it to refuse again
/// ([`warned`]).
fn pod_security(origin: Origin) -> Expectation {
    Expectation {
        breaker: warned(POLICY, POLICY_MANIFEST),
        id: "k3s:pod_security_labels".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), POD_SECURITY_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(POD_SECURITY, &[POLICY]))
                .collect(),
        },
    }
}

/// The breaker of the claim of the policy `policy`, laid at `manifest`
/// below k3s's data: the policy bound to warn of what it refuses, and
/// mended by binding it to refuse again. k3s applies the policy again at
/// every start, so the breaker first keeps it from doing so (a `.skip` file
/// beside the manifest, k3s's own way) and starts k3s again, and only then
/// binds it to warn: a start just before -- the mend of the claim asked
/// before -- would put it back meanwhile (the QEMU test, 2026-12-21). Each
/// binding waits for the API server, and for the admission plugin, which
/// reads its policies again every second. The start again takes this
/// server's voter for its while (decision 0148, amended 2026-12-26).
fn warned(policy: &str, manifest: &str) -> Breaker {
    let bound = |action: &str| {
        format!(
            "bound=; for i in $(seq 30); do {} && {{ bound=1; break; }}; sleep 2; done; [ -n \
             \"$bound\" ] && sleep 3",
            kubectl(&format!(
                "patch validatingadmissionpolicybinding {policy} --type=merge -p \
                 '{{\"spec\":{{\"validationActions\":[\"{action}\"]}}}}'"
            ))
        )
    };
    let skip = format!("{CLUSTER_DATA}/{manifest}.skip");
    Breaker::TakesAVoter(Guarded::Commands {
        breaks: format!(
            "touch {skip} && systemctl restart {K3S_UNIT} && {}",
            bound("Warn")
        ),
        mends: format!("rm -f {skip} && {}", bound("Deny")),
        outcome: Outcome::Otherwise,
    })
}

/// The script of a claim that makes the namespace `$ns` as `$applier`: its
/// words up to the namespace made, `made`, then its end on exit -- the
/// namespace's delete asked and not waited for, an interrupt or a `TERM`
/// held off while it is ([`super::layers::on_every_end`]) -- and then the
/// rest, `asked`.
fn namespace_taken_away(made: &str, asked: &str) -> String {
    let taken = super::layers::on_every_end(
        "kc delete namespace \"$ns\" $applier --wait=false >/dev/null 2>&1",
        "exit 1",
        "INT TERM",
    );
    format!("{made}{taken}\n{asked}")
}

/// No object written by hand into a workload's namespace (roadmap M5.88,
/// Q-396), asked of the API server as `atomos test` asks it, an
/// administrator (`system:admin`, k3s's own client) beside atomos's applier
/// -- `$1`, asked as by impersonation, which the administrator may -- in
/// the namespace `$2`, which the applier makes for the claim and takes away
/// as the claim ends, however it ends. Refused, each naming the requester
/// and the object and saying why (`$5`): an administrator's namespace
/// marked as a workload's, an administrator's Deployment into one, the
/// applier's Deployment deleted by an administrator, the mark taken away --
/// by a label and through the namespace's `status` -- and the namespace's
/// delete; and a workload's own service account's `ConfigMap`, asked with
/// the cluster's rights so that what refuses is the policy. Admitted: the
/// applier's namespace and Deployment, of no copies, and the `ReplicaSet`
/// its controller makes of it; the administrator's scale of it, a
/// subresource the policy leaves alone; a controller's `ConfigMap`, a
/// service account of `kube-system` (`$6`) with no pod bound to its
/// credential; and in a namespace no workload's, `default`, the
/// administrator's Deployment -- nothing is asked there. The Deployment is named as the
/// namespace is, a name no other writer gives one. Each request but the
/// applier's is asked without being made (`--dry-run=server`, every
/// admission run). Asked once the policy's binding is there, which k3s
/// applies at its start, and once a namespace of the claim's before is
/// gone -- taken away here, where a claim's end could not.
const WORKLOAD_OBJECTS: &str = "\
kc() { /usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \"$@\"; }
for i in $(seq 60); do kc get validatingadmissionpolicybinding \"$0\" >/dev/null 2>&1 && break; sleep 2; done
applier=\"--as=$1 --as-group=system:masters --as-group=system:authenticated\"
ns=$2 mark=$3 manager=$4 refusal=$5
namespace() { printf 'apiVersion: v1\\nkind: Namespace\\nmetadata:\\n  name: %s\\n  labels:\\n    %s: %s\\n' \
\"$ns\" \"$mark\" \"$manager\"; }
deployment() { printf 'apiVersion: apps/v1\\nkind: Deployment\\nmetadata:\\n  name: %s\\n  namespace: %s\\n\
spec:\\n  replicas: 0\\n  selector:\\n    matchLabels:\\n      app: claim\\n  template:\\n    metadata:\\n      \
labels:\\n        app: claim\\n    spec:\\n      containers:\\n        - name: claim\\n          \
image: atomos.invalid/claim\\n' \"$ns\" \"$1\"; }
refused() { case $1 in *\"$2: $refusal\"*) ;; *) echo \"not refused as $2: $1\"; exit 1 ;; esac; }
said=$(namespace | kc create --dry-run=server -f - 2>&1) && { echo \"admitted: $said\"; exit 1; }
refused \"$said\" \"system:admin may not CREATE namespaces $ns\"
kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s >/dev/null 2>&1 \\
|| { echo \"a namespace $ns of a claim before not gone\"; exit 1; }
said=$(namespace | kc apply $applier -f - 2>&1) || { echo \"the applier refused: $said\"; exit 1; }
";

/// [`WORKLOAD_OBJECTS`]'s words after its end on exit, the namespace's delete
/// ([`super::layers::on_every_end`]).
const WORKLOAD_OBJECTS_ASKED: &str = "said=$(deployment \"$ns\" | kc create --dry-run=server -f - 2>&1) && { echo \"admitted: $said\"; exit 1; }
refused \"$said\" \"system:admin may not CREATE deployments $ns/$ns\"
said=$(deployment \"$ns\" | kc create $applier -f - 2>&1) || { echo \"the applier's refused: $said\"; exit 1; }
said=$(kc scale deployment \"$ns\" -n \"$ns\" --replicas=0 --dry-run=server 2>&1) \\
|| { echo \"its scale refused: $said\"; exit 1; }
said=$(kc delete deployment \"$ns\" -n \"$ns\" --dry-run=server 2>&1) && { echo \"deleted: $said\"; exit 1; }
refused \"$said\" \"system:admin may not DELETE deployments $ns/$ns\"
kc wait '--for=jsonpath={.status.observedGeneration}=1' \"deployment/$ns\" -n \"$ns\" --timeout=60s >/dev/null 2>&1 \
&& [ -n \"$(kc get replicasets -n \"$ns\" -o name)\" ] || { echo \"its controller's ReplicaSet not made\"; exit 1; }
workload=\"--as=system:serviceaccount:$ns:default --as-group=system:serviceaccounts \
--as-group=system:serviceaccounts:$ns --as-group=system:masters --as-group=system:authenticated\"
said=$(kc create configmap \"$ns\" -n \"$ns\" --from-literal=claim=asked --dry-run=server $workload 2>&1) \
&& { echo \"admitted: $said\"; exit 1; }
refused \"$said\" \"system:serviceaccount:$ns:default may not CREATE configmaps $ns/$ns\"
controller=\"--as=system:serviceaccount:kube-system:namespace-controller --as-group=system:serviceaccounts \
--as-group=$6 --as-group=system:masters --as-group=system:authenticated\"
said=$(kc create configmap \"$ns\" -n \"$ns\" --from-literal=claim=asked --dry-run=server $controller 2>&1) \\
|| { echo \"a controller refused: $said\"; exit 1; }
said=$(kc label namespace \"$ns\" \"$mark-\" --dry-run=server 2>&1) && { echo \"unmarked: $said\"; exit 1; }
refused \"$said\" \"system:admin may not UPDATE namespaces $ns\"
said=$(kc patch namespace \"$ns\" --subresource=status --type=merge --dry-run=server \
-p \"{\\\"metadata\\\":{\\\"labels\\\":{\\\"$mark\\\":null}}}\" 2>&1) && { echo \"unmarked: $said\"; exit 1; }
refused \"$said\" \"system:admin may not UPDATE namespaces/status $ns\"
said=$(kc delete namespace \"$ns\" --dry-run=server 2>&1) && { echo \"deleted: $said\"; exit 1; }
refused \"$said\" \"system:admin may not DELETE namespaces $ns\"
said=$(deployment default | kc create --dry-run=server -f - 2>&1) \\
|| { echo \"refused outside a workload's namespace: $said\"; exit 1; }";

/// The namespace the claim of a workload's objects on the member `name`
/// makes as the applier and takes away: of the member's own, so that
/// members asked at once never take each other's away.
fn claimed_namespace(name: &str) -> String {
    format!("atomos-claim-workload-{name}")
}

/// How long the claim of a workload's objects is given: two minutes for
/// its binding, as k3s applies it at a start, a minute for a namespace of
/// the claim's before to go, a minute for the Deployment's controller, and
/// fifteen requests.
const WORKLOAD_OBJECTS_WITHIN: &str = "300";

/// The claim of the policy of a workload's objects on the member `name`:
/// broken as the policy of the Pod Security labels is ([`warned`]).
fn workload_objects(name: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: warned(OBJECTS_POLICY, WORKLOAD_OBJECTS_MANIFEST),
        id: "k3s:workload_objects".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), WORKLOAD_OBJECTS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    &namespace_taken_away(WORKLOAD_OBJECTS, WORKLOAD_OBJECTS_ASKED),
                    &[
                        OBJECTS_POLICY,
                        APPLIER,
                        &claimed_namespace(name),
                        MANAGED_BY,
                        MANAGER,
                        REFUSAL,
                        CONTROLLERS,
                    ],
                ))
                .collect(),
        },
    }
}

/// A workload's autoscaler (decision 0431) written by the applier alone and
/// holding its Deployment's copies within its bounds, asked of the API
/// server in the namespace `$2`, which the applier makes for the claim
/// marked as a workload's (`$3: $4`) and takes away as the claim ends,
/// however it ends: an administrator's autoscaler refused there by the
/// policy of a workload's objects (`$0`, its reason `$5`); the applier's
/// Deployment (`$6`), which writes no count, and its autoscaler (`$7`,
/// atomos's own derivation, between two and three copies) admitted; the
/// Deployment raised to its fewest by k3s's controller, and -- an
/// administrator's scale to five, which stays theirs -- brought back to its
/// most. Both are the autoscaler's first steps, taken before it asks for
/// any metric, so that they hold while no pod runs and no metrics server
/// answers (Q-550 (c)); the Deployment's pods are what Pod Security
/// refuses, so that none is made. Asked with a member gone too, the
/// controller manager's leader then another's.
const WORKLOAD_BOUNDS: &str = "\
kc() { /usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \"$@\"; }
for i in $(seq 60); do kc get validatingadmissionpolicybinding \"$0\" >/dev/null 2>&1 && break; sleep 2; done
applier=\"--as=$1 --as-group=system:masters --as-group=system:authenticated\"
ns=$2 mark=$3 manager=$4 refusal=$5 deployment=$6 autoscaler=$7
kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s >/dev/null 2>&1 \\
|| { echo \"a namespace $ns of a claim before not gone\"; exit 1; }
said=$(printf 'apiVersion: v1\\nkind: Namespace\\nmetadata:\\n  name: %s\\n  labels:\\n    %s: %s\\n' \
\"$ns\" \"$mark\" \"$manager\" | kc apply $applier -f - 2>&1) || { echo \"the applier refused: $said\"; exit 1; }
";

/// [`WORKLOAD_BOUNDS`]'s words after its end on exit, the namespace's delete
/// ([`super::layers::on_every_end`]).
const WORKLOAD_BOUNDS_ASKED: &str = "said=$(printf '%s' \"$autoscaler\" | kc create -n \"$ns\" --dry-run=server -f - 2>&1) \\
&& { echo \"admitted: $said\"; exit 1; }
case $said in *\"system:admin may not CREATE horizontalpodautoscalers $ns/claim: $refusal\"*) ;; \
*) echo \"not refused as the administrator's: $said\"; exit 1 ;; esac
said=$(printf '%s' \"$deployment\" | kc create $applier -n \"$ns\" -f - 2>&1) \\
|| { echo \"the applier's Deployment refused: $said\"; exit 1; }
said=$(printf '%s' \"$autoscaler\" | kc create $applier -n \"$ns\" -f - 2>&1) \\
|| { echo \"the applier's autoscaler refused: $said\"; exit 1; }
held() { kc wait \"--for=jsonpath={.spec.replicas}=$1\" deployment/claim -n \"$ns\" --timeout=60s >/dev/null 2>&1 \\
|| { echo \"$2: $(kc get deployment/claim -n \"$ns\" -o 'jsonpath={.spec.replicas}' 2>&1) copies\"; exit 1; }; }
held 2 'not raised to its fewest, 2'
said=$(kc scale deployment/claim -n \"$ns\" --replicas=5 2>&1) || { echo \"its scale refused: $said\"; exit 1; }
held 3 'not brought back to its most, 3'";

/// How long the claim of a workload's autoscaler is given: two minutes for
/// the policy's binding, as k3s applies it at a start, a minute for a
/// namespace of the claim's before to go, a minute for each of the
/// autoscaler's two steps, and eight requests.
const WORKLOAD_BOUNDS_WITHIN: &str = "420";

/// The namespace of the claim of a workload's autoscaler on the member
/// `name`.
fn bounded_namespace(name: &str) -> String {
    format!("atomos-claim-bounds-{name}")
}

/// What the breaker of the claim of a workload's autoscaler binds: a policy
/// that refuses every update of a Deployment's `scale` in the claim's
/// namespace but the administrator's -- the autoscaler's among them.
const BOUNDS_REFUSED: &str = "atomos-claim-bounds-refused";

/// The claim of a workload's autoscaler on the member `name`, its objects
/// those of atomos's own derivation: broken by a policy that refuses the
/// autoscaler's every scale of the claim's Deployment -- its copies then
/// stay where the Deployment and the administrator put them -- bound once
/// the API server has checked it, and mended by taking the policy away.
fn workload_bounds(name: &str, origin: Origin) -> Expectation {
    let namespace = bounded_namespace(name);
    let metadata = Metadata {
        name: "claim".to_owned(),
        namespace: None,
        labels: Labels {
            name: "claim".to_owned(),
            managed_by: MANAGER,
        },
    };
    // Objects of strings and numbers alone, which atomos-json writes.
    let written = |value: &atomos_json::Value| atomos_json::to_string(value).unwrap_or_default();
    let autoscaler = atomos_json::to_string(&autoscaler(metadata, 2, 3)).unwrap_or_default();
    let deployment = written(&atomos_json::json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "claim" },
        "spec": {
            "selector": { "matchLabels": { "app": "claim" } },
            "template": {
                "metadata": { "labels": { "app": "claim" } },
                "spec": { "containers": [{ "name": "claim", "image": "atomos.invalid/claim" }] },
            },
        },
    }));
    let policy = written(&atomos_json::json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": BOUNDS_REFUSED },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["apps"],
                    "apiVersions": ["*"],
                    "operations": ["UPDATE"],
                    "resources": ["deployments/scale"],
                }],
            },
            "validations": [{
                "expression": "request.userInfo.username == \"system:admin\"",
                "message": "the breaker of k3s:workload_bounds refuses every scale of its \
                            Deployment but by system:admin",
            }],
        },
    }));
    let binding = written(&atomos_json::json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": BOUNDS_REFUSED },
        "spec": {
            "policyName": BOUNDS_REFUSED,
            "validationActions": ["Deny"],
            "matchResources": {
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "In",
                        "values": [namespace],
                    }],
                },
            },
        },
    }));
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '%s\\n---\\n%s\\n' '{policy}' '{binding}' | {} && {}",
                kubectl("apply -f -"),
                kubectl(&format!(
                    "wait --for=jsonpath='{{.status.observedGeneration}}'=1 \
                     validatingadmissionpolicy/{BOUNDS_REFUSED} --timeout=60s"
                ))
            ),
            mends: kubectl(&format!(
                "delete validatingadmissionpolicybinding,validatingadmissionpolicy \
                 {BOUNDS_REFUSED} --ignore-not-found"
            )),
            outcome: Outcome::Otherwise,
        },
        id: "k3s:workload_bounds".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), WORKLOAD_BOUNDS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    &namespace_taken_away(WORKLOAD_BOUNDS, WORKLOAD_BOUNDS_ASKED),
                    &[
                        OBJECTS_POLICY,
                        APPLIER,
                        &namespace,
                        MANAGED_BY,
                        MANAGER,
                        REFUSAL,
                        &deployment,
                        &autoscaler,
                    ],
                ))
                .collect(),
        },
    }
}

/// A frame from a pod's interface held to this member's own pods' subnet:
/// the firewall's set holds that one subnet, as the cluster gave it to the
/// node `$0` (`.spec.podCIDR`, which flannel's subnet is) -- never the
/// whole pods' range, which another member's pods are in. The node's
/// subnet is asked until the API server says it.
const POD_SOURCES: &str = "\
for i in $(seq 30); do cidr=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get node \"$0\" -o 'jsonpath={.spec.podCIDR}' \
2>/dev/null) && [ -n \"$cidr\" ] && break; sleep 2; done
[ -n \"$cidr\" ] || { echo \"no subnet of the node $0's said\"; exit 1; }
set=$(/usr/sbin/nft list set inet atomos \"$1\") || exit 1
case $set in *\"elements = { $cidr }\"*) ;; *) echo \"not $cidr alone: $set\"; exit 1 ;; esac";

/// How long the claim of the pods' sources is given: a minute for the
/// node's subnet, and the set listed.
const POD_SOURCES_WITHIN: &str = "90";

/// The claim of the pods' sources on the member `name`: broken by emptying
/// the set, mended by loading again what k3s's unit wrote at its start.
fn pod_sources(name: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("/usr/sbin/nft flush set inet atomos {PODS_SET}"),
            mends: format!("/usr/sbin/nft -f {PODS_FILE}"),
            outcome: Outcome::Otherwise,
        },
        id: "k3s:pod_sources".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), POD_SOURCES_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(POD_SOURCES, &[name, PODS_SET]))
                .collect(),
        },
    }
}

/// Where the pods of the node `$0` ask about names (roadmap M5.245), as its
/// kubelet says it runs -- its configuration as the API server hands it on
/// (`configz`), asked for two minutes at most, while k3s may be starting
/// again: the resolver file `$1`, atomos's own, never one k3s's agent
/// writes itself. That file names the member's own resolver at `$2` alone,
/// which answers there an asker the member is -- as a pod on the member's
/// own network asks it -- or, with `$2` empty, no name server at all.
const PODS_RESOLVER_CLAIM: &str = r#"end=$(($(date +%s) + 120))
until said=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw "/api/v1/nodes/$0/proxy/configz" 2>&1); do
  [ "$(date +%s)" -lt "$end" ] || { echo "the kubelet did not say its configuration in two minutes: $said"; exit 1; }
  sleep 2
done
case $said in *"\"resolvConf\":\"$1\""*) ;; *) echo "the kubelet reads no $1: $said"; exit 1 ;; esac
named=$(grep '^nameserver' "$1")
if [ -z "$2" ]; then [ -z "$named" ] && exit 0; echo "$1 names $named, where the member runs no resolver"; exit 1; fi
[ "$named" = "nameserver $2" ] || { echo "$1 names: $named"; exit 1; }
answer=$(dig +time=5 +tries=2 +short @"$2" localhost A) || { echo "$2 did not answer: $answer"; exit 1; }
[ "$answer" = 127.0.0.1 ] || { echo "$2 answered: $answer"; exit 1; }"#;

/// How long the claim of the pods' resolver is given: two minutes for the
/// kubelet to say its configuration, the last request's half minute, and a
/// name asked twice for five seconds each.
const PODS_RESOLVER_WITHIN: &str = "180";

/// The resolver file k3s's agent writes for the kubelet where it is told
/// none -- naming Google's resolvers -- which the breaker of the pods'
/// resolver makes it write, and its mend takes away again.
const GENERATED_RESOLVER: &str = "/var/lib/rancher/k3s/agent/etc/resolv.conf";

/// Where the breaker of the pods' resolver keeps k3s's configuration as
/// the image has it, while the kubelet is started without the file.
const KEPT_SETTINGS: &str = "/run/atomos-claim-k3s-settings";

/// The claim of where the member `name`'s pods ask about names (roadmap
/// M5.245): of its own resolver at `address`, or of nobody. Broken by
/// taking the resolver file out of k3s's configuration and starting k3s
/// again -- its agent then writes a file of its own, naming Google's
/// resolvers -- and mended by putting the configuration back as the image
/// has it, taking the agent's file away where it wrote one, and starting
/// k3s again. It writes one only where the machine's own `/etc/resolv.conf`
/// names no name server but the loopback: a member told its resolver by its
/// network finds one there, and the kubelet broken reads that file instead.
fn pods_resolver(name: &str, address: Option<&str>, origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::TakesAVoter(Guarded::Commands {
            breaks: format!(
                "cp -p {K3S_SETTINGS} {KEPT_SETTINGS} && sed -i '/^resolv-conf: /d' \
                 {K3S_SETTINGS} && systemctl restart {K3S_UNIT}"
            ),
            mends: format!(
                "cp -p {KEPT_SETTINGS} {K3S_SETTINGS} && rm {KEPT_SETTINGS} && rm -f \
                 {GENERATED_RESOLVER} && systemctl restart {K3S_UNIT}"
            ),
            outcome: Outcome::Otherwise,
        }),
        id: "k3s:pods_resolver".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), PODS_RESOLVER_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    PODS_RESOLVER_CLAIM,
                    &[name, PODS_RESOLVER, address.unwrap_or("")],
                ))
                .collect(),
        },
    }
}

/// The tasks of the member `$0`'s pods, as its kubelet says its
/// configuration (`configz`), asked for two minutes at most while k3s may
/// be starting again, and as the kernel bounds the pods' group `$1` and
/// the workload's slice it lies in, its first part -- the pods' group in
/// k3s's own, which systemd leaves unbounded (`TasksMax=infinity`): the
/// pods' group and what the kubelet
/// keeps beside it (`kubeReserved`'s `pid`) are the workload's bound
/// together, what it keeps is k3s's own, one part in `$3` of the bound,
/// and more only as the pods' group's memory (`memory.max`) holds no more
/// tasks at `$7` bytes each -- one more allowed, as the kubelet lays that
/// bound in whole pages --, each pod is bounded (`podPidsLimit`) at one
/// part in `$2` of the pods' group, one at the least, and the kubelet runs
/// as many pods (`maxPods`) as k3s's own carries beside the `$4` it holds
/// alone, `$5` for each, `$6` at the most (decision 0152 as amended
/// 2026-12-31).
const PODS_TASKS_CLAIM: &str = r#"end=$(($(date +%s) + 120))
until said=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw "/api/v1/nodes/$0/proxy/configz" 2>&1); do
  [ "$(date +%s)" -lt "$end" ] || { echo "the kubelet did not say its configuration in two minutes: $said"; exit 1; }
  sleep 2
done
pods=$(cat "/sys/fs/cgroup/$1/pids.max") workload=$(cat "/sys/fs/cgroup/${1%%/*}/pids.max") memory=$(cat "/sys/fs/cgroup/$1/memory.max")
k3s=$(printf '%s' "$said" | grep -o '"kubeReserved":{[^}]*}' | grep -o '"pid":"[0-9]*"' | tr -dc 0-9)
pod=$(printf '%s' "$said" | grep -o '"podPidsLimit":-\{0,1\}[0-9]*' | cut -d: -f2)
[ -n "$k3s" ] || { echo "the kubelet keeps no tasks for k3s: $said"; exit 1; }
case $memory in ''|*[!0-9]*) echo "the pods' group's memory is bounded at ${memory:-nothing}, not a number of bytes"; exit 1;; esac
kept=$((workload / $3)); [ "$kept" -ge 1 ] || kept=1
[ "$k3s" -ge "$kept" ] || { echo "the kubelet keeps $k3s tasks for k3s, fewer than its own $kept, one part in $3 of the workload's $workload"; exit 1; }
[ "$((pods + k3s))" = "$workload" ] || { echo "the pods' group holds $pods tasks and the kubelet keeps $k3s beside it, not the workload's $workload together"; exit 1; }
held=$((memory / $7))
[ "$pods" -le "$((held + 1))" ] || { echo "the pods' group holds $pods tasks, more than its memory of $memory bytes holds at $7 bytes a task, $held"; exit 1; }
[ "$k3s" = "$kept" ] || [ "$((pods + 1))" -ge "$held" ] || { echo "the kubelet keeps $k3s tasks beside the pods, more than k3s's own $kept, though the pods' memory holds $held tasks and their group $pods"; exit 1; }
wanted=$((pods / $2)); [ "$wanted" -ge 1 ] || wanted=1
[ "$pod" = "$wanted" ] || { echo "the kubelet bounds a pod at ${pod:-nothing} tasks, not $wanted, one part in $2 of the pods' $pods"; exit 1; }
most=$(printf '%s' "$said" | grep -o '"maxPods":[0-9]*' | cut -d: -f2)
carried=0; [ "$kept" -lt "$4" ] || carried=$(((kept - $4) / $5)); [ "$carried" -le "$6" ] || carried=$6
[ "$most" = "$carried" ] || { echo "the kubelet runs ${most:-any number of} pods, not $carried, what k3s's $kept tasks carry beside its own $4 at $5 a pod, $6 at the most"; exit 1; }"#;

/// How long the claim of the pods' tasks is given: two minutes for the
/// kubelet to say its configuration and the last request's half minute.
const PODS_TASKS_WITHIN: &str = "160";

/// The drop-in of k3s's configuration the breaker of the pods' tasks
/// lays after `atomos-node`'s, which takes a pod's bound away
/// (`pod-max-pids=-1`, the kubelet's word for none): the last of a
/// flag's words is the one the kubelet takes.
const UNBOUNDED_PODS: &str = "/run/atomos-k3s/config.yaml.d/90-claim-pods-unbounded.yaml";

/// The claim of the tasks of the member `name`'s pods (decision 0152 as
/// amended 2026-12-31): the kubelet keeps k3s's part of the workload's
/// bound, and more where the pods' memory holds no more, which with the
/// pods' group is the workload's bound, each pod
/// is bounded at its part of the pods' group, and the kubelet runs no more
/// pods than k3s's part carries. Broken by k3s started again with a pod's bound taken
/// away, and mended by k3s started again without that drop-in.
fn pods_tasks(name: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::TakesAVoter(Guarded::Commands {
            breaks: format!(
                "printf 'kubelet-arg+:\\n  - pod-max-pids=-1\\n' > {UNBOUNDED_PODS} && \
                 systemctl restart {K3S_UNIT}"
            ),
            mends: format!("rm -f {UNBOUNDED_PODS} && systemctl restart {K3S_UNIT}"),
        }),
        id: "k3s:pods_tasks".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), PODS_TASKS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    PODS_TASKS_CLAIM,
                    &[
                        name,
                        PODS_GROUP,
                        &POD_PARTS.to_string(),
                        &K3S_PARTS.to_string(),
                        &K3S_ALONE.to_string(),
                        &K3S_PER_POD.to_string(),
                        &MOST_PODS.to_string(),
                        &(atomos_layer_memory::TASKS_OF_THE_THROTTLE
                            * atomos_layer_memory::PROCESS_COST)
                            .to_string(),
                    ],
                ))
                .collect(),
        },
    }
}

/// The claim that `listener` speaks TLS 1.3 alone, on `cluster`'s network.
fn tls(cluster: &Cluster, listener: &Listener, origin: Origin) -> Expectation {
    let under = |file: &str| format!("{K3S_TLS}/{file}");
    let (certificate, key) = listener
        .shown
        .map_or((String::new(), String::new()), |(certificate, key)| {
            (under(certificate), under(key))
        });
    Expectation {
        breaker: stopped(),
        id: listener.id.to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), TLS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    TLS,
                    &[
                        &cluster.address,
                        &listener.port.to_string(),
                        &under(listener.authority),
                        &certificate,
                        &key,
                    ],
                ))
                .collect(),
        },
    }
}

/// How long a claim of a listener is given: 90 s for its port to be
/// listened on -- k3s killed listens again within about 30 s -- and both
/// handshakes.
const TLS_WITHIN: &str = "140";

/// How k3s started, read back from the journal of this boot, and k3s below
/// the base, which serves with it frozen and killed.
fn started_below_the_base(origin: Origin) -> [Expectation; 2] {
    [
        // How it started, read back from the journal of this boot.
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Elsewhere,
                "what a start said is in the journal of the boot, which nothing on the machine \
                 takes back; atomos-node's tests show each start said",
            ),
            id: "k3s:started".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: shell(&started(), &[]),
                needle: "k3s starts: ".to_owned(),
            },
        },
        // Below the base, and the base serving with it frozen and killed.
        Expectation {
            breaker: stopped(),
            id: "k3s:below_the_base".to_owned(),
            level: Level::Three,
            origin,
            check: Check::Attack {
                takes: Takes::Voter,
                argv: ["timeout".to_owned(), BELOW_THE_BASE_WITHIN.to_owned()]
                    .into_iter()
                    .chain(shell(
                        &below_the_base(),
                        &[
                            crate::layers::WORKLOAD,
                            PODS_GROUP,
                            &KUBELET_PORT.to_string(),
                            K3S_SUBGROUP,
                        ],
                    ))
                    .collect(),
            },
        },
    ]
}

/// How long the claim of the layers is given: k3s ready before it, up to
/// two minutes, the freeze, the kill and k3s ready again, up to four, as a
/// start takes.
const BELOW_THE_BASE_WITHIN: &str = "420";

/// The kubelet's controllers, delegated by systemd alone. `$0` is the
/// member's node, `$1` the kubelet's root (k3s's own group, [`PODS_ROOT`]),
/// `$2` the controller systemd does not manage, and every argument after
/// them one that k3s's unit is delegated. It looks, and takes nothing: k3s runs on throughout
/// (decision 0148, amended 2026-12-27). First, what the kubelet requires on
/// this kernel (each controller of its list the root's `cgroup.controllers`
/// names, as the kubelet reads it) must be exactly what k3s is delegated,
/// which shows the kernel took [`CLUSTER_COMMAND_LINE`]. Then systemd
/// reloads its units -- which starts and stops nothing -- and is asked for
/// k3s's delegation as it now reads it (`DelegateControllers`): exactly
/// those controllers, each one missing named. Then the kubelet's root must
/// have each controller, each one missing named, and the kubelet must
/// answer (its health through the API server's proxy to it) with its node
/// Ready.
///
/// What the kubelet stands on after a restart of k3s is asked where k3s
/// restarts, never by this claim: the breaker every claim of the running
/// cluster shares ([`stopped`]) stops k3s and starts it again, and the
/// round's reboot starts the machine, k3s with it, again. This claim comes
/// after the running cluster's in the round, so the breaking run asks it
/// after each of their breakers has started k3s again, and the round after
/// the reboot asks it as it asks every claim. The kubelet refuses to start
/// where its root lacks a controller, and a kubelet that did not start
/// answers no health.
const KUBELET_CONTROLLERS: &str = "\
node=$0 root=/sys/fs/cgroup/$1 unmanaged=$2
shift 2
delegated=\" $* \" kernel=\" $(cat /sys/fs/cgroup/cgroup.controllers) \" required=
for controller in \"$@\" \"$unmanaged\"; do
  case $kernel in *\" $controller \"*) required=\"$required$controller \" ;; esac
done
[ \" $required\" = \"$delegated\" ] || { echo \"the kubelet requires $required on this kernel, and k3s is delegated$delegated\"; exit 1; }
systemctl daemon-reload || { echo 'systemd did not reload its units'; exit 1; }
said=\" $(systemctl show -p DelegateControllers --value k3s.service) \" missing=
for controller in \"$@\"; do
  case $said in *\" $controller \"*) ;; *) missing=\"$missing $controller\" ;; esac
done
[ -z \"$missing\" ] || { echo \"systemd does not delegate$missing to k3s.service: it delegates$said\"; exit 1; }
[ \"$said\" = \"$delegated\" ] || { echo \"systemd delegates$said to k3s.service, beyond$delegated\"; exit 1; }
has=\" $(cat \"$root/cgroup.controllers\") \" missing=
for controller in \"$@\"; do
  case $has in *\" $controller \"*) ;; *) missing=\"$missing $controller\" ;; esac
done
[ -z \"$missing\" ] || { echo \"$root lacks$missing: it has$has\"; exit 1; }
said=
for i in $(seq 60); do
  said=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw=\"/api/v1/nodes/$node/proxy/healthz\" 2>&1) \\
&& [ \"$said\" = ok ] && [ \"$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get node \"$node\" \\
-o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ] && exit 0
  sleep 2
done
echo \"the kubelet does not answer ready: $said\"; exit 1";

/// How long the claim of the kubelet's controllers is given: the reload,
/// and two minutes for the kubelet to answer ready, as after a start of
/// k3s the breaking run has just made.
const KUBELET_CONTROLLERS_WITHIN: &str = "180";

/// What the breaker of the kubelet's controllers lays over k3s's unit: no
/// delegation. systemd reads it at the reload the drop-in's own commands
/// ask for, and the claim fails on systemd's answer, naming each controller
/// k3s is no longer delegated. The running k3s is left as it is, and so is
/// it when the drop-in is taken away: the claim holds again without a
/// start of k3s, so the breaker takes nothing.
const UNDELEGATED: &str = "Delegate=no\n";

/// The kubelet's controllers: what it requires, delegated to k3s's unit
/// alone, as systemd reads the unit after a reload, in the kubelet's root,
/// and the kubelet ready ([`KUBELET_CONTROLLERS`]). Broken by a drop-in
/// that takes the delegation away ([`UNDELEGATED`]), and mended by taking
/// the drop-in away again.
fn controllers(name: &str, origin: Origin) -> Expectation {
    let drop_in = super::DropIn::new(K3S_UNIT, super::BROKEN_DROP_IN);
    Expectation {
        breaker: Breaker::Commands {
            breaks: drop_in.laid(&[(super::Section::Service, UNDELEGATED)]),
            mends: drop_in.taken(),
            outcome: Outcome::Otherwise,
        },
        id: "k3s:controllers".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), KUBELET_CONTROLLERS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    KUBELET_CONTROLLERS,
                    &[
                        &[name, &PODS_ROOT[1..], UNMANAGED_CONTROLLER][..],
                        &DELEGATED_CONTROLLERS[..],
                    ]
                    .concat(),
                ))
                .collect(),
        },
    }
}

/// k3s's authorities laid down -- `$0`, the unit that lays them, active and
/// its run a success, never started again by itself -- started once the
/// vault's gate, `$2`, had passed, and k3s, `$1`, requiring them and begun
/// after they were laid, as the running manager holds the two units
/// (decision 0148, amended 2026-12-27): the vault opened as late as a
/// person types its passphrase, and nothing tried before it could be
/// given.
const WITH_ITS_AUTHORITIES: &str = "\
show() { systemctl show -P \"$2\" \"$1\"; }
laid=$(show \"$0\" ActiveState)/$(show \"$0\" Result)
[ \"$laid\" = active/success ] || { echo \"$0 is $laid: the authorities are not laid down\"; exit 1; }
restart=$(show \"$0\" Restart)
[ \"$restart\" = no ] || { echo \"$0 is started again on $restart\"; exit 1; }
case \" $(show \"$1\" Requires) \" in *\" $0 \"*) ;; *) echo \"$1 does not require $0\"; exit 1 ;; esac
ready=$(show \"$2\" ActiveEnterTimestampMonotonic)
asked=$(show \"$0\" ExecMainStartTimestampMonotonic)
[ \"$ready\" -gt 0 ] && [ \"$asked\" -ge \"$ready\" ] || { echo \"$0 started at $asked, $2 ready at $ready\"; exit 1; }
done=$(show \"$0\" ActiveEnterTimestampMonotonic)
began=$(show \"$1\" InactiveExitTimestampMonotonic)
[ \"$began\" -ge \"$done\" ] || { echo \"$1 began at $began, before $0 had laid them at $done\"; exit 1; }";

/// The machine's start, as a target stands in for it: one that wants k3s
/// as `multi-user.target` does, in memory, made and taken away by the
/// claim of the start.
const START: &str = "atomos-claim-start.target";

/// The start of a target that wants k3s, `$1` -- `$0`, standing in for
/// `multi-user.target` -- reached while k3s starts, before it answers
/// ready (decision 0148, amended 2026-12-27; Q-623): k3s ready first, then
/// stopped, the target made and started, which starts k3s, and k3s waited
/// for until it says it is ready (`Type=notify`, systemd's own wait). A
/// target is ordered after what it wants unless that has no default
/// dependencies (systemd.target(5)): the order the boot's own target meets.
/// The target taken away however the claim ends. And first, the boot's own
/// targets, `$2` and `$3` -- `multi-user.target` and
/// `boot-complete.target`, the version's mark of good -- read as the
/// running manager orders them: k3s in neither's closure of what it is
/// ordered after, every unit's followed (`--all`; without it only targets
/// are), so that no unit ordered after k3s -- or k3s ordered before them --
/// makes the machine's start wait for the cluster again (the review of
/// block k3sordered, finding 5).
const APART_FROM_THE_START: &str = "\
for start in \"$2\" \"$3\"; do
systemctl list-dependencies --after --all --plain \"$start\" | awk '{ print $1 }' | grep -qx \"$1\" \
&& { echo \"$start waits for $1\"; exit 1; }
done
t=/run/systemd/system/$0
timeout 240 systemctl start \"$1\" || { echo \"$1 did not start before the claim\"; exit 1; }
gone() { systemctl stop \"$0\"; rm -f \"$t\"; systemctl daemon-reload; }
";

/// [`APART_FROM_THE_START`]'s words after its end on exit, `gone`'s
/// ([`super::layers::on_every_end`]).
const APART_FROM_THE_START_ASKED: &str = "\
timeout 90 systemctl stop \"$1\" || { echo \"$1 did not stop\"; exit 1; }
printf '[Unit]\\nDescription=A start that wants k3s, as multi-user.target does\\nWants=%s\\n' \"$1\" > \"$t\" \
&& systemctl daemon-reload || exit 1
timeout 60 systemctl start \"$0\" || { echo \"the start that wants $1 did not end within a minute\"; exit 1; }
timeout 240 systemctl start \"$1\" || { echo \"$1 did not answer ready again\"; exit 1; }
target=$(systemctl show -P ActiveEnterTimestampMonotonic \"$0\")
k3s=$(systemctl show -P ActiveEnterTimestampMonotonic \"$1\")
[ \"$target\" -lt \"$k3s\" ] || { echo \"the start that wants $1 ended at $target, once $1 was ready at $k3s\"; \
exit 1; }";

/// How long the claim of the start is given, in seconds: k3s's start
/// before it, four minutes at most, as a start takes; its stop, systemd's
/// own 90 s; the target's start, a minute -- what waits for k3s's
/// readiness outlasts it -- and k3s's start again, four minutes; and the
/// target taken away. Killed [`KILLED_AFTER`] seconds after.
const APART_WITHIN: u32 = 660;

/// How long a claim's script is given past its own time before it is
/// killed: a `TERM` reaches a shell only once the program it waits for
/// ends.
const KILLED_AFTER: u32 = 20;

/// How long the breaker of [`WITH_ITS_AUTHORITIES`] gives k3s's start to
/// fail, in seconds: the authorities' unit asks the keyring and ends at
/// once (a dependency that failed ended its dependant's start in 72 ms,
/// measured on systemd 257.13, atomos-build10, 2026-12-27) -- with
/// [`NAMED_WITHIN`], within the half minute the daemon gives a breaker.
const REFUSED_WITHIN: u32 = 20;

/// How long the breaker of [`WITH_ITS_AUTHORITIES`] gives the journal to
/// hold the failed start's naming of its credential, in seconds: written
/// before the unit failed, it is there when the start is refused.
const NAMED_WITHIN: u32 = 5;

/// k3s started with its authorities or not at all, and the machine's start
/// apart from it (decision 0148, amended 2026-12-27). Each breaker a
/// drop-in laid and taken away as every breaker's is ([`DropIn`]).
///
/// - **With its authorities**, laid once the vault was open: broken by a
///   credential the keyring has no entry for -- the authorities' unit asks
///   for `ungiven` instead of `cluster`, which the keyring answers with
///   nothing -- and k3s started, which has to fail at once, the
///   authorities' run failed and k3s inactive, and the unit's own lines
///   since the start naming the credential it was not handed (`atomos-node`'s
///   "the credential `cluster` was not handed over") -- read by the unit
///   (`_SYSTEMD_UNIT`) after a cursor taken before the start, as journald
///   reads them from the program's stream: a run that has ended is not what
///   its lines carry (the cluster's QEMU run of 2026-12-29, where the line
///   was there without the run's invocation): a start that waited or
///   started k3s all the same, a k3s tried again, or a failure that says
///   nothing of what is missing, is the breaker's own failure
///   (D-20261226-1701; the review of block k3sordered, finding 4), beside
///   the claim's own reading of the relation. Mended by the drop-in taken
///   away and k3s started again, which starts its authorities.
/// - **Apart from the start**: broken by k3s's default dependencies given
///   back, which order a target that wants it after it -- the form before
///   2026-12-27, in which `multi-user.target` waited for the cluster's
///   quorum; mended by taking them away again. A plain breaker, as the
///   layers' attack's is: the drop-in alone takes nothing, the claim's own
///   attack takes the voter ([`Takes::Voter`]).
///
/// The first's breaker takes this server's voter (k3s stopped and started
/// again), the second's check does.
fn ordered(origin: Origin) -> [Expectation; 2] {
    let opened = crate::schema::vault::OPENED_UNIT;
    let ungiven = DropIn::new(AUTHORITIES_UNIT, super::BROKEN_DROP_IN);
    let ungiving = format!(
        "LoadCredential=\nLoadCredential=ungiven:{}\n",
        crate::schema::vault::GIVE
    );
    [
        Expectation {
            breaker: Breaker::TakesAVoter(Guarded::Commands {
                breaks: format!(
                    "cursor=$({}) && systemctl stop {K3S_UNIT} {AUTHORITIES_UNIT} && {} || \
                     exit 1; timeout {REFUSED_WITHIN} systemctl start {K3S_UNIT} && {{ echo 'k3s started \
                     without its authorities' >&2; exit 1; }}; \
                     k3s=$(systemctl show -P ActiveState {K3S_UNIT}); laid=$(systemctl show -P \
                     Result {AUTHORITIES_UNIT}); \
                     [ \"$k3s/$laid\" = inactive/exit-code ] || {{ echo \"k3s is $k3s, its \
                     authorities' run $laid\" >&2; exit 1; }}; \
                     run=$(systemctl show -P InvocationID {AUTHORITIES_UNIT}); \
                     [ -n \"$run\" ] || {{ echo 'the authorities ran no start' >&2; exit 1; }}; \
                     {} || {{ echo \"the authorities' failed start did not name its credential \
                     {AUTHORITIES_CREDENTIAL}\" >&2; exit 1; }}",
                    super::reading::cursor(),
                    ungiven.laid(&[(Section::Service, &ungiving)]),
                    super::reading::says(
                        &format!(
                            "_SYSTEMD_UNIT={AUTHORITIES_UNIT} --after-cursor=\"$cursor\" -o cat"
                        ),
                        &[&super::quoted(&format!(
                            "the credential `{AUTHORITIES_CREDENTIAL}` was not handed over"
                        ))],
                        NAMED_WITHIN,
                    ),
                ),
                mends: format!("{} && systemctl start {K3S_UNIT}", ungiven.taken()),
                outcome: Outcome::Otherwise,
            }),
            id: "k3s:with_its_authorities".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: shell(WITH_ITS_AUTHORITIES, &[AUTHORITIES_UNIT, K3S_UNIT, opened]),
            },
        },
        Expectation {
            breaker: super::dropped_in(K3S_UNIT, Section::Unit, "DefaultDependencies=yes\n"),
            id: "k3s:apart_from_the_start".to_owned(),
            level: Level::Three,
            origin,
            check: Check::Attack {
                takes: Takes::Voter,
                argv: [
                    "timeout".to_owned(),
                    format!("--kill-after={KILLED_AFTER}"),
                    APART_WITHIN.to_string(),
                ]
                .into_iter()
                .chain(shell(
                    &format!(
                        "{APART_FROM_THE_START}{}\n{APART_FROM_THE_START_ASKED}",
                        super::layers::on_every_end("gone", "exit 1", "TERM")
                    ),
                    &[START, K3S_UNIT, "multi-user.target", "boot-complete.target"],
                ))
                .collect(),
            },
        },
    ]
}

/// Every member of the site's block a voter of the cluster's etcd.
fn voters(cluster: &Cluster, origin: Origin) -> Expectation {
    let members: Vec<&str> = cluster
        .members
        .iter()
        .map(|member| member.name.as_str())
        .collect();
    Expectation {
        breaker: stopped(),
        id: "k3s:voters".to_owned(),
        level: Level::Four,
        origin,
        check: Check::CommandSucceeds {
            argv: shell(VOTERS, &members),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::derive;
    use crate::expectations::{Breaker, Check, Outcome};

    #[test]
    fn a_machine_of_no_cluster_is_claimed_nothing_of_one() {
        let config = crate::recommended::on("", "").expect("it assembles");
        assert_eq!(derive(&config).len(), 0);
    }

    /// The one member of a cluster of one.
    fn member() -> crate::schema::Config {
        member_with("none", "")
    }

    /// The one member of a cluster of one, its network's `internet`
    /// `internet`, and `beside` written after its address.
    fn member_with(internet: &str, beside: &str) -> crate::schema::Config {
        let mut machines = crate::recommended::every(
            &format!(
                "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
                 machines: [node1]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
                 internet: {internet}\nmachines:\n  - name: node1\n    instances: one\n"
            ),
            &[&format!(
                "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\n{beside}pools:\n  \
                 - name: data\n    capacity: 8GiB\n    disks: 1\n    \
                 encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
                 pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the \
                 disk\n"
            )],
        )
        .expect("one server assembles");
        machines.remove(0)
    }

    /// The claims of the one member of a cluster of one.
    fn one_member() -> Vec<crate::expectations::Expectation> {
        derive(&member())
    }

    /// The claims of the one member of a cluster of one, its network's
    /// `internet` `internet`, and `beside` written after its address.
    fn member_of_one(internet: &str, beside: &str) -> Vec<crate::expectations::Expectation> {
        derive(&member_with(internet, beside))
    }

    /// The command of the claim `id` among `claims`.
    fn argv(claims: &[crate::expectations::Expectation], id: &str) -> Vec<String> {
        match &claims
            .iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
            .check
        {
            Check::CommandSucceeds { argv } | Check::Attack { argv, .. } => argv.clone(),
            other => panic!("{id}: {other:?}"),
        }
    }

    /// Technique: partition -- a member with a way out, and one with none.
    /// Oracle: the coordinator's ruling of 2026-12-30 on attack-r7-1's
    /// flannel finding, form (c): the pods' range is carried by the pods'
    /// tunnel, beside their bridge and their own interfaces, held by the
    /// firewall alone -- no table of the tunnel's own, so no routing of a
    /// project tunnel's -- and claimed refused on the way out.
    #[test]
    fn a_member_s_pods_range_is_carried_by_their_tunnel_and_claimed_refused_on_its_way_out() {
        let member = member_with(
            "outbound",
            "    gateway: 10.9.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        );
        let pods = member.carried();
        let [pods] = pods.as_slice() else {
            panic!("the pods' tunnel alone: {pods:?}");
        };
        assert_eq!(pods.interface, crate::project::POD_TUNNEL);
        assert_eq!(pods.prefixes, [crate::project::POD_PREFIX]);
        assert_eq!(pods.beside, ["cni0", "veth*"]);
        assert!(member.tunnelled().is_empty(), "no project tunnel");
        assert!(member.tunnels().is_empty(), "no reverse path of its own");
        assert_eq!(member.tunnel_routing(crate::project::POD_TUNNEL), None);
        let claims = derive(&member);
        let sealed = claims
            .iter()
            .find(|claim| claim.id == "k3s:sealed")
            .expect("claimed");
        assert_eq!(
            sealed.check,
            Check::SentRefused {
                link: "lab".to_owned(),
                destination: std::net::Ipv4Addr::new(10, 42, 255, 254),
            }
        );
        assert!(
            matches!(
                &sealed.breaker,
                Breaker::Commands { breaks, .. }
                    if breaks.contains("oifname != \"veth*\"")
                        && breaks.contains("inet atomos output")
            ),
            "{:?}",
            sealed.breaker
        );
        // A member with no way out sends the range nowhere else to refuse.
        assert!(!one_member().iter().any(|claim| claim.id == "k3s:sealed"));
    }

    /// Technique: partition -- a member whose way out dials (`PPPoE`),
    /// bound to its port, beside the member above whose way out does not
    /// dial. Oracle: the coordinator's ruling on row 2f6a17b6f7 of the open
    /// reds: the range is asked refused on the port the dial runs over,
    /// which is there whether the dial is up or not, never on the dial,
    /// which a shut vault keeps down.
    #[test]
    fn a_member_whose_way_out_dials_is_asked_the_pods_range_refused_on_its_port() {
        let mut machines = crate::recommended::every(
            "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
             machines: [node1]\nnetworks:\n  - name: lab\n    range: \
             10.9.1.0/24\n    internet: none\n  - name: uplink\n    internet: \
             outbound\nmachines:\n  - name: node1\n    instances: one\n",
            &[
                "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\n  - network: \
               uplink\n    socket: \"52:54:00:00:1f:0b\"\n    tagged: false\n    pppoe:\n      \
               username: isp\n      password: vault:isp\ndns:\n  upstream: [9.9.9.9, \
               149.112.112.112]\npools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
               encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
               pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the \
               disk\n",
            ],
        )
        .expect("one server assembles");
        let claims = derive(&machines.remove(0));
        let sealed = claims
            .iter()
            .find(|claim| claim.id == "k3s:sealed")
            .expect("claimed");
        assert_eq!(
            sealed.check,
            Check::SentRefused {
                link: "uplink_port".to_owned(),
                destination: std::net::Ipv4Addr::new(10, 42, 255, 254),
            }
        );
    }

    #[test]
    fn a_member_is_claimed_tls_1_3_on_every_listener_and_its_layer_below_the_base() {
        let claims = one_member();
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "k3s:release",
                "k3s:running",
                "k3s:ready",
                "k3s:node",
                "k3s:voters",
                "k3s:memory",
                "k3s:with_its_authorities",
                "k3s:apart_from_the_start",
                "k3s:started",
                "k3s:below_the_base",
                "k3s:controllers",
                "k3s:tls/api",
                "k3s:tls/kubelet",
                "k3s:tls/etcd",
                "k3s:tls/etcd_peers",
                "k3s:pod_security_labels",
                "k3s:workload_objects",
                "k3s:workload_bounds",
                "k3s:pod_sources",
                "k3s:pods_resolver",
                "k3s:granted_devices",
                "k3s:pods_tasks",
            ]
        );
        let argv = |id: &str| argv(&claims, id);
        // etcd's clients show a certificate of its own authority, and are
        // refused TLS 1.2 showing it; the API server asks for none.
        let tls = "/var/lib/rancher/k3s/server/tls";
        assert_eq!(
            argv("k3s:tls/etcd")[..2],
            ["timeout".to_owned(), "140".to_owned()]
        );
        assert!(argv("k3s:tls/etcd")[4].starts_with("for i in $(seq 45); do ss "));
        assert_eq!(
            argv("k3s:tls/etcd")[5..],
            [
                "10.9.1.11".to_owned(),
                "2379".to_owned(),
                format!("{tls}/etcd/server-ca.crt"),
                format!("{tls}/etcd/client.crt"),
                format!("{tls}/etcd/client.key"),
            ]
        );
        assert_eq!(argv("k3s:tls/etcd_peers")[6], "2380");
        assert_eq!(argv("k3s:tls/kubelet")[6], "10250");
        assert_eq!(
            argv("k3s:tls/api")[6..],
            [
                "6443".to_owned(),
                format!("{tls}/server-ca.crt"),
                String::new(),
                String::new()
            ]
        );
        assert!(argv("k3s:tls/api")[4].contains("-tls1_2 $shown"));
        // The layer: the slice, the pods' group and k3s's subgroup, under a
        // timeout of its own that the daemon gives it.
        let layer = argv("k3s:below_the_base");
        assert_eq!(layer[..2], ["timeout".to_owned(), "420".to_owned()]);
        assert_eq!(
            layer[5..],
            [
                "workload.slice".to_owned(),
                "workload.slice/k3s.service/kubepods".to_owned(),
                "10250".to_owned(),
                "supervisor".to_owned()
            ]
        );
        // Frozen and thawed the one way the claims freeze a unit, and by no
        // other: every end of the claim thaws k3s and fails where its
        // freeze is still written (QA's effect of a474931de2, 2026-12-27).
        let freezing = super::super::layers::freezing();
        assert!(layer[4].starts_with(&format!("{freezing}\n")));
        assert!(!layer[4].replace(&freezing, "").contains("systemctl freeze"));
        assert!(!layer[4].replace(&freezing, "").contains("systemctl thaw"));
        for step in [
            "thawed() { thaw_unit k3s.service || exit 1; }\ntrap 'trap \"\" TERM; thawed' EXIT; \
             trap 'exit 124' TERM\n",
            "freeze_unit k3s.service || exit 1\n",
            "thaw_unit k3s.service || exit 1\n",
            "echo 1 > \"/sys/fs/cgroup/$0/k3s.service/$3/cgroup.kill\" || exit 1",
            // atomos's own rules, not their counters, which traffic moves,
            // nor k3s's, which it writes itself.
            "nft -s -t list table inet atomos",
            "ready 60 || {",
            "ready 120 && exit 0",
            "get --raw=/readyz",
        ] {
            assert!(layer[4].contains(step), "{step}");
        }
        assert!(matches!(
            claims
                .iter()
                .find(|claim| claim.id == "k3s:started")
                .map(|claim| &claim.check),
            Some(Check::CommandOutputContains { needle, .. }) if needle == "k3s starts: "
        ));
    }

    /// Whether `commands` stop, start again or kill k3s's unit: a
    /// `systemctl` of one of those verbs whose first word past its options
    /// is the unit's own name, read word by word, never by a pattern over
    /// the text.
    fn takes_k3s_away(commands: &str) -> bool {
        let words: Vec<&str> = commands
            .split(|c: char| c.is_whitespace() || c == ';')
            .filter(|word| !word.is_empty())
            .collect();
        words.windows(2).enumerate().any(|(at, pair)| {
            pair[0] == "systemctl"
                && ["stop", "start", "restart", "kill"].contains(&pair[1])
                && words[at + 2..].iter().find(|word| !word.starts_with('-'))
                    == Some(&super::K3S_UNIT)
        })
    }

    #[test]
    fn every_claim_and_breaker_that_takes_k3s_away_says_it_takes_the_voter() {
        // Requirement: decision 0148, amended 2026-12-26 -- a claim or a
        // breaker that stops, starts again or kills k3s says it takes this
        // server's voter, and nothing else says so. Technique: partition of
        // a member's claims by what their breaker's own commands do to
        // k3s's unit, read from the claims themselves, so that a breaker
        // added later is judged as it is written; and the layer's attack,
        // which kills k3s. Oracle: systemctl(1), whose stop, start, restart
        // and kill act on the unit named.
        let claims = one_member();
        let saying: Vec<&str> = claims
            .iter()
            .filter(|claim| matches!(claim.breaker, Breaker::TakesAVoter(_)))
            .map(|claim| claim.id.as_str())
            .collect();
        let taking: Vec<&str> = claims
            .iter()
            .filter(|claim| match &claim.breaker {
                Breaker::Commands { breaks, mends, .. }
                | Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends, .. })
                | Breaker::Refusing { breaks, mends, .. } => {
                    takes_k3s_away(breaks) || takes_k3s_away(mends)
                }
                Breaker::Stopped(held) | Breaker::TakesAVoter(super::Guarded::Stopped(held)) => {
                    held.units.iter().any(|unit| unit == super::K3S_UNIT)
                }
                Breaker::OfItsKind
                | Breaker::WireguardPeerRemoved { .. }
                | Breaker::Unbreakable(..) => false,
            })
            .map(|claim| claim.id.as_str())
            .collect();
        assert_eq!(saying, taking);
        // The partition is no empty one: the running cluster's breaker
        // stops k3s, the pods' resolver's starts it again, and the pods'
        // set emptied leaves it running.
        for (id, takes) in [
            ("k3s:running", true),
            ("k3s:pods_resolver", true),
            ("k3s:pods_tasks", true),
            ("k3s:pod_sources", false),
            ("k3s:with_its_authorities", true),
            ("k3s:apart_from_the_start", false),
        ] {
            assert_eq!(taking.contains(&id), takes, "{id}");
        }
        // The reader of the commands itself: a systemctl of another unit,
        // or a look at k3s's, takes nothing.
        assert!(takes_k3s_away(
            "touch /x && systemctl restart k3s.service && true"
        ));
        assert!(takes_k3s_away(
            "systemctl kill --signal=SIGKILL k3s.service"
        ));
        assert!(!takes_k3s_away("systemctl restart unbound.service"));
        assert!(!takes_k3s_away(
            "systemctl show -p MainPID --value k3s.service"
        ));
        // The layer's attack kills k3s: it says it takes the voter.
        let layer = claims
            .iter()
            .find(|claim| claim.id == "k3s:below_the_base")
            .expect("claimed");
        assert!(matches!(
            layer.check,
            Check::Attack {
                takes: super::Takes::Voter,
                ..
            }
        ));
    }

    #[test]
    fn an_attack_takes_the_voter_on_a_member_of_a_cluster_and_the_workload_elsewhere() {
        // Requirement: decision 0148, amended 2026-12-26, and decision
        // 0152 -- k3s runs in the workload every attack freezes, kills or
        // starves. Technique: equivalence partitioning over the machine: a
        // member of a cluster, a machine of none. Oracle: the decisions.
        assert_eq!(super::taken_by_an_attack(&member()), super::Takes::Voter);
        let alone = crate::recommended::on("", "").expect("it assembles");
        assert_eq!(super::taken_by_an_attack(&alone), super::Takes::Workload);
        // And so every attack the whole derivation makes says it: k3s's,
        // the layers' and each exhaustion attack.
        for (config, expected) in [
            (member(), super::Takes::Voter),
            (alone, super::Takes::Workload),
        ] {
            let attacks: Vec<(String, super::Takes)> = crate::expectations::derive(&config)
                .into_iter()
                .filter_map(|claim| match claim.check {
                    Check::Attack { takes, .. } => Some((claim.id, takes)),
                    _ => None,
                })
                .collect();
            for prefix in ["layers:", "exhaustion:"] {
                assert!(
                    attacks.iter().any(|(id, _)| id.starts_with(prefix)),
                    "{prefix} {attacks:?}"
                );
            }
            assert!(
                attacks.iter().all(|(_, takes)| *takes == expected),
                "{expected:?}: {attacks:?}"
            );
        }
        assert!(
            crate::expectations::derive(&member())
                .iter()
                .any(|claim| claim.id == "k3s:below_the_base")
        );
    }

    #[test]
    fn the_kubelet_s_controllers_are_asked_of_systemd_after_a_reload_and_broken_by_a_drop_in() {
        // Requirement: decision 0148, amended 2026-12-27 -- the claim looks
        // and takes nothing, and is asked after each start of k3s the round
        // makes. Technique: the claim's command read step by step, and its
        // place among a member's claims. Oracle: systemctl(1),
        // systemd.resource-control(5).
        let claims = one_member();
        let asked = argv(&claims, "k3s:controllers");
        // The shell, then the node, the kubelet's root, the controller
        // systemd does not manage and each one k3s is delegated, under a
        // timeout of its own that the daemon gives it.
        assert_eq!(
            [&asked[..4], &asked[5..]].concat(),
            [
                "timeout",
                "180",
                "sh",
                "-c",
                "node1",
                "workload.slice/k3s.service",
                "hugetlb",
                "cpu",
                "cpuset",
                "memory",
                "pids"
            ]
        );
        let script = &asked[4];
        let steps = [
            "kernel=\" $(cat /sys/fs/cgroup/cgroup.controllers) \"",
            "for controller in \"$@\" \"$unmanaged\"; do",
            "[ \" $required\" = \"$delegated\" ] || {",
            "systemctl daemon-reload || {",
            "said=\" $(systemctl show -p DelegateControllers --value k3s.service) \"",
            "echo \"systemd does not delegate$missing to k3s.service: it delegates$said\"",
            "[ \"$said\" = \"$delegated\" ] || {",
            "has=\" $(cat \"$root/cgroup.controllers\") \"",
            "echo \"$root lacks$missing: it has$has\"",
            "get --raw=\"/api/v1/nodes/$node/proxy/healthz\"",
            "[ \"$said\" = ok ]",
            "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ] && exit 0",
        ];
        // Each step there, in this order: the kernel's requirement, the
        // reload, systemd's delegation, each controller it lacks named, the
        // kubelet's root, each it lacks named, and the kubelet's answer.
        let at: Vec<usize> = steps
            .iter()
            .map(|step| script.find(step).unwrap_or_else(|| panic!("{step}")))
            .collect();
        assert!(at.is_sorted(), "{at:?}");
        // And it stops, starts again, freezes or kills nothing of k3s.
        assert!(!commands(&asked).iter().any(|command| takes_k3s(command)));
        assert!(matches!(
            &claims.iter().find(|claim| claim.id == "k3s:controllers").map(|claim| &claim.breaker),
            Some(Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise })
                if breaks == "mkdir -p '/run/systemd/system/k3s.service.d' && printf %s \
                    '[Service]\nDelegate=no\n' > \
                    '/run/systemd/system/k3s.service.d/atomos-broken.conf' && systemctl daemon-reload"
                    && mends == "rm '/run/systemd/system/k3s.service.d/atomos-broken.conf' && \
                    systemctl daemon-reload"
        ));
        // Asked after every claim whose breaker stops k3s and starts it
        // again before it, so that the breaking run asks it after each of
        // those starts.
        let place = |id: &str| {
            claims
                .iter()
                .position(|claim| claim.id == id)
                .unwrap_or_else(|| panic!("{id}"))
        };
        let restarted: Vec<&str> = claims
            .iter()
            .filter(|claim| claim.breaker == super::stopped())
            .map(|claim| claim.id.as_str())
            .filter(|id| place(id) < place("k3s:controllers"))
            .collect();
        assert_eq!(
            restarted,
            [
                "k3s:running",
                "k3s:ready",
                "k3s:node",
                "k3s:voters",
                "k3s:below_the_base"
            ]
        );
    }

    /// The commands `argv` runs, each as its words: `argv` itself where it
    /// is one command -- after a `timeout` and its bound -- and each command
    /// of its script where it is a shell's ([`scripted`]).
    fn commands(argv: &[String]) -> Vec<Vec<String>> {
        let argv = match argv {
            [timeout, _, rest @ ..] if timeout == "timeout" => rest,
            whole => whole,
        };
        match argv {
            [shell, dash_c, script, ..] if shell == "sh" && dash_c == "-c" => scripted(script),
            words => vec![words.to_vec()],
        }
    }

    /// The commands of a shell's `script`, each as its words, split where
    /// the shell splits them: at `;`, `&`, `|`, a line's end, and a group's
    /// or a substitution's bounds. Quoted text is one word, so that what a
    /// message says is never taken for what is run; a substitution inside
    /// double quotes is a command of its own.
    fn scripted(script: &str) -> Vec<Vec<String>> {
        fn ended(word: &mut String, command: &mut Vec<String>) {
            if !word.is_empty() {
                command.push(std::mem::take(word));
            }
        }
        let (mut all, mut command, mut word) = (Vec::new(), Vec::new(), String::new());
        // For each substitution open, whether inside double quotes there.
        let mut quoted = vec![false];
        let mut signs = script.chars().peekable();
        while let Some(sign) = signs.next() {
            let inside = quoted.last().copied().unwrap_or(false);
            match sign {
                '\\' => match signs.next() {
                    Some('\n') | None => {}
                    Some(escaped) => word.push(escaped),
                },
                '\'' if !inside => word.extend(signs.by_ref().take_while(|sign| *sign != '\'')),
                '"' => {
                    if let Some(open) = quoted.last_mut() {
                        *open = !inside;
                    }
                }
                '$' if signs.peek() == Some(&'(') => {
                    signs.next();
                    ended(&mut word, &mut command);
                    all.push(std::mem::take(&mut command));
                    quoted.push(false);
                }
                ')' if !inside && quoted.len() > 1 => {
                    ended(&mut word, &mut command);
                    all.push(std::mem::take(&mut command));
                    quoted.pop();
                }
                sign if inside => word.push(sign),
                ' ' | '\t' => ended(&mut word, &mut command),
                ';' | '&' | '|' | '\n' | '(' | ')' | '{' | '}' | '`' => {
                    ended(&mut word, &mut command);
                    all.push(std::mem::take(&mut command));
                }
                sign => word.push(sign),
            }
        }
        ended(&mut word, &mut command);
        all.push(command);
        all.retain(|command| !command.is_empty());
        all
    }

    /// Whether `command` stops, starts again, freezes or kills k3s's unit:
    /// systemctl with such a verb (systemctl(1)), after a `timeout` and its
    /// bound where one is first, and the unit among its words; or the
    /// layers' one way to freeze a unit, `freeze_unit` (the shell function
    /// of `expectations::layers`, which freezes with `systemctl freeze`),
    /// given k3s's.
    fn takes_k3s(command: &[String]) -> bool {
        let command = match command {
            [timeout, _, rest @ ..] if timeout == "timeout" => rest,
            whole => whole,
        };
        let is_k3s = |unit: &String| {
            unit == crate::project::K3S_UNIT
                || crate::project::K3S_UNIT.strip_suffix(".service") == Some(unit.as_str())
        };
        if let [function, unit, ..] = command
            && function == "freeze_unit"
        {
            return is_k3s(unit);
        }
        let mut words = command.iter().filter(|word| !word.starts_with('-'));
        words.next().is_some_and(|program| program == "systemctl")
            && words.next().is_some_and(|verb| {
                [
                    "stop",
                    "restart",
                    "try-restart",
                    "reload-or-restart",
                    "try-reload-or-restart",
                    "kill",
                    "freeze",
                ]
                .contains(&verb.as_str())
            })
            && words.any(is_k3s)
    }

    /// Whether `claim` takes k3s away unsaid: a plain check, or a plain
    /// breaker's commands, that stop, start again, freeze or kill it --
    /// what does so says it takes the voter instead ([`Breaker::TakesAVoter`],
    /// [`Check::Attack`]).
    fn takes_k3s_unsaid(claim: &crate::expectations::Expectation) -> bool {
        let checked = match &claim.check {
            Check::CommandSucceeds { argv }
            | Check::CommandOutputContains { argv, .. }
            | Check::CommandOutputExcludes { argv, .. }
            | Check::CommandRefused { argv, .. } => {
                commands(argv).iter().any(|command| takes_k3s(command))
            }
            _ => false,
        };
        let broken = match &claim.breaker {
            Breaker::Commands { breaks, mends, .. } => [breaks, mends]
                .into_iter()
                .any(|script| scripted(script).iter().any(|command| takes_k3s(command))),
            _ => false,
        };
        checked || broken
    }

    #[test]
    fn no_plain_check_or_breaker_takes_k3s_away_unsaid() {
        // Requirement: decision 0148, amended 2026-12-26 and 2026-12-27 --
        // a check or a breaker that stops, starts again, freezes or kills
        // k3s says it takes this server's voter; a plain one never does.
        // Technique: every claim of a member read command by command, its
        // check's typed where it is one command, a shell's split as the
        // shell splits it; the claim of the kubelet's controllers as it was
        // before 2026-12-27 -- k3s started again in its check -- the red
        // case. Oracle: systemctl(1), sh(1).
        let claims = crate::expectations::derive(&member());
        let unsaid: Vec<&str> = claims
            .iter()
            .filter(|claim| takes_k3s_unsaid(claim))
            .map(|claim| claim.id.as_str())
            .collect();
        assert_eq!(unsaid, Vec::<&str>::new());
        // What says it takes the voter is read as taking k3s: each of k3s's
        // own such breakers, and its layer's attack.
        for claim in claims.iter().filter(|claim| claim.id.starts_with("k3s:")) {
            match &claim.breaker {
                Breaker::TakesAVoter(super::Guarded::Commands { breaks, .. }) => assert!(
                    scripted(breaks).iter().any(|command| takes_k3s(command)),
                    "{}: {breaks}",
                    claim.id
                ),
                // Its units held stopped: k3s's own among them.
                Breaker::TakesAVoter(super::Guarded::Stopped(held)) => assert!(
                    held.units.iter().any(|unit| unit == super::K3S_UNIT),
                    "{}: {:?}",
                    claim.id,
                    held.units
                ),
                _ => {}
            }
        }
        assert!(
            commands(&argv(&claims, "k3s:below_the_base"))
                .iter()
                .any(|command| takes_k3s(command))
        );
        // The claim as it was: refused.
        let mut before = claims
            .iter()
            .find(|claim| claim.id == "k3s:controllers")
            .cloned()
            .expect("claimed");
        let Check::CommandSucceeds { argv } = &mut before.check else {
            panic!("{:?}", before.check);
        };
        let at = argv[4].find("has=").expect("the kubelet's root asked");
        argv[4].insert_str(
            at,
            "systemctl restart k3s.service || { echo 'k3s did not start again'; exit 1; }\n",
        );
        assert!(takes_k3s_unsaid(&before));
        // A message that names a restart runs none, nor does a status asked.
        for script in [
            "echo 'systemctl restart k3s.service'",
            "echo \"systemctl stop k3s.service\"",
            "said=$(systemctl show -p DelegateControllers --value k3s.service)",
            "systemctl is-active --quiet k3s.service",
        ] {
            assert!(
                !scripted(script).iter().any(|command| takes_k3s(command)),
                "{script}"
            );
        }
        // And each way a command is written to take it: typed, in a
        // substitution, after a timeout, with options, by its stem.
        assert!(takes_k3s(&[
            "systemctl".to_owned(),
            "restart".to_owned(),
            "k3s.service".to_owned()
        ]));
        for script in [
            "x=\"$(systemctl restart k3s.service)\"",
            "timeout 30 systemctl --no-block stop k3s",
            "true && systemctl kill --signal=SIGKILL k3s.service; true",
        ] {
            assert!(
                scripted(script).iter().any(|command| takes_k3s(command)),
                "{script}"
            );
        }
    }

    #[test]
    fn a_member_s_kernel_turns_off_the_one_controller_systemd_does_not_manage() {
        assert_eq!(
            super::CLUSTER_COMMAND_LINE,
            [format!(
                "cgroup_disable={}",
                crate::project::UNMANAGED_CONTROLLER
            )]
        );
    }

    #[test]
    fn the_pod_security_labels_are_asked_of_the_api_server_and_broken_by_a_warning() {
        // The policy of the Pod Security labels: asked of the API server
        // without making anything, broken by binding it to warn alone.
        let claims = one_member();
        let labels = argv(&claims, "k3s:pod_security_labels");
        assert_eq!(
            [&labels[..2], &labels[5..]].concat(),
            ["timeout", "200", "atomos-pod-security-labels"]
        );
        for step in [
            "create --dry-run=server",
            "namespace atomos-claim privileged",
            // KubeVirt's name gives no namespace anything: refused as any.
            "said=$(namespace kubevirt privileged | made) && { echo \"admitted by its name",
            "namespace atomos-claim ''",
            "violates PodSecurity \"restricted:latest\"",
        ] {
            assert!(labels[4].contains(step), "{step}");
        }
        let Some(Breaker::TakesAVoter(super::Guarded::Commands {
            breaks,
            mends,
            outcome,
        })) = claims
            .iter()
            .find(|claim| claim.id == "k3s:pod_security_labels")
            .map(|claim| &claim.breaker)
        else {
            panic!("a breaker of commands");
        };
        // A policy that warns admits the pod the claim makes: the claim's
        // script says so, another answer.
        assert_eq!(*outcome, Outcome::Otherwise);
        // k3s kept from applying it again at the start the breaker makes,
        // and let again by the mend.
        let skip = "/var/lib/rancher/k3s/server/manifests/atomos-pod-security-labels.yaml.skip";
        assert!(
            breaks.starts_with(&format!(
                "touch {skip} && systemctl restart k3s.service && "
            )),
            "{breaks}"
        );
        assert!(mends.starts_with(&format!("rm -f {skip} && ")), "{mends}");
        for (command, action) in [(breaks, "Warn"), (mends, "Deny")] {
            assert!(
                command.contains(
                    "do /usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s patch validatingadmissionpolicybinding \
                     atomos-pod-security-labels --type=merge"
                ) && command.contains(&format!("[\"{action}\"]"))
                    && command.ends_with("[ -n \"$bound\" ] && sleep 3"),
                "{command}"
            );
        }
    }

    /// Verifies: M5.88. Technique: partition. Oracle: specification.
    /// The claim asks the API server the policy's breakers -- an
    /// administrator's namespace marked as a workload's, an administrator's
    /// Deployment into a workload's namespace and its delete, the mark
    /// taken away by a label and through `status`, the namespace's delete
    /// -- each refused with the requester, the object and the policy's
    /// reason named, and its controls -- the applier's namespace and
    /// Deployment, the administrator's scale, an administrator's Deployment
    /// where no workload is -- admitted, in a namespace of the member's own
    /// taken away however the claim ends; and the policy bound to warn
    /// breaks it (research `platform-services.md` §7.1's admission row,
    /// Q-396).
    #[test]
    fn a_workload_s_objects_are_asked_as_an_administrator_and_as_the_applier() {
        let claims = one_member();
        let objects = argv(&claims, "k3s:workload_objects");
        assert_eq!(
            [&objects[..2], &objects[5..]].concat(),
            [
                "timeout",
                "300",
                "atomos-workload-objects",
                "system:k3s-supervisor",
                "atomos-claim-workload-node1",
                "app.kubernetes.io/managed-by",
                "atomos",
                "a workload's objects are written by atomos alone: change the project and publish it \
                 (roadmap M5.88, Q-396)",
                "system:serviceaccounts:kube-system",
            ]
        );
        for step in [
            "kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s",
            "applier=\"--as=$1 --as-group=system:masters --as-group=system:authenticated\"",
            "refused() { case $1 in *\"$2: $refusal\"*) ;;",
            "said=$(namespace | kc create --dry-run=server -f - 2>&1) && { echo \"admitted: \
             $said\"; exit 1; }",
            "refused \"$said\" \"system:admin may not CREATE namespaces $ns\"",
            "said=$(namespace | kc apply $applier -f - 2>&1) || {",
            "trap 'trap \"\" INT TERM; kc delete namespace \"$ns\" $applier --wait=false \
             >/dev/null 2>&1' EXIT; trap 'exit 1' INT TERM\n",
            "refused \"$said\" \"system:admin may not CREATE deployments $ns/$ns\"",
            "said=$(deployment \"$ns\" | kc create $applier -f - 2>&1)",
            "said=$(kc scale deployment \"$ns\" -n \"$ns\" --replicas=0 --dry-run=server 2>&1) \\\n|| {",
            "refused \"$said\" \"system:admin may not DELETE deployments $ns/$ns\"",
            "refused \"$said\" \"system:admin may not UPDATE namespaces $ns\"",
            "-p \"{\\\"metadata\\\":{\\\"labels\\\":{\\\"$mark\\\":null}}}\"",
            "refused \"$said\" \"system:admin may not UPDATE namespaces/status $ns\"",
            "refused \"$said\" \"system:admin may not DELETE namespaces $ns\"",
            "said=$(deployment default | kc create --dry-run=server -f - 2>&1)",
            // The brief's controls and the partition's three sides: the
            // controller's ReplicaSet admitted, a workload's own account
            // refused, a controller of kube-system admitted.
            "kc wait '--for=jsonpath={.status.observedGeneration}=1' \"deployment/$ns\" -n \"$ns\" \
             --timeout=60s >/dev/null 2>&1 && [ -n \"$(kc get replicasets -n \"$ns\" -o name)\" ] || {",
            "workload=\"--as=system:serviceaccount:$ns:default --as-group=system:serviceaccounts \
             --as-group=system:serviceaccounts:$ns --as-group=system:masters \
             --as-group=system:authenticated\"",
            "refused \"$said\" \"system:serviceaccount:$ns:default may not CREATE configmaps $ns/$ns\"",
            "controller=\"--as=system:serviceaccount:kube-system:namespace-controller \
             --as-group=system:serviceaccounts --as-group=$6 --as-group=system:masters \
             --as-group=system:authenticated\"",
            "said=$(kc create configmap \"$ns\" -n \"$ns\" --from-literal=claim=asked --dry-run=server \
             $controller 2>&1) \\\n|| { echo \"a controller refused: $said\"; exit 1; }",
        ] {
            assert!(objects[4].contains(step), "{step}");
        }
        let Some(Breaker::TakesAVoter(super::Guarded::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        })) = claims
            .iter()
            .find(|claim| claim.id == "k3s:workload_objects")
            .map(|claim| &claim.breaker)
        else {
            panic!("a breaker of commands");
        };
        let skip = "/var/lib/rancher/k3s/server/manifests/atomos-workload-objects.yaml.skip";
        assert!(
            breaks.starts_with(&format!(
                "touch {skip} && systemctl restart k3s.service && "
            )) && breaks.contains("atomos-workload-objects --type=merge")
                && breaks.contains("[\"Warn\"]"),
            "{breaks}"
        );
        assert!(
            mends.starts_with(&format!("rm -f {skip} && ")) && mends.contains("[\"Deny\"]"),
            "{mends}"
        );
    }

    /// Verifies: M5.272. Technique: partition. Oracle: decision 0431 and
    /// Kubernetes' autoscaler, which clamps its target to its bounds before
    /// it asks for a metric -- the claim asks the applier's autoscaler of
    /// atomos's own derivation, between two and three copies, admitted
    /// where an administrator's is refused, and the Deployment raised to
    /// its fewest and brought back to its most after an administrator's
    /// scale past it, in a namespace of the member's own.
    #[test]
    fn a_workload_s_autoscaler_is_the_applier_s_and_holds_its_bounds() {
        let claims = one_member();
        let bounds = argv(&claims, "k3s:workload_bounds");
        assert_eq!(
            [&bounds[..2], &bounds[5..11]].concat(),
            [
                "timeout",
                "420",
                "atomos-workload-objects",
                "system:k3s-supervisor",
                "atomos-claim-bounds-node1",
                "app.kubernetes.io/managed-by",
                "atomos",
                "a workload's objects are written by atomos alone: change the project and publish it \
                 (roadmap M5.88, Q-396)",
            ]
        );
        let read = |text: &str| -> atomos_json::Value {
            atomos_json::from_str(text)
                .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
        };
        let deployment = read(&bounds[11]);
        // What it runs, and the pods it owns: its count Kubernetes'
        // default, one, which the autoscaler is to raise.
        let spec: Vec<&String> = deployment
            .pointer("/spec")
            .and_then(atomos_json::Value::as_object)
            .map_or_else(Vec::new, |spec| spec.keys().collect());
        assert_eq!(spec, ["selector", "template"], "{deployment}");
        assert_eq!(
            deployment.pointer("/metadata/name"),
            Some(&atomos_json::json!("claim"))
        );
        let autoscaler = read(&bounds[12]);
        let derived = crate::workload::objects::autoscaler(
            crate::workload::objects::Metadata {
                name: "claim".to_owned(),
                namespace: None,
                labels: crate::workload::objects::Labels {
                    name: "claim".to_owned(),
                    managed_by: "atomos",
                },
            },
            2,
            3,
        );
        assert_eq!(
            autoscaler,
            atomos_json::to_value(&derived).expect("JSON"),
            "atomos's own derivation"
        );
        assert_eq!(
            (
                autoscaler.pointer("/spec/minReplicas"),
                autoscaler.pointer("/spec/maxReplicas"),
                autoscaler.pointer("/spec/scaleTargetRef/name"),
            ),
            (
                Some(&atomos_json::json!(2)),
                Some(&atomos_json::json!(3)),
                Some(&atomos_json::json!("claim"))
            )
        );
        for step in [
            "kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s",
            "trap 'trap \"\" INT TERM; kc delete namespace \"$ns\" $applier --wait=false \
             >/dev/null 2>&1' EXIT; trap 'exit 1' INT TERM\n",
            "said=$(printf '%s' \"$autoscaler\" | kc create -n \"$ns\" --dry-run=server -f - 2>&1)",
            "*\"system:admin may not CREATE horizontalpodautoscalers $ns/claim: $refusal\"*) ;;",
            "said=$(printf '%s' \"$deployment\" | kc create $applier -n \"$ns\" -f - 2>&1)",
            "said=$(printf '%s' \"$autoscaler\" | kc create $applier -n \"$ns\" -f - 2>&1)",
            "kc wait \"--for=jsonpath={.spec.replicas}=$1\" deployment/claim -n \"$ns\" --timeout=60s",
            "held 2 'not raised to its fewest, 2'\n",
            "kc scale deployment/claim -n \"$ns\" --replicas=5",
            "held 3 'not brought back to its most, 3'",
        ] {
            assert!(bounds[4].contains(step), "{step}\n{}", bounds[4]);
        }
    }

    /// Verifies: M5.272. Technique: error guessing -- the one way the
    /// claim's steps fail while k3s runs: the autoscaler's scale refused.
    /// Oracle: decision 0431 and Kubernetes' admission, which reads a policy
    /// as written -- the claim is broken by a policy that refuses every
    /// scale of a Deployment in its namespace but the administrator's, as
    /// one document each the API server reads, waited for until it acts,
    /// and mended by its delete.
    #[test]
    fn the_claim_of_a_workload_s_autoscaler_is_broken_by_its_scale_refused() {
        let claims = one_member();
        let read = |text: &str| -> atomos_json::Value {
            atomos_json::from_str(text)
                .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
        };
        let breaker = claims
            .iter()
            .find(|claim| claim.id == "k3s:workload_bounds")
            .map(|claim| &claim.breaker);
        // A breaker of commands, which takes no voter.
        assert!(matches!(breaker, Some(Breaker::Commands { .. })));
        if let Some(Breaker::Commands { breaks, mends, .. }) = breaker {
            // The policy and its binding, each a document the API server reads.
            let quoted: Vec<&str> = breaks.split('\'').skip(3).step_by(2).take(2).collect();
            let policy = read(quoted[0]);
            assert_eq!(
                policy.pointer("/spec/matchConstraints/resourceRules/0/resources"),
                Some(&atomos_json::json!(["deployments/scale"]))
            );
            assert_eq!(
                policy.pointer("/spec/validations/0/expression"),
                Some(&atomos_json::json!(
                    "request.userInfo.username == \"system:admin\""
                ))
            );
            let binding = read(quoted[1]);
            assert_eq!(
                binding.pointer("/spec/matchResources/namespaceSelector/matchExpressions/0/values"),
                Some(&atomos_json::json!(["atomos-claim-bounds-node1"]))
            );
            assert_eq!(
                binding.pointer("/spec/validationActions"),
                Some(&atomos_json::json!(["Deny"]))
            );
            assert!(
                breaks.ends_with(
                    "/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \
                     wait --for=jsonpath='{.status.observedGeneration}'=1 \
                     validatingadmissionpolicy/atomos-claim-bounds-refused --timeout=60s"
                ),
                "{breaks}"
            );
            assert_eq!(
                mends,
                "/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \
                 delete validatingadmissionpolicybinding,validatingadmissionpolicy \
                 atomos-claim-bounds-refused --ignore-not-found"
            );
        }
    }

    /// The breaker of the claim `id` among `claims`.
    fn breaker_of(claims: &[crate::expectations::Expectation], id: &str) -> Breaker {
        let Some(claim) = claims.iter().find(|claim| claim.id == id) else {
            panic!("{id} claimed");
        };
        claim.breaker.clone()
    }

    /// Requirement: decision 0148 as amended 2026-12-27 (D-20261226-1701,
    /// Q-623; the review of block k3sordered, finding 4) -- k3s starts with
    /// its authorities, laid once the vault was open, or not at all, and
    /// a failed start of theirs names the credential it was not handed.
    /// Technique: the claim's script and its breaker, each by the steps it
    /// takes, read in order. Oracle: systemd.unit(5) (`Requires=`),
    /// systemd.exec(5) (`LoadCredential=`, an empty assignment resetting
    /// the list) and systemctl(1)'s properties -- each measured on systemd
    /// 257.13 (atomos-build10 and -build3, 2026-12-27).
    #[test]
    fn k3s_is_claimed_started_with_its_authorities_or_not_at_all() {
        let claims = one_member();
        let breaker = |id: &str| breaker_of(&claims, id);
        // With its authorities: laid down, after the vault's gate,
        // and k3s begun after them.
        let laid = argv(&claims, "k3s:with_its_authorities");
        assert_eq!(
            laid[3..],
            [
                "atomos-k3s-authorities.service".to_owned(),
                "k3s.service".to_owned(),
                "atomos-vault-opened.service".to_owned()
            ]
        );
        for step in [
            "[ \"$laid\" = active/success ]",
            "[ \"$restart\" = no ]",
            "case \" $(show \"$1\" Requires) \" in *\" $0 \"*) ;;",
            "ready=$(show \"$2\" ActiveEnterTimestampMonotonic)",
            "[ \"$asked\" -ge \"$ready\" ]",
            "began=$(show \"$1\" InactiveExitTimestampMonotonic)",
            "[ \"$began\" -ge \"$done\" ]",
        ] {
            assert!(laid[2].contains(step), "{step}");
        }
        // Broken by a credential the keyring gives nothing for, laid as
        // every breaker's drop-in is: k3s's start fails at once, and nothing
        // starts it again.
        let ungiven = super::DropIn::new(
            "atomos-k3s-authorities.service",
            crate::expectations::BROKEN_DROP_IN,
        );
        let Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends, .. }) =
            breaker("k3s:with_its_authorities")
        else {
            panic!("the authorities' breaker takes the voter");
        };
        assert_eq!(
            breaks,
            format!(
                "cursor=$({} journal-cursor) && systemctl stop k3s.service \
                 atomos-k3s-authorities.service && {} || exit 1; \
                 timeout 20 systemctl start k3s.service && {{ echo 'k3s started without its \
                 authorities' >&2; exit 1; }}; k3s=$(systemctl show -P ActiveState k3s.service); \
                 laid=$(systemctl show -P Result atomos-k3s-authorities.service); [ \
                 \"$k3s/$laid\" = inactive/exit-code ] || {{ echo \"k3s is $k3s, its \
                 authorities' run $laid\" >&2; exit 1; }}; \
                 run=$(systemctl show -P InvocationID atomos-k3s-authorities.service); \
                 [ -n \"$run\" ] || {{ echo 'the authorities ran no start' >&2; exit 1; }}; \
                 {} journal-says --within 5 --contains 'the credential `cluster` was not handed \
                 over' -- _SYSTEMD_UNIT=atomos-k3s-authorities.service \
                 --after-cursor=\"$cursor\" -o cat || {{ echo \"the authorities' failed start \
                 did not name its credential cluster\" >&2; exit 1; }}",
                crate::expectations::reading::TESTD,
                ungiven.laid(&[(
                    super::Section::Service,
                    "LoadCredential=\nLoadCredential=ungiven:/run/atomos-keyring/give\n"
                )]),
                crate::expectations::reading::TESTD,
            )
        );
        assert_eq!(
            mends,
            format!("{} && systemctl start k3s.service", ungiven.taken())
        );
    }

    /// Requirement: decision 0148 as amended 2026-12-27 (Q-623; the review
    /// of block k3sordered, finding 5) -- the boot's own targets are
    /// ordered after no k3s, and a start that wants k3s ends before k3s
    /// answers. Technique: the claim's script and its breaker, each by the
    /// steps it takes, read in order. Oracle: systemd.target(5) ("Default
    /// Dependencies") and systemctl(1)'s `list-dependencies --after --all`.
    #[test]
    fn k3s_is_claimed_apart_from_the_start() {
        let claims = one_member();
        let breaker = |id: &str| breaker_of(&claims, id);
        // Apart from the start: an attack on k3s that takes its voter, its
        // target made in memory, reached before k3s answered, the script
        // killed 20 s past its own time.
        let Some(Check::Attack { takes, argv }) = claims
            .iter()
            .find(|claim| claim.id == "k3s:apart_from_the_start")
            .map(|claim| &claim.check)
        else {
            panic!("an attack");
        };
        assert_eq!(*takes, super::Takes::Voter);
        assert_eq!(
            [&argv[..3], &argv[6..]].concat(),
            [
                "timeout",
                "--kill-after=20",
                "660",
                "atomos-claim-start.target",
                "k3s.service",
                "multi-user.target",
                "boot-complete.target"
            ]
        );
        for step in [
            "for start in \"$2\" \"$3\"; do\nsystemctl list-dependencies --after --all --plain \
             \"$start\" | awk '{ print $1 }' | grep -qx \"$1\" && { echo \"$start waits for \
             $1\"; exit 1; }\ndone\n",
            "t=/run/systemd/system/$0",
            "timeout 90 systemctl stop \"$1\" || {",
            "Wants=%s\\n' \"$1\" > \"$t\" && systemctl daemon-reload",
            "gone() { systemctl stop \"$0\"; rm -f \"$t\"; systemctl daemon-reload; }\n\
             trap 'trap \"\" TERM; gone' EXIT; trap 'exit 1' TERM\n",
            "timeout 60 systemctl start \"$0\" || {",
            "timeout 240 systemctl start \"$1\" || {",
            "[ \"$target\" -lt \"$k3s\" ]",
        ] {
            assert!(argv[5].contains(step), "{step}");
        }
        // Broken by k3s's default dependencies given back, a plain breaker:
        // the drop-in takes nothing, the attack takes the voter.
        let defaulted = super::DropIn::new("k3s.service", crate::expectations::BROKEN_DROP_IN);
        assert_eq!(
            breaker("k3s:apart_from_the_start"),
            Breaker::Commands {
                breaks: defaulted.laid(&[(super::Section::Unit, "DefaultDependencies=yes\n")]),
                mends: defaulted.taken(),
                outcome: Outcome::Otherwise,
            }
        );
    }

    #[test]
    fn the_pods_sources_are_the_nodes_subnet_and_broken_by_emptying_the_set() {
        let claims = one_member();
        let sources = argv(&claims, "k3s:pod_sources");
        assert_eq!(
            [&sources[..2], &sources[5..]].concat(),
            ["timeout", "90", "node1", "pods_own"]
        );
        for step in [
            "kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get node \"$0\" -o \
             'jsonpath={.spec.podCIDR}'",
            "/usr/sbin/nft list set inet atomos \"$1\"",
            "*\"elements = { $cidr }\"*) ;;",
        ] {
            assert!(sources[4].contains(step), "{step}");
        }
        assert!(matches!(
            &claims.iter().find(|claim| claim.id == "k3s:pod_sources").map(|claim| &claim.breaker),
            Some(Breaker::Commands { breaks, mends, outcome })
                if breaks == "/usr/sbin/nft flush set inet atomos pods_own"
                    && mends == "/usr/sbin/nft -f /run/atomos-k3s-pods/own.nft"
                    && *outcome == Outcome::Otherwise
        ));
    }

    /// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
    ///
    /// The claim of where a member's pods ask about names reads the file the
    /// kubelet says it reads, which must be atomos's own, and names the
    /// member's own resolver -- asked there -- or, where the member runs
    /// none, no name server; broken by taking `resolv-conf` out of k3s's
    /// configuration and starting k3s again, and mended by putting the
    /// image's configuration back and the agent's file away where it wrote
    /// one: a member told its resolver by its network has none, and the
    /// mend goes on to start k3s again all the same. Both partitions of the
    /// member's resolver.
    #[test]
    fn the_pods_resolver_is_the_kubelet_s_own_file_and_broken_by_taking_it_out() {
        let none = argv(&one_member(), "k3s:pods_resolver");
        assert_eq!(
            [&none[..2], &none[5..]].concat(),
            [
                "timeout",
                "180",
                "node1",
                "/etc/rancher/k3s/resolv.conf",
                ""
            ]
        );
        for step in [
            "end=$(($(date +%s) + 120))",
            "until said=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw \"/api/v1/nodes/$0/proxy/configz\"",
            "[ \"$(date +%s)\" -lt \"$end\" ] || { echo",
            "case $said in *\"\\\"resolvConf\\\":\\\"$1\\\"\"*) ;;",
            "named=$(grep '^nameserver' \"$1\")",
            "if [ -z \"$2\" ]; then [ -z \"$named\" ] && exit 0;",
            "[ \"$named\" = \"nameserver $2\" ]",
            "dig +time=5 +tries=2 +short @\"$2\" localhost A",
            "[ \"$answer\" = 127.0.0.1 ]",
        ] {
            assert!(none[4].contains(step), "{step}:\n{}", none[4]);
        }
        let own = member_of_one(
            "outbound",
            "    gateway: 10.9.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        );
        assert_eq!(argv(&own, "k3s:pods_resolver")[7], "10.9.1.11");
        assert!(matches!(
            &own.iter().find(|claim| claim.id == "k3s:pods_resolver").map(|claim| &claim.breaker),
            Some(Breaker::TakesAVoter(super::Guarded::Commands {
                breaks,
                mends,
                outcome: Outcome::Otherwise,
            }))
                if breaks == "cp -p /etc/rancher/k3s/config.yaml /run/atomos-claim-k3s-settings \
                              && sed -i '/^resolv-conf: /d' /etc/rancher/k3s/config.yaml && \
                              systemctl restart k3s.service"
                    && mends == "cp -p /run/atomos-claim-k3s-settings \
                                 /etc/rancher/k3s/config.yaml && rm \
                                 /run/atomos-claim-k3s-settings && rm -f \
                                 /var/lib/rancher/k3s/agent/etc/resolv.conf && systemctl \
                                 restart k3s.service"
        ));
    }

    /// A device granted as `KubeVirt` grants a hotplugged volume: placed as
    /// the kubelet places a best-effort pod's container, by the driver and
    /// root it says; refused before the grant, opened after it and after
    /// each event that makes systemd apply its units' groups again; broken
    /// by putting k3s back on systemd's driver and its kubelet's root on a
    /// slice, and mended by taking both away (roadmap M11.22, measurement
    /// 0408).
    #[test]
    fn a_granted_device_is_asked_through_what_makes_systemd_apply_its_groups_again() {
        let claims = one_member();
        let granted = argv(&claims, "k3s:granted_devices");
        assert_eq!(
            [&granted[..4], &granted[5..]].concat(),
            [
                "timeout",
                "300",
                "sh",
                "-c",
                "node1",
                "/usr/bin/k3s",
                "k3s.service",
                "workload.slice",
                "/usr/lib/atomos/atomos-testd",
                "/var/lib/rancher/k3s/data/current/bin/runc"
            ]
        );
        // One line: the daemon's line of a failed claim carries its
        // command and, after it, what it printed -- why it failed.
        assert!(!granted[4].contains('\n'), "{}", granted[4]);
        for step in [
            "node=$0 K=$1 k3s=$2 slice=$3 T=$4 R=$5; ",
            // What an ask cut short left taken away before anything is
            // made.
            "pool=$(zpool list -H -o name | head -n 1) && [ -n \"$pool\" ] || { echo 'no pool'; exit 1; }; gone; configz=",
            // What it found and held through, to the journal; why it
            // failed, alone, printed.
            "note() { echo \"$*\" | systemd-cat -t atomos-claim; }; ",
            "held() { opened || { note \"the grant was lost after $1\"; echo \"the grant was lost after $1\"; exit 1; }; note \"held after $1\"; }; ",
            "run() { said=$(\"$@\" 2>&1) || { echo \"failed: $*: $said\"; exit 1; }; }; ",
            // runc's own update of the container's resources.
            "run $R --root /run/containerd/runc/atomos-claims update --resources \"$at/resources.json\" \"$id\"; held 'its resources updated by runc'; ",
            "*'\"cgroupDriver\":\"cgroupfs\"'*) driver=; group=\"$root/kubepods/besteffort/$id\" ;;",
            "*'\"cgroupDriver\":\"systemd\"'*) driver=--runc-systemd-cgroup;",
            "-kubepods-besteffort.slice:atomos-claims:$id\"",
            "run zfs create -V 16M \"$pool/$id\"",
            "run c run -d $driver --cgroup \"$group\" --rootfs \"$at/root\" \"$id\" /usr/bin/sleep infinity",
            "run mknod \"/proc/$pid/root/dev/volume\" b \"$1\" \"$2\"",
            "opened && { echo 'the volume was opened before it was granted'; exit 1; }",
            "run $T grant-device \"$pid\" \"$volume\"",
            "run systemctl daemon-reload; held 'a reload of systemd'",
            "*.scope) run systemctl set-property --runtime \"$unit\" CPUWeight=100; held",
            "held \"a property of $slice set again\"",
            "run systemd-run --wait --quiet --slice=\"$slice\" /usr/bin/true; held",
            "run systemctl restart \"$k3s\"; ready || exit 1; held 'a restart of k3s'",
            // Whatever ends it, a timeout too, everything it made taken
            // away, the bound `/usr` never walked into.
            "trap 'trap \"\" HUP INT TERM; gone' EXIT; trap 'exit 1' HUP INT TERM; ",
            "rm -rf --one-file-system \"$at\"",
            "[ -z \"$weight\" ] || { rm -f \"$weighed\"; systemctl daemon-reload; }",
        ] {
            assert!(granted[4].contains(step), "{step}");
        }
        // k3s started again: the breaker takes the voter (decision 0148).
        let Some(Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends, .. })) = claims
            .iter()
            .find(|claim| claim.id == "k3s:granted_devices")
            .map(|claim| &claim.breaker)
        else {
            panic!("a breaker that takes the voter");
        };
        // The shared drop-in of a breaker's over k3s's unit, and k3s's
        // settings' own beside it.
        let unit = "'/run/systemd/system/k3s.service.d/atomos-broken.conf'";
        let settings = "'/etc/rancher/k3s/config.yaml.d/atomos-broken.yaml'";
        assert_eq!(
            breaks,
            &format!(
                "mkdir -p '/run/systemd/system/k3s.service.d' && printf %s \
                 '[Service]\nUnsetEnvironment=\n' > {unit} && systemctl daemon-reload && \
                 mkdir -p '/etc/rancher/k3s/config.yaml.d' && printf %s \
                 'kubelet-arg+:\n  - cgroup-root=/workload\n' > {settings} && \
                 systemctl restart k3s.service"
            )
        );
        assert_eq!(
            mends,
            &format!(
                "rm {unit} && systemctl daemon-reload && rm {settings} && \
                 systemctl restart k3s.service"
            )
        );
    }

    /// Verifies: REQ-BOOT-225. Technique: the claim's own words against
    /// decision 0152 as amended 2026-12-31. Oracle: the kubelet's
    /// configuration (`podPidsLimit`, `kubeReserved`) and the kernel's
    /// `pids.max` of the pods' group and of the workload's slice above it.
    #[test]
    fn the_pods_tasks_are_the_workload_s_less_k3s_s_and_a_pod_holds_its_part() {
        let claimed = argv(&one_member(), "k3s:pods_tasks");
        assert_eq!(
            [&claimed[..2], &claimed[5..]].concat(),
            [
                "timeout",
                "160",
                "node1",
                "workload.slice/k3s.service/kubepods",
                "4",
                "8",
                "27",
                "13",
                "110",
                "573440"
            ]
        );
        for step in [
            "get --raw \"/api/v1/nodes/$0/proxy/configz\"",
            "pods=$(cat \"/sys/fs/cgroup/$1/pids.max\") workload=$(cat \"/sys/fs/cgroup/${1%%/*}/pids.max\") memory=$(cat \"/sys/fs/cgroup/$1/memory.max\")",
            "grep -o '\"kubeReserved\":{[^}]*}' | grep -o '\"pid\":\"[0-9]*\"'",
            "kept=$((workload / $3)); [ \"$kept\" -ge 1 ] || kept=1",
            "[ \"$k3s\" -ge \"$kept\" ]",
            "[ \"$((pods + k3s))\" = \"$workload\" ]",
            "held=$((memory / $7))",
            "[ \"$pods\" -le \"$((held + 1))\" ]",
            "[ \"$k3s\" = \"$kept\" ] || [ \"$((pods + 1))\" -ge \"$held\" ]",
            "wanted=$((pods / $2)); [ \"$wanted\" -ge 1 ] || wanted=1",
            "[ \"$pod\" = \"$wanted\" ]",
            "grep -o '\"maxPods\":[0-9]*'",
            "carried=0; [ \"$kept\" -lt \"$4\" ] || carried=$(((kept - $4) / $5)); [ \"$carried\" -le \"$6\" ] || carried=$6",
            "[ \"$most\" = \"$carried\" ]",
        ] {
            assert!(claimed[4].contains(step), "{step}:\n{}", claimed[4]);
        }
        assert!(matches!(
            &one_member().iter().find(|claim| claim.id == "k3s:pods_tasks").map(|claim| &claim.breaker),
            Some(Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends }))
                if breaks == "printf 'kubelet-arg+:\\n  - pod-max-pids=-1\\n' > \
                              /run/atomos-k3s/config.yaml.d/90-claim-pods-unbounded.yaml && \
                              systemctl restart k3s.service"
                    && mends == "rm -f /run/atomos-k3s/config.yaml.d/90-claim-pods-unbounded.yaml \
                                 && systemctl restart k3s.service"
        ));
    }

    #[test]
    fn every_request_to_the_api_server_reads_the_kubeconfig_under_run_and_is_given_up_in_time() {
        // A frozen API server answers nothing: no claim waits for it for
        // ever, and none holds every claim after it. Each reads the
        // kubeconfig where k3s writes it, under /run (STD-STRUCT-27).
        let claims = one_member();
        let mut asked = 0;
        for claim in &claims {
            let (Check::CommandSucceeds { argv }
            | Check::Attack { argv, .. }
            | Check::CommandOutputContains { argv, .. }) = &claim.check
            else {
                continue;
            };
            let said = argv.join(" ");
            for (at, _) in said.match_indices("kubectl ") {
                asked += 1;
                assert!(
                    said[at..].starts_with(&format!(
                        "kubectl --kubeconfig={} --request-timeout=30s ",
                        crate::project::K3S_KUBECONFIG
                    )),
                    "{}: {said}",
                    claim.id
                );
            }
        }
        // The client of the readiness, the node, the voters, the layer,
        // the labels' policy's two, the workload objects' policy's one
        // function, the autoscaler's one function, the kubelet's health
        // and its node after its controllers, the pods' sources, their
        // resolver and their tasks, and the granted device's node and
        // kubelet.
        assert_eq!(asked, 15);
    }

    #[test]
    fn the_scripts_ask_the_members_and_the_address() {
        let Check::CommandSucceeds { argv } = &super::voters(
            &crate::project::Cluster {
                name: "berlin".to_owned(),
                network: "lan".to_owned(),
                network_at: None,
                members: ["node1", "node2", "node3"]
                    .iter()
                    .map(|name| crate::project::ClusterMember {
                        name: (*name).to_owned(),
                        address: String::new(),
                    })
                    .collect(),
                address: "192.168.10.11".to_owned(),
                entered: crate::error::Location { line: 9, column: 5 },
                members_at: None,
                objects: String::new(),
                secrets: Vec::new(),
                generations: crate::workload::projection::Generations::new(),
            },
            crate::expectations::Origin::defaulted("sites.cluster"),
        )
        .check
        else {
            panic!("a script");
        };
        assert_eq!(argv[3..], ["node1", "node2", "node3"], "{argv:?}");
        assert_eq!(
            super::stopped(),
            Breaker::TakesAVoter(super::Guarded::Stopped(super::Stopped::units(
                ["k3s.service"],
                Outcome::Otherwise
            )))
        );
    }
}
