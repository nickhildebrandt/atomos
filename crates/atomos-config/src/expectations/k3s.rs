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

use super::{Breaker, Check, Expectation, Level, Origin, Why};
use crate::project::{
    API_PORT, AUTHORITIES_UNIT, CLUSTER_DATA, Cluster, DELEGATED_CONTROLLERS, ETCD_CLIENT_PORT,
    ETCD_PEER_PORT, K3S_PROGRAM, K3S_SHA256, K3S_UNIT, KUBELET_PORT, PODS_FILE, PODS_SET,
    PODS_SLICE, POLICY_MANIFEST, UNMANAGED_CONTROLLER,
};
use crate::requirements::CLUSTER_MEMORY;
use crate::schema::Config;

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

/// Where a member's k3s keeps its certificates: the cluster's authorities
/// the vault laid down, and what k3s issued with them.
const TLS_DIRECTORY: &str = "/var/lib/rancher/k3s/server/tls";

/// A listener of a member's k3s, as a claim asks it.
struct Listener {
    /// Its claim.
    id: &'static str,
    /// Its port.
    port: u16,
    /// The authority that issued its certificate, under [`TLS_DIRECTORY`].
    authority: &'static str,
    /// The certificate and key a client of it shows, under
    /// [`TLS_DIRECTORY`]: none where it asks for none.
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
/// the API server, etcd and the kubelet do not.
fn stopped() -> Breaker {
    Breaker::Commands {
        breaks: format!("systemctl stop {K3S_UNIT}"),
        mends: format!("systemctl start {K3S_UNIT}"),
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

/// k3s's own client, asked as root with the configuration k3s writes for
/// it, each request given up after [`REQUEST_TIMEOUT`].
fn kubectl(arguments: &str) -> String {
    format!("{K3S_PROGRAM} kubectl {REQUEST_TIMEOUT} {arguments}")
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
listed=$(/usr/bin/k3s kubectl --request-timeout=30s get nodes -l node-role.kubernetes.io/etcd=true -o name) || exit 1
for member in \"$0\" \"$@\"; do
  printf '%s\\n' \"$listed\" | grep -qx \"node/$member\" || { echo \"not a voter: $member\"; exit 1; }
done";

/// The listener at `$0`, port `$1`: TLS 1.3 with the hybrid group, its
/// certificate the authority's at `$2` -- the client showing the
/// certificate `$3` with its key `$4` where it is asked for one -- and TLS
/// 1.2 refused, to a client that shows the same: refused for its version,
/// never for a certificate it lacks. Asked once the port is listened on,
/// as k3s may be starting again -- after `k3s:below_the_base` killed it.
const TLS: &str = "\
for i in $(seq 45); do ss -H -l -t -n \"sport = :$1\" | grep -q . && break; sleep 2; done
shown=; [ -n \"$3\" ] && shown=\"-cert $3 -key $4\"
said=$(echo | timeout 20 openssl s_client -connect \"$0:$1\" -tls1_3 -groups X25519MLKEM768 \
-CAfile \"$2\" $shown -no-CApath -no-CAstore -verify_return_error -brief 2>&1)
case $said in *'Negotiated TLS1.3 group: X25519MLKEM768'*) ;; *) echo \"$said\"; exit 1 ;; esac
case $said in *'CONNECTION ESTABLISHED'*) ;; *) echo \"$said\"; exit 1 ;; esac
if echo | timeout 20 openssl s_client -connect \"$0:$1\" -tls1_2 $shown -no-CApath -no-CAstore \
-brief >/dev/null 2>&1; then echo 'TLS 1.2 answered'; exit 1; fi";

/// k3s and its pods in the workload's slice, below the base (decision
/// 0152) -- `$0` the slice, `$1` the pods', bounded by what the kubelet
/// keeps for the base and for k3s -- and the base serving while
/// k3s is frozen and after it is killed: the journal takes a line with k3s
/// frozen, and the journal's and the network's daemons, and the ruleset,
/// are the same before and after -- atomos's own table of the ruleset,
/// without its counters and its sets' elements, which traffic moves. k3s,
/// started again by its recovery, answers ready again and its kubelet
/// listens on `$2` again, as before the claim began: a claim asked again
/// starts from a k3s that is there.
///
/// A freeze is asked until systemd says the unit frozen. systemd 257
/// cancels a freeze when the cgroup's events are signalled while it is
/// under way and the kernel says the cgroup not frozen yet: it says the
/// unit "thawed" and fails `systemctl freeze`, yet the cgroup's freeze stays
/// written, so that the kernel freezes k3s with no unit frozen in systemd's
/// eyes (`unit_freezer_complete`, `unit_check_cgroup_events`; the QEMU test,
/// 2026-12-21, twice). Asked again, systemd reads the kernel's state and is
/// done at once; a thaw puts right whatever is left.
fn below_the_base() -> String {
    format!(
        "\
port=$2
ready() {{ for i in $(seq \"$1\"); do /usr/bin/k3s kubectl --request-timeout=30s get --raw=/readyz >/dev/null 2>&1 \
&& ss -H -l -t -n \"sport = :$port\" | grep -q . && return 0; sleep 2; done; return 1; }}
ready 60 || {{ echo 'k3s was not ready before the claim'; exit 1; }}
pid=$(systemctl show -p MainPID --value k3s.service)
group=$(cat /proc/$pid/cgroup 2>/dev/null)
case $group in *\"/$0/k3s.service\") ;; *) echo \"k3s is not in $0: $group\"; exit 1 ;; esac
[ -d \"/sys/fs/cgroup/$1\" ] || {{ echo \"the pods are not in $1\"; exit 1; }}
bound=$(cat \"/sys/fs/cgroup/$1/memory.max\")
[ \"$bound\" != max ] || {{ echo \"the pods are not bounded: $1 may take all the memory\"; exit 1; }}
base() {{ systemctl show -p MainPID --value systemd-journald.service NetworkManager.service; \
nft -s -t list table {TABLE} | sha256sum; }}
before=$(base)
frozen=
for i in $(seq 10); do
  systemctl freeze k3s.service 2>/dev/null
  [ \"$(systemctl show -p FreezerState --value k3s.service)\" = frozen ] && {{ frozen=1; break; }}
  sleep 1
done
[ -n \"$frozen\" ] || {{ systemctl thaw k3s.service; echo 'k3s was not frozen in ten tries'; exit 1; }}
line=\"the base serves, k3s frozen ($$)\"
echo \"$line\" | systemd-cat -t atomos-claim
taken=
{} && taken=1
systemctl thaw k3s.service
[ -n \"$taken\" ] || {{ echo 'the journal took no line with k3s frozen'; exit 1; }}
systemctl kill --signal=SIGKILL k3s.service || exit 1
sleep 2
after=$(base)
[ \"$before\" = \"$after\" ] || {{ printf 'the base changed:\\n%s\\n%s\\n' \"$before\" \"$after\"; exit 1; }}
ready 120 && exit 0
echo 'k3s did not answer ready again, its kubelet listening'; exit 1",
        super::reading::says_line(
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
    let origin = |field: &str| Origin::in_the_project(field, Some(cluster.entered.line));
    let name = config.name.value.as_str();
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
            check: Check::CommandSucceeds {
                argv: ["systemctl", "is-active", "--quiet", K3S_UNIT]
                    .map(str::to_owned)
                    .to_vec(),
            },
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
        voters(cluster, origin("sites.cluster.machines")),
        // Its memory within what the image's requirements carry for it:
        // what a member is sized by, measured on every run (measurement
        // 0136).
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
                most: CLUSTER_MEMORY,
            },
        },
    ]
    .into_iter()
    .chain(started_below_the_base(origin("sites.cluster")))
    .chain([controllers(name, origin("sites.cluster"))])
    .chain(
        LISTENERS
            .iter()
            .map(|listener| tls(cluster, listener, origin("sites.cluster.network"))),
    )
    .chain([
        pod_security(origin("sites.cluster")),
        pod_sources(name, origin("sites.cluster")),
    ])
    .collect()
}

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
for i in $(seq 60); do $k kubectl --request-timeout=30s get validatingadmissionpolicybinding \"$0\" >/dev/null 2>&1 \
&& break; sleep 2; done
made() { $k kubectl --request-timeout=30s create --dry-run=server -f - 2>&1; }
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
/// warn of what it refuses, mended by binding it to refuse again. k3s
/// applies the policy again at every start, so the breaker first keeps it
/// from doing so (a `.skip` file beside the manifest, k3s's own way) and
/// starts k3s again, and only then binds it to warn: a start just before
/// -- the mend of the claim asked before -- would put it back meanwhile
/// (the QEMU test, 2026-12-21). Each binding waits for the API server, and
/// for the admission plugin, which reads its policies again every second.
fn pod_security(origin: Origin) -> Expectation {
    let bound = |action: &str| {
        format!(
            "bound=; for i in $(seq 30); do {} && {{ bound=1; break; }}; sleep 2; done; [ -n \
             \"$bound\" ] && sleep 3",
            kubectl(&format!(
                "patch validatingadmissionpolicybinding {POLICY} --type=merge -p \
                 '{{\"spec\":{{\"validationActions\":[\"{action}\"]}}}}'"
            ))
        )
    };
    let skip = format!("{CLUSTER_DATA}/{POLICY_MANIFEST}.skip");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "touch {skip} && systemctl restart {K3S_UNIT} && {}",
                bound("Warn")
            ),
            mends: format!("rm -f {skip} && {}", bound("Deny")),
        },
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

/// A frame from a pod's interface held to this member's own pods' subnet:
/// the firewall's set holds that one subnet, as the cluster gave it to the
/// node `$0` (`.spec.podCIDR`, which flannel's subnet is) -- never the
/// whole pods' range, which another member's pods are in. The node's
/// subnet is asked until the API server says it.
const POD_SOURCES: &str = "\
for i in $(seq 30); do cidr=$(/usr/bin/k3s kubectl --request-timeout=30s get node \"$0\" -o 'jsonpath={.spec.podCIDR}' \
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

/// The claim that `listener` speaks TLS 1.3 alone, on `cluster`'s network.
fn tls(cluster: &Cluster, listener: &Listener, origin: Origin) -> Expectation {
    let under = |file: &str| format!("{TLS_DIRECTORY}/{file}");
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
                argv: ["timeout".to_owned(), BELOW_THE_BASE_WITHIN.to_owned()]
                    .into_iter()
                    .chain(shell(
                        &below_the_base(),
                        &[
                            crate::layers::WORKLOAD,
                            PODS_SLICE,
                            &KUBELET_PORT.to_string(),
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

/// The kubelet's controllers, held by systemd alone. `$0` is the member's
/// node, `$1` the kubelet's root (the workload's slice), `$2` the controller
/// systemd does not manage, and every argument after them one that k3s's
/// unit is delegated. First, what the kubelet requires on this kernel
/// (each controller of its list the root's `cgroup.controllers` names, as
/// the kubelet reads it) must be exactly what k3s is delegated, which shows
/// the kernel took [`CLUSTER_COMMAND_LINE`]. Then systemd reloads its units
/// and is asked for k3s's delegation as it now reads it
/// (`DelegateControllers`): exactly those controllers. The kubelet's root
/// cannot answer that question. The kubelet's own systemd manager
/// (libcontainer's `fs2.CreateCgroupPath`) writes every controller the root
/// lists into each group on the way to the slices it makes, at every start
/// of it, and those slices outlive a restart of k3s. Only the kubelet's
/// first start at boot stands on systemd's delegation alone, and the boot's
/// `k3s:node` asks that. Last, k3s starts again: the kubelet's root must
/// have each controller, and the kubelet that started with k3s must answer
/// (its health through the API server's proxy to it) with its node Ready.
/// A restart ends the old kubelet with k3s, so a health that answers after
/// it is the new kubelet's, and the kubelet refuses to start where its root
/// lacks a controller.
const CONTROLLERS: &str = "\
node=$0 root=/sys/fs/cgroup/$1 unmanaged=$2
shift 2
delegated=\" $* \" kernel=\" $(cat /sys/fs/cgroup/cgroup.controllers) \" required=
for controller in \"$@\" \"$unmanaged\"; do
  case $kernel in *\" $controller \"*) required=\"$required$controller \" ;; esac
done
[ \" $required\" = \"$delegated\" ] || { echo \"the kubelet requires $required on this kernel, and k3s is delegated$delegated\"; exit 1; }
systemctl daemon-reload || { echo 'systemd did not reload its units'; exit 1; }
said=$(systemctl show -p DelegateControllers --value k3s.service)
[ \"$said\" = \"$*\" ] || { echo \"systemd delegates k3s.service '$said', not '$*'\"; exit 1; }
systemctl restart k3s.service || { echo 'k3s did not start again'; exit 1; }
has=\" $(cat \"$root/cgroup.controllers\") \"
for controller in \"$@\"; do
  case $has in *\" $controller \"*) ;; *) echo \"$root lacks $controller: it has$has\"; exit 1 ;; esac
done
said=
for i in $(seq 60); do
  said=$(/usr/bin/k3s kubectl --request-timeout=30s get --raw=\"/api/v1/nodes/$node/proxy/healthz\" 2>&1) \\
&& [ \"$said\" = ok ] && [ \"$(/usr/bin/k3s kubectl --request-timeout=30s get node \"$node\" \\
-o 'jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ] && exit 0
  sleep 2
done
echo \"the kubelet did not answer ready again: $said\"; exit 1";

/// How long the claim of the kubelet's controllers is given: k3s's start
/// again, up to four minutes as a start takes, and two more for its
/// kubelet to answer ready.
const CONTROLLERS_WITHIN: &str = "420";

/// What the breaker of the kubelet's controllers lays over k3s's unit: no
/// delegation. systemd reads it at the reload the drop-in's own commands
/// ask for, and the claim fails on systemd's answer before it would start
/// k3s again. The running k3s is left as it is.
const UNDELEGATED: &str = "Delegate=no\n";

/// The kubelet's controllers: what it requires, delegated to k3s's unit
/// alone, as systemd reads the unit after a reload, in the kubelet's root
/// after k3s starts again, and the kubelet ready ([`CONTROLLERS`]). Broken
/// by a drop-in that takes the delegation away ([`UNDELEGATED`]), and mended
/// by taking the drop-in away again.
fn controllers(name: &str, origin: Origin) -> Expectation {
    let drop_in = super::DropIn::new(K3S_UNIT, super::BROKEN_DROP_IN);
    Expectation {
        breaker: Breaker::Commands {
            breaks: drop_in.laid(&[(super::Section::Service, UNDELEGATED)]),
            mends: drop_in.taken(),
        },
        id: "k3s:controllers".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), CONTROLLERS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    CONTROLLERS,
                    &[
                        &[name, crate::layers::WORKLOAD, UNMANAGED_CONTROLLER][..],
                        &DELEGATED_CONTROLLERS[..],
                    ]
                    .concat(),
                ))
                .collect(),
        },
    }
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
    use crate::expectations::{Breaker, Check};

    #[test]
    fn a_machine_of_no_cluster_is_claimed_nothing_of_one() {
        let config = crate::recommended::on("", "").expect("it assembles");
        assert_eq!(derive(&config).len(), 0);
    }

    /// The claims of the one member of a cluster of one.
    fn one_member() -> Vec<crate::expectations::Expectation> {
        let machines = crate::recommended::every(
            "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
             machines: [node1]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
             internet: none\nmachines:\n  - name: node1\n    instances: one\n",
            &[
                "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\npools:\n  - \
               name: data\n    capacity: 8GiB\n    disks: 1\n    mirrored: false\n    \
               encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
               pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the disk\n",
            ],
        )
        .expect("one server assembles");
        derive(&machines[0])
    }

    /// The command of the claim `id` among `claims`.
    fn argv(claims: &[crate::expectations::Expectation], id: &str) -> Vec<String> {
        match &claims
            .iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
            .check
        {
            Check::CommandSucceeds { argv } | Check::Attack { argv } => argv.clone(),
            other => panic!("{id}: {other:?}"),
        }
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
                "k3s:started",
                "k3s:below_the_base",
                "k3s:controllers",
                "k3s:tls/api",
                "k3s:tls/kubelet",
                "k3s:tls/etcd",
                "k3s:tls/etcd_peers",
                "k3s:pod_security_labels",
                "k3s:pod_sources",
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
        // The layer: the slice and the pods' slice, under a timeout of its
        // own that the daemon gives it.
        let layer = argv("k3s:below_the_base");
        assert_eq!(layer[..2], ["timeout".to_owned(), "420".to_owned()]);
        assert_eq!(
            layer[5..],
            [
                "workload.slice".to_owned(),
                "workload.slice/workload-kubepods.slice".to_owned(),
                "10250".to_owned()
            ]
        );
        for step in [
            "systemctl freeze k3s.service",
            "[ \"$(systemctl show -p FreezerState --value k3s.service)\" = frozen ] && { frozen=1; break; }",
            "[ -n \"$frozen\" ] || { systemctl thaw k3s.service; echo 'k3s was not frozen in ten tries'; exit 1; }",
            "systemctl thaw k3s.service",
            "systemctl kill --signal=SIGKILL k3s.service",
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
            &claims[6].check,
            Check::CommandOutputContains { needle, .. } if needle == "k3s starts: "
        ));
    }

    #[test]
    fn the_kubelet_s_controllers_are_asked_of_systemd_after_a_reload_and_broken_by_a_drop_in() {
        let claims = one_member();
        let asked = argv(&claims, "k3s:controllers");
        // The shell, then the node, the kubelet's root, the controller
        // systemd does not manage and each one k3s is delegated, under a
        // timeout of its own that the daemon gives it.
        assert_eq!(
            [&asked[..4], &asked[5..]].concat(),
            [
                "timeout",
                "420",
                "sh",
                "-c",
                "node1",
                "workload.slice",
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
            "said=$(systemctl show -p DelegateControllers --value k3s.service)",
            "[ \"$said\" = \"$*\" ] || {",
            "systemctl restart k3s.service || {",
            "has=\" $(cat \"$root/cgroup.controllers\") \"",
            "get --raw=\"/api/v1/nodes/$node/proxy/healthz\"",
            "[ \"$said\" = ok ]",
            "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ] && exit 0",
        ];
        // Each step there, in this order: the kernel's requirement, the
        // reload, systemd's delegation, the restart, the kubelet's root and
        // the kubelet's answer.
        let at: Vec<usize> = steps
            .iter()
            .map(|step| script.find(step).unwrap_or_else(|| panic!("{step}")))
            .collect();
        assert!(at.is_sorted(), "{at:?}");
        assert!(matches!(
            &claims.iter().find(|claim| claim.id == "k3s:controllers").map(|claim| &claim.breaker),
            Some(Breaker::Commands { breaks, mends })
                if breaks == "mkdir -p '/run/systemd/system/k3s.service.d' && printf %s \
                    '[Service]\nDelegate=no\n' > \
                    '/run/systemd/system/k3s.service.d/atomos-broken.conf' && systemctl daemon-reload"
                    && mends == "rm '/run/systemd/system/k3s.service.d/atomos-broken.conf' && \
                    systemctl daemon-reload"
        ));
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
        let Some(Breaker::Commands { breaks, mends }) = claims
            .iter()
            .find(|claim| claim.id == "k3s:pod_security_labels")
            .map(|claim| &claim.breaker)
        else {
            panic!("a breaker of commands");
        };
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
                    "do /usr/bin/k3s kubectl --request-timeout=30s patch validatingadmissionpolicybinding \
                     atomos-pod-security-labels --type=merge"
                ) && command.contains(&format!("[\"{action}\"]"))
                    && command.ends_with("[ -n \"$bound\" ] && sleep 3"),
                "{command}"
            );
        }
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
            "kubectl --request-timeout=30s get node \"$0\" -o 'jsonpath={.spec.podCIDR}'",
            "/usr/sbin/nft list set inet atomos \"$1\"",
            "*\"elements = { $cidr }\"*) ;;",
        ] {
            assert!(sources[4].contains(step), "{step}");
        }
        assert!(matches!(
            &claims.iter().find(|claim| claim.id == "k3s:pod_sources").map(|claim| &claim.breaker),
            Some(Breaker::Commands { breaks, mends })
                if breaks == "/usr/sbin/nft flush set inet atomos pods_own"
                    && mends == "/usr/sbin/nft -f /run/atomos-k3s-pods/own.nft"
        ));
    }

    #[test]
    fn every_request_to_the_api_server_is_given_up_in_time() {
        // A frozen API server answers nothing: no claim waits for it for
        // ever, and none holds every claim after it.
        let claims = one_member();
        let mut asked = 0;
        for claim in &claims {
            let (Check::CommandSucceeds { argv }
            | Check::Attack { argv }
            | Check::CommandOutputContains { argv, .. }) = &claim.check
            else {
                continue;
            };
            let said = argv.join(" ");
            for (at, _) in said.match_indices("kubectl ") {
                asked += 1;
                assert!(
                    said[at..].starts_with("kubectl --request-timeout=30s "),
                    "{}: {said}",
                    claim.id
                );
            }
        }
        // The client of the readiness, the node, the voters, the layer,
        // the kubelet's health and its node after its controllers, the
        // policy's two and the pods' sources.
        assert_eq!(asked, 9);
    }

    #[test]
    fn the_scripts_ask_the_members_and_the_address() {
        let Check::CommandSucceeds { argv } = &super::voters(
            &crate::project::Cluster {
                name: "berlin".to_owned(),
                network: "lan".to_owned(),
                network_written: false,
                members: ["node1", "node2", "node3"]
                    .iter()
                    .map(|name| crate::project::ClusterMember {
                        name: (*name).to_owned(),
                        address: String::new(),
                    })
                    .collect(),
                address: "192.168.10.11".to_owned(),
                entered: crate::error::Location { line: 9, column: 5 },
            },
            crate::expectations::Origin::defaulted("sites.cluster"),
        )
        .check
        else {
            panic!("a script");
        };
        assert_eq!(argv[3..], ["node1", "node2", "node3"], "{argv:?}");
        assert!(matches!(
            super::stopped(),
            Breaker::Commands { breaks, mends }
                if breaks == "systemctl stop k3s.service" && mends == "systemctl start k3s.service"
        ));
    }
}
