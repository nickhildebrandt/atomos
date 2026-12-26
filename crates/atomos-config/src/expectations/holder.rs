// SPDX-License-Identifier: Apache-2.0

//! Expectations of the holder of guard Leases on a member of a site's
//! cluster (roadmap M5.114, decisions 0127 and 0389): the admission
//! policies of the guard Leases as a decision table, each row asked of the
//! API server as a write it admits or refuses and never makes
//! (`--dry-run=server`), in the name of the user the row is about
//! (impersonated by k3s's administrator, the role's checks left to the
//! policies' own: `--as-group=system:masters`); and the holder itself, on
//! this member, against a Lease the claim makes name it: the pod it guards
//! released to it alone, and stopped -- its control group emptied -- when
//! the holder is cut off from the API server, and when it hangs.
//!
//! Each row of the table is broken by making its one validation of its
//! policy hold of every write, and mended by putting the policy back as
//! k3s's manifest has it. The release is broken by stopping the holder,
//! and its stops by stopping the fence's socket -- nothing is stopped then,
//! nor is the machine reset -- each mended by starting it again.

use atomos_replication::timing::Timing;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::project::{
    API_PORT, CLUSTER_DATA, Cluster, GUARD_MANIFEST, HOLDER_ACCOUNT, HOLDER_UNIT, PODS_SLICE,
};

/// The user the CSI controller writes a guard Lease's machines as, as the
/// policies name it.
const CONTROLLER: &str = "system:serviceaccount:atomos-csi:atomos-csi-controller";

/// What every script of the table and of the holder's claims starts with:
/// k3s's client, each request given up in time, and `gated`, which writes
/// the pod `$1` in `default` as JSON: held by the holder's scheduling gate,
/// to the restricted Pod Security standard, its image one no registry has
/// -- its control group the kubelet makes all the same, before it pulls.
const CLIENT: &str = "\
k() { /usr/bin/k3s kubectl --request-timeout=30s \"$@\"; }
gated() {
  printf '{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"%s\",\"namespace\":\"default\"},\
\"spec\":{\"schedulingGates\":[{\"name\":\"atomos.dev/holder\"}],\"securityContext\":{\"runAsNonRoot\":true,\
\"runAsUser\":65534,\"seccompProfile\":{\"type\":\"RuntimeDefault\"}},\"containers\":[{\"name\":\"claim\",\
\"image\":\"atomos.invalid/claim\",\"securityContext\":{\"allowPrivilegeEscalation\":false,\
\"capabilities\":{\"drop\":[\"ALL\"]}}}]}}' \"$1\"
}
";

/// What every script of the table goes on with: the policies' bindings
/// waited for, as k3s applies its manifests at its start; the claim's own
/// guard Lease, `atomos-claim` in `default`, made by the CSI controller
/// where it is not there -- made unheld at no transitions, as every guard
/// Lease is, then held by `alpha` at transitions 1, its machines
/// `alpha,beta,gamma`, none of them a member, so that no holder of the
/// cluster takes it -- and `lease`, which writes a guard Lease as JSON,
/// held by `$1` at transitions `$2`, its machines `$3`, without its label
/// where `$4` says `bare`, named `$5` or `atomos-claim`; `written` asks
/// for the claim's Lease so in the name of `$user`, `made` for another
/// made so, and `deleted` for the Lease `$1` deleted; `pod` makes the
/// gated pod `atomos-claim` where it is not there, and `released` asks for
/// it released to `$1` -- its gate kept where `$2` says `kept`, its image
/// changed with it where `$2` says `image`; `plain` asks for the first
/// Lease of the namespace `$1`, none of them a guard, written back as it
/// is; `admitted` and `refused` ask as `$asking` says and say what came of
/// it, a refusal said with `$why`. Every write is asked
/// `--dry-run=server`: admitted or refused, and never made.
const TABLE: &str = "\
for binding in atomos-guard-leases atomos-guard-machines atomos-guard-holders atomos-guard-gate \\
atomos-guard-deletes; do
  bound=
  for i in $(seq 60); do k get validatingadmissionpolicybinding $binding >/dev/null 2>&1 && { bound=1; break; }; sleep 2; done
  [ -n \"$bound\" ] || { echo \"no binding $binding\"; exit 1; }
done
sleep 3
lease() {
  labels='\"labels\":{\"atomos.dev/guard\":\"claim\"},'
  [ \"$4\" = bare ] && labels=
  printf '{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":\"%s\",\
\"namespace\":\"default\",%s\"annotations\":{\"atomos.dev/machines\":\"%s\",\"atomos.dev/pod\":\"atomos-claim\"}},\
\"spec\":{\"holderIdentity\":\"%s\",\"leaseTransitions\":%s,\"leaseDurationSeconds\":15}}' \\
\"${5:-atomos-claim}\" \"$labels\" \"$3\" \"$1\" \"$2\"
}
k get lease -n default atomos-claim >/dev/null 2>&1 || {
  lease '' 0 alpha,beta,gamma | k create --as=\"$CONTROLLER\" --as-group=system:masters -f - >/dev/null || \
  k get lease -n default atomos-claim >/dev/null || exit 1
  lease alpha 1 alpha,beta,gamma | k replace --as=\"$CONTROLLER\" --as-group=system:masters -f - >/dev/null || exit 1
}
written() { lease \"$@\" | k replace --dry-run=server --as=\"$user\" --as-group=system:masters -f - 2>&1; }
made() { lease \"$1\" \"$2\" \"$3\" '' atomos-claim-made | k create --dry-run=server --as=\"$user\" --as-group=system:masters -f - 2>&1; }
deleted() { k delete lease -n default \"$1\" --dry-run=server --as=\"$user\" --as-group=system:masters 2>&1; }
pod() {
  k get pod -n default atomos-claim >/dev/null 2>&1 || gated atomos-claim | k create -f - >/dev/null || \
  k get pod -n default atomos-claim >/dev/null || exit 1
}
released() {
  gates='{\"op\":\"replace\",\"path\":\"/spec/schedulingGates\",\"value\":[]},'
  [ \"$2\" = kept ] && gates=
  [ \"$2\" = image ] && gates=$gates'{\"op\":\"replace\",\"path\":\"/spec/containers/0/image\",\"value\":\"atomos.invalid/other\"},'
  k patch pod -n default atomos-claim --type=json --dry-run=server --as=\"$user\" --as-group=system:masters -p \
\"$(printf '[%s{\"op\":\"add\",\"path\":\"/spec/affinity\",\"value\":{\"nodeAffinity\":{\
\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[{\"matchFields\":[{\"key\":\
\"metadata.name\",\"operator\":\"In\",\"values\":[\"%s\"]}]}]}}}}]' \"$gates\" \"$1\")\" 2>&1
}
plain() {
  name=$(k get lease -n \"$1\" -o 'jsonpath={.items[0].metadata.name}') && [ -n \"$name\" ] || return 0
  k get lease -n \"$1\" \"$name\" -o json | k replace --dry-run=server --as=\"$user\" --as-group=system:masters -f - 2>&1
}
asking=written
admitted() { said=$(\"$asking\" \"$@\") || { echo \"refused to $user: $* -- $said\"; exit 1; }; }
refused() {
  said=$(\"$asking\" \"$@\") && { echo \"admitted to $user: $*\"; exit 1; }
  case $said in *\"$why\"*) ;; *) echo \"$said\"; exit 1 ;; esac
}
";

/// A row of the decision table: its claim's name after `holder:policy/`,
/// the policy and the index of the validation it holds, and the rows of
/// writes it asks, as `TABLE`'s functions.
struct Row {
    /// Its name.
    name: &'static str,
    /// The policy whose validation it holds.
    policy: &'static str,
    /// Which of the policy's validations.
    validation: u8,
    /// What it asks.
    asks: &'static str,
}

/// The decision table of the guard Leases' policies (decision 0127 rule 2,
/// decision 0389 point 3; REQ-REPLICATION-19 and REQ-REPLICATION-20).
const ROWS: [Row; 12] = [
    Row {
        name: "a_guard_stays_one",
        policy: "atomos-guard-leases",
        validation: 0,
        asks: "user=$CONTROLLER why='a guard Lease stays one'
refused alpha 1 alpha,beta,gamma bare
admitted alpha 1 alpha,beta,gamma",
    },
    Row {
        name: "transitions_stay_with_the_holder",
        policy: "atomos-guard-leases",
        validation: 1,
        asks: "user=atomos:holder:alpha why='rise by one where its holder changes'
refused alpha 2 alpha,beta,gamma
refused alpha 0 alpha,beta,gamma
admitted alpha 1 alpha,beta,gamma",
    },
    Row {
        name: "transitions_rise_by_one_with_a_new_holder",
        policy: "atomos-guard-leases",
        validation: 1,
        asks: "user=atomos:holder:beta why='rise by one where its holder changes'
refused beta 1 alpha,beta,gamma
refused beta 3 alpha,beta,gamma
admitted beta 2 alpha,beta,gamma",
    },
    Row {
        name: "held_by_one_of_its_machines",
        policy: "atomos-guard-leases",
        validation: 2,
        asks: "user=$CONTROLLER why=\"held by one of its volume's machines\"
refused delta 2 alpha,beta,gamma
admitted beta 2 alpha,beta,gamma",
    },
    Row {
        name: "a_holder_writes_as_itself",
        policy: "atomos-guard-leases",
        validation: 3,
        asks: "user=atomos:holder:gamma why='a holder writes a guard Lease it holds or takes'
refused alpha 1 alpha,beta,gamma
refused beta 2 alpha,beta,gamma
admitted gamma 2 alpha,beta,gamma",
    },
    Row {
        name: "made_unheld_at_no_transitions",
        policy: "atomos-guard-leases",
        validation: 4,
        asks: "user=$CONTROLLER why='made unheld, at no transitions'
asking=made
refused alpha 1 alpha,beta,gamma
refused '' 1 alpha,beta,gamma
admitted '' 0 alpha,beta,gamma",
    },
    Row {
        name: "machines_by_the_controller_alone",
        policy: "atomos-guard-machines",
        validation: 0,
        asks: "user=atomos:holder:alpha why=\"the CSI controller's to name\"
refused alpha 1 alpha,beta
user=$CONTROLLER
admitted alpha 1 alpha,beta",
    },
    Row {
        name: "a_holder_writes_guard_leases_alone",
        policy: "atomos-guard-holders",
        validation: 0,
        asks: "user=atomos:holder:alpha why='a holder writes guard Leases alone'
asking=plain
refused kube-node-lease
asking=written
admitted alpha 1 alpha,beta,gamma",
    },
    Row {
        name: "a_holder_lifts_its_own_gate_alone",
        policy: "atomos-guard-gate",
        validation: 0,
        asks: "user=atomos:holder:alpha why='takes its own gate away, and nothing else'
pod
asking=released
refused alpha kept
admitted alpha",
    },
    Row {
        name: "a_pod_released_to_its_holder_alone",
        policy: "atomos-guard-gate",
        validation: 1,
        asks: "user=atomos:holder:alpha why='to its own machine alone'
pod
asking=released
refused beta
admitted alpha",
    },
    Row {
        name: "a_holder_changes_nothing_else_of_a_pod",
        policy: "atomos-guard-gate",
        validation: 2,
        asks: "user=atomos:holder:alpha why='changes nothing of a pod but its gate'
pod
asking=released
refused alpha image
admitted alpha",
    },
    Row {
        name: "deleted_by_the_controller_alone",
        policy: "atomos-guard-deletes",
        validation: 0,
        asks: "user=atomos:holder:alpha why=\"the CSI controller's to delete\"
asking=deleted
refused atomos-claim
user=$CONTROLLER
admitted atomos-claim",
    },
];

/// How long a row of the table is given: two minutes for the bindings, as
/// k3s applies them at a start, and its writes.
const ROW_WITHIN: &str = "200";

/// The claim of `row`: its writes asked; broken by making its validation
/// hold of every write (`true`), as a policy keeps one validation at least,
/// mended by putting the policy back as k3s's manifest
/// has it -- each waiting a moment for the admission plugin, which reads
/// its policies again every second.
fn row(row: &Row, origin: Origin) -> Expectation {
    let kubectl = "/usr/bin/k3s kubectl --request-timeout=30s";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{kubectl} patch validatingadmissionpolicy {} --type=json -p \
                 '[{{\"op\":\"replace\",\"path\":\"/spec/validations/{}/expression\",\"value\":\"true\"}}]' \
                 && sleep 3",
                row.policy, row.validation
            ),
            mends: format!("{kubectl} replace -f {CLUSTER_DATA}/{GUARD_MANIFEST} && sleep 3"),
        },
        id: format!("holder:policy/{}", row.name),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: [
                "timeout",
                ROW_WITHIN,
                "sh",
                "-c",
                &format!("CONTROLLER='{CONTROLLER}'\n{CLIENT}{TABLE}{}", row.asks),
            ]
            .map(str::to_owned)
            .to_vec(),
        },
    }
}

/// What every script of the holder's claims starts with, on the member `$0`
/// whose holder the table `$1` cuts from the API server, the members' names `$2`
/// and the pods' slice `$3`: k3s's client; the pod
/// `atomos-held-<the script's pid>` in `default`, gated, and its guard
/// Lease of the same name, each of this run alone -- a Lease made again
/// under a name its holder still holds would be read as the one it holds --
/// made by the CSI controller -- unheld at none, then held by this member
/// at transitions 1, its machines the members -- and deleted by it at the
/// end, as only it may; the pod waited for until its holder released
/// it to this member -- its gate gone, its node affinity naming this member
/// alone -- and, once the kubelet made it, its control group by the pod's
/// uid, in a group of the claim's below which a process of its own is put,
/// `$held` -- below, as a group whose controllers its children share holds
/// no process of its own -- and `gone` waits for that group to be empty,
/// which the process leaves as it dies, before its parent reaps it.
const HELD: &str = "\
held_name=atomos-held-$$
gated \"$held_name\" | k create -f - >/dev/null || exit 1
held_lease() {
  printf '{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":\"%s\",\
\"namespace\":\"default\",\"labels\":{\"atomos.dev/guard\":\"claim\"},\"annotations\":{\"atomos.dev/machines\":\"%s\",\
\"atomos.dev/pod\":\"%s\"}},\"spec\":{\"holderIdentity\":\"%s\",\"leaseTransitions\":%s,\
\"leaseDurationSeconds\":15}}' \"$held_name\" \"$members\" \"$held_name\" \"$1\" \"$2\" | \
  k \"$3\" --as=\"$CONTROLLER\" --as-group=system:masters -f - >/dev/null
}
members=$2
held_lease '' 0 create || exit 1
held_lease \"$0\" 1 replace || exit 1
released=
for i in $(seq 60); do
  gates=$(k get pod -n default \"$held_name\" -o 'jsonpath={.spec.schedulingGates}')
  to=$(k get pod -n default \"$held_name\" -o \
'jsonpath={.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[*].matchFields[*].values[*]}')
  [ -z \"$gates\" ] && [ \"$to\" = \"$0\" ] && { released=1; break; }
  sleep 1
done
[ -n \"$released\" ] || { echo \"not released to $0: gates $gates, to $to\"; exit 1; }
uid=$(k get pod -n default \"$held_name\" -o 'jsonpath={.metadata.uid}' | tr - _)
group=
for i in $(seq 60); do
  for at in workload-kubepods-pod$uid.slice workload-kubepods-burstable.slice/workload-kubepods-burstable-pod$uid.slice \
workload-kubepods-besteffort.slice/workload-kubepods-besteffort-pod$uid.slice; do
    [ -d \"$3/$at\" ] && group=$3/$at
  done
  [ -n \"$group\" ] && break; sleep 1
done
[ -n \"$group\" ] || { echo 'the kubelet made no control group of the pod'; exit 1; }
mkdir -p \"$group/atomos-claim\" || exit 1
sh -c 'echo $$ > \"$1/cgroup.procs\" && exec sleep 600' held \"$group/atomos-claim\" &
held=$!
clean() {
  kill -9 $held 2>/dev/null; wait $held 2>/dev/null; rmdir \"$group/atomos-claim\" 2>/dev/null
  k delete pod -n default \"$held_name\" --grace-period=0 --force --wait=false >/dev/null 2>&1
  k delete lease -n default \"$held_name\" --as=\"$CONTROLLER\" --as-group=system:masters --wait=false >/dev/null 2>&1
}
trap clean EXIT
sleep 1
empty() { case $(cat \"$group/atomos-claim/cgroup.events\") in *'populated 0'*) return 0 ;; esac; return 1; }
empty && { echo 'the process is not in the pod'; exit 1; }
gone() { for i in $(seq \"$1\"); do empty && return 0; sleep 1; done; return 1; }
";

/// What breaks a claim of the holder: its unit stopped, or its records
/// kept no longer than a run.
enum Broken {
    /// The unit stopped, and started again.
    Stopped(&'static str),
    /// The holder's runtime directory kept no longer than each run
    /// (`RuntimeDirectoryPreserve=no`, a runtime drop-in), and the drop-in
    /// taken away again.
    Unpreserved,
}

/// The runtime drop-in [`Broken::Unpreserved`] lays.
const UNPRESERVED: &str = "/run/systemd/system/atomos-holder.service.d/90-atomos-claim.conf";

/// A claim of the holder on the member `member`: `asked` after [`HELD`],
/// broken as `broken` says.
fn held(
    id: &str,
    member: &Member<'_>,
    (asked, broken): (&str, Broken),
    origin: Origin,
) -> Expectation {
    let argv: Vec<String> = [
        "timeout",
        HELD_WITHIN,
        "sh",
        "-c",
        &format!("CONTROLLER='{CONTROLLER}'\n{CLIENT}{HELD}{asked}"),
        member.name,
        &cut(),
        &member.members,
        &format!("/sys/fs/cgroup/{PODS_SLICE}"),
    ]
    .map(str::to_owned)
    .to_vec();
    let breaker = match broken {
        Broken::Stopped(unit) => Breaker::Commands {
            breaks: format!("systemctl stop {unit}"),
            mends: format!("systemctl start {unit}"),
        },
        Broken::Unpreserved => Breaker::Commands {
            breaks: format!(
                "mkdir -p {directory} && printf '[Service]\\nRuntimeDirectoryPreserve=no\\n' > \
                 {UNPRESERVED} && systemctl daemon-reload",
                directory = UNPRESERVED.trim_end_matches("/90-atomos-claim.conf")
            ),
            mends: format!("rm -f {UNPRESERVED} && systemctl daemon-reload"),
        },
    };
    Expectation {
        breaker,
        id: id.to_owned(),
        level: Level::Four,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The fence's socket unit: stopped, a pod is not stopped, and its
/// claims fail -- nor is the machine reset, as the fence is not there.
const FENCE_SOCKET: &str = "atomos-holder-fence.socket";

/// How long a claim of the holder is given: a minute for the release, a
/// minute for the kubelet's control group, and what it asks.
const HELD_WITHIN: &str = "300";

/// Cut off from the API server -- every packet it sends there dropped, by
/// the table `$1`, the claim's own -- the holder's belief runs out, and it
/// stops the pod: the process in its control group is gone within the
/// Lease's duration of the cut ([`Timing::STANDARD`]'s `L`, 15 seconds), as
/// the holder's last renewal that succeeded was sent before it, and its
/// belief ends a margin before `L` of that. However the claim ends, the
/// table is taken away.
fn partitioned() -> String {
    let within = Timing::STANDARD.duration.as_secs();
    format!(
        "\
trap '/usr/sbin/nft delete table inet atomos-claim 2>/dev/null; clean' EXIT
printf '%s\\n' \"$1\" | /usr/sbin/nft -f - || exit 1
gone {within} || {{ echo 'cut off, and the pod not stopped within {within} s'; exit 1; }}
exit 0"
    )
}

/// The holding process frozen (`SIGSTOP`): its watchdog kills it within
/// two seconds, and its unit's stop has the fence stop the pod it
/// guarded -- the process in its control group gone within 15 seconds --
/// and the holder is started again.
const HUNG: &str = "\
main=$(systemctl show -p MainPID --value atomos-holder.service)
[ \"$main\" -gt 0 ] || { echo 'no holding process'; exit 1; }
kill -STOP \"$main\"
gone 15 || { echo 'hung, and the pod not stopped within 15 s'; exit 1; }
for i in $(seq 30); do systemctl is-active --quiet atomos-holder.service && exit 0; sleep 1; done
echo 'the holder not started again'; exit 1";

/// The pod released to this member alone, and nothing more asked: what
/// [`HELD`] waits for.
const RELEASED: &str = "exit 0";

/// The holder stopped: its record of the pod it guards -- named by the
/// pod's uid, holding the pod's path -- outlasts it, for its next run to
/// fence the pod again until the API says it is gone; and its stop stops
/// the pod. However the claim ends, the holder is started again.
const RECORDED: &str = "\
pod_uid=$(k get pod -n default \"$held_name\" -o 'jsonpath={.metadata.uid}')
record=/run/atomos-holder/guarded/$pod_uid
[ -f \"$record\" ] || { echo \"the pod $pod_uid is not recorded\"; exit 1; }
trap 'systemctl start atomos-holder.service; clean' EXIT
systemctl stop atomos-holder.service
[ -f \"$record\" ] || { echo 'the record did not outlast the holder'; exit 1; }
[ \"$(cat \"$record\")\" = \"/api/v1/namespaces/default/pods/$held_name\" ] || \
{ echo \"the record holds $(cat \"$record\")\"; exit 1; }
gone 15 || { echo 'stopped, and the pod not stopped within 15 s'; exit 1; }
exit 0";

/// The table of the claim's own that cuts the holder from the API server:
/// every packet the holder's account sends to the API server's port
/// dropped, before the ruleset's own chains. The holder's path alone is
/// cut, not the member from its fellows: that leaves the member's etcd
/// without a leader, and past some ten seconds its API server fills a
/// test's console with thousands of complaints, which stalled the whole
/// machine past its watchdog's minute (QEMU run of 2026-12-26, softdog's
/// reset) -- and a claim of the holder's is not one of the cluster's
/// quorum.
fn cut() -> String {
    format!(
        "table inet atomos-claim {{\n  chain outbound {{ type filter hook output priority -10; \
         meta skuid {HOLDER_ACCOUNT} tcp dport {API_PORT} drop; }}\n}}"
    )
}

/// A member as the holder's claims name it.
struct Member<'a> {
    /// Its name.
    name: &'a str,
    /// Every member's name, parted by commas: a guard Lease's machines.
    members: String,
}

/// The claims of the holder of guard Leases on a member of `cluster`
/// named `name`: the decision table of the guard Leases' policies, and the
/// holder's own.
pub(super) fn derive(
    cluster: &Cluster,
    name: &str,
    origin: impl Fn(&str) -> Origin,
) -> Vec<Expectation> {
    let member = Member {
        name,
        members: cluster
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>()
            .join(","),
    };
    let mut claims: Vec<Expectation> = ROWS
        .iter()
        .map(|table| row(table, origin("sites.cluster")))
        .collect();
    claims.push(held(
        "holder:gate_released_to_the_holder_only",
        &member,
        (RELEASED, Broken::Stopped(HOLDER_UNIT)),
        origin("sites.cluster"),
    ));
    claims.push(held(
        "holder:partitioned_holder_kills_its_workload",
        &member,
        (&partitioned(), Broken::Stopped(FENCE_SOCKET)),
        origin("sites.cluster"),
    ));
    claims.push(held(
        "holder:hung_agent_is_killed_with_its_workload",
        &member,
        (HUNG, Broken::Stopped(FENCE_SOCKET)),
        origin("sites.cluster"),
    ));
    claims.push(held(
        "holder:records_outlast_the_holder",
        &member,
        (RECORDED, Broken::Unpreserved),
        origin("sites.cluster"),
    ));
    claims
}

#[cfg(test)]
mod tests {
    use super::{CLIENT, CONTROLLER, HELD, ROWS, TABLE, derive};
    use crate::expectations::{Breaker, Check, Expectation, Origin};
    use crate::project::{Cluster, ClusterMember};

    /// A cluster of the members `names`, at `addresses` in order.
    fn cluster(names: &[&str], addresses: &[&str]) -> Cluster {
        Cluster {
            name: "berlin".to_owned(),
            network: "lan".to_owned(),
            network_written: false,
            members: names
                .iter()
                .zip(addresses)
                .map(|(name, address)| ClusterMember {
                    name: (*name).to_owned(),
                    address: (*address).to_owned(),
                })
                .collect(),
            address: addresses
                .first()
                .map_or_else(String::new, |at| (*at).to_owned()),
            entered: crate::error::Location { line: 9, column: 5 },
        }
    }

    /// The claims of `name` in `cluster`.
    fn claims(cluster: &Cluster, name: &str) -> Vec<Expectation> {
        derive(cluster, name, Origin::defaulted)
    }

    /// The command of the claim `id` among `claims`.
    fn argv<'a>(claims: &'a [Expectation], id: &str) -> &'a [String] {
        match &claims
            .iter()
            .find(|claim| claim.id == id)
            .map(|claim| &claim.check)
        {
            Some(Check::CommandSucceeds { argv }) => argv,
            other => panic!("{id}: {other:?}"),
        }
    }

    #[test]
    fn every_member_cuts_its_holder_alone_from_the_api_server() {
        let ids = |claims: &[Expectation]| -> Vec<String> {
            claims
                .iter()
                .map(|claim| claim.id.clone())
                .filter(|id| !id.starts_with("holder:policy/"))
                .collect()
        };
        let three = cluster(
            &["node1", "node2", "node3"],
            &["10.9.1.11", "fd00::12", "10.9.1.13"],
        );
        let of_three = claims(&three, "node2");
        let of_one = claims(&cluster(&["node1"], &["fd00::11"]), "node1");
        for of in [&of_three, &of_one] {
            assert_eq!(
                ids(of),
                [
                    "holder:gate_released_to_the_holder_only",
                    "holder:partitioned_holder_kills_its_workload",
                    "holder:hung_agent_is_killed_with_its_workload",
                    "holder:records_outlast_the_holder",
                ]
            );
        }
        let partitioned = argv(&of_three, "holder:partitioned_holder_kills_its_workload");
        assert_eq!(partitioned[..4], ["timeout", "300", "sh", "-c"]);
        // The pod stopped within the Lease's duration of the cut, and the
        // cut taken away however the claim ends.
        for line in [
            "\ntrap '/usr/sbin/nft delete table inet atomos-claim 2>/dev/null; clean' EXIT\n",
            "\ngone 15 || { echo 'cut off, and the pod not stopped within 15 s'; exit 1; }\n",
        ] {
            assert!(partitioned[4].contains(line), "{}", partitioned[4]);
        }
        assert_eq!(partitioned[5], "node2");
        // The holder's packets to the API server dropped, and no member's.
        assert_eq!(
            partitioned[6],
            "table inet atomos-claim {\n  chain outbound { type filter hook output priority -10; \
             meta skuid atomos-holder tcp dport 6443 drop; }\n}"
        );
        assert_eq!(
            partitioned[7..],
            [
                "node1,node2,node3",
                "/sys/fs/cgroup/workload.slice/workload-kubepods.slice"
            ]
        );
        assert_eq!(
            argv(&of_one, "holder:partitioned_holder_kills_its_workload")[6],
            partitioned[6]
        );
    }

    #[test]
    fn every_row_of_the_table_is_broken_by_its_validation_made_true_and_mended_by_the_manifest() {
        let claims = claims(&cluster(&["node1"], &["10.9.1.11"]), "node1");
        for row in &ROWS {
            let id = format!("holder:policy/{}", row.name);
            let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
            assert!(
                matches!(
                    &claim.breaker,
                    Breaker::Commands { breaks, mends }
                        if breaks.contains(&format!(
                            "patch validatingadmissionpolicy {} --type=json -p \
                             '[{{\"op\":\"replace\",\"path\":\"/spec/validations/{}/expression\",\
                             \"value\":\"true\"}}]'",
                            row.policy, row.validation
                        )) && mends == "/usr/bin/k3s kubectl --request-timeout=30s replace -f \
                             /var/lib/rancher/k3s/server/manifests/atomos-guard-leases.yaml \
                             && sleep 3"
                ),
                "{id}: {:?}",
                claim.breaker
            );
            let script = &argv(&claims, &id)[4];
            assert!(
                script.starts_with(&format!("CONTROLLER='{CONTROLLER}'\n")),
                "{id}"
            );
            assert!(script.ends_with(row.asks), "{id}");
            // Every row asks both ways: what it admits and what it refuses.
            assert!(
                row.asks.contains("\nrefused ") && row.asks.contains("\nadmitted "),
                "{id}"
            );
        }
        // Every validation of the policies is a row's, the transitions'
        // held by two: with the holder kept, and with a new one.
        let mut held: Vec<(&str, u8)> = ROWS
            .iter()
            .map(|row| (row.policy, row.validation))
            .collect();
        held.dedup();
        assert_eq!(
            held,
            [
                ("atomos-guard-leases", 0),
                ("atomos-guard-leases", 1),
                ("atomos-guard-leases", 2),
                ("atomos-guard-leases", 3),
                ("atomos-guard-leases", 4),
                ("atomos-guard-machines", 0),
                ("atomos-guard-holders", 0),
                ("atomos-guard-gate", 0),
                ("atomos-guard-gate", 1),
                ("atomos-guard-gate", 2),
                ("atomos-guard-deletes", 0),
            ]
        );
    }

    #[test]
    fn the_holder_s_claims_are_broken_by_stopping_the_holder_or_its_fence() {
        let claims = claims(&cluster(&["node1"], &["10.9.1.11"]), "node1");
        for (id, unit) in [
            (
                "holder:gate_released_to_the_holder_only",
                "atomos-holder.service",
            ),
            (
                "holder:hung_agent_is_killed_with_its_workload",
                "atomos-holder-fence.socket",
            ),
        ] {
            let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
            assert!(
                matches!(
                    &claim.breaker,
                    Breaker::Commands { breaks, mends }
                        if *breaks == format!("systemctl stop {unit}")
                            && *mends == format!("systemctl start {unit}")
                ),
                "{id}"
            );
        }
        // The records kept past a run broken by a drop-in that keeps them no
        // longer, and mended by taking it away.
        let recorded = claims
            .iter()
            .find(|claim| claim.id == "holder:records_outlast_the_holder")
            .expect("claimed");
        assert!(
            matches!(
                &recorded.breaker,
                Breaker::Commands { breaks, mends }
                    if breaks == "mkdir -p /run/systemd/system/atomos-holder.service.d && printf \
                        '[Service]\\nRuntimeDirectoryPreserve=no\\n' > \
                        /run/systemd/system/atomos-holder.service.d/90-atomos-claim.conf && \
                        systemctl daemon-reload"
                        && mends == "rm -f /run/systemd/system/atomos-holder.service.d/\
                        90-atomos-claim.conf && systemctl daemon-reload"
            ),
            "{:?}",
            recorded.breaker
        );
        let script = &argv(&claims, "holder:records_outlast_the_holder")[4];
        for step in [
            "systemctl stop atomos-holder.service\n",
            "[ -f \"$record\" ] || { echo 'the record did not outlast the holder'; exit 1; }",
            "gone 15 ||",
        ] {
            assert!(script.contains(step), "{step}");
        }
        let hung = &argv(&claims, "holder:hung_agent_is_killed_with_its_workload")[4];
        for step in [
            "kill -STOP \"$main\"",
            "gone 15 ||",
            "echo $$ > \"$1/cgroup.procs\"",
        ] {
            assert!(hung.contains(step), "{step}");
        }
    }

    /// Verifies: REQ-REPLICATION-19, REQ-REPLICATION-20. Technique:
    /// partition. Oracle: the holder's own constants, where the names it
    /// shares with the CSI driver and the workload core are written once.
    #[test]
    fn the_names_the_claims_share_with_the_holder_are_the_holder_s_own() {
        use atomos_holder::guard::{GATE, LABEL, MACHINES, MACHINES_WRITER, POD, USER};
        assert_eq!(CONTROLLER, MACHINES_WRITER);
        let quoted = |name: &str| format!("\"{name}\"");
        assert!(CLIENT.contains(&quoted(GATE)));
        for script in [TABLE, HELD] {
            for name in [LABEL, MACHINES, POD] {
                assert!(script.contains(&quoted(name)), "{name}");
            }
        }
        assert!(ROWS.iter().all(|row| !row.asks.contains("atomos:holder:")
            || row.asks.contains(&format!("user={USER}"))),);
    }
}
