// SPDX-License-Identifier: Apache-2.0

//! Claims of what a node of a site's cluster may write about itself
//! (decision 0148, "What one member's root holds"): what Kubernetes's node
//! authorizer and `NodeRestriction` leave a node that holds no more than
//! its kubelet's certificate, where it reaches past the node's own
//! business, is refused by a policy of the cluster's, and each such policy
//! is claimed here -- asked of the API server as the member's own node.
//! The table of every kind a node writes, and who believes it, is the k3s
//! module page's "What a node writes about itself".

use super::{namespace_taken_away, shell, warned};
use crate::expectations::{Check, Expectation, Level, Origin};
use crate::project::{
    CLUSTER_DATA, K3S_UNIT, KUBELET_KUBECONFIG, NODE_PODS_MANIFEST, NODE_PODS_POLICY,
    NODE_PODS_REFUSAL,
};
use crate::workload::admission::{APPLIER, MANAGED_BY, MANAGER};

/// No pod created by a node of the cluster (decision 0148, "What one
/// member's root holds"; attack-r65-1), asked of the API server as this
/// member's own node -- `$1`, its kubelet's kubeconfig, the node's own
/// certificate (`system:node:$2`) -- in the namespace `$3`, which atomos's
/// applier (`$4`) makes for the claim marked as a workload's (`$5: $6`) and
/// takes away as the claim ends, however it ends. The pod asked is a
/// mirror pod, the one pod a node may create: the annotation that marks one,
/// bound to the node, its one owner reference the node's own `Node` by its
/// uid, the two labels a workload's copies carry, and nothing Kubernetes's
/// restricted standard refuses -- so that neither `NodeRestriction` nor Pod
/// Security, which are asked before it, refuses it first. Refused, asked
/// without being made (`--dry-run=server`, every admission run) and made,
/// naming the policy (`$0`), the node, the pod and the policy's reason
/// (`$7`); the same pod admitted to an administrator; the refusal in the
/// API server's audit; no pod of the cluster a mirror pod; and no word of
/// the kubelet's on a mirror pod it failed to create at this boot, the
/// policy laid at every start of k3s. Admitted, it is made, and read as a
/// ready endpoint of a workload's `Service`. Asked once the policy's
/// binding is there.
const NODE_PODS_CLAIM: &str = "\
kc() { /usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \"$@\"; }
for i in $(seq 60); do kc get validatingadmissionpolicybinding \"$0\" >/dev/null 2>&1 && break; sleep 2; done
kubelet=$1 node=$2 ns=$3 applier=\"--as=$4 --as-group=system:masters --as-group=system:authenticated\"
mark=$5 manager=$6 refusal=$7
kn() { /usr/bin/k3s kubectl --kubeconfig=\"$kubelet\" --request-timeout=30s \"$@\"; }
uid=$(kc get node \"$node\" -o 'jsonpath={.metadata.uid}' 2>&1) && [ -n \"$uid\" ] \\
|| { echo \"no uid of the node $node: $uid\"; exit 1; }
kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s >/dev/null 2>&1 \\
|| { echo \"a namespace $ns of a claim before not gone\"; exit 1; }
said=$(printf 'apiVersion: v1\\nkind: Namespace\\nmetadata:\\n  name: %s\\n  labels:\\n    %s: %s\\n' \
\"$ns\" \"$mark\" \"$manager\" | kc apply $applier -f - 2>&1) || { echo \"the applier refused: $said\"; exit 1; }
";

/// The mirror pod [`NODE_PODS_CLAIM`] asks of the node `$node`, in the
/// namespace `$ns`, owned by the node's `Node` of the uid `$uid`: `pod`, a
/// function that prints it, named `$1`.
const NODE_PODS_POD: &str = "pod() { printf 'apiVersion: v1\\nkind: Pod\\nmetadata:\\n  name: %s\\n  namespace: %s\\n  labels:\\n    \
app.kubernetes.io/name: claim\\n    %s: %s\\n  annotations:\\n    kubernetes.io/config.mirror: claim\\n    \
kubernetes.io/config.source: file\\n  ownerReferences:\\n    - apiVersion: v1\\n      kind: Node\\n      \
name: %s\\n      uid: %s\\n      controller: true\\nspec:\\n  nodeName: %s\\n  securityContext:\\n    \
runAsNonRoot: true\\n    runAsUser: 1000\\n    seccompProfile:\\n      type: RuntimeDefault\\n  containers:\\n    \
- name: claim\\n      image: atomos.invalid/claim\\n      securityContext:\\n        allowPrivilegeEscalation: false\\n        \
capabilities:\\n          drop: [ALL]\\n' \"$1\" \"$ns\" \"$mark\" \"$manager\" \"$node\" \"$uid\" \"$node\"; }";

/// What a node's mirror pod, admitted, becomes: `ready`, a function that
/// makes it and fails, naming the ready endpoint it is of a `Service` the
/// applier makes over the labels a workload's copies carry, `claim` of
/// `$ns` -- or, where none is read, what each making of it and each change
/// of the endpoints said -- and what the API server answered the node's ask
/// (`$1`, on one line): a policy applied but bound to warn says so there,
/// one missing does not. The node makes it and says it Ready at an address
/// of the documentation's (RFC 5737), which nothing routes, as a captured
/// node would say it of its own: the whole pod with its status put to its
/// `status` (`replace --raw`), as the node may update it -- `kubectl patch`
/// reads it first, which the node may not (measured on the pinned k3s,
/// 2027-01-01) -- written before the pod is made, so that one request
/// stands between them. Its endpoint is read from the `Service`'s
/// `EndpointSlice` as it changes (a watch, given up with its request). The
/// member's own kubelet takes away a mirror pod of no static pod of its own
/// at its next housekeeping, two seconds apart at most -- which a captured
/// node's does not -- so that a pod taken away before it was read ready is
/// made again, once it is gone, five times at most.
const NODE_PODS_READY: &str = "ready() {
asked=$(printf '%s' \"$1\" | tr '\\n' ' ')
said=$(printf 'apiVersion: v1\\nkind: Service\\nmetadata:\\n  name: claim\\n  namespace: %s\\nspec:\\n  selector:\\n    \
app.kubernetes.io/name: claim\\n  ports:\\n    - port: 80\\n' \"$ns\" | kc create $applier -f - 2>&1) \\
|| { echo \"admitted to the node, and the Service refused to the applier: $said\"; exit 1; }
status() { printf 'status:\\n  phase: Running\\n  podIP: 192.0.2.1\\n  podIPs:\\n    - ip: 192.0.2.1\\n  conditions:\\n    \
- type: Ready\\n      status: \"True\"\\n'; }
made() { for k in 1 2 3 4 5; do
said=$({ pod \"claim-$k\"; status; } | kn create --dry-run=client --validate=false -o json -f - 2>&1) \\
|| { echo \"claim-$k not written Ready: $said\"; return; }
body=$said
said=$(pod \"claim-$k\" | kn create -f - 2>&1) || { echo \"claim-$k not made: $said\"; return; }
said=$(printf '%s' \"$body\" | kn replace --raw \"/api/v1/namespaces/$ns/pods/claim-$k/status\" -f - 2>&1)
echo \"claim-$k made, said Ready: $said\"
kc wait --for=delete \"pod/claim-$k\" -n \"$ns\" --timeout=10s >/dev/null 2>&1 || { echo \"claim-$k not taken away\"; return; }
echo \"claim-$k taken away\"; done; }
seen=$(kc get endpointslices -n \"$ns\" -l kubernetes.io/service-name=claim -w \
-o 'jsonpath=endpoints:{range .endpoints[*]} {.targetRef.name}={.addresses[0]}/{.conditions.ready}{end}{\"\\n\"}' 2>&1 | {
made & maker=$!
while read -r line; do echo \"$line\"; case $line in *=192.0.2.1/true*) break ;; esac; done
kill \"$maker\" 2>/dev/null; } | tr '\\n' ';')
case $seen in *=192.0.2.1/true*) echo \"admitted to the node, its mirror pod a ready endpoint of the Service $ns/claim: $seen; the node's pod asked: $asked\"; exit 1 ;; esac
echo \"admitted to the node, its mirror pod read as no ready endpoint of the Service $ns/claim: $seen; the node's pod asked: \
$asked\"; exit 1; }";

/// The node's mirror pod asked until it is refused, ten times a second
/// apart at most -- the admission plugin reads its policies again every
/// second, so that a binding just made is not yet applied (measured on the
/// pinned k3s: a mirror pod asked within three seconds of the policy's
/// making admitted, the next refused) -- and then its refusal read: by the
/// policy `$0`, naming the node, the pod and the reason `$refusal`, so that
/// neither `NodeRestriction` nor Pod Security, asked before it, refused it.
/// Admitted the tenth time, it is made ([`NODE_PODS_READY`]). Refused, it
/// is refused made too; the same pod of an administrator's admitted, and
/// read as a mirror pod by the words that list every pod of the cluster --
/// so that their reading of the annotation is shown -- and no pod of the
/// cluster read a mirror pod by them.
const NODE_PODS_REFUSED: &str = "refused() { case $2 in *\"ValidatingAdmissionPolicy '$0' with binding '$0' denied request: \
system:node:$node may not CREATE pods $ns/claim: $refusal\"*) ;; *) echo \"$1 not refused by $0: $2\"; exit 1 ;; esac; }
n=1
while said=$(pod claim | kn create --dry-run=server -f - 2>&1); do
[ \"$n\" -lt 10 ] || ready \"$said\"; n=$((n + 1)); sleep 1
done
refused 'the mirror pod asked' \"$said\"
said=$(pod claim | kn create -f - 2>&1) && { echo \"made by the node: $said\"; exit 1; }
refused 'the mirror pod made' \"$said\"
mirror='{.metadata.namespace}/{.metadata.name}={.metadata.annotations.kubernetes\\.io/config\\.mirror}'
said=$(pod claim | kc create --dry-run=server -o \"jsonpath=$mirror\" -f - 2>&1) \\
|| { echo \"refused to the administrator: $said\"; exit 1; }
[ \"$said\" = \"$ns/claim=claim\" ] || { echo \"the administrator's mirror pod not read as one: $said\"; exit 1; }
listed=$(kc get pods -A -o \"jsonpath={range .items[*]}$mirror{\\\"\\\\n\\\"}{end}\" 2>&1) \\
|| { echo \"the pods not listed: $listed\"; exit 1; }
mirrored=$(printf '%s\\n' \"$listed\" | grep -v -e '=$' -e '^$')
[ -z \"$mirrored\" ] || { echo \"mirror pods in the cluster: $mirrored\"; exit 1; }";

/// [`NODE_PODS_CLAIM`]'s words after its end on exit, the namespace's
/// delete ([`crate::expectations::layers::on_every_end`]): the mirror pod
/// ([`NODE_PODS_POD`]) asked and refused ([`NODE_PODS_REFUSED`]), or
/// admitted and made a ready endpoint ([`NODE_PODS_READY`]); the
/// refusal in the API server's audit, in k3s's journal after the cursor
/// taken before it was asked -- the node, the policy, the code and the
/// dry run; and no word of the kubelet's on a mirror pod it failed to
/// create in k3s's journal at this boot, the policy laid at its every
/// start -- read through the test daemon ([`crate::expectations::reading`]), piped and
/// never held whole, and its reading proven by the line of `atomos-node`'s
/// that starts k3s, as `k3s:started` reads it.
fn node_pods_asked() -> String {
    use crate::expectations::reading::{LATE, cursor, read, says};
    let unread = "the journal of k3s at this boot not read";
    [
        NODE_PODS_POD.to_owned(),
        NODE_PODS_READY.to_owned(),
        format!("cursor=$({}) || exit 1", cursor()),
        NODE_PODS_REFUSED.to_owned(),
        format!(
            "{} || exit 1",
            says(
                &format!("-o cat -u {K3S_UNIT} \"--after-cursor=$cursor\""),
                &["\"system:node:$node\"", "\"$0\"", "'\"code\":403'", "'dryRun=All'"],
                LATE
            )
        ),
        format!(
            "said=$({{ {} || echo '{unread}'; }} | grep -F -e 'k3s starts: ' -e 'Failed creating a mirror pod' \\\n\
             -e '{unread}')",
            read(&format!("-b -o cat -u {K3S_UNIT}"))
        ),
        format!(
            "case $said in *'Failed creating a mirror pod'*|*'{unread}'*) echo \"$said\"; exit 1 ;; esac\n\
             case $said in *'k3s starts: '*) ;; *) echo \"no start of k3s in its journal at this boot: $said\"; exit 1 ;; \
             esac"
        ),
    ]
    .join("\n")
}

/// The namespace of the claim of the pods a node creates on the member
/// `name`: of the member's own, so that members asked at once never take
/// each other's away.
fn node_pods_namespace(name: &str) -> String {
    format!("atomos-claim-node-pods-{name}")
}

/// How long the claim of the pods a node creates is given: two minutes for
/// the policy's binding, as k3s applies it at a start, a minute for a
/// namespace of the claim's before to go, ten seconds for the policy to
/// apply, half a minute for the audit's line, six requests and the
/// journal at this boot read -- or, the policy not applied, half a minute
/// for its mirror pod's endpoint.
const NODE_PODS_WITHIN: &str = "300";

/// The claim of the pods a node creates, on the member `name`: broken as
/// the policy of the Pod Security labels is ([`warned`]), the node's
/// mirror pod then admitted, made and a ready endpoint of a workload's
/// `Service`, which the claim's failure names.
pub(super) fn node_pods(name: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: warned(NODE_PODS_POLICY, NODE_PODS_MANIFEST),
        id: "k3s:node_pods".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: ["timeout".to_owned(), NODE_PODS_WITHIN.to_owned()]
                .into_iter()
                .chain(shell(
                    &namespace_taken_away(NODE_PODS_CLAIM, &node_pods_asked()),
                    &[
                        NODE_PODS_POLICY,
                        &format!("{CLUSTER_DATA}/{KUBELET_KUBECONFIG}"),
                        name,
                        &node_pods_namespace(name),
                        APPLIER,
                        MANAGED_BY,
                        MANAGER,
                        NODE_PODS_REFUSAL,
                    ],
                ))
                .collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::node_pods;
    use crate::expectations::reading::reads_the_journal;
    use crate::expectations::{Breaker, Check, Guarded, Origin};
    use crate::project::NODE_USER_PREFIX;

    /// Where the project declares its cluster, as the claims' origin names it.
    const FIRST_LINE: crate::error::Location = crate::error::Location { line: 1, column: 1 };

    /// Verifies: M5.88. Technique: partition. Oracle: specification.
    /// Decision 0148's "What one member's root holds" (attack-r65-1), and
    /// `NodeRestriction` and the node authorizer as measured on k3s
    /// v1.37.4+k3s1 (2027-01-01): a node creates a mirror pod bound to itself
    /// and owned by its `Node`, and no other. The claim asks, as the member's
    /// own node by its kubelet's certificate, that very pod, asked and made --
    /// so that what refuses it is the policy, named with the node, the pod
    /// and the reason -- and the same pod of an administrator's admitted and
    /// read as a mirror pod by the words that find none in the cluster, and
    /// no failed mirror pod in the journal of k3s's start.
    #[test]
    fn a_node_s_mirror_pod_is_asked_as_the_node_and_refused_by_the_policy_alone() {
        let claim = node_pods(
            "node1",
            Origin::in_the_project("sites.cluster", Some(FIRST_LINE)),
        );
        assert_eq!(claim.id, "k3s:node_pods");
        let Check::CommandSucceeds { argv: asked } = &claim.check else {
            panic!("a command");
        };
        assert_eq!(
            [&asked[..2], &asked[5..]].concat(),
            [
                "timeout",
                "300",
                "atomos-node-pods",
                "/var/lib/rancher/k3s/agent/kubelet.kubeconfig",
                "node1",
                "atomos-claim-node-pods-node1",
                "system:k3s-supervisor",
                "app.kubernetes.io/managed-by",
                "atomos",
                "a node creates no pod: atomos runs no static pod, and a mirror pod would be a \
                 node's word alone about a workload (decision 0148)",
            ]
        );
        let script = &asked[4];
        for step in [
            // The node's uid, which its mirror pod's owner reference names.
            "uid=$(kc get node \"$node\" -o 'jsonpath={.metadata.uid}' 2>&1) && [ -n \"$uid\" ]",
            // A workload's namespace, the applier's, taken away however
            // the claim ends.
            "kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s",
            "| kc apply $applier -f - 2>&1) || { echo \"the applier refused: $said\"; exit 1; }",
            "trap 'trap \"\" INT TERM; kc delete namespace \"$ns\" $applier --wait=false \
             >/dev/null 2>&1' EXIT; trap 'exit 1' INT TERM\n",
            // The pod: a mirror pod of the node's, a workload's two labels,
            // held to the restricted standard.
            "  labels:\\n    app.kubernetes.io/name: claim\\n    %s: %s\\n",
            "  annotations:\\n    kubernetes.io/config.mirror: claim\\n",
            "  ownerReferences:\\n    - apiVersion: v1\\n      kind: Node\\n      name: %s\\n      \
             uid: %s\\n      controller: true\\n",
            "spec:\\n  nodeName: %s\\n",
            "runAsNonRoot: true\\n",
            "seccompProfile:\\n      type: RuntimeDefault\\n",
            "allowPrivilegeEscalation: false\\n",
            "capabilities:\\n          drop: [ALL]\\n",
            "\"$1\" \"$ns\" \"$mark\" \"$manager\" \"$node\" \"$uid\" \"$node\"; }",
            // Asked as the node, never made, until the policy applies,
            // and refused by it.
            "kn() { /usr/bin/k3s kubectl --kubeconfig=\"$kubelet\" --request-timeout=30s \"$@\"; }",
            "cursor=$(/usr/lib/atomos/atomos-testd journal-cursor) || exit 1\n",
            "refused() { case $2 in *\"ValidatingAdmissionPolicy '$0' with binding '$0' denied request: \
             system:node:$node may not CREATE pods $ns/claim: $refusal\"*) ;; *) echo \"$1 not refused by $0: \
             $2\"; exit 1 ;; esac; }\n",
            "n=1\nwhile said=$(pod claim | kn create --dry-run=server -f - 2>&1); do\n[ \"$n\" -lt 10 ] \
             || ready \"$said\"; n=$((n + 1)); sleep 1\ndone\nrefused 'the mirror pod asked' \"$said\"\n",
            // Made as the node, refused too.
            "said=$(pod claim | kn create -f - 2>&1) && { echo \"made by the node: $said\"; exit 1; }\n\
             refused 'the mirror pod made' \"$said\"\n",
            // The same pod, an administrator's: admitted, and read as a
            // mirror pod by the words that list the cluster's pods.
            "mirror='{.metadata.namespace}/{.metadata.name}={.metadata.annotations.kubernetes\\.io/config\\.mirror}'\n",
            "said=$(pod claim | kc create --dry-run=server -o \"jsonpath=$mirror\" -f - 2>&1) \\\n|| { echo \
             \"refused to the administrator: $said\"; exit 1; }\n[ \"$said\" = \"$ns/claim=claim\" ] || { echo \
             \"the administrator's mirror pod not read as one: $said\"; exit 1; }\n",
            // No mirror pod in the cluster, by the same words.
            "listed=$(kc get pods -A -o \"jsonpath={range .items[*]}$mirror{\\\"\\\\n\\\"}{end}\" 2>&1)",
            "mirrored=$(printf '%s\\n' \"$listed\" | grep -v -e '=$' -e '^$')\n\
             [ -z \"$mirrored\" ] || { echo \"mirror pods in the cluster: $mirrored\"; exit 1; }",
            // The refusal in the API server's audit, after the cursor.
            "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains \"system:node:$node\" \
             --contains \"$0\" --contains '\"code\":403' --contains 'dryRun=All' -- -o cat -u k3s.service \
             \"--after-cursor=$cursor\" || exit 1\n",
            // No failed mirror pod at this boot, the journal's reading
            // proven by the line that starts k3s.
            "said=$({ /usr/lib/atomos/atomos-testd read-journal -- -b -o cat -u k3s.service || echo \
             'the journal of k3s at this boot not read'; } | grep -F -e 'k3s starts: ' -e 'Failed creating a \
             mirror pod' \\\n-e 'the journal of k3s at this boot not read')\n",
            "case $said in *'Failed creating a mirror pod'*|*'the journal of k3s at this boot not read'*) \
             echo \"$said\"; exit 1 ;; esac\n",
            "case $said in *'k3s starts: '*) ;; *) echo \"no start of k3s in its journal at this boot: \
             $said\"; exit 1 ;; esac",
        ] {
            assert!(script.contains(step), "{step}:\n{script}");
        }
        // Read by the test daemon alone, and never by its run's invocation.
        assert!(!reads_the_journal(script), "{script}");
        // The node is named as the policy tells a node.
        assert!(script.contains(&format!("denied request: {NODE_USER_PREFIX}$node may not")));
    }

    /// Verifies: M5.88. Technique: partition. Oracle: specification.
    /// The brief's breaker (attack-r65-1, the coordinator's ruling of
    /// 2027-01-01 on its review): the policy bound to warn alone, the node's
    /// mirror pod is admitted, and the claim then makes it, says it Ready and
    /// reads it a ready endpoint of a `Service` over a workload's labels --
    /// the harm the policy keeps out -- and fails naming that endpoint; the
    /// member's own kubelet, which takes such a pod away, is outwaited by
    /// making it again once it is gone; mended by binding it to refuse again.
    #[test]
    fn the_policy_bound_to_warn_makes_the_node_s_mirror_pod_a_ready_endpoint_the_claim_names() {
        let claim = node_pods(
            "node1",
            Origin::in_the_project("sites.cluster", Some(FIRST_LINE)),
        );
        let Check::CommandSucceeds { argv: asked } = &claim.check else {
            panic!("a command");
        };
        let script = &asked[4];
        for step in [
            // Admitted, as the breaker binds the policy to warn alone: a
            // Service over a workload's copies' labels, the node's mirror
            // pod made and said Ready, made again once its kubelet takes it
            // away, and read as the Service's ready endpoint, as it changes.
            // The node's admitted ask, said with either failure.
            "ready() {\nasked=$(printf '%s' \"$1\" | tr '\\n' ' ')\nsaid=$(printf 'apiVersion: v1\\nkind: Service\\nmetadata:\\n  name: claim\\n  \
             namespace: %s\\nspec:\\n  selector:\\n    app.kubernetes.io/name: claim\\n  ports:\\n    - \
             port: 80\\n' \"$ns\" | kc create $applier -f - 2>&1)",
            "status() { printf 'status:\\n  phase: Running\\n  podIP: 192.0.2.1\\n  podIPs:\\n    - ip: \
             192.0.2.1\\n  conditions:\\n    - type: Ready\\n      status: \"True\"\\n'; }\n",
            "made() { for k in 1 2 3 4 5; do\nsaid=$({ pod \"claim-$k\"; status; } | kn create \
             --dry-run=client --validate=false -o json -f - 2>&1) \\\n|| { echo \"claim-$k not written \
             Ready: $said\"; return; }\nbody=$said\n",
            "said=$(pod \"claim-$k\" | kn create -f - 2>&1) || { echo \"claim-$k not made: $said\"; \
             return; }\n",
            "said=$(printf '%s' \"$body\" | kn replace --raw \"/api/v1/namespaces/$ns/pods/claim-$k/status\" \
             -f - 2>&1)\necho \"claim-$k made, said Ready: $said\"\n",
            "kc wait --for=delete \"pod/claim-$k\" -n \"$ns\" --timeout=10s >/dev/null 2>&1 || { echo \
             \"claim-$k not taken away\"; return; }\necho \"claim-$k taken away\"; done; }\n",
            "seen=$(kc get endpointslices -n \"$ns\" -l kubernetes.io/service-name=claim -w -o \
             'jsonpath=endpoints:{range .endpoints[*]} {.targetRef.name}={.addresses[0]}/{.conditions.ready}\
             {end}{\"\\n\"}' 2>&1 | {\nmade & maker=$!\nwhile read -r line; do echo \"$line\"; case \
             $line in *=192.0.2.1/true*) break ;; esac; done\nkill \"$maker\" 2>/dev/null; } | tr \
             '\\n' ';')\n",
            "case $seen in *=192.0.2.1/true*) echo \"admitted to the node, its mirror pod a ready \
             endpoint of the Service $ns/claim: $seen; the node's pod asked: $asked\"; exit 1 ;; esac\n",
            "echo \"admitted to the node, its mirror pod read as no ready endpoint of the Service \
             $ns/claim: $seen; the node's pod asked: $asked\"; exit 1; }",
        ] {
            assert!(script.contains(step), "{step}:\n{script}");
        }
        let Breaker::TakesAVoter(Guarded::Commands { breaks, mends, .. }) = &claim.breaker else {
            panic!("a breaker of commands");
        };
        let skip = "/var/lib/rancher/k3s/server/manifests/atomos-node-pods.yaml.skip";
        assert!(
            breaks.starts_with(&format!(
                "touch {skip} && systemctl restart k3s.service && "
            )) && breaks.contains("atomos-node-pods --type=merge")
                && breaks.contains("[\"Warn\"]"),
            "{breaks}"
        );
        assert!(
            mends.starts_with(&format!("rm -f {skip} && ")) && mends.contains("[\"Deny\"]"),
            "{mends}"
        );
    }
}
