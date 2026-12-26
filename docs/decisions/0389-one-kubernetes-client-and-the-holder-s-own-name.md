# 0389 -- One Kubernetes client, and the holder's own name in the cluster

**Date:** 2026-12-25 · **Status:** proposed (roadmap M5.114, within
decision 0127 and the owner's decisions of 2026-12-20 ~02:15 and ~04:10:
the node agent holds the Lease, the API server's admission policy makes
its transitions the fencing token) · **Paragraphs:** §5, §12, §12b, §14 ·
[specification](../specification/kubernetes.md)

## Context

The node agent of the volumes atomos replicates, `atomos-holder`, reads
and writes Kubernetes objects on every server of a site's cluster: the
guard Leases, a node's verdict, a pod's scheduling gate (decision 0127).
The vault's secrets (roadmap M5.37) will read and write Secrets the same
way. Nothing in the workspace spoke Kubernetes' API: the claims of the
running cluster ask `k3s kubectl` from a shell, which no program may do
(§6b, no external commands). The ecosystem's client, `kube-rs`, brings an
asynchronous runtime, `hyper`, `rustls` or a second OpenSSL binding, and
some sixty crates; every other client atomos has is synchronous over the
one HTTPS client, `atomos-https` (Q-237), with OpenSSL's TLS 1.3 and the
hybrid group (decision 0066).

Who the client is matters as much as how it speaks. k3s's node
credentials (`system:node:<name>`, the group `system:nodes`) are
authorised by Kubernetes' Node authorizer, and the NodeRestriction
admission plugin holds what they write: a node may read the objects its
pods need, write its own Node object and its own Lease in
`kube-node-lease`, and change the status of pods bound to it -- never a
Lease in a workload's namespace, never a pod's spec, never a pod bound
elsewhere or not bound yet. A guard Lease lives in its workload's
namespace, and releasing a pod is a change of its spec (its scheduling
gate and node affinity, KEP-3838) before it is bound anywhere. The node's
credentials cannot serve the holder; and a credential every member shares
would let one member write as another, which the generation token's
policy must tell apart.

## Decision

1. **One client, `atomos-kubernetes`**, the workspace's only client of
   Kubernetes' API: synchronous, over `atomos-https`'s agent with the
   cluster's servers' authority as its only anchor and a client
   certificate, no redirect followed, every request bounded whole and
   every answer at most 4 MiB. The API's `Status` is read as the refusal
   it is, a conflict as a compare-and-swap lost. Each object atomos reads
   -- a Lease, a node's verdict, a pod and its gate -- is read by one
   reader of its own, and written back whole as it was read, only what
   the writer changes changed, naming the version it read.
2. **The holder's own name.** Each member's holder is the API server's
   user `atomos:holder:<member>`: the common name of a client certificate
   the cluster's clients' authority issues it, at every boot, in the unit
   that lays the authorities down (root's, no network), handed to the
   holder as a credential. The holder reads the member it holds for from
   that name, so that the machine, the user and the Lease's
   `holderIdentity` are one name.
3. **One role, every member's holder bound to it**: guard Leases read,
   listed and updated -- never created, which is the CSI controller's --
   a node read, a pod read and updated. What the role cannot narrow, the
   admission policies do (decision 0127 rule 2): a holder writes no Lease
   but a guard Lease -- a role names no label, and a node's heartbeat and
   a controller's election are Leases too -- and a guard Lease only as its
   holder or as the one taking it, its transitions rise
   by one with each new holder and never otherwise, its holder is one of
   the volume's machines -- which the CSI controller alone names -- and a
   holder writes a pod only to take its own gate away and bind it to its
   own machine.

## Consequences

- One more crate on the target, with `serde_json` and `ureq` it already
  had through `atomos-https`; the vault's secrets (M5.37) ask through it
  rather than a second client.
- A member's holder certificate lasts a year and is issued again at every
  boot: a member up for a year without a boot loses its holder's access,
  and fences. A renewal while it runs is owed: renewed in place, roadmap
  M5.241 (the coordinator, 2026-12-26), before which no guarded workload
  is run beyond tests. Until then the holder warns in the journal every
  day from a month before its certificate ends.
- The CSI controller's service account is named in the policy before the
  driver exists (roadmap M19.29), to be agreed with it.
- The admission policies are the API server's last word on a guard Lease:
  every write they match is held to them, an administrator's too.
