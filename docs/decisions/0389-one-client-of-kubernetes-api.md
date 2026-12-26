# 0389 -- One client of Kubernetes' API: `atomos-kubernetes`

**Date:** 2026-12-26 · **Status:** proposed 2026-12-26 by the
kubernetesclient block, for the coordinator's review; first written on
2026-12-25 with the node agent's own name in the cluster, which the owner's
decision of 2026-12-26 (D-20261226-1644: no node agent, no automatic move)
took away · **Paragraphs:** §3, §5, §5d rule 38, §12f, §14 ·
[specification](../specification/kubernetes.md)

## Context

Several programs of a site's cluster will read and write Kubernetes
objects: the vault's secrets as Kubernetes Secrets (roadmap M5.37), the
labels and conditions of nodes, the Leases of leader elections, the pods a
planned move stops and starts elsewhere. Nothing in the workspace spoke
Kubernetes' API: the claims of the running cluster ask `k3s kubectl` from
a shell, which no program may do (§3: external commands may not be
called), and each program that needed the API would otherwise build a
client of its own.

The ecosystem's client, `kube-rs` with `k8s-openapi`, is asynchronous --
which §14 rules out for everything outside the desktop -- and brings an
asynchronous runtime, `hyper`, `rustls` or a second OpenSSL binding, and
some sixty crates; `k8s-openapi` compiles every kind of every API group
in. Every other client atomos has is synchronous over the one HTTPS
client, `atomos-https` (Q-237): one policy a program in the register of
them all, OpenSSL's TLS 1.3 with the hybrid group (decision 0066), and an
answer's body read by one bounded read (§5d rule 38).

## Decision

1. **One client, `atomos-kubernetes`**, the workspace's only client of
   Kubernetes' API: synchronous, over `atomos-https`'s client made by its
   caller's policy -- one that takes HTTPS alone and follows no redirect,
   or the client is not made -- with the cluster's servers' authority as
   its only anchor and a client certificate the cluster's clients'
   authority issued; every request bounded by its policy's deadline and
   every answer at most 4 MiB. A program asks as a user of its own, by a
   certificate the cluster's clients' authority issues it under the
   program's name in atomos's one namespace (`Cluster::user`, decision
   0319) -- a name no user Kubernetes or k3s binds a role to is called --
   so that the cluster's roles grant each program what it may do and no
   more. The API's `Status` is read as the refusal it is, a conflict as a
   compare-and-swap lost. Every answer is read by one reader of objects,
   and each kind atomos reads -- a Lease, a node, a pod -- is a view of
   its own on what was read. A path is built of names of the types the
   reader reads them as, which hold no text the API admits as no name. An
   object is written back whole as it was read: only what the writer
   changes changed, naming the version it was read at, always (`PUT`, the
   API's compare-and-swap); a Lease's change of holder is counted by the
   view itself, as Kubernetes' own leader election counts it.

## Consequences

- One more crate on the target, with `serde_json`, which `atomos-https`'s
  callers already link. The callers that need the API -- the vault's
  secrets (M5.37), a planned move, leader elections, the storage's
  placement, a primary site's standing -- ask through it and add a view of
  the kind they read beside the others, never a second client.
- The one HTTPS client gains `PUT` (`atomos_https::Client::put`), the
  method an object is written back whole by.
- A program that asks the API brings its own policy into the register
  (`atomos_https::policy::ALL`): its deadline, its name, and the API
  server's host handed to its client from the configuration.
- k3s's own probe of whether a member's API server answers
  (`atomos-node`'s `/ping` of the supervisor, decision 0148) speaks no
  object of the API and stays as it is.
