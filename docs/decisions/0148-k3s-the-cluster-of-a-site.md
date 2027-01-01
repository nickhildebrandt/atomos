# 0148 -- k3s, the cluster of a site

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20, by the builder,
within the owner's decisions it names; amended 2026-12-21 by the
coordinator's decisions on the independent review (a router may be a
member, one server or three to seven, k3s in the workload's layer, TLS 1.3
for etcd too); the container host's exception to §12 granted by the owner
on 2026-12-21 under [Q-550](../QUESTIONS.md) (a) (CONTRIBUTING §15.17),
`NoNewPrivileges` lifted with it for KubeVirt; the other departures
[below](#departures-from-the-brief) open to the owner as Q-550 (b) to (d);
amended 2026-12-25 by the block `podconfine1` (roadmap M5.88): a second
policy of the API server's, which keeps every object written by hand out
of a workload's namespace ([below](#a-workloads-objects-amended-2026-12-25));
the driver of its control groups amended 2026-12-26 by the coordinator's
ruling on [Q-706](../QUESTIONS.md) (k3s's own delegated group, measurement
0408); amended 2026-12-27 (block k3sordered, D-20261226-1701, Q-623): k3s
requires its authorities, laid once when the vault is open, no restart
waits for anything, and no start of the machine waits for k3s
([below](#how-a-member-starts)); the trial's admission started by the
fallback's reason, not its success, amended 2026-12-28 by the block
`earlydoneupdate` (roadmap M9.103, in the amendment of 2026-12-26 below);
amended 2026-12-30 by the block `kmsremoval`: etcd's Secrets stay under
k3s's own `secretbox` on the member's encrypted pool, the lasting form,
KMS v2 struck by the coordinator's ruling of 2026-12-29 on simpler-r3-2
([below](#what-k3s-is-told)), and what one member's root holds, by the
coordinator's ruling D3 (b) of 2026-12-29 on finding attack-r8-8
([below](#what-one-members-root-holds))
· **Built on:** `feat/k3s-cluster`
(roadmap M5.1) · **Amends:** [0047](0047-k3s-and-the-cluster-stack.md)
(Traefik not run until the cluster's images are built) · **Measurement:**
[0136](../measurements/0136-a-k3s-server-s-memory.md),
[0400](../measurements/0400-workloads-confined-in-k3s.md),
[0408](../measurements/0408-a-granted-device-across-systemd-s-reapplying.md) · **Paragraphs:**
§3, §5a, §11, §12, §12c, §12e, §13 · **Amended by:**
[0320](0320-the-schema-registry-described-beside-the-reader-s-types.md),
proposed: the coordinator's ruling of 2026-12-26 on block schemaregistry3
([below](#the-configuration): `advertised_on`, a choice)

> **Note 2026-12-30** (moveremoval; the owner's D-20261226-1658 and
> D-20261226-1644): **a member's power-off.** "A planned shutdown moves by
> itself: a server shut down normally (also by a short press of its button)
> first hands its workloads with local data to the other servers and then
> goes off; a restart moves nothing" (D-20261226-1658) -- by the planned
> move of [decision 0127](0127-volumes-replicated-by-atomos.md), amended
> 2026-12-30, which stays inside its own cluster but for the join of two
> single-server clusters (D-20261230-1850). Nothing else changes for the
> member's etcd voter: the cluster's members are those
> `sites.cluster.machines` names, so a power-off changes the membership no
> more than a restart does, and while the member is off the others hold
> the quorum where the cluster has three or more. Nothing moves after a
> member's unplanned loss (D-20261226-1644).

> **Amended 2026-12-25** (workloadcore, roadmap M5.87 part 2): **the
> workloads' objects are laid beside the policy.** The image of every
> member ships one more file, `/etc/rancher/k3s/workloads.yaml`, the
> objects of the workloads the cluster runs derived from their lines
> (`atomos_config::workload::objects`; Q-396: none written by hand, none
> passing through) -- a namespace and a Deployment each, the image never
> pulled -- and `atomos-node cluster-join` lays it at every start as
> `server/manifests/atomos-workloads.yaml`, as it lays the policy. Every
> member lays the same file. A project's workloads run in one cluster:
> a second site's cluster is refused where workloads or entries are
> declared, until the primary site (roadmap M5.30) says which runs them. That k3s
> withdraws an object taken out of the file as it applies it again is the
> deploy controller's behaviour, to be claimed on a booted cluster with the
> first workload that runs (it needs the images, M5.35) -- with it, what
> the cluster does while an update goes from member to member and the
> members lay two versions of the file under one name, which each server's
> deploy controller applies as its own. Each member's updater counts an
> entry taken out against its own record (decision 0097, amended
> 2026-12-25), while the first member that starts the new version
> withdraws the entry's objects for the cluster: whether the cluster's
> members should share one count is the owner's question, in the
> workloadcore report. A workload that mounts a volume is given no object
> until its claim is derived (M19.29).
>
> **The data hangs on its entry, not on the workload** (the coordinator's
> ruling on the workloadcore review's finding 1, 2026-12-25). A
> workload's namespace is one of its own objects: taking the workload out
> withdraws it, and Kubernetes deletes what stands in it. A volume's claim
> has to stand in the namespace of the pod that mounts it, so the volume's
> data must not: each volume entry is a cluster-scoped PersistentVolume
> derived from the entry, `persistentVolumeReclaimPolicy: Retain`, and the
> claim in the workload's namespace binds to it by `volumeName`. Only the
> entry's removal withdraws the PersistentVolume, and that removal is the
> deletion the velocity brake counts (decision 0097). The derivation is the
> CSI driver's row (roadmap M19.29), which carries this shape as its
> condition; the objects of the other kinds of entry stand outside every
> workload's namespace likewise (M5.9, M5.101, M23). Until it is built, a
> workload's mount of a volume is itself an entry the version keeps,
> `mount <workload>/<volume>` (`atomos_brake::kept`): a workload that
> mounts one, taken out or renamed, is a deletion the brake counts, never
> a silent one.

## Context

Decision 0047 made k3s the one way containers run, "only where containers
run", from its upstream binary, pinned and verified. Debian 13 carries no
server-side Kubernetes, and Kubernetes' four-month cadence does not fit a
Debian stable release. The owner's decisions on clusters frame how it runs:

- **etcd always**, even on one server (2026-12-06): one data store, one
  path, a cluster that grows from one server without changing its store.
- **One server or at least three, no witness** (2026-12-06, decision 4;
  2026-12-18; Q-580): two servers lose etcd's quorum when either fails, and
  fail twice as often as one (roadmap M5.14).
- **A cluster never spans sites** (Q-361): etcd's round trips across a WAN
  slow every write, and two sites that part leave one of them without a
  quorum.
- **Any machine may be a member, a router too** (Q-622, R-101): a router
  may host k3s and databases, and no rule singles out a role (Q-623). What
  keeps the machine's own services serving is the layer k3s runs in,
  below the base, the same on every machine (decision 0152).
- **KubeVirt and CDI, VMs like pods** (2026-12-06, 2026-12-18): a virtual
  machine is a workload of the cluster, not of the host (roadmap M11).

M5.1 is the head of the cluster chain: 44 rows on 2026-12-20 --
CloudNativePG (M5.9), NetworkPolicies (M5.13), KubeVirt (M11), the
core's services -- build on a cluster that exists.

## Decision

**A site's cluster is a block of its own in the project, `sites.cluster`,
naming the machines that run k3s. Each runs k3s as a server with embedded
etcd -- one server, or three to seven, never two; an even number said to
add no fault tolerance; more than seven until agents exist --
from the upstream binary held to the SHA-256 and the size written in the
code, its five certificate authorities the site's own, made once and kept
in the project's vault, laid down before k3s's first start and never
written over. Members find each other on one network at fixed addresses,
the first named founds the cluster, every other joins whichever member's
API server answers with the cluster's own certificate. Nothing is pulled
from a registry.**

### The configuration

```yaml
sites:
  - name: lab
    timezone: Europe/Berlin
    cluster:
      machines: [node1, node2, node3]
      # advertised_on: lab   -- only where the members share several networks
```

> **Amended 2026-12-26** (the coordinator's ruling on block
> schemaregistry3, its review's finding 2 (b)): the network the members
> speak on, where they share several at fixed addresses, is **a choice**
> -- two operators may rightly name different ones, by what each network
> carries -- refused as `choice-not-written` with nothing recommended,
> under a key of its own, **`advertised_on`**, Kubernetes's advertise
> address. `network` stays one word of one kind, the fact a machine's
> attachment names (rules.md, S-CLASS-13). It is asked with the
> project's other choices, all at once (S-CLASS-7): which networks each
> member is to be on at a fixed address is known from its file and the
> project before any machine is assembled -- written, its network's
> first host where it provides it, or derived from its name -- as
> assembling it puts them. A written one is refused where they share
> one, as any choice written where it does not apply is. *Restacked
> 2026-12-29* (block schemaregistry4, schemaregistry3's work laid onto
> develop): develop's key was still `network`, refused with a plain error
> where none was written among several; it is `advertised_on` and the
> choice above from this block on -- and, by the coordinator's ruling on
> its review (2026-12-29, finding 1), asked with the others, where
> schemaregistry3 asked it only after them.

- **A choice, written once, where it applies** (decision 0100): which
  machines run k3s is the project's, so the block names them; nothing in a
  machine's file says it is a member. "Only where containers run" (0047) is
  exactly the machines named.
- **The network is a consequence** where the members share one network at
  fixed addresses, and written only where they share several (`network:`
  written where it follows is refused, as decision 0100 refuses any
  consequence written). *Amended 2026-12-26:* `advertised_on`, a choice
  where they share several (above).
- **Refused at check, each with its remedy** (`atomos_config::project`):
  a member named twice or not a machine of the project; a member of
  `instances: pair` or `class` (a voter is known by one name and one
  address); a member at another site (Q-361); two members, or more than
  seven (M5.14; seven is the most etcd recommends, and the machines beyond
  the voters join as agents, M16.5's, not built); a member without a pool
  that holds its state (etcd's data is the
  cluster's state, decision 0094); a member without a vault is refused as
  every machine is that reads from a vault it does not have (the keyring
  gives the authorities from it, and every vault opens at boot since
  decision 0258); members that share no
  network at fixed addresses; several with none named is a choice not
  written (amended 2026-12-26, above).
- **Said, not refused:** an even number of servers. Four keep the quorum
  through the loss of one, as three do; six through two, as five do -- the
  last adds no fault tolerance and one more voter every write waits for.
  The build prints it with the member's own decision (`cluster size`,
  `atomos_config::decisions`), information for the operator, no warning.
- **A member's pool holds k3s's data** in a dataset of its own,
  `atomos-k3s` at `/var/lib/rancher/k3s`, root's alone (0700, the rule
  every place of decision 0094's is given its owner by), executable (k3s
  unpacks containerd, runc and the CNI plugins into it at its first start,
  and runs them from there), in the early key's encryption domain as the
  journal's and the services' places are (Q-399) -- so that it is made and
  given its room at every start before the keyring is asked anything --
  with a reservation of 1 GiB that etcd's database can grow into when the
  pool fills. The node's password, which the cluster knows the node by,
  is kept there too (`/etc/rancher/node` a link into it): a member started
  again with another would be refused by the cluster.

### The binary

k3s v1.37.4+k3s1, the release's `k3s` for amd64, downloaded at build time
from its publisher and held to the SHA-256 written in
`atomos_config::project::K3S_SHA256` -- the download's own pin
(`Wanted::sha256`, [the packages page](../build/packages.md#a-download-pinned-in-the-lock-list)),
which what is fetched and what the lock list pins are held to by the one
path every download takes, so that a lock list kept anew never pins
another file at that address -- and read no further than `K3S_SIZE` bytes.
A change of version is a change of those lines, reviewed. The publisher signs nothing a build can check: no
signature over the binary or its checksum list is published, so the pin
in the repository is the verification (see
[below](#departures-from-the-brief)). It lies at `/usr/bin/k3s` in the
image, read-only like everything there.

### The certificate authorities

Kubernetes has five trust roots, and k3s takes each from a file under
`server/tls` of its data if the file is there at its first start, and
makes its own otherwise. atomos makes them, so that they are the
project's, kept in its vault, the same on every member, and rotated by
atomos (roadmap M5.217; [below](#what-one-members-root-holds)), not by
the first member that happened to start:

| File | What it signs |
| --- | --- |
| `server-ca` | the API servers' and the supervisors' certificates |
| `client-ca` | every client's: the kubelets, the controllers, administrators |
| `request-header-ca` | the aggregation layer's front proxy |
| `etcd/server-ca` | etcd's serving certificates |
| `etcd/peer-ca` | etcd's members to each other |
| `service.key` | the service accounts' tokens (a key, no certificate) |

- **Each a root of its own, not the project's internal CA.** The
  project's root is name-constrained to the project's domain (Q-134,
  Q-201; `atomos_vault::authority`), and a Kubernetes API server is `kubernetes.default.svc` and
  addresses in the service range, which no certificate under it may name.
  Kubernetes also authenticates a client by any certificate its client CA
  signed: a device certificate of the project's CA would log in to the API
  server if the two were one (M18.13's test). The cluster's roots are
  apart, as M18.13 asks, and made by atomos from the project's vault:
  P-384 ECDSA, self-signed, path length zero, the key usages a CA's alone,
  valid as long as the project's root.
- **One entry of the vault per site**, `k3s_<site>`, made by `atomos
  build` where a project has a cluster and the entry is missing (the
  derived entries, `atomos-cli`'s `derived.rs`): the five authorities, the
  service accounts' key and the cluster's token, in one entry so that they
  are rotated together. The servers' authority's certificate is written
  beside the vault, `k3s-<site>-ca.crt`, where an administrator's client
  trusts it.
- **The token is k3s's secure form**, `K10<sha256 of server-ca.crt>::server:<password>`,
  the password 32 random bytes: a joining server checks the server it
  joins by the hash before it sends the password. The reader refuses a
  token whose hash is not the servers' authority's, so that an authority
  rotated alone is caught at the vault, not at a join.
- **The service accounts' key in SEC 1's form** (`EC PRIVATE KEY`): the
  API server reads the public half of its service accounts' key from the
  private key's file, and its reader takes an EC key in SEC 1's form
  alone, never PKCS #8's (k3s's own key is RSA, where both pass) --
  found as the first boot of three members stopped at "data does not
  contain any valid RSA or ECDSA public keys".
- **Laid down by a unit of its own**, `atomos-k3s-authorities.service`,
  root with no network, given the entry by the keyring (the engine's audit
  refuses a credential to a root unit that reaches the network,
  `RootAsksTheKeyring`), which writes each file where it is absent, keys
  0600 and certificates 0644, refuses one that differs from the vault's,
  and writes the token into memory, `/run/atomos-k3s/token`. A file k3s
  signed with is the cluster's: it is never written over, and one that is
  not the vault's stops the start, said.

### What one member's root holds

*Amended 2026-12-30 (block kmsremoval; the coordinator's ruling D3 (b) of
2026-12-29 on finding attack-r8-8):* every member of a site's cluster
holds `k3s_<site>` whole: the five authorities' private keys, the service
accounts' key and the cluster's token
([above](#the-certificate-authorities)); and k3s keeps the key of every
Secret in etcd, its own `secretbox` key ([below](#what-k3s-is-told)),
with etcd's data on every server. So root on any one member holds the
cluster. With the client authority's key it signs a client
certificate the API server takes for any user and group, `system:masters`
among them; with the service accounts' key it signs a token for any
service account; with etcd's authorities' keys it reads and writes etcd
directly; with the token it joins a server of its own; with the Secrets'
key it opens every Secret of any copy of etcd that reaches it later. These
authorities are valid as long as the project's root, and nothing replaces
them or the Secrets' key yet: taking the member out of the cluster,
revoking it in the admission register or installing it anew ends none of
this. Until their rotation is
built, a captured member is its site's cluster administrator, and a
cluster with a captured member is contained only by founding it anew
(roadmap M4.48): short of [decision 0161](0161-graded-containment.md)'s
"a captured atomos device or cluster must still be containable". The
rotation -- a machine taken out of the project taken out of every holder
set, and the token, the five authorities and the Secrets' key replaced in
two publishes, the Secrets' key by k3s's `secrets-encrypt rotate-keys` on
one server once the machine is out, which writes every Secret anew under
a new key and removes the old (the coordinator, 2026-12-30, on the review
of block kmsremoval) -- is roadmap M5.217, with M5.216's spike S2 first.

### How a member starts

`atomos-node cluster-join`, k3s's own `ExecStartPre`, decides how k3s
starts and writes it as a drop-in of k3s's configuration, in memory
(`/run/atomos-k3s/config.yaml.d/50-joined.yaml`, linked from
`/etc/rancher/k3s/config.yaml.d`), beside what the kubelet keeps of the
machine for its base ([below](#the-workloads-layer-below-the-base)). It
fails while the token is not there.

*Amended 2026-12-27 (block k3sordered; the owner's "no stopgaps",
D-20261226-1701; detect and warn, never repair, D-20261223-0423-2;
Q-623, Q-499; measurement
[0454](../measurements/0454-what-holds-a-cluster-member-s-start.md)):*
**k3s requires its authorities, they are laid once when the vault is
open, nothing is started again to wait for anything, and no start of
the machine waits for k3s.** The form before -- k3s wanting the
authorities' unit rather than requiring it, both started again by their
own recovery "so that one failed laying down -- a keyring not ready yet --
is tried again" -- made a restart stand in for an order systemd keeps
itself, and made a fault that lasts look like a slow start for ever:

- **The authorities' unit waits for the vault's gate, and that is the
  whole wait.** As every unit the keyring gives a secret, it requires
  `atomos-vault-opened.service` and starts after it, and only where the
  keyring's socket that gives secrets is there (Q-499); the build puts
  every entry a table names into the machine's vault, and systemd asks
  the socket once, as the unit starts. A keyring that is not there, or
  that gives nothing, fails the start, said by systemd and by `atomos-node`
  -- and nothing starts it again (`Restart=no`).
- **k3s requires the authorities** (`Requires=`, `After=`): it starts with
  its token or not at all; where they could not be laid down its start
  fails as a dependency's, said, and k3s stays down until a person acts
  (measured: the start refused in 72 ms, the unit inactive, no restart).
  The authorities' unit stays failed: a failed unit holds a version on
  trial back from its mark of good (`systemd-boot-check-no-failures`), as
  every failed unit does -- where the keyring is up and gives nothing; a
  vault that does not open fails the keyring's own unit first (decision
  0152 §7).
  A stop or a start again of the authorities is one of k3s's as well,
  which `Requires=` says and `PartOf=` no longer needs to.
- **k3s alone is started again, for what is its own:** a crash, and a
  start that found no member to join yet (point 3 below) -- the network's
  way, as a member that answers may come at any time.
- **Claimed:** `k3s:with_its_authorities` reads the relation as the
  running manager holds it and the order of this boot; its breaker carries
  the refusal -- a start of k3s over a credential the keyring gives nothing
  for has to fail at once, leave k3s inactive, and name in that start's
  own journal the credential it was not handed (`cluster`), or the breaker
  fails. `k3s:apart_from_the_start` holds the order a start meets: the
  boot's own `multi-user.target` and `boot-complete.target` ordered after
  no k3s, every unit of their closure followed, and a target that wants
  k3s reached before k3s answers ([the claims](#the-claims)). Asked
  before the layer's attack, `k3s:below_the_base`, so that the layers'
  claim that freezes the workload follows that attack as it always did.
- **Not built: a vault that opens late.** The brief asked a member whose
  vault opens late to start k3s once; the cluster's test opens every vault
  at once, and nothing of `atomos test` opens one late. By the order above
  the authorities' unit starts only once the vault's gate has passed, so a
  late vault holds k3s's start back rather than failing it; that is read from
  the units, not booted.
- **No start of the machine waits for k3s.** k3s is wanted by
  `multi-user.target` with none of systemd's default dependencies, which
  would order the target after it (systemd.target(5)), but those that end
  it at a shutdown. Before, `multi-user.target` -- and after it
  `systemd-boot-check-no-failures` and `boot-complete.target`, a version's
  mark of good -- waited for k3s's readiness: a member with etcd's data
  whose other voters were down held its own boot without a bound
  (`TimeoutStartSec=infinity`), and a version on trial there would fall
  back once its fifteen minutes ran out, for a peer's absence -- read from
  the units, not booted (Q-623: what a lower layer provides never depends
  on what runs above it). A start that fails
  into a restart does not hold the target (measured); a k3s that runs and
  is not ready does. What needs the cluster waits for k3s by its own
  order -- and is itself waited for by nothing of the start: the updater's
  renewal of the cluster's turn, after k3s, keeps none of systemd's
  default dependencies either (as its rejoin already did), or
  `multi-user.target` would wait for the quorum through it. Booted, not
  only read: `atomos test`'s disturbance `alone` (the manual's "How a
  machine is tested") starts a member with every other member of its
  cluster stopped, and holds its
  targets reached, its authorities laid down and k3s `activating` before
  any claim, and k3s started once one member is back.
- **A publication still waits for each voter, not for the mark of good.**
  With the mark of good earlier, `atomos publish`'s rule (M5.244) does not
  move, because it never rested on it: after a server runs the version
  marked good, the command goes on to the next server only once that
  server's rejoin says it is back in its cluster with the quorum whole --
  its rejoin, after k3s, unasked until k3s is ready, which the command
  reads as "k3s starts" and waits for, a quarter of an hour at most --
  and the next server's restart is admitted only where its own etcd says
  the other voters keep the quorum without it, the cluster's one turn
  given back by that rejoin alone. What is lost with the earlier mark is
  the fallback of a version whose k3s never becomes ready: it is marked
  good, and the publication stops at it with the counts, the cluster
  keeping its quorum; the trial's check of k3s (47-trialstate1 item 6)
  would put the quorum back before the mark, against Q-623, and is the
  coordinator's to rule.

The steps `cluster-join` takes:

1. **With etcd's data of its own**, it starts from them -- a restart, a
   reboot, an update.
2. **Without**, it asks each other member, in the project's order, whether
   its API server answers, over TLS verified by the cluster's servers'
   authority alone, within three seconds; the first that does is joined
   (`server: https://<address>:6443`).
3. **Where none answers**, the founder -- the first member named -- founds
   the cluster (`cluster-init: true`), and any other member fails its start
   and is started again (5 s, doubling to a minute, never given up) until
   one answers.

So the members can boot in any order. A member that lost its data -- its
disk replaced -- does not simply rejoin: the cluster still holds its node's
password and its etcd member at the same address, and refuses a stranger
under its name. Until `atomos machine replace` does it (M19.38), the
member is removed from the cluster first (`k3s kubectl
--kubeconfig=/run/k3s/k3s.yaml delete node <name>`, which removes its etcd
member too; the kubeconfig under `/run` since 2026-12-28, decision 0094's
amendment of that day) and then started.
**A residual risk, said:** a founder that lost its data
while every other member is down founds a second cluster beside the one
the others still hold. That is a double fault -- a disk replaced while the
other servers are off -- and it is closed by a member that answers
whether it holds data at all (the cluster-secrets design, §4.9), not built
here; replacing a server is `atomos machine replace`'s (M19.38).

### What k3s is told

`/etc/rancher/k3s/config.yaml`, written by the module, the same for every
member but for its name and address:

- **Its place:** node name, node and advertise address on the cluster's
  network, flannel on that network's interface, pods in `10.42.0.0/16`,
  services in `10.43.0.0/16` (both refused where a network of the project
  overlaps them).
- **Pods' traffic between members encrypted:** flannel's
  `wireguard-native` backend, UDP 51820 between members.
- **Secrets encrypted in etcd:** `secrets-encryption` with the `secretbox`
  provider (XSalsa20-Poly1305), its key k3s's own, kept with etcd's data
  in the dataset `atomos-k3s` of the member's encrypted pool
  ([above](#the-configuration)). *Amended 2026-12-30 (block kmsremoval):*
  this is the lasting form. Kubernetes' KMS v2 for etcd (roadmap M5.36, [decision 0384](0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md))
  is struck by the coordinator's ruling of 2026-12-29 on simpler-r3-2: of
  the attackers 0384 and the class C volume keys name -- a stolen disk, a
  copied snapshot, the backup hub's operator, root on a server, a leaving
  administrator -- none is stopped by a key encryption key in the vault
  that the TPM-keyed pool, the vault-held token and the backup key do not
  already stop; the plugin's key would have lain in the same vault, opened
  by the same key, on the same machines.
- **etcd at TLS 1.3 and nothing older**, for its clients and its peers
  (`etcd-arg: tls-min-version=TLS1.3`), as the API server and the kubelet.
- **The API server at TLS 1.3 and nothing older**, its profiling off, every
  request audited at metadata to the journal (stdout, `audit-log-path=-`),
  and every pod held to the Pod Security Standards' `restricted` level by
  the admission configuration, the default of every namespace and none
  exempted, and no namespace labelled with less
  ([below](#professional-operation-kubevirt-on-the-container-host)); the controller manager's
  and the scheduler's profiling off; the kubelet at TLS 1.3, its streams
  closed after five idle minutes, and `protect-kernel-defaults` -- the
  kubelet refuses to start where the kernel's settings are not the ones it
  needs, which the hardening module writes for a member
  (`vm.overcommit_memory=1`, `vm.panic_on_oom=0`, `kernel.panic_on_oops=1`,
  `kernel.keys.root_maxkeys`, `kernel.keys.root_maxbytes`; `kernel.panic`
  is atomos's already).
- **Nothing pulled:** the default registry endpoint off and an empty
  `registries.yaml`; Traefik, the service load balancer, local-path
  storage, the metrics server, CoreDNS and the Helm controller disabled,
  and with the controller the Gateway API's definitions, a chart the
  controller would install (left in, k3s fails to apply it every 15 s,
  its kind served by nothing).
  Each of them is a container image pulled by tag from Docker Hub at the
  first start; decision 0047 asks for images by digest, signature-checked,
  in the SBOM. Until the cluster's images are built and served that way
  (M5.9's image path), a member runs the control plane, etcd and the
  kubelet, and no pod. Traefik "as k3s ships it" (0047) is therefore not
  run yet; the ingress waits for the image path.
- **The admin kubeconfig 0600**, root's alone.
- **The pods' chain** (*amended 2026-12-31, block podbridge, roadmap
  M5.157*): `flannel-cni-conf: /etc/rancher/k3s/flannel-cni.conflist`, a
  list the module writes -- k3s's own chain, `cbr0` of CNI 1.1.0, flannel
  delegating to the bridge plugin, then `portmap` and `bandwidth`, with
  `atomos-pod-ports` last, told the bridge `cni0`. k3s lays the file
  verbatim as its network's list, and containerd finds the plugin in k3s's
  directory of plugins, `/var/lib/rancher/k3s/data/cni` (containerd's
  `bin_dirs`, a fixed path), by a link `atomos-node cluster-join` lays
  there at every start, which k3s leaves as it is (the lab of the block
  podbridge on k3s v1.37.4+k3s1: the list laid verbatim, the link kept
  through k3s's start, stop and start again, every plugin of k3s's at CNI
  1.1.0). At a pod's start the plugin records the pod's port with its
  hardware and IPv4 address, as the chain's result says them, in the
  firewall's table of the pods' bridge and in a file under
  `/run/atomos-k3s-pods`; at its end it takes both away; a missed end is
  taken away at CNI's `GC`, which names the attachments that still stand,
  never by a watch of its own. Each plugin of the chain answered `GC` in
  the lab, sent by hand; k3s's containerd sent none within 180 s of its
  start, with no sandbox of its own (the cluster's QEMU test, 2026-12-31:
  a pod it did not hold kept its file and element) -- whether it sends one
  once sandboxes stand is measured with the first pods (roadmap M5.9); a
  stale element binds a port no pod has and passes nothing, and `/run`
  goes at every start ([below](#the-firewall)). The plugin turns the
  bridge's learning from link-local frames off at every ADD
  (`no_linklocal_learn`): a frame to 802.1D's LLDP group passes no hook of
  the bridge, and the bridge would learn its source on the port. The
  bridge plugin's gratuitous ARP for a pod's address, sent before the last
  plugin records the pod, is dropped: where a new pod is given an address
  a pod just gave back, its neighbours hold the old hardware address until
  their entry is probed again, a few seconds.

### The unit, and the container host's exception

k3s runs as `k3s.service`, `Type=notify`, requiring the authorities'
unit and after it, the network and the firewall, started again on failure
-- a crash, or no member to join yet -- and waited for by no start of the
machine (amended 2026-12-27, [above](#how-a-member-starts)). It is root, keeps
running and reaches the network: a container runtime creates namespaces,
cgroups, mounts and network devices for its containers, and loads none of
that through anything narrower than the capabilities of root. The unit
module's §12 baseline does not fit it, and the module grants it one named
exception, `Exception::ContainerHost`, paired with one root case,
`Root::ContainerHost`, which the engine's own rules (`sayable`) hold
together: neither may appear without the other.

- **What the exception lifts:** the capability bounding set, the system
  call filter, `ProtectKernel*`, `ProtectControlGroups`,
  `RestrictNamespaces`, `PrivateDevices`, `PrivatePIDs` (it sees the
  machine's processes), `/proc` as a whole; `Delegate=` (it owns its
  cgroup subtree; the kubelet's controllers named, amended 2026-12-25 from
  `yes`, which delegates the same four and `io`, [below](#the-workloads-layer-below-the-base)),
  `KillMode=process` (a restart of k3s leaves the
  containers running, as Kubernetes expects), `TimeoutStartSec=infinity`
  (its start ends once its cluster answers, which takes as long as too
  few members are there; stopped at a time, it would only start over),
  no limit on open files or processes; its tasks are the workload's share
  ([below](#the-workloads-layer-below-the-base)).
- **What it keeps:** no credential is given to the unit.
  `NoNewPrivileges` is lifted with the rest
  ([below](#professional-operation-kubevirt-on-the-container-host)): a
  container is held to it by its admission -- the restricted standard
  requires `allowPrivilegeEscalation: false` -- not by its host. What it writes outside its
  dataset and `/run` -- its kubeconfig under `/etc/rancher/k3s`, the
  kubelet's `/var/lib/kubelet` -- is in the image's writable layer, in
  memory, and made again at every start.
- **Why not narrower now:** k3s embeds containerd, runc, flannel and the
  kubelet in one process tree; a rootless k3s cannot run embedded etcd as
  a voter of several servers with host networking and is upstream's
  experimental mode. Splitting containerd out of k3s (k3s with
  `--container-runtime-endpoint`) narrows nothing: containerd needs the
  same. This is the exception Q-550 (a) asked; the owner granted it on
  2026-12-21, and CONTRIBUTING §15 numbers it the seventeenth. The unit
  says so (`X-AtomosWholeProc=the exception granted under Q-550,
  CONTRIBUTING §15.17`).

### Professional operation: KubeVirt on the container host

> **Amended 2026-12-30** (the coordinator, D-20261230-1710): CDI is not
> installed, since no row uses it; of the exceptions below, KubeVirt's
> namespace alone is excepted, by its operator's identity, and CDI's
> controller is added to no policy's requesters.

The owner's rule with the grant, 2026-12-21, in essence: k3s runs as it is
properly meant to run, and professional operation comes first; hardening
and extensions are welcome where they never get in its way. KubeVirt with
CDI is decided for the cluster's virtual machines (roadmap M11), and its
components need what a stricter host would take away: `virt-handler` runs
privileged, and `virt-launcher` relies on file capabilities, which
`no_new_privs` makes the kernel ignore. `NoNewPrivileges=yes` on k3s's unit
would be inherited by every container it starts and break both. So:

- **`NoNewPrivileges` is lifted** on the container host with the rest of
  the baseline. Every container is held to it by its own admission: the
  restricted standard requires `allowPrivilegeEscalation: false`, which
  the runtime turns into `no_new_privs` for that container.
- **The restricted standard stays every namespace's default**, none
  exempted in the admission configuration. KubeVirt's and CDI's own
  namespaces are to get exactly what KubeVirt's documentation requires --
  the level their own manifests label them with (Pod Security admission
  holds a labelled namespace to its label's level) -- once M11 installs
  them, by digest as every image of the cluster's, and claims both
  namespaces' levels. Those labels are not verified against KubeVirt's and
  CDI's manifests here: the builder could not read their documentation
  from the block, and M11 verifies them as it installs them.
- **No other namespace may be labelled with less**, by a policy of the API
  server's own (the coordinator, 2026-12-21; best by default rather than
  the administrators' discipline): a `ValidatingAdmissionPolicy`,
  `atomos-pod-security-labels`, bound with `validationActions: [Deny]`,
  refuses the create or update of a namespace -- through the namespace or
  its `status` or `finalize` subresource, each of which carries its labels
  (amended 2026-12-23) -- whose
  `pod-security.kubernetes.io/enforce`, `audit` or `warn` label is anything
  but `restricted`, or whose `-version` label of each is anything but
  `latest` (an older version of the standard is a weaker one). The image
  ships it (`/etc/rancher/k3s/pod-security-labels.yaml`), and
  `atomos-node cluster-join` lays it at every start among the manifests
  k3s applies (`server/manifests` of its dataset, which the image cannot
  reach). **None is excepted**, by name least of all: whoever may make a
  namespace may call it `kubevirt`, and an exception by name would hand
  them a weaker label (the security review of 2026-12-21, which found the
  `kubevirt` and `cdi` exceptions this block first carried). KubeVirt and
  CDI are not installed by this block; their exception returns with their
  operators in M11, bound to the installer's identity --
  `request.userInfo` of the operators' service accounts in a
  `matchCondition` -- never to a namespace's name. Not `kube-system`
  either: none of k3s's components runs there as a pod -- flannel, the
  network policy controller and kube-proxy run inside k3s, and every
  bundled component is disabled -- and k3s labels it with nothing.
  Claimed: `k3s:pod_security_labels` asks the API server, creating
  nothing (`--dry-run=server`, every admission run): a namespace labelled
  `privileged` refused by the policy, one named `kubevirt` labelled so
  refused as well, one
  with no label admitted, and a privileged pod in `default`, which has no
  label, refused as `restricted:latest` -- the default. Broken by binding
  the policy to warn alone, mended by binding it to refuse; as k3s applies
  its manifests again at every start, the breaker first keeps it from
  applying this one (a `.skip` file beside it, k3s's own way) and starts
  k3s again, so that no start just before puts the binding back
  meanwhile.
- **No object written by hand into a workload's namespace**
  ([below](#a-workloads-objects-amended-2026-12-25), amended 2026-12-25).
- **Kept:** the workload's layer below the base, the kubelet's reserved
  resources and eviction, TLS 1.3 on every listener, the audit, the
  secrets' encryption -- each a protection that does not get in the way.

### The workload's layer, below the base

k3s and every pod it starts run in the workload's layer, below the
machine's own services (decision 0152's rule, the owner's principle of
2026-12-20, Q-623): a pod's leak or a fork bomb never starves the
journal, the clock, the firewall or -- on a router member -- the routing.

- **The slice** *(amended 2026-12-26, the coordinator's ruling on
  [Q-706](../QUESTIONS.md), block kubevirtdevices, roadmap M11.22)*:
  `Slice=workload.slice` on `k3s.service`, and k3s's control groups with
  one writer, k3s itself, as systemd's delegation document's "islands"
  have it: the unit is not handed `INVOCATION_ID`
  (`UnsetEnvironment=INVOCATION_ID`), so k3s runs runc and the kubelet
  with the control-group file system's driver; its own processes are in
  the unit's subgroup `supervisor` (`DelegateSubgroup=`), the kubelet's
  root of control groups is `/workload.slice/k3s.service` (`cgroup-root`),
  and the pods' group `workload.slice/k3s.service/kubepods` is beside
  k3s's subgroup, in the workload's slice too. **The reason:** under
  systemd's driver every container is a scope of systemd's, which holds
  the container's devices as `DeviceAllow=` and attaches its own device
  program again whenever it applies the scope; a device KubeVirt's
  `virt-handler` grants a virtual machine's launcher for a hotplugged
  volume was then refused after runc updated the container's resources
  -- its cpu shares, the first update asked, what containerd's shim runs
  for the kubelet's resize of a pod -- after a property was set on its scope,
  and after one of two restarts of k3s (kubevirt#14825, open upstream). In
  k3s's own group it held through every one of them, and through five
  updates by runc -- its cpu shares, its memory, a cpu quota, its pids
  ([measurement 0408](../measurements/0408-a-granted-device-across-systemd-s-reapplying.md),
  runs 5, 6 and 9); a resize through a real kubelet is the check still owed,
  with KubeVirt (roadmap M11.1). Claimed by `k3s:granted_devices`.
  **The cost:** the pods are inside k3s's unit, so an explicit kill of it
  (`systemctl kill k3s.service`) or an out-of-memory kill of the whole
  unit ends its containers -- a stop or a restart does not
  (`KillMode=process`) -- and systemd names the processes it leaves at
  each start of k3s; upstream k3s's own unit does it the other way, with
  systemd's driver, as Kubernetes's documentation recommends where
  systemd is init. Was, until 2026-12-26: the kubelet's root `/workload`
  under systemd's driver, the pods' slice
  `workload.slice/workload-kubepods.slice` -- chosen as k3s ships it, and
  as Kubernetes recommends, before the measurement. The ruling is the
  coordinator's on a mechanism inside k3s: this decision was accepted by
  the builder, and no word of the owner's on the driver is on record. The
  unit's hardening is the exception granted under Q-550 (a) and no wider.
- **The unit's own bounds** *(amended 2026-12-23, and 2026-12-26 with
  the slice)*: none of its own -- the workload's slice it stands in says
  the weight on the processors (`CPUWeight=100`, the base's ten times it
  under decision 0152) and, laid by `atomos-init` at every start, its
  memory's bounds and its tasks, as many processes as half of its
  throttle holds (decision 0152 §4, amended 2026-12-26); k3s is held to
  its measured share, 836 MiB (measurement 0136, amended 2026-12-25), by
  the requirements and `k3s:memory`, which reads its subgroup's peak, the
  pods not counted. As the pods are below the unit's group, systemd's
  default bound of a service's tasks (`DefaultTasksMax`) is lifted
  (`TasksMax=infinity`, as k3s's own unit says it), so that the slice's
  bound alone holds k3s and its pods together.
- **The kubelet's reservations, derived per machine at every start** by
  `atomos-node cluster-join` from `/proc` (`atomos_node::kubelet`):
  `system-reserved` the memory that is not the workload's, less what the
  kubelet keeps free, which it counts apart -- the machine's less the
  `MemoryMax=` `atomos-init` lays over the workload's slice, worked out by the same code (`atomos_init::layers::of`; amended
  2026-12-23, so that what the kubelet gives the pods and k3s together is
  what the slice they share holds; the slice's own throttle and bound hold
  them, the kubelet bounds the pods' group a twentieth above, and its
  eviction threshold is of the whole machine's free memory) -- and the kernel's tasks less the workload's slice's (`atomos_init::layers::of`; amended 2026-12-26, first a fifth of them); `kube-reserved` k3s's own measured memory, the same
  on every machine; `eviction-hard` a twentieth of the memory, never less
  than the kubelet's own 100 MiB, beside its own thresholds of the disks.
  The kubelet bounds the pods' group to what is left
  (`enforce-node-allocatable=pods`).
- **The kubelet's controllers, delegated by systemd alone** *(amended
  2026-12-25, block cgroupwriter, roadmap M5.180)*: the kubelet refuses
  a root of control groups that lacks any controller of its own list
  (`cpu`, `cpuset`, `hugetlb`, `memory`, `pids`) that the kernel has (the
  QEMU test: "cgroup [workload] has some missing controllers: hugetlb").
  systemd is the one writer of the root and of the slices it made (its
  single-writer rule, `CGROUP_DELEGATION.md`; the owner stays with systemd,
  D-20261223-0720), so atomos writes none of them:
  - k3s's unit is delegated the four controllers systemd manages by name
    (`Delegate=cpu cpuset memory pids`,
    `atomos_config::project::DELEGATED_CONTROLLERS`). systemd enables each
    in every group from the root down to the unit, whose own group is the
    kubelet's root (amended 2026-12-27, below), and keeps them enabled
    through every reload.
  - `hugetlb` is a controller systemd does not manage. No unit can be
    given it: systemd 257, the image's, logs "Invalid controller name
    'hugetlb', ignoring" for `Delegate=cpu hugetlb` (measured with 257.13
    on a build VM, 2026-12-25). A member's kernel turns the controller off
    (`cgroup_disable=hugetlb`, a word of that image's command line alone,
    `CLUSTER_COMMAND_LINE`). The kernel then lists it nowhere, and the
    kubelet does not require it.
  - **What a cluster cannot do because of it** (to be told to the owner,
    2026-12-25; the coordinator's ruling on the block's review, not the
    owner's acknowledgement): limit a pod's huge pages. Without the
    controller no control group bounds them, and the memory controller
    charges them only with `memory_hugetlb_accounting`, so a pod's huge
    pages would escape the workload's slice's bound (decision 0152) and
    take from the base's reserve. So a member has none: the hardening
    module writes `vm.nr_hugepages = 0` and `vm.nr_overcommit_hugepages = 0`
    on a member (`Config::cluster_sysctls`), in the file sysctl reads last.
    No configuration can reserve one: no field sets a kernel setting, and a
    copy into a `sysctl.d` directory or onto `/etc/sysctl.conf` is refused
    on every machine. The claims `hardening:vm.nr_hugepages` and
    `hardening:vm.nr_overcommit_hugepages` ask each count whole, broken by
    reserving one page. A workload backed by huge pages (a KubeVirt guest,
    a DPDK pod) therefore cannot run on a member until this is reopened.
    What reopens it: systemd delegates `hugetlb` (no release does through
    264), or k3s's own cgroup namespace (roadmap M11.22's form) works with
    the kubelet, which kubevirtdevices measured as failing on systemd 257
    ("failed to find cpu cgroup (v2)").
  - The claim `k3s:controllers` asks four things, and takes nothing: k3s
    runs on throughout (amended 2026-12-27, below). First, what the
    kubelet requires on the member's kernel is exactly what k3s is
    delegated. Second, after a `daemon-reload`, systemd reads k3s's
    delegation (`DelegateControllers`) as exactly those controllers, each
    one missing named. Third, the kubelet's root has each of them, each
    one missing named. Fourth, the kubelet answers and its node is Ready.
    Breaker: a drop-in of `Delegate=no`, laid and taken away with a
    `daemon-reload` each, k3s left running.

  This replaces `atomos_node::kubelet::delegated`. Before k3s started,
  `atomos-node cluster-join` wrote `+cpu +cpuset +hugetlb +memory +pids`
  into `cgroup.subtree_control` of the root and of the workload's slice.
  Both are groups systemd made, and systemd's rule forbids writing to them
  (initstudy, K finding 2). Upstream still writes there, which atomos does
  not control:
  - libcontainer's `fs2.CreateCgroupPath` writes every controller the root
    lists into each group on the way to a group it makes, the root and the
    slices included, in either driver.
  - The kubelet runs it for its own slices at every start, and runc for
    every container.

  So the delegation is asked of systemd, not read from the kubelet's root.
  The root holds the controllers after the kubelet's first start whatever
  the unit says. Upstream's writes stay inside k3s's subtree only if k3s
  runs in a cgroup namespace of its own. That is one form of the islands
  option measured by roadmap M11.22 (kubevirtdevices).

  *(Amended 2026-12-27, kubevirtdevices laid beside this:)* the kubelet's
  root is k3s's own group ([the slice](#the-workloads-layer-below-the-base)),
  which systemd's delegation leaves to the unit: "the control group tree
  below the unit's control group is owned and managed by the unit itself",
  and such a unit "may create and manage their own private subhierarchy of
  control groups below the control group of the unit itself"
  (systemd.resource-control(5), `Delegate=`, systemd 257, the image's;
  its pointer "Control Group APIs and Delegation" is
  `CGROUP_DELEGATION.md`). Managing that subhierarchy is writing the
  group's `cgroup.subtree_control`: the kernel delegates a group by giving
  write access to "the directory and its `cgroup.procs`,
  `cgroup.threads` and `cgroup.subtree_control` files" (the kernel's
  `Documentation/admin-guide/cgroup-v2.rst`, "Delegation", "Model of
  Delegation"). Before k3s starts, `atomos-node cluster-join` -- a
  command of the unit's start, which systemd runs in the unit's subgroup
  `.control` (systemd.resource-control(5), `DelegateSubgroup=`) -- enables
  every controller k3s's group has for that group's children
  (`atomos_node::supervised`): a write inside the unit's delegated group
  and in none of systemd's, so that k3s's subgroup `supervisor` is charged
  from k3s's start and `k3s:memory` reads k3s's own peak.
- **The layers** *(amended 2026-12-23, block layersintake2)*: decision
  0152's slices land with this one. k3s's unit names no layer, so the unit
  builder places it in the workload (`Slice=workload.slice`, 0152 §2); the
  workload's slice says its weight and its share of the tasks, and
  `atomos-init` lays its bounds and the base's floor at every start (0152
  §5). The names are `atomos_config::layers`'s alone, and the kubelet's
  share of the tasks is held to the slice's by a test. k3s's own
  `MemoryHigh=` of its measured 1 GiB, which the branch wrote on the unit,
  is gone with the one rule that sizes memory by slice: k3s is held to
  its measurement by the claim `k3s:memory`, not throttled at it. k3s's
  module writes no directive of a layer itself (`TasksMax=infinity` lifts
  systemd's default of a service, above; it bounds nothing).
- **Claimed:** `k3s:below_the_base` -- k3s in the workload's slice, the
  pods' group there and bounded, and the base serving while k3s is frozen
  and after it is killed (since 2026-12-26 its subgroup alone, by
  `cgroup.kill`, as the pods are inside its unit): the journal takes a line with k3s frozen, and the
  journal's and the network's daemons and atomos's own table of the
  ruleset (`nft -s -t`: no counters, no sets' elements, which traffic
  moves; k3s's own tables are the workload's) are the same before and
  after; k3s, started again by its recovery, answers ready again and its
  kubelet listens again. It begins only once k3s is ready, so that a claim
  asked again never finds the k3s an earlier asking killed; and each claim
  of a listener waits for its port first. Found by the QEMU test: the
  whole ruleset -- its counters, and k3s's own rules in it -- moved
  between the two readings, every asking failed there and killed k3s
  again, and the kubelet's port was never asked while it listened.
  The freeze is asked until systemd says the unit frozen, as systemd 257
  cancels one when the cgroup's events are signalled while it is under
  way: it says the unit thawed and fails `systemctl freeze`, yet leaves the
  cgroup's freeze written, so that the kernel freezes k3s with no unit
  frozen in systemd's eyes (`unit_freezer_complete` and
  `unit_check_cgroup_events` in its `src/core`). Asked again, systemd
  reads the kernel's state; a thaw puts right whatever is left. Found by
  the QEMU test, 2026-12-21, twice, on a member whose claims began as
  flannel set up: every claim of the API server then waited on a frozen
  k3s, and `k3s:ready`, which had no deadline, for ever. Every request of
  a claim to the API server is since given up after 30 s
  (`--request-timeout`).

### The firewall

For each other member, from its address alone, on the cluster's network
(`atomos_config::openings`, `Of::Cluster`): TCP 6443 (API server and
supervisor), 2379 and 2380 (etcd's clients and peers), 10250 (the
kubelet), UDP 51820 (flannel's WireGuard). Each is rate-limited per source
(600 a minute, bursts of 200), never answered to the network's scanner,
and not SYN-proxied (the members are known). Pods reach their own API
server on 6443 from the pod range on `cni0`, pod to pod is forwarded, and
a pod reaches the other members' API servers. Pods' egress to anything
else is NetworkPolicies' (M5.13).

*Amended 2026-12-31 (block podbridge, roadmap M5.157; attack-r26's T1 to
T5):* what held a pod to its own addresses before -- a rule of `iifname
"veth*"` holding a frame's source to the member's own subnet, the strict
reverse-path check excepting the `veth` ports, and `atomos-node
cluster-pods` writing the subnet into the set `pods_own` -- matched no
pod's packet: `br_netfilter` hands a bridged frame to the IPv4 hooks with
the bridge `cni0` as its interface, never its port (measured: 0 packets on
`veth*`, every one on `cni0`), so a pod could send as another pod or
member, answer ARP for another pod or the gateway, teach the bridge
another pod's hardware address, and pass a forged source in a frame tagged
with VLAN 0. All of that is gone. In its place the firewall writes a table
of the `bridge` family beside `inet atomos`, loaded with it
(`/etc/atomos/pod-ports.nft`; the firewall's [bridged
frames](../modules/firewall.md)): on each port of `cni0`, at the bridge's
prerouting and input hooks, only IPv4 and ARP pass, and each frame is held
by one set keyed `port . hardware address . IPv4 address` -- an IPv4 frame
by its Ethernet and IPv4 source, an ARP frame by its Ethernet source and
its sender's hardware and IPv4 address, so no port says the gateway's
address. The CNI plugin `atomos-pod-ports`, last in k3s's chain
([above](#what-k3s-is-told)), records each pair, and every load of the
table includes the plugin's files again -- each load under the lock of the
pods' directory the plugin's every change holds (`flock(2)`;
`nftables.service`'s start and reload by a drop-in of their own, which
makes the directory the unit's runtime directory, root's alone, so that no
other user can hold it), since `nft -f` reads the files before it commits,
and a change between the two would be lost with the old table (the block's
reviews, 2026-12-31). A frame to one of 802.1D's reserved group addresses
that the bridge hands up on the port itself never meets the bridge's
hooks; the strict reverse-path check, no longer excepting any port, drops
it (measured, 36 of 36).

*Amended 2026-12-31 (the same block; attack-r26's T2):* the member
masquerades its pods' connections as its own, and each other member admits
600 new connections a minute, 200 at once, from the member's address
(`CLUSTER_OVER_TCP`): a pod flooding another member's API server took the
member's own share (attack-r26: 5 of 20 of the member's connections made).
A chain `pods_share` of the forward hook, at priority 10 -- after the
forward chain and kube-router's policies, so that what they refuse counts
nothing -- holds the pods' new connections to the other members' API
servers to 60 a minute, 20 at once, from each pod, and 300 a minute, 100 at
once, from all of them together
(`atomos_config::openings::PODS_TO_A_SERVER`): the other half of what each
member admits is the member's own (measured in the lab: 20 of 20 of the
member's connections made during a pod's flood, another pod 10 of 10). Half
is the member's as its own reconnects allow, measured on the cluster's QEMU
test with every SYN counted at both ends (the block's review, 2026-12-31):
at most 7 SYNs in ten seconds from a member to a server that started again,
4 from a member started again to a server it did not join through, 1 each
way after a restart of k3s (`MEMBER_RECONNECTS`); the pods' own watches are
measured once pods run (roadmap M5.9).

### The claims

`k3s:release` (the binary's SHA-256 the pinned one; level 2),
`k3s:memory` (k3s's own processes took no more memory at their peak than
the requirements' minimum for it, the peak said: a claim kind of its own,
`memory-peak`, which asks systemd for the unit's `MemoryPeak` -- amended
2026-12-25: the same reader as testd's memory line, one source for both,
and systemd keeps the peak of a unit that has ended, whose control group
and its `memory.peak` are gone -- and since 2026-12-26 its subgroup's,
`supervisor`: the kernel's `memory.peak` of it in the control group
systemd says is the unit's, which systemd keeps no property of, the pods
beside it not counted, [above](#the-workloads-layer-below-the-base)),
`k3s:running`, `k3s:ready` (`/readyz` of the API server answers),
`k3s:node` (this member's node `Ready`; level 4), `k3s:voters` (every
member a node with the etcd role), `k3s:tls/api`, `k3s:tls/kubelet`,
`k3s:tls/etcd` and `k3s:tls/etcd_peers` (each listener at TLS 1.3 by the
hybrid `X25519MLKEM768` agreement, verified by the authority that issued
its certificate, and TLS 1.2 refused -- to etcd's, a client that shows its
certificate, so that the refusal is the version's), `k3s:below_the_base`
([above](#the-workloads-layer-below-the-base)), `k3s:granted_devices`
(since 2026-12-26: a device granted to a running container as KubeVirt's
`virt-handler` grants a hotplugged volume stays opened after a reload of
systemd, an update of the container's resources by runc, a property set
on the workload's slice, a unit run in it and a restart of k3s;
[above](#the-workloads-layer-below-the-base)), `k3s:started` (how k3s
started at this boot, read back from the journal: the authorities laid
down and how it joined), `k3s:with_its_authorities` (the authorities laid
down, started once the vault's gate had passed, and k3s begun after them;
broken by a credential the keyring gives nothing for, where k3s's start
has to fail at once and stay down, the failed start naming the credential
-- amended 2026-12-27), `k3s:apart_from_the_start` (an attack that takes
the voter: `multi-user.target` and `boot-complete.target` ordered after
no k3s, and a target that wants k3s, as `multi-user.target` does, reached
before k3s answers; broken by giving k3s its default dependencies back --
amended 2026-12-27), `k3s:pod_security_labels`
([above](#professional-operation-kubevirt-on-the-container-host)),
`k3s:workload_objects` ([below](#a-workloads-objects-amended-2026-12-25)),
`k3s:pod_ports` and `k3s:pods_share` (amended 2026-12-31, in place of
`k3s:pod_sources`: a pod made by k3s's own chain sends and answers ARP as
itself, also after the firewall is loaded again, and each forgery of
attack-r26 is dropped at the bridge, by its counter -- broken by the
bridge's table taken away; the member's own connections to another
member's API server all made while a pod floods it -- broken by the pods'
share taken out);
`hardening:<key>` for each kernel setting the kubelet needs. The breaker
of the cluster's claims stops k3s and starts it again; each policy's
binds it to warn alone and to refuse again; the granted
devices' puts k3s back on systemd's driver, under which the grant is lost,
and takes that away again. `atomos test` boots every other member beside the machine it tests,
and its disturbance `member` stops another member where it is for a minute
and asks every claim while it is gone: three servers keep their quorum
with two. The QEMU test (`a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone`)
tests the second member, which joins the founder: the founder is the one
taken away, every claim is broken and mended -- k3s started again from
its data each time -- and the member is rebooted, starting again from
etcd's data with its authorities as the vault holds them.

*Amended 2026-12-26 (block quorumfirst, the coordinator's ruling on
landmends' find):* **a claim or a breaker takes this server's voter only
while the other voters keep the quorum without it.** The cluster's QEMU
run of 2026-12-26 lost its quorum when a member killed its k3s
(`k3s:below_the_base`) while one other voter stood beside it, the third
not joined yet: the founder's k3s exited as its leader election was lost,
and what followed was red by chance. So the claim or breaker says it
takes the voter -- by its own declaration, never by a list of names: an
attack on a member, every one of which freezes, kills or starves the
workload k3s runs in (decision 0152), the breakers that stop k3s or
start it again, and every breaker of commands of the network the
cluster speaks on, which can cut this server off from the other voters as
surely (the coordinator's ruling on the block's review, derived from the
cluster's network) -- and the test daemon asks etcd itself, never
Kubernetes, whose `Ready` node says nothing of its etcd member: the
member on the server, at the listener k3s gives etcd's HTTP clients on
the loopback (2382; the client port, 2379, serves gRPC alone), for its
member list, each member a voter or a learner, and for the other voters
its raft streams reach, as its metrics say (`etcd_network_active_peers`,
which etcd takes back once a stream fails). Of `V` voters, the others
are taken to keep the quorum without this one where this member reaches
more than half of `V` of them -- its own view, which says nothing of
whether the others reach each other: the most an HTTP client on the
server can ask, another member's HTTP listener being its own loopback's;
a server that is no voter,
or one with no other member beside it, takes nothing from anybody.
Without the quorum it does not take: it asks again for as long as a start
of k3s takes -- four minutes, the attack round's bound, which brings a
voter that was stopped or killed back and makes a member that joins a
voter -- and where that ends it fails, saying how many of how many voters
answered, and why each voter it did not count was not. It never passes
by being left out. A wait that ended so makes the next look once only,
until a look finds the quorum kept again: one wait a boot, not one an
attack. The coordinator confirmed this on the block's review: a voter
gone for longer than one start of k3s is a red already said, with its
reasons; a wait of four minutes for each claim after it would say nothing
more, and would outlast the bounds the daemon and `atomos test` give a
round -- so the claims after it fail at once, honestly, saying that the
quorum was not whole and when the wait for it ended. Where this server's own etcd takes no connection, at its HTTP
listener nor at its client port -- k3s stopped by the breaker whose claim
is then asked -- its voter is down already, and taking it takes nothing
more. The round `atomos test` asks while
another member is stopped is a round on the daemon's line, which makes
no attack (decision 0152), so it asks nothing that takes a further
voter; once the member goes on, `atomos test` asks the daemon whether
the quorum is whole again (`quorum`) before it does anything else to the
machine -- a reboot stops k3s too -- and the start after it asks them,
in its attack round. Two members that asked at once could each find the
others keeping the quorum and both take theirs: only the machine under
test makes attacks or breaks claims (decision 0152), so no two do yet;
a test that attacks two members at once has to take turns first. The
harness's reset of a machine takes its voter without asking: the cluster's
test leaves it out, and a test that asks it of a member has to ask
`quorum` first (roadmap M5.242, not done). What atomos itself does to a
member -- a version pushed by `atomos publish`, which restarts it, its
mark of good waiting for no voter -- is held to no such rule yet: a
defect a person's real cluster can meet, two members published to one
after the other ending the quorum and every server's k3s with it;
roadmap M5.244.

*Amended 2026-12-27 (train O's move onto train R, the coordinator's
ruling on the two designs of `k3s:controllers`):* **a check only looks;
what takes a voter says so and is asked while the quorum holds.** The
block that brought `k3s:controllers` (cgroupwriter, 2026-12-25) had the
claim's check restart k3s itself, to ask the kubelet's root after a
restart -- a plain check that took this server's voter unsaid, which the
rule above forbids. The claim now asks the kernel's requirement, systemd's
delegation after a `daemon-reload`, the kubelet's root and the kubelet's
answer on the running k3s, and restarts nothing. What it asked after a
restart is asked where k3s restarts: the breaker of every claim of the
running cluster stops k3s and starts it again, and the round's reboot
starts the machine again; `k3s:controllers` comes after the running
cluster's claims, so the breaking run asks it after each of their
breakers has started k3s again, and the round after the reboot asks it
with every claim. Its breaker, a drop-in of `Delegate=no` and a reload,
leaves k3s running, and taking the drop-in away makes the claim hold
again without a start of k3s, so the breaker takes nothing either. The
test of a member's claims reads every plain check's command and every
plain breaker's commands -- the check's own words where it is one
command, a shell's script split as the shell splits it -- and refuses
any that stops, starts again, freezes or kills k3s's unit without
saying it takes the voter; the claim as it was is its red case.

### A workload's objects (amended 2026-12-25)

Roadmap M5.88 (the block `podconfine1`; research `platform-services.md`
§7.1's admission row; Q-396, no hand-written manifests): every object of
a workload is to be atomos's to write, from the project's lines, through
one applier -- k3s's deploy controller, which applies the manifests
`atomos-node cluster-join` lays; the derivation that writes them is
M5.87's part 2 -- and a second `ValidatingAdmissionPolicy` beside the
labels' one, `atomos-workload-objects`, bound with
`validationActions: [Deny]` and `failurePolicy: Fail`, holds every other
requester to that:

- **A workload's namespace** is one the applier made, told by the label
  Kubernetes recommends for the tool that manages an object,
  `app.kubernetes.io/managed-by: atomos`, which the derivation is to give
  every object it writes (M5.87). Its create, update and delete -- with
  the label on the new object or the old one, so that nobody takes the
  label away or deletes a workload's namespace with its claims, and
  through its `status` and `finalize` too, which carry its labels (as the
  labels' policy found, above) -- are refused to every requester not on
  the list.
- **Inside one,** a create, an update or a delete of a kind the applier
  writes -- `Deployment`, `StatefulSet`, `Service`, `ConfigMap`, `Secret`,
  `PersistentVolumeClaim`, `ServiceAccount`, `Role`, `RoleBinding`,
  `NetworkPolicy` (`atomos_config::workload::admission::Applied`, the one
  list the policy is built from) -- is refused to every requester not on
  the list, naming the requester, the operation and the object.
- **The list** (`REQUESTERS`), each with its reason in the shipped file,
  each a writer the API server's audit records or the policy's own
  partition showed in a workload's namespace
  ([measurement 0400](../measurements/0400-workloads-confined-in-k3s.md),
  runs 4 and 6):
  the applier, `system:k3s-supervisor`, the client certificate k3s
  issues to its own controllers; every member of
  `system:serviceaccounts:kube-system` asking with a credential no pod
  holds -- the controller manager's controllers, each of which k3s runs
  as an account of its own with a token bound to no pod: the namespace
  controller emptying a withdrawn namespace, the root certificate's
  publisher (`kube-root-ca.crt`), the service account controller
  (`default`), the garbage collector, the volume binder and protection
  controllers, the StatefulSet controller's claims; a token bound to a
  pod carries the pod's name (`authentication.kubernetes.io/pod-name`),
  so that a pod later run in `kube-system` with its token as a pod is
  given one does not ask as the controllers do (but see what it does not
  claim); and the scheduler, `system:kube-scheduler`, which
  names the node a claim of a class that waits for its first consumer is
  to be provisioned on. An operator that writes a workload's objects of
  its own (`CloudNativePG`'s, M5.9), a storage driver's provisioner that
  edits claims from a pod (45-csidriver), and CDI's controller, which
  makes a `DataVolume`'s claim in a guest's namespace
  (`system:serviceaccount:cdi:cdi-sa`; 47-kubevirt, decision 0047), are
  each added with their row, by their service account's name: until then
  a guest's `DataVolume` in a workload's namespace gets no disk.
- **Out of its match, so that the cluster works as k3s is meant to**
  (Q-550; the owner, 2026-12-23 22:41): every other subresource -- a rule
  that names a resource matches none of its subresources, so a
  controller's `status` and `scale`, `binding`, `eviction`,
  `ephemeralcontainers`, `exec`, `log` and `portforward` are never asked
  -- and every kind the applier does not write, among them what
  controllers derive (Pods, `ReplicaSets`, `EndpointSlices`, Events,
  Leases) and an operator's own kinds; and every namespace without the
  label (`default`, `kube-system`, an operator's own, one an
  administrator made).
- **What it does not claim:** an object of a kind the applier does not
  write -- a Pod, a Job, a `CronJob`, a `DaemonSet`, a `ReplicaSet`, an
  `Ingress`, a `PodDisruptionBudget` -- is admitted into a workload's
  namespace from whoever Pod Security admits it from, and may mount the
  namespace's Secrets: the policy holds the kinds atomos writes, not every
  kind. And the cluster's administration may still remove the policy, or
  ask as a requester of the list by impersonation, or make a token of a
  `kube-system` account bound to no pod; and a pod of `kube-system` that
  mounts a service account's legacy token (a Secret of the
  `kubernetes.io/service-account-token` type) or a token bound to a
  Secret carries no pod's name either, and asks as the controllers do --
  an operator installed into `kube-system` so could write a workload's
  objects (part 2 may name the controllers' accounts one by one from
  measurement 0400's audit table instead of their group); the policy keeps a hand-written
  object of those kinds out on the ordinary paths -- `kubectl apply`,
  `edit`, `label` or `delete` by an administrator, a workload's own
  service account, an operator nobody named -- not against an
  administrator who sets out to bypass it.
- **Refused, and what to do instead** (the coordinator's ruling on the
  block's review, 2026-12-25): an update of a workload's Deployment or
  `StatefulSet` by hand is refused like any other -- `kubectl rollout
  restart`, `rollout undo`, `set image`, `set env` and `annotate` each
  change the object itself, not a subresource -- since a change by hand
  is one the applier never reconciles and the next publish undoes. The
  refusal says the way that is the administrator's: "a workload's objects
  are written by atomos alone: change the project and publish it". A
  scale, an eviction, `exec`, `logs` and `debug` stay the administrator's.
- **A changed secret restarts what reads it, without a hand** -- which is
  what `rollout restart` is otherwise used for. The applier does not do
  that today: on this base no applier writes a workload's objects at all,
  and the one in flight (M5.87's part 2, 47-workloadcore) writes a
  namespace and a Deployment and no Secret, with no hash of a Secret in
  the pod's template. It is part 2's first item (M5.88, 47-podconfine):
  every Secret and ConfigMap a pod reads hashed into its template's
  annotations, so that a changed one is a changed template and the
  Deployment rolls its pods through the applier.

The image ships it at `/etc/rancher/k3s/workload-objects.yaml`;
`atomos-node cluster-join` lays it at every start at
`server/manifests/atomos-workload-objects.yaml`. Claimed:
`k3s:workload_objects` asks the API server as an administrator
(`system:admin`, k3s's own client) and as the applier (by impersonation,
which the administrator may), in a namespace of the member's own the
claim makes as the applier and takes away however it ends: refused, each
with the requester, the object and the policy's reason -- an
administrator's namespace labelled as a workload's, an administrator's
Deployment into one, the applier's Deployment deleted by an
administrator, the label taken away by a label and through `status`, the
namespace's delete, a workload's own service account's ConfigMap;
admitted -- the applier's namespace and Deployment (of no copies), the
ReplicaSet its controller makes, an administrator's scale of it, a
`kube-system` controller's ConfigMap, and an administrator's Deployment
into `default`. Every request but the
applier's is asked with `--dry-run=server`. Broken as the labels' policy
is.

*Amended 2026-12-26 (block publishquorum, roadmap M5.244, the
coordinator's ruling):* **a server restarts into a version only while
the other voters keep the quorum without it, and the machine itself
decides** -- two administrators publishing from two shells do not know of
each other, so nothing beside the cluster can. The test daemon's reader of
etcd moved into a crate the image ships, `atomos-etcd`, the one reader for
the daemon and the updater, which asks over the one HTTPS client under the
policy its register holds for it (`atomos_https::policy::QUORUM`). On a server of a site's cluster the writer of
a slot, once it wrote a version, asks the administrator's word on the
quorum (the push protocol's `quorum` file) and leaves its reason to
restart; its success starts `atomos-update-admission.service`, not the
reboot. The admission asks its own member, one question at a time: where
its etcd takes no connection for all of its wait -- k3s may be starting
again -- its voter is down and it is admitted; where it is no voter or alone it takes none; else it takes
**the cluster's turn**, then asks whether the others keep the quorum
without it. Waiting is bounded by one start of k3s, four minutes, saying
what it waits for in a standing the report carries; then it is admitted,
and its success starts the reboot, or it gives the turn back and fails,
saying the counts and what to do. Nothing is half done: the version stays
written, never started, and the writer takes it again at the next push
without writing it anew. **The trial's start again** into the version
before -- a boot that did not complete, decided on the machine alone
(decision 0067) -- is admitted the same way: the reason the fallback
leaves starts the admission too (amended 2026-12-28, roadmap M9.103:
through `atomos-update-trial-restart.target`, which a path unit on the
reason reaches, never through the fallback's success, which systemd 257
may count before the reason is left; a reload starts the target anew,
and an admission that refused is asked again then -- the coordinator's
word, 2026-12-28: an admission refused is asked again at every reload
while its reason stands, so a failed trial leaves as soon as the quorum
allows; bounded in rate, and one line in the journal a change, not one
an ask -- built on the coordinator's ruling of 2026-12-29: the admission
reads the standing it left, never the journal; a refusal there with no
reason left since makes the run an ask again, which says no wait on the
way and its end only where it is not the standing it found; and its unit
starts at most five times within four minutes, one start of k3s
(`StartLimitBurst=5`, `StartLimitIntervalSec=240`), a limit a storm of
reloads meets, where systemd refuses the start and nothing is given up --
no `StartLimitAction=`, the reason kept, and the first start after the
four minutes, a reload's or a push's, asks again), so that no restart of
atomos's takes a second
voter (the review of 2026-12-26 found a trial started out of, after its
turn lapsed and another server was admitted, the one restart nothing
asked). At every start of the server, once k3s started,
`atomos-update-renewal.service` puts the turn again, compared on this
member's own value, under a lease granted then, where this member holds
it -- it restarted on it -- so that the turn outlasts its trial and its
rejoin however long the start took. Once the boot is marked good --
a version on trial may still be started out of, and holds the turn until
it is not -- `atomos-update-rejoin.service` gives the turn back once this
member is back and the quorum whole, and says which; a boot that does
not complete gives nothing back. The rejoin has none of systemd's default
dependencies, which would order `multi-user.target` after it and so after
`boot-complete.target`, a cycle with the boot's check of failed units on
every counted start. Each writer waits for a rejoin still running, so
that the rejoin never gives back the turn a push's admission takes; the
admission itself waits for nothing of the cluster's, as a boot that hangs
is started out of through it. `atomos publish`
reads both from the report: a restart held is its failure, with the same
counts; and it pushes the next hop, or ends so that the next server may be
published to, only once the machine says it is back with the quorum
whole, within a quarter of an hour, or fails saying how it stood last.

**The turn** is one key of the cluster's etcd, `/atomos/voters/turn`,
taken by a transaction that puts it only where it is absent, its value
the taker's member ID, and given back by one that deletes it only where it
still holds that ID. etcd orders every transaction through raft, one
order all members agree on (its API's linearizability): of two members
that ask at the same moment, exactly one puts the key and the other is
told whose it is -- never a wait by chance. Asking the standing alone
could not decide it: two members that look at once each find the others
reached. Taking the turn comes before judging the standing, so the
standing read is one no other admission is changing. An admission counts
this server's voter down -- a restart that takes nothing more -- only
where its etcd took no connection at every look of its wait: a look that
found it answering, and k3s restarting at the last, is no voter down.
Its proof is the model in `crates/atomos-etcd/tests/turns.rs`: three
voters, two publications, every interleaving of their questions, stops
and starts, renewals and trials ending either way, breadth first,
holding that at most one voter is ever away; and its two breakers -- the
same model with a turn every taker wins, and with the trial's start again
not admitted -- each of which finds two voters away. The turn lives
under a lease of half an hour, so that a member that never comes back
holds it no longer. The model lets it lapse at any step but these: while
the admission that put it runs, between that admission and its machine's
stop -- minutes -- and while its holder is stopped but not yet marked away
by the others' streams, which etcd does within five seconds; no lease of
any length could do without them, as a turn that lapses while its holder
decides, or before the others see it gone, lets another decide the same. Everywhere else a lapse -- a start slower than the half hour, a
renewal missed -- loses nothing: a member away is read as away, and its
start out of a trial is itself admitted.

**What reads k3s's client certificate, and why it may.** The admission,
the renewal and the rejoin are handed k3s's client of etcd -- the cluster's
authority, the client's certificate and its key, under
`/var/lib/rancher/k3s/server/tls/etcd/` -- as credentials systemd reads,
as PID 1, into each unit's own memory (`LoadCredential=`, empty where k3s
has not made them yet). The units run as an account of their own,
`atomos-quorum` -- it keeps how each stands past its run, for the report,
which a user of the moment may not (CONTRIBUTING §12b) -- reach the
loopback alone and read no other file of k3s's. It is the least that
asks etcd as a member does: etcd's gateway on the loopback takes a client
by that certificate alone, and the same files are what the test daemon
already asks with. No new privilege is granted beyond this read.

**The force.** `atomos publish --risk-quorum` hands the writer the
word `risked`: the restart is admitted without waiting -- the turn taken
at once where it is free, so that another server's admission still waits
for this one -- and the option's
help says what is lost -- while the server starts, the cluster may lose
its quorum, no object of Kubernetes changes and no lease or election
holds, and a second server away at once loses it for certain.

**A later drain** (M16.9) takes the same turn: `atomos_etcd::turn`'s
admission and rejoin are the steps any taking of a voter asks, a drain's
among them. The test daemon still judges the standing alone and takes no
turn: only the machine under test attacks (decision 0152), and a test
that publishes beside an attack is not written.

**What is still to come.** The end-to-end test the ruling asks for --
three servers booted under QEMU, two published at once, the cluster
answering throughout, with its breaker -- is not written: no test boots
cluster members outside `atomos test`, whose network switch is its own,
and the cluster's fixture has no administrators to publish. It is roadmap
M5.249. Until it runs, what is proven is the model, the units' text, and
each side's tests over stand-ins of etcd and of the machine.

### The hardware

k3s's own figure for a server with embedded etcd is 2 GiB of memory and
2 cores, 4 GiB and 4 cores for a small workload. The requirements record
(Q-505) carries the containers' contribution beside the system's
gibibyte: k3s's highest measured peak, 669 MiB at the founder's first
start, and a quarter of a gibibyte, in quarters -- **1 GiB and 2 cores at
the least, twice that recommended**
([measurement 0136](../measurements/0136-a-k3s-server-s-memory.md)). With
the system's gibibyte a member needs 2 GiB at the least, k3s's own figure;
`k3s:memory` holds every boot to it, so that a release that takes more is
seen before it is shipped.

## Departures from the brief

- **"Certificates from the project CA":** the cluster's authorities come
  from the project's vault and are made by atomos, but are not signed by
  the project's internal CA -- its name constraints exclude
  `kubernetes.default.svc` and the service range, and a client CA that
  signs device certificates would let every device log in to the API
  server (M18.13). Q-550 asks the owner to confirm.
- **"Signature-checked" (0047):** k3s publishes no signature. The pin in
  the code is the verification, held by the download's one path; a
  release's provenance attestation, where k3s publishes one, is the place
  a check would go.
- **Traefik "as k3s ships it" (0047)** is not run: it is a Helm chart
  pulling images by tag, which 0047's own supply-chain rule refuses.

## Consequences

- A project names its cluster's members in its site, and gets k3s, its
  dataset, its authorities, the openings, the kernel's settings and the
  claims from that one list.
- No pod runs until the cluster's images are built (M5.9): every row that
  runs a workload builds on that, not on this.
- The container host is the one unit of root that keeps running and
  reaches the network; `atomos audit` names it, its exception written in
  the unit.

## Limitations

- **Pod networking is not exercised**: with no image, no pod runs, so
  flannel's tunnels, the pod rules of the firewall and the cluster's
  resolver are written and untested until M5.9.
- **Agents** (workers that are not voters) are M16.5's; until they exist a
  cluster has seven servers at the most.
- **IPv4 only:** `atomos-node cluster-join` and the members' fixed
  addresses take IPv4 alone, as atomos's networks are (Q-570); a cluster
  on IPv6 alone is an open row of the roadmap.
- **The layers' own mechanism** (decision 0152) is built beside this one
  (block layersintake2); k3s stands in it as [above](#the-workloads-layer-below-the-base) says.
- **etcd on ZFS** runs with ZFS's defaults for the dataset; the record
  size and `logbias` for etcd's write pattern are M19's to measure.
- **The founder's double fault** [above](#how-a-member-starts).
- **etcd's encryption key** is k3s's own, on the member's encrypted pool
  ([above](#what-k3s-is-told), amended 2026-12-30): root on a member reads
  it, as it reads everything of the cluster
  ([above](#what-one-members-root-holds)).

## Noted 2026-12-28: a restart for its voter down can take a second voter

"No restart of atomos's takes a second voter" and the model's "at most one
voter is ever away" (*Amended 2026-12-26* above) do not hold for every
schedule. The model check of the turn with time and faults,
`crates/atomos-etcd/tests/model.rs` (roadmap M0.139, amended 2026-12-28),
found the rule that admits a server whose own etcd took no connection at
every look of its wait taking a voter the cluster counts: nothing holds
k3s stopped after the last look, so where it answers again before the
machine is back, another server holding the turn sees that voter reached,
is admitted, and stops while the first starts -- two of three voters
away. `tests/turns.rs` follows the questions' orders without time and
with every member's etcd answering, and so never meets the rule. The
schedule is
written out in `docs/specification/updates.md` ("Known violation"),
against REQ-UPDATE-248 and REQ-UPDATE-249. Its mending, roadmap M5.274,
is ruled (the coordinator, 2026-12-28): k3s held stopped from the
admission's last look until the machine stops, for every restart that
counts its own voter down. Until it lands the model passes over this one
case, counts it, and holds that the unmended rule breaks one restart at a
time.
