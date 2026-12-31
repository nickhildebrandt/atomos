# k3s

## Summary

A member of a site's Kubernetes cluster runs k3s as a server: its API
server, its controllers and a voter of the cluster's embedded etcd, on
every machine the site's `cluster` block names and on no other (roadmap
M5.1, [decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md)).
One server, or three to seven -- an even number said to add no fault
tolerance, more than seven refused until agents exist (M16.5) -- and any
machine of the site may be one, a router too (Q-622); k3s and its pods
run in the workload's layer, below the machine's own services (decision
0152's rule). The first named founds the cluster and the
others join it, in whatever order they boot. Its certificate authorities
are the site's own, kept in the project's vault and laid down before
k3s's first start. Every member holds them whole, with the service
accounts' key, the token and k3s's own key of the Secrets in etcd, so
root on one member holds the cluster until their rotation (roadmap
M5.217) is built ([decision 0148, "What one
member's root holds"](../decisions/0148-k3s-the-cluster-of-a-site.md#what-one-members-root-holds)).

```text
  the project's vault                 atomos-k3s-authorities.service     k3s.service
  entry k3s_<site>: five CAs,  --->   root, no network: lays the   --->  ExecStartPre: atomos-node cluster-join
  the service key, the token          files down under server/tls,       (restart / join a member that answers /
  (keyring credential)                the token in /run/atomos-k3s        found where the pool's record says never)
                                                                          -> config.yaml.d/50-joined.yaml,
                                                                          the kubelet's reservations -> 40-reserved.yaml
                                                                          then k3s server, etcd on the pool,
                                                                          in workload.slice below the base
```

What the build writes for a member:

- **k3s**, `/usr/bin/k3s`: the upstream binary of v1.37.4+k3s1, held to
  the SHA-256 written in the code by the download's own pin, which the
  lock list is held to as well.
- **Its configuration**, `/etc/rancher/k3s/config.yaml`, with the audit
  policy, the admission configuration and an empty `registries.yaml` beside
  it; `/etc/rancher/k3s/config.yaml.d` a link into memory, where the start
  writes how it joins.
- **The pods' resolver file**, `/etc/rancher/k3s/resolv.conf`, which the
  kubelet is told of (`resolv-conf`; roadmap M5.245): the member's own
  resolver on its address on the cluster's network, where it runs one, and
  no name server where it runs none. Where it runs one, its
  [Unbound](unbound.md) answers there the pods' range and the member
  itself, in `/etc/unbound/atomos.d/20-pods.conf` (where the member serves
  that network, the network's own file binds the address and answers the
  member), and the firewall lets the pods' questions in from their bridge.
- **Three units** through [`systemd-unit`](systemd-unit.md):
  `atomos-k3s-authorities.service`, after the vault's gate and run once,
  `k3s.service`, which requires it and which no start of the machine
  waits for (decision 0148, amended 2026-12-27), and
  `atomos-pod-tasks.service` -- `atomos-node cluster-tasks`, which says
  each pod that reaches its bound of tasks by name (below). k3s and its
  authorities' unit start only where the cluster's dataset is mounted
  (`ConditionPathIsMountPoint=/var/lib/rancher/k3s`, the unit module's one
  rule for what keeps its state on a dataset a key opens): where its key
  was not loaded at this start -- the vault or the early key shut, for any
  cause -- both are skipped, never failed, rather than k3s starting on an
  empty directory in memory without its authorities (Q-499, attack-r21).
- **The keyring's table** for it: the authorities' unit given the site's
  entry `k3s_<site>`, and nothing else.
- **The workloads' objects**, `/etc/rancher/k3s/workloads.yaml`: a
  namespace, a Deployment with no count of its own and a
  `HorizontalPodAutoscaler` between its fewest and its most copies for each
  workload the cluster runs ([decision 0431](../decisions/0431-an-application-s-copies-follow-its-load.md):
  by the copies' processor and memory use once k3s's metrics server runs,
  which comes with the cluster's images, roadmap M5.9, and until then
  within the bounds alone), and a `PodDisruptionBudget`, its pods spread
  over the members and tolerating a lost member for 30 s as its set asks
  (roadmap M5.12),
  derived from its lines (roadmap M5.87; [the workloads](../../manual/src/concepts/workloads.md)),
  the file with no object where the project declares none; laid by
  `atomos-node cluster-join` at every start as
  `server/manifests/atomos-workloads.yaml`, beside the policy.
- **A dataset** of the member's pool, `atomos-k3s` at
  `/var/lib/rancher/k3s`, root's alone, in the early key's domain, with
  1 GiB reserved ([storage](storage.md)); `/etc/rancher/node`, where k3s
  keeps its node's password, a link into it.

### The sites' agreement group

**Not laid yet.** One switch (`atomos_config::project::sitesgroup::LAID`)
is off until the sites' authorities issue the members' peer and client
certificates and the lists of the withdrawn ones (48-sitescertificates):
the seats are worked out and told each machine, and the build lays
nothing of them -- an image carries nothing that cannot start. What
follows is what a seat lays once the switch is on.

The module's second step lays a seat of the sites' agreement group on a
machine that holds one, a member of a k3s or not -- its own step of the
cluster's module, as a new module does not begin its life in the legacy
form `ci/legacy-modules.tsv` only takes away (its own module once modules
declare their work, roadmap M3.297): one etcd group per project that has
a management plane, one voting member per site, never part of a k3s
(roadmap M5.30, [decision 0081](../decisions/0081-the-site-switch-by-majority.md)
as amended 2026-12-31; D-20261229-2152-7). It holds a closed list -- the
admission register's acts, its voter set, the store writers' records and
the claim records -- and nothing of a person's. A project without a plane
has no group.

Where the seats are is said once, as the project is assembled
(`atomos_config::project::sitesgroup`):

- a site's **member** on its router -- of a router pair, the first
  member -- else on the machine that holds the project's plane, else on
  the site's cluster's server the plane's order ranks first, else on the
  first of the site's machines by that order;
- a site's **learner** beside it wherever the site has a second router or
  server: the pair's partner, else the first other by the same order. A
  learner never votes; it becomes its site's member only by voter-set
  changes, in the order the loss allows (below);
- an **atomos guest** -- its endorsement key new at every start -- never
  the member: the next machine that is none is (of a pair whose first
  member is a guest, its partner), and the guest may be the learner, which
  no voter-set change may make the member. No configuration marks a guest
  yet: the mark is M11.18's, which carries it into the seat's settings so
  that a takeover refuses a guest learner.

A seat's machine has a pool, to keep the seat's state in, and a static
address, by which the other sites name it. Once the switch is on,
`atomos validate` refuses, by the site's name, a site whose seat would be
lost: none of its machines that could hold a seat (any but one of many
instances or one with a desktop session) with a pool, or a machine seated,
its member's or its learner's, reached at no static address.

```text
  atomos-sites-anchor.service      atomos-sites-start.service            atomos-sites-member.service
  the member's account, the TPM -> atomos-node sites-member start  ->   /usr/bin/etcd <its flags>,
  in its role, no network: the     (from its data / founded / joined    EnvironmentFile= the start's
  state held to its counter        as a learner by rule 4's one         file, read-only; Type=notify
  (NvIndex::MemberAnchor)          proposer; timings from the round
                                   trip), at every start of etcd,
                                   laid typed in start.env
```

What the build writes on a machine that holds a seat:

- **etcd**, `/usr/bin/etcd`: the program of etcd's release v3.7.4 -- the
  release k3s v1.37.4+k3s1 embeds, so one line of etcd's code runs in
  atomos -- taken from the publisher's `etcd-v3.7.4-linux-amd64.tar.gz`,
  the archive held to its SHA-256 and size before any of it is read and the
  program in it to its own. The line's recipe `etcd` builds the same release
  from its signed tag; the image takes the publisher's program until images
  are laid from recipes (roadmap M24.19).
- **The seats**, `/usr/lib/atomos/sites-member/settings`: the machine's
  name and every seat of the project, with its static addresses from the
  signed version -- never a name the group's own sites serve.
- **Its account**, `atomos-sites-member`, whose its data are.
- **Its state**, `/var/lib/atomos-sites-member`: a place of the state model
  on the machine's own pool ([decision 0094](../decisions/0094-one-state-model.md)
  as amended 2026-12-31), etcd's data below it and the anchor's record
  beside them.
- **Its units**: the anchor, the start and etcd -- and on a member's
  seat the promotion, run once etcd is ready (below).

Its ports:

| Port | Protocol | From | What |
| --- | --- | --- | --- |
| 2385 | TCP | the other seats alone | etcd's clients: the start's questions, rule 4's status of every member |
| 2386 | TCP | the other seats alone | etcd's peers |

Over a link between the sites whose other end holds a seat, from that end's
address on the link; on a network another seat has an address on, from that
address. Both at TLS 1.3, a certificate of the sites' authorities asked of
every client and peer, and the peers' and the clients' revocation lists
read (`--peer-crl-file`, `--client-crl-file`).

The anchor runs as the member's account with the TPM in its role
(`TpmRole::SitesAnchor`) and no network; etcd runs as the same account with
the network and no TPM. Neither runs as root.

#### Starting, joining, losing a member

- **The anchor** (`atomos-node sites-member anchor`), once a boot before
  etcd: the member's state held to its NV counter through the one holder of
  every anchor (`atomos_tpm::anchor::Anchor::MEMBER`); the count raised only
  once the record of the step is durable, and a cut with the record present
  completing the step at the next start (K23). A state older than its
  counter does not start: the member is readmitted, never let back by a
  retry.
- **The start** (`atomos-node sites-member start`): from its data where it
  has them -- with too few members up it waits for its majority, which it
  says to the journal and in the record it lays for the machine's
  status (`/run/atomos-sites-member/standing`, the start's alone:
  whether it waits now is its own etcd's answer, which the reader asks),
  never `--force-new-cluster`;
  founded as a group of one where the founding call left its record;
  otherwise joined as a learner through the first other member that
  answers. Its heartbeat and election timeout from the longest median round
  trip to the other members, at least etcd's 100/1000 ms, 300/3000 ms where
  none answers.
- **The founding call** (`atomos-node sites-member found <machine>
  <voter>...`, at the register's hand-over): names the machine the group
  starts on and its voter set, is made on that machine, and is refused
  where any other seat, a member's or a learner's, answers as a member of a
  group -- with a leader or waiting for its majority -- or is not asked for
  another reason than being out of reach: never a second group.
- **Rule 4**: a voter-set change is proposed only once every member applied
  what the leader committed before it (etcd-io/raft#558), and only by the
  proposer that swapped in the group's claim -- a key holding the member
  list it was claimed over, under a lease of a minute, swapped only by a
  proposer whose list, read again, is the one it claims over -- so that two
  members proposing at once make one change, in the one place that
  proposes them (`atomos_etcd::voters::proposed`). A claim whose change is
  held, or which etcd refuses, is given back.
- **The founding's silence**: only a seat where nothing was heard -- no
  connection taken, or none in time -- counts as out of reach; a TLS
  refusal is a machine there, and refuses the founding.
- **The promotion** (`atomos-node sites-member promote`, its own unit on a
  member's seat, pulled in by each start of etcd and run once it is
  ready): nothing where its own etcd says it votes -- the founder, alone
  or not, or a member promoted --; else the member, which joined as a
  learner, promoted through the first other voter that answers -- its own
  etcd, a learner, answers no change; started again (status 75) while the
  group holds the change, etcd refuses it, the learner not caught up yet,
  or no other voter answers.
- **A member's seat taken** (`atomos-node sites-member replace <member>
  <learner> planned|unplanned`): planned, the learner promoted,
  then the member removed; unplanned with three or more sites, the member
  removed, then the learner promoted; unplanned with one or two sites, no
  change -- handed to the founding anew. Taken through the first other
  voter that answers.

## Parameters

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `sites.cluster` | block | none: the site runs no cluster | The site's Kubernetes cluster |
| `sites.cluster.machines` | list of machine names | required | The members, each a server and a voter: one, or three to seven (an even number is built and said to add no fault tolerance over the odd number below it), each `instances: one` at the site -- a router as any other -- each with a pool that holds its state and a vault. The first founds the cluster |
| `sites.cluster.advertised_on` | network name | the one network the members share at fixed addresses; where they share several, a choice, refused as `choice-not-written` with nothing recommended | The network the members know each other by -- Kubernetes's advertise address -- that etcd, the API servers and the pods' tunnels speak on. Written only where they share several at fixed addresses, and refused where they share one |

The pods' range `10.42.0.0/16`, the services' `10.43.0.0/16` and the
cluster's resolver `10.43.0.10` are atomos's standard: a network of the
project that overlaps either is refused.

## Prerequisites

- [`keyring`](keyring.md): gives the authorities' unit the cluster's
  entry.
- [`storage`](storage.md) and [`zfs`](zfs.md): the member's pool, which
  holds etcd's data.
- [`hardening`](hardening.md): the kernel's settings the kubelet requires
  and refuses to start without (`protect-kernel-defaults`), and IP
  forwarding.
- [`firewall`](firewall.md): the openings between members, and the pods'
  frames.

## Declared ports

From each other member's address alone, on the cluster's network, each
rate-limited per source and never answered to the network's scanner:

| Port | What |
| --- | --- |
| 6443/tcp | the API server and k3s's supervisor |
| 2379/tcp | etcd's clients |
| 2380/tcp | etcd's peers |
| 10250/tcp | the kubelet |
| 51820/udp | flannel's WireGuard between the members' pods |

Pods reach their own API server on 6443 from the pod range on `cni0`, and
the member's own resolver on 53/udp and 53/tcp there where the member runs
one (roadmap M5.245); a
frame from a pod's `veth` whose source is outside the member's own subnet
of the pod range is dropped. flannel gives that subnet at k3s's start; the
unit, once flannel has written `/run/flannel/subnet.env`, writes it as the
element of the set `pods_own` (`atomos-node cluster-pods`, into
`/run/atomos-k3s-pods/own.nft`) and loads it, and every load of the
ruleset includes it. Each pod's interface held to its pod's one address is
roadmap M5.157.

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-k3s-authorities`](../rights/atomos-k3s-authorities.md),
[`k3s`](../rights/k3s.md).

- **The authorities' unit** under the baseline but for root (it writes
  into k3s's data, root's), with no network and the credential alone.
- **k3s's unit** is the container host, `Exception::ContainerHost`, paired
  with `Root::ContainerHost`: the capability bounding set, the system call
  filter, `ProtectKernel*`, `ProtectControlGroups`, `RestrictNamespaces`
  and `PrivateDevices` lifted, as a container runtime makes namespaces,
  cgroups, mounts and network devices; `Delegate=cpu cpuset memory pids`
  (the kubelet's controllers, below), `KillMode=process`,
  `TimeoutStartSec=infinity` (a start waits for its cluster's quorum).
  Its control groups have one writer, k3s
  ([measurement 0408](../measurements/0408-a-granted-device-across-systemd-s-reapplying.md),
  roadmap M11.22): `UnsetEnvironment=INVOCATION_ID`, so that k3s runs
  runc and the kubelet with the control-group file system's driver, not
  systemd's; `DelegateSubgroup=supervisor` for k3s's own processes; the
  pods beside it in `kubepods`, bounded by the workload's slice's tasks
  rather than systemd's default for a service (`TasksMax=infinity`). Under systemd's driver every container is
  a scope of systemd's, whose devices systemd applies again over those
  KubeVirt's `virt-handler` grants a virtual machine's hotplugged volume
  -- measured when runc updates the container's resources, when a
  property of the scope is set, and at one of two restarts of k3s -- and
  the volume is refused from then on (kubevirt#14825). Decision 0148,
  amended 2026-12-26 by the coordinator's ruling on Q-706; its cost: an
  explicit kill of k3s's unit, or an out-of-memory kill of the whole unit,
  ends its containers, and upstream k3s's own unit uses systemd's driver.
  `NoNewPrivileges` lifted too: every container inherits it, and
  KubeVirt's privileged handler and file-capability launcher need it gone;
  each container is held to it by the restricted standard instead. No
  credential. The exception is **granted** by the owner under Q-550
  (CONTRIBUTING §15.17, 2026-12-21), and the unit says so.
- **The workload's layer** (decision 0152's rule): `Slice=workload.slice`,
  said by the unit builder for a unit that names no layer -- the
  workload's slice its weight (`CPUWeight=100`), its memory's bounds and
  its tasks -- as many processes as half of its throttle holds -- laid by
  `atomos-init` at every start; the module writes none of it itself; the
  pods below it, in k3s's own control group
  (`cgroup-root=/workload.slice/k3s.service`, their group
  `workload.slice/k3s.service/kubepods`), bounded by the kubelet to
  what is left once it keeps what is not the workload's -- the machine's
  memory less the `MemoryMax=` `atomos-init` lays over the workload's
  slice, by the same code, less what it keeps free -- and the kernel's
  tasks less the workload's slice's (`system-reserved`), k3s's own memory and tasks (`kube-reserved`) and a twentieth
  of the memory free (`eviction-hard`) -- worked out per machine at every
  start by `atomos-node cluster-join`, which also enables every
  controller k3s's group has for its own children, k3s's subgroup
  `supervisor` among them, before k3s starts (`atomos_node::supervised`),
  a write inside the unit's delegated group, so that `k3s:memory` reads
  k3s's own peak from its start.
  The kubelet and the kube-proxy, both
  in k3s's own process, give it the weight `oom-score-adj=-998` to the
  kernel's killer (`atomos_config::layers::AGENT_OOM_SCORE_ADJUST`), one
  above the base's -999 and below every pod's: by default each gives it
  -999, which a guest showed tied the agent with the base (decision 0152 §5 as amended
  2026-12-27, the coordinator's ruling of 2026-12-27). Its unit says the
  same weight (`OOMScoreAdjust=-998`), not the workload's 500: containerd,
  which k3s starts before its kubelet weighs k3s, keeps the unit's -- 500
  in a guest, before every pod -- and so stands with its agent.
  The layers' slices and floor are decision 0152's, built beside this
  module; the names are `atomos_config::layers`'s.
- **Each pod's tasks** (decision 0152 as amended 2026-12-28, roadmap
  M5.271). k3s and its pods share the workload's slice and its bound of
  tasks, and k3s bounds no pod by itself. So the kubelet keeps an eighth
  of the bound from the pods for k3s's own tasks, its process's, containerd's
  and a shim of containerd's for each pod, which grow with the pods a
  machine runs, as the bound grows with its memory
  ([measurement 0488](../measurements/0488-k3s-s-own-tasks-and-a-pod-held-to-its-bound.md);
  `kube-reserved`'s `pid`, added by `atomos-node cluster-join` to the
  memory k3s's settings reserve), and with `system-reserved` the kernel's tasks
  less the workload's bound, its pods' group holds the workload's bound
  less k3s's own. Each pod is bounded at a quarter of that, one at the
  least (`pod-max-pids`, worked out by `atomos-node cluster-join` at every
  start): a pod at its bound is refused a further process or thread by
  the kernel, and two pods at their bounds at once leave the others half
  of the pods' group (the coordinator, 2026-12-28). k3s keeps its share
  whatever the pods hold, and the kubelet runs no more pods than that
  share carries (`max-pods`, worked out by the same function): k3s holds
  27 tasks of its own and 13 more for each pod at their peaks (measurement
  0488), so a member runs as many pods as fit beside the 27 in its eighth,
  and never more than the kubelet's own most of 110 -- no voter is lost
  for a thread its own pods took. A pod past that waits for a member with
  room (`Pending`, `Too many pods`); a member's memory is known only on
  the machine, so the project's check cannot count it beforehand.

  | The machine's memory | The workload's bound | Kept for k3s | The pods' | One pod's | Pods at most |
  |---|---:|---:|---:|---:|---:|
  | 2 GiB, the least a member takes (`MemTotal` 1,980,120 kB) | 1,591 | 198 | 1,393 | 348 | 13 |
  | 4 GiB | 3,370 | 421 | 2,949 | 737 | 30 |
  | 8 GiB | 8,613 | 1,076 | 7,537 | 1,884 | 80 |
  | 16 GiB | 20,971 | 2,621 | 18,350 | 4,587 | 110 |

  `atomos-pod-tasks.service` --
  a user of the moment reaching local sockets alone (journald's: its entries
  keep their fields), in the agent's layer of the base
  -- watches every pod's group (`pids.events`) and says a pod the first
  time it finds it refused, at warning, and again where the watch starts
  again while the pod runs: the catalogue's
  `pod-tasks-bounded`, by the pod's namespace, name and identifier -- the
  name and the namespace as the kubelet writes them into the name of each
  container's log under `/var/log/containers`, beside the container's
  identifier, whose group is in the pod's; `/var/log/pods` is root's alone
  -- its bound and its refusals so far; a pod whose name cannot be read is
  said by its identifier, and why. The runtime
  catalogue's entry `pod-tasks-at-bound` judges the count, for the
  machine's status's item `applications.workloads` once it reads a member
  (roadmap M17.45).
- **The kubelet's controllers, from systemd alone** (roadmap M5.180,
  decision 0148): the kubelet refuses a root that lacks any controller of
  its list (`cpu`, `cpuset`, `hugetlb`, `memory`, `pids`) that the kernel
  has, and systemd is the one writer of the groups it made. k3s's unit is
  delegated the four controllers systemd manages, by name, and systemd
  enables them from the root down to the unit, the workload's slice among
  them. `hugetlb` is one systemd cannot delegate: a member's kernel turns
  it off (`cgroup_disable=hugetlb`, on that image's command line alone).
  No control group can then bound a pod's huge pages, so a member has
  none: `vm.nr_hugepages` and `vm.nr_overcommit_hugepages` are 0 in the
  hardening module's settings, each a claim (`hardening:vm.nr_hugepages`,
  broken by reserving a page), and no configuration can reserve one. A
  workload backed by huge pages does not run on a member until systemd
  delegates `hugetlb` or k3s's own cgroup namespace works (M11.22).
  atomos writes no control group systemd made. `k3s:controllers` asks
  four things, on the running k3s, which it never stops: that the kubelet requires
  exactly what k3s is delegated; that systemd, after a `daemon-reload`,
  reads the unit's delegation as those controllers; that the kubelet's
  root has each of them; and that the kubelet answers Ready. Each
  controller missing is named. What holds after a restart of k3s is
  asked where k3s restarts: the breaking run asks the claim after the
  running cluster's breakers have stopped and started k3s, and the round
  after the reboot asks it again (decision 0148, amended 2026-12-27).
- **The API server** at TLS 1.3 alone, profiling off, every request audited
  at metadata to the journal, every pod held to the restricted Pod
  Security Standard, and no namespace may be labelled with less -- none
  excepted, by name least of all (KubeVirt's and CDI's exception returns
  with their operators in M11, bound to their installer's identity): a `ValidatingAdmissionPolicy`
  bound to refuse, shipped at `/etc/rancher/k3s/pod-security-labels.yaml`
  and laid among k3s's manifests by `atomos-node cluster-join` at every
  start (decision 0148); no object written by hand into a workload's
  namespace -- one labelled `app.kubernetes.io/managed-by: atomos` -- a
  second `ValidatingAdmissionPolicy`, `atomos-workload-objects`, bound to
  refuse, shipped at `/etc/rancher/k3s/workload-objects.yaml` and laid
  beside the first: a create, an update or a delete of such a namespace
  (through its `status` and `finalize` too), or of a kind atomos's
  applier writes inside one, by any requester but the applier (k3s's
  deploy controller, `system:k3s-supervisor`), the controller manager's
  controllers (`system:serviceaccounts:kube-system`, with a credential no
  pod holds) and the scheduler (`system:kube-scheduler`) refused, the
  requester and the object named; every other subresource (`scale`, by
  which an autoscaler sets its Deployment's copies,
  a controller's `status`, `eviction`, `ephemeralcontainers`, `exec`,
  `log`) and every other kind -- what controllers derive, and a Pod or a
  Job written by hand too -- are never asked; an administrator's
  `kubectl rollout restart`, `rollout undo`, `set image`, `set env` or
  `annotate` of a workload's Deployment is refused, saying what to do
  instead -- change the project and publish it -- while a scale, an
  eviction, `exec`, `logs` and `debug` stay theirs (roadmap M5.88, Q-396,
  [measurement 0400](../measurements/0400-workloads-confined-in-k3s.md));
  the kubelet at TLS 1.3, and its and the controller manager's
  `FlexVolume` directory below `/var` (`/var/lib/kubelet/volumeplugins`),
  which Kubernetes makes at every start where it is not -- by default in
  the image's `/usr/libexec` (STD-STRUCT-27); secrets encrypted in etcd
  with `secretbox`; the admin kubeconfig 0600, written at every start to
  `/run/k3s/k3s.yaml` (`write-kubeconfig`), which every `k3s kubectl` of
  the module's and the claims' names (`--kubeconfig`) -- never k3s's
  default in the image's `/etc/rancher/k3s`, where k3s makes only a link
  to it at every start, a row of the state model's (STD-STRUCT-27); no
  registry asked; etcd at
  TLS 1.3 for its clients and its peers.
- **No pod created by a node** (decision 0148, "What one member's root
  holds"; attack-r65-1): a third `ValidatingAdmissionPolicy`,
  `atomos-node-pods`, bound to refuse, shipped at
  `/etc/rancher/k3s/node-pods.yaml` and laid beside the other two. It
  refuses a pod's create to every requester whose user name begins
  `system:node:`, naming the requester, the pod and why. atomos runs no
  static pod, so the one pod a node may create -- a mirror pod, bound to
  itself and owned by its own `Node` -- would be its word alone about a
  workload: in any namespace and with any labels, a workload's among them,
  and said Ready at any address, it is a ready endpoint of that workload's
  Service and a copy its disruption budget counts. It matches no
  subresource, so a node still says the status of the pods bound to it and
  evicts and deletes them. It takes away no mirror pod laid before it --
  an administrator's delete does, or the garbage collector once its `Node`
  is deleted -- so it stands before any agent joins.

### What a node writes about itself

Measured on the pinned k3s v1.37.4+k3s1 (2027-01-01; a server of its own,
`--authorization-mode=Node,RBAC`, `NodeRestriction`), by request with a
node's own kubelet certificate (`system:node:node-b`, group
`system:nodes`), as an agent's join gives one. `kubectl auth can-i
--list` shows none of it: the node authorizer resolves no rules and
`NodeRestriction` narrows after it. A member of `system:nodes` by another
name, and `system:node:<name>` without the group, are given no pod by the
cluster's roles (403): the policy reads the user name alone.

| What the node writes | The pinned k3s | Who believes it | Beyond its own business |
| --- | --- | --- | --- |
| A mirror pod: bound to itself, owned by its `Node`, any namespace, any labels, no Secret, service account or ConfigMap | Admitted (201); a pod without the annotation, bound to another node, or naming a Secret refused (403) | The `EndpointSlice` controller, so a Service's endpoints -- kube-proxy's and the edge's upstreams; a workload's autoscaler, which selects its pods by their labels (read, not run: no metrics server yet); the disruption controller, which counted one said Ready as a copy of a workload and let its honest copy be evicted under `minAvailable: 1` | Yes: refused by `atomos-node-pods` |
| The status of a pod bound to it: Ready, at any address (192.0.2.77 taken) | Admitted (200); another node's pod's refused (403) | The same endpoints; the API server audits none of it (`pods/status` at level `None`) | No: it runs the pod, and holds its traffic already |
| Eviction and delete of a pod bound to it | Admitted; another node's refused (403) | The pod's controller, which makes another copy | No |
| Its own `Node` at registration, any podCIDR among its fields | Admitted (201): a node joining by the agent token alone registered itself with another node's subnet and kept it beside it, the node IPAM controller leaving both | flannel on every member, which routes a node's subnet to it (read, not run) | Yes: finding nodeslaynopods-1 (below) |
| Its own `Node`'s labels, but `node-role.kubernetes.io/*` and `node-restriction.kubernetes.io/*`; its annotations; `spec.unschedulable` | Admitted (200); those labels, taints, another node and a subnet once given refused (403, 422); its own delete refused (403) | The scheduler, by `kubernetes.io/hostname` | Yes: finding attack-r51-1, carried by its own blocks |
| Its own `nodes/status`: addresses (another node's taken), conditions, capacity | Admitted (200) | The scheduler; the API server's way to its kubelet | No |
| Events, core and `events.k8s.io`, about any object of any namespace | Admitted (201) | No reader of atomos's | No |
| Its own `Lease` in `kube-node-lease` | Admitted; another's, or one in `kube-system`, refused (403) | The node lifecycle controller | No |
| A certificate request for its own name, the kubelet's client signer | Admitted (201), not approved; another node's name or `system:masters` refused (403) | None: k3s's supervisor issues a node's certificates | No |
| A token of the service account of a pod bound to it | Refused without the pod's uid, and for another node's pod (403); with the uid, not run | The API server, as that pod | No |
| Its own `CSINode`; a `ResourceSlice` of its own node | Admitted (201); another node's refused (403) | The scheduler, for a claim of a device: atomos writes none | No |
| `EndpointSlices`, `Endpoints`, disruption budgets and their status, autoscalers, a `ConfigMap`, a lease elsewhere | Refused (403) | -- | -- |

**Finding nodeslaynopods-1, not mended here:** a node that registers
itself may name any subnet as its own (`spec.podCIDR`, which may be set
from empty alone), another member's among them. Measured: a node joining
by the agent token alone registered itself with another node's subnet and
kept it, the two nodes holding the same one, the node IPAM controller
leaving both. flannel's `WireGuard` backend on every member gives a
node's subnet to that node's key (read in how flannel routes by the
`Node`, not run here).

## Cut to atomos

**Checked:** 2026-12-20

Read: k3s's server configuration reference
(<https://docs.k3s.io/cli/server>), its custom CA certificates
(<https://docs.k3s.io/cli/certificate>), its token formats
(<https://docs.k3s.io/cli/token>), its hardening guide
(<https://docs.k3s.io/security/hardening-guide>) and its requirements
(<https://docs.k3s.io/installation/requirements>); Kubernetes's Pod
Security admission
(<https://kubernetes.io/docs/concepts/security/pod-security-admission/>)
and auditing (<https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/>).
Debian ships no k3s and no server-side Kubernetes.

| For | Decision | Why |
| --- | --- | --- |
| Security | The five authorities the site's, from the vault, laid down before the first start and never written over | The cluster's trust is the project's, rotated by atomos, and identical on every member |
| Security | Roots of their own, apart from the project's internal CA | Its name constraints exclude the API server's names, and a shared client CA would let every device log in (M18.13) |
| Security | The secure token, its hash the servers' authority's | A joining member checks whom it joins before it sends the password |
| Security | API server, kubelet and etcd at TLS 1.3; audit, restricted pods, no profiling | The hardening guide's controls that apply to a server with no workload images yet, and TLS 1.3 on every connection |
| Security | No pod created by a node (`atomos-node-pods`) | atomos runs no static pod, and a mirror pod is a node's word about a workload that a Service's endpoints and a disruption budget believe (attack-r65-1) |
| Security | k3s and its pods in the workload's layer, below the base | A pod's leak or fork bomb never starves the machine's own services (decision 0152, Q-623) |
| Security | No registry, no bundled component | Their images are pulled by tag; decision 0047 asks for digests, signed, in the SBOM |
| Stability | etcd on every member, even one; one, or three to seven | The owner's decisions; a quorum that survives one loss from three on, two from five; seven the most etcd recommends until agents |
| Stability | A member joins whichever member answers, the founder founds only where none does and its pool's record holds etcd's data never made | Members boot in any order; one that lost its data is removed from the cluster first, then joins; a cluster founded anew on empty data would lose every object and secret, unsaid (D-20261225-0413-3) |
| Stability | k3s requires its authorities, laid once when the vault is open; k3s alone restarted, from 5 s to a minute, never given up -- a crash, or no member to join yet | A member waiting for a member that answers comes up as soon as one does; a fault that lasts is a failed start, said, never a slow one (D-20261226-1701) |
| Stability | No start of the machine waits for k3s (none of systemd's default dependencies) | The machine's own services and its boot's mark of good never wait for the cluster's quorum (Q-623) |
| Speed | Nothing pulled at the first start | A member is up within the time k3s takes to start, with no network beyond the site |

The memory a server takes, measured:
[measurement 0136](../measurements/0136-a-k3s-server-s-memory.md).

## Tests

Claims of every member (`atomos_config::expectations::k3s`):

| Claim | Level | What it proves |
| --- | --- | --- |
| `k3s:release` | 2 | The binary in the image is the release pinned |
| `k3s:running` | 3 | k3s's unit is active |
| `k3s:ready` | 3 | Its API server answers `/readyz` |
| `k3s:node` | 4 | Its own node is `Ready` |
| `k3s:voters` | 4 | Every member is a node with the etcd role |
| `k3s:tls/api`, `k3s:tls/kubelet` | 3 | The API server and the kubelet speak TLS 1.3 by `X25519MLKEM768`, verified by the cluster's servers' authority, and refuse TLS 1.2 |
| `k3s:tls/etcd`, `k3s:tls/etcd_peers` | 3 | etcd's clients' and peers' ports speak TLS 1.3 by `X25519MLKEM768`, verified by etcd's own authorities, and refuse TLS 1.2 to a client that shows its certificate |
| `k3s:pod_security_labels` | 3 | A namespace labelled `privileged` refused by the policy, one named `kubevirt` labelled so refused too, an unlabelled one admitted, a privileged pod refused in `default` as `restricted:latest`; asked with `--dry-run=server`. Broken by binding the policy to warn alone, k3s kept from applying it again (`.skip`) and started again first |
| `k3s:workload_objects` | 3 | In a namespace of the member's own the applier makes (as by impersonation) and takes away however the claim ends: refused, each naming `system:admin`, the object and the policy's reason -- an administrator's namespace labelled as a workload's, an administrator's Deployment into one, the applier's Deployment deleted by an administrator, the label taken away by a label and through `status`, the namespace's delete, a workload's own service account's ConfigMap; admitted -- the applier's namespace and Deployment of no copies, the ReplicaSet its controller makes, an administrator's scale of it, a `kube-system` controller's ConfigMap, and an administrator's Deployment into `default`, no workload's. Every request but the applier's asked with `--dry-run=server`. Broken by binding the policy to warn alone, k3s kept from applying it again (`.skip`) and started again first |
| `k3s:node_pods` | 3 | As the member's own node, by its kubelet's certificate (`agent/kubelet.kubeconfig`), in a namespace of the member's own the applier makes marked as a workload's and takes away however the claim ends: a mirror pod of the node's -- bound to it, its `Node` by its uid its owner, a workload's two labels, held to the restricted standard -- refused by `atomos-node-pods` -- asked again a second apart, ten times at most, while the policy just bound is not yet applied -- naming the node, the pod and the reason, so that neither `NodeRestriction` nor Pod Security refused it first; the refusal in the API server's audit; the same pod of an administrator's admitted; no pod of the cluster a mirror pod; and no `Failed creating a mirror pod` of the kubelet's in k3s's journal at this boot, read through the test daemon. The pod asked with `--dry-run=server`, then made, refused both times; the administrator's asked with `--dry-run=server` and read as a mirror pod by the same words that list the cluster's pods. Broken by binding the policy to warn alone, k3s kept from applying it again (`.skip`) and started again first: the node's mirror pod admitted, made and said Ready at `192.0.2.1`, and read as a ready endpoint of a `Service` the applier makes over a workload's labels, which the failure names beside the API server's answer to the node's ask (a policy applied but bound to warn says so there, a missing one does not); the member's own kubelet takes a mirror pod of no static pod away within two seconds, so the pod is made again once it is gone, five times at most, and the endpoint is read by a watch |
| `k3s:workload_bounds` | 3 | A workload's autoscaler ([decision 0431](../decisions/0431-an-application-s-copies-follow-its-load.md)), in a namespace of the member's own the applier makes (as by impersonation) and takes away however the claim ends: an administrator's autoscaler refused there by the policy of a workload's objects, naming `system:admin`, the object and the policy's reason; the applier's Deployment, which writes no count, and its autoscaler -- atomos's own derivation, between two and three copies -- admitted; the Deployment raised to its fewest by k3s's controller, and brought back to its most after an administrator's scale to five, the autoscaler's two steps before it asks for any metric, which hold while no pod runs. Asked with a member gone too. Broken by a policy that refuses every scale of a Deployment in the claim's namespace but the administrator's, bound once the API server has checked it; mended by its delete |
| `k3s:pods_resolver` | 3 | The kubelet reads atomos's resolver file, as it says its configuration (`configz`, through the API server), and the file names the member's own resolver alone, which answers there an asker the member is -- or no name server, where the member runs none. Broken by taking `resolv-conf` out of k3s's configuration and starting k3s again: the kubelet then reads the machine's own `/etc/resolv.conf` where that names a resolver other than the loopback, and otherwise a file k3s's agent writes, naming Google's resolvers. Mended by putting the configuration back, taking the agent's file away where it wrote one, and starting k3s again |
| `k3s:pod_sources` | 3 | The firewall's set `pods_own`, which a frame from a pod's interface is held to, holds this member's subnet alone, as the cluster gave it to its node (`.spec.podCIDR`). Broken by emptying the set, mended by loading the unit's file again |
| `k3s:sealed` | 2 | The pods' range refused on the member's first way out: a datagram to a pod's address, sent out of the way out by force, is dropped by the firewall's rule that lets the range leave by flannel's tunnel, the pods' bridge and the pods' own interfaces alone, before every accept of `output` and `forward` -- flannel routes the range in `main`, where a DHCP lease's narrower route would take it out in the clear (attack-r7-1, the coordinator's ruling of 2026-12-30, form (c); [networks](networks.md#hardening)). Sent by the way out, or, where the way out dials (`PPPoE`), by the device the dial runs over -- its VLAN where tagged, else its port -- which is there whether the dial is up or not; by the dial's own name while what it runs over is unbound. None for a member with no way out. Broken by that rule taken out of `output`, mended by the table put back |
| `k3s:granted_devices` | 3 | A device granted to a running container as KubeVirt's `virt-handler` grants a virtual machine's hotplugged volume -- a zvol of the member's pool, its node made in the container's `/dev`, the container's device program replaced by one that allows it (`atomos-testd grant-device`) -- is refused before the grant and opened after it, after a reload of systemd, a property set on the container's own unit where it is one, its resources updated by runc (`runc update`, as containerd's shim does for a resize), a property of the workload's slice set again, a unit run in that slice and a restart of k3s; the container placed where the kubelet places a best-effort pod's, by the driver and root it says. Broken by putting k3s back on systemd's driver (its unit handed `INVOCATION_ID` again, its kubelet's root a slice), under which the container is a scope of systemd's and a property set on it loses the grant -- the cluster's test holds it to failing there, by what the claim prints; mended by taking that away ([measurement 0408](../measurements/0408-a-granted-device-across-systemd-s-reapplying.md)) |
| `k3s:below_the_base` | 3 | k3s and its pods in the workload's slice -- k3s's own processes in its unit's subgroup `supervisor`, the pods beside it -- the pods bounded, and the base serving while k3s is frozen and after its own processes are killed -- k3s, containerd and the containers' shims, not the pods' groups (the journal's and the network's daemons, atomos's own table of the ruleset); k3s ready again, its kubelet listening |
| `k3s:pods_tasks` | 3 | The pods' group's `pids.max` (`kubepods` in k3s's own group) and the tasks the kubelet keeps for k3s (`kubeReserved`'s `pid`, as it says its configuration through `configz`) are the workload's `pids.max` together, what it keeps is k3s's eighth and more only as the pods' group's `memory.max` holds no more tasks at 560 KiB each (half of it at a fork bomb's process's cost), the kubelet bounds each pod (`podPidsLimit`) at a quarter of the pods' group, and it runs as many pods (`maxPods`) as k3s's share carries beside its own 27 tasks at 13 a pod, 110 at the most; asked by the test daemon's own reader (`pods-tasks`) once the node is ready by its condition, the configuration read as JSON, no shell. Broken by k3s started again with a later drop-in of its configuration that takes a pod's bound away (`pod-max-pids=-1`), mended by taking it away and starting k3s again |
| `k3s:controllers` | 3 | What the kubelet requires on the member's kernel is exactly what k3s's unit is delegated (`hugetlb` off). After a `daemon-reload`, systemd reads the unit's delegation (`DelegateControllers`) as exactly those controllers, each one missing named. The kubelet's root has each of them, the kubelet answers through the API server's proxy, and its node is `Ready`; k3s is never stopped. Broken by a drop-in of `Delegate=no`, mended by taking it away, k3s running throughout |
| `k3s:started` | 3 | How k3s started at this boot, read back from the journal: the authorities laid down, and how it joined |
| `k3s:with_its_authorities` | 3 | The authorities laid down, started once the vault's gate had passed, and k3s begun after them. Broken by a credential the keyring gives nothing for: k3s's start has to fail at once, k3s stay down, and the failed start name the credential `cluster` in its journal |
| `k3s:apart_from_the_start` | 3 | An attack that takes the voter: `multi-user.target` and `boot-complete.target` ordered after no k3s (every unit of their closure followed), and a target that wants k3s, as `multi-user.target` does, reached before k3s answers ready. Broken by giving k3s its default dependencies back |
| `k3s:memory` | 3 | k3s's own processes -- its unit's subgroup `supervisor`, containerd and etcd among them, whose controllers `atomos-node cluster-join` enables before k3s starts; the pods beside it not counted -- took no more memory at its peak than the image's requirements say it needs at the least, the peak said ([measurement 0136](../measurements/0136-a-k3s-server-s-memory.md)) |
| `hardening:<key>` | 3 | Each kernel setting the kubelet requires, and both counts of huge pages 0 (`vm.nr_hugepages`, `vm.nr_overcommit_hugepages`), each value the whole of what `sysctl` answers |

The breaker stops k3s and starts it again. **A voter is taken only while
the others keep the quorum** (decision 0148, amended 2026-12-26): every
attack on a member -- `k3s:below_the_base`, `layers:lower_layers_serve`
and the exhaustion attacks, whose workload k3s runs in -- every
breaker that stops k3s or starts it again, and every breaker of the
network the cluster speaks on (`networks:up/<network>` and the rest of
that network's) -- says it takes this server's
voter, and the test daemon makes or breaks each only once etcd's member on
the server says it reaches enough of the others to keep the quorum
without it: of all `V` voters, this one counted among them, more than
half of `V` are others its raft streams reach -- two of three, three of
five -- as it lists its members and says in its metrics whom it reaches,
its own view of the others. Else it asks again for
four minutes, a start of k3s, and fails saying how many of how many
voters answered ([the test daemon](../boot/testd.md)). The acceptance
test boots three members and tests the second, which joins the founder:
it holds every claim, stops the founder where it is for a minute while
every claim is asked again -- a round on the daemon's line, which makes
no attack -- waits for the quorum to be whole again once the founder
goes on, breaks and mends each claim, and reboots the member, which
starts again from etcd's data
(`a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone`).
A second boots a cluster of one behind somebody else's router, its member
asking its resolvers over TLS through its own Unbound: its pods are told
of that resolver alone, which answers on the member's address, and
nothing leaves for port 53 with the resolvers out of reach
(`pods_asking::a_member_s_pods_are_told_of_its_own_resolver_alone_which_asks_nothing_in_the_clear`).
A third boots the same smallest member, 2 GiB, and hands it an image the
test builds -- one static program, imported into k3s's containerd and its
pause image too, so that no registry is asked: two pods start processes
without end beside a server pod, each is refused at its own bound and said
by name in the journal, while the server still starts a child for every
request, a third pod still starts and answers, and the API server is
ready; its breaker takes a pod's bound away, and one bomb then fills the
pods' group and the server is refused its child while the API server,
k3s's own kept, answers
(`pods_bombed::a_fork_bomb_in_a_pod_is_held_at_its_bound_while_the_other_pods_and_k3s_answer`).
Where the firewall lets a pod's question in is proven by
`atomos_ruleset`'s evaluation of the member's ruleset.
The vault's reader of the entry is fuzzed (`read_cluster_authorities`) and
its certificates held to OpenSSL as an oracle.

The sites' agreement group's:

- The placement's decision table and the seats (`atomos-config`,
  `project::sitesgroup`).
- The anchor's protocol, its cut and its breakers (`atomos-node`,
  `sites::anchor`); the swtpm test of the holder (`atomos-tpm`, `tests/nv.rs`).
- The start, the timings and the founding made once (`sites::start`); the
  loss's ways and rule 4's breaker (`sites::loss`, `atomos_etcd::voters`).
- The firewall's rules for the group (`atomos-modules`, `tests/firewall.rs`).

## Pitfalls

- **Two servers are refused**, as are more than seven: two lose the
  quorum when either fails. Four or six are built, and the build says that
  the last adds no fault tolerance.

```yaml refused sites.cluster.machines
# atomos.project.yaml
name: pair
sites:
  - name: lab
    timezone: UTC
    cluster:
      machines: [node1, node2]
networks:
  - name: lab
    range: 10.9.1.0/24
    internet: none
machines:
  - name: node1
    instances: one
  - name: node2
    instances: one
```

- **No pod runs yet**: no image is pulled until the cluster's images are
  built (M5.9), so CoreDNS, Traefik and the rest are off; a workload's
  Deployment is in the cluster, and its pods wait for its image to reach
  the member by its digest (M5.35).
- **Where pods ask about names** (roadmap M5.245). k3s's agent reads the
  machine's own `/etc/resolv.conf`. Where that file names only the
  loopback, as on a machine that runs its own resolver, or no name server
  at all, the agent writes a file of its own naming `8.8.8.8` and
  `2001:4860:4860::8888` and tells the kubelet of it ("Host resolv.conf
  includes loopback ..."). That leak was latent: the forward chain lets a
  pod reach other pods and the API servers alone, so a pod's question to
  Google was dropped at the member. But the kubelet was told a third
  party's resolver, pods had none that answered, and any later way out
  for them would have sent their questions in the clear. So the kubelet
  is always told atomos's own file:
  - A pod asks the member alone, on its address on the cluster's network,
    which is the one address of the member's a pod reaches.
  - The member's resolver forwards the pod's question as it forwards its
    own: over TLS, as its `dns` block says.
  - When that resolver does not answer, nobody does: the file names no
    second one.
  - A member that runs no resolver of its own -- one with fixed addresses
    on networks nobody of the project runs, or one told its resolver by
    its network -- gives its pods a file with no name server. Its pods
    are never told the resolver its network names, which a pod would ask
    in the clear from beyond the member.
  - `CoreDNS`, once the cluster's images bring it (M5.9), is to forward as
    its own file says, which is this one. On a file with no name server
    its `forward . /etc/resolv.conf` does not load ("no nameservers
    found"): a replica on a member that runs no resolver would crash-loop,
    and `cluster.local` would go with it, not outside names alone. So M5.9
    depends on M3.196, which gives every member its own Unbound, one told
    its resolver by its network included: no CoreDNS runs on a member
    without one. Until then `10.43.0.10`, the cluster's resolver, answers
    nobody, and no pod asks.
- **A member that lost its data** -- its disk replaced -- is refused under
  its old name, as the cluster holds its node's password and its etcd
  member: remove it first (`k3s kubectl --kubeconfig=/run/k3s/k3s.yaml
  delete node <name>`), then start
  it; a replacement of the machine with its disks carried will do it (M19.38).
- **A cluster is founded once** (the owner's D-20261225-0413-3): etcd's
  data are recorded in the member's pool's record, `<pool>/atomos-k3s#etcd`,
  planned with k3s's dataset and recorded made once k3s's start ended
  (`atomos-node cluster-founded`), read and written by the pools' program
  alone (`atomos-cluster-founding.socket`, which starts
  `atomos-pools founding` for each question k3s's unit asks and hands it
  the listening socket, `Accept=no`: it takes every connection waiting by
  atomos-serving's one accept -- one question per connection, every
  connection waiting per start -- answers each and ends, started however
  often callers come, so that no limit of starts or triggers closes it
  after a burst -- under its own
  `AppArmor` profile, enforced and loaded before its first start by the
  one loader of every enforced profile,
  `atomos-apparmor-profiles.service`: D-20261230-0038-3,
  D-20261230-1133). A member
  without etcd's data asks it first: only where the record holds them
  planned -- never founded, never joined -- does the founder found; one
  whose data were made and are gone joins a member that answers, and where
  none does k3s is held, said with the ways back -- start a member that
  has its data, or restore the site's cluster from its backups by the
  site restore, whose command roadmap M7.44 builds -- and everything else
  on the machine runs. Where the record says nothing, nothing is founded. The
  word `founded` records nothing by itself: the act records the founding
  only where etcd's member directory is there, so a process that says it
  before any founding makes no member take itself for one that lost its
  data.
- **No founder after the first founding** (acts-r8, corollary 3): the
  record lives on the member's pool, so a founder whose disk was replaced
  would found again. Once a member reported the cluster founded, the
  operator's console writes `founded: true` into the site's `cluster`
  block, and no version built from then names a founder: every member only
  joins. Until then the build says that it does not know whether the
  cluster was founded.

The sites' agreement group's:

- The anchor binds counts, not content: a copy of the place taken within one
  boot is not told from it.
- The sites' authorities' certificates and the revocation lists are laid by
  the block that issues them; until then etcd does not start.
- etcd's data lost alone, the anchor's record kept: the start refuses a
  member the group lists as started, which is readmitted, never taken again
  on an empty log.

## Example

```yaml
# atomos.project.yaml
name: lab
sites:
  - name: lab
    timezone: UTC
    cluster:
      machines: [node1, node2, node3]
networks:
  - name: lab
    range: 10.9.1.0/24
    internet: none
machines:
  - name: node1
    instances: one
  - name: node2
    instances: one
  - name: node3
    instances: one
plane: node1  # where the atomos Management Plane runs, whole
```

A site's cluster makes its project managed: "a cluster always has a
plane" (Q-621), so the project writes where its plane runs, and
`atomos validate` refuses it unwritten, naming the machine the placement
model recommends. Each member then has a pool and a vault that opens at
boot, as `crates/atomos-cli/data/machines/cluster/` shows; the build makes
the site's entry `k3s_lab` in the project's vault, and writes the servers'
authority beside it as `k3s-lab-ca.crt`.

## See also

- [keyring](keyring.md) -- what gives the authorities' unit its entry
- [firewall](firewall.md) -- the openings between members, the pods' frames
- [hardening](hardening.md) -- the kernel's settings the kubelet needs
- [systemd-unit](systemd-unit.md) -- the baseline, and the container host's exception
- [decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md) -- the design
