# 0148 -- k3s, the cluster of a site

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20, by the builder,
within the owner's decisions it names; amended 2026-12-21 by the
coordinator's decisions on the independent review (a router may be a
member, one server or three to seven, k3s in the workload's layer, TLS 1.3
for etcd too); the container host's exception to §12 granted by the owner
on 2026-12-21 under [Q-550](../QUESTIONS.md) (a) (CONTRIBUTING §15.17),
`NoNewPrivileges` lifted with it for KubeVirt; the other departures
[below](#departures-from-the-brief) open to the owner as Q-550 (b) to (d);
the driver of its control groups amended 2026-12-26 by the coordinator's
ruling on [Q-706](../QUESTIONS.md) (k3s's own delegated group, measurement
0408) · **Built on:** `feat/k3s-cluster`
(roadmap M5.1) · **Amends:** [0047](0047-k3s-and-the-cluster-stack.md)
(Traefik not run until the cluster's images are built) · **Measurement:**
[0136](../measurements/0136-a-k3s-server-s-memory.md),
[0408](../measurements/0408-a-granted-device-across-systemd-s-reapplying.md) · **Paragraphs:**
§3, §5a, §11, §12, §12c, §12e, §13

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

M5.1 is the head of the cluster chain: 44 rows -- CloudNativePG (M5.9),
the KMS plugin (M5.36), NetworkPolicies (M5.13), KubeVirt (M11), the core's
services -- build on a cluster that exists.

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
      # network: lab   -- only where the members share several networks
```

- **A choice, written once, where it applies** (decision 0100): which
  machines run k3s is the project's, so the block names them; nothing in a
  machine's file says it is a member. "Only where containers run" (0047) is
  exactly the machines named.
- **The network is a consequence** where the members share one network at
  fixed addresses, and written only where they share several (`network:`
  written where it follows is refused, as decision 0100 refuses any
  consequence written).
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
  network at fixed addresses, or several with none named.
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
atomos (M18.13), not by the first member that happened to start:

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

### How a member starts

`atomos-node cluster-join`, k3s's own `ExecStartPre`, decides how k3s
starts and writes it as a drop-in of k3s's configuration, in memory
(`/run/atomos-k3s/config.yaml.d/50-joined.yaml`, linked from
`/etc/rancher/k3s/config.yaml.d`), beside what the kubelet keeps of the
machine for its base ([below](#the-workloads-layer-below-the-base)). It
fails while the token is not there: k3s's unit wants the authorities' unit
rather than requiring it, and both are started again by their own
recovery (5 s, growing to a minute, never given up), so that one failed
laying down -- a keyring not ready yet -- is tried again rather than
leaving k3s down until the next boot:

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
member is removed from the cluster first (`k3s kubectl delete node
<name>`, which removes its etcd member too) and then started.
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
  provider (XSalsa20-Poly1305), until etcd's encryption is the vault's
  through KMS v2 (M5.36).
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

### The unit, and the container host's exception

k3s runs as `k3s.service`, `Type=notify`, after the authorities' unit,
the network and the firewall, started again on failure. It is root, keeps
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
  machine's processes), `/proc` as a whole; `Delegate=yes` (it owns its
  cgroup subtree), `KillMode=process` (a restart of k3s leaves the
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
  under decision 0152), four fifths of the machine's tasks
  (`TasksMax=80%`) and, laid by `atomos-init` at every start, its memory's
  bounds; k3s is held to its measured 1 GiB (measurement 0136) by the
  requirements and `k3s:memory`, which reads its subgroup's peak, the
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
  eviction threshold is of the whole machine's free memory) -- and a fifth of the kernel's tasks; `kube-reserved` k3s's own measured memory, the same
  on every machine; `eviction-hard` a twentieth of the memory, never less
  than the kubelet's own 100 MiB, beside its own thresholds of the disks.
  The kubelet bounds the pods' group to what is left
  (`enforce-node-allocatable=pods`).
- **The kubelet's controllers, enabled for it:** the kubelet refuses a
  root of control groups that lacks a controller of its own list (`cpu`,
  `cpuset`, `hugetlb`, `memory`, `pids`) the kernel has. systemd enables
  for a slice the controllers it manages, and `hugetlb` is none of them,
  so `atomos-node cluster-join` enables those of the list the kernel has
  for the root's children and the workload's slice's
  (`cgroup.subtree_control`, `atomos_node::kubelet::delegated`) before
  k3s starts -- as runc enables every controller along a container's path.
  systemd leaves a controller it does not manage as it is. Found by the
  QEMU test: without it the kubelet stops at "cgroup [workload] has some
  missing controllers: hugetlb". *(Amended 2026-12-26, with the slice:)*
  it also enables every controller k3s's own group has for that group's
  children (`atomos_node::supervised`), before k3s starts, a write inside
  the unit's delegated group, so that k3s's subgroup `supervisor` is
  charged from k3s's start and `k3s:memory` reads k3s's own peak.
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
a pod reaches the other members' API servers. The bridged frames of pods
arrive on their `veth` ports (the firewall's
[bridged frames](../modules/firewall.md)): the reverse-path rule drops a
frame from a `veth` whose source is outside the member's own subnet of the
pod range, and the strict reverse-path check of the member's own networks
skips the `veth` ports. That subnet is flannel's to give at k3s's start
(`/run/flannel/subnet.env`), never the build's to know: k3s's unit, once
flannel has said it, writes it as the one element of the set `pods_own` in
atomos's table (`atomos-node cluster-pods`, a file under
`/run/atomos-k3s-pods`) and loads it, and every load of the ruleset
includes that file again. Until k3s's first start the set is empty and no
pod exists to send. The whole pod range would let a pod send as another
member's pod (the security review of 2026-12-21); a pod sending as another
pod of the same member is held only when each pod's interface is bound to
its pod's own address, by a hook in k3s's CNI chain (roadmap M5.157).
Pods' egress to anything else is NetworkPolicies' (M5.13).

### The claims

`k3s:release` (the binary's SHA-256 the pinned one; level 2),
`k3s:memory` (k3s's own processes took no more memory at their peak than
the requirements' minimum for it, the peak said: a claim kind of its own,
`memory-peak`, which reads the unit's control group's `memory.peak` --
since 2026-12-26 its subgroup's, `supervisor`, the pods beside it not
counted, [above](#the-workloads-layer-below-the-base)),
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
down and how it joined), `k3s:pod_security_labels`
([above](#professional-operation-kubevirt-on-the-container-host)),
`k3s:pod_sources` (the firewall's set `pods_own` holds this member's
subnet alone, as the cluster gave it to its node, `.spec.podCIDR`; broken
by emptying the set, mended by loading the unit's file again);
`hardening:<key>` for each kernel setting the kubelet needs. The breaker
of the cluster's claims stops k3s and starts it again; the labels'
policy's binds it to warn alone and to refuse again; the granted
devices' puts k3s back on systemd's driver, under which the grant is lost,
and takes that away again. `atomos test` boots every other member beside the machine it tests,
and its disturbance `member` stops another member where it is for a minute
and asks every claim while it is gone: three servers keep their quorum
with two. The QEMU test (`a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone`)
tests the second member, which joins the founder: the founder is the one
taken away, every claim is broken and mended -- k3s started again from
its data each time -- and the member is rebooted, starting again from
etcd's data with its authorities as the vault holds them.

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
- **etcd's encryption key** is k3s's own, on the member's encrypted pool,
  until M5.36.
