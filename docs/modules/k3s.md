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
  (keyring credential)                the token in /run/atomos-k3s        found) -> config.yaml.d/50-joined.yaml,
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
- **Two units** through [`systemd-unit`](systemd-unit.md):
  `atomos-k3s-authorities.service`, after the vault's gate and run once, and
  `k3s.service`, which requires it and which no start of the machine
  waits for (decision 0148, amended 2026-12-27).
- **The keyring's table** for it: the authorities' unit given the site's
  entry `k3s_<site>`, and nothing else.
- **The workloads' objects**, `/etc/rancher/k3s/workloads.yaml`: a
  namespace, a Deployment with no count of its own and a
  `HorizontalPodAutoscaler` between its fewest and its most copies for each
  workload the cluster runs ([decision 0431](../decisions/0431-an-application-s-copies-follow-its-load.md):
  by the copies' processor and memory use once k3s's metrics server runs,
  which comes with the cluster's images, roadmap M5.9, and until then
  within the bounds alone),
  derived from its lines (roadmap M5.87; [the workloads](../../manual/src/concepts/workloads.md)),
  the file with no object where the project declares none; laid by
  `atomos-node cluster-join` at every start as
  `server/manifests/atomos-workloads.yaml`, beside the policy.
- **A dataset** of the member's pool, `atomos-k3s` at
  `/var/lib/rancher/k3s`, root's alone, in the early key's domain, with
  1 GiB reserved ([storage](storage.md)); `/etc/rancher/node`, where k3s
  keeps its node's password, a link into it.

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
one (roadmap M5.245). Each pod is held to its port on `cni0` by the
firewall's table of the pods' bridge ([firewall](firewall.md)): a frame of
a port passes only as IPv4 or ARP from the pod's own hardware and IPv4
address, as the CNI plugin `atomos-pod-ports` recorded them at the pod's
start. The module tells k3s the pods' chain, `flannel-cni-conf:
/etc/rancher/k3s/flannel-cni.conflist`: k3s's own chain -- flannel,
`portmap`, `bandwidth` -- with the plugin last, which containerd finds by
the link `atomos-node cluster-join` lays in `/var/lib/rancher/k3s/data/cni`
at every start (decision 0148, as amended 2026-12-31). The pods' new
connections to the other members' API servers are held to half of what each
member admits from this one, 60 a minute from each pod and 300 a minute
from all of them, so that a pod's flood leaves the member its own
connections.

## Hardening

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
  tasks less the workload's slice's (`system-reserved`), k3s's own memory (`kube-reserved`) and a twentieth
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
| Security | k3s and its pods in the workload's layer, below the base | A pod's leak or fork bomb never starves the machine's own services (decision 0152, Q-623) |
| Security | No registry, no bundled component | Their images are pulled by tag; decision 0047 asks for digests, signed, in the SBOM |
| Stability | etcd on every member, even one; one, or three to seven | The owner's decisions; a quorum that survives one loss from three on, two from five; seven the most etcd recommends until agents |
| Stability | A member joins whichever member answers, the founder founds only where none does | Members boot in any order; one that lost its data is removed from the cluster first, then joins |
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
| `k3s:workload_bounds` | 3 | A workload's autoscaler ([decision 0431](../decisions/0431-an-application-s-copies-follow-its-load.md)), in a namespace of the member's own the applier makes (as by impersonation) and takes away however the claim ends: an administrator's autoscaler refused there by the policy of a workload's objects, naming `system:admin`, the object and the policy's reason; the applier's Deployment, which writes no count, and its autoscaler -- atomos's own derivation, between two and three copies -- admitted; the Deployment raised to its fewest by k3s's controller, and brought back to its most after an administrator's scale to five, the autoscaler's two steps before it asks for any metric, which hold while no pod runs. Asked with a member gone too. Broken by a policy that refuses every scale of a Deployment in the claim's namespace but the administrator's, bound once the API server has checked it; mended by its delete |
| `k3s:pods_resolver` | 3 | The kubelet reads atomos's resolver file, as it says its configuration (`configz`, through the API server), and the file names the member's own resolver alone, which answers there an asker the member is -- or no name server, where the member runs none. Broken by taking `resolv-conf` out of k3s's configuration and starting k3s again: the kubelet then reads the machine's own `/etc/resolv.conf` where that names a resolver other than the loopback, and otherwise a file k3s's agent writes, naming Google's resolvers. Mended by putting the configuration back, taking the agent's file away where it wrote one, and starting k3s again |
| `k3s:pod_ports` | 3 | Each frame of a pod's port on the pods' bridge held to the pod ([decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md) as amended 2026-12-31; attack-r26): three pods made with no image, each a network namespace given its network by the chain of CNI plugins k3s laid for containerd (`atomos-testd pod-network`), its port, hardware and IPv4 address then an element of the bridge's set. The pods' own datagrams to each other and ARP between them and to the gateway pass, also after `nftables.service` reloads the ruleset, the elements back from the plugin's files. From one pod, as a process holding `CAP_NET_RAW` writes them (`atomos-testd send-frame`), three of each: datagrams as another pod of the member, as a pod of another member and as the member itself, one with a priority tag (VLAN 0), one from another pod's hardware address, ARP replies that another pod's address or the gateway's is at its own, and one that its own address is at another pod's -- each counted dropped by its rule of the bridge's chain, none received where it was sent, the member's and the pods' neighbours as they were; and three datagrams to IEEE 802.1AB's group address (`01:80:c2:00:00:0e`) from another pod's hardware address, which the bridge takes in without its hooks, leave that address at its own pod's port in the bridge's forwarding table -- the bridge's `no_linklocal_learn`, which the plugin sets at `ADD`, not its table, so the breaker leaves that part holding. Each count is waited for, ten seconds at most. Last each pod taken away by the plugins' `DEL`, its element and file gone. Broken by the bridge's chain of drops emptied (each forged datagram then received and said), mended by the table loaded again from its file |
| `k3s:pods_share` | 3 | On a member of a cluster of more than one: twenty of its own connections to another member's API server -- the first that answers -- all made, before and three seconds into one pod's flood of new connections to it for forty-five seconds (`atomos-testd connections`, `flood-connections`). Broken by the rules of the firewall's chain `pods_share` taken out (attack-r26 measured 5 of 20 made without them), mended by atomos's table put back |
| `k3s:sealed` | 2 | The pods' range refused on the member's first way out: a datagram to a pod's address, sent out of the way out by force, is dropped by the firewall's rule that lets the range leave by flannel's tunnel and the pods' bridge alone (*amended 2026-12-31*, the block podbridge: the pods' own `veth*` interfaces no longer, as `br_netfilter` shows a pod's packet with the bridge as its interface, never its port), before every accept of `output` and `forward` -- flannel routes the range in `main`, where a DHCP lease's narrower route would take it out in the clear (attack-r7-1, the coordinator's ruling of 2026-12-30, form (c); [networks](networks.md#hardening)). Sent by the way out, or, where the way out dials (`PPPoE`), by the device the dial runs over -- its VLAN where tagged, else its port -- which is there whether the dial is up or not; by the dial's own name while what it runs over is unbound. None for a member with no way out. Broken by that rule taken out of `output`, mended by the table put back |
| `k3s:granted_devices` | 3 | A device granted to a running container as KubeVirt's `virt-handler` grants a virtual machine's hotplugged volume -- a zvol of the member's pool, its node made in the container's `/dev`, the container's device program replaced by one that allows it (`atomos-testd grant-device`) -- is refused before the grant and opened after it, after a reload of systemd, a property set on the container's own unit where it is one, its resources updated by runc (`runc update`, as containerd's shim does for a resize), a property of the workload's slice set again, a unit run in that slice and a restart of k3s; the container placed where the kubelet places a best-effort pod's, by the driver and root it says. Broken by putting k3s back on systemd's driver (its unit handed `INVOCATION_ID` again, its kubelet's root a slice), under which the container is a scope of systemd's and a property set on it loses the grant -- the cluster's test holds it to failing there, by what the claim prints; mended by taking that away ([measurement 0408](../measurements/0408-a-granted-device-across-systemd-s-reapplying.md)) |
| `k3s:below_the_base` | 3 | k3s and its pods in the workload's slice -- k3s's own processes in its unit's subgroup `supervisor`, the pods beside it -- the pods bounded, and the base serving while k3s is frozen and after its own processes are killed -- k3s, containerd and the containers' shims, not the pods' groups (the journal's and the network's daemons, atomos's own table of the ruleset); k3s ready again, its kubelet listening |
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
Where the firewall lets a pod's question in is proven by
`atomos_ruleset`'s evaluation of the member's ruleset.
The vault's reader of the entry is fuzzed (`read_cluster_authorities`) and
its certificates held to OpenSSL as an oracle.

## Pitfalls

- **Two servers are refused**, as are more than seven: two lose the
  quorum when either fails. Four or six are built, and the build says that
  the last adds no fault tolerance.

```yaml refused sites.cluster.machines
# atomos.project.yaml
name: pair
proprietary: true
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
  it; `atomos machine replace` will do it (M19.38).
- **A founder that lost its data while every other member is down** founds
  a second cluster: replace a server with the others up.

## Example

```yaml
# atomos.project.yaml
name: lab
proprietary: true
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
```

Each member then has a pool and a vault that opens at boot, as
`crates/atomos-cli/data/machines/cluster/` shows; the build makes the
site's entry `k3s_lab` in the project's vault, and writes the servers'
authority beside it as `k3s-lab-ca.crt`.

## See also

- [keyring](keyring.md) -- what gives the authorities' unit its entry
- [firewall](firewall.md) -- the openings between members, the pods' frames
- [hardening](hardening.md) -- the kernel's settings the kubelet needs
- [systemd-unit](systemd-unit.md) -- the baseline, and the container host's exception
- [decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md) -- the design
