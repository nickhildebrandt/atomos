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
k3s's first start.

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
- **Four units** through [`systemd-unit`](systemd-unit.md):
  `atomos-k3s-authorities.service` and `k3s.service`; the holder of guard
  Leases, `atomos-holder.service`, and its fence,
  `atomos-holder-fence@.service` behind `atomos-holder-fence.socket`
  (decision 0127, below), with the account `atomos-holder`.
- **The guard Leases' policies**, `/etc/rancher/k3s/guard-leases.yaml`,
  which `atomos-node cluster-join` lays among k3s's manifests beside the
  Pod Security labels' policy: the holders' role and three admission
  policies (below).
- **The keyring's table** for it: the authorities' unit given the site's
  entry `k3s_<site>`, and nothing else.
- **A dataset** of the member's pool, `atomos-k3s` at
  `/var/lib/rancher/k3s`, root's alone, in the early key's domain, with
  1 GiB reserved ([storage](storage.md)); `/etc/rancher/node`, where k3s
  keeps its node's password, a link into it.

## Parameters

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `sites.cluster` | block | none: the site runs no cluster | The site's Kubernetes cluster |
| `sites.cluster.machines` | list of machine names | required | The members, each a server and a voter: one, or three to seven (an even number is built and said to add no fault tolerance over the odd number below it), each `instances: one` at the site -- a router as any other -- each with a pool that holds its state and a vault. The first founds the cluster |
| `sites.cluster.network` | network name | the one network the members share at fixed addresses | Written only where they share several: the network etcd, the API servers and the pods' tunnels speak on |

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

Pods reach their own API server on 6443 from the pod range on `cni0`; a
frame from a pod's `veth` whose source is outside the member's own subnet
of the pod range is dropped. flannel gives that subnet at k3s's start; the
unit, once flannel has written `/run/flannel/subnet.env`, writes it as the
element of the set `pods_own` (`atomos-node cluster-pods`, into
`/run/atomos-k3s-pods/own.nft`) and loads it, and every load of the
ruleset includes it. Each pod's interface held to its pod's one address is
roadmap M5.157.

## Hardening

- **The authorities' unit** under the baseline but for root (it writes
  into k3s's data, root's), with no network and the credential alone; it
  issues the holder's certificate, told the member's name in
  `ATOMOS_MEMBER` (an argument `node1` reads as an interpreter's name to
  the image's check of commands).
- **The holder** under the baseline as its own account, with this
  machine's loopback alone over IP (`IPAddressAllow=localhost`), no
  capability, its two credentials, 64 MiB and four tasks, in the agents'
  layer; **the fence** a user of the moment with no network,
  `CAP_DAC_OVERRIDE` to write the pods' control groups' files and
  `CAP_SYS_BOOT` with the calls of `@reboot`, the pods' slice writable
  through `ProtectControlGroups=`, one task, 16 MiB and ten seconds a
  connection.
- **k3s's unit** is the container host, `Exception::ContainerHost`, paired
  with `Root::ContainerHost`: the capability bounding set, the system call
  filter, `ProtectKernel*`, `ProtectControlGroups`, `RestrictNamespaces`
  and `PrivateDevices` lifted, as a container runtime makes namespaces,
  cgroups, mounts and network devices; `Delegate=yes`, `KillMode=process`,
  `TimeoutStartSec=infinity` (a start waits for its cluster's quorum).
  `NoNewPrivileges` lifted too: every container inherits it, and
  KubeVirt's privileged handler and file-capability launcher need it gone;
  each container is held to it by the restricted standard instead. No
  credential. The exception is **granted** by the owner under Q-550
  (CONTRIBUTING §15.17, 2026-12-21), and the unit says so.
- **The workload's layer** (decision 0152's rule): `Slice=workload.slice`,
  said by the unit builder for a unit that names no layer -- the
  workload's slice its weight (`CPUWeight=100`) and its share of the tasks
  (`TasksMax=80%`), its memory's bounds laid by `atomos-init` at every
  start; the module writes none of it itself; the
  pods below it (`cgroup-root=/workload`, their slice
  `workload.slice/workload-kubepods.slice`), bounded by the kubelet to
  what is left once it keeps what is not the workload's -- the machine's
  memory less the `MemoryMax=` `atomos-init` lays over the workload's
  slice, by the same code, less what it keeps free -- and a fifth of the
  tasks (`system-reserved`), k3s's own memory (`kube-reserved`) and a twentieth
  of the memory free (`eviction-hard`) -- worked out per machine at every
  start by `atomos-node cluster-join`, which also enables the kubelet's
  controllers the kernel has -- `hugetlb` among them, which systemd does
  not manage -- for the workload's slice and the pods' slice below it.
  The layers' slices and floor are decision 0152's, built beside this
  module; the names are `atomos_config::layers`'s.
- **The API server** at TLS 1.3 alone, profiling off, every request audited
  at metadata to the journal, every pod held to the restricted Pod
  Security Standard, and no namespace may be labelled with less -- none
  excepted, by name least of all (KubeVirt's and CDI's exception returns
  with their operators in M11, bound to their installer's identity): a `ValidatingAdmissionPolicy`
  bound to refuse, shipped at `/etc/rancher/k3s/pod-security-labels.yaml`
  and laid among k3s's manifests by `atomos-node cluster-join` at every
  start (decision 0148); the kubelet at TLS 1.3; secrets encrypted in etcd
  with `secretbox`; the admin kubeconfig 0600; no registry asked; etcd at
  TLS 1.3 for its clients and its peers.

## The holder of guard Leases

The node agent of the volumes atomos replicates ([decision
0127](../decisions/0127-volumes-replicated-by-atomos.md), roadmap
M5.114): `atomos-holder` on every member holds one Kubernetes Lease per
guarded workload, by `atomos-replication`'s rules, and stops the
workload's pod before its belief in the Lease may end.

```text
  atomos-holder.service (hold)          atomos-holder-fence.socket          atomos-holder-fence@.service (fence)
  account atomos-holder, loopback  -->  /run/atomos-holder-fence, the  -->  a user of the moment, no network,
  only, no capability, Type=notify      holder's account's alone, one       CAP_DAC_OVERRIDE + CAP_SYS_BOOT:
  WatchdogSec=2000ms, SIGKILL;          instance per connection, there      freeze + kill the pod's control
  ExecStopPost: atomos-holder stop      while the machine shuts down        group, confirm populated 0 by the
  (has the fence stop what it guarded)                                      holder's deadline, else reboot(2);
                                                                            a failed run resets the machine
```

- **Its name.** The holder is the API server's user
  `atomos:holder:<member>`, the common name of a client certificate the
  authorities' unit issues it from the cluster's clients' authority at
  every boot (`/run/atomos-k3s/holder.pem`, root's), handed to it as the
  credential `client` beside the servers' authority, `authority`
  ([decision 0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md)).
  It reads the member it holds for from that name. The node's own
  credentials cannot serve: Kubernetes' Node authorizer and k3s's
  NodeRestriction let a node write its own Node, its own Lease in
  `kube-node-lease` and the status of pods bound to it -- never a Lease in
  a workload's namespace, nor a pod's spec, nor a pod not bound to it.
- **A guard Lease** is a Lease labelled `atomos.dev/guard`, in its
  workload's namespace, annotated with the machines that hold a copy of
  its volume (`atomos.dev/machines`, at most 16, which the CSI controller
  alone writes) and its pod (`atomos.dev/pod`). The holder lists them
  every renewal period and keeps an agent for each one that names it among
  the machines.
- **The ticks** run on a `CLOCK_BOOTTIME` timer: every quarter of the
  watchdog's interval, at each renewal, and at the moment the holder may
  hold no more. Each request of the API is made by a thread of its own,
  bounded at two seconds, so that a slow answer never holds a tick back.
- **The fence** freezes the pod's control group (`cgroup.freeze`), so
  that a container the kubelet starts again starts frozen, kills it
  (`cgroup.kill`) and waits for `populated 0` in `cgroup.events` by
  `POLLPRI` until the deadline the holder hands it -- the end of the
  belief the pod ran under, on the boot clock -- or the holder's margin
  from its start, whichever comes first; a kill it cannot confirm resets
  the machine by `reboot(2)` with no shutdown, and a run of it that fails
  (it could not start, ran past its ten seconds, or its reset was
  refused) resets it through systemd (`FailureAction=reboot-immediate`).
  A pod with no control group yet is answered as not there, never as
  stopped: the holder keeps it recorded and fences it again at every
  tick, until the API says it is gone or bound to another member. The
  records -- each pod's uid, holding its path -- outlast a run of the
  holder (`RuntimeDirectoryPreserve=yes`), and its next run fences each
  again. The fence's socket and template have none of systemd's default
  dependencies, and the template runs in `system.slice`: a shutdown,
  which stops the holder first, still starts it. A pod is found below the
  pods' slice by its uid, in the kubelet's layout for each class
  (`workload-kubepods-pod<uid>.slice`, and the burstable and best-effort
  ones below their slices). The fence answers the holder's account alone,
  judged by its peer's credentials (decision 0216).
- **The gate.** A guarded workload's pod is made with the scheduling gate
  `atomos.dev/holder`. Once its holder confirmed the Lease, it narrows the
  pod's node affinity to its own member -- every term required to name it
  -- and takes the gate away in one write (KEP-3838).
- **What waits for holder2.** The seal -- the volume read-only and
  snapshotted after every stop and before every start -- is the next part's
  (M5.114): until it lands, a workload whose pod claims a volume is never
  sealed, and so never held; a workload without one is sealed by its pod's
  read.

The admission policies, each bound with `validationActions: [Deny]`:

| Policy | Matches | Refuses |
| --- | --- | --- |
| `atomos-guard-leases` | A write of a guard Lease (it or the Lease it changes labelled) | The label taken away; `leaseTransitions` lower; raised by other than one with a new `holderIdentity`, or changed without one; a holder not among the machines; a holder's write as neither the holder nor the one taking it; a Lease made held, or at transitions above none |
| `atomos-guard-machines` | A write of a guard Lease by anybody but the CSI controller | A change of `atomos.dev/machines` |
| `atomos-guard-holders` | A holder's write of a Lease | A Lease that is no guard Lease: the role grants every Lease, as a role names no label |
| `atomos-guard-gate` | A holder's write of a pod | Anything but its own gate taken away; a node affinity with a term that does not require the holder's own member; any other change a write of a gated pod could make: its containers, init containers, tolerations, deadline, grace period, node selector, preferred node affinity, labels, annotations, finalizers or owners |
| `atomos-guard-deletes` | A delete of a guard Lease | Anybody's but the CSI controller's: a Lease deleted and made again would start its transitions anew, and an older generation would read as newer. A namespace with guard Leases is deleted once the controller deleted them |

The role `atomos-holder`, bound to every member's holder: Leases read,
listed and updated (never created), nodes read, pods read and updated.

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
| Stability | Restarted from 5 s to a minute, never given up | A member waiting for a quorum comes up as soon as there is one |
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
| `k3s:pod_sources` | 3 | The firewall's set `pods_own`, which a frame from a pod's interface is held to, holds this member's subnet alone, as the cluster gave it to its node (`.spec.podCIDR`). Broken by emptying the set, mended by loading the unit's file again |
| `k3s:below_the_base` | 3 | k3s and its pods in the workload's slice, the pods bounded, and the base serving while k3s is frozen and after it is killed (the journal's and the network's daemons, atomos's own table of the ruleset); k3s ready again, its kubelet listening |
| `k3s:started` | 3 | How k3s started at this boot, read back from the journal: the authorities laid down, and how it joined |
| `k3s:memory` | 3 | k3s's unit -- every process of it, containerd and etcd among them -- took no more memory at its peak than the image's requirements say it needs at the least, the peak said ([measurement 0136](../measurements/0136-a-k3s-server-s-memory.md)) |
| `hardening:<key>` | 3 | Each kernel setting the kubelet requires |
| `holder:policy/<row>` | 3 | The guard policies as a decision table (`atomos_config::expectations::holder`), one row per validation, the transitions' by two: each row's writes asked of the API server with `--dry-run=server` in the name of the user it is about, one admitted and one refused with the validation's own message. Broken by making the row's validation `true`, mended by replacing the policies from k3s's manifest |
| `holder:gate_released_to_the_holder_only` | 4 | A gated pod and a guard Lease naming this member: the holder takes the gate away and narrows the pod's affinity to this member, and the kubelet makes its control group. Broken by stopping the holder |
| `holder:partitioned_holder_kills_its_workload` | 4 | That pod with a process of the claim's in its control group: the holder cut from the API server by a table of the claim's own (the holder's account's packets to the API server's port dropped; the cluster keeps its quorum), the holder stops the pod within the Lease's 15 s. Broken by stopping the fence's socket |
| `holder:hung_agent_is_killed_with_its_workload` | 4 | The holder stopped by `SIGSTOP`: its watchdog kills it, its unit's stop has the fence stop the pod within 15 s, and it is started again. Broken by stopping the fence's socket |
| `holder:records_outlast_the_holder` | 4 | That pod recorded by its uid with its path; the holder stopped: the record outlasts it, and its stop stops the pod within 15 s; it is started again. Broken by a runtime drop-in that keeps the holder's runtime directory no longer than a run |

The breaker stops k3s and starts it again. The acceptance test boots three
members and tests the second, which joins the founder: it holds every
claim, stops the founder where it is for a minute while every claim is
asked again, breaks and mends each claim, and reboots the member, which
starts again from etcd's data
(`a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone`).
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
  built (M5.9), so CoreDNS, Traefik and the rest are off.
- **A member that lost its data** -- its disk replaced -- is refused under
  its old name, as the cluster holds its node's password and its etcd
  member: remove it first (`k3s kubectl delete node <name>`), then start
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
