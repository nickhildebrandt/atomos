# 0400 -- Workloads confined in k3s

**Date:** 2026-12-25
**Question:** On the k3s atomos pins, the image's kernel and a ZFS
dataset of a member's pool: does a pod run in a user namespace of its
own (`hostUsers: false`), with its volumes -- a ZFS-backed one among them
-- mounted id-mapped; does Pod Security's `restricted` standard then admit
an image whose user is root, and which of the images
[research S3](#what-it-builds-on) found failing under the confinement
then run; whom do the files of a Secret, a projected volume and an
`fsGroup` belong to inside; does k3s's network policy controller hold a
pod's egress towards the node's own addresses and the API server's
service address; may a process with no capability bind port 80; which
AppArmor profile does containerd give a container; and who writes what
in a workload's namespace -- the requesters the admission policy of a
workload's objects must let through and no other (roadmap M5.88, research
`platform-services.md` §7.2, PS.2)?
**Answer:**

- **User namespaces work, every volume id-mapped, the ZFS dataset
  among them.** `UserNamespacesSupport` is on and generally available in
  the API server and the kubelet of v1.37.4+k3s1, and containerd
  2.3.8-k3s1 with runc 1.6.0 says it supports user namespaces. A pod with
  `hostUsers: false` ran with `uid_map` `0 535625728 65536`: its uid 1000
  was the host's 535,626,728, read from `/proc/<pid>/status` on the node.
  Each of its six volumes was mounted `idmapped` -- the claim on the
  encrypted OpenZFS 2.4.5 dataset (`zfs tank/volume ... idmapped`), two
  `emptyDir`s, one in memory, a Secret, a projected volume -- and the
  file it wrote reached the dataset as uid 1000, gid 2000: what is on the
  disk is the container's view, not the host's unprivileged ids.
- **`restricted` admits an image whose user is root inside its own user
  namespace, and refuses it in the host's.** The pinned API server admitted
  a pod with no `runAsNonRoot` and one with `runAsUser: 0` under
  `restricted:latest` with `hostUsers: false` (the pods ran as uid 0, the
  host's 2,443,771,904 and 3,156,606,976), and refused both with
  `hostUsers: true` ("runAsNonRoot != true", "runAsUser=0").
- **Of S3's four failing images,** under `restricted` with
  `hostUsers: false`, a read-only root and memory at `/tmp`, `/run` and
  `/var/tmp`: Vaultwarden now runs and answers 200 on port 80 (no
  capability: containerd sets `net.ipv4.ip_unprivileged_port_start=0` in
  every pod, read as `0` inside); Uptime Kuma fails ("setpriv: setgroups
  failed: Operation not permitted"), Nextcloud fails (rsync's `chown`
  "Operation not permitted"), nginx fails (`/var/cache/nginx` on the
  read-only root). Under `baseline` with `CHOWN`, `SETUID`, `SETGID` and
  `DAC_OVERRIDE` added inside the user namespace -- the row's
  `starts_as: root` -- Uptime Kuma runs too (200); nginx still needs its
  one scratch directory; Nextcloud still ended with rsync's exit 23.
- **A Secret's and a projected volume's files** were the API server's
  modes with `fsGroup` as their group, inside as on the node: the
  Secret's file `0:2000 0440` (its `defaultMode`), a ConfigMap's and the
  downward API's `0:2000 0644`, the service account token
  `1000:2000 0640`; every volume's directory group 2000 with the set-group
  bit; the pod's groups `1000,2000`.
- **k3s's network policy controller holds egress towards the node.**
  With no policy a pod reached the node's address (API server, kubelet),
  the node's address on the pod network, the API server's service address,
  another pod and the internet; with egress denied, none; with egress
  allowed to `0.0.0.0/0` except the node's two addresses, the pod and the
  internet but neither node address and not the service address either
  (the service is translated to the node's address before the policy is
  asked). kube-router's chains hook the node's `INPUT` as well as
  `FORWARD` and `OUTPUT`.
- **AppArmor:** where the AppArmor userspace is on the node, containerd
  gave every container `cri-containerd.apparmor.d (enforce)`, in its own
  user namespace and in the host's, read from `/proc/<pid>/attr/current`
  and from the runtime's spec; a pod that asks for `RuntimeDefault` by
  name ran under the same. Without it -- as the image is until
  47-apparmor1 brings it -- every container ran `unconfined`, and a pod
  that asks for `RuntimeDefault` was admitted and never started:
  "apparmor is not supported" ([run 5](#run-5-no-apparmor-userspace)).
- **The requesters, from the API server's own audit records:** atomos's
  applier, k3s's deploy controller, writes as `system:k3s-supervisor`
  (the certificate k3s issues to itself, `O=system:masters`) and creates
  and deletes every kind it lays; every object a controller derives or
  writes there -- the namespace controller's `deletecollection` of 32
  resources and its `finalize`, the root certificate's publisher's
  `kube-root-ca.crt`, the service account controller's `default`, the
  StatefulSet controller's claim, the volume binder's and the protection
  controller's updates of a claim, the garbage collector's deletes -- is
  written as a service account of `kube-system`, each of its own: k3s runs
  the controller manager with service account credentials. The scheduler
  writes only `pods/binding` there and the kubelet only pods -- with
  claims bound to their volumes beforehand, as the lab's were; a claim of
  a class that waits for its first consumer is updated by the scheduler as
  well (run 6). Every controller's credential carried no pod's name, a
  pod's token does (run 6). So the policy's list is three entries, and no
  controller's name: the applier and the scheduler by their users, the
  controllers by their group with a credential no pod holds
  (`atomos_config::workload::admission`).
- **The policy, asked over the partition** (requester by operation by
  kind by namespace,
  [runs 5 and 6](#runs-5-and-6-the-policy-of-a-workloads-objects)):
  in a workload's namespace every request of a kind the applier writes was
  admitted from the applier, the controllers and the scheduler and refused
  from everybody else -- the administrator, an operator, the kubelet, a
  workload's own account, a pod of `kube-system` -- naming the requester
  and the object; the label refused to the administrator however asked,
  through `status` and `finalize` too; nothing asked in a namespace no
  workload's; the administrator's `exec`, `logs`, `debug`, `scale`,
  `status` and eviction working, and the controllers' ReplicaSets, pods
  and claims admitted.
- **Found beside the questions:** cAdvisor in the kubelet reads a ZFS
  file system's figures through OpenZFS's `zfs` program. Without it on
  k3s's `PATH` the kubelet did not start with its root on a dataset
  ("failed to get rootfs info: cannot find filesystem info for device
  tank/kubelet"), and with containerd's root on one its eviction manager
  failed every ten seconds ("failed to get HasDedicatedImageFs ...
  cannot find filesystem info for device tank/k3s") -- no eviction at
  all. With the program on the `PATH`, as the image has it in `/usr/sbin`
  from `atomos-openzfs`, neither appeared. A member's `/var/lib/kubelet`
  is in `/var`, the writable layer in memory (decision 0094): every
  `emptyDir` of a pod there is memory, whatever its `medium`.

---

## What it builds on

Research `platform-services.md` §7.2 left these to a spike on the pinned
versions (PS.2); its §10.3 (S3) ran ten maker images under rootless
Podman's user namespace on a build VM, not under k3s and not under Pod
Security's admission, and found four failing the restricted limits:
Vaultwarden (port 80 without `NET_BIND_SERVICE`), Uptime Kuma (`setpriv`),
Nextcloud (`chown`) and nginx (the read-only root). Decision 0148 is the
cluster; the owner's Q-550/§15.17 has k3s run as it is meant to.

## Input

**The software.**

| Part | Version | How |
| --- | --- | --- |
| k3s | v1.37.4+k3s1 (75430119), Go 1.26.12 | the binary the k3s module pins, held to its SHA-256 `ad6b0a99...65107` |
| containerd | v2.3.8-k3s1 | bundled by k3s |
| runc | 1.6.0 | bundled by k3s |
| kernel | Debian 13's 6.12.122+deb13-amd64 | the build VM's `/boot`, the package (`linux-image-amd64`) the image's kernel module installs |
| OpenZFS | 2.4.5 | the zfs module's release, held to its SHA-256 `d67b9492...3dfec`, built for that kernel |
| the images | Vaultwarden, Uptime Kuma, Nextcloud, nginx at `latest` on 2026-12-25, busybox 1.37.0 | pulled by the lab's k3s from their publishers |

**The configuration.** k3s's `config.yaml`, the admission configuration,
the audit policy and both admission policies exactly as the k3s module
writes them -- read from its golden, `crates/atomos-modules/tests/golden/
k3s/cluster-member.txt` -- with the node's name and address and
`cluster-init: true` as `atomos-node cluster-join` writes them for a
founder; every pod held to `restricted:latest`, the kubelet at
`protect-kernel-defaults` with the cluster's kernel settings
(`Config::cluster_sysctls`) and the hardening module's; one pool on one
virtual disk, encrypted with AES-256-GCM, with atomos's root properties
(`ROOT_PROPERTIES`: lz4, atime off, `xattr=sa`, `acltype=posixacl`,
legacy mounts); k3s's data on its dataset (`CLUSTER_DATA`), the kubelet's
root in memory as `/var` is on a member, and the two volumes the pods
claim on datasets of their own.

**What the lab does not take from the image** (each named, none bearing
on a question): the root is the build VM's Debian 13, read-only over
virtiofs, with `/etc` writable above it; the init is the harness, not
systemd, so the kubelet manages control groups itself (`cgroupfs`) below
`/workload`, the cgroup root the module names; k3s generates its own
authorities rather than laying the vault's; the registry is asked
(`disable-default-registry-endpoint: false`), as a member does not, so
that the pods have images; the volumes are local persistent volumes, as
the `atomos-local` class (45-csidriver1) is not on this base; and the
AppArmor userspace (`apparmor_parser`) was the VM's in run 4, which the
image does not carry -- run 5 takes it away.

## Hardware

The Azure build VM `atomos-build5` for runs 1 to 5 and `atomos-build11`
for run 6 (each 64 virtual cores of an AMD EPYC 9V45, 251 GiB), Debian 13;
the guest 8 virtual processors and 16 GiB under KVM, its network QEMU's
user network. No question here is one of time.

## Method

The harness (below) runs on the build VM, from a checkout of the block's
tree, unprivileged: in a user and mount namespace of its own it starts two
`virtiofsd`, the VM's root read-only and a results directory writable,
and boots the kernel in QEMU with the harness's init. The init mounts
what a kernel needs, loads OpenZFS's modules, makes the pool and its
datasets, starts k3s and asks each question in turn
(`lab/spike.py`, `lab/partition.py`), each answer written verbatim: the
API server's words for an admission, `/proc/<pid>/uid_map`,
`gid_map`, `status`, `attr/current` and `mountinfo` of the container's
process on the node (its PID from `crictl inspect`), `stat` of each file
inside and on the node, the containerd log, the kernel's log, and the API
server's audit records (k3s audits every write to its log at
`Metadata`, as the module configures it). Runs 1 to 3 found three faults
of the lab's own and are not counted: a token in a form k3s refuses,
`mount(8)` that ran as nobody over virtiofs, and OpenZFS's programs off
k3s's `PATH` (the finding above). Run 4 is the record of every question
but the policy; run 5 takes the AppArmor userspace away and asks the
policy as it was first written; run 6 asks the policy as it is shipped,
and nothing else.

## Raw numbers

### Run 4: the facts

| What | Said |
| --- | --- |
| `kubernetes_feature_enabled{name="UserNamespacesSupport"}` | `stage=""` (GA), `1`, API server and kubelet |
| `kubernetes_feature_enabled{name="UserNamespacesHostNetworkSupport"}` | `stage="ALPHA"`, `0` |
| `kubernetes_feature_enabled{name="ProcMountType"}` | `stage=""`, `1` |
| the node's `status.runtimeHandlers` | `""` and `runc`, each `userNamespaces: true`, `recursiveReadOnlyMounts: true` |
| the node's `containerRuntimeVersion` | `containerd://2.3.8-k3s1` |
| the OpenZFS module | `2.4.5-1` |

### Run 4: a pod in its own user namespace, and one in the host's

| | `hostUsers: false` | `hostUsers: true` |
| --- | --- | --- |
| `uid_map`, `gid_map` | `0 535625728 65536` | `0 0 4294967295` |
| the process's `Uid` on the node | 535626728 | 1000 |
| inside: `id` | `uid=1000 gid=1000 groups=1000,2000` | the same |
| capabilities, `NoNewPrivs`, `Seccomp` | all 0, 1, 2 | the same |
| `ip_unprivileged_port_start` inside | 0 | 0 |
| `/vol`, the claim on `tank/volume` | `rw,relatime,idmapped - zfs tank/volume` | `rw,relatime - zfs tank/volume` |
| `/scratch`, `/memory`, `/tmp`, `/secret`, `/projected` | each `idmapped` (`tmpfs`) | none `idmapped` |
| the file it wrote, on the dataset | `1000 2000 0644` | `1000 2000 0644` |
| `/secret/password` inside, as `stat -L` | `0 2000 440` | the same |
| `/projected/setting`, `labels`, `token` | `0 2000 644`, `0 2000 644`, `1000 2000 640` | the same |
| `attr/current` | `cri-containerd.apparmor.d (enforce)` | the same |

### Run 4: root images under `restricted:latest`

| Pod | `hostUsers` | Answer | Inside |
| --- | --- | --- | --- |
| no `runAsNonRoot`, no `runAsUser` | false | admitted, ran | `uid=0`, `0 2443771904 65536` |
| `runAsUser: 0` | false | admitted, ran | `uid=0`, `0 3156606976 65536` |
| no `runAsNonRoot`, no `runAsUser` | true | refused: `runAsNonRoot != true` | -- |
| `runAsUser: 0` | true | refused: `runAsNonRoot != true`, `runAsUser=0` | -- |

### Run 4: S3's four images in their own user namespace

Each with a read-only root, memory at `/tmp`, `/run`, `/var/tmp`, its
data path an `emptyDir`, `fsGroup: 2000`; success an HTTP answer within 90
seconds of the pod's readiness.

| Image | `restricted`, root image admitted | `baseline`, `CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE` added |
| --- | --- | --- |
| Vaultwarden | 200, 0 restarts ("Rocket has launched from http://0.0.0.0:80") | 200, 0 restarts |
| Uptime Kuma | no answer, 4 restarts: "setpriv: setgroups failed: Operation not permitted" | 200, 0 restarts |
| Nextcloud | no answer, 4 restarts: "rsync: [receiver] chown ... failed: Operation not permitted" | no answer, 4 restarts, last exit 23 (rsync's "some files/attrs were not transferred") |
| nginx | no answer, 4 restarts: `mkdir() "/var/cache/nginx/client_temp" failed (30: Read-only file system)` | the same |

### Run 4: egress from a pod, by state of its namespace's policy

`nc -w 4` from a pod; `ok` is a connection, `--` none within about a
second.

| Target | No policy | Egress denied | Allowed to `0.0.0.0/0` but `10.0.2.15/32`, `10.42.0.1/32` |
| --- | --- | --- | --- |
| the node, API server `10.0.2.15:6443` | ok | -- | -- |
| the node, kubelet `10.0.2.15:10250` | ok | -- | -- |
| the API server's service `10.43.0.1:443` | ok | -- | -- |
| the node on the pod network `10.42.0.1:6443` | ok | -- | -- |
| the node on the pod network `10.42.0.1:10250` | ok | -- | -- |
| another pod `10.42.0.10:8080` | ok | -- | ok |
| the internet `1.1.1.1:443` | ok | -- | ok |

### Run 4: who writes in a workload's namespace

From the API server's audit records of the namespace `lab-w`, which k3s's
deploy controller made from a manifest beside atomos's (one of each kind
the applier writes, a Deployment and a StatefulSet with a claim among
them), rolled out and then withdrew; writes only, counted by requester.

| Requester | Writes |
| --- | --- |
| `system:k3s-supervisor` (`system:masters`) | create and delete of `namespaces`, `deployments`, `statefulsets`, `services`, `configmaps`, `secrets`, `serviceaccounts`, `roles`, `rolebindings`, `networkpolicies` |
| `system:serviceaccount:kube-system:namespace-controller` | `deletecollection` of 32 resources, `namespaces/status`, `namespaces/finalize` |
| `...:root-ca-cert-publisher` | create `configmaps` (`kube-root-ca.crt`) |
| `...:service-account-controller` | create `serviceaccounts` (`default`) |
| `...:statefulset-controller` | create `persistentvolumeclaims`, `pods`, `controllerrevisions`; `statefulsets/status` |
| `...:persistent-volume-binder` | update `persistentvolumeclaims` and its `status` |
| `...:pvc-protection-controller` | update `persistentvolumeclaims` and its `status` |
| `...:generic-garbage-collector` | delete `pods`, `replicasets`, `controllerrevisions`, `endpointslices` |
| `...:deployment-controller`, `replicaset-controller`, `endpoint-controller`, `endpointslice-controller` | `replicasets`, `pods`, `endpoints`, `endpointslices`, `deployments/status` |
| `system:kube-scheduler` | `pods/binding` |
| `system:node:node1` | delete `pods` |

### Run 5: no AppArmor userspace

The init laid an empty file over `/usr/sbin/apparmor_parser` (and
`/sbin/apparmor_parser` was not there), so that the node had AppArmor in
its kernel (`/sys/module/apparmor/parameters/enabled` `Y`, the module's
profiles empty) and no userspace, as the image has it until 47-apparmor1.

| What | Said |
| --- | --- |
| a pod in its own user namespace, no profile asked: `attr/current` | `unconfined` |
| a pod in the host's, no profile asked: `attr/current` | `unconfined` |
| a pod asking `appArmorProfile: RuntimeDefault` under `restricted` | admitted by Pod Security; never ready: "Error: failed to get container spec opts: failed to generate apparmor spec opts: apparmor is not supported", the kubelet's `CreateContainerError` every 10 to 15 seconds |
| containerd's own log | the same refusal, at each attempt; nothing at its start |

### Runs 5 and 6: the policy of a workload's objects

The policy as the k3s module writes it, laid from its golden and applied by
k3s's deploy controller, bound to refuse. Run 5 asked the policy as it was
first written; the block's review then found three writers it had not
weighed -- the scheduler's update of a claim of a class that waits for its
first consumer, which run 4's claims, bound beforehand to their volumes,
never called for; a namespace's labels changed through its `status` or
`finalize`; and a pod of `kube-system`, whose token is of the group the
controllers are let through by -- and run 6 asked the policy as it is
shipped, with those three. Run 6's answers are below; run 5's differed in
the scheduler's rows alone (refused wherever a workload's namespace was).

Every request but the controls with `--dry-run=server`, each requester by
impersonation with `system:masters` beside its own groups, so that RBAC
lets the request reach admission and what is measured is the policy's
answer -- the workload's own account is asked once without it as well.
`lab-w` is a workload's namespace, the applier's; `lab-p` one labelled as
the plane's are, asked with a ConfigMap alone; `lab-o` an administrator's,
unlabelled. Ten kinds, each created, updated (a label) and deleted:

| Requester | `lab-w` (30) | `lab-p` (3) | `lab-o` (30) |
| --- | --- | --- | --- |
| the applier, `system:k3s-supervisor` | admitted 28 | admitted 3 | admitted 30 |
| the namespace controller, a service account of `kube-system` | admitted 28 | admitted 3 | admitted 30 |
| the scheduler, `system:kube-scheduler` | admitted 28 | admitted 3 | admitted 30 |
| the controller manager by its own user, `system:kube-controller-manager` | refused 28 | refused 3 | admitted 30 |
| the kubelet, `system:node:node1` | refused 27 | refused 3 | admitted 27 |
| an operator's service account (`cnpg-system:cnpg-manager`), not on the list | refused 28 | refused 3 | admitted 30 |
| the administrator, `system:admin` | refused 28 | refused 3 | admitted 30 |
| a workload's own service account | refused 28 | refused 3 | admitted 30 |
| a workload's own service account, with its own rights alone | refused by RBAC 30 | refused by RBAC 3 | refused by RBAC 30 |

The two requests short of 30 in `lab-w` are the update and the delete of
a claim named `probe`, which the lab's workload does not have ("not
found"); the kubelet's third is the node restriction's "may only update
PVC status". Each refusal said, for example: "ValidatingAdmissionPolicy
'atomos-workload-objects' with binding 'atomos-workload-objects' denied
request: system:admin may not CREATE deployments lab-w/hand: a workload's
objects are written by atomos alone (roadmap M5.88, Q-396)".

| Request | Answer |
| --- | --- |
| the administrator creates a namespace labelled as a workload's | refused, "system:admin may not CREATE namespaces lab-hand" |
| the applier creates it | admitted |
| the administrator labels another namespace as a workload's | refused, "... UPDATE namespaces lab-o" |
| the administrator takes the label from a workload's namespace | refused, "... UPDATE namespaces lab-w" |
| the administrator gives a workload's namespace another label | refused (every update of the namespace is the applier's) |
| the administrator takes the label away through `status` | refused, "... UPDATE namespaces/status lab-w" |
| the administrator takes the label away through `finalize` | refused, "... UPDATE namespaces/finalize lab-w" |
| the namespace controller finalizes a workload's namespace | admitted |
| the administrator deletes a workload's namespace | refused, "... DELETE namespaces lab-w" |
| the administrator deletes another namespace | admitted |
| the applier, the namespace controller delete a workload's namespace | admitted |
| a service account of `kube-system` with a token bound to a pod (extra `authentication.kubernetes.io/pod-name`, `pod-uid`, `node-name`, `node-uid`, `credential-id`) creates a ConfigMap in `lab-w` | refused, "system:serviceaccount:kube-system:lab-probe may not CREATE configmaps lab-w/token" |
| the same account with a token bound to none (extra `credential-id` alone, as the controllers' in run 4) | admitted |
| the scheduler names the node of a claim of a class that waits for its first consumer (`volumeBindingMode: WaitForFirstConsumer`) | admitted: `volume.kubernetes.io/selected-node: node1` written on the claim |

**The controls**, for real on the applier's workload in `lab-w`: the
applier's Deployment and StatefulSet rolled out -- their ReplicaSet, pods
and claim made by the controllers, admitted; the administrator's `exec`
(`uid=1000 gid=1000 groups=1000,2000`), `logs`, `debug` with an ephemeral
container, `scale` to two copies, a `status` patch and an eviction (201)
each worked, and the Deployment rolled out again after the eviction.

**The breaker:** the binding patched to `Warn` alone, the administrator's
Deployment into `lab-w` was admitted with the policy's warning
("Validation failed for ValidatingAdmissionPolicy
'atomos-workload-objects' ... system:admin may not CREATE deployments
lab-w/hand"); patched to `Deny` again, refused.

In run 5 the lab's StatefulSet did not roll out again in the partition: its
claim waited for the lab's storage class, which the requesters' section had
taken away with the first manifest ("storageclass.storage.k8s.io
\"lab-local\" not found") -- the lab's own; run 6 kept the class, and it
rolled out.

## What follows

**For part 2 (47-podconfine), its inputs:**

- **`hostUsers: false` for every workload and plane pod**, with no
  condition on the volume kind: the ZFS-backed claim is id-mapped as the
  `emptyDir`s are, and files land on the dataset with the container's ids.
- **`restricted` stays the standard, and covers an image whose user is
  root:** inside its own user namespace the API server admits it, so a
  root image needs no `baseline`. `starts_as: root` -- `baseline` and
  `CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE` inside the user namespace,
  acknowledged -- remains for an image that drops privileges or chowns at
  its start (Uptime Kuma ran with it; Nextcloud did not, a fact about that
  image to be read before it is promised).
- **No capability for a low port:** containerd's
  `ip_unprivileged_port_start=0` holds in every pod; no
  `NET_BIND_SERVICE` is ever added.
- **`emptyDir` is memory on a member:** `/var/lib/kubelet` is in `/var`,
  in memory; every `emptyDir` atomos derives -- `scratch` and Q-261's
  `/tmp`, `/run`, `/var/tmp` -- takes `medium: Memory` and a `sizeLimit`,
  so that what it costs is said and bounded, and a workload's pod is
  sized with it.
- **The default deny holds against the node:** k3s's network policy
  controller applies an egress rule to the node's own addresses and to
  the API server's service, so a workload's derived policy denies egress
  to them unless a derived edge names them; no edge of a workload names
  the node.
- **The fsGroup:** the files of a Secret are `root:fsGroup` with the
  Secret's `defaultMode`; a workload that reads a Secret as its own user
  needs the group's read bit, `0440` -- the projection (M5.89) sets it.
- **AppArmor (M4.97's per-pod claim):** containerd confines a container only where AppArmor's userspace is
  on the node: with `apparmor_parser` it gave every container
  `cri-containerd.apparmor.d (enforce)`; without it -- the image as it is
  -- every container ran `unconfined`, and a pod that asks for
  `RuntimeDefault` was admitted by Pod Security and never started ("apparmor
  is not supported"). So the per-pod claim (`attr/current` is
  `cri-containerd.apparmor.d (enforce)`) waits for 47-apparmor1's
  userspace on the image, and part 2 asks for no AppArmor profile in a
  pod's spec until then: one asked for is a pod that does not run.
  **Follow-up 2026-12-30** (block apparmorenforced; the coordinator's
  ruling on its review, decision 1): the parser is in the image of every
  member of a cluster (`atomos_config::expectations::parser_on`), as
  Debian's `apparmor` with the files dpkg keeps of it, whether or not a
  unit of the member's is enforced; containerd is named the parser's second
  runner, beside the enforced profiles' loaders, by
  `hardening:apparmor/parser_run_by_loaders_alone`; and the QEMU test
  `enforced::a_member_s_pod_runs_under_containerd_s_profile_and_nothing_else_loads_one`
  starts a pod that asks for `RuntimeDefault` on a member and reads its
  process's label, `cri-containerd.apparmor.d (enforce)`, the kernel
  holding no profile but the image's enforced ones and containerd's. The
  per-pod claim stays M4.97's.

**For the cluster (M5.1) beside this row:** the kubelet's eviction
manager needs OpenZFS's `zfs` on k3s's `PATH` -- which systemd's default
`PATH` gives the image's unit today. A claim that the eviction manager
synchronises (the kubelet's own `eviction_manager` lines, or the node's
`MemoryPressure` condition reported) would hold it; it is named to the
cluster's row, not built here.

**The plane's taint** (§7.2) is left to part 2, though 47-workloadcore1
(M5.87's part 1) is on this base: the taint's key is a name atomos coins
-- `atomos.ts13.de/plane` by decision 0319 -- which needs the namespace
crate where k3s's settings are written, and nothing on this base yet
places or tolerates a plane's workload, what the cluster is given and
runs being M5.87's part 2. k3s sets a node's taints (`node-taint`) as
the node registers, not at every start: a plane moved to another member
leaves the old one's taint until it is taken away.

## The harness

The four files ran from `lab/` in the block's directory on the VM; they
are kept here, and nowhere in the tree.

### `lab/run.py`

What it does: outside the guest: the pinned downloads, OpenZFS built for the kernel, the pool's disk, the two `virtiofsd` and QEMU. Run as `python3 -I lab/run.py <label>` from the
block's directory.

```python
"""Measurement 0400's harness, outside: run on a build VM as
`python3 -I lab/run.py <label>` from the block's directory.

It fetches the k3s release atomos pins (held to the module's SHA-256) and
OpenZFS 2.4.5 (held to the zfs module's SHA-256), builds OpenZFS's kernel
modules and programs against the VM's Debian 13 kernel 6.12.122+deb13-amd64
(the image's kernel package, linux-image-amd64), and boots that kernel in a
QEMU guest whose root is the VM's own, read-only over virtiofs, with a
second, writable share for the results and a raw disk for the pool. The
guest's init is lab/guest.py. Everything it writes is under target/podlab.
Unprivileged: a user and mount namespace of its own, QEMU's user network
(the guest reaches the internet, which pulls the pods' images).
"""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import time

BLOCK = pathlib.Path.cwd()
WORK = BLOCK / "target" / "podlab"
CACHE = WORK / "cache"
LAB = BLOCK / "lab"
KERNEL_RELEASE = "6.12.122+deb13-amd64"
K3S_VERSION = "v1.37.4+k3s1"
K3S_SHA256 = "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107"
ZFS_VERSION = "2.4.5"
ZFS_SHA256 = "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec"


def say(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetched(url, name, wanted):
    path = CACHE / name
    if not path.exists() or sha256(path) != wanted:
        CACHE.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(".part")
        subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(partial), url], check=True)
        got = sha256(partial)
        if got != wanted:
            raise SystemExit(f"{url}: sha256 {got}, pinned {wanted}")
        partial.rename(path)
    say("held to its pin:", name, wanted)
    return path


def openzfs():
    tarball = fetched(
        f"https://github.com/openzfs/zfs/releases/download/zfs-{ZFS_VERSION}/zfs-{ZFS_VERSION}.tar.gz",
        f"zfs-{ZFS_VERSION}.tar.gz",
        ZFS_SHA256,
    )
    built = WORK / f"zfs-{ZFS_VERSION}" / "built"
    root = WORK / "zfsroot"
    if built.exists():
        return WORK / f"zfs-{ZFS_VERSION}", root
    source = WORK / f"zfs-{ZFS_VERSION}"
    if source.exists():
        shutil.rmtree(source)
    subprocess.run(["tar", "-xzf", str(tarball), "-C", str(WORK)], check=True)
    jobs = str(max(4, (os.cpu_count() or 8) * 3 // 4))
    subprocess.run(
        [
            "./configure",
            "--prefix=/usr",
            "--sysconfdir=/etc",
            "--with-config=all",
            f"--with-linux=/usr/src/linux-headers-{KERNEL_RELEASE.rsplit('-', 1)[0]}-common",
            f"--with-linux-obj=/usr/src/linux-headers-{KERNEL_RELEASE}",
        ],
        cwd=source,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(["make", "-j", jobs], cwd=source, check=True, stdout=subprocess.DEVNULL)
    if root.exists():
        shutil.rmtree(root)
    subprocess.run(
        ["make", "install", f"DESTDIR={root}"], cwd=source, check=True, stdout=subprocess.DEVNULL
    )
    built.write_text("built\n")
    return source, root


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "run"
    WORK.mkdir(parents=True, exist_ok=True)
    k3s = fetched(
        f"https://github.com/k3s-io/k3s/releases/download/{K3S_VERSION.replace('+', '%2B')}/k3s",
        "k3s",
        K3S_SHA256,
    )
    k3s.chmod(0o755)
    source, zfsroot = openzfs()
    out = WORK / f"out-{label}-{time.strftime('%Y%m%dT%H%M%S')}"
    out.mkdir()
    disk = out / "pool.img"
    subprocess.run(["truncate", "-s", "40G", str(disk)], check=True)
    # What the guest is told, as files on the writable share.
    (out / "lab.env").write_text(
        "\n".join(
            [
                f"K3S={k3s}",
                f"ZFS_MODULES={source / 'module'}",
                f"ZFS_ROOT={zfsroot}",
                f"LAB={LAB}",
                f"BLOCK={BLOCK}",
                f"LABEL={label}",
            ]
        )
        + "\n"
    )
    sockets = out / "sockets"
    sockets.mkdir()
    inner = [
        sys.executable,
        "-I",
        str(LAB / "run.py"),
        "--inside",
        str(out),
    ]
    say("starting the guest; results in", out)
    status = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--mount", "--"] + inner
    ).returncode
    console = out / "console.log"
    say("guest ended with", status, "; console", console)
    disk.unlink()
    print(f"RESULTS {out}")
    return status


def inside(out):
    out = pathlib.Path(out)
    sockets = out / "sockets"
    shares = []
    for tag, directory, extra in [("root", "/", ["--readonly"]), ("out", str(out), [])]:
        socket = sockets / f"{tag}.sock"
        shares.append(
            subprocess.Popen(
                [
                    "/usr/libexec/virtiofsd",
                    "--socket-path",
                    str(socket),
                    "--shared-dir",
                    directory,
                    "--sandbox",
                    "none",
                    "--cache",
                    "auto",
                ]
                + extra,
                stdout=subprocess.DEVNULL,
                stderr=open(out / f"virtiofsd-{tag}.log", "w"),
            )
        )
        for _ in range(100):
            if socket.exists():
                break
            time.sleep(0.1)
    memory = "16G"
    command = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm",
        "-cpu", "host",
        "-smp", "8",
        "-m", memory,
        "-object", f"memory-backend-memfd,id=mem,size={memory},share=on",
        "-numa", "node,memdev=mem",
        "-nographic",
        "-no-reboot",
        "-serial", f"file:{out / 'console.log'}",
        "-monitor", "none",
        "-kernel", f"/boot/vmlinuz-{KERNEL_RELEASE}",
        "-append",
        "console=ttyS0 root=root rootfstype=virtiofs ro panic=-1 "
        f"lab_out={out} init=/usr/bin/python3 -- -I {LAB / 'guest.py'}",
        "-chardev", f"socket,id=fs0,path={sockets / 'root.sock'}",
        "-device", "vhost-user-fs-pci,chardev=fs0,tag=root",
        "-chardev", f"socket,id=fs1,path={sockets / 'out.sock'}",
        "-device", "vhost-user-fs-pci,chardev=fs1,tag=out",
        "-drive", f"file={out / 'pool.img'},if=virtio,format=raw,cache=none,aio=io_uring",
        "-netdev", "user,id=n0",
        "-device", "virtio-net-pci,netdev=n0",
        "-device", "virtio-rng-pci",
    ]
    status = subprocess.run(["timeout", "4800"] + command).returncode
    for share in shares:
        share.terminate()
        share.wait()
    return status


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--inside":
        sys.exit(inside(sys.argv[2]))
    sys.exit(main())
```

### `lab/guest.py`

What it does: the guest's first process: the mounts, OpenZFS's pool and datasets, k3s's configuration from the module's golden, and k3s.

```python
"""Measurement 0400's harness, inside: the guest's init (PID 1).

Mounts what a kernel needs, loads OpenZFS, makes an encrypted pool with
atomos's root properties (compression lz4, atime off, xattr sa, acltype
posixacl, legacy mounts) and its datasets for k3s's data, the kubelet's
pods and one volume, starts the pinned k3s with atomos's configuration as
the k3s module writes it (its golden: crates/atomos-modules/tests/golden/
k3s/cluster-member.txt), lays atomos's admission policies among its
manifests, and asks the spike's questions (lab/spike.py). Every answer is
written to the results share; the machine is powered off at the end.
"""

import ctypes
import json
import os
import pathlib
import subprocess
import sys
import time
import traceback

LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_BIND, MS_REC, MS_SHARED = 1, 2, 4, 8, 4096, 16384, 1 << 20


def mount(source, target, kind, flags=0, data=""):
    pathlib.Path(target).mkdir(parents=True, exist_ok=True)
    if LIBC.mount(source.encode(), target.encode(), kind.encode() if kind else None, flags,
                  data.encode() if data else None) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"mount {source} on {target} ({kind}): {os.strerror(error)}")


OUT = pathlib.Path("/mnt/out")
STARTED = time.monotonic()


def log(*words):
    line = f"[{time.monotonic() - STARTED:8.1f}] " + " ".join(str(word) for word in words)
    print(line, flush=True)
    with open(OUT / "guest.log", "a") as handle:
        handle.write(line + "\n")


def run(command, check=True, env=None, timeout=600, quiet=False, input=None):
    done = subprocess.run(command, capture_output=True, text=True, env=env, timeout=timeout, input=input)
    if not quiet:
        log("$", " ".join(command), "->", done.returncode)
        if done.stdout.strip():
            log(done.stdout.rstrip()[-4000:])
        if done.stderr.strip():
            log("stderr:", done.stderr.rstrip()[-4000:])
    if check and done.returncode != 0:
        raise RuntimeError(f"{command}: {done.returncode}: {done.stderr}")
    return done


def setup():
    mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755")
    mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=620,ptmxmode=666")
    mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV)
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, "nsdelegate")
    mount("securityfs", "/sys/kernel/security", "securityfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("bpf", "/sys/fs/bpf", "bpf", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    # Where the root (read-only) has no directory, a tmpfs above holds one.
    for place in ["/run", "/tmp", "/var", "/root", "/mnt", "/opt"]:
        mount("tmpfs", place, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    mount("out", str(OUT), "virtiofs")
    # /etc writable above the VM's own: k3s writes /etc/rancher.
    subprocess.run(["/usr/sbin/modprobe", "overlay"], check=True)
    for place in ["/run/lab/etc/upper", "/run/lab/etc/work"]:
        pathlib.Path(place).mkdir(parents=True, exist_ok=True)
    mount("overlay", "/etc", "overlay", 0,
          "lowerdir=/etc,upperdir=/run/lab/etc/upper,workdir=/run/lab/etc/work")
    # The kubelet and containerd propagate their mounts.
    if LIBC.mount(b"none", b"/", None, MS_REC | MS_SHARED, None) != 0:
        log("making / shared failed:", os.strerror(ctypes.get_errno()))
    for place in ["/var/lib/rancher/k3s", "/var/lib/kubelet", "/var/log", "/var/tmp", "/run/lab"]:
        pathlib.Path(place).mkdir(parents=True, exist_ok=True)
    pathlib.Path("/etc/resolv.conf").unlink(missing_ok=True)
    pathlib.Path("/etc/resolv.conf").write_text("nameserver 10.0.2.3\n")
    pathlib.Path("/etc/hosts").write_text("127.0.0.1 localhost\n10.0.2.15 node1\n")
    pathlib.Path("/etc/hostname").write_text("node1\n")
    name = b"node1"
    LIBC.sethostname(name, len(name))


def environment():
    values = {}
    for line in (OUT / "lab.env").read_text().splitlines():
        key, _, value = line.partition("=")
        values[key] = value
    return values


def network():
    for module in ["virtio_net", "virtio_blk", "overlay", "br_netfilter", "wireguard", "vxlan",
                   "nf_conntrack", "ip_tables", "iptable_nat", "iptable_filter", "iptable_mangle",
                   "ip6_tables", "xt_conntrack", "xt_comment", "xt_mark", "xt_multiport",
                   "xt_set", "ip_set", "ip_set_hash_ip", "ip_set_hash_net", "ip_set_hash_ipport",
                   "nf_tables", "nft_compat", "veth", "bridge", "xt_physdev", "xt_addrtype",
                   "xt_MASQUERADE", "xt_nat", "xt_tcpudp", "xt_limit", "xt_NFLOG", "nfnetlink_log"]:
        run(["/usr/sbin/modprobe", module], check=False, quiet=True)
    run(["/usr/sbin/ip", "link", "set", "lo", "up"])
    run(["/usr/sbin/ip", "link", "set", "eth0", "up"])
    run(["/usr/sbin/ip", "addr", "add", "10.0.2.15/24", "dev", "eth0"])
    run(["/usr/sbin/ip", "route", "add", "default", "via", "10.0.2.2"])


def kernel_settings():
    # The hardening module's and the cluster's (atomos_config::schema::Config::cluster_sysctls),
    # which `protect-kernel-defaults` holds the kubelet to.
    settings = {
        "vm.overcommit_memory": "1",
        "vm.panic_on_oom": "0",
        "kernel.panic_on_oops": "1",
        "kernel.panic": "10",
        "kernel.keys.root_maxkeys": "1000000",
        "kernel.keys.root_maxbytes": "25000000",
        "net.ipv4.ip_forward": "1",
        "kernel.yama.ptrace_scope": "2",
        "kernel.kptr_restrict": "2",
        "kernel.dmesg_restrict": "1",
        "kernel.unprivileged_bpf_disabled": "1",
        "vm.unprivileged_userfaultfd": "0",
        "fs.protected_fifos": "2",
        "fs.protected_regular": "2",
        "fs.protected_symlinks": "1",
        "fs.protected_hardlinks": "1",
        "net.ipv6.conf.all.disable_ipv6": "1",
        "net.ipv6.conf.default.disable_ipv6": "1",
    }
    for key, value in settings.items():
        path = pathlib.Path("/proc/sys") / key.replace(".", "/")
        try:
            path.write_text(value)
        except OSError as error:
            log("sysctl", key, "not written:", error)


def cgroups():
    root = pathlib.Path("/sys/fs/cgroup")
    init = root / "init"
    init.mkdir(exist_ok=True)
    (init / "cgroup.procs").write_text(str(os.getpid()))
    controllers = (root / "cgroup.controllers").read_text().split()
    log("cgroup controllers:", controllers)
    (root / "cgroup.subtree_control").write_text(" ".join(f"+{name}" for name in controllers))
    workload = root / "workload"
    workload.mkdir(exist_ok=True)
    (workload / "cgroup.subtree_control").write_text(
        " ".join(f"+{name}" for name in controllers if name in {"cpu", "cpuset", "memory", "pids", "hugetlb", "io"})
    )


def zfs(values):
    modules = pathlib.Path(values["ZFS_MODULES"])
    for module in ["spl", "zfs"]:
        candidates = list(modules.rglob(f"{module}.ko"))
        run(["/usr/sbin/insmod", str(candidates[0])])
    log("OpenZFS module version:", pathlib.Path("/sys/module/zfs/version").read_text().strip())
    root = pathlib.Path(values["ZFS_ROOT"])
    env = dict(os.environ, LD_LIBRARY_PATH=str(root / "usr/lib"), PATH=f"{root}/usr/sbin:/usr/sbin:/usr/bin")
    zpool, zfs_ = str(root / "usr/sbin/zpool"), str(root / "usr/sbin/zfs")
    run(["/usr/sbin/sfdisk", "/dev/vda"], input="label: gpt\n,,\n")
    for _ in range(50):
        if pathlib.Path("/dev/vda1").exists():
            break
        time.sleep(0.1)
    key = pathlib.Path("/run/lab/pool.key")
    key.write_text(os.urandom(32).hex())
    run([zpool, "create", "-f", "-o", "ashift=12",
         "-O", "compression=lz4", "-O", "atime=off", "-O", "xattr=sa", "-O", "acltype=posixacl",
         "-O", "mountpoint=legacy", "-O", "canmount=off",
         "-O", "encryption=aes-256-gcm", "-O", "keyformat=hex", "-O", f"keylocation=file://{key}",
         "tank", "/dev/vda1"], env=env)
    # As on a member: k3s's data on the pool's dataset, the kubelet's root
    # in /var, the writable layer in memory (decision 0094). Run 2 put the
    # kubelet's root on a dataset too: the kubelet refused to start, "failed
    # to get rootfs info: cannot find filesystem info for device
    # tank/kubelet".
    for dataset, place in [("k3s", "/var/lib/rancher/k3s"),
                           ("volume", "/var/lib/lab/volume"), ("claimed", "/var/lib/lab/claimed")]:
        run([zfs_, "create", "-o", "mountpoint=legacy", f"tank/{dataset}"], env=env)
        mount(f"tank/{dataset}", place, "zfs")
    run([zfs_, "get", "-H", "-o", "name,property,value",
         "compression,atime,xattr,acltype,encryption,mountpoint", "tank/volume"], env=env)
    return env


def golden_files(block):
    """The files the k3s module writes, read from its golden."""
    text = (block / "crates/atomos-modules/tests/golden/k3s/cluster-member.txt").read_text()
    files, current, lines = {}, None, []
    for line in text.splitlines():
        if line.startswith("== "):
            if current:
                files[current] = "\n".join(lines) + "\n"
            header = line[3:]
            current = header.split("  ", 1)[0] if "  file," in header else None
            lines = []
        elif current:
            lines.append(line)
    if current:
        files[current] = "\n".join(lines) + "\n"
    return files


def k3s_start(values):
    block = pathlib.Path(values["BLOCK"])
    files = golden_files(block)
    log("files of the module's golden:", sorted(files))
    config = files["/etc/rancher/k3s/config.yaml"]
    lines = []
    for line in config.splitlines():
        if line.startswith("node-name:"):
            line = "node-name: node1"
        elif line.startswith("node-ip:"):
            line = "node-ip: 10.0.2.15"
        elif line.startswith("advertise-address:"):
            line = "advertise-address: 10.0.2.15"
        elif line.startswith("flannel-iface:"):
            line = "flannel-iface: eth0"
        elif line.startswith("disable-default-registry-endpoint:"):
            # The lab's one departure: the pods' images are pulled from their
            # publishers, which no member does (decision 0148).
            line = "disable-default-registry-endpoint: false"
        lines.append(line)
    lines.append("cluster-init: true")
    etc = pathlib.Path("/etc/rancher/k3s")
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "config.yaml").write_text("\n".join(lines) + "\n")
    for name in ["admission.yaml", "audit-policy.yaml"]:
        (etc / name).write_text(files[f"/etc/rancher/k3s/{name}"])
    pathlib.Path("/run/atomos-k3s").mkdir(parents=True, exist_ok=True)
    pathlib.Path("/run/atomos-k3s/token").write_text(os.urandom(16).hex() + "\n")
    manifests = pathlib.Path("/var/lib/rancher/k3s/server/manifests")
    manifests.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        if name.startswith("/etc/rancher/k3s/") and "kind: ValidatingAdmissionPolicy\n" in text:
            target = manifests / ("atomos-" + pathlib.Path(name).name)
            target.write_text(text)
            log("laid", name, "at", target)
    log("k3s config:\n" + (etc / "config.yaml").read_text())
    if "noparser" in values.get("LABEL", ""):
        # As the image is today: no AppArmor userspace (47-apparmor1 brings
        # it). /sbin is /usr/sbin; a whiteout in an overlay above it takes
        # apparmor_parser away and leaves every other program.
        for place in ["/run/lab/sbin/upper", "/run/lab/sbin/work"]:
            pathlib.Path(place).mkdir(parents=True, exist_ok=True)
        os.mknod("/run/lab/sbin/upper/apparmor_parser", 0o600 | 0o020000, os.makedev(0, 0))
        mount("overlay", "/usr/sbin", "overlay", 0,
              "lowerdir=/usr/sbin,upperdir=/run/lab/sbin/upper,workdir=/run/lab/sbin/work")
        log("apparmor_parser present:", os.path.exists("/sbin/apparmor_parser"),
            os.path.exists("/usr/sbin/apparmor_parser"))
    k3s = values["K3S"]
    # mount and umount without their set-user-ID bit: over virtiofs in the
    # lab's user namespace the VM's root files are nobody's, and a
    # set-user-ID program runs as nobody (the kubelet mounts a local volume
    # with mount(8)). And OpenZFS's programs on the PATH, as the image has
    # them in /usr/sbin.
    tools = pathlib.Path("/opt/bin")
    tools.mkdir(parents=True, exist_ok=True)
    for program in ["mount", "umount"]:
        target = tools / program
        target.write_bytes(pathlib.Path(f"/usr/bin/{program}").read_bytes())
        target.chmod(0o755)
    zfsroot = values["ZFS_ROOT"]
    env = dict(os.environ, PATH=f"/opt/bin:{zfsroot}/usr/sbin:/usr/sbin:/usr/bin:/sbin:/bin",
               LD_LIBRARY_PATH=f"{zfsroot}/usr/lib", HOME="/root")
    handle = open(OUT / "k3s.log", "w")
    process = subprocess.Popen([k3s, "server"], stdout=handle, stderr=subprocess.STDOUT, env=env,
                               cwd="/", start_new_session=True)
    log("k3s started, pid", process.pid)
    return process, env, files


def main():
    setup()
    values = environment()
    log("guest up; kernel", os.uname().release)
    network()
    kernel_settings()
    cgroups()
    zenv = zfs(values)
    process, env, _ = k3s_start(values)
    sys.path.insert(0, values["LAB"])
    import spike  # noqa: E402

    spike.main(values, env, zenv, process, log, run, OUT)


if __name__ == "__main__":
    try:
        main()
    except BaseException:  # the machine is powered off whatever happened
        try:
            log("FAILED:\n" + traceback.format_exc())
        except BaseException:
            print(traceback.format_exc(), flush=True)
    finally:
        try:
            os.sync()
        finally:
            LIBC.reboot(0x4321FEDC)  # RB_POWER_OFF
```

### `lab/spike.py`

What it does: the questions of items 1 (a) to (f) and the writers of a workload's namespace.

```python
"""Measurement 0400's questions, asked inside the guest once k3s runs.

Each section writes what the kernel, the API server, containerd and the
pods said, verbatim, to a file of its own on the results share, and a line
of its verdict to verdicts.jsonl. A section that fails is recorded and the
next is asked.
"""

import json
import os
import pathlib
import re
import subprocess
import time
import traceback
import urllib.request

BUSYBOX = "docker.io/library/busybox:1.37.0"
POLICY = "atomos-workload-objects"
LABELS_POLICY = "atomos-pod-security-labels"
MANAGED_BY = "app.kubernetes.io/managed-by"

S = {}


def setup(values, env, zenv, process, log, run, out):
    S.update(values=values, env=env, zenv=zenv, process=process, log=log, run=run, out=out)
    S["k3s"] = values["K3S"]


def log(*words):
    S["log"](*words)


def record(name, text):
    with open(S["out"] / f"{name}.txt", "a") as handle:
        handle.write(text if text.endswith("\n") else text + "\n")


def verdict(section, **fields):
    fields["section"] = section
    with open(S["out"] / "verdicts.jsonl", "a") as handle:
        handle.write(json.dumps(fields, sort_keys=True) + "\n")
    log("VERDICT", json.dumps(fields, sort_keys=True))


def kubectl(*args, input=None, timeout=120, as_user=None, groups=()):
    command = [S["k3s"], "kubectl", "--request-timeout=60s"]
    if as_user:
        command += [f"--as={as_user}"] + [f"--as-group={group}" for group in groups]
    command += list(args)
    done = subprocess.run(command, capture_output=True, text=True, input=input, timeout=timeout,
                          env=S["env"])
    return done


def said(done):
    return (done.stdout + done.stderr).strip()


def apply(objects, *extra, as_user=None, groups=()):
    text = "\n---\n".join(json.dumps(obj) for obj in objects)
    return kubectl("apply", "-f", "-", *extra, input=text, as_user=as_user, groups=groups)


def create(objects, *extra, as_user=None, groups=()):
    text = "\n---\n".join(json.dumps(obj) for obj in objects)
    return kubectl("create", "-f", "-", *extra, input=text, as_user=as_user, groups=groups)


def namespace(name, labels=None):
    obj = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}}
    if labels:
        obj["metadata"]["labels"] = labels
    return obj


def restricted_container(name, image, command, user=1000, mounts=(), root=False, extra=None):
    context = {
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
        "readOnlyRootFilesystem": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    if not root:
        context["runAsNonRoot"] = True
        context["runAsUser"] = user
        context["runAsGroup"] = user
    if extra:
        context.update(extra)
    container = {"name": name, "image": image, "securityContext": context,
                 "volumeMounts": list(mounts)}
    if command:
        container["command"] = command
    return container


def pod(name, ns, containers, host_users, volumes=(), pod_context=None, labels=None):
    spec = {
        "hostUsers": host_users,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "terminationGracePeriodSeconds": 2,
        "containers": containers,
        "volumes": list(volumes),
    }
    if pod_context:
        spec["securityContext"] = pod_context
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": ns, "labels": labels or {"app": name}},
            "spec": spec}


def wait_ready(kind_name, ns, seconds=300):
    done = kubectl("wait", "--for=condition=Ready", kind_name, "-n", ns, f"--timeout={seconds}s",
                   timeout=seconds + 30)
    return done.returncode == 0, said(done)


def container_pid(ns, pod_name, container):
    done = subprocess.run([S["k3s"], "crictl", "ps", "-o", "json", "--namespace", ns, "--pod",
                           pod_id(ns, pod_name), "--name", f"^{container}$"],
                          capture_output=True, text=True, env=S["env"])
    listed = json.loads(done.stdout or "{}").get("containers", [])
    if not listed:
        return None
    inspected = subprocess.run([S["k3s"], "crictl", "inspect", listed[0]["id"]], capture_output=True,
                               text=True, env=S["env"])
    info = json.loads(inspected.stdout)
    return info.get("info", {}).get("pid"), info


def pod_id(ns, name):
    done = subprocess.run([S["k3s"], "crictl", "pods", "-o", "json", "--namespace", ns, "--name",
                           f"^{name}$"], capture_output=True, text=True, env=S["env"])
    listed = json.loads(done.stdout or "{}").get("items", [])
    return listed[0]["id"] if listed else "none"


def read(path):
    try:
        return pathlib.Path(path).read_text().strip()
    except OSError as error:
        return f"<{error}>"


def section(function):
    def wrapped(*args, **kwargs):
        name = function.__name__
        log("== section", name)
        try:
            return function(*args, **kwargs)
        except BaseException:
            text = traceback.format_exc()
            log(f"section {name} failed:\n{text}")
            verdict(name, failed=text[-2000:])
            return None
    return wrapped


@section
def ready():
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        if kubectl("get", "--raw=/readyz").returncode == 0:
            break
        if S["process"].poll() is not None:
            raise RuntimeError(f"k3s ended with {S['process'].returncode}")
        time.sleep(2)
    done = kubectl("wait", "--for=create", "node/node1", "--timeout=300s", timeout=330)
    log("node created:", said(done))
    ok, text = wait_ready("node/node1", "default", 600)
    verdict("ready", node_ready=ok, said=text)
    if not ok:
        raise RuntimeError("no node ready")
    # The policies k3s applied from the manifests.
    for kind in ["validatingadmissionpolicy", "validatingadmissionpolicybinding"]:
        record("facts", f"== {kind}\n" + said(kubectl("get", kind, "-o", "yaml")))


@section
def facts():
    for command in [
        [S["k3s"], "--version"],
        [S["k3s"], "kubectl", "version", "-o", "json"],
        [S["k3s"], "crictl", "version"],
        [S["k3s"], "crictl", "info"],
        [S["k3s"], "ctr", "version"],
    ]:
        done = subprocess.run(command, capture_output=True, text=True, env=S["env"])
        record("facts", f"$ {' '.join(command)}\n{said(done)}\n")
    data = pathlib.Path("/var/lib/rancher/k3s/data/current/bin")
    for program in ["runc", "containerd", "containerd-shim-runc-v2"]:
        done = subprocess.run([str(data / program), "--version"], capture_output=True, text=True)
        record("facts", f"$ {program} --version\n{said(done)}\n")
    record("facts", "$ uname -a\n" + " ".join(os.uname()) + "\n")
    record("facts", "zfs module " + read("/sys/module/zfs/version"))
    record("facts", "apparmor enabled " + read("/sys/module/apparmor/parameters/enabled"))
    record("facts", "lsm " + read("/sys/kernel/security/lsm"))
    record("facts", "max_user_namespaces " + read("/proc/sys/user/max_user_namespaces"))
    node = json.loads(kubectl("get", "node", "node1", "-o", "json").stdout)
    record("facts", "node status.nodeInfo " + json.dumps(node["status"]["nodeInfo"], indent=1))
    record("facts", "node status.runtimeHandlers " + json.dumps(node["status"].get("runtimeHandlers"), indent=1))
    record("facts", "node status.features " + json.dumps(node["status"].get("features"), indent=1))
    gates = said(kubectl("get", "--raw=/metrics"))
    lines = [line for line in gates.splitlines() if line.startswith("kubernetes_feature_enabled")]
    record("gates-apiserver", "\n".join(lines))
    kubelet = said(kubectl("get", "--raw=/api/v1/nodes/node1/proxy/metrics"))
    lines = [line for line in kubelet.splitlines() if line.startswith("kubernetes_feature_enabled")]
    record("gates-kubelet", "\n".join(lines))
    record("kubelet-configz", said(kubectl("get", "--raw=/api/v1/nodes/node1/proxy/configz")))
    wanted = {}
    for name in ["UserNamespacesSupport", "UserNamespacesPodSecurityStandards", "AppArmor",
                 "AppArmorFields", "ProcMountType", "UserNamespacesHostNetworkSupport"]:
        for line in gates.splitlines():
            if f'name="{name}"' in line and line.startswith("kubernetes_feature_enabled"):
                wanted[f"apiserver {name}"] = line
        for line in kubelet.splitlines():
            if f'name="{name}"' in line and line.startswith("kubernetes_feature_enabled"):
                wanted[f"kubelet {name}"] = line
    verdict("facts", gates=wanted, user_namespaces=node["status"].get("features"))


def lab_volumes():
    """Static local volumes on the pool's datasets: atomos-local, the
    class decision 0127 names, is not on this base (45-csidriver1)."""
    pvs = []
    for name, path, claim in [("lab-volume", "/var/lib/lab/volume", None),
                              ("lab-claimed", "/var/lib/lab/claimed", ("lab-w", "data-keeper-0"))]:
        spec = {
            "capacity": {"storage": "1Gi"},
            "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "storageClassName": "lab-local",
            "local": {"path": path},
            "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "In", "values": ["node1"]}]}]}},
        }
        if claim:
            spec["claimRef"] = {"namespace": claim[0], "name": claim[1]}
        pvs.append({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": name},
                    "spec": spec})
    return pvs


def workload_manifest(with_workload=True):
    """What the lab hands k3s's deploy controller -- atomos's applier --
    in a manifest of its own: a workload's namespace and the kinds atomos's
    applier writes there, and a plane's namespace."""
    objects = []
    for ns in (["lab-w", "lab-p"] if with_workload else ["lab-p"]):
        labels = {MANAGED_BY: "atomos", "app.kubernetes.io/name": ns}
        objects.append(namespace(ns, labels))
        objects.append({"apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": "settings", "namespace": ns, "labels": labels},
                        "data": {"greeting": "hello"}})
    if not with_workload:
        return objects
    ns, labels = "lab-w", {MANAGED_BY: "atomos", "app.kubernetes.io/name": "probe"}
    meta = lambda name: {"name": name, "namespace": ns, "labels": labels}  # noqa: E731
    template = {
        "metadata": {"labels": labels},
        "spec": {
            "hostUsers": False,
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "terminationGracePeriodSeconds": 2,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000,
                                "fsGroup": 2000, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [restricted_container("probe", BUSYBOX, ["sleep", "100000"])],
        },
    }
    keeper = json.loads(json.dumps(template))
    keeper["metadata"]["labels"] = dict(labels, **{"app.kubernetes.io/name": "keeper"})
    keeper["spec"]["containers"][0]["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
    objects += [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta("probe"),
         "automountServiceAccountToken": False},
        {"apiVersion": "v1", "kind": "Secret", "metadata": meta("probe"),
         "stringData": {"password": "lab"}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta("probe"), "data": {"a": "b"}},
        {"apiVersion": "v1", "kind": "Service", "metadata": meta("probe"),
         "spec": {"selector": {"app.kubernetes.io/name": "probe"}, "ports": [{"port": 80}]}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta("probe"),
         "spec": {"replicas": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": "probe"}},
                  "template": template}},
        {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": meta("keeper"),
         "spec": {"replicas": 1, "serviceName": "keeper",
                  "selector": {"matchLabels": {"app.kubernetes.io/name": "keeper"}},
                  "template": keeper,
                  "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": {
                      "accessModes": ["ReadWriteOnce"], "storageClassName": "lab-local",
                      "resources": {"requests": {"storage": "1Gi"}}}}]}},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": meta("probe"),
         "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": meta("probe"),
         "rules": []},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta("probe"),
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "probe"},
         "subjects": [{"kind": "ServiceAccount", "name": "probe", "namespace": ns}]},
    ]
    return objects


MANIFEST = pathlib.Path("/var/lib/rancher/k3s/server/manifests/lab-workloads.yaml")


def lay(objects):
    MANIFEST.write_text("\n---\n".join(json.dumps(obj) for obj in objects) + "\n")


def audit_events(namespaces, since_line=0):
    events = []
    with open(S["out"] / "k3s.log", errors="replace") as handle:
        for number, line in enumerate(handle):
            if number < since_line or '"audit.k8s.io/v1"' not in line:
                continue
            start = line.find("{")
            try:
                event = json.loads(line[start:])
            except ValueError:
                continue
            ref = event.get("objectRef", {})
            if ref.get("namespace") in namespaces or (
                    ref.get("resource") == "namespaces" and ref.get("name") in namespaces):
                events.append(event)
    return events


def log_length():
    with open(S["out"] / "k3s.log", errors="replace") as handle:
        return sum(1 for _ in handle)


def requesters_table(events):
    table = {}
    for event in events:
        if event.get("verb") in {"get", "list", "watch"}:
            continue
        ref = event.get("objectRef", {})
        user = event.get("user", {})
        key = (user.get("username"), ",".join(sorted(user.get("groups", []))), event.get("verb"),
               ref.get("resource"), ref.get("subresource", ""),
               str(event.get("responseStatus", {}).get("code")),
               json.dumps({k: v for k, v in event.get("annotations", {}).items()
                           if "validation" in k or "policy" in k}, sort_keys=True))
        table[key] = table.get(key, 0) + 1
    return table


@section
def requesters(policy_present):
    """Who writes what in a workload's namespace: atomos's applier (k3s's
    deploy controller), and every controller that derives objects there --
    read from the API server's own audit records. Where the shipped policy
    is there, it is bound to warn and audit alone for this section, so that
    what it would refuse is recorded and nothing is obstructed."""
    if policy_present:
        done = kubectl("patch", "validatingadmissionpolicybinding", POLICY, "--type=merge", "-p",
                       json.dumps({"spec": {"validationActions": ["Warn", "Audit"]}}))
        record("requesters", "bound to warn and audit: " + said(done))
    start = log_length()
    record("requesters", said(apply(lab_volumes())))
    lay(workload_manifest(True))
    found = kubectl("wait", "--for=create", "deployment/probe", "-n", "lab-w", "--timeout=300s", timeout=330)
    record("requesters", "applied: " + said(found))
    rolled = kubectl("rollout", "status", "deployment/probe", "-n", "lab-w", "--timeout=600s", timeout=630)
    kept = kubectl("rollout", "status", "statefulset/keeper", "-n", "lab-w", "--timeout=600s", timeout=630)
    record("requesters", "probe: " + said(rolled) + "\nkeeper: " + said(kept))
    record("requesters", said(kubectl("get", "all,pvc,cm,secret,sa,role,rolebinding,networkpolicy",
                                      "-n", "lab-w", "-o", "wide")))
    # The workload taken out of the manifest: the applier withdraws it.
    lay(workload_manifest(False))
    gone = kubectl("wait", "--for=delete", "namespace/lab-w", "--timeout=600s", timeout=630)
    record("requesters", "withdrawn: " + said(gone))
    time.sleep(5)
    events = audit_events({"lab-w", "lab-p"}, start)
    with open(S["out"] / "requesters-events.jsonl", "w") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    table = requesters_table(events)
    lines = ["count\tuser\tgroups\tverb\tresource\tsubresource\tcode\tpolicy"]
    for key, count in sorted(table.items(), key=lambda item: (item[0][0] or "", item[0][3] or "")):
        lines.append("\t".join([str(count)] + [k or "" for k in key]))
    record("requesters-table", "\n".join(lines))
    verdict("requesters", rolled=rolled.returncode == 0, kept=kept.returncode == 0,
            withdrawn=gone.returncode == 0, rows=len(table))
    if policy_present:
        done = kubectl("patch", "validatingadmissionpolicybinding", POLICY, "--type=merge", "-p",
                       json.dumps({"spec": {"validationActions": ["Deny"]}}))
        record("requesters", "bound to refuse again: " + said(done))


IDS_SCRIPT = r"""
echo "== id"; id
echo "== uid_map"; cat /proc/self/uid_map
echo "== gid_map"; cat /proc/self/gid_map
echo "== status"; grep -E '^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp):' /proc/self/status
echo "== ip_unprivileged_port_start"; cat /proc/sys/net/ipv4/ip_unprivileged_port_start
echo "== attr/current"; cat /proc/self/attr/current 2>&1; echo
echo "== attr/apparmor/current"; cat /proc/self/attr/apparmor/current 2>&1; echo
for d in /scratch /memory /secret /projected /vol /tmp; do
  echo "== dir $d"; ls -lan "$d" 2>&1
  echo "== write $d"; touch "$d/written-by-pod" 2>&1 && ls -lan "$d/written-by-pod"
done
echo "== stat"; for f in /secret/* /projected/* /secret/..data/* /projected/..data/*; do stat -c '%u %g %a %F %n' "$f" 2>&1; stat -L -c 'L %u %g %a %F %n' "$f" 2>&1; done
echo "== mountinfo"; cat /proc/self/mountinfo
echo "== bind 80"; nc -l -p 80 >/dev/null 2>&1 & sleep 2; cat /proc/net/tcp
echo "== bind 80 status"; if grep -q ':0050 00000000:0000 0A' /proc/net/tcp; then echo LISTENING; else echo NOT-LISTENING; fi
echo "== end"
sleep 100000
"""


def ids_pod(name, host_users, ns="lab-s"):
    volumes = [
        {"name": "scratch", "emptyDir": {}},
        {"name": "memory", "emptyDir": {"medium": "Memory"}},
        {"name": "tmp", "emptyDir": {"medium": "Memory"}},
        {"name": "secret", "secret": {"secretName": "lab-secret", "defaultMode": 0o440}},
        {"name": "projected", "projected": {"sources": [
            {"configMap": {"name": "lab-config"}},
            {"downwardAPI": {"items": [{"path": "labels", "fieldRef": {"fieldPath": "metadata.labels"}}]}},
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}}]}},
        {"name": "vol", "persistentVolumeClaim": {"claimName": "lab-volume"}},
    ]
    mounts = [{"name": volume["name"], "mountPath": f"/{volume['name']}"} for volume in volumes]
    container = restricted_container("ids", BUSYBOX, ["sh", "-c", IDS_SCRIPT], mounts=mounts)
    return pod(name, ns, [container], host_users, volumes,
               {"fsGroup": 2000, "runAsUser": 1000, "runAsGroup": 1000, "runAsNonRoot": True,
                "seccompProfile": {"type": "RuntimeDefault"}})


def node_view(ns, name, container):
    found = container_pid(ns, name, container)
    if not found:
        return {"pid": None}
    pid, info = found
    view = {"pid": pid}
    for item in ["uid_map", "gid_map", "attr/current", "attr/apparmor/current", "status"]:
        view[item] = read(f"/proc/{pid}/{item}")
    view["mountinfo"] = read(f"/proc/{pid}/mountinfo")
    view["runtimeSpec.linux.uidMappings"] = info.get("info", {}).get("runtimeSpec", {}).get(
        "linux", {}).get("uidMappings")
    view["runtimeSpec.process.apparmorProfile"] = info.get("info", {}).get("runtimeSpec", {}).get(
        "process", {}).get("apparmorProfile")
    view["runtimeSpec.linux.namespaces"] = info.get("info", {}).get("runtimeSpec", {}).get(
        "linux", {}).get("namespaces")
    return view


def host_stats(paths):
    lines = []
    for path in paths:
        for found in sorted(pathlib.Path("/").glob(path.lstrip("/"))):
            try:
                st = os.lstat(found)
                lines.append(f"{st.st_uid} {st.st_gid} {oct(st.st_mode)} {found}")
            except OSError as error:
                lines.append(f"<{error}> {found}")
    return "\n".join(lines)


@section
def identities():
    """(a), (c), (e), (f): a pod in its own user namespace, beside one in
    the host's, each with an emptyDir, a memory emptyDir, a Secret, a
    projected volume and a claim on a ZFS dataset."""
    record("identities", said(create([namespace("lab-s")])))
    record("identities", said(create([
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "lab-secret", "namespace": "lab-s"},
         "stringData": {"password": "lab"}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "lab-config", "namespace": "lab-s"},
         "data": {"setting": "value"}},
        {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
         "metadata": {"name": "lab-volume", "namespace": "lab-s"},
         "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "lab-local",
                  "volumeName": "lab-volume", "resources": {"requests": {"storage": "1Gi"}}}},
    ])))
    for name, host_users in [("ids-userns", False), ("ids-host", True)]:
        record("identities", f"== create {name}\n" + said(create([ids_pod(name, host_users)])))
    for name, host_users in [("ids-userns", False), ("ids-host", True)]:
        ok, text = wait_ready(f"pod/{name}", "lab-s", 600)
        record("identities", f"== {name} ready={ok} {text}")
        deadline = time.monotonic() + 120
        logs = ""
        while time.monotonic() < deadline:
            logs = said(kubectl("logs", name, "-n", "lab-s"))
            if "== end" in logs:
                break
            time.sleep(2)
        record(f"identities-{name}-pod", logs)
        view = node_view("lab-s", name, "ids")
        record(f"identities-{name}-node", json.dumps(view, indent=1))
        uid = json.loads(kubectl("get", "pod", name, "-n", "lab-s", "-o", "json").stdout)["metadata"]["uid"]
        record(f"identities-{name}-node", "== host's view of the files\n" + host_stats([
            "/var/lib/lab/volume", "/var/lib/lab/volume/*",
            f"/var/lib/kubelet/pods/{uid}/volumes/*/*", f"/var/lib/kubelet/pods/{uid}/volumes/*/*/*",
            f"/var/lib/kubelet/pods/{uid}/volumes/*/*/..data/*"]))
        uid_map = view.get("uid_map", "")
        idmapped = [line for line in view.get("mountinfo", "").splitlines() if "idmapped" in line]
        record(f"identities-{name}-node", "== idmapped mounts\n" + "\n".join(idmapped))
        verdict("identities", pod=name, host_users=host_users, ready=ok, uid_map=uid_map,
                port_80=("LISTENING" if "\nLISTENING" in logs else "NOT-LISTENING"),
                apparmor=view.get("attr/current"), idmapped=len(idmapped),
                written=[line for line in logs.splitlines() if "written-by-pod" in line])


ROOT_SCRIPT = "id; cat /proc/self/uid_map; echo end; sleep 100000"


@section
def root_images():
    """(b): what Pod Security's restricted standard says to a pod whose
    image runs as root, in a user namespace of its own and in the host's."""
    cases = [
        ("root-unset-userns", False, None),
        ("root-zero-userns", False, 0),
        ("root-unset-host", True, None),
        ("root-zero-host", True, 0),
    ]
    for name, host_users, user in cases:
        extra = {} if user is None else {"runAsUser": user}
        container = restricted_container("root", BUSYBOX, ["sh", "-c", ROOT_SCRIPT], root=True,
                                         extra=extra, mounts=[{"name": "tmp", "mountPath": "/tmp"}])
        manifest = pod(name, "lab-s", [container], host_users,
                       [{"name": "tmp", "emptyDir": {"medium": "Memory"}}],
                       {"seccompProfile": {"type": "RuntimeDefault"}})
        dry = create([manifest], "--dry-run=server")
        made = create([manifest])
        ok, text = (False, "not admitted")
        logs = ""
        if made.returncode == 0:
            ok, text = wait_ready(f"pod/{name}", "lab-s", 300)
            logs = said(kubectl("logs", name, "-n", "lab-s"))
        record("root-images", f"== {name}\n$ create --dry-run=server\n{said(dry)}\n$ create\n{said(made)}\n"
                              f"ready={ok} {text}\n{logs}\n")
        verdict("root_images", pod=name, host_users=host_users, run_as_user=user,
                admitted=made.returncode == 0, said=said(made)[-600:], ready=ok, logs=logs[-300:])


S3_IMAGES = [
    ("vaultwarden", "docker.io/vaultwarden/server:latest", 80, ["/data"]),
    ("uptime-kuma", "docker.io/louislam/uptime-kuma:latest", 3001, ["/app/data"]),
    ("nextcloud", "docker.io/library/nextcloud:latest", 80, ["/var/www/html"]),
    ("nginx", "docker.io/library/nginx:latest", 80, []),
]


def http_answer(ip, port, seconds=90):
    deadline = time.monotonic() + seconds
    last = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://{ip}:{port}/", timeout=5) as answer:
                return answer.status, ""
        except urllib.error.HTTPError as error:
            return error.code, ""
        except Exception as error:  # noqa: BLE001 -- the lab records every answer
            last = repr(error)
        time.sleep(3)
    return None, last


@section
def s3_images():
    """(b), (e): S3's four failing images in their own user namespace --
    under the restricted standard, and under baseline with the four
    capabilities `starts_as: root` grants inside the user namespace."""
    # A namespace at baseline is refused by atomos's labels policy; for this
    # section alone the lab binds it to warn, and binds it to refuse again.
    record("s3", said(kubectl("patch", "validatingadmissionpolicybinding", LABELS_POLICY,
                              "--type=merge", "-p",
                              json.dumps({"spec": {"validationActions": ["Warn"]}}))))
    time.sleep(3)
    record("s3", said(create([namespace("lab-b", {"pod-security.kubernetes.io/enforce": "baseline",
                                                  "pod-security.kubernetes.io/enforce-version": "latest"})])))
    record("s3", said(kubectl("patch", "validatingadmissionpolicybinding", LABELS_POLICY,
                              "--type=merge", "-p",
                              json.dumps({"spec": {"validationActions": ["Deny"]}}))))
    for profile, ns in [("restricted", "lab-s"), ("baseline-starts-as-root", "lab-b")]:
        for name, image, port, data in S3_IMAGES:
            volumes = [{"name": f"m{index}", "emptyDir": {"medium": "Memory"}} for index in range(3)]
            mounts = [{"name": f"m{index}", "mountPath": path}
                      for index, path in enumerate(["/tmp", "/run", "/var/tmp"])]
            for index, path in enumerate(data):
                volumes.append({"name": f"d{index}", "emptyDir": {}})
                mounts.append({"name": f"d{index}", "mountPath": path})
            if profile == "restricted":
                container = restricted_container(name, image, None, root=True, mounts=mounts)
            else:
                container = {"name": name, "image": image, "volumeMounts": mounts,
                             "securityContext": {
                                 "allowPrivilegeEscalation": False,
                                 "readOnlyRootFilesystem": True,
                                 "capabilities": {"drop": ["ALL"],
                                                  "add": ["CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE"]},
                                 "seccompProfile": {"type": "RuntimeDefault"}}}
            pod_name = f"{name}-{profile.split('-')[0]}"
            manifest = pod(pod_name, ns, [container], False, volumes,
                           {"fsGroup": 2000, "seccompProfile": {"type": "RuntimeDefault"}})
            made = create([manifest])
            status, error, ready, text, logs, restarts = None, "", False, "not admitted", "", None
            if made.returncode == 0:
                ready, text = wait_ready(f"pod/{pod_name}", ns, 600)
                ip = kubectl("get", "pod", pod_name, "-n", ns, "-o", "jsonpath={.status.podIP}").stdout
                if ready and ip:
                    status, error = http_answer(ip, port)
                time.sleep(20)
                logs = said(kubectl("logs", pod_name, "-n", ns, "--tail=60"))
                state = json.loads(kubectl("get", "pod", pod_name, "-n", ns, "-o", "json").stdout or "{}")
                statuses = state.get("status", {}).get("containerStatuses", [{}])
                restarts = statuses[0].get("restartCount")
                record(f"s3-{pod_name}", json.dumps(state.get("status", {}), indent=1))
            record("s3", f"== {pod_name} ({profile})\n$ create\n{said(made)}\nready={ready} {text}\n"
                         f"http={status} {error}\nrestarts={restarts}\n{logs}\n")
            verdict("s3_images", image=image, profile=profile, admitted=made.returncode == 0,
                    said=said(made)[-400:], ready=ready, http=status, restarts=restarts,
                    error=error[-300:], logs=logs[-600:])
            kubectl("delete", "pod", pod_name, "-n", ns, "--wait=false")


PROBE = r"""
for target in $TARGETS; do
  ip=${target%:*}; port=${target#*:}
  t0=$(cut -d' ' -f1 /proc/uptime)
  out=$(nc -w 4 "$ip" "$port" </dev/null 2>&1); rc=$?
  t1=$(cut -d' ' -f1 /proc/uptime)
  echo "$target rc=$rc from=$t0 to=$t1 $out"
done
"""


@section
def egress():
    """(d): k3s's network policy controller and egress towards the node's
    own addresses and the API server's service address."""
    record("egress", said(create([namespace("lab-n")])))
    server = restricted_container("server", BUSYBOX, ["httpd", "-f", "-p", "8080", "-h", "/www"],
                                  mounts=[{"name": "www", "mountPath": "/www"}])
    client = restricted_container("client", BUSYBOX, ["sleep", "100000"])
    record("egress", said(create([
        pod("server", "lab-n", [server], False, [{"name": "www", "emptyDir": {}}],
            {"seccompProfile": {"type": "RuntimeDefault"}}),
        pod("client", "lab-n", [client], False, [], {"seccompProfile": {"type": "RuntimeDefault"}}),
    ])))
    for name in ["server", "client"]:
        record("egress", f"{name} ready: {wait_ready(f'pod/{name}', 'lab-n', 300)}")
    server_ip = kubectl("get", "pod", "server", "-n", "lab-n", "-o", "jsonpath={.status.podIP}").stdout
    node_pod_address = "10.42.0.1"
    targets = [f"10.0.2.15:6443", "10.0.2.15:10250", "10.43.0.1:443", f"{node_pod_address}:6443",
               f"{node_pod_address}:10250", f"{server_ip}:8080", "1.1.1.1:443"]
    record("egress", "routes on the node:\n" + said(subprocess.run(
        ["/usr/sbin/ip", "-4", "addr"], capture_output=True, text=True)))
    states = [
        ("no-policy", []),
        ("deny-all-egress", [{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                              "metadata": {"name": "deny", "namespace": "lab-n"},
                              "spec": {"podSelector": {"matchLabels": {"app": "client"}},
                                       "policyTypes": ["Egress"]}}]),
        ("allow-all-but-the-node", [{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                                     "metadata": {"name": "deny", "namespace": "lab-n"},
                                     "spec": {"podSelector": {"matchLabels": {"app": "client"}},
                                              "policyTypes": ["Egress"],
                                              "egress": [{"to": [{"ipBlock": {
                                                  "cidr": "0.0.0.0/0",
                                                  "except": ["10.0.2.15/32", f"{node_pod_address}/32"]}}]}]}}]),
    ]
    for state, objects in states:
        kubectl("delete", "networkpolicy", "--all", "-n", "lab-n")
        if objects:
            record("egress", said(apply(objects)))
        # kube-router's controller syncs its rules from the API's watch.
        time.sleep(15)
        done = kubectl("exec", "client", "-n", "lab-n", "--", "env", f"TARGETS={' '.join(targets)}",
                       "sh", "-c", PROBE, timeout=120)
        record("egress", f"== {state}\n{said(done)}")
        reached = {}
        for line in done.stdout.splitlines():
            target, _, rest = line.partition(" ")
            reached[target] = rest
        verdict("egress", state=state, reached=reached)
    rules = subprocess.run(["/var/lib/rancher/k3s/data/current/bin/aux/iptables-save"],
                           capture_output=True, text=True)
    record("egress-iptables", said(rules))
    nft = subprocess.run(["/usr/sbin/nft", "list", "ruleset"], capture_output=True, text=True)
    record("egress-nft", said(nft))


@section
def apparmor():
    """(f): the profile containerd gives a container, and a pod that asks
    for the runtime's default by name."""
    record("apparmor", "enabled=" + read("/sys/module/apparmor/parameters/enabled"))
    record("apparmor", "profiles=\n" + read("/sys/kernel/security/apparmor/profiles"))
    for place in ["/sbin/apparmor_parser", "/usr/sbin/apparmor_parser"]:
        record("apparmor", f"{place} exists={os.path.exists(place)}")
    asked = pod("apparmor-asked", "lab-s",
                [restricted_container("asked", BUSYBOX, ["sleep", "100000"])], False, [],
                {"seccompProfile": {"type": "RuntimeDefault"}, "appArmorProfile": {"type": "RuntimeDefault"},
                 "runAsNonRoot": True})
    made = create([asked])
    ok, text = wait_ready("pod/apparmor-asked", "lab-s", 120) if made.returncode == 0 else (False, "")
    events = said(kubectl("get", "events", "-n", "lab-s", "--field-selector",
                          "involvedObject.name=apparmor-asked"))
    view = node_view("lab-s", "apparmor-asked", "asked") if ok else {}
    record("apparmor", f"$ create apparmor-asked\n{said(made)}\nready={ok} {text}\n{events}\n"
                       f"{json.dumps(view, indent=1)[:4000]}")
    containerd = read("/var/lib/rancher/k3s/agent/containerd/containerd.log")
    record("apparmor", "containerd's lines of apparmor:\n" + "\n".join(
        line for line in containerd.splitlines() if "pparmor" in line))
    verdict("apparmor", enabled=read("/sys/module/apparmor/parameters/enabled"),
            asked_admitted=made.returncode == 0, asked_ready=ok,
            asked_current=view.get("attr/current"), events=events[-600:])


def main(values, env, zenv, process, log_, run, out):
    setup(values, env, zenv, process, log_, run, out)
    if ready() is None and S["process"].poll() is not None:
        log("k3s is not running; nothing to ask")
        return
    facts()
    present = pathlib.Path(f"/var/lib/rancher/k3s/server/manifests/{POLICY}.yaml").exists()
    if present:
        # k3s's deploy controller applies the manifests some seconds after
        # the node is ready (run 4 asked before it had).
        done = kubectl("wait", "--for=create", f"validatingadmissionpolicybinding/{POLICY}",
                       "--timeout=300s", timeout=330)
        log("binding:", said(done))
        present = done.returncode == 0
    log("workload objects' policy present:", present)
    requesters(present)
    if not values.get("LABEL", "").startswith("policy"):
        identities()
        root_images()
        apparmor()
        egress()
        s3_images()
    if present:
        import partition  # noqa: E402 -- lab/partition.py, item 2's partition

        partition.main(S, kubectl, create, apply, verdict, record, log, lay, workload_manifest,
                       lab_volumes)
    for name in ["containerd.log"]:
        source = pathlib.Path("/var/lib/rancher/k3s/agent/containerd") / name
        if source.exists():
            (out / name).write_text(source.read_text(errors="replace"))
    (out / "dmesg.txt").write_text(said(subprocess.run(["/usr/bin/dmesg"], capture_output=True, text=True)))
    log("spike done")
```

### `lab/partition.py`

What it does: item 2's partition, the controls and the breaker.

```python
"""Measurement 0400, item 2: the policy of a workload's objects asked of the
API server over requester x operation x kind x namespace, as k3s applies
the shipped file (bound to refuse); every request but the controls is a
`--dry-run=server` one, which runs every admission. The impersonated
requesters carry `system:masters` beside their own groups, so that RBAC
lets the request reach admission and what is measured is the policy's
answer; the workload's service account is asked once without it as well.
"""

import json
import time

POLICY = "atomos-workload-objects"
MANAGED_BY = "app.kubernetes.io/managed-by"

KINDS = [
    ("deployment", "apps/v1", "Deployment"),
    ("statefulset", "apps/v1", "StatefulSet"),
    ("service", "v1", "Service"),
    ("configmap", "v1", "ConfigMap"),
    ("secret", "v1", "Secret"),
    ("persistentvolumeclaim", "v1", "PersistentVolumeClaim"),
    ("serviceaccount", "v1", "ServiceAccount"),
    ("role", "rbac.authorization.k8s.io/v1", "Role"),
    ("rolebinding", "rbac.authorization.k8s.io/v1", "RoleBinding"),
    ("networkpolicy", "networking.k8s.io/v1", "NetworkPolicy"),
]

MASTERS = ["system:masters", "system:authenticated"]
REQUESTERS = [
    ("applier", "system:k3s-supervisor", MASTERS),
    ("namespace-controller", "system:serviceaccount:kube-system:namespace-controller",
     ["system:serviceaccounts", "system:serviceaccounts:kube-system"] + MASTERS),
    ("controller-manager", "system:kube-controller-manager", MASTERS),
    ("scheduler", "system:kube-scheduler", MASTERS),
    ("kubelet", "system:node:node1", ["system:nodes"] + MASTERS),
    ("operator", "system:serviceaccount:cnpg-system:cnpg-manager",
     ["system:serviceaccounts", "system:serviceaccounts:cnpg-system"] + MASTERS),
    ("administrator", None, []),
    ("workload-account", "system:serviceaccount:lab-w:probe",
     ["system:serviceaccounts", "system:serviceaccounts:lab-w"] + MASTERS),
    ("workload-account-own-rights", "system:serviceaccount:lab-w:probe",
     ["system:serviceaccounts", "system:serviceaccounts:lab-w", "system:authenticated"]),
]


def manifest(kind, api, name, ns):
    meta = {"name": name, "namespace": ns}
    body = {"apiVersion": api, "kind": kind, "metadata": meta}
    template = {"metadata": {"labels": {"app": name}}, "spec": {"containers": [
        {"name": "c", "image": "docker.io/library/busybox:1.37.0"}]}}
    if kind == "Deployment":
        body["spec"] = {"selector": {"matchLabels": {"app": name}}, "template": template}
    elif kind == "StatefulSet":
        body["spec"] = {"serviceName": name, "selector": {"matchLabels": {"app": name}},
                        "template": template}
    elif kind == "Service":
        body["spec"] = {"ports": [{"port": 80}]}
    elif kind == "ConfigMap":
        body["data"] = {"a": "b"}
    elif kind == "Secret":
        body["stringData"] = {"a": "b"}
    elif kind == "PersistentVolumeClaim":
        body["spec"] = {"accessModes": ["ReadWriteOnce"], "storageClassName": "lab-local",
                        "resources": {"requests": {"storage": "1Gi"}}}
    elif kind == "Role":
        body["rules"] = []
    elif kind == "RoleBinding":
        body["roleRef"] = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "probe"}
        body["subjects"] = [{"kind": "ServiceAccount", "name": "default", "namespace": ns}]
    elif kind == "NetworkPolicy":
        body["spec"] = {"podSelector": {}, "policyTypes": ["Ingress"]}
    return body


def outcome(done):
    text = (done.stdout + done.stderr).strip()
    if done.returncode == 0:
        return "admitted", text
    if f"ValidatingAdmissionPolicy '{POLICY}'" in text:
        return "refused-by-policy", text
    if "is forbidden: User" in text:
        return "refused-by-rbac", text
    return "other", text


def main(S, kubectl, create, apply, verdict, record, log, lay, workload_manifest, lab_volumes):
    log("== section partition")
    # The applier lays the workload again, the policy bound to refuse.
    binding = json.loads(kubectl("get", "validatingadmissionpolicybinding", POLICY, "-o", "json").stdout)
    record("partition", "binding: " + json.dumps(binding.get("spec")))
    lay(workload_manifest(True))
    created = kubectl("wait", "--for=create", "deployment/probe", "-n", "lab-w", "--timeout=300s", timeout=330)
    rolled = kubectl("rollout", "status", "deployment/probe", "-n", "lab-w", "--timeout=600s", timeout=630)
    kept = kubectl("rollout", "status", "statefulset/keeper", "-n", "lab-w", "--timeout=600s", timeout=630)
    record("partition", f"applier's workload: {created.stdout}{created.stderr}\nprobe: {rolled.stdout}"
                        f"{rolled.stderr}\nkeeper: {kept.stdout}{kept.stderr}")
    verdict("partition_applier", applied=created.returncode == 0, probe_rolled_out=rolled.returncode == 0,
            keeper_rolled_out=kept.returncode == 0)
    # Another namespace, an administrator's, with one object of each kind.
    record("partition", (create([{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "lab-o"}}])).stdout)
    for _, api, kind in KINDS:
        name = "probe"
        done = create([manifest(kind, api, name, "lab-o")])
        record("partition", f"lab-o {kind}: {(done.stdout + done.stderr).strip()}")
    rows = ["requester\toperation\tkind\tnamespace\toutcome\tsaid"]
    counts = {}
    for label, user, groups in REQUESTERS:
        for ns in ["lab-w", "lab-o", "lab-p"]:
            kinds = KINDS if ns != "lab-p" else [k for k in KINDS if k[2] == "ConfigMap"]
            for resource, api, kind in kinds:
                existing = "settings" if ns == "lab-p" else "probe"
                if ns == "lab-w" and kind == "StatefulSet":
                    existing = "keeper"
                for operation in ["create", "update", "delete"]:
                    if operation == "create":
                        done = create([manifest(kind, api, "hand", ns)], "--dry-run=server",
                                      as_user=user, groups=groups)
                    elif operation == "update":
                        done = kubectl("label", resource, existing, "-n", ns, "lab.atomos/touched=yes",
                                       "--overwrite", "--dry-run=server", as_user=user, groups=groups)
                    else:
                        done = kubectl("delete", resource, existing, "-n", ns, "--dry-run=server",
                                       as_user=user, groups=groups)
                    result, text = outcome(done)
                    counts[(label, ns, result)] = counts.get((label, ns, result), 0) + 1
                    rows.append("\t".join([label, operation, kind, ns, result,
                                           text.replace("\n", " ")[:300]]))
    # The namespaces themselves.
    namespace_cases = [
        ("administrator", None, [], "create a namespace labelled as a workload's",
         lambda u, g: create([{"apiVersion": "v1", "kind": "Namespace",
                               "metadata": {"name": "lab-hand", "labels": {MANAGED_BY: "atomos"}}}],
                             "--dry-run=server", as_user=u, groups=g)),
        ("applier", "system:k3s-supervisor", MASTERS, "create a namespace labelled as a workload's",
         lambda u, g: create([{"apiVersion": "v1", "kind": "Namespace",
                               "metadata": {"name": "lab-hand", "labels": {MANAGED_BY: "atomos"}}}],
                             "--dry-run=server", as_user=u, groups=g)),
        ("administrator", None, [], "label another namespace as a workload's",
         lambda u, g: kubectl("label", "namespace", "lab-o", f"{MANAGED_BY}=atomos", "--dry-run=server",
                              as_user=u, groups=g)),
        ("administrator", None, [], "take the label from a workload's namespace",
         lambda u, g: kubectl("label", "namespace", "lab-w", f"{MANAGED_BY}-", "--dry-run=server",
                              as_user=u, groups=g)),
        ("administrator", None, [], "label a workload's namespace otherwise",
         lambda u, g: kubectl("label", "namespace", "lab-w", "lab.atomos/touched=yes", "--dry-run=server",
                              as_user=u, groups=g)),
        ("administrator", None, [], "delete a workload's namespace",
         lambda u, g: kubectl("delete", "namespace", "lab-w", "--dry-run=server", as_user=u, groups=g)),
        ("administrator", None, [], "delete another namespace",
         lambda u, g: kubectl("delete", "namespace", "lab-o", "--dry-run=server", as_user=u, groups=g)),
        ("applier", "system:k3s-supervisor", MASTERS, "delete a workload's namespace",
         lambda u, g: kubectl("delete", "namespace", "lab-w", "--dry-run=server", as_user=u, groups=g)),
        ("namespace-controller", "system:serviceaccount:kube-system:namespace-controller",
         ["system:serviceaccounts", "system:serviceaccounts:kube-system"] + MASTERS,
         "delete a workload's namespace",
         lambda u, g: kubectl("delete", "namespace", "lab-w", "--dry-run=server", as_user=u, groups=g)),
    ]
    for label, user, groups, what, ask in namespace_cases:
        result, text = outcome(ask(user, groups))
        rows.append("\t".join([label, what, "Namespace", "-", result, text.replace("\n", " ")[:300]]))
    rows.extend(beside_the_requesters(kubectl, create, record, log))
    record("partition-table", "\n".join(rows))
    summary = {f"{label} {ns}": {} for label, _, _ in REQUESTERS for ns in ["lab-w", "lab-o", "lab-p"]}
    for (label, ns, result), count in counts.items():
        summary[f"{label} {ns}"][result] = count
    verdict("partition", summary=summary)
    # The controls: what an administrator does with a workload's pods, for
    # real.
    pods = kubectl("get", "pods", "-n", "lab-w", "-l", "app.kubernetes.io/name=probe", "-o", "json")
    pod = json.loads(pods.stdout)["items"][0]["metadata"]["name"]
    controls = {}
    for name, args in [
        ("exec", ["exec", "-n", "lab-w", pod, "--", "id"]),
        ("logs", ["logs", "-n", "lab-w", pod]),
        ("debug", ["debug", "-n", "lab-w", pod, "--image=docker.io/library/busybox:1.37.0",
                   "--profile=restricted", "-c", "debugger", "--", "true"]),
        ("scale", ["scale", "-n", "lab-w", "deployment/probe", "--replicas=2"]),
        ("status", ["patch", "-n", "lab-w", "deployment/probe", "--subresource=status", "--type=merge",
                    "-p", json.dumps({"status": {"observedGeneration": 1}}), "--dry-run=server"]),
    ]:
        done = kubectl(*args)
        controls[name] = [done.returncode, (done.stdout + done.stderr).strip()[-400:]]
    time.sleep(10)
    eviction = json.dumps({"apiVersion": "policy/v1", "kind": "Eviction",
                           "metadata": {"name": pod, "namespace": "lab-w"}})
    done = kubectl("create", "--raw", f"/api/v1/namespaces/lab-w/pods/{pod}/eviction", "-f", "-",
                   input=eviction)
    controls["eviction"] = [done.returncode, (done.stdout + done.stderr).strip()[-400:]]
    rolled = kubectl("rollout", "status", "deployment/probe", "-n", "lab-w", "--timeout=300s", timeout=330)
    controls["after"] = [rolled.returncode, (rolled.stdout + rolled.stderr).strip()[-400:]]
    controls["pods"] = kubectl("get", "pods,replicasets", "-n", "lab-w", "-o", "wide").stdout
    record("partition-controls", json.dumps(controls, indent=1))
    verdict("partition_controls", **{k: v[0] for k, v in controls.items() if isinstance(v, list)})
    # Fail before: the policy bound to warn alone, an administrator's
    # Deployment into the workload's namespace is admitted; bound to refuse
    # again, refused.
    for action in ["Warn", "Deny"]:
        kubectl("patch", "validatingadmissionpolicybinding", POLICY, "--type=merge", "-p",
                json.dumps({"spec": {"validationActions": [action]}}))
        time.sleep(3)
        result, text = outcome(create([manifest("Deployment", "apps/v1", "hand", "lab-w")],
                                      "--dry-run=server"))
        record("partition", f"bound {action}: {result}: {text}")
        verdict("partition_breaker", bound=action, administrator_deployment=result, said=text[-400:])


def unmarked(kubectl, ns):
    """The namespace `ns` as the API server has it, its mark taken away."""
    body = json.loads(kubectl("get", "namespace", ns, "-o", "json").stdout)
    body["metadata"]["labels"].pop(MANAGED_BY, None)
    return json.dumps(body)


def beside_the_requesters(kubectl, create, record, log):
    """Run 6: the namespace's `status` and `finalize`, a token of a service
    account of kube-system bound to a pod and one bound to none, and the
    scheduler's update of a claim of a class that waits for its first
    consumer."""
    rows = []

    def row(label, what, kind, done):
        result, text = outcome(done)
        rows.append("\t".join([label, what, kind, "lab-w", result, text.replace("\n", " ")[:300]]))
        return result

    patch = json.dumps({"metadata": {"labels": {MANAGED_BY: None}}})
    row("administrator", "take the label away through status", "Namespace",
        kubectl("patch", "namespace", "lab-w", "--subresource=status", "--type=merge", "-p", patch,
                "--dry-run=server"))
    row("administrator", "take the label away through finalize", "Namespace",
        kubectl("replace", "--raw", "/api/v1/namespaces/lab-w/finalize?dryRun=All", "-f", "-",
                input=unmarked(kubectl, "lab-w")))
    row("namespace-controller", "finalize a workload's namespace", "Namespace",
        kubectl("replace", "--raw", "/api/v1/namespaces/lab-w/finalize?dryRun=All", "-f", "-",
                input=json.dumps(json.loads(kubectl("get", "namespace", "lab-w", "-o", "json").stdout)),
                as_user="system:serviceaccount:kube-system:namespace-controller",
                groups=["system:serviceaccounts", "system:serviceaccounts:kube-system"] + MASTERS))
    # A service account of kube-system with every right, and a pod of it.
    made = create([
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "lab-probe", "namespace": "kube-system"}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
         "metadata": {"name": "lab-probe"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
         "subjects": [{"kind": "ServiceAccount", "name": "lab-probe", "namespace": "kube-system"}]},
        {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "lab-probe", "namespace": "kube-system"},
         "spec": {"serviceAccountName": "lab-probe", "automountServiceAccountToken": False,
                  "hostUsers": False, "terminationGracePeriodSeconds": 2,
                  "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                      "seccompProfile": {"type": "RuntimeDefault"}},
                  "containers": [{"name": "c", "image": "docker.io/library/busybox:1.37.0",
                                  "command": ["sleep", "3600"],
                                  "securityContext": {"allowPrivilegeEscalation": False,
                                                      "capabilities": {"drop": ["ALL"]}}}]}},
    ])
    record("partition", "kube-system's probe: " + (made.stdout + made.stderr).strip())
    pod = json.loads(kubectl("get", "pod", "lab-probe", "-n", "kube-system", "-o", "json").stdout)
    uid = pod["metadata"]["uid"]
    tokens = {
        "bound to a pod": kubectl("create", "token", "lab-probe", "-n", "kube-system",
                                  "--bound-object-kind=Pod", "--bound-object-name=lab-probe",
                                  f"--bound-object-uid={uid}").stdout.strip(),
        "bound to none": kubectl("create", "token", "lab-probe", "-n", "kube-system").stdout.strip(),
    }
    ca = "/var/lib/rancher/k3s/server/tls/server-ca.crt"
    for what, token in tokens.items():
        asked = ["--kubeconfig=/dev/null", "--server=https://127.0.0.1:6443", f"--certificate-authority={ca}",
                 f"--token={token}"]
        who = kubectl(*asked, "auth", "whoami", "-o", "json")
        record("partition", f"token {what}: whoami {(who.stdout + who.stderr).strip()}")
        cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "token", "namespace": "lab-w"},
              "data": {"a": "b"}}
        row("kube-system account, token " + what, "create", "ConfigMap",
            kubectl(*asked, "create", "-f", "-", "--dry-run=server", input=json.dumps(cm)))
    kubectl("delete", "pod", "lab-probe", "-n", "kube-system", "--wait=false")
    # The scheduler names the node a claim of a waiting class is to be
    # provisioned on: an update of the claim.
    applier = ("system:k3s-supervisor", MASTERS)
    made = create([
        {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "lab-wait"},
         "provisioner": "lab.invalid/none", "volumeBindingMode": "WaitForFirstConsumer"},
    ])
    record("partition", "class lab-wait: " + (made.stdout + made.stderr).strip())
    made = create([{"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                    "metadata": {"name": "waiting", "namespace": "lab-w"},
                    "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "lab-wait",
                             "resources": {"requests": {"storage": "1Gi"}}}}],
                  as_user=applier[0], groups=applier[1])
    record("partition", "claim waiting, by the applier: " + (made.stdout + made.stderr).strip())
    made = create([{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "waiting", "namespace": "lab-w"},
                    "spec": {"automountServiceAccountToken": False, "hostUsers": False,
                             "terminationGracePeriodSeconds": 2,
                             "securityContext": {"runAsNonRoot": True, "runAsUser": 1000,
                                                 "seccompProfile": {"type": "RuntimeDefault"}},
                             "containers": [{"name": "c", "image": "docker.io/library/busybox:1.37.0",
                                             "command": ["sleep", "3600"],
                                             "securityContext": {"allowPrivilegeEscalation": False,
                                                                 "capabilities": {"drop": ["ALL"]}},
                                             "volumeMounts": [{"name": "v", "mountPath": "/v"}]}],
                             "volumes": [{"name": "v", "persistentVolumeClaim": {"claimName": "waiting"}}]}}])
    record("partition", "pod waiting: " + (made.stdout + made.stderr).strip())
    annotated = kubectl("wait", "--for=jsonpath={.metadata.annotations.volume\\.kubernetes\\.io/selected-node}=node1",
                        "pvc/waiting", "-n", "lab-w", "--timeout=120s", timeout=150)
    claim = kubectl("get", "pvc", "waiting", "-n", "lab-w", "-o", "jsonpath={.metadata.annotations}")
    events = kubectl("get", "events", "-n", "lab-w", "--field-selector", "involvedObject.name=waiting")
    record("partition", f"claim waiting: {(annotated.stdout + annotated.stderr).strip()}\n"
                        f"annotations {claim.stdout}\n{events.stdout}{events.stderr}")
    rows.append("\t".join(["scheduler", "name the node of a waiting claim", "PersistentVolumeClaim", "lab-w",
                           "admitted" if annotated.returncode == 0 else "not-seen",
                           claim.stdout.replace("\n", " ")[:300]]))
    kubectl("delete", "pod", "waiting", "-n", "lab-w", "--wait=false")
    log("beside the requesters:", json.dumps(rows))
    return rows
```
