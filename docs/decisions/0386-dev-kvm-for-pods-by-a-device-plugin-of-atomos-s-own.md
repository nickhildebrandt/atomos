# 0386 -- `/dev/kvm` for pods by a device plugin of atomos's own

**Date:** 2026-12-25 · **Status:** proposed (roadmap M9.54, within Q-497,
reconciliation R-63, the cluster test backend adopted 2026-12-18 and its
research `test-backend-cluster` §5.1 and §6; the brief `kvmplugin`) ·
**Amends:** [0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(a name Kubernetes qualifies by the domain) · **Paragraphs:** §5, §12,
§12b · [specification](../specification/device-plugin.md) · **Amended 2026-12-30:** a build job's pod runs the engine in the sealed build environment and needs no `/dev/kvm`; only a test job's pod asks for it (the owner's D-20261230-0055-4; decision 0056 as amended 2026-12-30)

## Context

On the plane's nodes every build and test job runs as a Kubernetes Job
(roadmap M9.50, the cluster test backend): one unprivileged pod running
atomos's own QEMU, whose sandbox is the build VM's kernel. The pod needs
one thing of the host, `/dev/kvm`, and must hold nothing else: it runs
under Restricted pod security (M9.53), which forbids a `hostPath`, and a
breakout must take a QEMU escape and then a container escape with no
secret on either side (research `test-backend-cluster` §6).

*Amended 2026-12-30* (the owner's D-20261230-0055-4 and D-20261230-0015;
[0056](0056-the-build-sandbox-a-central-facility.md) as amended
2026-12-30): no build runs in a VM. A build job's pod runs the engine in
the one sealed build environment, with no key and no network in its reach
(REQ-BUILD-780), and needs no `/dev/kvm`; only a test job's pod runs QEMU
and asks for the device, so the plugin serves test jobs alone.

Kubernetes hands a pod a device of the host through a device plugin: a
program on each node that registers an extended resource with the kubelet
and, when a pod that requested the resource is admitted, tells the
kubelet which device nodes to make in its containers. KubeVirt's
`virt-handler` is such a plugin for `/dev/kvm` (`devices.kubevirt.io/kvm`),
and the research measured a pod on it: a test machine in such a pod gives
the host's results to the claim. KubeVirt runs only where a project has
virtual machine workloads (roadmap M11.1); everywhere else a plugin of
atomos's own is needed (roadmap M9.54).

The row named the plugin "of atomos-node's". Q-497 (the owner,
2026-12-16) makes `atomos-node` the unprivileged agent with "no
capability, no listener, no command execution", and a device plugin is a
gRPC server on a socket of its own that the kubelet calls: a listener.

## Decision

1. **A program of its own, beside `atomos-node`.** The device plugin is
   the crate and program `atomos-device-plugin`, as reconciliation R-63
   made the OTLP receiver a unit of its own beside `atomos-node`. So the
   plugin does not wait for `atomos-node`'s founding as the unprivileged
   agent (M17.14), which the row named as a dependency.

2. **One function chooses the resource.** `Advertiser::on` says, from
   whether KubeVirt runs on the cluster, who advertises `/dev/kvm`:
   KubeVirt's plugin as `devices.kubevirt.io/kvm`, or atomos's as
   `atomos.ts13.de/kvm`. What renders a job's pod and what decides where
   the plugin runs ask the same function, so that a pod never requests a
   resource its node does not advertise and atomos's plugin never runs
   beside KubeVirt's. Until M11.1 derives where KubeVirt runs, none does;
   the KubeVirt variant waits with its claim. The choice is per cluster,
   which holds what M11.1 is to hold: where KubeVirt runs, its
   `virt-handler`, and with it its device plugin, runs on every node.
   The names are private to the function's module, so that nothing names
   the resource but through it.

3. **atomos's resource is a name of its namespace.** Kubernetes requires
   an extended resource outside `kubernetes.io` to be qualified by a
   domain. The name is built from decision 0319's one spelling of the
   domain by `atomos_namespace::qualified_name!`, which holds the name to
   Kubernetes' grammar of a qualified name (`validation.IsQualifiedName`)
   as the program is compiled; this amends 0319 by the forward form a
   label's or a resource's key takes.

4. **The device counted as the kubelet's most pods.** The API counts
   devices and hands each to one container; `/dev/kvm` is one node every
   pod may share. The plugin advertises it 110 times, the kubelet's
   `maxPods` at Kubernetes' default, which atomos's configuration of k3s
   does not set, as `kvm-0` to `kvm-109`: the resource never bounds how
   many jobs a node runs, which their measured requests (M9.48) do. The
   API counts per container; a job's pod asks for the device in one.

5. **Health from the kernel's number.** Every device is `Healthy` where
   `/dev/kvm` is the character device 10:232 (`KVM_MINOR`), and every one
   `Unhealthy` otherwise. The kubelet then keeps the capacity and counts
   none of it allocatable, so a job's pod waits for a node with KVM; the
   node's status shows the capacity beside an allocatable of none, and the
   plugin says the absence in its journal, since the API's `Device`
   carries no reason. A file at the path of another kind or number is not
   the device. udev makes the node when the kernel registers the device;
   a node made before any module (`kmod-static-nodes.service`) would stand
   where the module may not load, and atomos's images do not start that
   service.

6. **A container is given the device node and nothing else, by
   construction.** The API's answer for a container may carry mounts
   (`hostPath`s by another name), environment variables, annotations and
   CDI devices besides device nodes. The plugin's answer type has a field
   for device nodes alone, so its answer holds no mount and the pod no
   `hostPath` volume: `/dev/kvm` at the same path, `rw`, once for a
   container that asked for one device or more. How the container runtime
   then makes the node in the container is the runtime's -- a device made
   in the container's own device cgroup, or, in a pod of its own user
   namespace (`hostUsers: false`), a bind of the host's node -- and is no
   property of the plugin's. A request naming a device it never advertised, or made while the
   device is not there, is refused whole.

7. **The kubelet's directory reconciled, not followed.** On its start the
   kubelet removes every plugin's socket and forgets every plugin. The
   plugin looks at its socket and the kubelet's as they are -- each known
   by its device, inode and inode change time: a socket made anew is told
   from the one before by its inode, or, where the file system hands the
   inode number out again, by its change time, the moment it was made
   against the old one's -- and serves anew where its socket is not the
   one it bound, and registers anew where the kubelet's is not the one it
   registered at. A change seen late or twice ends the same. A change of
   the kubelet's socket's metadata may cost a registration more, which is
   harmless; the plugin reads its own socket's identity after it has set
   the socket up.

8. **The plugin needs no group and no capability for the device.** It
   looks at `/dev/kvm` by `lstat(2)` and never opens it. The pod's
   container needs the device's group, which M9.53 gives it as a
   supplemental group.

## What waits

**Built now:** the core of points 2 to 7, a library with its unit,
property and doc tests (REQ-DEVICEPLUGIN-1 to -4, REQ-NAMESPACE-15).

**The transport waits for atomos's one HTTP library.** The kubelet speaks
gRPC to a plugin (the plugin serves `DevicePlugin`, and calls the
kubelet's `Registration`), and gRPC is HTTP/2. The owner decided one HTTP
library of atomos's own for every program (D-20261225-0902, 2026-12-25
09:02), whose HTTP/2 is the held brief `03-http2` (h2 adopted sans-IO
into `atomos-http`, waiting for the owner's question hc-3). So neither a
maintained gRPC crate (tonic, on tokio, which CONTRIBUTING §14 and
`deny.toml` refuse) nor an HTTP/2 of the plugin's own is built: either
would be a second HTTP. gRPC over it is the queued brief `03-grpc`
(after `03-http2` and `etcdkms1`), and `03-http2`'s item 5 takes h2c on a
listener that is a Unix socket of the machine (the coordinator,
2026-12-25, on etcdkms1's finding). The protobuf messages are read and
written on `atomos-protobuf`, the hand-written wire of decision 0122
moved to one place by the lane `etcdkms1`, whose KMS plugin was the other
gRPC server over a Unix socket and stated the same stop (the plugin struck
on 2026-12-29: decision 0384 as amended 2026-12-30). The follower
block `45-kvmplugin2` (queued after this block, `03-grpc` and
`layersintake2`) builds, on them:

- the API's messages, `v1beta1` pinned by SHA-256 at the k3s release's
  Kubernetes as 0122 pins OpenTelemetry's, their reader fuzzed as
  `read_device_plugin_request`, against Debian's `protoc` as 0122 does;
- the program, on `03-grpc`'s unary client and server. What it needs of
  `03-grpc` beyond that brief's text ("No streaming calls until something
  needs them"): a server-streaming call, `ListAndWatch`, a stream that
  stays open while the plugin runs and carries the devices anew; and its
  unary client speaking h2c towards a Unix socket of the machine, the
  kubelet's, for `Register` -- `03-http2`'s item 5 names routes and
  listeners, not such a client. Both are asked of the coordinator for
  `03-grpc`'s text, so that it lands with them and no second gRPC is
  written;
- the program itself: the socket served, `Register` called, `ListAndWatch`
  streaming the devices anew where `/dev/kvm` comes or goes, `Allocate`
  answered, `GetDevicePluginOptions` saying no pre-start and no preferred
  allocation; its directory watched by inotify(7), sharing
  `atomos-node`'s watch of a directory rather than copying it
  (§5d rule 28);
- the unit, rendered on every member of a site's cluster that runs job
  pods (M9.50) where `Advertiser::on` says atomos's;
- the claim `jobs:kvm-without-hostpath` on a k3s node without KubeVirt,
  with its breaker (the plugin not registered: the pod stays pending),
  through `vm-qemu.sh`;
- the manual's line in the plane's jobs chapter.

**Open: the unit's identity, settled by a measurement.** The kubelet's
directory and its socket are root's, made under the kubelet's mode and
umask: a plugin must be able to write the directory and connect to the
socket. The aim is a service user of the plugin's own, without the kvm
group, granted the directory by a default POSIX ACL, so that the socket
the kubelet makes there inherits the user's write (the pools carry
`acltype=posixacl`). Root, as a long-running case of the unit module, is
not taken (the coordinator, 2026-12-25). What settles it, `45-kvmplugin2`
measures first: whether k3s's kubelet, at the version atomos ships, keeps
its directory of device plugins over its own restart -- its cleanup
removes the sockets in it -- and makes its socket there under the default
ACL, so that the plugin's user connects and registers. Where it does, the
form comes to the coordinator with its text for CONTRIBUTING §12b before
the unit is built: §12b lets the storage module alone write a
`tmpfiles.d(5)` rule, a `d` rule derived from the state model, and the
ACL is a rule of another kind. Where it does not, the follower stops and
reports; this point stays open until then.

## Alternatives considered

| Alternative | Why not |
| --- | --- |
| `/dev/kvm` as a `hostPath` volume | Restricted pod security forbids it, and it is a mount of the host's file into the pod (research §6) |
| A privileged pod, or `CAP_MKNOD` | Holds far more of the host than one device; the research's point is a pod that holds nothing but `/dev/kvm` |
| KubeVirt on every cluster | About 1.3 GiB with CDI, a privileged `virt-handler` on every node and its advisories, where only the device is wanted (research §4.2, §6) |
| A generic device plugin adopted (squat's `generic-device-plugin`, Akri) | Go programs with their own gRPC stacks and a configuration of paths, for one device whose whole logic is these points; a second HTTP stack beside atomos's one library (D-20261225-0902) |
| The plugin inside `atomos-node` | Q-497: `atomos-node` has no listener |
| tonic on tokio, or an HTTP/2 of the plugin's own | D-20261225-0902 (one HTTP library); CONTRIBUTING §14 refuses an async runtime |
| One device advertised | Two jobs on a node could not run at once: the device would bound the node, not the jobs' measured requests |
| No device advertised where KVM is missing | The node's capacity would read 0, as on a node without the plugin; unhealthy devices keep the capacity, so the node shows that it has the plugin and not the device |
| The plugin in the kvm group | It never opens the device; the group is the job container's (M9.53) |
