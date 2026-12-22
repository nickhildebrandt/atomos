---
type: explanation
---

# Containers and Kubernetes

A server that runs many apps has to keep them apart -- their files, their
libraries, their processes and their share of the processor and memory --
and an organisation with many servers has to decide which app runs where
and start it elsewhere when a server fails. Containers solve the first
problem with features of the Linux kernel. Kubernetes solves the second,
by comparing what is declared with what runs and correcting the
difference, again and again. This page explains what a container is made
of, what an image holds, how Kubernetes keeps a declared state running,
and where its promises end.

This page builds on [The kernel, processes and files](../linux/kernel-processes-and-files.md),
[Isolating a process](../linux/isolating-a-process.md) and
[Quorum, consensus and split brain](quorum-and-consensus.md).

## A container is a process

A container is not a small virtual machine. It is one or more ordinary
processes on the host's kernel, started with restrictions that make them
see and use only part of the machine. Three kernel features do the work:

- **Namespaces** give a process its own view of one kind of resource: its
  own mount table and so its own root filesystem, its own process
  numbers, its own network interfaces and addresses, its own host name,
  its own inter-process communication, its own user and group numbers,
  its own view of the control groups and of the clocks. A process in a
  container sees only what its namespaces contain.
- **Control groups** (cgroups, version 2 on current systems) limit and
  account what a group of processes may use: processor time, memory,
  input and output, the number of processes. When a container exceeds its
  memory limit, the kernel ends processes of that container, and the rest
  of the machine runs on.
- **Security filters** narrow what the processes may ask of the kernel:
  capabilities taken away, a seccomp filter that refuses system calls a
  container has no business making, and mandatory access control such as
  AppArmor.

Since every container shares the host's kernel, a container starts in
milliseconds and costs almost nothing beyond its own processes. The same
fact is its weakness: a flaw in the kernel is a flaw in every container's
wall, as [Virtual machines](virtual-machines.md) contrasts.

## The image

A container's root filesystem comes from an **image**. The Open Container
Initiative (OCI) specifies its format, so that any tool can build an image
and any runtime can start it:

- **Layers.** An image is a stack of filesystem layers, each a tar archive
  of the files it adds, changes or deletes. A runtime lays them over each
  other to make the root filesystem. Images that share a base share its
  layers on disk.
- **Content addresses.** Every layer, and every other part of an image, is
  named by the SHA-256 digest of its bytes. A **manifest** lists the
  layers by digest, and the image itself is named by the digest of its
  manifest. An image pulled by digest is exactly the image that was meant,
  byte for byte, wherever it came from.
- **Configuration.** A small document says which program to start, with
  which arguments and environment, as which user.
- **Tags** such as `:latest` or `:1.2` are names that point at a digest,
  and a registry can move them. Pulling by tag may give a different image
  tomorrow; pulling by digest never does.

The OCI runtime specification describes the other half: a *bundle* of a
root filesystem and a `config.json` that says which namespaces, limits and
filters to set up. Runtimes such as runc and crun read the bundle and
start the process. A container manager such as containerd, one level higher,
pulls images, unpacks them and keeps the containers running.

## Kubernetes

Kubernetes runs containers across a group of machines, its *nodes*. It
groups containers that belong together into a **pod**: one or more
containers that share a network namespace and an address, and are always
placed on the same node. The pod, not the container, is the unit
Kubernetes schedules and replaces.

### Declared state and the control loop

{{#diagram containers-and-kubernetes}}

Kubernetes is built around one idea: you declare the state you want, and
programs called **controllers** work continuously to make the cluster
match it.

1. The declared state -- "three replicas of this image, with this much
   memory each, reachable under this name" -- is written to the **API
   server**, which keeps every object in **etcd**, a replicated key-value
   store.
2. A controller watches the objects it is responsible for, compares the
   declared state with what it observes, and acts on the difference. A
   *ReplicaSet* controller that sees two pods where three are declared
   creates a third.
3. The **scheduler** picks a node for every pod that has none, by the
   resources the pod asks for and the rules it states.
4. On every node, the **kubelet** starts the pods assigned to it through
   the container runtime, checks them with their *probes*, and reports
   their status back to the API server.

The loop never ends. Nothing is done once and forgotten: if a node fails,
its pods are no longer observed, and the controllers create them again
elsewhere. This *reconciliation* is the same idea as
[Declarative configuration](../linux/declarative-configuration.md),
applied continuously.

### What it offers

- **Deployments and ReplicaSets** for interchangeable copies of a
  stateless service, replaced one at a time on an update.
- **StatefulSets** for members that need a stable name and their own
  volume, started and stopped in order.
- **Services**, a stable name and address in front of a changing set of
  pods, with the traffic spread over the ones that are ready.
- **Persistent volumes**, storage that outlives a pod, provided by drivers
  that follow the Container Storage Interface (CSI).
- **Leases**, small objects with a holder and a renewal time, by which one
  of several programs claims to be the one in charge.
- **Custom resources and operators**: a program can add its own object
  types and a controller for them, so that a database or a virtual machine
  is declared like a pod and kept running by its own control loop.

### When a node is lost

The kubelet of every node renews a heartbeat Lease. When a node stops
renewing, the node controller marks it *not ready*, and the pods on it are
evicted after a tolerance of, by default, 300 seconds, and recreated
elsewhere. For a stateless service, with copies on other nodes, the
service never stopped. For a single pod with a volume, five minutes and
more pass before it runs again, and only if its volume can be reached
from another node. And Kubernetes cannot tell a dead node from one that is
cut off: unless something fences it, the old pod may still be running.

## Caveats

- **The kernel is shared.** Containers are a strong fence against
  mistakes and a weaker one against attackers. A kernel vulnerability
  that allows escape reaches every container on the node. Code of
  different trust levels belongs in separate virtual machines or on
  separate machines.
- **An image is only as trustworthy as its source.** A registry, a tag
  and a base image are all part of the supply chain. Pinning images by
  digest, verifying their signatures and scanning them are what make an
  image a known quantity.
- **etcd is the cluster.** If etcd loses its majority, the API server
  accepts no changes, and nothing is rescheduled. Running containers keep
  running, but the cluster cannot react to anything until etcd recovers.
- **Restart is not availability for state.** Kubernetes restarts what
  fails, but a single instance with its own data is down until the restart
  is done, and its data is only as safe as its volume. Stateful services
  need replication in the app or under it, as
  [Synchronous and asynchronous replication](replication.md) explains.
- **Kubernetes moves fast.** A minor version appears about every four
  months, and each is supported for about a year. A cluster has to be
  upgraded continually, in order, one minor version at a time.
- **Complexity is a failure domain.** A cluster is many programs that must
  all be configured and upgraded correctly. For a single server with a few
  services, it may cost more availability than it adds.

## Where atomos uses it

- atomos runs containers through k3s, a compact distribution of
  Kubernetes in one binary, and only on machines whose services need
  containers; it is taken from upstream, pinned and verified, since Debian
  ships no server-side Kubernetes. This part is planned.
- A k3s cluster always keeps its state in embedded etcd, one server or at
  least three, and never spans sites, as
  [Quorum, consensus and split brain](quorum-and-consensus.md) explains.
- Databases run through CloudNativePG, an operator that keeps PostgreSQL's
  replicas, and virtual machines through KubeVirt, both declared as
  Kubernetes objects. These parts are planned.
- A volume atomos replicates is held by one node at a time through a
  Kubernetes Lease, whose transitions are the fencing token, as
  [Leases, self-fencing and generations](../../concepts/leases-and-self-fencing.md)
  explains.
- Every container image atomos runs is to be pinned by digest, its
  signature checked against trust roots fixed in atomos, listed in the bill
  of materials and scanned. A build already holds every Debian package to
  the SHA-256 that Debian's signed indexes name, as
  [How a build fetches](../../concepts/how-a-build-fetches.md) explains.

## Specifications

- [OCI Image Format Specification](https://github.com/opencontainers/image-spec),
  layers, manifests and content addresses
- [OCI Runtime Specification](https://github.com/opencontainers/runtime-spec),
  the bundle a runtime starts
- [Kubernetes documentation](https://kubernetes.io/docs/concepts/), the
  concepts of pods, controllers, workloads and services
- [k3s documentation](https://docs.k3s.io/), the distribution atomos uses
- [namespaces(7)](https://man7.org/linux/man-pages/man7/namespaces.7.html),
  the kernel's namespaces
- [cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html),
  *Control Group v2*, the kernel's documentation of cgroups

## Related

- [Isolating a process](../linux/isolating-a-process.md), the kernel
  features a container is made of
- [Virtual machines](virtual-machines.md), isolation by a kernel of its own
- [Quorum, consensus and split brain](quorum-and-consensus.md), the
  algorithm under etcd
- [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md), why a
  digest names exactly one image
