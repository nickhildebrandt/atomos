---
type: explanation
---

# Workloads and the entries that keep their data

A workload is a program a project runs in its site's cluster, from an
image pinned by its digest: a shop, its search, a wiki. What a workload
keeps is never part of it. Each database cluster, key-value store, bucket
and volume is an *entry* of its own, on lines of its own, and a workload
refers to each by its name. This page explains what a project writes,
what atomos derives from it, how it reaches the cluster, and why taking a
workload out never takes data with it.

## What is written, and what is derived

Everything that holds state, or could rightly be decided otherwise, is
written: each entry with where its data lives, and each workload with its
image, the fewest and the most copies that run and how much memory one
copy has. Everything
that follows from those lines with no alternative is derived, and
`atomos validate` prints it with the line it follows from. Nobody writes
a Kubernetes manifest, and none written by hand passes through: the
objects k3s is given are a function of the workload's lines alone, the
same lines giving the same bytes in whatever order they are written.

## Where a workload's image comes from

A workload's image is a finished one, and atomos never builds it. It comes
from a registry -- `image`, pinned by its digest -- or from the computer
that builds, where the developer's own container tool made it --
`local_image`, by the name and tag that tool knows it by:

```yaml
{{#include ../../listings/projects/local-image/atomos.project.yaml}}
```

When and how the image is built is the developer's, or their pipeline's:
`docker build --tag shop:1.4 .` makes this one, and `podman build` with
the same tag does too. The name is written as the tool was given it, with
a host or without one, and the tool resolves it in its own storage, as it
does for its own commands. Docker keeps `shop:1.4` as
`docker.io/library/shop:1.4`, Podman as `localhost/shop:1.4`, and each finds
it by `shop:1.4`. `local_image` never reads a registry: the tool is asked
only for what it holds, and the image is pinned by the digest the build
takes. A build of a machine of the cluster then asks Podman for the image by that name -- or
Docker, where Podman is not installed, does not hold it or fails -- reads what
the tool hands over with atomos's own reader, holds every part of it to
its digest, and says which image it took: its digest, its ID as `podman
images` shows it, and when it was made. One `atomos build` asks for each
image once: every machine of the cluster after the first is given what the
first took. A tool or an image that is not there stops the build at once,
naming the command that makes the image. A project that names no local
image never looks for either tool.

## What atomos derives

For each workload atomos derives:

- **a namespace of its own**, `workload-<name>`. No two workloads share
  one, and none of the project's shares one with atomos's own;
- **a Deployment**: the image as written, never pulled from a registry,
  the memory as both the request and the limit, so that a copy
  is never stopped for memory it was promised, and the program where the
  workload names one. Its pod is what Kubernetes' *restricted* standard of
  Pod Security admits: no escalation of privileges, every capability
  dropped, a user that is not root, the runtime's default seccomp profile,
  and no token of the API server's in it. Where the workload stands on
  machines of its own -- with its data, on the machines its `machines`
  names, on the plane's -- its pods are bound to those machines' nodes;
  otherwise the scheduler places them;
- **a HorizontalPodAutoscaler**, the autoscaler of Kubernetes itself,
  which k3s runs. It holds the copies between the fewest and the most and
  decides their number by how busy they are; written equal, it holds that
  many. The Deployment says no count of its own, so that letting a fixed
  count follow the load later takes no copy away.

A workload that mounts a volume is given no object at all until the
volume's claim can be derived: a pod without the claim would keep the
volume's data in the container's own layer and lose it at its next start.

What later rows add -- the confinement beyond the standard, what is
projected into the container, the ingress, the workload's own identity,
the network policies -- each adds to these objects where it is built, and
the print says nothing of a part until it is there.

{{#diagram workloads}}

## Copies that follow the load

A shop that gets many visitors at once needs more copies than on a quiet
night, and fewer again afterwards. The project writes the frame --
`minimum_replicas`, the fewest that run however idle the workload is, two
recommended so that one serves while the other restarts, and
`maximum_replicas`, the most that run however busy it is, the operator's
bound, which nothing recommends -- and atomos does the rest (decision
0431):

- **By processor and memory use.** A copy is reckoned busy at six tenths of
  a processor core on average, the target the large hosted platforms keep
  their instances at by default, or at eight tenths of its memory, which it
  is stopped at when it reaches it. Past either, copies are added; under
  both, they are given back. What each copy uses is measured by k3s's own
  metrics server, which comes with the cluster's images (roadmap M5.9);
  until it runs, the autoscaler holds the copies within the two bounds and
  changes nothing between them.
- **No flapping.** Copies are added within a minute of a load that lasts,
  never for a burst shorter than a copy takes to start, and given back
  only after the load has stayed lower for five minutes, half of them a
  minute at most, so that a wavering load keeps its copies.
- **Never past what the machines carry.** The scheduler starts a copy only
  where its memory fits beside what each machine keeps for itself and for
  k3s; a copy that fits nowhere waits and takes nothing from what runs.
  When a machine is lost, its copies are started on the others as far as
  they have room, and each workload's fewest are to come before any
  workload's further copies: the fewest is what a person asked for, the
  copies beyond it are extra (decision 0431). That order is not built yet
  (roadmap M5.272).
- **Shown as it changes.** The workload's dashboard has a row of its
  copies: how many run and how many the load asks for, between the two
  bounds, each change a step; whether the load asks for more than the
  most; and how many copies the machines have no room for.

Written equal, the two bounds are a fixed count. A workload that keeps its
state on a volume runs once, where the volume is: copies cannot share the
volume, so either bound beside its mount is refused with the reason, and
the way to more copies is to keep the state in a database, a key-value
store or a bucket.

## How it reaches the cluster

The objects are one file in each member's image. At every start of k3s,
`atomos-node cluster-join` lays that file among the manifests k3s applies,
beside the policy that holds every namespace to the restricted standard.
Every member of a version lays the same file, so whichever member applies
it, the cluster is given the same objects. A workload taken out of the
project is taken out of the file, and k3s withdraws its objects as it
applies the file again. How the cluster behaves while an update goes from
member to member, the older members laying the older file, is claimed on
a booted cluster with the first workload that runs.

The project's workloads run in one cluster, the one site's that has one.
Which site runs them where several sites have a cluster is the primary
site's, which is not built yet, so a project with workloads or entries and
a second cluster is refused at the second cluster's block.

## The plane's own state

atomos's own services -- Identity, the telemetry stores, the mail relay --
are to be workloads too, with entries of their own, built by the same
types and checked by the same rules. A module constructs them, never the
project: the plane is written once, as the project's `plane:` line, and
everything the plane keeps follows from it. Each stands on the plane's
machine, at the `plane:` line, is sized by its module from what its
services were measured to need, and is refused where the project has no
plane. A name the plane takes, the project cannot, and no workload of the
project may refer to the plane's entries. Their trust is the plane's:
their namespaces are `plane-<name>`, which no workload of the project can
have. The way is built and proven; each of the plane's services takes it
in its own row, and until the first does, the images carry the project's
workloads alone.

## Taking a workload out, and taking an entry out

A workload keeps nothing of its own, so taking it out of the project, or
renaming it, deletes no data: its objects go, its entries stay, and a
workload written again under its name finds them where they were. Its
namespace goes with it, so the data of its entries never stands there:
each volume is to be a volume of the cluster's own, retained, which a
claim in the workload's namespace only binds to, and which only taking
the entry out withdraws. That is built with atomos's CSI driver. Until
then, a workload that mounts a volume is treated as one more thing the
version keeps: taking it out or renaming it is counted as a deletion, as
taking an entry out is.

Taking an entry out is different. The version without it withdraws the
object that holds its data, so it is a **destructive act**, and every
image carries the entries it keeps (`/etc/atomos/entries`). When a
machine of the cluster takes an update, its updater compares the entries
of the version it runs with those of the update before it writes a byte,
and counts each entry the update no longer keeps as a *deletion* of the
[velocity brake](the-velocity-brake.md); a database is known by its
cluster and its own name, so one moved to another cluster is taken out of
the one it was in. Each machine counts against its own record of what it
was approved for. Ten deletions an hour and twenty
a day pass from one administrator by default; the next is blocked, and
the machine keeps the version it runs until administrators approve the
update. `atomos publish` counts the same before it pushes, and says what
the machine decides.

## What is not built yet

A workload's objects are derived and laid today, and what runs them comes
row by row. Its image reaches a member only once the delivery of images
by their digest is built (roadmap M5.35): nothing is pulled from a
registry. A workload of a local image is built -- every build takes it
from the container tool and keeps it by its digest -- and given no object
until the lock list holds the digest a build took of it, which comes with
that row: `atomos validate` names each such workload and its image in the
finding `unbuilt-workloads`. No object of an entry is derived until its provider
is built --
CloudNativePG for a database cluster (M5.9), Valkey for a key-value store
(M5.101), atomos's own object storage for a bucket (M23), and atomos's CSI
driver for a volume (M19.29) -- and none is given another way meanwhile.
Until then the project is held by the finding `unbuilt-workloads`, which
names each part this project still waits for.

## Related

- [The management plane](the-management-plane.md)
- [The velocity brake](the-velocity-brake.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
