---
type: how-to
area: services
listing: services/booking
---

# Choose where a program of your own runs

A program of your own runs on atomos in one of two ways: as a workload,
from a finished container image, in the site's cluster, or as a native
service, a program a machine's file brings and runs on that machine. What
the program does decides which. This page says which way suits which
program, with one example of each kind, and where programs of other
vendors and the tools you use at a shell belong.

## Before you begin

- A project, as [Create a project and add
  machines](../projects/create-a-project.md) makes one.
- Your program, finished. atomos builds no software of yours from its
  source: you build a workload's image with your own tools, and a native
  service's program for the machine it runs on, which you keep in the
  project's repository.

## Decide which kind of program it is

| Your program | Where it runs | The example below |
| --- | --- | --- |
| A server workload: it answers HTTP, or anything else that belongs behind a reverse proxy | A workload in the site's cluster | A web app |
| Near the hardware: it reads a sensor or drives a pin of the machine it runs on | A native service of that machine | A door's contact |
| Small and self-contained | A native service | The free space of a file store |
| It changes the system itself, as an interpreter you bring does | A native service, with what it needs brought the same way | A script in Python |

A native service is the project's own: its unit, its account and its
openings in the firewall are written by atomos from the service's entry,
and nobody writes a unit by hand.

## A server workload: a web app

The office's room booking is a web app of its own. Its developers
build its image, and the project names it by its digest, in the project
file:

```yaml
{{#include ../../../listings/services/booking/atomos.project.yaml}}
```

- `image` is the image, pinned by its digest: the same lines always run
  the same program.
- `minimum_replicas` and `maximum_replicas` are the fewest and the most
  copies that run, and `memory` what one copy is granted. Between the two
  bounds the load is to decide; until the cluster measures what each copy
  uses, the copies stay within the bounds and their number does not
  change.
- The site's `cluster` names the machines that run it, here one.
- `plane` says where the project's Management Plane runs: a site's
  cluster always has one, here on the cluster's machine, which then never
  sleeps. [The management plane](../../concepts/the-management-plane.md)
  explains it.

The machine's own file gives it a pool and a vault the hypervisor opens:

```yaml
{{#include ../../../listings/services/booking/node.atomos.yaml}}
```

[Workloads and the entries that keep their
data](../../concepts/workloads.md) explains what atomos derives from these
lines, and why a workload keeps its data in entries of its own.

This way is not built whole yet. atomos derives the workload's objects for
the cluster today; among what is still to come, what a web app needs
first:

- The delivery of images to the cluster's machines: nothing pulls one
  from a registry yet.
- An image built on your own computer, taken by its name from your Podman
  or Docker when you build.
- The ingress, which makes the app reachable as
  `booking.office.example.org` from the networks you name.

[Workloads and the entries that keep their
data](../../concepts/workloads.md) names the rest.

Until the delivery of images is built, `atomos validate` holds the
project with the finding `unbuilt-workloads`, which says what runs the
workload and is not there yet:

```console
$ atomos validate
? failed
...
error[finding-not-acknowledged]: ./atomos.project.yaml: warning[unbuilt-workloads] holds the build until it is acknowledged
 --> the project's file, line 46, workloads
...
error: refused: 1 refusal above
```

## Near the hardware: a door's contact

A small board by the office's door reads the door's contact on a pin of
its GPIO. The program is the office's own, built for the board; its
machine's file brings it with `files` and runs it with `services`:

```yaml
{{#include ../../../listings/services/own-programs/entrance.atomos.yaml}}
```

- `files` copies the program from the repository into the image, byte for
  byte. The listing holds a stand-in at `bin/door`, a few lines of text
  that say what belongs there, as it does for every program this page
  brings: put your program in its place before you build.
- `devices: [gpio]` opens the machine's GPIO chips to the service, and no
  other device: without it the service has a `/dev` of its own with
  nothing of the hardware in it. `serial`, `audio`, `camera` and the other
  words open what they name the same way. atomos's tests prove the grant
  on files made as udev makes a chip's; on a booted machine with a real
  chip it is still to be proven.
- What the program writes to its standard output and its standard error
  goes to the machine's journal, under the service's name. On a machine
  with a pool, what a service keeps goes into a dataset of its own, as the
  next example's does.
- A service that needs another of the project's services running first
  names it in `requires`, and is started after it.

## Small and self-contained: the free space of a file store

The office's file store answers, on a port of the office's network, how
many bytes its files have left. A program this small needs no cluster: it
runs as a native service of the machine whose data it reports. A machine
that offers a service makes the project a managed one, whose project file
says where its Management Plane runs, here `plane: files`; [The management
plane](../../concepts/the-management-plane.md) explains it.

```yaml
{{#include ../../../listings/services/own-programs/files.atomos.yaml}}
```

What the build gives the service:

- **An account of its own**, `freespace`, which it runs as, never as root.
- **Its unit**, under the same baseline every unit of atomos's carries:
  no capability, no new privilege, the system read-only and a `/dev` of
  its own.
- **A dataset of its own**, at `/var/lib/freespace`, on the machine's pool.
- **What it reads**: `/srv`, as `reads` names it, read-only.
- **Its opening**: port 9123 over TCP on `private`, from that network's own
  range and from IPv6's link-local addresses, and on no other network.
  `tcp/9123` is the form for software that atomos's catalogue of protocols
  does not describe: its transport and its port.

A command that lists, from the built image, what each service was granted
is still to come.

Whatever such a program needs beside itself -- a library, a file of data
-- you bring the same way, with `files`, and tend: a new version is a new
file in the repository and a new version of the image.

## It changes the system itself: a script in Python

The image carries no Python. A script of your own brings the interpreter
it needs, with `files`, beside it:

```yaml
{{#include ../../../listings/services/own-programs/tools.atomos.yaml}}
```

- The first entry copies a whole build of Python, one that runs from the
  directory it lies in, to `/opt/python`; `recursive` copies a directory,
  and `dot_files` says whether names beginning with a dot come along.
- The second copies the script, and the service runs it with that Python.

The service is your script; the interpreter is what it needs, brought
with it. atomos does not tend what you bring this way: it does not know
the interpreter's versions or its security fixes. You do, and you bring a
new one when it fixes something.

## Programs of other vendors

A program of another vendor's that runs for what it does itself -- a
database, a web server, an app with an installer of its own -- is not one
of yours. The Python of the example before is another case: the service
runs your script, and the interpreter is what the script needs. atomos
does not support programs of other vendors installed into the system
itself, and never runs one as a native service. Such a program belongs
where atomos keeps it apart: from its maker's image in the cluster, in a
development environment or in a virtual machine, ways that are still being
built. Whoever installs one into the system anyway brings and tends what
it needs.

## Tools at a shell

A program you are developing, and the tools you use at a shell, belong in
a development environment: a Debian stable tree of your own beside the
machine's system, which you install into with apt.
[Development environments](../../concepts/development-environments.md)
explains them; they are being built.

## Verify

Run `atomos validate` with the machine's name in the project's directory.
It reads the machine's file, and in the third of its steps every file the
machine brings, each of which has to be in the repository. The board by
the door and the machine for the office's tools:

<!-- listing: services/own-programs -->
```console
$ atomos validate entrance
Validate ./entrance.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
...
```

<!-- listing: services/own-programs -->
```console
$ atomos validate tools
Validate ./tools.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
...
```

With `--expectations` it lists the claims the configuration implies, each
with the line it follows from. The file store's:

<!-- listing: services/own-programs -->
```console
$ atomos validate files --expectations
...
│ firewall:within/private/tcp/9123                                                                 │
│                                  Two    atomos.project.yaml: networks.range:21:12                │
│ firewall:within_link/private/tcp/9123                                                            │
│                                  Two    atomos.project.yaml: networks.range:21:12                │
│ firewall:not_beyond/private/tcp/9123                                                             │
│                                  Two    atomos.project.yaml: networks.internet:20:15             │
...
│ tests:freespace-answers-the-free-bytes                                                           │
│                                  Three  tests.command:40:14                                      │
│ services:enabled/freespace       Two    services.name:30:11                                      │
│ services:running/freespace       Three  services.name:30:11                                      │
│ services:steady/freespace        Three  services.name:30:11                                      │
│ services:command/freespace       Two    services.command:31:14                                   │
│ services:confined/freespace      Three  services.name:30:11                                      │
│ services:listens/freespace/tcp/9123                                                              │
│                                  Three  services.speaks:32:14                                    │
│ services:reads/freespace/srv     Two    services.reads:34:13                                     │
│ services:memory/freespace        Two    services.memory_needed (default)                         │
│ services:tasks/freespace         Two    services.memory_needed (default)                         │
│ services:reachable/freespace/private/tcp/9123                                                    │
│                                  Four   services.reachable_from:33:22                            │
...
│ storage:owned/var/lib/freespace  Three  pools.name:14:11                                         │
...
```

The firewall's claims say that port 9123 is open from `private`'s range
and its link and closed beyond it. The test of the project's own is
there. The service's say that it is enabled, runs and stays running,
confined, with the command written; that it listens on the port it speaks,
reads `/srv`, is held to its bounds of memory and tasks, and is reached
from `private`. The last says that
`/var/lib/freespace` is the service's own. `atomos test` asks them of the
running machine, and [Test your project](../testing/test-your-project.md)
runs them.

## Related

- [Workloads and the entries that keep their data](../../concepts/workloads.md)
- [Expose a service](expose-a-service.md)
- [Run a kiosk](run-a-kiosk.md)
- [Development environments](../../concepts/development-environments.md)
- [Closed by default](../../concepts/closed-by-default.md)
