---
type: explanation
---

# Image projects and the atomos Management Plane

A project is one of two kinds. An *image project* is looked after by its
administrators, who build each version and push it to the machines or
carry it to them on a stick: a laptop alone, or a home's router and the
laptops it serves. A *managed project* has a machine that offers a
service, a site link or its site's backups, or a site that runs a cluster,
and it runs one atomos Management Plane: the part of atomos that rolls
versions out, keeps the project's directory of persons and devices, issues
its certificates and collects what its machines report. This page explains
how atomos tells the two kinds apart, what the plane is, how a project
writes where it runs, and what its machine is held to.

## Two kinds of project

atomos derives a project's kind from its files; nobody writes it. A
project is managed as soon as one of these holds (Q-511, Q-621):

- **A machine offers a service** of its own, under `services`.
- **A site link joins two of its machines.**
- **A pool of a machine holds its site's backups.**
- **A site runs a cluster**: its `cluster` names the machines that run
  Kubernetes together. "A cluster always has a plane" (Q-621).

Otherwise the project is an image project. A network a machine serves is
no reason (D-20261229-2348-3). The machine that serves it routes it,
filters it, hands out its addresses and answers its names from its own
image, and asks no plane for any of it. So a router alone, a router pair,
or either with the laptops and printers it serves, is an image project:
`atomos validate` asks no plane of it, and says on each machine why it
has none and what would ask one. The plane, and atomos Identity with it,
comes when one of the preceding reasons does.

A WireGuard access is no reason either while the project writes its peers,
the devices and sites that may join it, each with its address and its key
(2026-12-31, D-20261231-0202). Static WireGuard connections are
infrastructure, and a person's runtime profile is the way in from outside
(the owner, Q-360). An access that admits a person's runtime profile is a
reason, once the configuration can write such a profile (roadmap M12.5).
So a router alone that ends such an access stays an image project. Its
administrator reaches it from anywhere through the tunnel:
`atomos validate` recommends the access first among the networks a pushed
version may arrive on (`updates.reachable_from`), so that the receiver is
opened on no network the internet reaches into.

Administrators are no reason for a plane either. A project without a
plane has one administrator, who may do everything, with an entry and a
key of their own in the project's file (the owner, 2026-12-25,
D-20261225-0852, and again 2026-12-29, D-20261229-2152-16): `atomos
validate` refuses a file that admits a second person, and `atomos admin
add` refuses to admit one, before anything is written. Several
administrators are a plane's, whose atomos Identity admits them; a
project that wants them writes its `plane` ([administrators and their
rights](administrators-and-rights.md)).

A machine's file read with no project beside it -- `atomos validate` given
one file, atomos's own prober among them -- is always an image project's
machine, whatever it provides. A plane is chosen in writing, in the
project's file, and such a machine has none to write it in.

The kind is never a kind of machine. atomos knows no servers and no
desktops, only what the files of a project say. Each of these reasons is
a fact of the files, and `atomos validate` names each one it finds.

## The atomos Management Plane

The plane is one module, and it is indivisible (Q-511). It is made of:

- **The Management Server**: the rollouts of the project's versions, the
  automatic security updates and the build of the project's images.
- **Telemetry and Grafana**: what the machines report, and the dashboards
  that show it.
- **atomos Identity** with the device directory: the project's persons
  and its devices.
- **The CA with RADIUS**: the project's own certificate authority, and
  its RADIUS server.
- **Notification**.

{{#diagram the-management-plane}}

The plane runs as a whole on the one machine the project writes. Nothing
of it is switched off, placed on another machine or has its data listed
in the configuration. A managed project has exactly one plane.
An image project has none: no CA, no directory, no atomos Identity and no
telemetry, and nothing on its machines waits for one.

## How it is written

The project file names the machine the plane runs on:

```text
plane: gw
```

The machine is a single machine of the project, `instances: one`, or one
member of a router pair, named by its own name. atomos refuses at the line
a class, `instances: many`, whose devices are any number; a router pair
named by the pair's name, whose two members would be two planes, and the
refusal names the two members to choose from; and a machine the project
does not have. `plane` is one field
that names one machine, and nothing is written beneath it: the plane is
one module, indivisible (Q-511), so a block under it -- `grafana: false`,
say, or a place for its data -- is refused at its line, as are `plane`
written twice and a list where the machine's name goes.

Writing `plane` in a project that has no other reason to be managed makes
it a managed one. The move from an image project to a managed one goes
one way only, up. A guided move, in which `atomos init` proposes the
plane's place and checks its machine, is planned (roadmap M9.59).

### When it is not written

In a managed project without `plane`, `atomos validate` refuses the
files:

```text
error[choice-not-written] atomos.project.yaml: `plane` is not written
```

The refusal names every reason the project is managed, the machine the
placement model below recommends and why, and the lines to copy. Where
the project has neither a single machine nor a router pair, only classes,
it refuses the files and asks for a single machine: the plane needs a
machine of its own to run on.

## Where it runs

The plane holds the project's management key, its directory, its CA and
its telemetry, so its machine is the most valuable of the project. The
placement model is one ordered reading of the files. It recommends,
among the single machines and the members of router pairs, the machine
that comes first by these facts, in this order:

1. **No desktop session.** The people working at a machine are no place
   for the project's management: "only a desktop should not carry them"
   (Q-622). So a router ranks before the laptops it serves.
2. **Off the perimeter.** The internet does not reach the machine -- no
   network of it is `internet: exposed`, and it holds no PPPoE session --
   and it serves no network to others. The perimeter is where an attack
   arrives first, and what reaches the plane's machine reaches the key,
   the directory and the CA at once.
3. **A redundant pool**, mirrored over two disks or more, which repairs
   what it reads.
4. **Never sleeps.**

Ties go to the machine the project lists first, and a pair's member `a`
before `b`. The model reads nothing
else: a machine's cores, its memory and whether only the administrators
can reach it physically are not facts of the files before the machine is
installed.

The model recommends; the project decides. A plane written on the
perimeter while another single machine with no desktop session stands off
it raises the held finding `plane-on-the-perimeter`, which names the
machine the model would choose. Acknowledge it where the perimeter is the
right place: in a home whose router is the only machine that never
sleeps, say. Where every machine off the perimeter has a desktop session
-- a router, or a router pair, and the laptops and desktops it serves --
the finding is not raised: the plane on the router is where the model
puts it. A router may host the plane, k3s and databases included
(Q-622). Its routing, firewall, DHCP and DNS never depend on the plane:
the upper layer runs in a limited slice of its own, and stopping it
leaves the lower layers serving (Q-623).

### On a router pair

A site whose only machines that serve others are a router pair -- a
dental practice of two routers and six desktops, say -- puts the plane on
one member of the pair, by the member's own name:

```text
plane: gw-a
```

Both members are built from the pair's one file, but the project reads
the pair as its two members before it derives anything. The member
`plane` names is the plane's machine: it alone is held to the floor
below, the plane's keys are born in its TPM, and the plane's parts, k3s
and its database included, are its alone. The other member is a consumer
of the plane, like any other machine of the project, and starts none of
its parts. Each member's derived decisions say so, and say where the
project's images are built; `atomos validate` and `atomos build` print
them once a pair can be built (below).

Nothing moves the plane by itself. When the plane's member is lost, the
other member serves the pair's networks on -- routing, DHCP, DNS and the
firewall -- by VRRP, as it does for any failure of its partner, and the
plane is down until its member is back. A person can move the plane
elsewhere by the plane's signed move (roadmap M9.58). Builds and tests
are never held on a pair's pool, which is both members' (below). The
pair itself is not built yet: atomos refuses it where it would be built
until the VRRP engine holds its addresses and the DHCP failover follows
it (roadmap M21.11, M5.5).

## Where its builds and tests run

A managed project builds its images and tests every version on machines
it writes by hand (Q-472). Each build runs in atomos's one sealed build
environment on the machine's own kernel, without a network and without a
key, never in a virtual machine; signing is a separate service the build
never reaches (decision 0056). Each test is `atomos test`'s simulation of
the whole infrastructure, whose machines run in virtual machines. Neither
runs on a machine because atomos chose it. A builder's
compromise is an image's compromise, and a test machine receives
production data, so each is a powerful role, assigned as the plane is
(Q-394).

The place is a pool, because the consequence lands on its disks:

```text
# nas.atomos.yaml: a machine that builds and tests
pools:
  - name: tank
    disks: 2
    holds: [builds, tests]
```

- **`builds`** says the build cache of tens of gibibytes lives on this
  pool, and so the machine builds.
- **`tests`** says the newest real backups are restored onto this pool
  for the simulation (Q-386). That is production data, which is why
  `tests` is a choice of its own: a developer's workstation may build and
  never receive personal data.

`holds` is a set of words, written as a list: `backups` (the site's backup
hub), `state` (the machine's own state, on one of several pools), `builds`
and `tests`, each at most once.

**In a managed project both are required, once the plane builds.**
Without a builder the plane can neither publish nor make security
updates, and nothing untested is published (Q-358). That reason holds
only once the plane's scheduler hands out builds and tests (roadmap
M9.24). Until then the administrator's computer builds and tests every
project, and a managed project that places neither is not refused. Once
the scheduler is built, where no pool holds `builds`, or none holds
`tests`, `atomos validate` refuses the files as a choice not written.
The refusal names the machine the placement model recommends, its pool
and the line to write. For a `nas.atomos.yaml` whose pool `tank` is
named on line 4 and holds nothing:

```text
error[choice-not-written]: nas.atomos.yaml: `pools.holds` is not written
  --> nas.atomos.yaml, after line 4
   |
   |     holds: [builds, tests]  # builds: the image cache, so it builds; tests: restored production data
   |
```

Where the pool already holds something, the line takes the place of the
lines its `holds` is written on, whatever their shape -- a block, brackets
over several lines, a pool in braces -- with every word kept, what stands
beside it on those lines, and its comments, ahead of the line's reason;
where another choice proposes a line on the same pool, such as `state`,
the two are one line. Where no single machine of the project has a pool,
nothing is asked: the plane cannot build, so an administrator builds the
project's signed version with the plane's own atomos version and hands it
to the plane, which checks the signature and rolls it out in its own
order. The plane's machine says so among its derived decisions.

**It is refused at its line** in three places. In an image project, which
has no plane, the administrator's computer builds and tests, so the words
would do nothing. On a class, `instances: many`, because a builder is
enrolled and attested on its own, and a class's devices are any number.
On a router pair, whose two machines are built from one file: a pool of
it is both members', and the words would build or test on both, even
where the plane runs on one of them. The plane's member says among its
derived decisions where the images are built instead.

An image project's machine whose pool says it holds builds:

```yaml refused pools.holds
{{#include ../../listings/refused/builds-in-an-image-project/lab.atomos.yaml}}
```

is refused at the word:

<!-- listing: refused/builds-in-an-image-project -->
```console
$ atomos validate
? failed
Validate ./lab.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: pools.holds: builds in an image project
  --> ./lab.atomos.yaml:19:13
   |
19 |     holds: [******]
   |             ^^^^^^
   = expected: builds and tests on a pool of a single machine of a managed project
   = found:    builds, on lab
   = help: an image project has no atomos Management Plane, and its images are built and tested on the administrator's computer: take it out, as a field that does nothing where it is written is refused (rules.md, §11b)
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/value-refused.html
```

The words of `holds` are a set, written as one list: a word written
twice, and a list of nothing, are refused where they stand.

```yaml refused pools.holds
{{#include ../../listings/refused/holds-written-twice/lab.atomos.yaml}}
```

<!-- listing: refused/holds-written-twice -->
```console
$ atomos validate
? failed
Validate ./lab.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: pools.holds: the same word twice
  --> ./lab.atomos.yaml:22:20
   |
22 |     holds: [*****, *****]
   |                    ^^^^^
   = expected: each word once
   = found:    "state"
   = help: delete one of them: naming it twice adds nothing, and a list with a repeat in it is usually two lists merged where the other said something else as well
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/value-refused.html
```

```yaml refused pools.holds
{{#include ../../listings/refused/holds-of-nothing/lab.atomos.yaml}}
```

<!-- listing: refused/holds-of-nothing -->
```console
$ atomos validate
? failed
Validate ./lab.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: pools.holds: a list of nothing
  --> ./lab.atomos.yaml:22:12
   |
22 |     holds: []
   |            ^^
   = expected: one word at least: backups, state, builds or tests
   = found:    []
   = help: take it out: a pool that holds nothing but its datasets writes no `holds`
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/value-refused.html
```

In a managed project, builds on a class are refused at the word -- here
on `desks`, a class of desktops whose pool says it holds them:

<!-- listing: refused/builds-on-a-class -->
```console
$ atomos validate
? failed
Validate ./lab.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: pools.holds: builds on a class
  --> ./desks.atomos.yaml:19:13
   |
19 |     holds: [******]
   |             ^^^^^^
   = expected: builds and tests on a pool of a single machine of a managed project
   = found:    builds, on desks
   = help: a machine that builds or tests is enrolled and attested on its own, and a class's devices are any number, told apart only by the installer: hold it on a pool of a single machine
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/value-refused.html
```

and so are builds on a router pair, `gw`, whose pool says it holds them:

<!-- listing: refused/builds-on-a-router-pair -->
```console
$ atomos validate
? failed
Validate ./gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: pools.holds: builds on a router pair
  --> ./gw.atomos.yaml:32:13
   |
32 |     holds: [******]
   |             ^^^^^^
   = expected: builds and tests on a pool of a single machine of a managed project
   = found:    builds, on gw-a
   = help: a router pair is two machines built from one file, whose pools are both members': the word would build or test on both, where the plane runs on one member at most. Hold it on a pool of a single machine; where none has one, an administrator builds the project's signed version with the plane's own atomos version and hands it to the plane, which checks the signature and rolls it out in its own order
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/value-refused.html
```

**The placement model** that places the plane recommends the machine
for builds and tests too, by the same facts with two of its own, the last
for tests alone. In order:

1. Off the perimeter: builds run foreign maintainers' scripts, and tests
   hold production data.
2. No desktop session.
3. Never sleeps. A machine that sleeps may build, but its job then moves
   to another machine. One that writes no `sleep` and provides nothing
   counts as one that may: `sleep: allowed` is what is recommended for it.
4. For tests, installed on its own hardware, where the processor gives
   `/dev/kvm` to the test's machines. On a virtual machine, `/dev/kvm`
   needs nested virtualisation, which nothing in the files promises. A
   build needs no `/dev/kvm`, so for builds a virtual machine ranks as
   any other.

Where neither builds nor tests are placed, the refusal proposes one line
on one machine: the first by the order for tests, which is among the
first for builds too.

The memory the plane's machine is held to (16 GiB, below) is the
plane's own and says nothing of what a build beside it has, so the model
does not read it. Only a single machine with a pool is a
candidate, and ties go to the machine listed first. A redundant pool does not count here: a cache is
rebuilt from its inputs, and a test's restored data is thrown away with
the test.

## What its machine is held to

The plane's machine provides to the whole project, so it never sleeps:
`sleep` written on it is refused, as on any machine that provides.

It is to have at least 16 GiB of memory and an NVMe disk of 256 GB or
more (Q-513; Q-622 for a router that hosts it), the NVMe disk a local one
on PCI Express: a disk another machine lends over the network does not
count. atomos records this floor in
the requirements of the machine's image, and it holds from the day it is
written: it is what the owner holds the machine to, not what a part was
measured to need, so it waits for no part to be built (decision 0099).

- The installer refuses a smaller machine before it writes anything.
- `atomos doctor` names the shortfall.
- The machine's own hardware reader holds the machine to it.
- `atomos test` boots the machine in 16 GiB with a blank NVMe disk of
  256 GB.

The figures are the owner's, from an estimate, not a measurement. A
measurement (roadmap M9.57) replaces them: a machine of the Intel N100's
class with 16 GB, running the router's own work, Suricata on three
networks and the whole plane with a daily build. A machine smaller than
the floor consumes the plane of another machine instead. The repository's
`docs/requirements.md` lists the floor with every other requirement, in
its section *What a machine is held to at least*.

## Caveats

- **The plane concentrates power.** Its machine holds the project's
  management key, its directory and its CA. That is why its place is
  written by hand, checked against the perimeter and, once the plane
  runs, held to a floor.
- **One plane is one instance.** Until the plane's tiers of high
  availability are built, a plane whose machine is lost is gone until it
  is restored.
- **While the plane is down, the machines go on serving.** Networks,
  DHCP, DNS, the firewall, time and running services keep working: none
  of them asks the plane. Updates, enrolment and telemetry wait for it.

## What is built and what is not

- **Built** (roadmap M9.56, part 1): the project's kind, the `plane`
  field and its refusals, `atomos validate`'s refusal of a managed
  project without a plane and the machine it recommends, the finding
  `plane-on-the-perimeter`, the refusal of `sleep` on the plane's machine,
  and the floor of the plane's machine, which the installer holds. The
  plane on one member of a router pair, and what each member says of it,
  are built in the configuration (amended 2026-12-30); the test that the
  other member serves on and starts nothing of the plane when the plane's
  member is powered off waits for a pair that builds.
- **Not built**: the plane's parts themselves (roadmap M9.23 and the rows
  after it), and the claims a booted plane's machine proves of them (part
  2), the test that stopping the plane leaves routing serving among them.
  The plane's place is checked, and its machine held to its floor, today;
  the plane itself does not run yet.
- **Built** (roadmap M9.35): `builds` and `tests` in a pool's `holds`,
  their refusals in an image project, on a class and on a router pair, and the placement
  model's choice of a machine for them. The refusal of a managed project
  that places either nowhere is built and tested, and waits to be
  switched on with the scheduler (roadmap M9.24).
- **Not built**: what holding them does on the machine. The builder, its
  users and its key (roadmap M9.23, M9.36), and the scheduler that hands
  out the jobs (roadmap M9.24) come later. Until then the words place
  the work that comes, and nothing builds or tests there yet.
- **Built** (roadmap M9.56, amended 2026-12-30): a network served is no
  reason for the plane, and every machine of a project without one says
  why among its decisions.
- **Not built**: the guided move from an image project to a managed one
  (roadmap M9.59), and the measurement that replaces the floor (roadmap
  M9.57).
- **Decided, not built** (roadmap M9.97): the plane at every site of the
  project, each site's place written, its state kept alike through
  PostgreSQL with one writer, and a router on the plane of its own site.
  Until then a project writes one `plane`, as this page describes.

## Related

- [What atomos offers](../overview/what-atomos-offers.md)
- [Projects, machines and settings](projects-machines-and-settings.md)
- [Administrators and their rights](administrators-and-rights.md)
- [The velocity brake](the-velocity-brake.md)
- [Trust and keys](trust-and-keys.md)
- [Router pairs](router-pairs.md)
