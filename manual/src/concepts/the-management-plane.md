---
type: explanation
---

# Image projects and the atomos Management Plane

A project is one of two kinds. An *image project* is laptops, desktops,
kiosks or devices in the field, looked after by one administrator, who
builds each version and pushes it to the machines or carries it to them on
a stick. A *managed project* has machines that provide something to the
others, or a team of administrators, and it runs one atomos Management
Plane: the part of atomos that rolls versions out, keeps the project's
directory of persons and devices, issues its certificates and collects
what its machines report. This page explains how atomos tells the two
kinds apart, what the plane is, how a project writes where it runs, what
its machine is held to, and how a very small team can stay an image
project by sharing one key.

## Two kinds of project

atomos derives a project's kind from its files; nobody writes it. A
project is managed as soon as one of these holds (Q-511, Q-515, Q-621):

- **A machine serves a network to others.** A WireGuard access that
  devices reach the project through is a network served too.
- **A machine offers a service.**
- **A site link joins two of its machines.**
- **A pool of a machine holds its site's backups.**
- **The project has two administrators or more.** Each administrator the
  project has admitted is one identity. A person who has only asked, with
  `atomos admin init`, is none yet.

Otherwise the project is an image project. The decisions name one more
reason, a cluster: "a cluster always has a plane" (Q-621). The
configuration cannot write a cluster yet; the reason joins the list when
the language can write one.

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

The machine is a single machine of the project, `instances: one`. atomos
refuses at the line a class, `instances: many`, whose devices are any
number; a router pair, `instances: pair`, whose two members would be two
planes; and a machine the project does not have. `plane` is one field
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
the project has no single machine at all, it refuses the files and asks
for one: the plane needs a machine of its own to run on.

## Where it runs

The plane holds the project's management key, its directory, its CA and
its telemetry, so its machine is the most valuable of the project. The
placement model is one ordered reading of the files, and it recommends
the single machine that comes first by these facts, in this order:

1. **Off the perimeter.** The internet does not reach the machine -- no
   network of it is `internet: exposed`, and it holds no PPPoE session --
   and it serves no network to others. The perimeter is where an attack
   arrives first, and what reaches the plane's machine reaches the key,
   the directory and the CA at once. The precedent is the rule for the CA
   (Q-345): never on an internet-facing router where another machine
   could carry it.
2. **No desktop session.** The people working at a machine are no place
   for the project's management (Q-622).
3. **A redundant pool**, mirrored over two disks or more, which repairs
   what it reads.
4. **Never sleeps.**

Ties go to the machine the project lists first. The model reads nothing
else: a machine's cores, its memory and whether only the administrators
can reach it physically are not facts of the files before the machine is
installed.

The model recommends; the project decides. A plane written on the
perimeter while another single machine stands off it raises the held
finding `plane-on-the-perimeter`, which names the machine the model would
choose. Acknowledge it where the perimeter is the right place: in a home
whose router is the only machine that never sleeps, say. A router may host
the plane, k3s and databases included (Q-622). Its routing,
firewall, DHCP and DNS never depend on the plane: the upper layer runs in
a limited slice of its own, and stopping it leaves the lower layers
serving (Q-623).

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

## The shared project key

For a very small team, or a project that builds one image or a handful,
the people may share one administrator identity instead of running a
plane (Q-515, the owner's reconciliation of 2026-12-17). They share one
entry of `administrators`: one key, which the list holds once, so the
project counts one administrator. If nothing else makes it managed, it
stays an image project. `atomos validate`'s refusal of a project that is
managed by its administrators alone says so.

What it costs, openly:

- **No signature says who signed.** Every version is signed by the one
  key, whoever of the people used it.
- **No four eyes.** The velocity brake's approvals are one person's, and
  `sole-owner-at-organisation-scale` stays a held finding where it
  applies.
- **The key is as safe as the least careful of its holders.**

**Hand-over.** The key's private half and its passphrase reach a new
person only by a channel the project trusts, never by mail or chat in
the clear. The project's vault opens to that one key, so the new person
holds what every other holder holds.

**When a person leaves**, the shared identity is renewed with `atomos
key rotate administrator`. It makes a new key, signed by the old one; the
project file names the new key and keeps the old one only as the link
that proves the chain. Every image built from then on carries the new key
alone, so the old key signs nothing those machines take; a machine still
running an image built before takes it until it runs a newer one. The
vault is encrypted anew, to a new key of its own, and a copy of it kept
with the old key opens nothing written after. The copy of the old key
the person keeps is worthless to every machine on a newer image. Two
things are left to the team:

- `atomos key rotate administrator` makes the new key under the old key's
  passphrase, which the person who left knows. No command changes a key's
  passphrase yet, so the new key's file must never reach them.
- What the vault held before the renewal is known to the person who
  left. Change those secrets, as after removing any administrator.

Where the team grows, or people leave often, give each person an
identity of their own instead. Two identities make the project a managed
one, with its plane.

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
  and the floor of the plane's machine, which the installer holds.
- **Not built**: the plane's parts themselves (roadmap M9.23 and the rows
  after it), and the claims a booted plane's machine proves of them (part
  2), the test that stopping the plane leaves routing serving among them.
  The plane's place is checked, and its machine held to its floor, today;
  the plane itself does not run yet.
- **Not built**: the guided move from an image project to a managed one
  (roadmap M9.59), and the measurement that replaces the floor (roadmap
  M9.57).

## Related

- [Projects, machines and settings](projects-machines-and-settings.md)
- [Administrators and their rights](administrators-and-rights.md)
- [The velocity brake](the-velocity-brake.md)
- [Trust and keys](trust-and-keys.md)
- [Router pairs](router-pairs.md)
