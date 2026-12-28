---
type: how-to
area: projects
listing: projects/office-machines
---

# Create a project and add machines

Make a project, say in its file what its machines share -- their site,
their networks, their domain -- and give each machine a file of its own.
This page makes the project of a small office: a router, `gw`, that runs
the office's networks and goes out to the internet, and an intranet
server, `intranet`, on the networks the router runs.

## Before you begin

- atomos installed on the build host.
- What a project, a machine and its settings are is explained in
  [Projects, machines and
  settings](../../concepts/projects-machines-and-settings.md).

## Make the project

A project is a directory. Make one, named as the project is to be, and let
`atomos init` write its first files there:

<!-- stage 3: atomos init asks for a passphrase at the terminal, and shows a recovery key of its own whose words are typed back; stage 3 follows the page and types them -->
```console,ignore
$ mkdir office
$ cd office
$ atomos init --mail you@example.org --people 1 --organisation "Example Workshop" --title "The workshop's office"
...
```

`atomos init` lists you as the project's first administrator, makes its
vault and its recovery key, and writes a project file with one site and one
machine of the directory's name. [Your first
image](../../get-started/first-image.md#1-make-a-project) explains each of
its questions and each file it writes.

## Say what the machines share

The project file, `atomos.project.yaml`, says once what is the same for
every machine of the project. Write the office's:

```yaml
{{#include ../../../listings/projects/office-machines/atomos.project.yaml}}
```

Each block says one thing:

- `organisation`, `title` and `language` are what the document of every
  release of the project says first.
- `domain` is the one name the machines answer to. A network a machine of
  the project runs answers under it: `staff.office.example.org`.
- `sites` lists where the machines stand: each site's time zone is its
  machines' clock, and the number of `people` who work from it is what
  atomos weighs an outage by.
- `networks` declares every network once, with what is the network's own:
  its addresses, its VLAN and the run of addresses its provider hands out.
  [Define networks and
  VLANs](../networking/define-networks-and-vlans.md) explains each field.
- `time` and `threats` are choices of the project's: whose clocks its
  machines trust, and which lists of known attackers its router refuses.
- `machines` lists every machine by name, once: the name is the machine's
  host name, and its file is `<name>.atomos.yaml`. `instances: one` makes
  it a single machine; a class of machines alike is `instances: many`.
- `plane` is where the project's management services run, on one machine
  of its own. The office writes it, and that makes it a managed project;
  a router that only serves the office's networks asks none, as
  [the management plane](../../concepts/the-management-plane.md) says.

## Describe each machine

A machine file says what one machine is, and only that: which of the
project's networks it is on and what it is there, what it keeps, what it
runs. It has no name of its own -- its name is its entry's -- and it never
repeats what the project file says. Write the router's, `gw.atomos.yaml`:

```yaml
{{#include ../../../listings/projects/office-machines/gw.atomos.yaml}}
```

and the intranet server's, `intranet.atomos.yaml`:

```yaml
{{#include ../../../listings/projects/office-machines/intranet.atomos.yaml}}
```

The router is the `provider` of `staff` and `admin`: it addresses them,
hands out the addresses of `staff`'s run, and answers their names. The
intranet server only joins them; its address on each is derived from its
name, and the router answers its name with it. `atomos init` wrote a
machine file for a machine of the project's own name, `office.atomos.yaml`;
the project lists no such machine now, so delete that file.

## Write the choices atomos names

Some fields have no default: whose clocks the machines trust, the
networks a new version may arrive from, how much memory caches a
machine's pools, whether a machine that provides nothing may sleep. They are choices, and `atomos
validate` names each one that is not written, with the line it recommends
and why. Run on the two machine files before their choices are written, it
says:

<!-- listing: refused/office-choices-unwritten -->
```console
$ atomos validate
? failed
Validate ./gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[choice-not-written]: ./atomos.project.yaml: `time.servers` is not written
...
error[choice-not-written]: ./atomos.project.yaml: `threats` is not written
...
error[choice-not-written]: ./gw.atomos.yaml: `file_cache` is not written
...
error[choice-not-written]: ./gw.atomos.yaml: `updates.reachable_from` is not written
 --> ./gw.atomos.yaml, after line [..]
  |
  | updates: { reachable_from: [admin] }  # the networks a pushed version may arrive on; [] for versions by stick alone
  |
...
error[choice-not-written]: ./intranet.atomos.yaml: `sleep` is not written
...
error[choice-not-written]: ./intranet.atomos.yaml: `file_cache` is not written
...
error[choice-not-written]: ./intranet.atomos.yaml: `updates.reachable_from` is not written
...
error: refused: 7 refusals above, each of them to mend
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/choice-not-written.html
```

Each refusal shows the line to write, after the line it names, and why
atomos recommends it. Write each where it applies, as the files of this page have
them, or write another value where the recommendation does not fit the
office. The intranet server's `sleep` is the one they leave out: the
project's `plane: intranet` makes it the plane's machine, and that machine
never sleeps.

## Give each machine its keys

`atomos init` made the project's Secure Boot key, which signs the images
of every machine of the project, and the TPM policy keys of the machine it
wrote, `office`, in `atomos.project.keys/office/`. The project lists no
`office` now, so neither machine has policy keys of its own. `atomos
validate` says so in each machine's summary, with what provides them: the
keys init made, moved to the first machine without any --
`mv atomos.project.keys/office atomos.project.keys/gw` -- or keys made for
each machine, as a machine never installed takes them:

```console
$ atomos key create pcr-policy --machine gw
...
$ atomos key create pcr-policy --machine intranet
...
```

## Verify

Check the whole project:

```console
$ atomos validate
Validate ./gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
 ✓ [4/6] Check secret references against the vault [..] s
 ✓ [5/6] Gather the files and values the build reads [..] s
 ✓ [6/6] Derive build plan [..] s
┌─ Configuration valid ─[..]
│ File          ./gw.atomos.yaml [..]
│ Name          gw [..]
│ Description   The office's router [..]
...
```

`atomos validate` reads every machine of the project, each with the project
file, and says each machine's summary: what it derived, the claims its test
asks, and its risk. A refusal names the file, the line and the field. [How
a configuration is checked](../../concepts/how-a-configuration-is-checked.md)
explains what it checks and what its summary says.

## Related

- [Acknowledge a warning](acknowledge-a-warning.md), for a finding that
  holds the build until the configuration answers it.
- [Define networks and VLANs](../networking/define-networks-and-vlans.md)
- [Projects, machines and
  settings](../../concepts/projects-machines-and-settings.md)
- `atomos init`,
  `atomos validate` and
  `atomos key create`
