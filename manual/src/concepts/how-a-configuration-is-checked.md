---
type: explanation
area: projects
---

# How a configuration is checked

`atomos validate` reads a configuration, checks it and says what it
describes, and builds nothing. It answers one question: would a build of
this configuration run through, here and now? This page explains the order
it checks in, what it needs to answer, what its summary says, how it reads
a project's machines together, and what a build adds to the same summary.

## Here and now, not only the text

`atomos validate` is not a check of the text alone. It works through six
steps, in order, and stops at the first that fails:

1. Read the configuration and resolve its variables.
2. Check the schema and the coherence.
3. Check the build's inputs on this machine.
4. Check the secret references against the vault.
5. Gather the files and values the build reads.
6. Derive the build plan.

The first step fills every variable the way a build fills it -- a literal
as written, a file as read -- but for a `command`, which only a command
that builds an image runs: `atomos validate` says it as a command's value
not run here and reads the file with a stand-in in its place, as [The
configuration
language](the-configuration-language.md#variables-filled-before-the-file-is-read)
explains. A check that refuses what stands there waits for the build, said
as a note at its line, the finding `waits-for-the-build`, and every other
check is made. A machine's file that cannot be read at all for such a value
-- a field whose type the stand-in is not -- waits whole, and the command
says so instead of its summary; every other machine of the project is
judged by what it is told of the others, and waits with it only where it
is told something of that file, its own file's refusals said all the same.
`atomos build` makes a
machine's waiting checks with the command's value. The project's checks
that read its machines' files -- the workloads' findings and observation
plan, and the acknowledgements no finding answered -- are made by no
build: `atomos
validate` names them under *The project's checks not made*, and makes
them once each value is written as a literal or read from a file.

The checks then run in three passes:

- **Syntax**: each declaration is valid on its own terms. The file reads,
  every field exists, and every value is of its field's kind.
- **Coherence**: the file makes sense as a whole. A block that names a user
  no account creates, or a service reachable from a network nothing
  declares, is refused, and a contradiction names both of its lines.
- **Inputs**: every path the configuration names is resolved and looked
  at, and so is everything a build on this computer reads that is not the
  configuration's: the project's Secure Boot db key, the machine's PCR
  policy keys, the atomos programs its images carry, and the atomos Manual
  and Desktop a machine with a desktop session carries.

Because of the third level, `atomos validate` needs the files the
configuration refers to, and there is no option to skip that. Secrets are
different: the configuration refers to each by its name, and the names in
a vault are stored in the clear, so they are checked against the project's
vault without a passphrase. Where there is no vault beside the
configuration, `atomos validate` says so in a note rather than failing, as
a configuration is often checked on a computer that does not hold its
secrets.

Working the plan out needs no network. It follows from the configuration,
the modules and the files the configuration ships, which are read because
a step's key covers what the step reads. So `atomos validate` answers on a
computer that could not run the build. What it does ask of the network, it
says as it does it: the resolvers the configuration names are tried. No
variable's command runs. What this computer noticed of them is a
note, never a reason to fail, as [How atomos speaks](how-atomos-speaks.md#a-note)
explains.

## What the summary says

The summary opens with the file, the machine's name and its description,
and counts the packages, the users, the expectations and the build steps.
The count of build steps is always shown, because a configuration that
plans no steps builds nothing, and that is worth seeing without asking for
it. The count of expectations is how many claims the configuration makes
about the running machine ([Expectations and
claims](expectations-and-claims.md)). Where the configuration refers to
secrets, the summary says how many it names and whether the vault holds
them, and how the machine's vault is opened.

### Variables

The project's variables and the machine's are listed, each with where it
came from and how: written as a literal, read from a file, or -- for a
command -- as a command's value not run here, named by its program and
arguments; a build's summary says it printed by that command. A command's
output is an input of the build, and sooner or later somebody asks where a
version number came from. A value is never listed: it may be anything, and
no line says it. The build's record names a literal's and a command's
value, and a file's by its SHA-256; a value not run is in no record.

With `--plan`, the key of a step a command's value not run feeds is said
as made `at the build`: the machine is planned a second time with another
stand-in, and a step whose key differs between the two is fed by it.

### Decisions

The **decisions** are everything the configuration implies without saying
so. A machine that serves a network asks its own resolver and forwards
packets; a machine with a pool keeps what it writes there, and one without
a pool is stateless; a machine takes its time zone from its site and its
host name from its entry in the project. Each decision is listed with what
it was derived from: the field, and the line and file it is written in.

The decisions are always in the summary, of `atomos validate` and of
`atomos build` alike, and never behind an option. A derived decision that
only somebody who asked for it can see is a silent one for everybody else.

### Protection

The **Protection** section counts the cells of the machine's protection
matrix, layer by layer: for each layer, how many of its cells a claim
holds, how many are known only at run time, how many are not built yet,
each with the roadmap row that builds it, how many are absent by design or
held by another machine, and how many are gaps that a weakening the
configuration writes opens, each with the finding that says it. [How atomos protects each
network](how-atomos-protects-each-network.md) explains the layers, the
classes of flow and what each state of a cell means.

The section's last row names `atomos protection show`, which says each cell
in full: for every machine of the project, or each one that `-m` names, the
table of flows and layers first, then every cell under its flow, with the
claim that holds it or why nothing does. The matrix is the one of the
machine as the command bound it to its sockets, so a VLAN that its socket
carries untagged is said as the image has it. A cell that a class requires
and that nothing accounts for is atomos's own fault, and `atomos validate`,
`atomos protection show`, `atomos coverage show` and every build refuse the
configuration for it, naming the cell. All four bind the machine one way:
to the project's CA root it trusts, the project's SSH host authority and
the host certificate kept for it, and the sockets its file names -- and a
settings file's, where `validate --settings` or `build --settings` names
one. So the cells `atomos protection show` shows hold the claims that
`atomos validate --expectations` lists of the same files, which an image
built of them carries where its build is given no `--keys` or `--settings`
of its own.

### What a build on this computer lacks

Where a build of the machine on this computer would lack one of the keys
or programs the third step looks for, the section **A build on this
computer lacks** names each, where it was looked for, and what provides
it: the command that makes a key, the move that gives a machine the keys
`atomos init` made for the project's first machine where the project no
longer lists it, and what builds atomos's programs. It is no refusal. A
configuration is valid whichever computer holds its keys, so a copy of an
example, which holds none, is valid; the section says what a build here
still needs.

`atomos build` looks for the same, one way, for every machine it is given,
and for the directory `--output` puts the files in, before it asks a
passphrase, makes or brings up to date anything of the project or its
vault, collects its cache or builds anything. Where a machine lacks
anything, it refuses, naming every input of every machine at once, each
with what provides it, so that a build of several machines is not refused
one input and one machine at a time.

### Risk

The **Risk** section gives the machine's level -- low, medium, high or
critical, the qualitative words of CVSS -- and the three factors it is made
of, each with its reason:

- **Reach**: how the internet reaches the machine. A service the internet
  reaches adds two steps; WireGuard alone, which answers nobody without a
  key, adds one.
- **Traffic**: whether the machine carries other machines' traffic, as a
  network it serves or a route through it does. It adds one step.
- **Data**: whether the machine keeps data that building the image again
  does not make again, which a pool does. It adds one step.

The steps add up: none is low, one or two medium, three high and four
critical. Every factor is listed, the ones that add nothing too, so that a
low level says why it is low. The level is a word rather than a number,
because a number would claim a precision nobody has.

The level decides whether a finding about a circumstance exists for the
machine -- a pool without a mirror, data no backup pulls, a single
administrator -- and how it is worded. It never decides that a finding
stops holding the build.

### Findings

The **findings** come last, all of them together, after the summary, each
by its identifier. [How atomos speaks](how-atomos-speaks.md) explains
what a note, a warning and an error ask of you, and how a warning about
the configuration holds the command until it is mended or acknowledged.
Where a finding is one of several of its kind -- one for each pool,
network, account or port -- its acknowledgement names its subject too.
`atomos build` says the same findings and the image's own, and the build
record keeps them.

Among the findings are the parts of the file that the language accepts
and that nothing builds yet. The machine lacks what such a part says, and a
file that is accepted and not acted on would be a decision made silently,
so each is said. Such a finding goes when the part it names is built.

Each held finding carries a **severity**, in the same four words as the
risk, so that the order you read the findings in says what to mend first.
A severity starts from what the finding puts at stake by itself, rises one
step on a machine whose risk is high or critical, and is then weighed
against the scale of the project: the people of all its sites and its
machines, in the tiers of the European Commission's definition of
enterprises -- fewer than 10, fewer than 50, fewer than 250 and 250 or
more, the greater of the people's tier and the machines'. In a project of
fewer than 10 people and fewer than 10 machines, a finding is never more
than high. A severity never changes whether a finding holds: a low finding
stops the command as a critical one does.

### Modules pulled in

A machine's file asks for modules, and a module may need others. A module
**needs** another **on its machine** where it cannot work without it on
every machine it is on: wherever it is, the other comes with it, and comes
first in the build's order. A need is declared only where it holds for
every configuration, as a module plans its steps from the machine's file
alone. A module that is pulled in plans no steps of its own yet.

Where the machine's modules need others that its file does not ask for,
the summary ends with **Pulled in**: each such module, with the chain of
needs that brought it, such as `networks needs networkmanager on its
machine`. Nothing comes onto a machine without being said there. Every
machine with a network has the `networkmanager` module so.

A module **needs** another **in its project** where some machine of the
project, its own or another, must have it. Nothing is placed across
machines: a project where no machine has it is refused before any machine
is said valid, also where one machine is checked alone, and the refusal
names the machine best suited to carry it. A build refuses it the same way
before it builds. Conflicts between modules are never declared: they come
from what the modules write.

`atomos module list` shows every module in the order its steps run, each
one level after the last of those it needs or comes after, and `atomos
module show` shows one module: its level, what it needs on its machine and
in its project, what it comes after and which modules need it.

## The build plan

`atomos validate --plan` lists the steps a build would take, in order.
Each step is listed with its module, the beginning of its key, its time
limit and what it does.

A step's **key** is what the build cache keeps its result under. It covers
the key of the step before it, the module's version, what the
configuration says of the step and every file the step reads, so it
changes with every change to any of them, and with every step before it.
The plan shows the key's first twelve characters, which is enough to find
the whole key in a build's record ([The build cache](the-build-cache.md)).

Every step has a **time limit** of its own, which its module declares;
none falls back on a default. A limit of an hour or more is justified
where it is set: every such step is listed under *Long limits*, with or
without `--plan`, with the reason its module gives, so that a long limit
is read where it is used. The limits shown are the ones the modules
declare. A step that installs packages adds to its limit when it is built,
from the archive's index, which `atomos validate` does not read. The
build's own phases each have a limit under an hour.

## With a machine's settings

`atomos validate --settings <file>` reads a machine's settings file with
the one reader that `atomos build` and `atomos install` read it with,
refuses a file that contradicts itself, and says what the file binds.
Named alone, also in a project's directory, the file is all that is
checked, and the answer says so in one line. `--expectations` and
`--plan` are refused with it, as a settings file alone has neither.

Named with a machine's file, as in `atomos validate gw01.atomos.yaml
--settings gw01.settings.yaml`, the machine is bound to its sockets as
`atomos build --settings` binds it, by the same functions: what the
machine's file names itself, and the settings file given for it, the one
whose `hostname` names it, as `atomos build` matches them
([each machine its own settings](projects-machines-and-settings.md#each-machine-its-own-settings)).
Whatever that build refuses of the files is refused here, at the line and
in the same words: a settings file that names a machine the command does
not read, a network the machine's file does not declare, or a network of a
stateless image that neither file binds to a socket, such as `the network
staff is bound to no socket, and this image is stateless`, with the
settings file named by its `hostname` and the field that would bind it. A
stateless image has no pool and is installed by nobody, so nothing else
binds its networks later. The expectations and the plan listed are then
those of the machine as bound. `--settings` is given again for each
machine: alone, each file is checked by itself; with a project, each
machine is bound by the file that names it.

A class binds its networks in its file by the PCI slot its network cards
are in, as udev names the slot, such as `pci-0000:00:10.0`, which every
machine of the class has alike. It never binds one by a card's hardware
address, which belongs to one device alone. A machine that is installed
leaves what its file does not bind to its settings file, which the
installer writes.
[Projects, machines and settings](projects-machines-and-settings.md#decided-when-the-image-is-built-and-when-the-machine-is-installed)
explains what a settings file holds.

## A project read whole

Given a project, `atomos validate` reads every machine of it together, and
tells each what the others are to it before it checks it. A machine whose
file writes no address on a network the project provides takes one
derived from its name, among the hosts of the network's range outside the
run DHCP hands out, and the providing machine's resolver answers the name
with that address. The same name always leads to the same host; where two
names lead to one host, the name that sorts first holds it, and the other
takes the next free host and says so. So a project can name no address of
a server anywhere, and each machine still has a fixed one. Each machine
lists what it was told among its decisions -- its address, from its name,
and on the providing machine, the names it answers for -- with what each
was derived from.

A machine that a finding holds does not stop the run: the next machine is
checked, so that one run says every machine's findings. A finding raised
at a line of the project file is said once, not once for each machine. An
acknowledgement in the project file that answers no finding of any of its
machines is refused.

The run ends with one more box, **What the internet reaches, across the
project**. It lists each machine with a network the internet reaches into,
and what the internet reaches there, service by service -- the machine's
`exposure` decision -- or says that no machine has one. A public service
is then never found only by reading every machine's summary.

A project with workloads says them once more, after its machines, as none
of them is a machine's, under the heading **Workloads and the entries
that keep their data**. For each workload it says how many copies run --
between its fewest and its most, as its load asks, where they differ -- and
where, the cluster that runs it and the objects it is given there, its
identity, and for each of its references the instance and the objects it
needs, the credential, the network path that opens, what appears in its
container, what is measured and what is backed up; for each entry its
placement, protection, observation and upgrade; and the memory each
machine is asked for, summed -- each with the line of the project file it
follows from. For each member of a site's cluster on which something
stands it says one size more, `machine node1  size  holds what stands on
it from 4 GiB; comfortable from 8 GiB (estimated)`: the least memory, of the sizes
machines are sold with, on which the member gives its pods what stands
on it, and the least on which it gives them twice that.

The project holds no record of a machine's hardware, so the size is said
for a person to compare, not compared. It is reckoned so:

- **What stands on the member** is the memory of the database clusters
  and key-value stores placed on it and of the workloads that run there
  at their most copies, and its part of what the scheduler spreads over
  the members, shared equally; and where a database cluster stands on it,
  its pod's tasks, about 150 -- an estimate, and the size with it, until
  a member's margin is measured with a database cluster on it (roadmap
  M5.292).
- **What a member gives its pods** is what the kubelet does at every start
  of k3s: the workload's bound on that memory, as the machine's own
  services and its other slices leave it, and what the kubelet keeps
  free, less k3s's own share, 836 MiB; and one pod's bound of tasks, a
  quarter of what that memory holds of a fork bomb's processes. A member
  holds what stands on it where both reach it.

What their lines raise is held as a machine's findings are,
until the project's file acknowledges it naming its subject. A workload's
image is read as a registry names one, and refused unless it is pinned by
its digest.

Where the project names a domain, every workload's observation follows,
**Observation of the workloads**: each native service and each workload of
the cluster, whether it writes `metrics` and `dashboards` or nothing. It
says its folder in Grafana, its data sources and the routes that hold them
to its own series, the scrape where it serves metrics, each section of its
dashboard and whether it is there, the people's dashboards it names, and
its row on the Service page, each with the line it follows from.
[Observing a workload](../guides/services/observe-a-workload.md) shows how.

## What a build adds

`atomos build` says the same decisions and findings, and adds what only a
build can know, such as the Debian release the image's packages are from
([What a build delivers](what-a-build-delivers.md#the-summary)). Two of
its tables are explained here.

### Why steps ran

Where any step ran rather than came from the build cache, a box after the
summary says why. Each run of consecutive steps with one reason is a row: its first step, how
many more, and the reason. Some reasons the run knows itself: the build was
told `--fresh`, a step that installs packages ran before the step, or the
archive's state was not known. A result the cache did not hold is
explained by the record of the build before, which is kept beside the
image:

| Reason | When |
| --- | --- |
| No build here before | There is no record beside the image |
| atomos changed | Another version of atomos built the image before, whose modules are other ones |
| The step changed | Its key is another, and every key before it is the same: what the configuration says of it, what it reads, or its module changed |
| Built on a step that changed | A step before it changed, and every key after a change is another |
| The archive moved | The keys are the same, and the archive is in another state |
| The same step, its result let go from the cache | The key is the same, and the result is gone: let go to keep the cache in its bounds, or removed |

The build record, `<name>.manifest.json`, keeps the same reason for each
step that ran, and for each recipe such a step asked for whether the cache
served its result or why it was built: so what a change built again, and
why, can be read later from the record of any build kept
([What a build delivers](what-a-build-delivers.md)).

### What the image needs

The build's last table gives what the machine needs of its hardware, at a
**minimum** and a **recommended** level: the memory, the processors, the
capabilities of the processor and the platform, the disks and the network
ports. The build record carries the table and every update signs it, and
`atomos doctor` shows the same table beside what a machine has.

The memory is the memory to start and to run, rounded up to a quarter of a
gibibyte: the boot image three times over, at the peak of the boot -- the
firmware's copy, the copy of its initial file system and the archive the
kernel unpacks -- since every machine reads its system from its slot on
the disk rather than holding it in memory; the rest of the machine; and
what each part it carries held at most in atomos's acceptance runs, each
with a quarter to spare, in whole mebibytes. Of a machine's start and an
update pushed to it, which never meet, the one that needs more counts.
`atomos test` boots every image in exactly that memory, as its build's
record says it, and refuses a record that says none: such a build is of an
older atomos, and is built again. A disk, which carries no record, is
booted in what the system itself needs.
[Requirements](../overview/requirements.md) explains where a machine is
held to the table, and what happens below each level.

## Related

- [The configuration language](the-configuration-language.md)
- [Expectations and claims](expectations-and-claims.md)
- [Projects, machines and settings](projects-machines-and-settings.md)
- [How atomos speaks](how-atomos-speaks.md)
- [What a build delivers](what-a-build-delivers.md)
- [The build cache](the-build-cache.md)
- [Requirements](../overview/requirements.md)
- [Read what atomos derived](../guides/projects/read-what-atomos-derived.md)
- [Acknowledge a warning](../guides/projects/acknowledge-a-warning.md)
- [Warnings](../reference/warnings.md)
