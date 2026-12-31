---
type: explanation
area: updates
---

# Updates and boot assessment

An atomos machine never changes its running system. It writes a whole new
version beside the one it runs, switches to it only when it restarts, and
keeps it only if it comes up healthy; otherwise it starts the version it
ran before, without anyone at its console. This page explains how a version
reaches a machine, when the machine restarts into it and what the people at
it are told, how a project sets the time a security update may wait, how
the machine decides that the new version works, and where each of these has
its limits.

Not all of it is built. What is built is the hand-in of a version by
`atomos publish` and its checks, the two slots, the trial, the fallback and
the minimum version. The fetch in the background, the notices, the deadline
and the frame a project sets for it are decided and planned: until they are
built, a machine restarts into a version as soon as it is written. [What is
built and what is not](#what-is-built-and-what-is-not) lists each part.

## Two system slots

A machine's boot disk holds two system slots, each a partition for the system
and one for its verity hash tree, laid out as the UAPI Group's Discoverable
Partitions Specification names them. One slot holds the running version; an
update goes into the other. The partition table is written once, when the
machine is installed, and never by an update.

The system in a slot is read-only and checked block by block against a hash
tree whose root is on the signed command line of its unified kernel image
(dm-verity). So the version a machine starts is exactly the version that was
signed, byte for byte, or it does not start.

A version says what it is inside that signature. The build writes the
version -- the moment of the build's locked inputs, such as
`20261209T0130Z` -- into the system's `/usr/lib/os-release` as
`IMAGE_VERSION`, and so into the `.osrel` section of the unified kernel
image, which Secure Boot's signature covers. Beside it, for a machine that
takes updates, is the SHA-256 of what the version declares: the
administrators it admits, the project's recovery key and the velocity
brake's limits. A machine reads the version it runs from there, never from
the name of a file.

## How a version arrives

A new version arrives in the background. Nobody at the machine notices it
until the machine restarts:

1. **It is fetched and written.** As soon as the version is offered to the
   machine, the machine fetches the parts of it that it does not hold yet
   and writes them into its free system slot, in the background. The slot
   of the version it runs is never touched. A power cut during the write
   loses nothing: the write goes on from where it stopped. A version
   offered while the machine is trying a new one waits until the trial is
   over, as the free slot then holds the version to fall back to.
2. **It is activated.** From the moment the version is due on this
   machine, its *activation*, the machine checks it once more -- that
   atomos has not withdrawn it, that its manifest has not expired, that it
   is not older than the machine's [minimum version](#the-minimum-version)
   -- and only then adds a boot entry for it. Nothing is written then.
3. **It is switched to at a restart.** The machine runs the version it
   started with until it restarts, and then starts the new one on trial.
4. **Its migrations run at its first start.** Before the version is marked
   good, it brings the state the system needs to start up to the new
   version, after a snapshot of what it changes, so that a fallback restores it. Once the
   version is marked good, it moves the data of people and applications on,
   after a snapshot of its own. These two phases of the first start are
   planned.

The free slot is where the version before the running one was kept. So
from the moment a new version is fetched, the boot menu no longer offers
that older version, nor its atomos Setup. The version the machine runs
always stays, and it is the one the machine falls back to if the new
version fails to start. A version that a newer one replaces before it is
activated costs a second write of the free slot, and nothing more.

In a managed project, as planned, nothing is pushed to a machine, and no
machine listens for versions. Each machine asks its project's atomos Management Plane, over
the connection it already keeps to it, and the plane answers with what the
machine may fetch and when it is activated. The plane orders the machines:
it tries a version first on a few machines that cover every image of the
project, its *canaries*, and goes on site by site only while they stay
good, the machines others depend on at their quiet moments and the plane's
own machine last. It takes each new release by itself once `atomos test`
has played the update through for the project, from the versions the
machines run to the new one, so an administrator need not act. A version
that needs something new of a person -- a secret, a pool -- still waits for
one. None of this is built yet: until the atomos Management Plane is, a
managed project's machines take their versions as `atomos publish` pushes
them, as [What is built and what is not](#what-is-built-and-what-is-not)
says.

An image project has no plane. How a version reaches its machines,
[Versions in an image project](#versions-in-an-image-project) explains.

## When the machine restarts

Writing a version costs the people at a machine nothing; restarting does.
So when a machine restarts into a waiting version depends on what the
version fixes and on whom the restart interrupts, never on a kind of
machine:

- **An ordinary update**, one that fixes nothing that affects the machine,
  waits for a restart the machine makes anyway. On a machine with a person
  signed in, that is the person's own restart or shutdown.
- **A machine whose restart interrupts other people**, such as one that
  routes a site's network or serves others, restarts for an ordinary update
  only at a quiet moment outside the working hours of every site whose
  people it interrupts, and otherwise goes on waiting. `atomos init` writes
  the working hours of every such site; where a site's are always, those
  machines take an ordinary update only at a restart made for another
  reason.
- **A machine that interrupts nobody** -- a desktop at its login screen
  with nobody signed in, a cluster member its group can spare -- restarts
  at its turn, for every update.
- **A security update** is enforced: the machine restarts by a deadline,
  with notices before it.

### The notices and the deadline

No update restarts a machine with a person's session open before its
deadline, `restart_by`. Until then a security update brings notices:

- At its activation, saying when the machine restarts
- One day before `restart_by`
- One hour before
- Fifteen minutes before, a notice that cannot be put off

Until the last notice the person may restart whenever it suits them, or put
the restart off, but never past `restart_by`. At `restart_by` the machine
asks every program to save its work and close, waits a bounded time for
them, and restarts. A program that does not save when it is asked loses
what was not saved. The notices are there so that nobody is caught by the
deadline: a person who saves and restarts at a notice loses nothing.

Each machine counts its own `restart_by`. It is the moment atomos published
the release that brought the fix, plus the frame of the update's class (see
[The restart frame](#the-restart-frame)) -- but never earlier than the
machine's own activation plus a grace: two days for a security update, one
day for an exploited one. So a machine activated late, after a halt, an
outage or an absence, never finds its deadline already past and is never
restarted without its notices. The moment of publication is the one the
signed release says, or the one an administrator signed for a version of
the project; the plane's clock never counts.

A canary gets a shorter frame, counted from its activation: two days for a
security update and four hours for an exploited one. Its people are told
why.

A security update on a machine whose restart interrupts others restarts it
at a quiet moment before `restart_by`, or, where none comes, at the moment
that interrupts the fewest people. One that fixes a flaw attackers are
known to exploit may restart it at its turn, and says so beforehand.

## The restart frame

How long a machine may run on after a version that waits for its restart
was published is written in the block `updates.restart`, one duration for
each class: `exploited`, `security` and `ordinary`. `atomos init` writes it
with `exploited: 2d`, `security: 7d` and `ordinary: none` -- an update that
fixes an exploited flaw within two days, a security update within seven,
and an ordinary update never enforced.

- **Shorter is always allowed.** A shorter duration, or a duration for
  `ordinary`, which enforces every update, needs nothing.
- **Longer is free up to a ceiling**: 30 days for `security` and 7 days for
  `exploited`.
- **Beyond the ceiling, or `none`, switches the enforcement off.** The
  warning `restart-not-enforced` then holds the administrators' publication
  until the project acknowledges it, with its reason, `because`, and, where
  the acknowledgement is to end, `expires`.
- **An acknowledgement that expired never holds a security fix back.** A
  publication that carries a security fix goes ahead all the same. The
  administrators are told each day, and their next publication without a
  security fix is refused until they renew the acknowledgement or remove
  it.

In a managed project every postponement, forced restart and acknowledgement
is reported to the plane and kept there; in an image project each machine
keeps its own record of them.

## What makes an update a security update

Nobody chooses the class of a release. Each machine works out the class of
a version for itself, from facts each release of atomos carries, signed:
which vulnerabilities each package version fixes, their CVSS score where
one exists, whether attackers were known to exploit them when the release
was signed -- listed in CISA's catalogue of known exploited
vulnerabilities, KEV, or noted as exploited -- and which of them affect each
image.

- **Security:** the version fixes at least one vulnerability that affects
  the machine's image, of any severity, scored or not.
- **Exploited:** the version fixes a vulnerability that attackers are known
  to exploit, or, on a machine reachable from the internet, one that CVSS
  scores 9.0 or more or that has no score. Only the first kind may restart a
  machine that interrupts others at its turn; the second waits for its
  quiet moment within the two days.
- **Ordinary:** the version fixes nothing that affects the machine.

Reachable from the internet is a fact of the machine, worked out over the
whole project: its own interfaces the internet reaches, a router's
forwarded ports, and the reverse proxies and published services that lead
to it. The machine works it out again from its own signed configuration,
by the same rule the build uses.

The class moves only with signed facts. A flaw that is listed as exploited
after a release raises the class when atomos signs a newer release index,
or when an administrator raises it for a version they publish. An
administrator may raise a class, never lower it, and a raised class never
brings `restart_by` closer than the grace from that moment. A fact that is
missing is a finding, never read as ordinary. The workloads and virtual
machines a project runs are its own content and are left out of the class:
their flaws reach the administrators as findings.

The machine judges its own deadline. It works out its class and its
`restart_by` itself; the plane only carries the facts, and a deadline the
plane shows that differs from the machine's own is a finding. A machine
the plane holds back from a security version is to tell its administrators
so before its deadline comes, and its people once it has passed; that
notice is planned. A machine
whose clock is not set from a source it can trust forces no restart.

## A machine that was absent

A laptop that was switched off or out of reach of its project when a
version came takes the version when it is back. It fetches the version, writes it,
and is given at least the grace before a forced restart, with every notice:
two days for a security update, one day for an exploited one. A deadline
that passed while it was absent never restarts it unannounced on its
return.

While it fetches, it spares its owner's connection and battery. On a
metered connection it waits, unless the version is exploited or its
`restart_by` is less than a day away. On battery it fetches and writes only
with more than 20 % or while charging, and in the last day before `restart_by` with
more than 10 %. Where the version is still not written when `restart_by` comes, the
machine does not restart into the version it runs: it says so, writes the
version as soon as it can, and only then restarts, after the fifteen-minute
notice. These waits, and the write before such a restart, are planned.

## A machine is away while it restarts

atomos updates a machine by starting a whole new image, never by changing
the running one, so a machine is away for as long as it takes to restart
into a version. atomos keeps that time as short as it can, and does not
update a single machine without that interruption.

For a site's one router, that time takes with it everything the router
gives the network: the names it answers, the addresses it hands out, the
route out to the internet and the time it serves. A version on trial that
fails is tried up to three times before the version before starts again,
and the site waits for its router through each of those starts.

The way without an interruption is a [router pair](router-pairs.md): two
routers that act as one, the second serving while the first restarts.
atomos checks a pair today and does not build one yet: `atomos validate`
refuses a pair until atomos's own VRRP engine and the DHCP failover that
follows it are built, as that page explains. A router built today is a
single machine, and its site is without it while it restarts. The quiet
moments outside the site's working hours are planned; until they are
built, the router restarts as soon as its version is written, so publish
to it when the site can spare it.

## Trying the new version

Each version has two boot entries on the EFI System Partition, both
starting the version's one unified kernel image: the system's, titled
"atomos, the version is" and the version, and atomos Setup's, titled "atomos
Setup, the version is" and the version. The system entry's filename carries
a counter of tries, as the UAPI Group's
Boot Loader Specification describes for automatic boot assessment: an entry
named `+3-0` has three tries left. On each start, systemd-boot picks the newest
entry with tries left and counts one off before it starts it.

The new version is good when it reaches `boot-complete.target` with no unit
failed. The counter is then taken off the entry's name, and the version
stays. A start that does not get there is retried:

- `atomos-init` cannot start the system, and restarts the machine after a
  minute.
- The kernel panics, and the machine restarts after ten seconds.
- A unit that would stop the machine, such as the one that opens the vault,
  restarts it instead while the version is on trial.
- No good mark comes within 15 minutes of the vault opening, and a timer
  restarts the machine.

When the tries are used up, systemd-boot starts the previous version, which
never stopped being there. The machine does not write the failed version
again.

There are two marks of good, and they are never mixed. The preceding one is the
machine's own, and it is to grow a check of what the machine serves, made
on the machine itself and never over the network outside: a router answers
DHCP on each network it serves and its resolver a local name, and its
firewall holds the rules that were built; a server of a cluster is ready; a
machine with a desktop has its login screen ready. The other mark is the
project's: the plane marks a version final for a group of machines once the
last of them runs it and every halt is answered.

atomos Setup, the installer every image carries, starts by an entry of its
own whose name carries no counter: systemd-boot counts nothing for its
start and renames nothing, so a person who opens Setup from the boot menu
while a version is on trial takes none of its tries. Setup's entry is
sorted after every system entry, so the machine never starts Setup by
itself while a version has a try left.

{{#diagram setup-counts-no-try}}

When no version has a try left, systemd-boot sorts every system entry
last. Sorting alone would then make the newest version's Setup the entry it
starts by default, and Setup would erase the machine's disks after a
power cut with nobody choosing it. So the boot loader's settings on the EFI
System Partition, `loader/loader.conf`, name a default that matches system
entries alone, `atomos_*[0-9]z.conf`: the newest version's system starts
again, stops where it stops, and the machine waits there until a person
chooses in the boot menu, Setup among the choices.

On a disk shared with another system, installed with `atomos install
--beside`, those settings belong to the other system. No Setup entry is
written there, by the installation or by an update.

## The minimum version

A machine that takes updates keeps a minimum version in its TPM: a counter
that holds the day of the last version marked good, which can be raised and
never lowered. It is raised once a version has passed its trial. A version
of an earlier day is refused, even with a valid signature: put in place by
an update and started on trial, it falls back at once to the version
before. So an attacker who can write the boot disk cannot bring back an
older version with a known flaw. [Image-based and
stateless](image-based-and-stateless.md) explains the record the TPM keeps
beside the counter, a version started by hand from the boot menu, and what
happens when the record is taken away.

## Versions in an image project

An image project has no atomos Management Plane, and nothing on its
machines waits for one. A version reaches its machines in one of these
ways, each an administrator's tool and none of them in Settings, and never
as a version older than the one a machine runs:

- **From the project's store**, an address on the internet the project sets
  up. The release index and the version's parts are public, and what is for
  one machine alone only that machine can read. A machine fetches a new
  version at once, writes it in the background and takes it at its next
  restart, migrations included, so an atomos Desktop can be published for
  everyone without infrastructure of the project's own. The machine keeps
  its own update report, in the same form as a managed machine's, and sends
  it nowhere: no machine reads another's.
- **From atomos Setup**, started from a stick that carries the newer
  version.
- **From a file on the machine**, by an administrator's command there.
- **From your project over the network**, by `atomos publish` and the
  machine's receiver, as the rest of this section explains. How the command
  line is to hand a version to a machine over the network is not decided
  yet. Nothing that is not built is offered, and until it is decided the
  receiver answers on the networks the machine's file names for it.

### What atomos publish hands over

{{#diagram updates-and-boot-assessment}}

`atomos publish` sends the machine its system, its verity tree, its unified
kernel image and a manifest that lists each part with its size and
SHA-256, signed with your administrator key for this machine. It connects
to the machine's receiver over mutual TLS: both ends show a certificate,
and the connection is encrypted with a key agreement that also resists a
future quantum computer (hybrid ML-KEM). Your certificate is made for this
one connection and issued by your administrator key: valid for fifteen
minutes -- from five before your clock to ten after it -- for this
machine's name and one use -- to push a version, or to
read the machine's report. The machine admits a certificate issued by the
key of an administrator its image lists, so it needs no key of yours on it
and no account to log into.

Two parts of the machine share the work, each confined to its half. The
receiver checks your certificate before it reads a single byte from you,
reaches no disk and no network but the one connection, and only passes the
connection on. The writer has no network and writes only the free slot.
Before a byte is written, the manifest has to hold:

- It is signed by one of the project's administrators, for this project
  and this machine. The signature follows the manifest's lines, from the
  first line that begins with the word `signature` and a space, and is
  read only up to 4 KiB. The writer checks it over the bytes of the lines
  before it reads a single one of them: a manifest nobody your machine
  trusts signed is refused without being read, so a flaw in reading one
  cannot be reached by a stranger. `atomos publish`, `atomos approve` and
  `atomos brake show` read the manifests your project keeps the same way:
  each is checked against your project's owners first, by every key they
  held, a key renewed since included. One signed by an owner you removed
  since is said as an alert, and `atomos publish` signs the version anew
  rather than pushing it again.
- Its version is newer than the running one, so an attacker cannot send an
  older version with a known flaw.
- Its version, and what it declares of the administrators, the recovery
  key and the velocity brake's limits, are what the new image says of
  itself inside its signature, as [Two system slots](#two-system-slots) explains.
- It has not expired: a manifest is valid for 30 days, as The Update
  Framework recommends against a freeze attack.
- The machine runs the version it requires, if it requires one (see
  below).

The writer then streams each part into the free slot, holding it to its
SHA-256 as it goes, and adds a boot entry for the new version only when
every part is in place. A write that stops halfway leaves a slot nothing
starts. Where the line dropped while the system was handed over, the
machine keeps what came of it, synced and noted, and `atomos publish`
run again hands over the rest alone, saying how much the machine holds
(`gw holds the first ... of the ... bytes of ...`); otherwise it sends
the version whole. Today the machine then restarts into the new version at
once.

### When the machine restarts

A written version runs once the machine starts again. When that is depends
on who is in front of the machine and on the version itself.

- A desktop with a person in front of it -- logged in at its screen; a
  login over SSH is nobody there -- warns once, 15 minutes ahead, and never
  restarts sooner after the warning. An app that must not be interrupted --
  a document not saved, a disc being written -- holds the restart with a
  logind **block** inhibitor on shutdown, for as long as it holds it. A
  block inhibitor is the one way to hold an update's restart. A **delay**
  inhibitor holds nothing, and its holder is not told of the restart:
  logind sends `PrepareForShutdown` only for the shutdowns it starts
  itself, and this restart is systemd's. Such an app gets `SIGTERM` as the
  machine stops, as at any other stop. For now the warning is a line in the
  machine's journal; the desktop does not show it yet.
- A desktop nobody is in front of, and a machine without a desktop,
  restart at once -- held, too, by a block inhibitor while it is held.

Only a version marked security-critical has a deadline: two days after
its publication, signed into its manifest, at which the machine restarts
over every inhibitor -- never sooner than 15 minutes after a person was
warned. Nobody marks a version by hand: the mark is computed from what the
version fixes. That computation is not there yet, so for now every
version is published without a deadline, and no update's restart is
enforced.

The machine decides the moment itself: it reads logind's sessions and
inhibitors on the system bus and waits for logind's signals and for the
moment it decided on, never polling. Then it ends, and systemd restarts
the machine; nothing is asked of logind for it. A decision cut short -- a
crash, the program ended by a signal, logind out of reach -- restarts
nothing: systemd starts it again a minute later, and it decides anew,
warning anew where a person is in front of the machine. Stopping its unit
by hand starts nothing: the version waits for the next push, the fallback
or the next start. A push the machine refuses leaves the version written
before it and its restart alone. A version pushed over one that has not
run yet keeps the earlier version's deadline, never a later one, and the
warning already given: a stream of pushes never puts the restart off by
more than the 15 minutes of one warning past the first deadline. On a
server of a site's cluster the moment comes first, then the cluster's turn
(below): the turn is never held while the machine waits.

`atomos publish` waits an hour for each hop to run. A machine whose
restart is still held then says, in its report, the version written and
its deadline, and `atomos publish` ends there without failing: "written,
and restarted into" as its person or an inhibitor allows. Run again after
the restart, it goes on where the machine is, pushing nothing twice.

### Pushed hop by hop

{{#diagram pushed-hop-by-hop}}

Software that keeps state, such as a database, moves from one Debian release
to the next one release at a time. So a machine never skips a release: the
first version you publish of each Debian release, as its build record names
the release, is that release's **barrier**, and every version of the next
release requires it. A machine two releases behind is pushed the first
barrier, then the next, then the version you asked for.

`atomos publish` waits between the hops. After each one it asks the
machine for its report -- the version it runs, as its signed image says
it, and whether it is still on trial -- every 15 seconds, for an hour at
most, and pushes the next hop only once the machine runs the last one,
marked good. A machine that falls back to the version it
ran before is said, and nothing after it is pushed. A run you interrupt is
run again: it starts where the machine is, and pushes nothing to a machine
that already runs the version you asked for.

The machine is checked twice. `atomos publish` reads its report before it
pushes anything, and stops if the machine says it is another machine or of
another project. And the manifest names the machine, so the machine's
writer refuses a version built for another one, whatever address it came
to.

#### Another administrator's publication is never replaced unseen

Several administrators may publish to one machine. Each publication follows
the one the machine took last. `atomos publish` reads it from the machine's
report -- who published which version, and when -- before it builds
anything, and stops where the project's record of what was published to the
machine, `atomos.project.brake/<machine>.record` beside the project's file,
does not hold it: another administrator published since you read the
project. It says who published what and when. Read the project again where
its administrators share it, compare what they published with yours, then
publish. Where the record is lost, or the other administrator never shared
it, compare what the machine runs with your project, then publish with
`--following <SHA-256>`, the publication the refusal named: it says whose
publication you replace and when it was made.

The manifest it signs names the publication it follows: the one it read, or
the hop it pushed before. The machine's writer refuses a manifest that
follows another than the one it took last, before it counts or writes
anything, and says so with the journal entry `update-superseded`. So two
publications begun from one read never both win: the first one the machine
takes moves what the second follows away from under it. Where the machine's
ledger was begun anew since you read it, it holds no publication, and the
same refusal says so. Between hops, `atomos publish` stops where the machine
says it took another publication than the hop it pushed. A hop laid before a
cut and then started into records nothing again: the machine still says the
publication the hop followed, of the hop's version, and that one is taken as
the hop's.

One gap is open until roadmap M4.322 closes it: when a machine holds no
publication any more (after the keeper's 90 days, or after a ledger was put
aside), a publication from an old clone is taken without a warning.

#### A server of a cluster keeps its quorum

A server of a site's [cluster](workloads.md) starts again into a version
only once it has taken the cluster's one turn and found the other voters of
the cluster's etcd keeping the quorum without it. Two administrators who
publish to two servers at the same moment never take both turns: exactly
one takes it. The machine waits for that for one start of k3s, four
minutes, and says that it waits. Where the quorum is not kept within that
time, the machine stays on the version it runs; the new one is written and
taken at the next publication, and the publication fails with the
machine's counts -- how many of how many voters answered -- and what to
do: bring the missing servers back, then publish again, or force it with
`--risk-quorum`, which says what is lost. Once the machine runs the
version, marked good, the next hop is pushed, and the command ends so that
the next server may be published to, only once the machine says it is
back in its cluster with the quorum whole. It is asked for a quarter of an
hour at most, then said with how it stood last.

#### The versions kept

Every version you publish is kept beside the machine's keys, in
`published/<version>/`, for as long as it is its release's barrier or the
newest version. Once the last hop has settled, `atomos publish` takes away
what it no longer needs to keep. Where it cannot, it says so with the
warning `not-pruned` and tries again at the next publication; the push has
succeeded by then.

A version is kept as the finished build it is, its files named as `atomos
build` names them under the version: the UKI `<version>.efi`, the system
and its verity partition, the boot loader and the build's record. Anything
that takes a finished build takes a kept version as it is.

Beside the versions, `published/report` keeps what the machine said the
last time `atomos publish` found it settled: before anything is pushed,
and after each hop. The report is taken away just before each push, so it
is never older than the last version pushed from here. This is what the
machine runs in the field, as far as this computer knows: a version pushed
from another computer's keys, or a machine installed again by its stick,
shows here only after the next publication from here. `atomos test` of the
project says it for each machine before it builds anything:

```text
note: gw runs 20261209t0130z in the field, as a publication from here last read it: its finished build is kept whole at atomos.project.keys/gw/published/20261209t0130z/20261209t0130z.efi, held to its build's record and to the root hash 9f86... it said
```

That version is the one an update of the machine starts from. Its image
is the bytes kept, never a build made again: only the atomos that built a
version can build it again from its record, and at best it would give the
same bytes. The kept UKI is held to its record -- its SHA-256 and its
version -- and to the root hash the machine said, and the other files of
its finished build are there. A machine of a project with a plane is read
the same way while the plane's own reports are not built.

Where no version can be asked, the test says why in a note: another
command holds the store (a publication to the machine, or another test
asking it at the same moment), a push was not followed by the machine
settling, the keys named are another machine's, or the machine runs a
version this computer never pushed it or no longer keeps. A machine's
version becomes known here with the first publication from here, which
keeps every version it pushes: a machine installed by its stick and not
published to since, or one published to from another computer, has no
version here to start. For a machine nothing was published to from here
the test says nothing. Where the image kept under the version the machine
runs names another root hash than the machine's -- another image of the
same inputs' moment, never taken for the machine's version -- or the store
cannot be taken or does not hold together, the test raises the warning
`field-version-not-kept` and goes on.

`atomos test --field-version` starts a machine at that version: it tests
each machine of the configuration alone from the finished build its store
keeps, under the machine's keys, and builds nothing. Where no version of a
machine in the field is asked, it refuses, saying why:

```text
atomos test gw.atomos.yaml --field-version
```

One publication to a machine runs at a time. It holds the lock
`published/lock` from the moment it first asks the machine until the
pruning is done. Another publication to the same machine waits two minutes
for the lock, then stops and names the lock.

### The machine's identity

A client trusts a server by its key. Two ways are common: a certificate
authority vouches for the server's name, as on the web, or the client
trusts on first use: it meets the key, keeps it, and refuses a different
key later. Trust on first use fails twice for a push. The first meeting
has nothing to check against, so whoever answers first is believed. And a machine that keeps
nothing between boots makes a new key at every start, so every hop would
be a first meeting again.

atomos does not let the machine choose its key, and asks no authority to
vouch for it. The project makes it, as it makes the keys of a tunnel or a
backup:

1. The build makes a P-384 key for the machine's receiver in the project's
   vault, `receiver_<machine>`, once. Its public half is written beside the
   project's keys, `atomos.project.keys/receiver-<machine>.pem`.
2. The machine's own vault, which its image carries encrypted, holds the
   key. At every boot the keyring gives it to the receiver, so the machine
   answers with the same key whether it has a pool or not.
3. `atomos publish` holds the receiver to that public half and nothing
   else -- the key itself is pinned, as a DANE record of usage 3 pins a
   server, not a name. A machine that answers with another key is refused
   in the handshake, before it is shown what your certificate is for or
   sent a byte, and `atomos publish` says the fingerprints of both keys.

Your side says no machine name in the clear: `atomos publish` sends no
server name in its hello, as it takes the machine by its key.

The key is the vault's, readable by everyone the project's vault is open
to -- and a class of devices, which share one image and one name, gets no
receiver at all, since its devices would share the key.

The receiver answers only on the networks the machine's
`updates.reachable_from` names. It is a choice the machine's file writes,
and `atomos validate` recommends the networks the project runs that the
machine is on, but a network the internet reaches into, a network for
guests -- for now, one whose DHCP pool hands an address to any device --
and one whose clients are kept apart where the machine has no address of
its own: never a network somebody else runs, such as a provider's or a
cafe's. Written empty, it leaves the machine on no network for its
receiver: the machine runs none, takes its versions by its installation medium
alone, and the warning `updates-by-stick-alone` holds its build until it is
acknowledged with why. `atomos publish` refuses such a machine before it
asks anything.

So a reboot never changes the identity, and no key is ever trusted because
it came first. The key needs a vault that opens at boot: an installation's
by its TPM, which atomos Setup seals the vault to when it installs the
machine, and a virtual machine's by its hypervisor's credential. A machine
with no vault has nothing to give, and neither has one whose vault fails to
open. Such a machine runs no receiver, the build warns (`unbuilt-receiver`),
and `atomos publish` refuses to push to it. Its installation medium does not
update it yet: started on the installed machine, atomos Setup says what it
found -- the machine, the version installed, its pools -- offers first the
update that keeps the machine's data, says that it does not make that
update yet, and writes nothing. Installing the machine anew from the stick
is a second, separate choice that erases its disks, made only by the
machine's name typed out at its console
([how a machine is installed](how-a-machine-is-installed.md#the-installation-medium)).

## What this protects, and what it does not

- **A slow but healthy start is kept**; a start that hangs past 15 minutes is
  not. The limit is generous on purpose, and it is the limit.
- **A start that hangs before the system is up** waits for a watchdog, a
  person or a power cut: nothing of the system runs yet to count the time.
- **Good means no unit failed** today, not that the machine does its job.
  The check of what the machine serves is planned.
- **Unsaved work can be lost at the deadline.** The machine asks every
  program to save and close, and a program that does not save loses what
  was not saved.
- **A site with one router is without it while it restarts.** Only a router
  pair takes that interruption away, and a pair is not built yet.
- **An image project has no staging between its machines.** Every machine
  takes a version as it comes, so a bad version is stopped by the
  administrator, not by a canary. Nothing reads the catalogue of exploited
  vulnerabilities for such a project each day: a new listing reaches it
  through a newer signed release index or the administrator's next command.
- **Two builds of the same inputs are the same version**: a version is the
  moment of the build's locked inputs, to the minute, in UTC.
- **A version pinned at the boot loader is not updated**, and the machine
  says so at every start, so a forgotten pin is seen. atomos never lifts a
  pin: `bootctl set-default ''` does, or the `default` line taken out of
  `loader.conf`.
- **A machine held back from its updates says so, whoever held it back.**
  At every start, and at every push, the machine writes into its journal
  each thing that keeps it from its updates, with its cause and the one
  step that ends it: a pin; a version that did not start, which is never
  tried again; a line in the ESP's list of refused versions; a version
  that runs below the machine's floor; a boot entry started under a name
  other than the version that runs; an older version chosen at the boot
  menu. Each of these is a plain file or variable that someone at the
  machine at power-on, or with its disk, can make. A version that runs
  built from inputs older than thirty days is said too, as a reminder to
  lock newer inputs (`atomos lock update`); `atomos validate` and
  `atomos publish` warn `inputs-past-release-days` of it. Where your
  project names a telemetry receiver, the journal goes there by itself;
  the report `atomos publish` asks of a machine carries each state, and
  `atomos publish` warns of it; alerts by mail come with the Management
  Plane.
- **A version chosen at the boot menu is that start's alone.** If someone
  starts an older version at the menu, the newer version marked good stays
  in the other slot, and an update offered meanwhile is not written over
  it: the machine says it waits, and starts the newer version at its next
  start. A choice that is to hold is `bootctl set-default`, a pin.
- **A push's answer says a version below the floor.** `atomos publish`
  says `warning[running-below-floor]` where the machine runs a version
  older than its floor, whatever it answered.
- **A machine without a vault is not pushed to.** Nothing gives its
  receiver the key the project made, so no receiver runs.
- **The machine's clock judges the certificate.** Each certificate is valid
  from five minutes before the administrator's clock to ten minutes after
  it. A machine whose clock is more than five minutes behind, or more than
  ten minutes ahead, refuses it. With TLS 1.3 your side of the handshake
  ends first, so `atomos publish` learns of the refusal on its first read.
  It then names the most likely causes, a key the machine does not admit
  or a clock out of range, and the machine's journal says which.
- **Nothing is judged by a clock nobody set.** As each push arrives, the
  machine asks whether its clock is set from a server that proved who it
  is. If it is not, the push is refused: a version's thirty days and the
  administrator's key are judged by that clock. Just after a start, a push
  waits while the machine waits for its clock, five minutes at most.

## What is built and what is not

- **Built**: the two system slots; the hand-in by `atomos publish` to the
  machine's receiver on the networks `updates.reachable_from` names, with
  the writer's checks, the hops and the cluster's quorum; versions by the
  installation medium alone where the file names no network; the trial, the
  fallback and the try Setup gives back; the minimum version in the TPM.
  Until the atomos Management Plane is built, a managed project's machines
  take their versions in the same way. A machine restarts into a version as
  soon as the writer has written it, whatever the version fixes.
- **Not built**: the plane's answers, and a managed machine that listens
  for nothing; the fetch and the write of the free
  slot in the background as soon as a version is offered; the check once
  more and the boot entry at activation, and the switch at the next
  restart; the migrations at the first start, in their two phases; the
  waits on a metered connection and on battery, and the write before a
  restart whose deadline finds the free slot unwritten; the classes, the
  restart frame and its warning, the notices and the deadline; the notice
  of a machine held back from a security version; the working
  hours and quiet moments; the check of what a machine serves and the
  project's mark; the rehearsal in `atomos test`; the project's store and
  the version from a file on the machine. All of them are decided, and this
  page describes them as decided.

## Related

- [Update the machine](../get-started/update-the-machine.md)
- [Image projects and the atomos Management Plane](the-management-plane.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [How a machine is installed](how-a-machine-is-installed.md)
- [Router pairs](router-pairs.md)
- [Planned operations and outages](planned-operations-and-outages.md)
- [The vulnerability scan](the-vulnerability-scan.md)
- [The velocity brake](the-velocity-brake.md)
- [Trust and keys](trust-and-keys.md)
- [Troubleshoot a boot](../guides/installing/troubleshoot-a-boot.md)
