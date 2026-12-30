---
type: explanation
area: updates
---

# Updates and boot assessment

An atomos machine never changes its running system. It writes a whole new
version beside the one it runs, starts it, and keeps it only if it comes up
healthy; otherwise it starts the version it ran before, without anyone at its
console. This page explains how a machine writes an update, how it decides
that the new version works, and where that decision has its limits.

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

## Writing an update

{{#diagram updates-and-boot-assessment}}

A version reaches a machine one of two ways. With a Management Server, the
server builds it and the machine fetches it. Without one, `atomos publish`
builds it on your computer and pushes it to the machine. Either way the
same program on the machine writes it, and refuses the same things.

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
the version whole.

## When the machine restarts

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

## Pushed hop by hop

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

### A server of a cluster keeps its quorum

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

### The versions kept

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

## The machine's identity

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

This is an interim identity. The project's key model makes every machine's
identity a key its own TPM makes, certified by the project's one
certificate authority. Once that is built, the receiver asks a signer on
the machine to sign for it and holds no key itself, and `atomos publish`
checks the certificate and the machine's exact name in place of the pin.
Until then the key is the vault's, readable by everyone the project's
vault is open to -- and a class of devices, which share one image and one
name, gets no receiver at all, since its devices would share the key.

The receiver answers only on the networks the machine's
`updates.reachable_from` names. Left out, those are the networks the
project runs that the machine is on, but a network the internet reaches
into and a network for guests -- for now, one whose DHCP pool hands an
address to any device: never a network somebody else runs, such as a
provider's or a cafe's. A machine that this leaves on no network runs no
receiver, and `atomos publish` refuses it before it asks anything.

So a reboot never changes the identity, and no key is ever trusted because
it came first. The key needs a vault that opens at boot: an installation's
by its TPM, which atomos Setup seals the vault to when it installs the
machine, and a virtual machine's by its hypervisor's credential. A machine
with no vault has nothing to give, and neither has one whose vault fails to
open. Such a machine runs no receiver, the build warns (`unbuilt-receiver`),
and `atomos publish` refuses to push to it. Its installer stick does not
update it yet: started on the installed machine, atomos Setup says what it
found -- the machine, the version installed, its pools -- offers first the
update that keeps the machine's data, says that it does not make that
update yet, and writes nothing. Installing the machine anew from the stick
is a second, separate choice that erases its disks, made only by the
machine's name typed out at its console
([how a machine is installed](how-a-machine-is-installed.md#the-installer-medium)).

## Trying the new version

The boot entry's filename carries a counter of tries, as the UAPI Group's
Boot Loader Specification describes for automatic boot assessment: an entry
named `+3-0` has three tries left. On each start, systemd-boot picks the newest
entry with tries left and counts one off before it starts it.

The new version is good when it reaches `boot-complete.target` with no unit
failed. `systemd-bless-boot` then takes the counter off the entry's name, and
the version stays. A start that does not get there is retried:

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

atomos Setup, the installer every image carries, is a second entry of the
same file: systemd-boot counts a start of Setup as a try of the version, as
it counts any start of the file. Setup never reaches `boot-complete.target`,
so it would spend the version's tries without the version ever having run.
`atomos-init` therefore gives the try back as Setup starts, before anything
else runs: it renames the file to the count it had before that start. A
person who opens Setup from the boot menu while a version is on trial takes
none of its tries.

{{#diagram setup-gives-back-its-try}}

The try is worked out from the name alone, as nothing else records the
name before the start. One name is shared by two states: `+0-3` is both a
new version's last try and the previous version, out of its own single try,
started twice more. atomos reads it as the last try. The previous version
then gets one try back; no version ever gets more tries than it had, or
one.

## What this protects, and what it does not

- **A slow but healthy start is kept**; a start that hangs past 15 minutes is
  not. The limit is generous on purpose, and it is the limit.
- **A start that hangs before the system is up** waits for a watchdog, a
  person or a power cut: nothing of the system runs yet to count the time.
- **A Setup start that stops early keeps its try.** The try is given back
  once the EFI System Partition is mounted, after the system's root. A
  Setup start that fails before that stops, says why, and says that the try
  stays counted, naming the file: the version on trial then has one try
  fewer.
- **Good means no unit failed**, not that the machine does its job. A health
  check derived from the services the configuration names is planned.
- **Two builds of the same inputs are the same version**: a version is the
  moment of the build's locked inputs, to the minute, in UTC.
- **A version pinned at the boot loader is not updated**, and the claim that
  updates are not pinned fails, so a forgotten pin is seen.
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

## Related

- [Update the machine](../get-started/update-the-machine.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [How a machine is installed](how-a-machine-is-installed.md)
- [The velocity brake](the-velocity-brake.md)
- [Trust and keys](trust-and-keys.md)
- [Troubleshoot a boot](../guides/installing/troubleshoot-a-boot.md)
