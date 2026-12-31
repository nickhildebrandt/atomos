---
type: explanation
area: testing
---

# How a machine is tested

`atomos test` boots an image in a virtual machine and asks it every claim it
carries: the claims its configuration implies, which `atomos validate
--expectations` lists, and the tests the project adds of its own. Around the
image it stands up the world the image expects -- a second machine on every
one of its networks, and where the image needs them, a provider, an access
point and the provider of its domain. Once every claim held, it disturbs the
machine as the world it runs in does, and then boots it again to break each
claim, to show that each could have failed. This page explains how that
world is set up, what is asked from where and what a run proves.

Each claim is asked by the test daemon inside the image, by the prober
beside it or by the run itself, as [expectations and
claims](expectations-and-claims.md#who-asks-each-claim) explains. Each
comes out held, failed, not asked or not built, and a claim that failed
fails the command, which exits with 1.

## What you can test

`atomos test` takes an image or a configuration. It tells the two apart by
what the file is, never by its name: a configuration is text, and every
image has a zero byte among its first bytes.

An image is any file a build or the installer wrote, on this machine or
another: the unified kernel image a build wrote, or a virtual machine's raw
disk in either sector size. A VMDK descriptor holds no disk, so it is
refused, and the refusal says to give the raw file it names instead. A
disk's format is what the file holds, never what its name ends in.

Of the files a build writes, the test takes the unified kernel image,
`<machine>.efi`. The others beside it -- the system `<machine>.root.raw`,
its verity hashes, the boot loader, the build record, the bill of
materials, the archive of the container images it packed and the
settings a build derived -- are no image. Given one of
them while the `.efi` of the same build lies beside it, `atomos test`
refuses before it reads anything and names the `.efi`.

Every image is held to the build record beside it, `<image>.manifest.json`:
the one its build writes, or the one `atomos install` lays beside a disk
that is a file. The record says which libraries the test's daemon is
linked against. An image with no record beside it is refused, and so is
one whose record says the image keeps no package of one of them.

What is asked travels in the image. Its unified kernel image carries the
claims, its networks and what it expects of the world in sections of their
own, and a disk's unified kernel image is read off its EFI System
Partition. **Nothing is written to the image**: a disk is booted beneath a
snapshot that QEMU throws away, and a unified kernel image is booted from a
disk the test lays out around it.

### A configuration

A configuration is built first, as `atomos build` builds it, with its route,
its summary and its keys. The build writes into the run's own directory in
the cache rather than beside the configuration, and the test boots the first
file it wrote. Every file the build wrote is in that directory, so every
claim that the build wrote a file holds. Nothing is placed beside the
configuration: the image is removed with the run's other files when the test
passed, and kept with them when it failed.

### A project

A test of a project builds each machine once, and asks for the passphrase
of your administrator key once for all of them. Then it tests each machine
**with the other machines booted beside it**:

- On each network that another machine is on, a switch of the test's own
  joins that machine's card, the card of the machine under test and the
  prober's.
- On a network that another machine runs, the prober does not stand for
  it. That machine is the router there, and the prober one of its clients:
  it takes an address from it, or, where it hands out none, stands at a
  free address of its own beside it, never at the router's or another
  machine's. It finds the machine under test at the address its file
  writes, or by its name where the machine takes its address from the
  router too, and stands for nothing that machine provides.
- On a network that another machine reaches the internet by, the prober
  stands as the world behind it, with that machine's resolvers and clocks.
  Where that machine dials its line, the test stands a provider in front
  of it, as in front of a machine tested alone, and the prober beyond.
  A desk asks its names and its time through the router it goes out by, as
  it does in the office, and the world serves the pages the project's
  tests ask it for, as they are to be answered.

Each machine beside another is booted as its own test boots it, from the
image made for its test. Each machine's test is shown as a test of one
machine, under its own file's name. The builds are kept until the last test
is done, and a failure of one machine does not keep the others from being
tested. The cache is collected once, when the command ends, as a build of
the project collects it.

**The machines' tests run beside each other**, as many at once as your
machine carries. Each is a world of its own: the machine, the others beside
it and the prober, with their own switches, disks, firmware and keys. A test
needs the memory and the processors of every machine it boots at once,
each with what QEMU takes beside it. What your machine has is measured
once, before the first boot: the memory free (`MemAvailable`, or the room
left in the command's control group where that is less) and the processors
idle over two seconds (`/proc/stat`), of those the command may run on. A
processor another program keeps busy is no room, since two tests sharing
it would each take longer, and their claims are bounded by time. Where how
busy the processors are cannot be read, the tests run one at a time. The
longest test starts first, by the claims it asks, and each next one as one
ends. The plan is said before the first boot:

```text
note: The machines' tests run one at a time, the longest first: router, then desk -- 2 at once could need 6 processors, and 3 of the 64 are idle
```

Where all fit, it says `all at once`, and what they need of what is free
and idle. A single test says what it needs of what is free in the same way.
A test whose machines together need more memory than is free is not
started: a machine given memory your machine does not have is swapped or
killed, and its claims would fail for that. Before anything boots, the test
says what its machines need and what is free, and names `--memory`, which
gives the machine under test less; the other tests run. `--parallel <count>`
lowers the number, never raises it. Whatever
runs at once, each test asks the same claims of the same machines, the
record keeps each machine's entries together, a test that fails stops none
of the others, and the first failure in the project's order is the
command's. Ctrl-C stops every machine the command started, as it stops one.

A test of one machine of the project, by its name or by its file, tests
that machine alone, with the other machines built and booted beside it as
in the project's test: what it asks of them is there to be asked, such as a
router's time over NTS, by its name and its certificate, and the project's
own tests. Each machine built, the one tested and those beside it, is bound
by the settings file `--settings` gives for it, the one whose `hostname`
names it, or by none
([each machine its own settings](projects-machines-and-settings.md#each-machine-its-own-settings)).

A class, a machine with `instances: many`, is tested as a sample of two:
another device of the same image is booted before the one under test, so
that two devices of one class that get in each other's way, with the same
address or the same name, fail the second device's claims. This holds only
where a machine of the project runs every network the device is on;
elsewhere the test says that it boots one.

### A test's files and request bodies

Some of the project's own tests need content from the project: a request's
`body`, or the `files` a test places on the machine. The test reads each
from the build machine before anything boots, relative to the file that
names the test: the machine's file, or the project file for a test the
project file holds.

- **A request's body** must be a regular file of a mebibyte at most. It is
  refused by its size before it is read, and a link is not followed. A file
  that does not meet this fails the run before anything boots, naming the
  test and the file. The body is handed to the prober with its claims and
  is never put into the image, which carries its claims wherever it goes.
- **A test's files** are each shown as a note of the machine, with the
  mode, the owner and the source of each. They go into the test's layer
  alone, below the test daemon's directory. The daemon copies each into
  place just before it asks its test, and removes it after. The image that
  ships holds none of them.

An image made for a test with such files is the run's own. It is written
only into the run's directory, which only you can read, and never kept in
the cache, because a file a test places may be one of the project's
secrets.

An image tested on its own, without its project, has no project to read
them from. A test with a request body is then not asked, and the summary
counts it among the claims nobody asked. A test that places files is
failed by the daemon, which says why, and the run names each file it
could not hand to the test and tells you to test the project rather than
its image. `atomos build --test` reads both as `atomos test` does.

## The image made for a test

What boots is not the image that ships but **the image made from it for a
test**. Its stub, its kernel and its root file system are the image's as
they are. Its kernel command line is the image's own, every console it
names kept, and adds a serial console for the test, the journal on that
console, and every record of the kernel's audit in its log, the printk
rate limit off. A virtual machine's image already names its first serial
line its console, and the test reads it there, because Linux takes one
serial console, the first named. Any other image gets the second serial line
for the test, named before the console the machine shows, which stays
last. So what the machine shows on its screen as it ships, it shows in
the test too, and the journal is sent to the test's line by name. After the image's own archive comes an
archive of the test's parts, which `atomos-init` lays over the root: the
test daemon, the claims it reads and its unit. Among them is the list of
certificates a version is admitted by. It names the project's certificate
and the one of the run's own key, which signs the image made for a test. So
atomos Setup and the updater on the machine admit what the test made, as
they admit what the project signed. An image that ships names only the
project's key.

The image made for a test is kept in the cache, under `tests/`, named by the
SHA-256 of the image, the daemon's and the certificates it names, and made
again only when it is not there. The run's own key is new each run, so a
run makes the image once and its later boots of the image use the kept
one. It is never placed beside the image. It is kept for as long as the
image it was made from is there, and collected like anything else in the
cache once it is not: see [the build cache](the-build-cache.md).

**A disk image is started from its own disk**, the one disk the machine
has, as if installed. Beneath it lies a qcow2 overlay in the run's
directory. The overlay holds the EFI System Partition written again: every
file as it was, the image made for a test under the name the version has
there, its boot counter and the list of its pools' members that the test
uses. The partition table, both system slots and the pools' partitions are
read from the image, which QEMU opens read-only. So the firmware names the
EFI System Partition of the disk the system slot is on, as `atomos-init`
requires, and systemd-boot starts, counts and blesses the version as it
does on the machine.

**A unified kernel image is started from a disk the test writes around
it**, its system in the first slot, and a virtual machine's pools as
partitions of that disk, as the installer lays them out.

## The virtual machine

The machine under test gets the hardware its image expects:

- **A card on each socket its bindings look for**, by the hardware address
  a network is bound to or by the PCI slot, with every network the socket
  carries on it, tagged as the image expects.
- **The memory it needs to boot and run**: the minimum its build's record
  says, which the machine holds its hardware to -- three times the size of
  its unified kernel image, the rest of the machine and each part it
  carries, as [How a configuration is
  checked](how-a-configuration-is-checked.md#what-the-image-needs)
  explains. A disk, which carries no record, is given three times its
  unified kernel image and the rest of the machine, the system read from
  its slot. A machine held to a hardware floor higher than that, such as the one
  that runs the atomos Management Plane, gets that floor's memory, and a
  blank NVMe disk of the floor's size beside its own.
  `--memory` sets another amount.
- **The processor of the build machine**, with KVM.
- **The screen and the serial lines a machine of its kind has.** Every
  machine of the project gets a display adapter, whatever shows on its
  screen, as the machine it stands for has a screen. Its first serial line
  is its own: its firmware speaks there, and a passphrase the machine asks
  for is typed there, as a person at it would. A machine whose console is
  its screen gets a second serial line, which the test reads it on. The
  prober, which stands for the world, gets no screen.
- **A TPM**, from swtpm, manufactured as a PC's TPM is.
- **A disk of the test's own** for a file system the image mounts by its
  label or its UUID.

A network that a virtual machine cannot wire the way the image expects is
refused before anything starts, and the refusal names the network:

- A network bound to no socket, whose card the image would not know
- A network bound to a slot that is not on the first bus
- A network on a bond
- Two networks that both arrive untagged on one socket

A test needs QEMU with its OpenGL modules (Debian's
`qemu-system-modules-opengl`), Debian's OVMF firmware, KVM, swtpm and the
`swtpm_setup` program of swtpm-tools, and a render node of the build
machine's that the user may open for reading and writing: a graphics
card's, or that of vgem, the kernel's virtual one. Every machine's screen
draws in 3D on it, as a machine's graphics unit draws, and nothing atomos
ships draws on the processor instead. Where the build machine has no
graphics card, `modprobe vgem` loads vgem; to open either, the user has to
be in the group `render`. A test says what is missing before it builds
anything, and which render node its machines draw on as it starts.

## Under Secure Boot

Every machine a test starts -- the one under test, each machine of its
project beside it and the prober -- starts under Secure Boot, enforced. It
runs Debian's OVMF firmware built for Secure Boot, on QEMU's Q35 machine,
from firmware variables atomos writes itself, with its project's signature
database certificate as its Platform Key, its key exchange key and its
signature database. So the machine starts as on hardware that trusts its
project's key. Its kernel enforces module signatures, and loads the modules
its build signed: an image with ZFS loads its ZFS module, and what its pools
do is asked. The test says so before it boots.

- **A machine whose project holds no signature database key is refused**
  before anything is built. The refusal says that `secure-boot-db.key` and
  `secure-boot-db.crt` belong in the project's keys directory,
  `atomos.project.keys/`. An image is tested with `--keys` naming the keys
  directory of its machine, `atomos.project.keys/<machine>/`, and its
  project's certificate is read in that directory's parent; an image tested
  without `--keys`, or without the certificate there, is refused too. The
  parent is taken from the path as written: `--keys .` inside
  `atomos.project.keys/<machine>/` names `atomos.project.keys/`. The
  instance's root, `ca-root.crt`, is read in the directory `--keys` names
  itself. An image built with `--keys` outside `atomos.project.keys/` was
  still signed with the project's key, so its test needs that key's
  certificate in the parent of the directory `--keys` names.
- **The test reads the certificate alone, never the key.** It holds the boot
  loader the image starts by to that certificate before anything boots, and
  refuses one signed by another key, which the firmware would never start.
- **The image made for a test is never signed with the project's key.** It
  carries a daemon that runs what it is asked, and every
  machine that trusts the project's key would start it. It is signed with a
  key of the run's own, made in memory and gone with the run, which the
  firmware's signature database holds beside the project's certificate and
  which nothing else trusts.
- **The prober has keys of its own**, never the project's: its firmware
  enrols its own certificate, which signed its systemd-boot, and a run key
  of its own signs the image made for its test.

An image that was made for a test already is started as it is, and boots
only where its build signed it.

## The prober

The prober stands at the other end of every wire, for whatever the image
expects there: the DHCP server where the image takes an address, a client
where it hands addresses out, the world's resolvers on its public network.
A wire is a Unix socket in a directory that only the user who runs the
command can open.

The prober is a machine atomos builds too. Its configuration is compiled
into `atomos`, and the first test builds it into `prober/` under the cache,
on a route of its own before the test's. It has a cache of its own there,
`prober/cache`, which shares its downloads with the main cache. Its steps
are never a machine's, so a machine built from nothing still finds the
prober built, and several caches can share one `prober/`. A second test that
needs the prober while the first is building it waits, and says so.

**The prober is built from a lock list of its own**,
`prober/prober.atomos.lock`, which its first build writes and every later
build takes, as a project's lock list is taken: the archive's state and
every package it installs, resolved once. A new publication of Debian's
archive therefore leaves its steps in the cache and the test's inputs as
they were. The lock list is kept under what the prober is built from,
`prober/prober.inputs`: a digest of its configuration and of what the
modules of the atomos that builds it ask of the archive -- the release
files, the indexes that count and the keys -- which is all a lock list's
state is held to. A new version of atomos that brings another prober, or
modules that ask another archive, removes the lock list with the
configuration and the digest it writes anew, and the prober's next build
resolves it against the archive as it is then. Removing the file does the
same.

The prober is started as the image is: from the image made from it for a
test, with the daemon that asks laid over it.

### What the keys directory hands the prober

The prober asks some claims as one of the image's own clients would. It
takes what it needs from the machine's keys directory:

- `ca-root.crt`, the root of the project's internal certificate authority,
  by which the prober asks every server of that authority, as a device given
  the root does.
- The files the build wrote there for the machine's WireGuard devices,
  `wireguard/<peer>/<network>.conf`, as which the prober joins.
- The SSH keys the build made for the machine's accounts, `ssh-<account>`,
  with which the prober logs in.

Without them those claims are not asked, and the summary says why.

`--peer` gives the prober a device's own WireGuard file to stand on that
network as, instead of the test's own device there. Its key has to be the
one the image lets in for that device, at the address it lets it in at, or
the test is refused before anything boots. The keys directory then need not
hold anything for that network.

`--network-manager-preview` builds a configuration's image with the atomos
Network Manager owning its links, addresses and routes from the network
plan, in place of NetworkManager -- never both (decision 0338). It is a
preview only a test asks for, until the switch (roadmap M21.27), and an
image built already is refused it: the preview is how a test builds an
image, not how it boots one.

## The world the test stands up

Beyond the prober, the test stands in for each part of the world the image
depends on. Each reads what it needs from the configuration the image
carries.

### A vault opened at boot

An image whose vault opens at boot, by its hypervisor, its TPM or a
person at its console, is tested with a copy of its vault. The test opens
the vault the image was built with. For a configuration, that is the
machine's own vault its build made from the project's vault, and
`--vault` is refused. For an image, `--vault` names it:

- **The project's vault**, `atomos.project.vault`. A build keeps each
  machine's own vault and its passphrase in the project's vault, under
  `machines/<machine>/vault` and `machines/<machine>/passphrase`, and
  nobody is told that passphrase. The test opens both with your
  administrator key, as the build does, and asks only for your key's
  passphrase. Before it asks, it says which secret your key opens, by
  the name the project's vault keeps it under:
  `machines/laptop/passphrase` for the machine `laptop`. The machine is
  the one whose keys directory `--keys` names, so a test of `laptop.efi`
  reads
  `atomos test laptop.efi --keys atomos.project.keys/laptop --vault
  atomos.project.vault`. The image says which machine it is, in its own
  signed `os-release`; where `--keys` names another machine's keys
  directory, the test refuses before it asks anything, and names both
  machines. Where no build of the machine kept its vault there, the test
  says so and names the way that works without one: `atomos test` of the
  machine's configuration. `atomos test --field-version` opens a
  machine's vault from the project's vault the same way.
- **A machine's vault in a file of its own**, as `atomos vault show
  <project> machines/<machine>/vault --reveal` prints it. The test asks
  for the passphrase of that file.

Each passphrase the test asks is typed, or read from the file its flag
names: `--passphrase-file` for your key's, `--vault-passphrase-file` for a
vault file's, `-` naming standard input. Under `--yes` only a named file
counts. The test seals the copy again under a passphrase of the run's own.
The master key stays the same, so the copy holds the same entries and the
same key the device vault is wrapped with, under another wrapping.

The copy is laid over the vault the image carries, in the test's archive.
The machine is handed the run's passphrase as its hypervisor would hand it
the operator's: as the credential `atomos.vault`, from a file only you can
read and never on QEMU's command line, which every user of the build machine
can read. Or the passphrase is typed at its console each time the machine
asks. Which of the two the image expects, it carries in what it expects of
the world.

Your vault is neither changed nor handed to anything, and its passphrase
goes nowhere. An image made with a copy of the vault is the run's own, and
is not kept in the cache.

### A provider

A network the image dials by PPPoE is tested with a provider in front of it,
which the test stands on that network's wire. The provider lets in the
account the image's configuration names, with the password the vault holds
for it, and nothing else. It reads the password from the test's copy of the
vault, so it needs the vault as [a vault opened at
boot](#a-vault-opened-at-boot) does. It carries what the session carries to
the prober, which stands beyond it as the world and its name server.

The provider first offers EAP-MD5, which every image must decline, as an
atomos machine always refuses EAP and MS-CHAPv1. An image that agrees never gets its
session, and the provider says so. Then the provider asks for the password
by PAP where the image asks for that, and by CHAP otherwise, as a provider's
access concentrator takes either.

What the provider saw is kept beside what both machines said when a claim
does not hold. A network that dials on a wire it shares with another network
is refused: the provider stands on a wire of its own.

### A WLAN

A network the image joins over the air is tested through an access point
that the test runs inside the machine, as an access point is on a network:
a bridge from the air to a wire of its own, on whose other end the prober
stands as on any wire. The air is the kernel's `mac80211_hwsim`:

- The machine's radio is a simulated one, bound to the network as the image
  ships, with the hardware address the network names.
- The access point's radio is the next simulated radio. It is moved, with
  the card of the access point's wire, into a network namespace of its own,
  so that the machine reaches the world through the air alone.

The access point broadcasts the name the image's configuration gives the
network, and lets in with the passphrase the vault holds for it. It reads
the passphrase from the test's copy of the vault, so it needs the vault as
[a vault opened at boot](#a-vault-opened-at-boot) does, and the test hands
it to the machine's daemon in a file only root can read.

A WLAN bound by its radio's slot, or bound to nothing, is refused, as a wire
is: a simulated radio sits in no slot. Bind the network by its hardware
address to test it.

### The domain's provider

An image that keeps its domain up to date with a dynamic DNS provider
(`dyndns`) is tested with the prober as that provider, on the side of the
public network, where it is asked as the image's configuration names it:

- The dyndns2 update and `address_from` over HTTPS, under a certificate of
  the test world's own authority, which only the image made for a test is
  told to trust
- The zone's primary server, for an RFC 2136 update

The provider takes an update made with the password or the key the vault
holds for the image, read from the test's copy of the vault as [a
provider's](#a-provider) password is, and nothing else. The claim
`dyndns:kept` asks it for the domain, and expects the image's address as
the world sees it, and nothing else.

An image whose vault the test does not open, because it was made for a test
already, is refused: the provider would stand for nobody. An image whose
vault a TPM opens is opened by the test's stand-in for atomos Setup.

## The project's own tests

The tests a project writes of its own are asked as the claims atomos
derives are, with one difference: **each is asked once**. A test asked from
inside, such as one that reads a unit's journal, is answered by the test
daemon. The tests the daemon leaves to the prober -- a port, a route, an
echo, a name, a page, a certificate, the time, an address -- are asked in a
step of their own, once both machines have answered: that is when the
machine has come up. A page is asked with its method and its body, or held
to a node of its JSON answer, and a certificate is held to its horizon too.

### A test's steps

Where a test of the project's is a sequence of steps, the run takes each
such test in a world of its own once the image's first boot has answered:
the image and the prober booted again from their disks, in `steps/<name>`
of the run's directory. The first boot -- the main world -- keeps its own
record: each machine it started, by the SHA-256 of the image it started
from (its UKI, which names its system by its root hash), and what both
machines said there. A world whose machines all started from those images
-- the image, the prober and each machine of the project beside them --
asks no claim again: its machines are waited for until they are ready, the
image's daemon on its line and the prober standing on its wires, each
saying it asked nothing, and the world is held to what held in the main
world, read from that record. A world of any other machine -- an image of
another digest, or a machine the main world did not run -- is waited for
until both have answered every claim, as the main world was, and held to
what held then. Then it takes the steps, one after the other, as a step of
its own on the route, `Take tests:<name> in a world of its own`:

- A check is asked by its id once, of the machine's daemon -- and of the
  prober where the machine says it is asked from a network -- and never
  again. In a world held to the main world's record, one before any act is
  asked of the machine as soon as it is ready, before anything settled it,
  so a test whose first step needs what the machine does a while after its
  start begins with a command that waits for it, under a `timeout` of its
  own.
- Before each act, and each command, the machine's daemon marks where its
  journal ends, so that a `journal` step after it reads what was logged
  since alone.
- An act is done -- `restart` by the machine's daemon, a disturbance as
  `--leave-out`'s disturbance of that word is done, once -- and the
  machine settled after it: every claim derived from its configuration
  that held -- in the main world, or in the world's own first round where
  it asked one -- is asked again, both machines' rounds, until each holds
  again, five minutes at most, and each round is waited for five minutes.
  The first round of a boot is waited for as a boot's: a first round's
  fifteen minutes, as the main world's is, and the five minutes begin
  where it ends. That is the first round a world held to the main world's
  record asks, its machines' first of the boot -- a disturbance's own
  round where the world's first act is one, else the settling's after its
  first act -- and the first round after an act that starts the machine
  again -- `reboot`, `reset`, `alone` -- whose start asks none in such a
  world either; in a world that asked its own round, the act waits for the
  new boot's itself, as long. What a machine does a while after its start,
  it does in that round: a unit started once the machine stops waiting for
  its clock to be set, which in a world with no time server it gives up on
  three minutes after its start. The run notes how each settling's first
  round was waited for. What an act disturbs, nobody knows beforehand, so
  each such round asks every one of them. A machine that does not settle,
  or does not answer a round in its time, fails the act, naming each claim
  that did not hold again or the round it did not end. A disturbance with
  nothing to do on the machine -- `dhcp` on a network another machine of
  the project runs, `time` on the real clock -- fails the step, saying so,
  and nothing after it is asked; one the configuration alone has nothing
  for is refused when it is read.
- A command, and a request of a method that changes what it reaches, is
  asked once and must hold, and the machine is settled after it as after
  an act.

The first step that does not hold ends the test: its outcome is the
test's, and each step after it is not asked. Each step is told and counted
as it is answered, a claim of its own, `tests:<name>/<number>`, and in the
record a result of its own, its evidence the consoles of the test's world.
A breaking run breaks a test of steps in its world, once every step held:
its last check broken by the machine, asked -- it must fail -- mended, and
asked again; where the check's kind cannot be broken, the run says so. A
test of steps sees no other's world, so no order of them changes what any
of them answers, and the worlds boot beside each other: as many at once as
the host has room for, each next one as soon as one ends. The room is
measured once, before the first world starts. Its processors are those
`atomos` may run on that no other program kept busy while the main world
ran -- idle, or spent by the run itself -- by the processors' time the
kernel counts: on processors other programs keep busy, a world boots too
slowly to come up before the prober stops waiting for it. Its memory is
what the host has available, where nothing else admits the run's
machines; where a CI's broker of the host's memory does, each world's
boot reserves its machines' memory there and waits until it fits -- for
the other worlds of its test to end, too, which end without it -- and the
processors alone size the worlds. A world needs each machine it boots --
the image, the prober and the project's machines beside them -- with what
QEMU holds beside each, and their processors; as many worlds at once as
the room holds, one at the least, never a number fixed beforehand. What
the worlds share is read and never written: the main world's record, and
the images made for the test, the same bytes in every world. The run says
how many it took at once and by what, what came of each in the order of
the tests, and each world's own time -- when it began after the first,
and how long it took -- so that a world its neighbours slowed is seen.

## What a run says

The run first says how many claims the machines answer, which it knows
before anything boots, because the claims are derived when the image is
built. Then each answer is a line of its own as it arrives, under the step
that waits for it:

- `✓` for a claim that holds
- `✗` and why, for one that does not
- `-` and why, for one about what is not built yet

Each line names the declaration the claim came from, and how many of how
many it is. On a terminal a long line wraps where the terminal ends, its
later lines under its first, and nothing of it is cut.

Every answer is read from the daemon's transcript: a port of its own that
the daemon alone writes, each line numbered and of a stated length, never
from the machine's console, where the kernel prints in the middle of a
line. A transcript a line is lost from, or cut where its machine ended,
fails the run and says where.

A summary ends the test. It names the image, says from where it was asked --
from inside, by its daemon, and from each of its networks -- and counts the
claims, those that held, failed, were not asked and are about what is not
built. It lists again every claim that did not hold, with what was found and
the declaration it came from: the field and the line of the
configuration. The command then exits with 1, and says where what both machines
printed on their serial consoles is kept: under `test/` in the cache. When
nothing fails, that is removed.

A claim the machine could not judge -- an attack not made, because the one
before it left units that outlived their stop -- adds a **Not judged** row,
and the summary lists each with why. It is never a pass: the test fails
with it as with a claim that failed.

After the prober's round, each claim that asks more of both machines is a
step of its own, last on the route: the connection table counted around
each flood the SYN proxy answers, and, where a network names its leases
under the instance's domain, each name the prober's client keeps asked of
the machine again once it reloaded its resolver. A claim that fails there
is told under that step as it fails, though the prober's round told it
held, and counted once.

With `--report`, the whole of the run is written for a continuous
integration service or an agent to read, whether the test passed or not:
see [the test record and its reports](the-test-record.md). With
`--coverage`, the run is [a coverage run](#a-coverage-run): the code of the
machine's own services is measured as its tests ask them.

## Disturbing the machine

Once every claim held, the machine is disturbed, as the world it runs in
disturbs it. Each disturbance is done only where the machine depends on
what it disturbs:

| Disturbance | What is done | To which machine |
| --- | --- | --- |
| `time` | The long run: the machine lives the hours `ATOMOS_TEST_LONG_RUN` says beside its neighbours, a short set of its claims asked after each hour, its resources judged by their slope; then every claim is asked again (see [the long run](#the-virtual-clock-and-the-long-run)) | A run that asks for the long run |
| `delay` | Every frame on every wired segment it is on is held 75 ms and up to 50 ms more while every claim is asked; then the links are cleared and every claim is asked again (see [a degraded link](#a-degraded-link)) | A machine on a wire; its WLANs are not degraded |
| `loss` | Every frame on every wired segment it is on is lost with a chance of one in a hundred while every claim is asked; then the links are cleared and every claim is asked again | A machine on a wire; its WLANs are not degraded |
| `cables` | Every cable is pulled out, and plugged back after ten seconds | Every machine |
| `provider` | Every provider it dials hangs up, and its line stays dead for 45 seconds, longer than the machine's keepalive takes to notice, before it is back | A machine that dials PPPoE |
| `air` | The access point of every WLAN it joins is off the air for a minute, nothing broadcast and nothing joined, and then on the air again | A machine that joins a WLAN |
| `uplink` | The cable of its first uplink is pulled out (see [losing an uplink](#losing-an-uplink)) | A machine with several uplinks, each on a socket of its own, that forwards to the world's resolvers |
| `dhcp` | The DHCP server of every network it joins by DHCP is gone for a minute and a half, longer than the prober's one-minute lease, and comes back with the leases it kept | A machine that joins a network by DHCP |
| `routes` | The DHCP server of every network it joins by DHCP answers three leases in turn, each with routes aimed at what the machine's tunnels carry -- the halves of each prefix, a host route into it, and the two halves of the whole address space, all through the prober: first by option 121 alone, then by option 249 alone, then by option 33 beside the router of option 3. The machine renews each lease, and every claim is asked under it. Under each, the lease's routes have to be on the machine, aimed into what its links carry; and each link's route is asked once more with the link's own table taken away and its prefixes put in the main table, as releases before this one wrote them: it has to fail under options 121 and 249 -- the routes then win -- and hold under option 33, whose routes reach no further than the link's own prefix. Then, by option 121 again, each tunnel is taken down -- its connection, as `nmcli connection down` takes it -- and what it carries has to be refused on every other uplink while it is, before it is brought up; each link's other end is let in from a network the link does not carry, and the link has to carry what it does and route nothing of that network into the tunnel; and every claim is asked again. Then the server answers as it did before, each link's route holds with its own table taken away, and every claim is asked again -- the attack known as TunnelVision, CVE-2024-3661. On a network it joins by DHCP that is no uplink, the server answers as a hostile one there would from the start: beside the two halves of the site behind it, routes through itself to `172.0.0.0/8`, `10.0.0.0/7`, the first half of the machine's uplink's own network, the two halves of the whole address space and the whole of it, for a lease of twenty seconds; it answers that set by options 121, 249 and 33 in turn with the others, every claim asked under each. Then the server answers with the site's routes alone, and each such network's claim has to hold with the network's own table and rules taken away and nothing added, as releases before this one wrote it -- no uplink is made. Under option 121 again, a packet forwarded into the machine from a host of the network is looked up; and each network's rule that asks the main table first is taken away, and then the rule of its written range, the claim asked at once and, for the range's, once its lease has outlived its renewal; each mended by bringing the profile up again, after which the claim has to hold | A machine that joins a network by DHCP and carries a tunnel, or joins one that is no uplink |
| `dns` | The world's resolvers, and the one each such network names, are gone for half a minute, and come back | A machine that joins a network by DHCP or PPPoE |
| `disk` | Each place it writes to is filled until a write is refused, held full for five seconds and emptied (see [a full disk](#a-full-disk)) | Every machine |
| `member` | Another member of its cluster booted beside it is stopped where it is for a minute while every claim is asked -- two voters of three keep the quorum -- and goes on; the machine's daemon then has to say the quorum is whole again before anything else is done | A member of a cluster, another booted beside it |
| `alone` | It starts again with every other member of its cluster booted beside it stopped where it is: its start has to reach its targets, `multi-user.target` and `boot-complete.target`, and lay k3s's authorities down, while k3s waits for a quorum, neither failed nor given up. Then one member goes on, and the start's round has to hold every claim that held before but its cluster's, which its daemon leaves and says so; k3s has to have started by the round's end or within the 262 seconds after it that a claim that takes the voter waits for the quorum. Then every member goes on, the quorum whole again, and every claim is asked again. The summary says how many of its cluster's claims were left, and at most how long after the member was back k3s had started | A member of a cluster with every other member booted beside it, none the hub that pulls it |
| `reset` | Its reset button is pressed: it starts again at once and nothing shuts down, as a machine that lost its power for a moment | Every machine |
| `reboot` | A clean reboot, as an operator restarts it | Every machine |

After each disturbance both machines answer every claim again: the image's
daemon in a round of its own, or in the first round of the boot after a
reset, a reboot or a start alone; the prober in its round; and the
project's own tests once more. **Every claim that held before has to hold
again, within five minutes** -- within fifteen where the round is the
first of a boot. The disturbances have a route of their own, a step each,
and a summary of their own.

A claim that does not hold again fails the command, named with the line it
came from and what was done before it. A machine whose claims did not all
hold the first time is not disturbed: it fails as it is. Every disturbance
runs unless you leave it out: see [leaving out what is
asked](#leaving-out-what-is-asked).

A machine that dials its provider dials again after a reset or a reboot,
and a provider hands a session dialed again the next address, as providers
do. The test reads where the session now is from the provider it stands up,
and tells the prober, so that the world asks the machine there, holds the
record the machine keeps with its domain's provider to the new address, and
each device that joins from the internet sends to it, as a device that
reaches the machine by its name looks the name up again.

### Losing an uplink

With the cable of its first uplink pulled out, the machine is asked once a
second which uplink reaches the world's resolver, by a TCP handshake with
the resolver in which nothing is said, until it is the next uplink. That
has to happen within 30 seconds. Where the machine is an end of a link
between sites, the link's echo is then asked until it holds over the next
uplink, within a minute. With the cable plugged back, the machine is asked
until the first uplink reaches the resolver again, within a minute. How long
each took is shown beside the summary's row.

### A full disk

The `disk` disturbance fills the root's writable layer first, and then
every pool: through the first dataset the configuration declares in it, or
where it declares none, through a dataset of the daemon's own made for it
and destroyed after. Each place is filled as root, with data that does not
compress, until a write is refused; held full for five seconds; and emptied.
These are the places the machine writes to; the EFI System Partition and
the datasets atomos reserves for itself are never filled.

A pool's room watch is started while the pool is full, before it is held,
and has to fail with its warning; once the pool is emptied and has settled
-- its transaction groups written, what it frees freed -- the watch is
started again, and has to pass.

A place that cannot be filled, or is not full within five minutes, fails the
disturbance, and so does a pool the configuration declares that the daemon
said nothing of, and a pool that does not settle. Of each pool whose room was
claimed, a watch that passes on the full pool, fails without its warning, or
fails again on the emptied one fails it too, and so does a watch not run
both times. The summary names each place filled and each pool watched.

### A degraded link

Every wire the machine is on runs through a switch of the test's own: a
segment of it where other machines of the project share the network, one
of two ports where only the prober is beside the machine, and a port
patched into the provider's end where a provider stands on the network.
`delay` and `loss` degrade the links of all of them at once, inside that
switch, with no `tc netem` and no other program of the build machine's.

Every claim of both machines, the project's own tests among them, is asked
**while** the links are degraded, as after any other disturbance. Then the
links are cleared, and every claim is asked again. A claim that held before
has to hold meanwhile, and again. Both machines are asked side by side, as
in the first round: the image's daemon answers what it reads of the machine
while the prober asks across its wires, so a round lasts as long as the
longer of the two, the prober's.

A WLAN the machine joins is not degraded: its air runs through no switch of
the test's, so what the machine says of its WLANs is asked over a clear
link.

Each profile is a published one, at the bound a conforming network may
reach: degraded, and still usable.

| Disturbance | Profile | Source |
| --- | --- | --- |
| `delay` | Each frame held 75 ms and up to 50 ms more: a mean of 100 ms and a variation of 50 ms at the most, for each segment and direction | ITU-T Y.1541 (12/2011), table 1, class 0, for real-time, jitter-sensitive, highly interactive traffic: a mean transfer delay of 100 ms at the most, and a delay variation of 50 ms |
| `loss` | Each frame lost with a chance of one in a hundred, independently of the others | 3GPP TS 23.203, table 6.1.7, QCI 1, for conversational voice, the standardised class that tolerates the most loss: a packet error loss rate of one in a hundred |

Y.1541's own loss ratio, one in a thousand in every bounded class, would
lose only a few frames in a round of claims and test little, so the loss is
the 3GPP class's.

**The delay follows a course in time**, as a real link's queue makes it,
rather than a draw for each frame. A delay between 75 and 125 ms is drawn
afresh every 50 ms, and followed in a straight line from one draw to the
next. So the delay never falls faster than time passes, and a port's frames
leave in the order they came. Real links rarely reorder frames, and TCP
takes a reordering for a loss. A separate draw for each frame cannot do
both: kept in order, a frame waits behind the longest draw of the frames
just before it, and a stream of frames is held longer than the profile
allows.

**Each loss is drawn for its frame alone.** The draws are SplitMix64's,
each port's sequence seeded from the system's randomness, so that no
machine under test can know which of its frames are lost.

The profiles are each segment's. A test asked across two segments the
machine is on -- through a router, from one of its networks to another --
crosses two delayed links, up to 250 ms one way, beyond class 0's figures
for a whole path.

The summary says what the links did -- how many frames they were handed,
and how long they held them or how many they lost -- beside what held.

### Tests that cannot hold on a degraded link

A test of the project's own that by its nature cannot hold on such a link
is not failed. It is listed under **Not to hold on a degraded link**, with
why. This applies only to the project's own tests, because each is asked
once and never again, while the prober asks atomos's own claims until they
hold.

Each pairing of a kind and a profile is derived from the kind's bound and
the profile's, where a frame may cross one segment in 125 ms and the
switch's own 5 ms at the most:

| Kind | `delay` | `loss` |
| --- | --- | --- |
| `latency` | Listed, not failed, where `within` is below 260 ms: the SYN and its answer each cross the machine's segment once | Held to it: the test takes the median of five connections, and a lost SYN costs one of them a second |
| `http` | Listed, not failed, where its `timeout` is no longer than its round trips there and back -- the connection's, TLS's for an `https` address and the request's: 520 or 780 ms. So never, as a page is given a second at the least | Listed, not failed, where its `timeout` is a second, as TCP sends a lost frame again only after a second (RFC 6298) |
| `ntp` | Held to it | Listed, not failed: the time request is one datagram, never sent again, so one lost frame of the two fails it |
| Every other kind, and atomos's own claims | Held to it: none of their bounds is below a few seconds | Held to it: each of their probes sends again what is lost, or runs over TCP, and atomos's own claims are asked until they hold |

In the record, a degraded link's phase, `after:delay` or `after:loss`,
holds both its rounds, as [the test record and its
reports](the-test-record.md) explains.

### The virtual clock and the long run

`ATOMOS_TEST_CLOCK=virtual` runs the machine on QEMU's virtual clock instead
of the real one. The virtual clock leaps to the machine's next timer
whenever the machine is idle, and the processor is emulated, so every wait
of the test's is twenty times as long. `ATOMOS_TEST_CLOCK=real` is the same
as leaving the variable out, and any other value is refused.

Each machine on the virtual clock keeps a clock of its own, so the virtual
clock is for a machine with no neighbour. Where its test boots another
machine beside it, the run is refused before any machine starts: machines
that talk to each other share one time, and a neighbour whose time raced
ahead finds what the machine issued for an hour long expired. Test such a
project on the real clock, which every machine of a test shares.

The prober keeps the real clock whatever is chosen. On the virtual clock no
clock outside the machine keeps its time, which leaps while it idles, so the
world keeps the machine's time: the test reads from the machine's QEMU how
far the machine is behind the build machine, and gives the prober that
time, which its time servers serve and by which a DHCP flood's budget is
counted.

`ATOMOS_TEST_LONG_RUN=<hours>`, 3 to 24, asks for the long run, the `time`
disturbance, which runs only where it is asked for. Fewer hours would leave
its resources too few samples to be judged by their slope, so they are
refused. A run that long outlasts many a job's time limit: start it where
nothing ends it sooner, such as a systemd unit of its own. The machine lives
that many hours of the clock under test beside its neighbours, with the
periods of the certificates it renews shortened, so that its keyring renews
its intermediate certificate about every hour. After each hour a short set
of its claims is asked: its leases' names, its own name service, trusted
time, its room, its journal's size and its memory. What of them did not hold
is said with its hour, and the run goes on to its end. Meanwhile its
resources are sampled, and each is judged by its slope: one that would run
out within thirty days fails the run. Then every claim is asked again. Any
other value of the variable is refused before any machine starts.

## What crossed the wires

Every frame of the image's cards is kept while it is tested, from its first
boot to its last round, the disturbances included and the breaking run not.
QEMU writes the first 128 bytes of each frame: its headers and the first
bytes of what it carries. Once every round is over, the test looks through
what the machine said for plaintext, and answers the claim every image with
a network makes, `traffic:encrypted`:

- **What it answers on its own ports** is in the protocol that the opening
  of each port declares -- SSH, TLS, where a refusal is a TLS record too,
  or WireGuard. The resolver, DHCP and the time server are exempt by protocol,
  and a service of the operator's speaks its own protocol. A port that no
  opening names answers nothing.
- **What it opens itself** is encrypted -- TLS, SSH, WireGuard or NTP with
  NTS -- or is DHCP, or is a name asked in the clear of the resolver a
  network it joins names to it, where it runs no resolver of its own. That
  is a debt with an end date, listed in
  [the protection matrix](../reference/protection-matrix.md). Its project's
  router it asks over TLS alone, on port 853. A name asked in the clear of
  any other resolver, a declared upstream or the project's router among
  them, is a finding.
- **The link's discovery that a reflector passes on** has no encrypted form:
  multicast DNS from port 5353, SSDP from port 1900 and a search from the
  reflector's search port, each a port the configuration declares the
  reflector's. It may go only to the protocol's group, or to a peer on a
  network the machine provides, by the address and prefix the configuration
  gives it there; a tunnel has none. The same ports toward anywhere else --
  a peer beyond the machine's links, or on a network it is only a client
  of -- are judged as any datagram is, and a machine that declares no
  reflector sends none of it. Multicast DNS to its own group and port is
  the link's on any machine, as RFC 6762 has it: a query from any port
  (section 5.1), and a response from port 5353 alone (section 6).
- **What it only passes on** is not its own. A conversation is the
  machine's where one end is an address it says it has, to ARP or in a
  PPPoE session; what it masquerades for a client, from the client's port,
  is the client's.
- **Its frames** are those it sends from its card on a wire, and from its
  radio on a WLAN. The access point the test stands up bridges the radio's
  frames onto a card of its own, whose frames are the test's, except for
  the layer 2 update it sends in the machine's name as it lets it in, which
  is the link's own. A card on whose capture the machine said nothing is a
  finding: every wire carries a network the machine joins, so the address
  judged there was somebody else's.

A finding names the port, the other end and the first line of what was
said in the clear. The captures are `card<N>.pcap` in the run's directory,
which a failed run keeps. Any tool that reads pcap files reads them.

## A coverage run

`--coverage` measures the code of the machine's own services as its tests
ask them. It is done on request, and before a publication, in a run of its
own beside the run that asks every claim in full -- never the one in place
of the other. It changes no verdict: how much ran is reported, and holds
nothing back. It measures only a machine the test builds from its
configuration, whose services and files it knows; an image named with it
is refused before anything starts:

```text
--coverage measures a machine the test builds from its configuration: gw.efi is an image, whose services and project files the run does not know
```

The image it boots is made for measuring, and never kept for another run:
a drop-in of the test's tells each service where its runtime writes what
of its code ran. Once every claim was asked, the machine's daemon stops
each service -- the runtimes write as their process exits -- and what the
runtime wrote of the scripts at the places the machine's `files:` entries
fill is converted in the machine, where its sources are, and read on the
build machine by atomos's own LCOV reader. atomos runs no coverage tool on
the build machine.

Of what a service ran, the **project's own files** count. Each path on the
machine is mapped to the project's by the machine's `files:` entries -- a
file's own entry, or the deepest tree that holds it -- and its `from`,
relative to the project's directory. A file that no entry copies from the
project, a package's or the runtime's own, is none of them. Each service is
said in a summary of the machine's, here of the QEMU test's machine
`measured`, in a run that disturbs it:

```text
┌─ The code of measured's services ───────────────────────────────────────────┐
│ greeter   19 of 25 lines and 3 of 4 functions of the project's files ran    │
│ stubborn  no coverage recorded: the service does not exit on SIGTERM        │
│ answers   no coverage recorded: it runs /usr/bin/socat1, which is not       │
│           measured: only Node.js is, and compiled software atomos does not  │
│           build carries no counters                                         │
│ left out  reset, reboot: each starts the machine again, which ends its      │
│           services without the exit their runtimes write at and takes what  │
│           they wrote with its memory -- a run without --coverage asks the   │
│           claims after them                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

A service of which nothing was recorded says why, never 0 %. A machine that
runs no service of its own has no such summary: a note says that a coverage
run measures nothing of it. With `--report coverage=<file>`, each service's
shares, or why it has none, are in the coverage record beside the ports the
run saw, which `atomos coverage show --record` shows beside the surface.
`--report lcov=<file>` and `--report cobertura=<file>` write the code that
ran, by the project's paths, every service and machine joined: a line ran
where it ran in any. Either is refused without `--coverage`, and by `atomos
build --test`, whose test measures nothing. [The test record and its
reports](the-test-record.md#the-reports) explains them.

What is measured, and what is not:

| Software | Measured |
| --- | --- |
| A Node.js service, its scripts copied from the project | Yes, by the coverage of V8, Node.js's engine, which `NODE_V8_COVERAGE` asks for. Where the service exits on `SIGTERM` -- a handler of its own that ends the process -- as a service's graceful stop should, since Node.js writes its coverage only as its process exits, and no script of atomos's is handed to it to add one |
| A Python service | Not yet: by coverage.py's own runner, which waits for the owner's decision |
| A Java or Kotlin service | Not yet: by JaCoCo, whose command line is no tool of the test yet |
| Compiled software atomos does not build -- a Debian or a vendor's package | **Not feasible**: it carries no counters, and cannot be instrumented |
| A binary without its source, a foreign image | **Not feasible**: what it ran is addresses, never lines |
| A browser's code -- what a service serves to a page | **Not feasible** without an instrumented bundle: it runs in the browser, not in the service |
| A workload in k3s | **A gap**: the drop-in does not reach a pod; it is designed with the workload core |

A service that was stopped is not started again: the run asks each last,
once every claim was asked, and the breaking run that follows boots the
image again and measures nothing. A coverage run leaves out the
disturbances that start the machine again, `alone`, `reset` and `reboot`, and its
summary names them: each ends the services without the exit their runtimes
write their coverage at, and takes what was written with the memory it lies
in -- a measure of a part, said as the whole, is none. Their claims are
asked by a run without `--coverage`. A machine that stops answering is not
asked for its other services: each is said with the first line of what
went wrong, and the console's last lines are left in the run's directory.

## Breaking what it claims

Once every claim held, the image is booted a second time to show that each
could have failed, as [expectations and
claims](expectations-and-claims.md#showing-that-a-claim-can-fail) explains.
This breaking run runs by default.

The image made for this boot carries `atomos.break` on its kernel command
line. Its daemon answers every claim as before, and then, for each claim
that held, it breaks it with its breaker -- as its kind is broken, or by
the commands its module wrote beside it -- asks it again, which must fail,
mends it, and asks it a third time, which must hold.

The prober stands on every wire, but asks no round of its own: what it
answered as holding at the first boot is what is broken, and its round
there is the one this boot would only ask again. Each such claim is broken
one at a time: the image breaks it, the prober asks it, the image mends it,
and the prober asks it again, the two taking turns on a line each machine
has to its daemon. Only then are the claims asked from inside broken,
because those dial a session again, whose new address the prober does not
know.

How many claims are broken is said once both machines have answered: every
claim that held, from the networks and from inside. Each is then a line as
it comes:

- `✓` for a claim that failed while broken as the fault its breaker
  planted makes it fail -- another answer, a refusal, no answer or a
  stopped unit, which the image says as it breaks it -- and held again once
  mended, as it should, with why it failed while broken: what was asked
  found instead
- `✗` for a claim that held while broken; that failed while broken but
  never as its fault makes it fail (`failed, but not for this fault:` and
  what was seen -- a question that went unanswered beside a fault that
  changes an answer shows nothing of the breaker), which the summary
  counts as `Failed for another reason`; or that did not hold again once
  mended; each fails the command
- `-` for a claim that nothing broke, and why

A claim the prober asks while it is broken is asked again within its
window until it fails as its fault makes it fail.

Each `✗` is shown again once the run has broken everything, with what the
image's console said while the claim was broken: the last 40 journal lines
of every unit, the daemon's own left out. So a breaker that went wrong
shows who started, stopped or asked for what, and when, wherever the
command's output is kept. The record holds each claim as an entry of the
phase `breaking`.

The project's own tests the prober asks are broken too. A page is broken by
a TCP reset at its port. A certificate is held to its horizon first, asked
one second past the last instant it is valid, where it must fail, and is
then broken by its port, as a page is. A page that is to be answered
otherwise -- a sensor that is not faulty, a state that is not deleted --
nothing in the test can break without serving the page itself, and the run
says so.

`--unbroken` names claims the breaking run answers but does not break, by
their ids or by how their ids begin: for a run that leaves to another run
the proof that they can fail. Each is listed among what was not broken,
with the option that said so. A slow family, such as the scan of every
port twice on each network that `firewall:answers/` asks, can so be broken
in one test and left unbroken in the others.

An image that was made for a test already is booted as it is and not
broken, and the run says so.

### A refusal of any wall fails the run

Every run ends by asking the image's daemon once more whether any of the
machine's walls refused anything in the boot (`hardening:nothing_refused`)
-- AppArmor, a service's system-call filter, a Landlock domain a program
laid, the service manager starting a service's program, and the mediators
of atomos that decide what a program may ask. The daemon reads the kernel's
own audit records and the manager's and the mediators' own entries --
never a line a program wrote that only looks like one --, names each
refusal by the wall that refused, what it refused, the program and its
service, and says whether any of those records could have been lost unseen.
A test machine has the kernel record every refusal of a service's
system-call filter, which systemd otherwise answers silently.

A breaker whose break is a refusal declares the refusal it provokes: the
wall's kind, the wall and what it refuses. The breaking run excuses
exactly that refusal while the breaker is broken, and holds the breaker `✗`
where it never came. Every other refusal fails the run.

A machine the project's own QEMU tests boot is judged on its serial line by
the same reader of the kernel's records. Any refusal printed there fails
the test that booted it, as does a record that does not read, the kernel's
notice that it lost records or lines, a serial number of its records
missing where the console shows the kernel's notices -- the level its
records are printed at -- and a console that shows the kernel's lines
without them. Only the lines the kernel began are read, never one journald
forwarded; a line a process writes straight to the console the serial line
cannot tell from the kernel's, which the daemon's claim can. A breaker's
declared refusal is excused by the daemon alone: breakers run under `atomos
test`, whose machines the daemon's claim judges. A claim whose probe is
refused on purpose declares that refusal too; the daemon excuses the
records of it that came while it asked, and says their numbers in its
transcript -- its own channel, which no other program writes -- and the
serial line's judge passes over those records and no other.

## Leaving out what is asked

`--leave-out` leaves out what the test does once every claim held:
`breaking`, the breaking run; `disturbing`, every disturbance; or one
disturbance by its word. It also leaves out claims, which neither machine
then asks: one claim by its id, or every claim whose id begins so where the
value ends in `:` or `/` -- `time:` for a whole kind, `time:nts_audited/`
for a family, here the audits of the time servers' keys on every network,
which are among the slow ones. Anything with a colon in it is taken as
claims, as every claim's id has one.

The image is handed the ids as a system credential, `atomos.left-out`,
which its daemon reads before it asks anything, and the prober as a file
beside its claims. The summary lists each claim left out under **Not
asked**, with the `--leave-out` that left it out. A claim left out is never
one that failed.

A `--leave-out` that leaves out none of the claims the image makes is
refused before anything boots: a mistyped id would otherwise leave out
nothing. The same holds for an `--unbroken` that names no claim the image
makes, and `--unbroken` beside `--leave-out breaking` is refused.

## The machines' consoles

With the environment variable `ATOMOS_TEST_CONSOLES` set to a directory,
`atomos test` keeps its machines' consoles there: every serial log of a
run -- the machine under test's, the prober's, a neighbour's under
`beside/` -- and beside each its test daemon's transcript,
`<machine>.transcript`, the lines the daemon said for whoever judges the
machine, and its journal as the machine wrote it,
`<machine>.journal.export`, is copied into `<directory>/<run>` at its path
in the run, whether the run passed or failed, before a passed run's
directory is taken away. Every machine `atomos test` starts is given a port
its journal leaves it by, which QEMU writes into that file as journald
forwards it, every start of the machine one after the other, each from the
moment its hand-over listened to its stop's end; a run that failed keeps the file in its
directory with its consoles, for a second look. It is how a caller keeps what the machines said where the run keeps
nothing: a test harness names a directory of its own, and its record of
the test takes the consoles from there. Without the variable nothing is
copied; an empty value names no directory, and a console that cannot be
copied fails the test.

## Caveats

- **Some projects cannot be booted together yet.** Machines on a bond, and
  a network dialed through a provider that another machine of the project
  is on too, are not booted side by side.
- **A WLAN is not degraded.** `delay` and `loss` degrade the wires alone.
- **One claim cannot be asked alone.** A run asks every claim of the
  machine; only `--leave-out` narrows it.
- **The captures stop before the breaking run.** What the machine sends
  while its claims are broken is not judged for plaintext.
- **An image tested without its project asks less.** Requests with a body
  from the project are not asked, and tests that place files fail.

## Related

- [Expectations and claims](expectations-and-claims.md) -- what a claim is,
  and how atomos derives the claims of a configuration
- [The test record and its reports](the-test-record.md) -- what a run keeps
  of each claim, and the reports written from it
- [Test your project](../guides/testing/test-your-project.md) -- running the
  test and reading its reports
- [Write tests of your own](../guides/testing/write-tests-of-your-own.md) --
  the tests a project adds
- [The build cache](the-build-cache.md) -- where the images made for a test
  and the prober are kept
