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
  and this machine.
- Its version is newer than the running one, so an attacker cannot send an
  older version with a known flaw.
- It has not expired: a manifest is valid for 30 days, as The Update
  Framework recommends against a freeze attack.
- The machine runs the version it requires, if it requires one (see
  below).

The writer then streams each part into the free slot, holding it to its
SHA-256 as it goes, and adds a boot entry for the new version only when
every part is in place. A write that stops halfway leaves a slot nothing
starts, and `atomos publish` run again sends the version whole.

## When the machine restarts

A written version runs once the machine starts again. When that is depends
on the machine and on two choices of the project: how long after its
publication a version must be running, `updates.restart_within` (a week is
recommended), and the same for a version that fixes a finding attackers
already exploit, `updates.restart_within_exploited` (two days).
`atomos publish` signs the moment they give, the version's deadline, into
its manifest.

- A machine without a desktop restarts in its `maintenance` windows, in the
  civil time of its site -- `any`, the recommendation, as soon as the
  version is written; `weekdays 02:00-04:00` in the next such hour. A
  version that fixes an exploited finding does not wait for a window past
  its deadline.
- A desktop with a person logged in warns once, 15 minutes ahead, and
  never restarts sooner after the warning -- not even for a version that
  arrives at or past its deadline, which restarts 15 minutes after it
  arrives. An app that must not be interrupted -- a document not saved,
  a disc being written -- holds the restart with a logind **block**
  inhibitor on shutdown, until the deadline and never after it: then the
  machine restarts over every inhibitor. A block inhibitor is the one way
  to hold an update's restart. A **delay** inhibitor holds nothing, and its
  holder is not told of the restart: logind sends `PrepareForShutdown` only
  for the shutdowns it starts itself, and this restart is systemd's. Such
  an app gets `SIGTERM` as the machine stops, as at any other stop. For now the warning is a line in the machine's journal; the
  desktop does not show it yet.
- A desktop nobody is logged in to restarts at once.

The machine decides the moment itself: it reads logind's sessions and
inhibitors on the system bus and waits for logind's signals and for the
moment it decided on, never polling. Then it ends, and systemd restarts
the machine; nothing is asked of logind for it. A decision cut short -- a
crash, the program ended by a signal, logind out of reach -- restarts
nothing: systemd starts it again a minute later, and it decides anew,
warning anew where a person is logged in. Stopping its unit by hand
starts nothing: the version waits for the next push, the fallback or the
next start. A push the machine refuses leaves the version written before
it and its restart alone. A version pushed over one that has not run yet
keeps the earlier version's deadline, never a later one, and the warning
already given: a stream of pushes never puts the restart off by more than
the 15 minutes of one warning past the first deadline. `atomos publish` waits an hour for each hop to run. A machine
whose window opens later says, in its report, the version written and
when it restarts into it, and `atomos publish` ends there without failing:
"written, restarts at" the window's opening. Run again after the window,
it goes on where the machine is, pushing nothing twice.

## Pushed hop by hop

{{#diagram pushed-hop-by-hop}}

Software that keeps state, such as a database, moves from one Debian release
to the next one release at a time. So a machine never skips a release: the
first version you publish of each Debian release is that release's
**barrier**, and every version of the next release requires it. A machine
two releases behind is pushed the first barrier, then the next, then the
version you asked for.

`atomos publish` waits between the hops. After each one it asks the
machine for its report -- the version it runs, whether a signed manifest
proves it, and whether it is still on trial -- every 15 seconds, for an
hour at most, and pushes the next hop only once the machine runs the last
one, proven and marked good. A machine that falls back to the version it
ran before is said, and nothing after it is pushed. A run you interrupt is
run again: it starts where the machine is.

The machine is checked twice. `atomos publish` reads its report before it
pushes anything, and stops if the machine says it is another machine or of
another project. And the manifest names the machine, so the machine's
writer refuses a version built for another one, whatever address it came
to.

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
provider's or a cafe's.

So a reboot never changes the identity, and no key is ever trusted because
it came first. The key needs a vault that opens at boot: an installation's
by its TPM, which atomos Setup seals the vault to when it installs the
machine, and a virtual machine's by its hypervisor's credential. A machine
with no vault has nothing to give, and neither has one whose vault fails to
open. Such a machine runs no receiver, the build warns (`unbuilt-receiver`),
and `atomos publish` refuses to push to it: update it with its installer
stick.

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
  check derived from what the machine is for is planned.
- **Two builds in the same minute are the same version**: a version is the
  build's time, to the minute, in UTC.
- **A version pinned at the boot loader is not updated**, and the claim that
  updates are not pinned fails, so a forgotten pin is seen.
- **A machine without a vault is not pushed to.** Nothing gives its
  receiver the key the project made, so no receiver runs.
- **The machine's clock judges the certificate.** Each certificate is valid
  from five minutes before the administrator's clock to ten minutes after
  it. A machine whose clock is more than five minutes behind, or more than
  ten minutes ahead, refuses it. With TLS 1.3 your side of the handshake
  ends first, so `atomos publish` learns of the refusal on its first read,
  and the machine's journal says why.
- **Nothing is judged by a clock nobody set.** As each push arrives, the
  machine asks whether its clock is set from a server that proved who it
  is. If it is not, the push is refused: a version's thirty days and the
  administrator's key are judged by that clock. Just after a start, a push
  waits while the machine waits for its clock, five minutes at most.

## Related

- [Update the machine](../get-started/update-the-machine.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Trust and keys](trust-and-keys.md)
- [Troubleshoot a boot](../guides/installing/troubleshoot-a-boot.md)
