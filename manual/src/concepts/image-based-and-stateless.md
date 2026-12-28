---
type: explanation
area: installing
---

# Image-based and stateless

An atomos machine runs a system that nobody changes in place. The build
makes it once, signs it and writes it into a system slot, and every start
runs exactly that system again. This page explains what that means for the
files a machine writes while it runs: which of them survive a reboot, where
they are kept, and why each is kept where it is.

## A system nobody changes in place

The firmware starts the unified kernel image, which carries the kernel, its
command line and the root hash of the system. The kernel checks every block
of the system against that hash as it reads it: this is verity. A changed
block is an error, not a changed system. So the system is read-only, and the
image is the same on every machine built from the same file.

A running machine still writes files. Services keep logs, leases and caches,
and expect to write them under `/var`. So `atomos-init` lays a writable layer
over the verified system, before anything else starts. That layer is in
memory. Whatever is written there is gone at the next start, and the machine
starts from its image again, as built.

That is a strength: an intruder's change to a file of the system, a setting
somebody edited by hand, a package's leftover, does not survive a reboot.
It is also a hazard: some things a service writes have to survive, and the
writable layer keeps none of them.

## What has to survive a reboot

Some of what a service keeps protects somebody if it is kept, and harms
somebody if it is lost:

- **A DHCP server's leases.** A server that forgets the leases it handed out
  may hand an address a client still holds to another client. RFC 2131 asks
  a server to keep its leases in storage that survives a restart for exactly
  this reason.
- **The threat feeds' zones and lists.** A router that forgets them answers
  every domain a feed lists, and forwards for every address a list names,
  until it fetches the feeds again -- and for as long as the feed's
  publisher cannot be reached.
- **The last version marked good.** A machine holds a version
  started by hand from the boot menu to it when its minimum version cannot
  be enforced. Forgotten, nothing holds a rollback.

Other things a service keeps are made again at the next start: the names
the resolver was told for each lease, which it is told again from the
leases; the clock's keys and drift, which the time service agrees on with
its servers again in a few seconds; a desktop's colour profiles. Keeping
those gains little, and keeping the clock's would cost much: a service
whose place is on the pool does not start where the pool is missing, and
everything that checks a certificate or a version's day stands on the clock.

## Three classes, decided once

atomos decides where each of these is kept once, for every machine, rather
than service by service. Every place a service keeps state in is of one of
three classes:

| Class | Where it is kept | On which machines |
| --- | --- | --- |
| Kept | A dataset of its own on the machine's first pool, mounted at the path the service knows | Every machine with a pool |
| In memory, by design | The writable layer, lost at every start | Every machine without a pool; the build stops until that is acknowledged |
| Anchored | The TPM, beside the minimum version | Every machine that takes updates, with a pool or without |

```text
  the machine's disk and memory                  its TPM
  ┌───────────────────────────────────────┐      ┌──────────────────────┐
  │ /                 the verified system │      │ the minimum version  │
  │ /var              the writable layer, │      │ (a counter)          │
  │                   in memory           │      │                      │
  │ /var/lib/kea      pool/atomos-kea     │      │ the last version     │
  │ /var/lib/atomos-feeds               │      │ proven and marked    │
  │                   pool/atomos-feeds │      │ good (written under  │
  │ /var/lib/postgresql                   │      │ Secure Boot's state) │
  │                   pool/atomos-        │      └──────────────────────┘
  │                        postgresql     │
  └───────────────────────────────────────┘
```

A place that a service makes again at its next start is in no class: it is
listed, with the reason, as made again. The build refuses an image with a
service whose state the model does not name, so a new service cannot add a
place nobody decided about. What the model knows is lost today though it
should not be -- the kernel's crash records from the boot before, among
others -- is listed as a gap. The build sees the places a service names to
systemd; a program that writes under `/var/lib` without naming it is
invisible to that check, which is why the gaps are listed by hand.

### Kept on the pool

On a machine with a pool, the pool keeps the places: each is a dataset of
its own, mounted at the path the service and its package know --
`/var/lib/kea` for the leases -- before the service starts. No program is
told another path, and every tool that looks for the leases finds them
where it expects them.

Each dataset has room of its own on the pool, which nothing else written to
the pool can take, and it is never backed up: a copy taken back would roll
the place back, and a machine made anew makes its places anew. A service
whose place is not mounted does not start: a pool that did not import keeps
the DHCP server down, rather than starting it with an empty list of leases
over the one the pool keeps. After every reboot, the machine's own claims check that
each place kept what it held before it: the leases not yet expired, and
each feed's zone.

### In memory, by design

A machine without a pool has nowhere to keep anything. It keeps its places
in memory and loses them at every start, and the build says so twice: as a
derived decision, and as the warning
[`state-in-memory`](../reference/warnings.md), which names each place with
what its loss leaves unprotected. Like every finding about the
configuration, it holds the build until the machine has a pool or
acknowledges the warning with its reason -- a test machine, or a router whose clients
all hold static addresses.

The same holds for the homes of the people a desktop is for. A person's
home lies on a pool; without one, it lies in the writable layer with
everything else, so whatever its person saves -- a document, a setting, a
browser's profile -- has only the layer's share of the memory, half of it,
and is gone at the next start. The warning names each home by its
account, and the build stops until the machine has a pool or the
configuration says why its desktop starts clean -- a classroom's laptops,
or one lent to whoever needs it next.

### Anchored in the TPM

The last version marked good has to survive on every machine
that takes updates, including one without a pool. The TPM keeps it, beside
the counter that holds the machine's minimum version, and only a start of
atomos writes it: its write is bound to the Secure Boot state the firmware
measured for atomos, so another system the firmware starts -- a live stick
signed by Microsoft's certificate authority, say -- cannot write it, nor
leave one atomos trusts.

A version of an earlier day than the record is refused if it was put in
place by an update and started on trial: the machine falls back to the
version before at once. A version started by hand from the boot menu is
said, at the highest priority, and raises nothing; the person at the boot
menu chose it. The record is made before the counter is first counted, so a
counter that was counted with no record beside it means the record was
taken away. Then the machine still refuses a version below its minimum;
where the minimum is ahead of the clock as well, it refuses a version whose
inputs are more than 30 days old and takes one of the last 30 days, said as
a warning. The next update an administrator signs for it from current inputs
writes the record again: nobody can stop a machine's updates by taking its
record away.

## What this does not protect against

The kept places are as safe as the pool: whoever is root on the running
machine can change them, and so can whoever reads the pool's disks where the
pool is not encrypted. The record in the TPM is written only by atomos, but
whoever is root on a running atomos can write it, and another system the
firmware starts can still take it away or clear the TPM: the machine then
refuses every version but a current update until one is marked good.

## Related

- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Backups](backups.md)
- [DNS threat protection](dns-threat-protection.md)
- [Security model and hardening](security-model.md)
