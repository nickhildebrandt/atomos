---
type: explanation
area: security
---

# The velocity brake

A signature says who did something. It cannot say whether they did too much
of it. A stolen administrator key, a script gone wrong and an administrator
acting against the project all sign with a key the project admits, and what
turns any of them into a disaster is volume and speed: fifty administrators
added in a minute, every backup deleted, every device locked out. The
velocity brake counts such acts where they take effect: a burst by an
administrator without `full` is stopped at the limit, and one by an owner,
whom no count stops, is done, recorded and raises the alarm. This page
explains what it counts, how it decides, why time cannot shorten its
windows, and what it cannot do.

## What it counts

The brake counts **security-critical acts** in fourteen classes: granting
and removing administrators, publishing versions, admitting and locking
devices, revoking certificates, opening shells, reading and changing
secrets, deleting data, reducing backups, weakening settings, changing
identities and containing machines. A single act never brakes. For each
class, the brake counts how many acts each administrator made in the last
hour and in the last day, and how many all of them made together, and
weighs each act by its effect: an update that adds fifty administrators
counts fifty. Counting all administrators together means that acts spread
over many names, or over a name renamed, are caught all the same.

The count happens at the **executor**, the party where the act takes
effect, and never in the administrator's own command line, which a thief
runs or rewrites. Today the executor is every machine that takes updates.
Its updater compares what the new version declares with what the running
image carries, before it writes anything:

- the version itself is one **publication**;
- an administrator added, given another key or given more days is a
  **grant**; one removed, or given fewer days, is a **removal**;
- a limit of the brake raised is a **weakening**.

What a version declares cannot be understated: the build writes a digest
of it into the image's signed `os-release`, and the updater refuses a
version whose image carries other administrators, another recovery key or
other limits than its manifest declared, before the version can start.

## How it decides

{{#diagram the-velocity-brake}}

Every class has a limit an hour and a limit a day, for one administrator
and for all of them together. The defaults are absolute and realistic, set
for the work a project does by hand: three administrator grants an hour
and five a day, twenty publications a day, a hundred device admissions a
day, three backup reductions a day.

- **Below half a limit**, the act is executed and recorded.
- **At half a limit or more**, the act is executed, recorded and said as a
  warning.
- **Past a limit**, in either window, an act of an administrator who
  holds `full` is executed, recorded as **exceeded** and raises an
  **alarm**: such an administrator is never blocked. An act of any other
  signer is not executed: the executor records it as blocked, keeps the
  state it has, and says so.

No act needs a second administrator. Each takes effect on the signature of
the one administrator who holds the right it uses, and a version is signed
by an owner. On a machine a burst is therefore recorded and alarmed rather
than stopped, and the alarm is what lets every other administrator see it
and suspend a stolen key at once. The device's updater asks the consents
of before.

Braking the defenders helps only the intruder, so a **response** -- your
own key revoked, a machine contained -- is never blocked; it is counted,
and a burst of responses is said like any other.

Every decision is a line in the executor's **ledger**, and each line names
the SHA-256 of the line before it, so a line taken out or changed breaks
the chain. A line is written only where it reads back as what it says: a
decision the ledger cannot say -- an act with nobody who signed it --
is refused before it is kept. A ledger is never taken for one with nothing in it. Where it
does not read, where it is behind its anchor in the TPM, or where the TPM's clock went
back, the executor begins an **epoch**: for a day every act but a response
is judged as past a limit -- an act of an administrator who holds `full`
recorded as exceeded and alarmed, any other signer's blocked -- and
everything recorded before counts as made at that moment.

## Why time cannot shorten a window

Elapsed time is the **least** of three clocks: the wall clock, the boot's
own monotonic clock and the clock of the TPM, read by a unit of its own
before each pass, as the updater itself reaches no TPM. Setting the wall
clock forward ends no window early, because the other two did not move. A
restart resets nothing, because the ledger is on disk and the TPM's clock
carries over. Where no TPM clock is shared by two readings, the wall clock
counts only where NTS set it both times; otherwise the brake counts how
long the current boot has run, since what was recorded in another boot
happened before it. The brake can count an act for longer than its
window, for example while the machine was switched off; it never counts one
for less.

The ledger's length is **anchored in the TPM**, in an NV counter that
nothing lowers. The ledger writes first: a pass that added to it records
the count it asks for, one more than the counter's, and only then is the
counter raised to it -- so a power cut at any moment leaves the two at
most one count apart, which the brake accepts. The counter is begun only
when a ledger asks, at a count nobody knows before, so the TPM keeps that
count too, in a second index beside the counter, written once the counter
is counted and kept across every restart; the counter is raised only once
that record is read back. The next pass that adds to the ledger anchors it
to the count, however late it comes. A ledger taken away, emptied or put
back to an earlier copy -- even one from before the counter was begun --
is behind its anchor, and begins an epoch.

## After a burst

Nobody releases another's act, and waiting releases nothing. An act
refused to an administrator without `full` is not done: if it is to be
done, an administrator who holds `full` does it, as an act of their own,
signed and counted as theirs.

An act of an administrator who holds `full` past a limit stays an alarm
until one administrator who holds `full` closes it, with a signed word
saying what was found and why; the administrator whose act it was may be
that one. `atomos admin confirm --statement` with the statement `atomos
brake show` names and `--because` signs the machine, the statement and the
reason with their administrator key, and adds the word to the project's
record of that machine. Closing ends the reminder, never the telling: while the act is open every `atomos` run
in the project says it first, as an alert; once it is closed, the next
run on each computer still says it, once, as a note, with who closed it
and why, so that every other administrator is told at their next run,
however long after; and `atomos brake show` keeps it. A
confirmation that does not hold -- written or changed by hand, or signed
by nobody who holds `full` -- closes nothing, and the record says so.
Whoever finds a burst they did not make suspends the key at once, alone, as
any administrator who holds `full` may.

## Counted before a push

A version's manifest declares what the version carries that decides whom
its machine trusts and how it brakes: the administrators, the public half
of the recovery key and the brake's limits, as the version's own build
recorded them, so that a key renewed since never strands a machine behind
a barrier. The declaration is held first to the digest the kept version's
unified kernel image carries in its signed `.osrel`, and the version that
`.osrel` names to the version kept. A record that declares nothing, or
another declaration than its image, or an image without a version, is
refused and nothing is pushed: take the version's directory out of the
versions kept and publish a build of the version again.

A build of a version kept already whose unified kernel image is another --
the configuration changed and was built again from the same lock list --
is refused before it is kept: once the archive has moved on, lock the
inputs again with `atomos lock update`, for a version of its own. A
machine that runs the target version as another system than the one kept
under it, installed from the configuration before it changed, is refused
the same way, and never taken as running it already. The declaration is
what the machine counts the update by, and what its updater holds the
image it brings to.

`atomos publish` counts each hop before it pushes anything, the way the
machine counts it: against the version published before, by the lower of
both versions' limits. It says each act with its counts. A hop past a
limit is said as an alert and pushed, so that the machine judges it and
records what it judged: past it, as exceeded. A hop that wants a consent
is held back until `atomos approve` approves it.

The manifest pushed before is kept beside the new one, as
`manifest.before`, so that the next hop is counted against it.

## The project's record

Each hop is recorded, as the machine decides it, in the project's
record beside the project file: `atomos.project.brake/<machine>.record`.
Every `atomos` run in the project's directory says the record's alerts
first, and then, as notes, the acts past a limit closed since this
computer last said them.
`atomos brake show` shows the whole record:

- The alerts: a publication past a limit nobody confirmed yet, and a
  count at half its limit or more.
- For each machine, each class it counts, with its limits for one
  administrator and for all of them, and the counts in the last hour and
  the last day.
- Every publication, and every confirmation of one past a limit: who gave
  it and why.
- Last, what the versions kept of each machine have published.

The record is advice. Each machine counts on its own, by its own clocks,
and decides. On the machine, `atomos-update brake` shows what the brake
counts there -- the alerts first, then each class's limits and counts,
and every act past a limit -- reading the ledger and never writing it.
`atomos-update brake metrics` answers the same over `io.systemd.Metrics`,
on the connection its socket hands it, for `atomos-node` to ship to the
project's telemetry receiver.

## Limits a project sets

The project file's `brake` block sets a class's limits, `[5/h, 10/d]`, for
one administrator, and under `project` for all of them together. A machine
judges each update by the **lower** of the limits it runs with and the
ones the update declares. Lowering a limit therefore takes effect at once,
with the update that lowers it. Raising a limit takes effect only after the
update raising it was itself admitted under the old limits, as a
weakening; raising one past atomos's default is also the warning
`brake-raised`. Nothing is ever unlimited: an owner's bulk work beyond a
limit is counted and alarmed like any burst, and the alarm closed with its
reason; anyone else's is refused past it.

Owners are judged by proportion. For one person, a household or a
handful of people and machines, one owner is the right setup, and atomos
says nothing. A large project -- two hundred and fifty people at its
sites or two hundred and fifty machines, or more -- with fewer than two
owners raises `sole-owner-at-organisation-scale`, critical: nobody else
notices what the one owner does, and nobody else can act when that owner
is away or their key is lost. The project's file acknowledges it once,
with a reason and the digest of the facts it answers, or a second owner
ends it -- a plane's, as a project without one has one administrator
(D-20261229-2152-16). The administrators counted are the owners, who
hold `full`, once each as persons; more than four of them raise
`too-many-owners` instead
([how many owners](administrators-and-rights.md#how-many-owners)).

## What it cannot do

- **A changed image.** An administrator's key signs whole images, and the
  image is the executor: an image built from changed sources, without the
  brake, decides from the version after it. A version is counted and
  passes on one owner's signature. What closes this for good is what the
  administrator does not control: builds the machine can check as
  reproduced, or the Management Server counting at publication.
- **Root on the machine.** Root can rewrite the ledger and its anchor, set
  the TPM's clock forward, or write a slot directly. The brake counts what
  administrators sign, not what root does on the machine it runs on; a
  ledger deleted or put back is still caught where the anchor shows it.
- **A ledger rewritten with its count kept.** The anchor in the TPM holds
  how many passes added to the ledger, not what they added. Whoever can
  write the ESP -- root, or anyone with the machine switched off and
  another system started -- can rewrite its entries and keep the count, and
  so take back acts counted in the last day. Binding the ledger's content
  to the TPM under the signed image's measurements is still to be built.
- **One executor so far.** The CA, the Management Server, the backup hubs,
  Identity and the containment engine each become one as they are built,
  with the same crate and ledger.
- **Notification.** A message to every administrator, and a Grafana board
  of every counter, alert, block and alarm, come with the
  Management Server and the observability work.

## Related

- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Trust and keys](trust-and-keys.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
- [Security model and hardening](security-model.md)
