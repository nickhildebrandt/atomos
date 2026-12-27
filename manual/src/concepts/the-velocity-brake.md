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
velocity brake counts such acts where they take effect and stops a burst
before it completes. This page explains what it counts, how it decides,
why time never releases it, and what it cannot do.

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
- **Past a limit**, in either window, the act is not executed. The executor
  records it as blocked, keeps the state it has, and says how to release
  it. It stays blocked at every later pass, whatever the count has become:
  waiting is no release.

Some acts need people whatever the count, because they change who may
approve:

| Act | Needs |
| --- | --- |
| a version published, where there are several administrators | four eyes |
| a second administrator added to a project of one | the recovery key, as four eyes begin there |
| an administrator added where there are several | four eyes |
| another administrator removed, given another key, or given more or fewer days | four eyes |
| a limit of the brake raised, backup reductions' too | four eyes |
| your own key renewed or given more days | nothing but its count |
| your own key revoked, an administrator removed whom this machine blocked for their own count in the last day, a machine contained | nothing: a **response**, counted and never blocked |

Braking the defenders helps only the intruder, so a response is never
blocked; it is counted, and a burst of responses is said like any other.
Only a block for the administrator's **own count** makes them someone a
response removes. A release held for a consent -- the four eyes every
publication needs where there are several administrators, or a project's
count that everyone's releases fill -- says nothing about what they did,
and removing them still needs four eyes. The version that carries a
response needs four eyes as every version does, so the removal is signed
by someone other than whoever removes, or by the recovery key.

Once something is blocked, its approval needs four eyes at least -- the
one administrator in a project of one -- however low its count has fallen
since. An approval that no administrator the machine trusts and not the
recovery key signed releases nothing.

Every decision is a line in the executor's **ledger**, and each line names
the SHA-256 of the line before it, so a line taken out or changed breaks
the chain. A line is written only where it reads back as what it says: a
decision the ledger cannot say -- an approval with nobody who signed it --
is refused before it is kept. A ledger is never taken for one with nothing in it. Where it
does not read, where it is behind its anchor in the TPM, or where the TPM's clock went
back, the executor begins an **epoch**: for a day every act but a response
is blocked, and everything recorded before counts as made at that moment.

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

## How a block is released

Only people release a block, through the command line, and never time.
`atomos approve` names what it approves: a statement a machine said it
blocked, or a machine. It counts each publication as the machine counts it,
against the version published before, and shows **every act**: its class,
how many, and which administrators, versions or limits. Then it signs an
**approval** naming exactly those acts, with a reason in one sentence. A
machine takes the approval only where every act it counts itself is
named, so a machine that missed an earlier version and finds more is not
covered.

- **Four eyes**, where the project has several administrators: a second
  administrator runs the same command, is shown what the first signed, and
  co-signs. One of the two must be neither the administrator who signed the
  release nor one they added in the last day, so a key cannot approve its
  own burst with a second key it made for itself.
- **One administrator** approves alone, and the risk analysis warns of it.
- **The recovery key**, `atomos approve --recovery`, typed from its paper
  or read from the file `--recovery-key-file` names (`-` for standard
  input), approves anything
  alone. It is what admits a second administrator to a project of one,
  and what releases after an intrusion. Every use is said.

Known bulk work is approved before it starts. `atomos publish --planned`
signs and keeps the manifest beside the machine's keys and pushes nothing;
`atomos approve --machine <name>` signs the same kind of approval, and once
its signatures are complete the manifest is put in place with the approval
beside it. `atomos publish`, run again, pushes that same manifest and hands
the machine the approval when it asks for one.

Where a project has several administrators, every publication needs four
eyes, so `atomos publish` holds every version back in the same way until
the second administrator's `atomos approve --machine <name>`. The same
holds for a version that admits a second administrator to a project of
one, which needs the recovery key. A version that only its count blocks is
pushed, so that the machine blocks it and says so: a burst is something to
see, a second pair of eyes is routine.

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
both versions' limits. It says each act with its counts. A hop that needs
four eyes or the recovery key is held back until it is approved. A hop that
the machine blocks by its count alone is said as an alert, with the
command that approves it, and pushed; `atomos publish` then fails with the
machine's refusal.

The manifest pushed before is kept beside the new one, as
`manifest.before`: an approval counts its acts against it.

## The project's record

Each hop is recorded, as the machine decides it, in the project's
record beside the project file: `atomos.project.brake/<machine>.record`.
Every `atomos` run in the project's directory says the record's alerts
first. `atomos brake show` shows the whole record:

- The alerts: a publication blocked until it is approved, and a count at
  half its limit or more.
- For each machine, each class it counts, with its limits for one
  administrator and for all of them, and the counts in the last hour and
  the last day.
- Every plan and publication.
- Last, what the versions kept of each machine hold back and have
  published, and which of them have an approval beside them.

The record is advice. Each machine counts on its own, by its own clocks,
and decides. On the machine, `atomos-update brake` shows what the brake
counts there -- the alerts first, then each class's limits and counts,
every plan and every release -- reading the ledger and never writing it.
`atomos-update brake metrics` answers the same over `io.systemd.Metrics`,
on the connection its socket hands it, for `atomos-node` to ship to the
project's telemetry receiver.

## Limits a project sets

The project file's `brake` block sets a class's limits, `[5/h, 10/d]`, for
one administrator, and under `project` for all of them together. A machine
judges each update by the **lower** of the limits it runs with and the
ones the update declares. Lowering a limit therefore takes effect at once,
with the update that lowers it. Raising a limit takes effect only after the
update raising it was itself admitted under the old limits, with four eyes
as a weakening; raising one past atomos's default is also the warning
`brake-raised`. Nothing is ever unlimited: bulk work beyond a limit is a
plan.

One administrator is judged by proportion. For one person, a household or
a handful of people and machines, one owner is the right setup, and atomos
says nothing. A large project -- two hundred and fifty people at its
sites or two hundred and fifty machines, or more -- with one owner raises
`sole-owner-at-organisation-scale`, critical: the brake still stops a
burst, but nobody looks at its release but the person whose key it may
be, and that one key lost is the whole administration. The project's file
acknowledges it once, with a reason and the digest of the facts it
answers, or a second owner ends it. The administrators counted are the owners, who
hold `full`: a machine takes a version or an approval from them alone, so
an administrator of narrower rights is no second pair of eyes there.

## What it cannot do

- **A changed image, signed by a lone administrator.** An administrator's
  key signs whole images, and the image is the executor: an image built
  from changed sources, without the brake, decides from the version after
  it. Where a project has several administrators, no version passes
  without a second one's signature, so one key alone cannot do this; the
  second administrator approves the version's acts, though, not its
  sources. A lone administrator's version is counted and passes. What
  closes this for good is what the administrator does not control: builds
  the machine can check as reproduced, or the Management Server counting at
  publication.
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
  with the same crate, ledger and approval.
- **Rights.** The co-signer can be any second administrator; one who must
  hold the right used, or be an owner, comes with role-based rights.
- **Notification.** A message to every administrator, and a Grafana board
  of every counter, alert, block, release and plan, come with the
  Management Server and the observability work.

## Related

- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Trust and keys](trust-and-keys.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
- [Security model and hardening](security-model.md)
