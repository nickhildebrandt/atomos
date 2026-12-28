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
velocity brake counts such acts where they take effect. It stops a burst
by anyone who does not hold full rights before it completes, and makes a
burst by an owner impossible to miss. This page explains what it counts,
how it decides, why time never releases it, what it costs that owners are
never stopped by a number, and what it cannot do.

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
- **Past a limit**, in either window, what happens depends on who acts:
  - **An owner, who holds `full`, is never stopped by a number.** In a real
    emergency -- a break-in at night, a site rebuilt, a burst of repairs, a
    fleet moved to a new certificate authority -- many sensitive acts in a
    row are exactly what has to happen, and braking the person who answers
    it helps only the intruder. The act is executed, said at once with what
    it is, how many there were and since when, and recorded as **past its
    limit**. Every other administrator is alerted, and the alert stays open
    until a second person acknowledges it -- another administrator, or the
    recovery key -- never the one who acted.
  - **Anyone else** -- an administrator of scoped rights, a service, a
    device -- is blocked. The executor records the act as blocked, keeps the
    state it has, and says how to release it. It stays blocked at every
    later pass, whatever the count has become: waiting is no release. **No
    executor counts anyone else yet:** a machine takes versions and
    approvals from owners alone, so every act it counts is an owner's. The
    certificate authority, the Management Server and enrolment are planned
    as the first to count administrators of scoped rights, services and
    devices; until they are built, nothing brakes a `rollout` or `enrol`
    key, as nothing yet takes an act from one.

### Four eyes for what is especially critical

Where several administrators are trusted, some acts need a second person
**whatever their number**, owners included. This is the whole list, and
each act is on it because nobody can give it back afterwards, or because
it gives a key more than it had:

| Act | Why |
| --- | --- |
| a version published | an image is its own executor: one built from changed sources carries an updater without a brake |
| an administrator added | a key that adds a key of its own holds the project after its own removal |
| another administrator's key replaced, their days extended or cut, their rights changed, or they removed | a stolen key that does this locks the owners out |
| the recovery key replaced, added or removed | the recovery key gives every consent alone |
| a limit of the brake raised | it silences the alerts every other actor is held to |
| a security warning acknowledged, a guard opened, a lock or a containment lifted, a device unlocked | a protection lifted lets in what it held off |
| the suspension of an administrator's key lifted | a suspension is the others' answer to a stolen key |
| a backup deleted outside its keeping, its keeping cut, a target removed or a deletion's lock lifted | a backup deleted is never given back |
| a dataset, a pool or a virtual machine's disk deleted | deleted data is never given back |
| an issuing certificate authority created or revoked, or its key replaced | every certificate it issued goes with it |

Four eyes are a second **signature**, never a limit and never a wait. The
second administrator signs the same approval, which `atomos approve` writes
as a file: it can travel by mail, chat, a USB stick or as a QR code, and
the second person signs wherever they are. Where nobody else answers, the
**recovery key** gives every consent alone, from its paper. In a project of
one administrator, the one acts alone -- a second signature of the same
person proves nothing -- except that going from one administrator to two,
or changing the recovery key, needs the recovery key, as four eyes begin
there.

Reading the vault's secrets is not on the list: reads are logged and
alerted, never four eyes (Q-587, amended 2026-12-24). For anyone but an
owner they are also braked; for an owner they no longer are, so a stolen
owner key with its passphrase reads the vault without number, alerted from
the first read past a limit. Whether reads of another person's secrets
belong on the list is a question put to the owner.

Some acts are **responses**, never blocked: your own key revoked, a machine
contained, and another administrator's key suspended (below). Braking the
defenders helps only the intruder; a response is counted, and a burst of
responses is said like any other.

Once something is blocked, its approval needs four eyes at least -- the
one administrator in a project of one -- however low its count has fallen
since. An approval that no administrator the machine trusts and not the
recovery key signed releases nothing.

### Suspending another administrator's key

Any owner may **suspend** another administrator's key, alone and at once.
A suspended key signs nothing but a suspension of its own; lifting a
suspension needs four eyes or the recovery key; removing the administrator
still needs four eyes. A suspended administrator still counts for four
eyes, so suspending someone never gives anyone lone authority. The cost is
named: one stolen key can suspend every other administrator at once, and
the administration then stands still until the recovery key lifts it --
nothing is lost, but nothing moves.

**Suspension is not there yet.** No command suspends a key today, and no
machine or certificate authority knows a suspended one: suspension takes
effect with the register of revocations, which is still to be designed and
built, and it waits for that register. Until then a stolen owner key is
neither stopped by a count nor suspended by anyone, and removing it needs
four eyes -- with two administrators, the honest one and the recovery key.

Every decision is a line in the executor's **ledger**, and each line names
the SHA-256 of the line before it, so a line taken out or changed breaks
the chain. A line is written only where it reads back as what it says: a
decision the ledger cannot say -- an approval with nobody who signed it --
is refused before it is kept. A ledger is never taken for one with nothing in it. Where it
does not read, where it is behind its anchor in the TPM, or where the TPM's clock went
back, the executor begins an **epoch**: for a day no count is known, every
act counted is taken as past its limit -- blocked for anyone else, alerted
until acknowledged for an owner -- and everything recorded before counts as
made at that moment.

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

## How a block is released, and an alert closed

Only people release a block or close an alert, through the command line,
and never time. `atomos approve` names what it approves: a statement a
machine said it blocked or took past a limit, or a machine. It counts each publication as the machine counts it,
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
  or read from the file `--recovery-key-file` names, approves anything
  alone. It is what admits a second administrator to a project of one,
  and what releases after an intrusion. Every use is said.

The same approval **acknowledges** a publication an owner made past a
limit. Signed by a second person -- one other administrator, who need not
be joined by the one who acted, or the recovery key -- it closes the alert
in the project's record at once, and on the machine when the next
`atomos publish` hands it over: every pass asks for an acknowledgement of
each publication still open there, and says each one it refuses. An
acknowledgement signed only by the administrator who acted, or by one they
added in the last day, closes nothing: an alert that its own subject could
close would protect nobody. In a project of one administrator the recovery
key acknowledges, so a thief with the one key leaves an alert behind that
only the paper closes. `atomos approve <statement>` takes any publication
the project's record holds open, also one replaced by a later version
since, as the alert names it.

Known bulk work is approved before it starts, and then raises no alert
where a second person signed the plan. `atomos publish --planned`
signs and keeps the manifest beside the machine's keys and pushes nothing;
`atomos approve --machine <name>` signs the same kind of approval, and once
its signatures are complete the manifest is put in place with the approval
beside it. `atomos publish`, run again, pushes that same manifest and hands
the machine the approval when it asks for one.

Where a project has several administrators, every publication needs four
eyes, so `atomos publish` holds every version back in the same way until
the second administrator's `atomos approve --machine <name>`. The same
holds for a version that admits a second administrator to a project of
one, which needs the recovery key. A version that only goes past its count
is pushed, and the machine takes it and alerts: a burst is something to
see and acknowledge, a second pair of eyes is routine.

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

A build of a version kept already whose unified kernel image is another is
refused before it is kept, naming the input that differs between the two
builds' records -- two lock lists that moved apart from one -- or, where
every input is the same, that what differs is beside them: programs given
by path, or built from a tree that was not its commit. An input changed
and locked gives a later version, so a configuration, a signing key or a
secret changed alone is a version of its own. A machine that runs the
target version as another system than the one kept under it is refused the
same way, and never taken as running it already. The declaration is
what the machine counts the update by, and what its updater holds the
image it brings to.

`atomos publish` counts each hop before it pushes anything, the way the
machine counts it: against the version published before, by the lower of
both versions' limits. It says each act with its counts. A hop that needs
four eyes or the recovery key is held back until it is approved. No count
blocks the signer, an owner: where a hop goes past a limit, that is said as
an alert with what, how many and since when, the hop is pushed, and the
machine takes it and alerts every administrator until a second person
acknowledges it with `atomos approve`.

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
`sole-owner-at-organisation-scale`, critical: the brake stops no burst of
an owner's, and only the recovery key's holder can close its alert, and
that one key lost is the whole administration. The project's file
acknowledges it once, with a reason and the digest of the facts it
answers, or a second owner ends it. The administrators counted are the owners, who
hold `full`: a machine takes a version or an approval from them alone, so
an administrator of narrower rights is no second pair of eyes there.

## What it costs that owners are never stopped by a number

This is the owner's decision of 2026-12-24 ("never hard blocks for
administrators"), and its price is stated here plainly. **Whoever holds an
owner's key together with its passphrase is no longer bounded by
numbers.** What bounds them now is:

- **four eyes** on every act on the closed list, where several
  administrators are trusted;
- **the alert**: every act past a limit is said at once and stays open
  until a second person acknowledges it;
- **suspension by anyone**: every other owner can suspend the stolen key
  alone, at once -- once the register of revocations carries suspension
  to the machines. **Until then there is a gap:** nothing stops the
  stolen key by number, nobody can suspend it, and removing it wants four
  eyes -- with two administrators, the honest one and the recovery key;
- **the records kept away from the machine**: the project's record in its
  repository, and the anchors of the one log engine.

What the old limits protected, act by act, and is now only alerted:

| Class | Before, for one stolen owner key | Now |
| --- | --- | --- |
| publications | 5 an hour, 20 a day, then a block (one administrator; several needed four eyes already) | without number for a lone administrator; four eyes where several |
| one's own key renewed | 3 an hour | without number |
| a limit raised, for one administrator | an approval round of their own | counted like any act: said at half its limit, alerted past it; a single raise below half is recorded and said nowhere else |
| device admissions | 50 an hour, 100 a day | without number: devices let into the networks |
| device locks, certificate revocations | 50 and 20 an hour | without number: a denial the others can give back |
| shell access | 20 an hour, 50 a day | without number: root shells on every machine |
| secret reads | 50 an hour, 200 a day | without number: the vault disclosed |
| secret changes | 20 an hour, 50 a day | without number |
| identity changes | 50 an hour, 100 a day | without number: persons and roles added or taken |
| deletions, backup reductions, one administrator | 10 and 2 an hour | without number, under Object Lock's floor; four eyes where several |
| removing a key the brake blocked | another owner alone, at once | four eyes, until suspension is built |

A script gone wrong in an owner's hands is no longer stopped at a limit;
it is alerted at the first act past it. Against a lone administrator the
limits never stopped a thief who had the passphrase, since the one
approves alone; they stopped only the honest mistake, which is now said
instead. Malware on the owner's own computer, waiting for the key to be
unlocked, is met only by a second person or a second device.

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
- **Notification.** Without a Management Server, the other administrators
  learn of an alert at their next `atomos` run, which says it first, and
  from each machine's journal and metrics. A message to every
  administrator at once, and a Grafana board of every counter, alert,
  block, release and plan, come with the Management Server and the
  observability work.

## Related

- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Trust and keys](trust-and-keys.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
- [Security model and hardening](security-model.md)
