# Findings

Every finding an atomos command raises is one entry of one catalogue
(CONTRIBUTING §6a, the owner's rule of 2026-10-18;
[decision 0154](../decisions/0154-one-taxonomy-of-findings.md), which
succeeds [decision 0042](../decisions/0042-the-warnings-catalogue.md)): an
identifier, a category, a kind, and a page here that says what it says, why
it is raised and what to do. A command says each with its identifier --

```
warning[clients-isolated-on-a-wire]: the clients of "lan" are isolated (networks.isolation, line 9), and this machine keeps apart only what passes through it: ...
```

-- all of them together at the end of what it says, and the build's record
keeps them, each with its subject ([the record](../build/manifest.md)). A
finding without an entry, or an entry nothing raises, is a defect the `docs`
stage refuses.

## Four kinds

Every finding is of exactly one kind (the owner, 2026-12-20, 22:38 to
23:12):

| Kind | Stops the command | Acknowledged | Said as |
| --- | --- | --- | --- |
| **Held until acknowledged** | `validate` and `build` -- and the installer, for the hardware -- until the configuration acknowledges it | in the configuration, with a reason, bound to its subject | `warning[<id>]`, grey once acknowledged |
| **Operational** | never by itself | never: it is recorded with the run, signed where its record is, and shown | `warning[<id>]` |
| **Information** | never | never | `note[<id>]` |
| **Refused** | always: an error at its line | never | `error[<id>]` |

1. **Held until acknowledged** -- a finding about the configuration's
   described desired state: everything about security, everything unclear,
   everything that does not work, everything that leaves the machine less
   reliable or less correct than it could be. The command stops until the
   file whose line raised it acknowledges it with a reason
   ([below](#acknowledging-a-finding)). There is no tier of recommendations
   that lets a security point pass: a security recommendation is a held
   finding.
2. **Operational** -- what the operation met rather than what the
   configuration describes: one build's archive answer, the cache, a key's
   days, the vault's entries, a use of the recovery key, a test that could
   not run, a scan that could not assess. An acknowledgement is for the
   described desired state alone, so none answers it: it is recorded with
   the run -- the build's record, which the build signs with its image where
   it signs one -- and shown by the command that met it; `atomos doctor`
   and the monitoring show them once they read the records (roadmap
   M3.113). Where two administrators confirm each other in operation -- a
   use of the recovery key confirmed by another one admitted independently
   of it -- they do so in the operation itself, never by an
   acknowledgement; with one administrator, nothing blocks.
3. **Information** -- what has no bearing on security, reliability or
   correctness: a very small group, said as `note[<id>]`.
4. **Refused** -- what cannot work: an error at its line, never
   acknowledged. The errors of `validate`'s checks are no entries here yet;
   one that is a finding about the configuration's acknowledgements is:
   [`acknowledged-but-not-raised`](acknowledged-but-not-raised.md).

**The risk analysis decides whether a finding exists and how it is worded,
never that an existing one stops being held.** A weakening the file writes
-- root over SSH, `dnssec: false`, `tls_name: none`, `external: true` -- is
held on every machine that writes it. A finding about a circumstance exists
where the analysis requires what it misses
([the risk analysis](../schema/rules.md)): a pool's redundancy where others
depend on the machine (`pool-without-integrity`; a single office machine
needs no mirror, Q-337), a backup where it keeps data
(`data-without-backup`), one administrator where the project is large or
a machine of it serves others (`single-administrator`). The hardware is
judged by the places that know it alone -- the installer and `atomos
doctor` -- never by a build.

Nothing is of two kinds, and one root cause is one finding. The catalogue
was audited for findings that overlap or mean the same (2026-12-11, and
2026-12-20 for the kinds): those the services and apps left with were
removed with them, `service-on-the-internet` became
`reached-from-the-internet` (M3.28), and of the ones that look alike each
answers another situation with another remedy -- `archive-not-asked` (an
earlier answer stood in), `archive-never-answered` (there was none),
`packages-not-checked` (no module said where it installs from),
`indexes-unread` (the indexes could not be read) and `lock-behind-archive`
(the archive answered, with a state newer than the lock list's) are raised
by exclusive states of one build; `account-id-displaced` (another declared
account's name leads to the same id) and `account-id-held-by-the-image` (an
account of the root or of a package holds it) by different holders;
`not-tested` (no test could run) and `prober-doubts-itself` (a test ran, and
the machine that asks did not hold its own claims) by a test that did not
run and one that did; `pool-without-integrity` (one copy of a pool's
blocks) and `data-without-backup` (no copy of its data elsewhere) by two
missing copies, each with its own remedy; `data-without-backup` (a machine's
pools with no hub that pulls them) and `not-backed-up` (an entry of the
project its own line writes out of the backup) by a missing hub and a line
that declines it.

## The categories

| Category | What it is about |
| --- | --- |
| security | The machine is less safe than it could be, or than it looks |
| reliability | The machine or its data survives less than it could: a fault, a lost disk, a lost site |
| configuration sense | The configuration says something it likely does not mean, or that the machine cannot keep |
| not built yet | What the configuration says and nothing builds yet |
| the run | What a command met on the machine it ran on, or did on its own: the archive, the cache, the files beside the configuration |
| the hardware | A machine's hardware below what its image recommends: raised where the hardware is known -- by `atomos install`, `atomos doctor` and the machine before an update -- never by a build; `atomos install` writes nothing until it is acknowledged |
| the test | What a test could not show |
| the scan | What a vulnerability scan could not show: a verdict it does not hold on all of an image |

## Acknowledging a finding

A held finding is acknowledged in the configuration: by its identifier,
only with a reason beside it (Q-225), and -- where its entry raises one for
each of several things on a machine, a pool, a network, an account --
naming the one it answers as its `subject`, the catalogue's last column.

```yaml
acknowledge:
  - warning: clients-isolated-on-a-wire
    subject: lan
    because: the switch keeps every port of the guest VLAN apart
```

`because` is required, and is a sentence -- three words at the least; an
acknowledgement without one is refused, and so is one of a finding that is
not held, one of an identifier that is no finding at all, one without the
subject its entry has, one with a subject its entry has not, and a second
one of the same finding and subject. An acknowledgement answers its own
subject's finding alone: one pool's reason never silences another pool's,
nor one added later. An acknowledged finding is not said as a warning any
more: the command says it grey, as acknowledged, with its reason --
`warning[<id>] acknowledged: <because>` -- so that what is deliberate stays
in sight without standing where what is not stands, and the record keeps
both. One that nothing raises is refused,
[`acknowledged-but-not-raised`](acknowledged-but-not-raised.md), by the
first command that knows every finding of its entry: each entry says where
its findings are first known -- the configuration, which `validate` and
`build` read alike, so both refuse it on one path; the tree the build
assembles, so only the build can (`account-id-held-by-the-image`); or the
hardware, which only a place that knows the machine's hardware raises, and
neither `validate` nor a build ever does.

A held finding not acknowledged stops the command, every one at once, each
with the acknowledgement to copy:

```
error[finding-not-acknowledged] gw.atomos.yaml: warning[pool-without-integrity] holds the build until it is acknowledged
  --> gw.atomos.yaml, line 12, pools.mirrored
   = the pool "data" finds its checksum errors and does not repair them ...
   = mend it -- docs/warnings/pool-without-integrity.md says how -- or acknowledge it in the machine's file, with why it is right anyway:
       acknowledge:
         - warning: pool-without-integrity
           subject: data
           because: <why it is right anyway>
```

`validate` and `build` stop at what the configuration raises by itself,
before anything is built; the build stops again, before anything is packed,
at what only its tree shows -- an account's id the image held -- and at an
acknowledgement that answered nothing.

**Each file acknowledges what is raised at its own lines.** The project's
file has an `acknowledge` of its own, held to the same rules: it answers a
finding raised at one of its lines -- `clients-isolated-on-a-wire` at a
network's `isolation`, for every machine that provides the network on a wire
-- and nothing a machine's own lines raise, which that machine's file
acknowledges. A machine's file may acknowledge for itself what the project's
lines raise in its build. A machine's acknowledgement that answers nothing is
refused by `validate` and the build alike, as the paragraph before says;
the project's, by `atomos validate` of the whole project, which knows every
machine's -- one machine of it cannot say what the others raise.

A finding that went with what it was about is **raised no more**, and an
acknowledgement of it is refused saying why, so that the line is taken out
rather than left to answer nothing:

| Identifier | Raised no more because |
| --- | --- |
| `large-boot-image` | No boot image carries its system: there is no network boot (Q-404, [decision 0063](../decisions/0063-one-machine-type.md)), and every machine reads its system from its slot |
| `databases-in-memory` | No machine runs a PostgreSQL of its own: PostgreSQL runs only through CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16; [roadmap M5.9](../planning/roadmap.md)) |

## The catalogue

| Identifier | Category | What it says | Kind | Subject |
| --- | --- | --- | --- | --- |
| [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md) | security | Isolated clients on a wire reach each other through the switch | held until acknowledged | network |
| [`instance-root-not-made`](instance-root-not-made.md) | security | The project's machines are to trust a root that is not made yet | operational | -- |
| [`vault-entry-unused`](vault-entry-unused.md) | security | The project's vault holds an entry no machine refers to | operational | -- |
| [`external-administrator`](external-administrator.md) | security | An administrator is none of the organisation's staff | held until acknowledged | administrator |
| [`brake-raised`](brake-raised.md) | security | A limit of the velocity brake is raised above atomos's default | held until acknowledged | limit, by its field and window -- `brake.deletions per hour` |
| [`passwords-below-standard`](passwords-below-standard.md) | security | A person's password may be shorter than the standard's fifteen characters | held until acknowledged | -- |
| [`single-administrator`](single-administrator.md) | security | The project has one administrator, and no four eyes approve its brake's releases | held until acknowledged | -- |
| [`administrator-key-expiring`](administrator-key-expiring.md) | security | An administrator's key expires within a month | operational | -- |
| [`administrator-key-expired`](administrator-key-expired.md) | security | An administrator's key has expired and signs nothing new | operational | -- |
| [`own-administrator-key-expiring`](own-administrator-key-expiring.md) | security | Your own administrator key expires within a month, or has expired | operational | -- |
| [`recovery-key-used`](recovery-key-used.md) | security | The recovery key was used, and no other administrator has confirmed it | operational | -- |
| [`ssh-host-certificate-ending`](ssh-host-certificate-ending.md) | security | A machine's SSH host certificate ends within two months, or it ships none | operational | -- |
| [`root-over-ssh`](root-over-ssh.md) | security | Root may log in over SSH, by key | held until acknowledged | -- |
| [`updates-by-stick-alone`](updates-by-stick-alone.md) | security | Versions reach the machine by an installer stick alone | held until acknowledged | -- |
| [`reached-from-the-internet`](reached-from-the-internet.md) | security | The internet reaches something that has no business there | held until acknowledged | thing the internet reaches -- `ssh`, `updates`, or a service and its port, `web tcp/6379` |
| [`pool-on-external-disks`](pool-on-external-disks.md) | security | A pool's disks may be ones anybody can take out | held until acknowledged | pool |
| [`dns-without-dnssec`](dns-without-dnssec.md) | security | Names are passed on without their signatures checked | held until acknowledged | -- |
| [`dns-in-the-clear`](dns-in-the-clear.md) | security | The resolvers upstream are asked in the clear | held until acknowledged | -- |
| [`threat-feed-left-out`](threat-feed-left-out.md) | security | A free threat feed is left out of the project's threats | held until acknowledged | -- |
| [`proprietary-left-out`](proprietary-left-out.md) | security | The project takes no microcode, non-free firmware or patent-pool codecs | held until acknowledged | -- |
| [`state-in-memory`](state-in-memory.md) | security | What the machine's services keep is in memory, and lost at every reboot | held until acknowledged | -- |
| [`archive-not-asked`](archive-not-asked.md) | security | The archive could not be asked: security updates since may be missing | operational | -- |
| [`archive-never-answered`](archive-never-answered.md) | security | The archive has never answered on this machine | operational | -- |
| [`packages-not-checked`](packages-not-checked.md) | security | Packages from the cache were not checked against the archive | operational | -- |
| [`packages-without-checksum`](packages-without-checksum.md) | security | Installed packages are recorded without a checksum | operational | -- |
| [`lock-behind-archive`](lock-behind-archive.md) | security | The lock list is behind the archive: updates published since are not in the image | operational | -- |
| [`write-foreign`](write-foreign.md) | security | A file under a name atomos writes was not written by atomos for this user | operational | -- |
| [`pool-without-integrity`](pool-without-integrity.md) | reliability | A pool finds its checksum errors and does not repair them | held until acknowledged | pool |
| [`data-without-backup`](data-without-backup.md) | reliability | The machine keeps data, and nothing backs it up | held until acknowledged | -- |
| [`backups-held-once`](backups-held-once.md) | reliability | The site's backups are held in one copy, here | held until acknowledged | -- |
| [`local-state`](local-state.md) | reliability | A workload keeps its state on a local volume and runs once | held until acknowledged | workload |
| [`database-migrates-at-start`](database-migrates-at-start.md) | security | A workload migrates its database itself, as the database's owner | held until acknowledged | workload |
| [`database-password`](database-password.md) | security | A database takes a password from an outside system | held until acknowledged | database |
| [`not-backed-up`](not-backed-up.md) | reliability | An entry that keeps data is written out of the backup | held until acknowledged | entry |
| [`account-id-displaced`](account-id-displaced.md) | configuration sense | An account has another id than its name leads to | held until acknowledged | account |
| [`account-id-held-by-the-image`](account-id-held-by-the-image.md) | configuration sense | An account's id is held by one the image already had | held until acknowledged | account |
| [`acknowledged-but-not-raised`](acknowledged-but-not-raised.md) | configuration sense | A finding is acknowledged that nothing raises | refused | -- |
| [`location-on-google-maps-only`](location-on-google-maps-only.md) | configuration sense | Google's terms allow the positions it finds on Google's maps alone | held until acknowledged | -- |
| [`unbuilt-storage-pools`](unbuilt-storage-pools.md) | not built yet | An encrypted pool's keys are not loaded at boot | held until acknowledged | -- |
| [`unbuilt-network-sockets`](unbuilt-network-sockets.md) | not built yet | A network without a socket does not come up | operational | -- |
| [`unbuilt-vault-at-boot`](unbuilt-vault-at-boot.md) | not built yet | The vault is not opened at boot | held until acknowledged | -- |
| [`unbuilt-backup`](unbuilt-backup.md) | not built yet | The machine is not backed up yet | held until acknowledged | -- |
| [`unbuilt-receiver`](unbuilt-receiver.md) | not built yet | Versions an administrator pushes do not reach the machine yet | held until acknowledged | -- |
| [`unbuilt-journal-sealing`](unbuilt-journal-sealing.md) | not built yet | The journal is kept unsealed | held until acknowledged | -- |
| [`unbuilt-telemetry`](unbuilt-telemetry.md) | not built yet | The machine does not ship its journal to the project's receiver | held until acknowledged | -- |
| [`unbuilt-password-policy`](unbuilt-password-policy.md) | not built yet | The project's password policy is not held on the machine yet | held until acknowledged | -- |
| [`unbuilt-workloads`](unbuilt-workloads.md) | not built yet | The project's workloads and their entries are not run yet | held until acknowledged | -- |
| [`debian-support-ending`](debian-support-ending.md) | the run | The Debian this atomos builds on nears the end of its security support | operational | -- |
| [`no-rescue-shell`](no-rescue-shell.md) | the run | The initramfs carries no rescue shell | operational | -- |
| [`indexes-unread`](indexes-unread.md) | the run | The archive's package indexes could not be read | operational | -- |
| [`not-kept`](not-kept.md) | the run | Something built was not kept in the cache | information | -- |
| [`not-pruned`](not-pruned.md) | the run | A version the publication store no longer keeps could not be taken away | information | -- |
| [`record-of-a-dirty-build`](record-of-a-dirty-build.md) | the run | The record was built by an atomos whose tree was not its commit | operational | -- |
| [`package-unit-disabled`](package-unit-disabled.md) | the run | A package's unit is left disabled: a service runs only through a module | information | -- |
| [`write-finished`](write-finished.md) | the run | A write of several files that a crash cut short was finished | information | -- |
| [`below-recommended-memory`](below-recommended-memory.md) | the hardware | The machine has less memory than its image recommends | held until acknowledged | -- |
| [`below-recommended-processors`](below-recommended-processors.md) | the hardware | The machine has fewer processors than its image recommends | held until acknowledged | -- |
| [`below-recommended-capabilities`](below-recommended-capabilities.md) | the hardware | The machine lacks a capability its image recommends | held until acknowledged | -- |
| [`below-recommended-disks`](below-recommended-disks.md) | the hardware | The machine has fewer or smaller disks than its image recommends | held until acknowledged | -- |
| [`below-recommended-ports`](below-recommended-ports.md) | the hardware | The machine has fewer network ports than its image recommends | held until acknowledged | -- |
| [`hardware-selection-not-detected`](hardware-selection-not-detected.md) | the hardware | The hardware selection was not detected on the machine that installs it | operational | -- |
| [`not-tested`](not-tested.md) | the test | The image was built and not tested | operational | -- |
| [`prober-doubts-itself`](prober-doubts-itself.md) | the test | The prober's claims about itself did not all hold | operational | -- |
| [`not-assessed`](not-assessed.md) | the scan | Part of an image could not be assessed for vulnerabilities | operational | -- |
| [`feeds-out-of-date`](feeds-out-of-date.md) | the scan | The scan's feeds are not current | operational | -- |
| [`feeds-reproduced`](feeds-reproduced.md) | the scan | The scan took the feeds an earlier report names, and fetched none | information | -- |
