# Warnings

Every warning an atomos command raises is one entry of one catalogue
(CONTRIBUTING §6a, the owner's rule of 2026-10-18;
[decision 0042](../decisions/0042-the-warnings-catalogue.md)): an identifier,
a category, and a page here that says what it says, why it warns and what to
do. A command says each with its identifier --

```
warning[clients-isolated-on-a-wire]: the clients of "lan" are isolated (networks.isolation, line 9), and this machine keeps apart only what passes through it: ...
```

-- all of them together at the end of what it says, and the build's record
keeps them ([the record](../build/manifest.md)). A warning without an entry,
or an entry nothing raises, is a defect the `docs` stage refuses.

## Three tiers

Every finding is in exactly one of three tiers (round 16):

1. **An error** -- the configuration cannot work, or is so unsafe that atomos
   does not support it. It is no warning and no entry here: `validate` and
   `build` refuse it at its line, and nothing acknowledges it
   ([the rules](../schema/rules.md)).
2. **Must be acknowledged** -- a setting that weakens the machine: the build
   stops until the configuration acknowledges it with a reason ([below](#settings-that-weaken-the-machine)),
   *required* in the catalogue. Where the risk of the machine is low, the same
   entry is a warning (Q-338): the tier rises with the risk, never past it.
3. **A warning** -- less severe: the build goes on. One the configuration
   decided may be acknowledged with a reason; one about a single build -- the
   archive's answer, the cache, the build machine, the test -- or about what
   the operator still has to do outside the configuration cannot, since no
   configuration decides it.

Beside the three tiers, a **notice** says what the build did that the
operator may not expect from the configuration alone -- a unit a package's
script enabled and the build left disabled (Q-398). It is said as
`note[<id>]` rather than `warning[<id>]`, kept in the record with the
warnings, and warns of nothing: there is nothing to acknowledge, and an
acknowledgement of one is refused.

Nothing is both an error and a warning. The catalogue was audited for
findings that overlap or mean the same (2026-12-11): those the services and
apps left with were removed with them, `service-on-the-internet` became
`reached-from-the-internet` (M3.28), and of the ones that look alike each
answers another situation with another remedy -- `archive-not-asked` (an
earlier answer stood in), `archive-never-answered` (there was none),
`packages-not-checked` (no module said where it installs from),
`indexes-unread` (the indexes could not be read) and `lock-behind-archive`
(the archive answered, with a state newer than the lock list's) are raised
by exclusive states of one build; `account-id-displaced` (another declared account's
name leads to the same id) and `account-id-held-by-the-image` (an account of
the root or of a package holds it) by different holders; `not-tested`
(no test could run) and `prober-doubts-itself` (a test ran, and the machine
that asks did not hold its own claims) by a test that did not run and one
that did.

## The categories

| Category | What it is about |
| --- | --- |
| security | The machine is less safe than it could be, or than it looks |
| configuration sense | The configuration says something it likely does not mean, or that the machine cannot keep |
| not built yet | What the configuration says and nothing builds yet |
| the build | What the build machine could not do for this build: the archive, the cache |
| the hardware | A machine's hardware below what its image recommends: raised where the hardware is known -- by `atomos install`, `atomos doctor` and the machine before an update -- never by a build; weighed by the risk analysis, and where it is required `atomos install` writes nothing until it is acknowledged |
| the test | What a test could not show |
| the scan | What a vulnerability scan could not show: a verdict it does not hold on all of an image |
| notice | What a build or a scan did that the operator may not expect: information, not a warning |

## Acknowledging a warning

A warning the configuration decided -- its own words, not the archive's answer
or the cache -- may be acknowledged: by its identifier, and only with a reason
beside it (Q-225).

```yaml
acknowledge:
  - warning: clients-isolated-on-a-wire
    because: the switch keeps every port of the guest VLAN apart
```

`because` is required, and is a sentence -- three words at the least; an
acknowledgement without one is refused, and so is one of a warning that
cannot be acknowledged, or of an identifier that is no warning at all. An
acknowledged warning is not said as a warning any more: the command says it
grey, as acknowledged, with its reason -- `warning[<id>] acknowledged:
<because>` -- so that what is deliberate stays in sight without standing where
what is not stands, and the record keeps both. One that nothing
raises is a warning of its own,
[`acknowledged-but-not-raised`](acknowledged-but-not-raised.md) -- but for
one of the hardware, which only a place that knows the machine's hardware
raises, and a build never does. An error is
never a warning, and cannot be acknowledged.

**Each file acknowledges what is raised at its own lines.** The project's
file has an `acknowledge` of its own, held to the same rules: it answers a
warning raised at one of its lines -- `clients-isolated-on-a-wire` at a
network's `clients`, for every machine that provides the network on a wire
-- and nothing a machine's own lines raise, which that machine's file
acknowledges. A machine's file may acknowledge for itself what the project's
lines raise in its build. A machine's acknowledgement that answers nothing is
said by the build, which knows every warning of the machine; the project's,
by `atomos validate` of the whole project, which knows every machine's -- one
machine of it cannot say what the others raise.

A warning that went with what it warned of is **raised no more**, and an
acknowledgement of it is refused saying why, so that the line is taken out
rather than left to answer nothing:

| Identifier | Raised no more because |
| --- | --- |
| `large-boot-image` | No boot image carries its system: there is no network boot (Q-404, [decision 0063](../decisions/0063-one-machine-type.md)), and every machine reads its system from its slot |
| `databases-in-memory` | No machine runs a PostgreSQL of its own: PostgreSQL runs only through CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16; [roadmap M5.9](../planning/roadmap.md)) |

## Settings that weaken the machine

Some warnings say that a setting makes the machine weaker than it would be
without it: names passed on without their signatures checked, root over SSH, an
administrator who is none of the organisation's staff, a service's own port on the internet, a pool that
does not repair what it finds. Each is a **build error until the
configuration acknowledges it**, with its reason (round 15, rule 3.1):
`atomos validate` and `atomos build` refuse it at the setting's line, saying
the acknowledgement that lets it build. Acknowledged, it is said with its
reason at every build, as every acknowledged warning is. They are marked
*required* in the catalogue below.

## The catalogue

| Identifier | Category | What it warns of | Acknowledgeable |
| --- | --- | --- | --- |
| [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md) | security | Isolated clients on a wire reach each other through the switch | yes |
| [`instance-root-not-made`](instance-root-not-made.md) | security | The project's machines are to trust a root that is not made yet | no |
| [`vault-entry-unused`](vault-entry-unused.md) | security | The project's vault holds an entry no machine refers to | no |
| [`brake-raised`](brake-raised.md) | security | A limit of the velocity brake is raised above atomos's default | yes, required |
| [`single-administrator`](single-administrator.md) | security | The project has one administrator, and no four eyes approve its brake's releases | yes, required |
| [`administrator-key-expiring`](administrator-key-expiring.md) | security | An administrator's key expires within a month | no |
| [`administrator-key-expired`](administrator-key-expired.md) | security | An administrator's key has expired and signs nothing new | no |
| [`own-administrator-key-expiring`](own-administrator-key-expiring.md) | security | Your own administrator key expires within a month, or has expired | no |
| [`recovery-key-used`](recovery-key-used.md) | security | The recovery key was used, and no administrator has acknowledged it | no |
| [`pool-without-integrity`](pool-without-integrity.md) | security | A pool finds its checksum errors and does not repair them | yes, required |
| [`pool-on-external-disks`](pool-on-external-disks.md) | security | A pool's disks may be ones anybody can take out | yes, required |
| [`root-over-ssh`](root-over-ssh.md) | security | Root may log in over SSH, by key | yes, required |
| [`updates-by-stick-alone`](updates-by-stick-alone.md) | security | Versions reach the machine by an installer stick alone | yes, required |
| [`external-administrator`](external-administrator.md) | security | An administrator is none of the organisation's staff | yes, required |
| [`reached-from-the-internet`](reached-from-the-internet.md) | security | The internet reaches something that has no business there | yes |
| [`dns-without-dnssec`](dns-without-dnssec.md) | security | Names are passed on without their signatures checked | yes, required |
| [`dns-in-the-clear`](dns-in-the-clear.md) | security | The resolvers upstream are asked in the clear | yes, required |
| [`threat-feed-left-out`](threat-feed-left-out.md) | security | A free threat feed is left out of the project's threats | yes, required |
| [`proprietary-left-out`](proprietary-left-out.md) | security | The project takes no microcode, non-free firmware or patent-pool codecs | yes, required |
| [`state-in-memory`](state-in-memory.md) | security | What the machine's services keep is in memory, and lost at every reboot | yes, required |
| [`archive-not-asked`](archive-not-asked.md) | security | The archive could not be asked: security updates since may be missing | no |
| [`archive-never-answered`](archive-never-answered.md) | security | The archive has never answered on this machine | no |
| [`packages-not-checked`](packages-not-checked.md) | security | Packages from the cache were not checked against the archive | no |
| [`packages-without-checksum`](packages-without-checksum.md) | security | Installed packages are recorded without a checksum | no |
| [`lock-behind-archive`](lock-behind-archive.md) | security | The lock list is behind the archive: updates published since are not in the image | no |
| [`write-foreign`](write-foreign.md) | security | A file under a name atomos writes was not written by atomos for this user | no |
| [`account-id-displaced`](account-id-displaced.md) | configuration sense | An account has another id than its name leads to | yes |
| [`account-id-held-by-the-image`](account-id-held-by-the-image.md) | configuration sense | An account's id is held by one the image already had | yes |
| [`acknowledged-but-not-raised`](acknowledged-but-not-raised.md) | configuration sense | A warning is acknowledged that nothing raises | no |
| [`location-on-google-maps-only`](location-on-google-maps-only.md) | configuration sense | Google's terms allow the positions it finds on Google's maps alone | yes |
| [`unbuilt-storage-pools`](unbuilt-storage-pools.md) | not built yet | An encrypted pool's keys are not loaded at boot | yes |
| [`unbuilt-network-sockets`](unbuilt-network-sockets.md) | not built yet | A network without a socket does not come up | yes |
| [`unbuilt-vault-at-boot`](unbuilt-vault-at-boot.md) | not built yet | The vault is not opened at boot | yes |
| [`unbuilt-backup`](unbuilt-backup.md) | not built yet | The machine is not backed up yet | yes |
| [`unbuilt-ssh-host-key`](unbuilt-ssh-host-key.md) | not built yet | The SSH host key is not kept from one boot to the next | yes |
| [`unbuilt-receiver`](unbuilt-receiver.md) | not built yet | Versions an administrator pushes do not reach the machine yet | yes |
| [`unbuilt-journal-sealing`](unbuilt-journal-sealing.md) | not built yet | The journal is kept unsealed | yes |
| [`unbuilt-telemetry`](unbuilt-telemetry.md) | not built yet | The machine does not ship its journal to the project's receiver | yes |
| [`debian-support-ending`](debian-support-ending.md) | the build | The Debian this atomos builds on nears the end of its security support | no |
| [`no-rescue-shell`](no-rescue-shell.md) | the build | The initramfs carries no rescue shell | no |
| [`indexes-unread`](indexes-unread.md) | the build | The archive's package indexes could not be read | no |
| [`not-kept`](not-kept.md) | the build | Something built was not kept in the cache | no |
| [`not-pruned`](not-pruned.md) | the build | A version the publication store no longer keeps could not be taken away | no |
| [`record-of-a-dirty-build`](record-of-a-dirty-build.md) | the build | The record was built by an atomos whose tree was not its commit | no |
| [`below-recommended-memory`](below-recommended-memory.md) | the hardware | The machine has less memory than its image recommends | yes, required |
| [`below-recommended-processors`](below-recommended-processors.md) | the hardware | The machine has fewer processors than its image recommends | yes, required |
| [`below-recommended-capabilities`](below-recommended-capabilities.md) | the hardware | The machine lacks a capability its image recommends | yes, required |
| [`below-recommended-disks`](below-recommended-disks.md) | the hardware | The machine has fewer or smaller disks than its image recommends | yes, required |
| [`below-recommended-ports`](below-recommended-ports.md) | the hardware | The machine has fewer network ports than its image recommends | yes, required |
| [`hardware-selection-not-detected`](hardware-selection-not-detected.md) | the hardware | The hardware selection was not detected on the machine that installs it | no |
| [`not-tested`](not-tested.md) | the test | The image was built and not tested | no |
| [`prober-doubts-itself`](prober-doubts-itself.md) | the test | The prober's claims about itself did not all hold | no |
| [`not-assessed`](not-assessed.md) | the scan | Part of an image could not be assessed for vulnerabilities | no |
| [`feeds-out-of-date`](feeds-out-of-date.md) | the scan | The scan's feeds are older than a day | no |
| [`package-unit-disabled`](package-unit-disabled.md) | notice | A package's unit is left disabled: a service runs only through a module | no |
| [`feeds-reproduced`](feeds-reproduced.md) | notice | The scan took the feeds an earlier report names, and fetched none | no |
| [`write-finished`](write-finished.md) | notice | A write of several files that a crash cut short was finished | no |
