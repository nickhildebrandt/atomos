# 0067 -- atomos writes its own updates: a fetcher with the network, a writer with the slot

**Date:** 2026-12-13 · **Status:** accepted 2026-12-13, by voice (Q-406);
the privilege split, the formats and the order of writing the builder's ·
built, part 1 (M9.1) · **Paragraphs:** §3, §4, §5, §12

## Context

A machine on a disk holds two slots ([decision 0061](0061-the-system-on-partitions-of-its-own.md)):
the system it runs in one, the other empty or the version before. Part 3 of
M9.1 wrote a new version into the other slot with `systemd-sysupdate`, from
files an administrator put into a directory on the machine, as nothing yet
checked a version's signature. Q-406 asked where a machine fetches a version
from and what checks it. sysupdate's own check of a remote source is
OpenPGP alone (`gpg` over `SHA256SUMS.gpg`); atomos's administrators sign with
OpenSSH's signatures through OpenSSL
([decisions 0057](0057-the-administrators-trust-model.md) and
[0060](0060-the-administrators-keys.md)), and a check of the machine key's scope and
of the TPM's minimum version is atomos's to make in any case.

## Decision

**atomos writes an update itself, straight into the free slot; sysupdate
goes.** One program, `atomos-update`, in two processes, each with what it
needs and nothing else:

- **The fetcher** reaches the network and no device: a user of its own
  (`DynamicUser=`), no capability, no device, the file system read-only. For
  each file the writer asks for -- a line on a socket, one connection each --
  it fetches `<from><machine>/<file>` over HTTPS through `atomos-https`, and
  hands the body on as it comes. It checks nothing: what it hands over is
  data.
- **The writer** reaches the free slot's two partitions and the ESP, and no
  network and no manager: root, with no capability, a network namespace of
  its own and Unix sockets alone, and a `/run` of its own holding nothing
  but the fetcher's socket's directory. Its unit is a template,
  `atomos-update-write@.service`, with an instance for each slot, `a` and
  `b`, by where the slot lies on the disk; each instance's drop-in allows
  its own slot's two partitions, and no other device -- not the other
  slot's, and not the disk, whose table no update writes. It trusts nothing
  the fetcher hands it.

**A slot's partitions keep their names and identifiers for good.** The
disk is laid out with `atomos-a`, `atomos-a-verity`, `atomos-b` and
`atomos-b-verity`, each identified by a GUID derived from the disk's own
and its name, and no update changes them: the partition table is written
once, when the disk is laid out or atomos installed beside another system,
and never again. The signed command line names the root hash and the
verity parameters and no partition; `atomos-init` finds the slot whose
verity partition's top block, hashed with the salt by the kernel's
SHA-256, is the root hash (decision 0061), and reads the version from the
name of the UKI systemd-boot says it started (`LoaderEntrySelected`). The
top block rather than the superblock: the root hash is by definition its
digest, so the match is the proof, where the superblock's UUID is a label
the build derives from the machine's name and the same in every version.

**Every unit is static**, written by the build and read as it is written;
nothing writes a unit at boot. udev rules the build writes ask
`atomos-update slot-of` of each partition of a root's or a root verity's
type, and link the slots' partitions of the disk the verified root reads
as `/dev/disk/atomos/a`, `a-verity`, `b` and `b-verity` -- the paths the
instances' `DeviceAllow=` names. A partition's own name says the same, but
so does that of any disk of atomos plugged in beside it. The timer starts
`atomos-update.service`, which asks systemd for both slots' instances; each
instance's first condition reads which slot is free -- the slot neither of
whose partitions lies beneath the verified root, as the kernel shows it --
so the free slot's alone runs.

**What reaches systemd is written in the units, not done by the program.**
The program starts no other program (§3), and in its sandbox it could not
ask systemd anything if it did: `/run` there is empty but for the
fetcher's directory -- no private socket of the manager's, no Varlink
service's, no bus -- an empty `/run` of its own rather than a list of
sockets taken away, so that a socket a later systemd adds is not there
either. What reaches PID 1 is the units' own commands, outside the
sandbox (`+`): the starter's `systemctl start --no-block` of both
instances, and the writer's `ExecStartPost=+/bin/sh -c 'kill -s RTMIN+5 1'`,
the signal on which PID 1 starts `reboot.target` as `systemctl reboot`
does. A signal and not `systemctl`, because systemd mounts the empty
`/run` for a command outside the sandbox as well (stage 3 at 0ee0371e: the
starter's `systemctl` found no manager): so the writer's `+` commands use
nothing in `/run`, and the starter and the fallback, every command of
theirs outside the sandbox, are given no `/run` of their own. Root in the writer's sandbox, whatever it was talked into,
reaches the free slot, the ESP and the fetcher, and nothing that starts,
stops or changes a unit: it is alone in a PID namespace of its own
(`PrivatePIDs=`), so that no signal of its reaches PID 1 -- which isolates
`rescue.target` and reboots on signals -- or another root process, and
`/dev` is read-only to it, so that no link of udev's is replaced; a device
node opens there as `DeviceAllow=` allows. Read-only by a bind over it,
`BindReadOnlyPaths=/dev`: the `/dev` systemd mounts for `PrivatePIDs=`
stands over what `ReadOnlyPaths=/dev` asks, which left it writable. Not `PrivateDevices=`, whose
`/dev` holds neither udev's links to the slots, which the writer finds the
free one by, nor their partitions; what else it gives, the writer has:
`DevicePolicy=closed`, no capability, no `@raw-io` call.

**The writer and the fetcher frame what passes between them.** The
fetcher hands a file over in pieces, each its length first, and a piece of
none once the file came whole -- as long as the server said, or to its
last chunk; a fetcher that fails -- a server that answers 404, a
connection reset, a run systemd ends -- hands no last piece. So the writer
tells a file cut short from a whole one, and a cut, like an address it
could not reach at all, is the way to the file failing: said as a
warning, the unit not failed, and tried again. Only a file handed over
whole is held to what it was signed as: more bytes than the manifest
says, or another hash, is a version whose bytes are not its manifest's;
fewer is a server whose copy is not all there yet, tried again.

**systemd refuses the instance for the slot the machine runs from.** No
`Condition` can say it: a version's UKI names its root hash and no slot,
and one version can lie in either. So the instance's first
`ExecCondition=` is the program itself, `atomos-update free %i`, which
exits 1 for the slot that runs -- systemd then runs nothing of the unit --
and the writer refuses that slot again before it asks for anything, a
second line behind the first.

What a project publishes, under its update address (`update.from` in the
project's file, HTTPS), in a directory of each machine's name, is what
`atomos release` writes: the system, `<version>.root.raw`; its verity
partition, `<version>.root-verity.raw`; the UKI, `<version>.efi`; and the
**manifest**, `manifest`: the format's line, the project, the machine, the
version, the root hash, each part's size and SHA-256, the day it expires,
a line each, then its signatures over them: a list, each after a line
naming its scheme -- today one, `signature ed25519`, OpenSSH's in the
namespace `atomos-update`. `atomos release` copies each part under a name
no machine asks for, syncs it and hashes the copy -- what is published, not
what was read before -- signs, puts the parts in place and the manifest
last, each synced before the next.

**A manifest is taken for thirty days.** `atomos release` signs the day it
expires, thirty days after the release; a machine refuses a manifest past
it and says so as a warning each time it asks, its unit not failed, as
nothing on the machine is wrong. Without it, an address that is frozen --
or that shows some machines an older manifest than others -- goes unseen
for as long as it lasts: TUF's freeze and selective-version attacks. A
month is a release cadence even a small project keeps, and bounds the
attack to it; TUF's timestamp role, re-signed daily online, bounds it
tighter at the price of a key online, which atomos does not keep (the
administrators sign by hand, decision 0057). A project that releases less
often re-releases its newest build, which is what saying "still current"
costs. A version built later than tomorrow -- a build host whose clock ran
ahead -- is refused too, as it would sort above every release after it.

Which signatures a machine requires, and of whom, is one seam of the
writer's: a verifier is given the manifest's lines and every signature, and
answers the administrator who signed or why none did. It requires exactly
its scheme's set, so a scheme added -- a second signature required beside
the first -- is a verifier more and a block more in the manifest, and
nothing the writer does around it moves.

The writer, in its order:

1. **The manifest first**, of 64 KiB at most: read, its signatures checked
   against the administrators the build listed at `/etc/atomos/administrators`
   -- those the project's file admits -- on a day their key signs on; the
   project and the machine its own, the day no later than its expiry, the
   version built no later than tomorrow, its root hash not the running
   system's -- a version of the system that runs is that system again, and
   nothing to write -- and the version newer by its build moment than the
   one that runs. A version whose three tries ran out (its UKI `+0-N` on
   the ESP), or whose bytes were not the manifest's before, is not tried
   again; one whose writing failed otherwise waits the longer the more
   often it did -- the next pass after a first failure, a day after a
   second, three after a third, a week after any more -- rather than the
   whole slot being written every six hours. Each part's size held to its
   partition's, and the ESP's room for the new UKI beside the running
   one's, counting what step 2 takes away -- asked before anything is.
   Nothing is written before all of this holds.
2. **Nothing starts the free slot**: the UKI of every version but the
   running one taken away -- the one the free slot held would start what
   is written over -- the ESP's directory synced, and the free slot's
   verity partition's first mebibyte, its top block, zeroed and synced.
   A power cut from here on finds neither a UKI that starts the free slot
   nor a slot `atomos-init` takes for a system, whatever the default entry
   was.
3. **Each part streamed** into its partition -- opened exclusively, which
   the running slot, held by dm-verity, refuses -- the system first and its
   verity partition last, so that the top block a slot is known by is there
   only once the system beneath it is; its SHA-256 taken as it is written,
   the device synced and read back past the cache. From here a failure
   zeroes both partitions' first and last mebibyte -- no superblock, no top
   block -- and a version whose bytes were not the manifest's is noted on
   the ESP and not fetched again; one the address stopped handing over, or
   a disk that read back otherwise, is tried again, backing off as step 1
   says.
4. **The UKI staged** on the ESP under a name systemd-boot does not read,
   synced and read back past the cache; its command line has to name the
   manifest's root hash.
5. **The UKI put in place** last, `atomos_<version>+3-0.efi`, by a rename,
   and the directory synced -- where the sync fails, the file is taken away
   under both its names and the directory synced again, as the slot it
   would start is cleared: from here systemd-boot starts it, three tries
   counted, and `systemd-bless-boot` keeps it once `boot-complete.target`
   is reached with no unit failed.

Then the machine restarts into the new version: by the writer's
`ExecStartPost=`, once it succeeded, not by `SuccessAction=`, which a unit
skipped by its `ExecCondition=` would trigger as well (an accepted
deviation from the design as first set). **Nothing is written while the
version that runs is on trial** -- its UKI's name on the ESP still counts
its boots -- as the slot it would write is the one the machine falls back
to; the program holds it to that, ordered after `boot-complete.target` and
`systemd-bless-boot`, and not required by them: a version marked good is
written over a unit that failed since, which a later version may mend.
**Nor before the clock is set** by a source that proved who it is (the
`time` module's NTS), as a manifest's day and an administrator's key's are
judged against it: the starter asks chrony (`chronyc waitsync`), outside
its sandbox, for five minutes at most, before it starts a writer, and
where chrony did not set the clock says so and skips the pass. The
starter and not the writer, whose empty `/run` holds no socket of chrony's,
the one way `chronyc` reaches it (`cmdport 0`). Not `systemd-time-wait-sync` (an accepted deviation from the
design as first set): it ships in `systemd-timesyncd`, which chrony's
package conflicts with, so no image carries it; and `time-sync.target`
would hold back every unit ordered after it while no server is reached.
The claim `updates:units` holds that every unit the updater's units
require or want is there, and that chrony answers. **Nor is a version
written again that is written and in place**, with tries left or marked
good, while another runs: systemd-boot starts the newest version with
tries left by itself, so another was chosen over it -- writing it again
and starting the machine again would end there again, for ever.

**The fallback needs no person**, where no person is asked. A version that
never completes a boot runs out of its three tries by itself:
`atomos-init`, where the entry systemd-boot started counts its tries
(`LoaderBootCountPath`), says why it cannot start the system and starts
the machine again a minute later, where it would otherwise stop; it lays
`/usr/lib/atomos/on-trial.conf` (`FailureAction=reboot`) over every unit
of atomos's that would halt the machine where it fails -- the vault's, the
early key's -- so that a release whose PCR policy no longer opens the
vault falls back too; it tells the kernel from its first moment to start
the machine again ten seconds after a panic, the `kernel.panic` the image
sets anyway (Q-296), so that a kernel panic or PID 1 ending in the
initramfs does not hang -- not `panic=` on the command line, which Q-267
keeps to `ia32_emulation=0`; and fifteen minutes after the vault is open,
`atomos-update-fallback.timer` starts the machine again where
`systemd-bless-boot` still finds the boot counted and not marked good --
a unit failed, or the boot hangs. The timer has no default dependencies
and is ordered after the keyring, so it neither holds the boot back nor
starts the machine again under a person typing the vault's passphrase:
such a boot waits for the person, as a boot did before. Emergency and
rescue mode, where systemd isolates the timer away, are given a drop-in
on a counted boot that starts the machine again when their shell ends and
fifteen minutes after where it does not; and the rescue shell a test image
asks for (`atomos.rescue`) is not started on trial, so that a test takes
the path a machine does. Each start counts a try off; once they ran out,
systemd-boot starts the version before. A version not on trial that
cannot start stops, as before: starting it again changes nothing, and
there is no version to fall back to.

**The trial window is fifteen minutes, one constant**
(`atomos_config::schema::update::TRIAL_WINDOW`): the fallback timer's
`OnActiveSec=` and the longest a shell in emergency or rescue mode is left
on trial. The rule: a version is rolled back only where its boot has not
reached good -- `boot-complete.target`, marked by `systemd-bless-boot` --
by then. The window guards against a hang, not against a slow start: a
version that is healthy but slow is never rolled back for its slowness,
so the window lies well above the longest boot measured, which a hang far
outlasts. It was ten minutes, and a slow first boot -- a large vault, a
pool imported, a disk checked -- came too near it.

**The slots are the boot disk's.** `atomos-init` takes the slot whose top
block is the root hash's on the disk holding the ESP systemd-boot names
(`LoaderDevicePartUUID`), whatever another disk holds -- the medium the
machine was installed from, of the same build, left in -- and, where the
firmware names none, the first slot of any disk, each holding what the
root hash verifies -- a machine whose disks mirror each other starts, has
no ESP of its own mounted, and is not updated. Two disks whose ESPs both
carry the GUID the firmware names -- two copies of one image -- start
neither, as an update would write the other. The
writer's free slot is the other one of the disk the verified root reads,
so an update is written beside the system that runs, on the disk it
started from, and never onto another.

**The ESP is written through its mounted file system** (an accepted
deviation from the design as first set), not as a raw partition the way
`atomos install --beside` writes it (`atomos_init::esp::shared`): the ESP is
mounted at `/efi` on a running machine, and the kernel's FAT driver keeps
the allocation table and the directories in its cache -- what a raw write
changes under a mount the driver writes back over. A rename on FAT is not
one step: the driver writes the new name's entries -- a long name takes
several -- and then marks the old ones deleted, so a power cut between the
two leaves both names pointing at the same clusters. The file is whole
under either, as it was synced before the rename; but taking one name away
frees clusters the other still names. So a staged file is taken away only
where no UKI of its version is beside it; a version with both keeps both
names, is said, and is never staged again -- its UKI is in place, so it
is not written again -- and where its slot is to be written over, its UKI
is renamed aside (`<version>.doubled`), which frees nothing, so that it
starts nothing. The pair's two names are made one at the next start:
`atomos-init`, which alone sees the partition before anything mounts it,
looks at `EFI/Linux` with atomos's own FAT32 code
(`atomos_init::esp::shared`, which the installer writes another system's
ESP with, kept in the lower crate as a partition table's reader is for
`atomos-pools`, CONTRIBUTING §5) and forgets every name of a set on one
chain but one -- taking its entry away and none of the clusters the kept
one names, and going on to the next set where one cannot be. Kept is the
file systemd-boot counts this boot's try in (`LoaderBootCountPath`), which
`systemd-bless-boot` marks; else, where the version started counted
nothing (`LoaderEntrySelected`), its uncounted UKI -- a mark of good cut
short, taken as made; else the version's UKI with the fewest boots left;
else the staged name, which the update takes away whole; else a name
aside. What is kept never starts more often than either name would have:
a count cut short is counted as the lower, and a version marked bad stays
bad. A set with a name that is not atomos's is left as it is. Until that
start, the writer stages nothing over a version whose staged name shares
the ESP with its UKI or a name aside, and takes nothing away while a
staged UKI is listed under its alias -- a long name a cut power left
half-written, whose chain the kernel's driver does not say; the start
takes such a one away, its clusters given back, where it shares none. A name aside
whose staged copy is gone is taken away with the next write's tidying.

**A boot loader pinned to an entry holds updates back.** systemd-boot
starts the entry `LoaderEntryOneShot` or `LoaderEntryDefault` names, or
`loader.conf`'s `default`, rather than the newest version: a version
written there would never be started, or would be started once and left.
The writer reads all three before it writes; where one names anything but
every version (`atomos_*`, `*`, or nothing), it writes nothing and says
which pin and how to lift it, and the claim `updates:unpinned` fails. A
pin is a person's choice, and atomos does not lift it by itself.

## What comes later

Seams the program names, each a check added where the others are:

- **The machine key's scope** (M18.30): a version signed by the machine key
  within what it may sign, beside an administrator's.
- **The TPM-anchored minimum version** (M9.19): until it exists, a version
  not newer than the running one by its build moment is refused, which
  stands for it against an older signed version handed back.
- **The Management Server's revocation list** (M18.27), and its address as
  the update address's default where a project has one (M9.2).
- **A machine of several boot disks** writes the disk it started from; the
  others' slots follow from the same manifest once the writer is told of
  them (M9.1, part 4).

## Consequences

- `systemd-sysupdate`, `systemd-container` and the interim directory
  `/var/lib/atomos/update` leave the image; `systemd-boot`'s package stays,
  for `systemd-bless-boot` and `systemd-boot-check-no-failures`.
- A project that says where its updates come from lists an administrator who
  can sign one; its machines carry `atomos-update`, its settings and the
  administrators. A project that says nothing takes no update.
- `atomos-update` is a crate of its own (§5): on the target, depending on
  `atomos-image`'s pure table reader -- which udev's `slot-of` reads the
  boot disk with -- `atomos-https`, `atomos-vault`'s reader of keys and
  signatures and `atomos-journal`, and nothing from the build side.
- `atomos-init` hashes a slot's top block with the kernel's SHA-256
  (`af_alg`, `algif_hash`), and reads the selected entry, the boot disk's
  ESP and whether the entry counts its tries from the EFI variables
  (`efivarfs`); the initramfs carries the three modules.
- The claims `updates:fetcher` and `updates:writer` hold the two processes to
  their confinement on a running machine -- the writer's devices among it --
  each shown able to fail by a drop-in that takes it back;
  `updates:writer_unreached` asks the writer's own sandbox whether it
  reaches a manager, and fails where a drop-in gives the template `/run`
  back; `updates:writer_alone` whether a signal of its reaches any process
  of the machine's, failing without `PrivatePIDs=`; and
  `updates:writer_dev_read_only` whether it can write `/dev`, failing
  without `BindReadOnlyPaths=/dev`; and `updates:units` whether every unit the
  updater's units require or want is there and chrony set the clock,
  failing where a drop-in requires a unit there is none of.
