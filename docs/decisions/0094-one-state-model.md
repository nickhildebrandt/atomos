# 0094 -- One state model: kept on the pool, in memory by design, or anchored in the TPM

**Date:** 2026-12-16 · **Status:** amended; accepted 2026-12-16, by the
integration review (IR-1, S6); built 2026-12-16 on `feat/state-model`,
corrected the same day after its review (findings 1 to 12), and again the
same day by the coordinator's decision on a record of none, its QEMU tests
booted here, stage 3 to confirm · **Amends:**
[0078](0078-the-tpm-anchored-minimum-version.md) (corrected: "In its place,
the last version marked good"); Q-399 (the kept places in the
early key's domain) · **Paragraphs:** §5, §7, §12b, §13 · **Amended by:**
[0250](0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md)
(systemd-pstore's directory no named gap any more);
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
(2026-12-25: a VM set's instance keeps no place); [0304](0304-the-boot-side-heals-itself.md) (2026-12-31: the
machine record's anchor, `0x01A7000A`, and the record of its begin,
`0x01A7000B`); [0406](0406-bluetooth-leaves-atomos-1-0.md) (2026-12-27:
BlueZ's bonds no kept place)

> **Amended 2026-12-27** by [decision 0406](0406-bluetooth-leaves-atomos-1-0.md)
> (the owner, D-20261227-1045): BlueZ's bonds, the kept place the amendment
> of 2026-12-21 added (`/var/lib/bluetooth`, `<pool>/atomos-bluetooth`),
> are gone with Bluetooth.

**Amended 2026-12-17 (coordinator, on the analysis of `fix/state-kiosk`), in "no tmpfiles rule":** systemd gives a `StateDirectory=` its owner only as the unit starts, and since Kea runs once per network (decision 0086) no Kea starts on a machine whose served networks' cards are all absent -- the flagship in QEMU -- so its place stayed root's and `storage:owned/var/lib/kea` and `state:outlived/var/lib/kea` failed. Each kept place's owner and mode are now also a `d` rule of `tmpfiles.d(5)`, `/etc/tmpfiles.d/atomos-state.conf`, written by the storage module from the model's own `Place` -- one source, nothing copied by hand -- and applied by `systemd-tmpfiles-setup.service` at every start after `local-fs.target`, before which each place's dataset is mounted (the early key's datasets are among the local filesystems): as systemd's own rule gives the journal's dataset its owner. The alternative, the two claims holding only once a Kea started, was not chosen: it would excuse a place that is wrong rather than make it right, and a place's owner is the image's property, not the hardware's. Still nothing lies between the dataset and the service.

**Amended 2026-12-20 (roadmap M7.5, [decision 0122](0122-the-journal-shipped-by-atomos-node.md)):** a third kept place, the journal shipper's cursor -- how far each of journald's files was shipped -- `/var/lib/atomos-node`, in `<pool>/atomos-node`, owned by the shipper's own account. It is kept only where the journal itself is kept on the pool, and shares the journal's fate otherwise: a cursor lost while the journal it counts in survived would ship the whole journal again at every start, and one kept while its journal was lost would skip what a new one holds.

**Amended 2026-12-21 ([decision 0250](0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md)), in "Named gaps":** systemd-pstore's crash records are no gap any more. They were moved out of the firmware's store at a start into `/var/lib/systemd/pstore`, in memory, and so lost at the next -- the evidence of a machine that crashes in a loop. systemd-pstore now writes each into the journal (`Storage=journal`) and keeps no copy, so its directory is listed as kept nowhere (`state::REBUILT`), and the record is where the journal is: on the pool every installed machine has (decision 0054), and shipped where the journal is shipped.

**Amended 2026-12-21 (roadmap M22.20, [decision 0226](0226-bluetooth-pairs-only-at-the-person-s-word.md)):** a fourth kept place, BlueZ's bonds -- every paired device's keys and the machine's own identity key -- `/var/lib/bluetooth`, in `<pool>/atomos-bluetooth`, root's, `0700`, where the `bluetooth` hardware category is named. A machine whose bonds were lost at every start would forget every headset and keyboard at each reboot, and an identity key made anew changes the machine's resolvable addresses for every peer; without a pool the place is in memory and the required warning `state-in-memory` says so ([measurement 0161](../measurements/0161-bluetoothd-confined.md)).

**Amended 2026-12-22 ([decision 0097](0097-the-velocity-brake.md), amended the same day), in the diagram:** the TPM's NV indices in the owner's `0x01A7` range are listed whole: beside the minimum's two, the velocity brake's ledger anchor, the counter `0x01A70003`, and the record of the count it was begun at, the ordinary index `0x01A70004` (`TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA`, `0x02040004`; not `TPMA_NV_ORDERLY`, so that it outlives a power cut). Both are anchored state, as the minimum's are: what a machine keeps in its TPM because nothing on its disks can hold it against a copy put back.

**Amended 2026-12-24 (roadmap M21.31, [decision 0245](0245-a-person-s-network-profiles.md); the coordinator's ruling on lane netvarlink1's review):** a fourth kept place, the atomos Network Manager's, `/var/lib/atomos-network-manager`, in `<pool>/atomos-network-manager`, owned by the service's account `atomos-network`, mode 0700: the persons' network profiles and what each learnt -- that a network takes WPA3's SAE alone, whose loss lets a twin of it offering a pre-shared key be joined again. Its reboot claim is the place's own outliving (`state:outlived/var/lib/atomos-network-manager`): a person forgets a profile as they please, so no content is held to. It is kept where the atomos Network Manager runs -- on no machine yet: its account and unit come with the preview that lays it (46-netimage), whose choice of subsystem the keeper then reads; the reconciler's own kept state joins the same place (netreconciler), one place for the service.

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155), in what it says of chrony and in the ways a place is reached:** chrony is in no image, and its row among the rebuilt (`/var/lib/chrony`, its NTS cookies and drift) is gone with it; the text below that names it stays as the record of 2026-12-16. A fourth kept place, the last time the clock was known synchronised -- systemd's `/var/lib/systemd/timesync`, its file `clock` an empty one whose modification time is that time, in `<pool>/atomos-timesync`, owned by the time service's account `atomos-time`, 16 MiB reserved -- on every machine with a pool. It is reached the second of two ways a place may be (`state::Reach`): not by `StateDirectory=`, whose mount systemd requires (`Reach::Required`, every place before it), but by `ReadWritePaths=-` and no `StateDirectory=` (`Reach::Optional`), so that the synchronising process neither waits for the dataset's mount nor requires it and is never kept from starting by a pool that did not import -- the reason this record gave for rebuilding chrony's place rather than keeping it holds, and is met this way instead. A start is better with it -- the clock raised to the time it last knew, where the real-time clock lost it -- and no worse without: the time service sets the clock from servers that prove who they are either way, and the image's date bounds it from below (Q-244). So the image's audit holds its unit to `ReadWritePaths=-` and no `StateDirectory=`, its loss in memory is said and not warned of (`state-in-memory` names the places a machine requires alone), and it alone makes no pool one the machine uses.

**Amended 2026-12-23 (block tonightrecords; the owner, voice, 2026-12-22 ~22:54, with the coordinator's assessment), in "What that protects, and what not":** foreign boot media are blocked where Microsoft's third-party UEFI CA is not in `db` ([Q-323](../QUESTIONS.md#settled) as changed): the machine's own option ROMs enrolled by their Authenticode hashes, read from the TPM event log (`EV_EFI_BOOT_SERVICES_DRIVER`), and Microsoft's third-party UEFI CA only where no hash can be had or a declared second system boots by it (the coordinator, 2026-12-23, on the block's review: a card's option ROM signed under the CA is the common case, for most discrete graphics, network and storage cards). Where the CA is gone, a shim-signed live stick does not start at all; where it stays -- no hash to be had, or a declared second system -- such a stick still starts and the sentence below holds as written. A card's firmware update then needs the set enrolled again. Either way the record's protection is unchanged -- another system measures another PCR 7 -- and the block bootkeysets builds the enrolment; until then every machine keeps Microsoft's certificates as before.

**Amended 2026-12-23 (roadmap M22.261, block scandimage; [decision 0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md)):** a sixth kept place, the keys of the scanners a person confirmed -- `/var/lib/atomos-scand`, the scan service's `StateDirectory=` holding its one file, `keys`, a line a scanner -- in `<pool>/atomos-scand`, owned by the service's own account `atomos-scand`, mode 0755 as systemd makes a state directory whose unit says none, with 16 MiB of room: at most 1024 lines of under 200 bytes, written beside itself and renamed. It is kept wherever the machine runs the scan service (`atomos_config::schema::desktop::scans`): a desktop, once the Desktop root takes the service, which it does not before the service's reach is held to the scanners found (roadmap M22.130; the coordinator, 2026-12-24). Its loss leaves a person unprotected as the others' does: a scanner whose key changed since it was confirmed is no longer refused as changed after a start but shown as one nobody confirmed, and a person asked again at every start learns to confirm whatever key is shown. It was a named gap until then (`state::GAPS`), and is one no more; so a desktop without a pool now has the place in memory, and its build says so and is held until that is acknowledged (`state-in-memory`), as every machine's with a place in memory is. Its reboot claim asks the place's own outliving alone (`content` none): a key has no moment until which it is to be there, and the claim's witness, beside the keys in the same dataset, is what outlives a start.
**Amended 2026-12-25 (roadmap M21.33, [decision 0363](0363-the-scheduled-pppoe-renewal-s-moment.md)):** no place of its own: what the atomos Network Manager's scheduled renewal learnt of each `PPPoE` line -- the provider's deadline, the row of its endings and the week's costs of the line's traffic, a file of about 20 KiB a network in `renewal/`, mode 0600 -- joins the Network Manager's place of the amendment of 2026-12-24, one place for the service, within its least room and on its terms: mode 0700, `StateDirectory=` (`Reach::Required`), its loss one a pool is declared for, the profiles' being. Lost alone, the deadline would be learnt again from the provider's cuts and the week from seven days, the line cut by its provider meanwhile as it would be without atomos. The place says the renewal's lines among what it holds and what its loss costs (`state::NETWORK`), and, as for the profiles, no machine keeps it until an image runs the manager.

**Amended 2026-12-23 (the coordinator's second ruling on the owner's decision D-20261223-0641-3; [decision 0078](0078-the-tpm-anchored-minimum-version.md) as amended that day, roadmap M9.76), in "No record, the minimum ahead":** the proof manifest is removed, and with it the "manifest still taken" that let a version pass with no record -- an update to its last day, or the proof of a build on the day it was signed. In its place: **where the record of the last proven version is lost and the minimum is ahead of the clock, a version whose own signed moment is at most 30 days old is admitted**, by the clock chrony set -- its `IMAGE_VERSION`, in the image Secure Boot and dm-verity verify; 30 days, `atomos_update::floor::RECENT`, the days an update's manifest is taken -- said as a warning that names the lost record; an older one is refused (`floor::Error::Unrecorded`). **Everywhere else the minimum and the record hold without exception**: a version of a day before the record fails at every start, and one below a minimum in force fails. The next update published for the machine whose inputs are of the last 30 days passes its trial and records itself again, so no machine is locked out while builds keep their inputs current -- one of older inputs, a lock kept unchanged for more than 30 days, fails its trial and is not taken until a build of newer inputs is published (the review of 2026-12-23: the writer does not yet refuse it before writing, so its trial is spent); a machine installed on a TPM whose counters ran ahead is admitted the same way for 30 days, and its first start marked good records the version. **What an attacker who can remove the record gains by it**: only the start of a signed version of the last 30 days -- nothing older, nothing unsigned. These are the versions an update still taken would have let through, since a version's moment, of its inputs, is never later than its release; removing the record needs the owner's authorization -- another system the firmware starts, or `TPM2_Clear` from the firmware's menu -- or a TPM that does not say it, and putting the minimum ahead needs what may open the TPM, as before. Where the text below speaks of a manifest still taken or of a build's proof, this replaces it.

**Amended 2026-12-24 (leasetruth, archreview-r25 R25-2), in "Context" and in the place's text:** the citation corrected. RFC 2131's section 4.2 is "DHCP server administrative controls" and says nothing of storage; the requirement is section 4's opening ("a database of allocated addresses and leases in local permanent storage") and section 3.1, step 4 ("commits the binding for the client to persistent storage"). The warning `state-in-memory` now also bounds the harm by the configuration atomos writes, read from it rather than measured: Kea probes no address before an offer, so a held address may be handed out again and shared until its holder next renews, up to half the twelve-hour lease. `state:outlived/var/lib/kea` holds each lease as its holder's -- the address and the card it was handed to -- read from Kea's files as Kea reads them back at a start (the hourly cleanup's `.completed`, or `.2` then `.1`, then the file; the last line of a lease being the lease), so a lease handed to another card after a reboot fails the claim as a lost one does -- also where the holder's lease is said ended and its address is another card's while the lease witnessed still ran -- and one given back, its address nobody's since, is not required after it. The project test's rebooted router (`neighbours`) is built on a pool; the other test routers restarted while a client holds a lease acknowledge the warning with a reason true of their own test.

**Amended 2026-12-25 ([decision 0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md), roadmap M5.121; the owner's F8, voice, 2026-12-20 about 02:50; research `stateless-ha.md` §4.7), for an instance of a VM set in atomos's own cluster:** an instance has no pool and keeps no place; what this record keeps for a machine is, in an instance, scratch by design or held elsewhere. The threat feeds are fetched at every start from the Management Server or the site's relay, which mirror them, and the instance reports ready only once they are loaded, so that it never serves without them -- the reason they are kept ("the resolver and firewall refuse nothing until the first fetch") holds no more. The time service's place is in memory, as it is on every machine without a pool, at no loss but a slower start. The journal shipper's cursor shares the journal's fate, as written above, and the journal is volatile and shipped (decision 0122). A router's DHCP leases are no instance's: a router is never one (decision 0128). The anchored state is held outside the instance, whose vTPM is gone with it: the minimum version by the orchestrator and the node's issuer ([decision 0078](0078-the-tpm-anchored-minimum-version.md) as amended), the velocity brake's acts counted where they take effect, the orchestrator, the CA and the Management Server ([decision 0097](0097-the-velocity-brake.md) as amended). So an instance's places in memory are no loss to acknowledge: how the image's audit tells them from a machine's with a place in memory (`state-in-memory`) is roadmap M11.2's to build.

**Superseded 2026-12-16 (owner, voice), in what it says of PostgreSQL:** the native PostgreSQL module is removed, and with it its dataset `<pool>/atomos-postgresql`; PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap M5.9).

**Amended 2026-12-23 (roadmap M24.61, the corecommands study's units strand, §3.3):** a fourth kept place, systemd's records of when each persistent calendar timer last fired, `/var/lib/systemd/timers` (`state::TIMERS`), in `<pool>/atomos-timers`, `root:root 755` as PID 1 makes the directory, 16 MiB of room, early-keyed as the other places are. In memory, no record outlived a start, so `Persistent=yes` made nothing up: a pool's scrub, trim and checks, the memory controllers' check and a backup missed while the machine was off waited for their next moment -- seen on an image of develop in QEMU (`made_up::a_scrub_missed_while_the_machine_was_off_runs_once_as_it_starts_and_no_more`, run before the change, the clock of each start set by the test: the scrub fired at its moment of 1 April 2027; the machine, off over the moments of 1 May and 1 June, started on 15 June with the records' directory on the root's overlay, a record PID 1 wrote of the start's own time, `LastTriggerUSec` empty, no run of the timer's, and its next moment 1 July; after the change, the same test: the records on `data/atomos-timers`, mounted 0.7 s before the timer started, the scrub made up once as the timer started, `LastTriggerUSec` that start's moment, the next 1 July -- and a third start an hour later ran nothing and kept the last trigger). systemd orders and requires every persistent timer after the mounts that hold the directory (its implicit `RequiresMountsFor=/var/lib/systemd/timers`, read in `systemctl show` on the image and in `systemd --test` by the modules' oracle), so no timer reads its record before the dataset is mounted -- and a pool that did not import keeps every persistent timer from starting, as it keeps every service whose place is on it ("A service whose place is not mounted does not start", below). That is kept rather than avoided as chrony's state is (below): what waits is upkeep alone, on a machine whose pool failure already took every kept place, while the clock would hold up everything after it; and a record kept in memory where the pool is missing would be a second path for one directory. The model now says what losing a place costs (`state::Loss`): the leases, the zones and the cursor are what a pool is declared for (`Loss::Holding`) -- a lease handed twice, a listed domain answered, the whole journal shipped again -- and hold the build where they are in memory (the cursor never is: it is kept only where the journal is); the timers' records cost the machine's upkeep alone (`Loss::Upkeep`). Every image runs a persistent calendar timer (the memory controllers' daily check), so the timers' records are a place of every machine; without a pool they are said as the build's decision and named in `state-in-memory` where another place raises it, but never raise it alone -- else every machine without a pool, a VM set's instances among them, would be held for a check that is only late (confirmed by the coordinator, 2026-12-23 20:20, on the review of M24.61). `atomos status` says it as one plain fact of the machine's, no warning and no new kind, once its model of items is built. And a pool declared with no dataset of its own is still refused as never mounted where the timers' records would be all it keeps. Beside the clock's saved time of the amendment of 2026-12-22 the two axes are apart: how a place is reached (`state::Reach`) and what its loss costs (`state::Loss`). The clock's saved time is `Reach::Optional` and `Loss::Upkeep`; the timers' records are `Reach::Required` and `Loss::Upkeep`. `state-in-memory` is raised by a place of `Loss::Holding` alone and names the places a machine requires, so the timers' records are named and the clock's saved time never is.

**Amended 2026-12-24 (foldp, the effect's `exhaustion:disk_fill` reds of train 3): the promise of every place's room was not kept until now.** A place keeps its room so that it still takes a write once the rest of the pool is full; at 16 MiB (the clock's saved time, the timers' records, the shipper's cursor, BlueZ's bonds) and 32 MiB (Kea's leases) it did not. On a keeper's pool filled from above (QEMU, 2026-12-24: size 1040187392, free 331 MB, which is the rooms not yet written and ZFS's 128 MiB reserve), `data/atomos-timers` with a reservation of 16777216 and 16429056 available by `zfs`, and `data/atomos-timesync` with 16412672, each refused a file of 4 KiB made, written and synced -- `dd: error writing ...: No space left on device`, the write after the make --, while `data/atomos-keyring` (64 MiB, 66777088 available) and `data/atomos-journal` (98300723 available) took it in every run; which of the small places refused moved from run to run. The reason is in OpenZFS 2.4.5, the version the images carry: a write on a full pool is charged its worst case against what is left of the dataset's reservation, not its size. Every buffer dirtied counts until its transaction group is synced at its size times 24 (`spa_asize_inflation`, `dmu_objset_willuse_space`), in each of the three groups in flight at once; a file made dirties a dnode block (16 KiB), the meta-dnode's five indirect blocks of 128 KiB and its directory's micro-ZAP block (at most 128 KiB) -- 784 KiB, 18.4 MiB in flight --, and each transaction reserves its holds times 24 again, two ZAPs and two bonus buffers for a make, 258 KiB, 6.05 MiB; what passes the reservation is asked of the parent (`dsl_dir_tempreserve_impl`), which on a full pool has nothing. So a place's room is `state::room(writers)`: 24 × (3 × 784 KiB + writers × 258 KiB), rounded up to a power of two -- 64 MiB for one writer at a time (`state::LEAST_ROOM`), which every place has today: PID 1, the synchronising process, the shipper, bluetoothd, and Kea, one for each network it hands addresses out on, whose room the machine's count sizes (`Config::writers`); the threat zones keep their 128 MiB, the runtime vault its 64 MiB for its one writer, the keyring. A place below its writers' room does not build (a check over `state::PLACES` as the crate is compiled). The journal's room is a tenth of the pool, at most 4 GiB, and now at least `LEAST_ROOM`. The least pool (`schema::vm::MINIMUM_POOL`, 512 MiB) still holds every room. A machine already installed takes the new rooms at its next boot on the new version: `atomos-pool-reserve-<pool>` sets them at every boot, and says where the pool has not the room left for one (`storage:reserved` fails then). The claim is the property: on an exactly full pool, every place written at once, one writer in each, twelve files made, written, synced and renamed in a row, half a second apart, across transaction groups; broken by every room made 16 MiB.

**Amended again 2026-12-24 (foldp, `exhaustion:disk_fill`'s journal reds on train 3's tops f47fe3b253 and e0bd81c7a4): the journal's room held neither of two loads, and both were real.** (1) *The journal at its limit.* journald fills a tenth of the filesystem it keeps the journal on, 4 GiB at most, where it is told no `SystemMaxUse=` (journald.conf(5) of the systemd atomos ships, 257.13); that filesystem's size is the dataset's referenced bytes and what is available to it (OpenZFS's `zfs_statvfs`), which the pool's size bounds. The reservation was a tenth of the pool, so a journal at its limit left a few MiB of it. Made on purpose in a guest (QEMU, a pool of 2080374784 bytes; journald: "max 166.3M"): the journal brought to 175030272 bytes of its 208037478 -- one round of journald's own lines, then a file in its dataset up to journald's figure, as journald's own lines reached it at about 50 KB/s --, the pool filled from above, 33007206 bytes available to the journal: journald's first rotation said "Failed to rotate .../system.journal: No space left on device", and a file of 4 KiB made there was refused nine times in ten, the pool's dirty bytes 0.7 to 1.3 MB a transaction group. (2) *A journal far from its limit.* On a keeper's pool of 1040187392 bytes the journal used 14774272 of its 104018739, 89244467 available, journald's "max 67.1M", and a file made there or renamed was refused all the same (`mv: cannot overwrite ...: No space left on device`, `dd: failed to open ...`), the claim asked again after its mend, twice on two tops: journald writes its files through `mmap`, and the kernel hands its dirty pages to ZFS in batches, each record dirtied charged whole, times 24, until its transaction group is synced (`dbuf_dirty`, `dmu_objset_willuse_space`); on a full pool every byte so in flight over the reservation is refused at the pool's root (`dsl_dir_tempreserve_impl`: the root's quota is the unreserved space, nil). Measured with a flood of journald's most (QEMU, 312 lines a second): the pool dirtied 14.6 to 27.4 MB in three transaction groups at OpenZFS's 128 KiB records, and 13.5 to 21.0 MB at 32, 16 and 8 KiB, each smaller record costing 22 to 99 % more of the disk after compression -- so the journal's records stay OpenZFS's own. So the journal's room is now what journald fills at most -- a tenth of the pool, 4 GiB at most -- and above it the room of journald's writes, a hundredth of the pool, at least 128 MiB and at most 512 MiB (`schema::journal::room`; the whole `schema::storage::journal_reservation`, which the unit setting it, the claim and the least pool read). The least, 128 MiB, is proven by runs: the claims' own load on a full pool -- every layer's attack and its logging and one rotation -- held at it 8 times of 8, five quiet and three beside four spinning processes, and dirtied 12298752 to 14035456 bytes in three transaction groups (QEMU, 2026-12-25; the pool's `ndirty` read from the group the load began in, the pool synced first, as OpenZFS writes a group's figure only once it is synced, `spa_txg_history_fini_io` -- a window without that group read 0 twice, and a reading below one 4 KiB block now fails the claim as measuring nothing); twice the worst, 28070912 bytes, is `schema::journal::DIRTIED`, above which the claim fails, so that a change that writes more is noticed and the rooms are proven anew. The margin, measured once (QEMU, 2026-12-25; the same load, one round quiet and one beside four spinning processes at each room): at 96 MiB both held, dirtying 13412864 and 13085184 bytes; at 64 MiB the quiet round was refused -- the journal took no file, 101582438 bytes available to it, 6178304 dirtied --, so the least room stands 32 MiB above the last that held and twice the one refused. The most, 512 MiB, held that load with a service logging 200 lines a second besides 3 times of 3 beside four spinning processes, on a pool of 2 GiB with the room set by hand, where 128 MiB refused a file made at the journal (161 MiB available). OpenZFS's model of the load -- every byte dirtied charged at 24 times, as if three groups were in flight at once -- says 1 GiB for it: measured to be loose by eight times (roadmap M19.64); only its term for one writer making files (`state::room(1)`) stays a bound, below which the least does not build. **Below a pool of about 50 GiB, a full pool with sustained logging at some hundred lines a second may lose lines for seconds, and the journal says how many**; from about 50 GiB on the journal holds that too, at 1 % of the pool at most. The claim brings the journal to journald's own figure before the pool is filled and has journald rotate once every place took its writes, each write held 20 s at most; broken by the journal's room without the room of its writes as the machine's pool gives it, every other place's left as it is. The least pool rises with it to 576 MiB (`schema::vm::MINIMUM_POOL`; what it keeps fits in 549 MiB). A machine already installed takes the new room at its next boot, as every room.

**Amended 2026-12-25 (landmends, item 3: the flagship's `exhaustion:disk_fill` dirtied 28647424 bytes, above `schema::journal::DIRTIED`, and the router's held while broken): the journal's room was sized for journald's files at 21 MiB, and journald makes them at 128 MiB on every pool of about 10 GiB and more.** The claim now says the pool's dirt by transaction group and what each dataset was written (`/proc/spl/kstat/zfs/<pool>/txgs`, `ndirty`; `objset-*`, `nwritten`): on the flagship's gateway two groups at the rotation dirtied 9.4 and 11.3 MB, the journal's dataset alone written. A file journald makes carries its data hash table, sized for the file at its most -- a sixteen-byte item for every 576 bytes (`journal_file_setup_data_hash_table`) -- zeroed at once through its mapping, and every rotation makes the system's file and each person's anew: 3.64 MB a file at 128 MiB. Measured on a pool of 12 GiB with the journal's least room of 128 MiB set (QEMU, 2026-12-25, eight rounds of the claims' load, five quiet and three beside four spinning processes): a rotation of three journals dirtied 14.30 MB in one group, the journal's dataset written 10.94 MB, charged 343 MB at 24 times against the 295 MB it had above what journald fills, and journald's new file was refused in 3 rounds of 8. **The mend is in the writer: journald's files are 16 MiB at most** (`SystemMaxFileSize=16M`, `schema::journal::FILE_MOST`; decision 0100 as amended the same day records the departure and its cost), and the least room is derived from them rather than measured alone: `schema::journal::rotated(journals)` = 24 × journals × (the table's records of 128 KiB and one more where it straddles them + what a file made dirties and holds, `state::MADE` and `state::HELD` + the archive's header, a record) -- 1810 KiB a file, 42.4 MiB charged; for the three journals a tested machine rotates at once (`TESTED_JOURNALS`: the system's and the two persons `journal:read_by_whom` writes as) 127.3 MiB, so `ROOM_LEAST` is 128 MiB. The model agrees with the measurements within 2 %: 4.77 MB modelled and 4.8 to 4.9 MB measured at 16 MiB, 14.6 MB and 14.30 MB at 128 MiB. The other limits of OpenZFS's leave it as it is: the charge of 24 is already the worst of three copies widened by parity and gang blocks (`spa_asize_inflation`), and the journal's dataset keeps one copy; the slop is kept below every dataset and the reservation taken above it (`schema::storage::reservable`); the pool's size sets journald's share beneath the room, and raises the room only by its hundredth; `zfs_dirty_data_max` bounds a group far above a rotation, and bounds no room. A machine rotates one file for each person it declares besides (`Config::journals`; no person can be added on a running machine -- its `/etc` is the image's, decision 0061, and the accounts module is the one writer of `/etc/passwd`), so the room is never less than `rotated` of its journals (`schema::journal::room(pool, journals)`; the reserve unit is told them, `journals:<pool>`; a gateway with one person keeps 177930240 bytes). Measured at 16 MiB (QEMU, 2026-12-25, a pool of 12 GiB, one processor): the claims' load held at the least room 8 times of 8, five quiet and three beside four spinning processes, and at 96 and 64 MiB set by hand, quiet and spinning, at 512 MiB with a service logging 200 lines a second, and at the least with it, 16 rounds of 16; the pool dirtied 8.1 to 11.1 MB in three groups, the journal's dataset written 0.2 to 2.7 MB. At journald's largest journal (QEMU, 2026-12-26, a pool of 42 GiB, eight processors, build16): the journal's most of 4 GiB, all of the pool but 3 GiB held by a reservation of the measurement's, the room set by hand to the least, 128 MiB -- the claims' load held 8 times of 8, five quiet and three beside 32 spinning processes, the pool dirtying 7.86 to 9.57 MB in three groups, journald rotating the one file it held open. The router's red was the claim's: it counted the system's archives alone, while journald had failed to make a person's file anew ("Failed to create new user journal: No space left on device"); the claim now holds that every journal file journald keeps open is there again under a new inode once it rotated, and any other gone from its name. Its breaker took away the room of journald's writes alone, and at 16 MiB the margin between the pool's tenth the dataset keeps and journald's own tenth of what it sees held a rotation by itself (the flagship's breaker run, 9.8 MB dirtied, held); it now leaves the journal's dataset what journald fills and nothing above it, its reservation journald's most. `schema::journal::DIRTIED` is now a measured tripwire, named as one: twice the worst the pool dirtied in three groups with journald's files at 16 MiB -- the router on a pool, 17622528 bytes, beside the flagship's gateway, 16324096, and the pairwise variant v1, 13424128 (QEMU, 2026-12-25, run P1 on a build machine at a load of about two per core), and the measurements' 8104448 to 11123712 (M3) -- so 35245056 bytes. One more figure speaks for it: before the cap a loaded v1 dirtied 28137472, above the former 28070912 (item 7's strand, the old code). What one rotation dirties is derived; the rest -- every other place's writes and OpenZFS's own metadata, spread over three groups -- only runs measure, and a change that writes more is noticed there. On a9472066df the flagship and v1 held every claim five times of five, side by side on five build machines at a load of 1.4 to 3.1 per core at their start, the flagship's `exhaustion:disk_fill` broken by the new breaker and caught, under the former 28070912; the router four times of the five, the fifth red on `exhaustion:thread_bomb` under load, which this change does not touch, its `exhaustion:disk_fill` held at 12506624. The tripwire was set after them.

**Amended 2026-12-27 (block standardsartefacts2, STD-STRUCT-27, roadmap M15.125): what a start writes beside the image is held where the model says, and claimed.** The model said where a service keeps state; it did not say where a start writes at all, and a first boot measured in QEMU (`a_virtual_machine_s_raw_disk_the_installer_wrote_boots`, develop cd29e401d4) wrote five paths beside `/var`: `/efi`, `/etc/.pwd.lock`, `/etc/.updated`, `/etc/ld.so.cache` and `/srv/work`. Now a start writes below `/var` (`state::WRITTEN`) and at the paths the model declares beside it, each with what writes it and why (`state::BESIDE_VAR`: `atomos-init`'s `/etc/machine-id`, `/etc/hostid`, and a class's device's `/etc/hostname` and `/etc/hosts`; and `/etc/.pwd.lock`, the account databases' lock, whose place `lckpwdf(3)` and systemd fix, which PID 1 takes as it makes the account of a unit with `DynamicUser=` -- the image's own empty file opened for writing, so copied into the layer, nothing written into it). Each of the five is mended at its cause: the ESP's mount point is a directory of the image's (the `identity` module lays `/efi`); a configured mount's place beside `/var` -- a pool's dataset at its `path`, a filesystem of `mounts` -- is a directory of the image's too, laid by the unit writer that writes its mount (`systemd::laid_place`), so that what a mount that failed lets be written into it is in the layer and breaks the claim, never a place declared with everything below it; the linker's cache and the update stamp -- written by `ldconfig.service` and `systemd-update-done.service`, each started because the image carried no `/etc/.updated` (`ConditionNeedsUpdate=`), as was `systemd-sysusers.service` -- are the image's caches' (block cachesonce, M15.102: the stamps laid at the build); and the account databases' lock, still copied up on the image with cachesonce's stamps (measured the same day on develop with train F's cachesonce stacked: the one path left, its entry made in the layer 6 s into the start, as `atomos-pool-reserve-data.service`, a dynamic user's, started), is the declared row above: its writer is PID 1 (`take_etc_passwd_lock`, which systemd 257's core library calls), its place fixed by the C library, and a start without it would need no unit of `DynamicUser=` -- a question for the owner, not a fault mended here. The desktop's, the router's and a cluster's member's tests' starts, measured the same way that day, wrote five kinds more: a person's home (`/home/ada/.config/dconf`, WirePlumber's state below `/home/ada/.local/state`), which is theirs to write and is declared from the configuration's people (`User::home`); the SSH host key, `/etc/ssh/ssh_host_ed25519_key` and its `.pub`, which `sshd-keygen.service` makes at the first start; and the connection table's `/etc/sysctl.d/81-atomos-connection-table.conf`, with `/etc/atomos/handshakes.nft` beside it, which `atomos-connection-table.service` writes; a member's kubeconfig, `/etc/rancher/k3s/k3s.yaml`, which k3s writes at every start where `k3s kubectl` reads it; and the `FlexVolume` directory `/usr/libexec/kubernetes/kubelet-plugins/volume/exec`, which the kubelet and the controller manager make at every start where it is not, mended at its cause: the `k3s` module names one below `/var` (`/var/lib/kubelet/volumeplugins`). The key, the table's files and the kubeconfig were declared rows with their writers until the next amendment moved each write to `/run`, never a place a start is meant to write, and left of the kubeconfig k3s's link. `atomos-init` shows the writable layer read-only at `/run/systemd/overlay-sysroot`, as systemd's volatile root does -- on a machine fitted for a test alone, so that on an image that ships no process reads through it what another wrote past its sandbox -- and the claim `state:written_where_declared` (level three, every machine, broken by its kind) holds every leaf the layer held as the test daemon started, before it asked anything -- a file, a link, a directory that holds nothing -- to those places, a test image's own parts, which it lists at `/usr/lib/atomos/test-parts`, set apart. A path a start must write elsewhere is a row of `BESIDE_VAR` with its reason, or a fault mended where it is written.

**Amended 2026-12-28 (block startwritesinrun, STD-STRUCT-27, roadmap M15.125): what a start's programs make they write under `/run`, and `BESIDE_VAR` holds the machine's identity, the account databases' lock and k3s's link alone.** The four writes in place the amendment above declared are each mended where they are written: three rows are gone, and the kubeconfig's is a link's. The SSH host key is made, opened from the TPM's seal and read for the host key agent in `/run/atomos-ssh-host-key` (`atomos_config::expectations::SSH_HOST_KEY_MADE`), root's alone, which systemd makes for each unit that writes it -- `sshd-keygen.service`'s drop-in, the units that open and seal it (`RuntimeDirectory=`, `0700`, kept until the machine stops) -- and `sshd` was already told only the public half the agent writes under `/run` (`HostKey`); `/etc/ssh` is no longer written, nor excused by the claim that no private key lies in the image (`hardening:no_private_keys`), and the claim that a kept key is gone from where it was made (`ssh:host_key_kept`) asks that directory. The connection table's size is written to `/run/sysctl.d/81-atomos-connection-table.conf`, which `systemd-sysctl` reads after the image's `80-atomos-connections.conf`, which now holds the least size on every machine (sysctl.d(5): the later name's value wins), and the SYN proxy's thresholds of the table in force to `/run/atomos-connection-table/handshakes.nft` -- of the least where the table was not sized, for the ports the image names in `/etc/atomos/handshakes.nft`, which nothing writes. The ruleset includes the image's file, whose limits for the least table each port's variable names (`define`), and then `/run/atomos-connection-table/*.nft`, a wildcard nftables takes as nothing where no file matches, whose limits the same variables are redefined to name (`redefine`; decision 0309's amendment of the same day): a start whose unit wrote no thresholds loads the ruleset with the least table's, and the failed unit is a finding of its own (the coordinator's ruling of 2026-12-28 on the review's finding that the include of one file failed closed). Both files are written whole or not at all by the one replacement (`atomos_syscall_process::replacement`, CONTRIBUTING.md 5d rule 52), under a name of its own no `*.nft` matches until the file is whole, in directories systemd makes the unit; the crash test at each of the replacement's steps is replacementonce's to add with its `fault-injection`. A cluster member's k3s writes the administrator's kubeconfig to `/run/k3s/k3s.yaml` (`write-kubeconfig`, `atomos_config::project::K3S_KUBECONFIG`), which every `k3s kubectl` of the module's, the claims' and the test daemon's names (`--kubeconfig`); k3s itself still links its default place, `/etc/rancher/k3s/k3s.yaml`, to the kubeconfig it is told to write, at every start and with no setting to leave it (v1.37.4+k3s1, `pkg/server/server.go`, `writeKubeConfig`, read in its source; measured on a cluster's member the same day, the one path the start wrote beside the rows), so the row stays, a link's: the administrator's key is under `/run`, and what is beside it is a name. Refusing the link by k3s's sandbox would hold the path but have k3s log an error at every start; the coordinator ruled the same day that the row stays as declared, and says that a setting of k3s's that leaves the link out would end it. The test daemon's rule that an empty directory of the image's above a declared path was no write (develop 2fe55602642), whose one case was the SSH host key's `/etc/ssh`, is taken away with it. `state:written_where_declared` holds each start to the six rows that remain.

**Amended 2026-12-30 (the coordinator's K7 (a), D-20261230-0806-14, and its confirmation for the device vault, D-20261230-0900; his ruling of archreview-r141 R141-2 (a), D-20261230-0913-2; roadmap M10.24), in "Backed up with the pool":** a place is no longer backed up with its pool. What counters, seals and the places of the machine's state hold is never sent to a hub, from any pool: a copy taken back would roll that state back -- the clock's last synchronised time, the bonds, the scanners' pins -- which is an attack, and a machine made anew makes its own. The device vault is never sent either. The journal is sent as before, a cluster member's k3s dataset until a cluster is shown to come back whole without it, and what a service of the project's keeps with the datasets the configuration declares. The backup's list of a pool is `Config::backed_up`, which decides it by the kind of each place (`Kept`) in one place. The paragraph below stands as the record of 2026-12-16; its zones' churn no longer reaches a backup, as no place is snapshotted for one.

**Amended 2026-12-30 (roadmap M6.36, block storekey; [decision 0316](0316-a-person-s-credentials.md) point 4 as amended that day, D-20261230-0108-4; the coordinator, 2026-12-30):** a tenth kept place, every person's one record on the machine and the machine's naming key -- `/var/lib/atomos-persons` (`state::PERSONS`), in `<pool>/atomos-persons`, the login daemon's, mode 0700, the least room a place keeps; where the machine has no pool, the same path on its own disk. Each record holds a person's R sealed under their password and this TPM, from which their store key and their files' key derive; a backup of it restored onto another machine opens none of it. Its loss locks every person's store at every start, so it is what a pool is declared for (`Loss::Holding`). It is kept on no machine until the login daemon runs as a unit of its own, whose wiring lays it (roadmap M22.16), as the Network Manager's place waits for its unit; its reboot claim comes with that unit, and asks the place's own outliving (`content` none).

**Amended 2026-12-30 (block routerfirst, the coordinator's K3 of 2026-12-30 and its ruling (C) of 14:55, D-20261230-0055, decisions-r36 R36-2; roadmap M5.284), in when the device vault is placed:** the device vault (`<pool>/atomos-keyring` at `/var/lib/atomos-keyring/vault`, decision 0033) is placed on its pool's event, never at the keyring's start: the keyring answers the vault the image carries from its start and waits for no mount of the device vault, and places the device vault at the first question of `atomos-device-vault-record.service` or of the device vault's gate, `atomos-device-vault-kept.service`, each ordered after the job of its mount and wanting it -- mounted, or failed with the pool's import. On its pool it is opened where it then is; where its pool did not appear it is refused as not open (`keyring-device-vault-not-open`), never made anew in memory in its place: nothing is placed, the keyring says so on the console and in the journal, and what keeps or is given what it holds is held by the gate -- the SSH host key's maker and agent, so `sshd` with them -- so that no start makes a new SSH host key where one was ever kept, whatever fails (D-20261230-0055; R36-2, the review's option (a)). Such a router has no SSH to be mended from afar until its pool is back; where a host key lives so that a router with a dead data disk keeps it is the owner's question hk-1, and until he answers it no key is made. Before the placement nothing the device vault would hold is given or kept, a router pair member's certificate not issued at this start among it, and Kea's pair units are ordered after the gate, which keeps their effective order after the device vault's mount; nothing else of Kea moves. The keyring's unit still follows systemd's tmpfiles, after the local filesystems, while NetworkManager and its bus are there (ruling (C): they stay until atomos's own network manager replaces them, M21.27). "A service whose place is not mounted does not start" stands, Kea's own units after their place's mount as before (M21.41 takes DHCP over), and a router that lost its pool serves addresses from memory only once 47-dhcpserver's item 3, as amended by simpler-r24-2, has landed -- until then it stays as today.

**Amended 2026-12-31 (roadmap M5.30, the lane sitesgroup; [decision 0081](0081-the-site-switch-by-majority.md) as amended 2026-12-31):** an eleventh kept place, the sites' agreement member's -- etcd's data, the group's log and voter set, and beside them the record of the TPM count they are anchored at -- `/var/lib/atomos-sites-member`, in `<pool>/atomos-sites-member`, owned by the member's account `atomos-sites-member`, a GiB of room for etcd's write-ahead log of 64 MiB files made whole before they are written, reached by `StateDirectory=` (`state::SITES_MEMBER`, `Keeper::SitesMember`): kept on every machine that holds a seat of its project's group, and on no other. And two TPM indices of the member's anchor (`0x01A7000E`, a counter, and `0x01A7000F`, the count it was begun at), held by the one holder of every anchor (`atomos_tpm::anchor`), in the table below -- defined on a machine that holds a seat alone (`NvIndex::SEAT`, `atomos_tpm::nv::seated`), never among the indices Setup defines on every machine (`NvIndex::ALL`; simpler-r55 E1). The anchor binds counts, not content: a copy of the place taken within one boot is not told from the place by it, as the brake ledger's is not.

**Amended 2026-12-31 (roadmap M6.27, M6.36, block 38-personwait; D-20261230-0939 as amended that day on the coordinator's word, coretech-r121 B-1; [decision 0270](0270-one-password-policy-enforced-through-the-login-daemon.md)'s throttle as amended that day):** an eleventh kept place, the login daemon's attempts -- `/var/lib/atomos-login` (`state::ATTEMPTS`), in `<pool>/atomos-login`, the daemon's own account's, mode 0700, its two files 0600, the least room a place keeps: the throttle's line of each account's sign-ins and its line of tries at the TPM. It is no part of the persons' place, which holds sealed records alone, while these files are read as they are. Its loss gives every account its free tries again -- at the TPM too, whose count no start resets --, so it is what a pool is declared for (`Loss::Holding`); a file of it that cannot be read makes every account wait the longest wait, and an older copy put back buys nothing past the TPM's own count. The keeper the persons' place had, the login daemon, keeps both (`Keeper::Login`, the name `Persons` before). Like the persons' place it is kept on no machine until the login daemon runs as a unit of its own (roadmap M22.16), and its reboot claim comes with that unit.

**Amended 2026-12-31 (roadmap M19.80, block homesinmemory; the owner's D-20261229-1348; the coordinator's ruling D-20261231-0841-2 of 2026-12-31 08:41, by the owner's general rule Q-172: a configuration without persistence that makes no sense is warned of, never refused), in "In memory, by design":** a desktop machine without a pool may keep its people's homes in memory, and such a desktop is never refused for it; beside its places the model names the homes of the people a desktop is for (`Config::homes`, each person of `desktop.users` at `/home/<account>`). A home is no place -- no `/var/lib` path, no unit, no dataset of this model's: on a pool it lies in a dataset of the pool at the home or above it -- but its loss is the kind a pool is declared for, as a lease's is: everything its person saved, which no image makes again ("a person's home therefore lies on a pool, never on a plain mount"). So on a machine without a pool `state-in-memory` names each home by its account, with what its person loses and the writable layer's share of the memory it is held to meanwhile (`state::UPPER_SHARE`, `atomos.upper_size`), and holds the build until the machine has a pool or the configuration acknowledges it -- a classroom's or a lending laptop that starts clean; it is raised where the machine keeps a place a pool is declared for, or has a desktop. With the homes the person records lie in memory too (the state model's persons' place, `/var/lib/atomos-persons`), so every sign-in after a start is a person's first on the machine: a person of Identity signs in only while Identity is in reach (D-20261231-0841-3), and a local person's record is made anew at their next sign-in; the warning says so where it names the homes. The persistence decision and the risk analysis's `data` factor name the same homes, the latter weighing them nothing: a home in memory outlives no start, so no backup is asked of it. A pooled desktop whose home lies on no dataset is not raised here: it is 04-homefolder's (M6.39's open item H1), which will derive the home's dataset on every machine with a state pool; until then such a desktop keeps its homes in memory unwarned.

**Completed 2026-12-17 (stage 3's finding K at `bfa79853`):** the kiosk's
state directory, `/var/lib/atomos-kiosk`, was in no list, and every image
with a kiosk was refused by the audit; it is rebuilt (below). The fault reached
stage 3 because no image stage 2 builds has a kiosk, so the audit's rule is
now also asked, in process, of the units every module writes ("Held before
an image is built", below).

## Context

atomos boots a verified root -- a squashfs under dm-verity -- with a writable
layer in memory over it (`atomos-init`, step 5). Whatever a service writes
under `/var` lands in that layer, and is gone at the next start, unless a
dataset is mounted there. Three were: the journal's, the runtime vault's and
PostgreSQL's. Everything else a service keeps was lost at every reboot, and
nothing said so:

- **Kea's leases**, `/var/lib/kea`. After a reboot Kea knows no lease it
  handed out, and may hand an address a client still holds to another --
  RFC 2131 has a server keep its leases "in local permanent storage"
  (section 4, its opening) and commit each binding "to persistent storage"
  before it acknowledges it (section 3.1, step 4) for exactly this.
- **The threat feeds' zones and lists**, `/var/lib/atomos-feeds` (decisions
  0089 and 0092). After a reboot the resolver refuses nothing a feed lists,
  and the firewall drops nothing a list names, until the first fetch
  succeeds, and nothing at all while a feed's server is unreachable or
  limits its rate -- although a version was believed for days before.
- **chrony's NTS cookies and drift**, `/var/lib/chrony`.
- **The record of the last version marked good**,
  `/var/lib/atomos-update-floor/proven` (decision 0078, the third review).
  The record exists for one case: a TPM whose counter was counted ahead of
  the clock, where the minimum is not enforced and a version is held to the
  record in its place. Lost at every start, and a missing file read as "no
  record", the check held a rollback from the boot menu to nothing from the
  first reboot on. Decision 0078 said "`/var` is in the vault"; it was not.

Each was decided on its own, by whoever wrote the service, and the defect
came from the gap between them: nobody owned the question "what outlives a
start". The integration review asked for one model, written once and
derived for every unit.

## Decision

**Every state directory a unit of an image names is of one of three
classes, written once in `atomos_config::state` and derived per machine and
per unit; the image's audit refuses a unit whose state directory is none,
and holds each kept place's unit to the owner and mode the model writes.**

```text
  a machine with a pool                          every machine
  ┌──────────────────────────────────────────┐   ┌──────────────────────────┐
  │ /            squashfs, dm-verity, ro     │   │ TPM NV                   │
  │ /var/...     writable layer, in memory   │   │  0x01A70001  counter:    │
  │   rebuilt:   chrony, backlight, ...      │   │   the minimum version    │
  │ /var/lib/kea            <pool>/atomos-kea│   │  0x01A70002  record:     │
  │ /var/lib/atomos-feeds                  │   │   the last version       │
  │                     <pool>/atomos-feeds│   │   proven, written under  │
  │ /var/lib/postgresql <pool>/atomos-       │   │   PCR 7 alone            │
  │                               postgresql │   │  0x01A70003  counter:    │
  └──────────────────────────────────────────┘   │   the velocity brake's   │
                                                 │   ledger anchor (0097)   │
                                                 │  0x01A70004  record:     │
                                                 │   the count it was begun │
                                                 │   at; own empty auth,    │
                                                 │   no DA, not orderly     │
                                                 │  0x01A70009  record:     │
                                                 │   the latest time the    │
                                                 │   machine vouches for    │
                                                 │   (0207); as 0x01A70004  │
                                                 │  0x01A7000A  counter:    │
                                                 │   the machine record's   │
                                                 │   anchor (0304)          │
                                                 │  0x01A7000B  record:     │
                                                 │   the count it was begun │
                                                 │   at, as 0x01A70004      │
                                                 └──────────────────────────┘
  without a pool: the kept places in the writable layer, lost at every start,
  and the build refuses until that is acknowledged (state-in-memory)
```

### Kept, on a machine with a pool

- **Each place a dataset of its own on the first pool**, named with a
  hyphen as no declared dataset can be -- `<pool>/atomos-kea`,
  `<pool>/atomos-feeds` -- and **mounted at the path the service and its
  package know**, `/var/lib/kea` and `/var/lib/atomos-feeds`, as
  PostgreSQL's databases are (`<pool>/atomos-postgresql`, Q-141): `noexec`,
  with its service's owner at its root and room of its own as a ZFS
  `reservation` (Q-287) -- 32 MiB for the leases, 128 MiB for the zones,
  each written beside itself and renamed. No program is told another path,
  and nothing lies between the dataset and the service: no bind (its
  owner and mode a tmpfiles rule as well, amended 2026-12-17 above).
  systemd orders a unit after the mounts its
  `StateDirectory=` is on and requires them (seen in `systemd --test`, the
  modules' oracle), and gives the directory the unit's owner and mode at
  each start; the audit holds the unit's `User=`, `Group=` and
  `StateDirectoryMode=` to what `Place` says, read from Debian's own unit.
- **In the early key's encryption domain** on an encrypted pool: Kea and
  the threat fetcher hold no secret of the vault's and do not wait for it.
  This amends Q-399, which gave the early key the runtime vault's and the
  journal's datasets alone.
- **Backed up with the pool**, as every dataset of it is. The zones are
  fetched again in a quarter of an hour and change as often, so backing
  them up is snapshot churn; and a ZFS `reservation`, unlike a
  `refreservation`, counts the dataset's snapshots, so once backups keep
  them, the zones' churn eats into the room reserved for them. A place to
  be left out of backups gets `never_snapshotted` as a dataset of its own
  can -- the sealing key's way -- once one needs it; none does yet.
  *(Amended 2026-12-22: `never_snapshotted` went with the journal's
  sealing key, Q-439 as amended; a place to be left out of backups makes
  that list anew.)*
- **A place is kept only where losing it leaves somebody unprotected** --
  a lease another client is handed, a listed domain answered. What a service
  makes again at its next start is **rebuilt**, kept nowhere, and listed
  with why (`state::REBUILT`): the lease names Unbound is told, systemd's
  backlight, rfkill, linger and network directories, capsules, a desktop's
  services, the kiosk browser's profile and cache -- and chrony's cookies and
  drift. The kiosk's is rebuilt by intent, not for want of a pool: it is a
  file system in memory of its own on every machine (Q-229, the claim
  `kiosk:kept`), so that every start shows the page from a clean profile and
  nothing a passer-by left in the browser -- a session, a cookie, what a form
  remembered -- outlives it. chrony's are rebuilt because
  a kept place is a hard dependency: systemd requires the mount a
  `StateDirectory=` is on, so a pool that did not import would keep chrony
  from starting at all, and the floor's check, TLS and the updater stand on
  the clock. Rebuilding costs one NTS key exchange per server at every start
  (measurement 0065).
- **Named gaps** (`state::GAPS`): what is lost at every start today though
  it should not be, and is no place yet -- NetworkManager's secret
  key; systemd's random seed; systemd's credential host key; and the state
  directory of each service the operator declares (`services:`),
  `/var/lib/<name>`, which no list can name: its unit carries the mark
  `X-AtomosOperatorService=<name>`, and the audit takes its own directory,
  beside its own unit, as this gap -- its data on a dataset is M3.22's next
  slice (found when this decision met decision 0092's narrowed page). The
  audit knows them by name, so that a unit naming one passes and the list is
  the record of what is left. The audit sees `StateDirectory=` alone: a package
  that writes under `/var/lib` without naming it -- NetworkManager, the
  random seed's and the credential key's writers -- is invisible to it, and
  the gaps list is how they are known.
- **A service whose place is not mounted does not start.** A pool that did
  not import keeps Kea and the fetcher down rather than starting them over an
  empty place in memory that would hide, and then lose, what the pool keeps
  -- consistent with every other service whose data is on the pool, and
  loud: the pool's own claims fail. ~~(An early key that does not open halts
  the machine, Q-399, so it is no case of its own.)~~ **Amended 2026-12-30**
  (block unsealeddegraded, citing Q-499; [decision 0152](0152-layer-isolation.md)
  §7 as amended that day): a pool imported whose key does not open at this
  start is a case of its own. Its datasets' mounts are skipped, the act that
  loads its key not started, and no service starts on an empty tree in
  place of a person's or a service's data (D-20261225-0413-3): every unit
  that cannot run without a path on a dataset a key opens -- the early key's
  or the vault's, a state place's unit and a unit atomos writes alike -- is
  skipped where that dataset is not mounted (`ConditionPathIsMountPoint=`,
  the unit module's one rule; the coordinator's ruling of 2026-12-30 22:13).
  The exceptions are Kea and the threat feeds' fetcher, which Q-499 keeps
  running without the vault's secrets: they start on what lies beneath --
  the root's writable layer, memory -- for that start alone, as the clock's
  place and the timers' records are, and the journal stays in `/run`.
  Nothing of the pool is mounted that boot to hide what they write, what
  the pool keeps is there again at the next start whose key opens, and the
  alarm says the price.

### In memory, by design, on a machine without a pool

The same places, in the writable layer, lost at every start. The build says
so as a decision, and the warning `state-in-memory` names each place with
what its loss leaves unprotected. It holds the build wherever a machine
keeps any place ([decision 0154](0154-one-taxonomy-of-findings.md), which
ended the risk analysis's weighing of it): the build stops until a pool keeps them or the
configuration acknowledges it with why -- the severity rule of 2026-12-16,
that a security warning stops the build until it is fixed or acknowledged. A
test bench, or a router whose clients hold static addresses, acknowledges
it. The pool recommendation the risk analysis gave before is gone: the
warning says it.

### Anchored, where no pool may be

The last version marked good is no place of this model: it has
to outlive a start on every machine that takes updates, with a pool or
without. It is kept in the TPM, beside the minimum's counter:

- **An ordinary NV index, `0x01A70002`, written under PCR 7 alone**:
  `TPMA_NV_POLICYWRITE|AUTHREAD|NO_DA`, its write policy
  `TPM2_PolicyPCR` over PCR 7 of the SHA-256 bank as the start that defines
  it measured it -- the Secure Boot state and the authorities that verified
  what the firmware started -- eight bytes: the day of the version, counted
  as the counter counts one; nought, which no version is of, is no record.
  Read by its own empty authorization, and by its Name, which binds the
  policy: an index of its
  attributes under another policy is **written under another Secure Boot
  state**, and trusted by nothing. Not a second counter: a counter defined
  starts above every count any counter of the TPM ever had.
- **What that protects, and what not.** Another system the firmware starts
  -- a shim-signed live stick under Microsoft's third-party UEFI CA, which
  Q-323 as changed on 2026-12-22 keeps in db only where no option ROM's
  own hash can be had or a declared second system needs it (decided, not
  built: the block bootkeysets), or anything with Secure Boot off --
  measures another PCR 7, and can neither write the record nor make one atomos trusts. It can still
  **take the record away** and **pump the counter**: both are the owner's,
  whose authorization stays empty (decision 0078), and `TPM2_Clear` from the
  firmware's menu does the same. A record taken away, or one of no
  version, holds a version closed (below).
- **A write cut short** (amended 2026-12-26, foldtraind): the raise's unit
  is stopped by `SIGKILL`, as every unit whose commands each run the first
  process of a PID namespace of its own is ([measurement
  0358](../measurements/0358-a-stop-the-kernel-never-delivers.md): systemd
  waits for such a process at a stop in some boots and kills it at once in
  others, whatever the stop signal), so a halt or a shutdown may cut its
  commands as a power cut does. A record already there is replaced by one
  `TPM2_NV_Write` into the same index, never taken away and defined anew,
  and a command the TPM was handed is carried out whole: a cut leaves the
  record before or the new one, never none. Only a first record, or one
  written under another Secure Boot state -- trusted by nothing already --
  is defined before it is written: a cut between leaves an index defined
  and never written, which is no record, as before it, and the next start
  marked good writes it. The start says the record is written (`... is
  recorded as the last version marked good ...`) once it has
  read it back from the TPM, never before.
  Root on any atomos start -- the same PCR 7, an older signed version among
  them -- can write it; that is 0078's residual risk of root, unchanged. A
  `dbx` update changes PCR 7: the next version marked good finds the record
  written under another state and writes it again (the index taken away and
  defined anew under this start's policy), so the record holds again after
  one start marked good. (Amended 2026-12-26: no longer -- nothing at run
  time takes an index away or defines one; the record of another state is
  said and left, and a version held to the minimum alone, until the block
  dbxappend gives the record a policy a `dbx` update does not change.) Whether the owner authorization should be set and
  sealed to PCR 7, or `TPM2_ClearControl` used, so that another system can
  neither take it away nor pump the counter, is a product question, open,
  as it changes 0078's stance.
- **Written by the raise alone, and only with a version's day; a record of
  no version is no record.** The first build of this decision had the unit
  that reads the minimum define the record and write it as none before the
  counter's first count, and let none pass while the minimum was ahead, so
  as not to lock a new machine out. That was open: another system, with
  the owner's empty authorization, takes the counter and the record away
  and pumps another counter ahead; the next start of atomos -- an older
  signed version among them -- finds the counter never counted, made the
  record as none, defined the counter ahead, and none let it pass. A TPM
  gives a machine's first start and that start the same state, so nothing
  at the start can tell them apart. So (the coordinator's decision of
  2026-12-16) the unit that reads the minimum never makes the record, and
  none at its handle, an index defined and never written, and one written
  as none (`Lost::Absent`, `Lost::Empty`) are each lost, held exactly as
  a record taken away is.
- **Read as the counter is, in its loop of tries.** What the TPM said is
  told apart: an index there under this start's policy (the record, or
  one of no version, `Lost::Empty`), an index under another
  (`Lost::Unbound`), **no index** (`Lost::Absent`, the TPM's own list says
  so), and **no answer** -- a refusal, another program's index at the
  handle, another size (`Lost::Unread`, said with the TPM's cause). A
  record not read is never taken for one taken away, and is never written:
  `floor record` writes only a record it read, or an index the TPM says is
  not there, and the raise's commands write only the index they read as the
  record or defined themselves.
- **Held at every start** (`floor::held`): a version of a day before the
  record fails the check of the boot's assessment whatever the minimum --
  the record is written before the counter, so it is ahead of a counter
  whose raise the TPM refused. One on trial falls back; one chosen by hand
  from the boot menu is said, at the critical priority, and raises nothing,
  as the raise requires the check that failed (decision 0078).
- **No record, the minimum ahead: closed, but no lock out.** With the
  record lost in any of its ways and the minimum ahead of the clock, a
  version passes only where the manifest beside its UKI is **signed by an
  administrator for this machine and still taken**, judged by the clock
  chrony set, and records itself once it is marked good (amended
  2026-12-27: where an index of the record's is there to write; one
  missing stays missing, as nothing at run time defines it):
  - **an update**, `atomos publish`'s (decision 0098), to the day it expires, thirty days
    after its release (decision 0078): so the next update published for
    the machine passes its trial and writes the record again;
  - **the proof of a build an installation laid, on the day it was
    signed**, where its version was built that day or the day before -- a
    build spanning midnight: so the first start of a machine installed
    the day its build was signed records the version it was installed
    with, even on a TPM whose counters ran ahead before atomos defined its
    own. This is how the installation writes the installed version's day
    into the record (the coordinator's decision of 2026-12-16): the
    installer runs on another machine and cannot reach this one's TPM
    (decision 0078), so the proof it lays carries the version, and the
    first start marked good writes it.

  The proof of an earlier build does not pass, nor an update past its day:
  so a rollback from the boot menu to an older version is refused. A
  machine installed on a TPM whose counters ran ahead and first started
  on a later day than its build was signed is held closed -- said on every
  start, raising nothing -- until its first update, which records itself.
  **The residual risk**, all of it: a version whose manifest is still
  taken -- a release within its thirty days, or a build on the day it was
  signed -- started with the record lost and the counter ahead of the
  clock. Losing the record needs the owner's authorization -- another
  system the firmware starts, or `TPM2_Clear` from the firmware's menu --
  or a refusal of the TPM to say it; putting the counter ahead needs what
  may open the TPM; and root on any start of atomos may write the record
  itself, decision 0078's residual risk of root.
  *Amended 2026-12-23* (above): no manifest lies beside a UKI any more; a
  version passes here where its own signed moment is at most 30 days old,
  and the residual risk is the start of a signed version of those 30
  days.
- **Raised first.** Once a version is marked good, `atomos-update floor
  record` leaves its day where it is later than the record, or the record
  is lost -- none there, none written, or written under another state --
  and the raise's unit
  writes it -- under this start's policy, read back -- before it raises the
  counter. A refusal is tried for five minutes and then said as a warning:
  the version is held to the record before it, and the next start writes it.

There is **no fallback on the ESP**. A TPM is mandatory (Q-343, Q-405): a
machine without one has no minimum, and its floor unit fails. And the ESP
is what an attacker who can take the record away can rewrite as well.

**The TPM's indices of atomos**, each defined by atomos Setup as it
installs the machine (amended 2026-12-26, below), none `TPMA_NV_ORDERLY` -- an orderly index may lose what was written
since the last orderly shutdown, which a power cut is not:

| Index | In the code | Kind, attributes | What it keeps | Decision |
|---|---|---|---|---|
| `0x01A70001` | `NvIndex::Minimum` | counter, `AUTHWRITE\|COUNTER\|AUTHREAD\|NO_DA` | the minimum version | 0078 |
| `0x01A70002` | `NvIndex::Proven` | ordinary, eight bytes, `POLICYWRITE\|AUTHREAD\|NO_DA`, written under PCR 7 | the last version marked good | this record |
| `0x01A70003` | `NvIndex::LedgerAnchor` | counter, as `0x01A70001` | the brake ledger's anchor | [0097](0097-the-velocity-brake.md) |
| `0x01A70004` | `NvIndex::AnchorBegun` | ordinary, `AUTHWRITE\|AUTHREAD\|NO_DA` | the count the brake's ledger was begun at | [0097](0097-the-velocity-brake.md) |
| `0x01A70009` | `NvIndex::Vouched` | ordinary, `AUTHWRITE\|AUTHREAD\|NO_DA` | the latest time the machine vouches for, in seconds since 1970 | [0207](0207-the-time-service.md) |
| `0x01A7000A` | `NvIndex::RecordAnchor` | counter, as `0x01A70001` | the machine record's anchor | [0304](0304-the-boot-side-heals-itself.md) |
| `0x01A7000B` | `NvIndex::RecordBegun` | ordinary, as `0x01A70004` | the count the machine record's anchor was begun at | [0304](0304-the-boot-side-heals-itself.md) |
| `0x01A7000E` | `NvIndex::MemberAnchor` | counter, as `0x01A70001` | the sites' agreement member's anchor: how often its etcd state was kept past a start | [0081](0081-the-site-switch-by-majority.md) |
| `0x01A7000F` | `NvIndex::MemberBegun` | ordinary, `AUTHWRITE\|AUTHREAD\|NO_DA` | the count the member's anchor was begun at | [0081](0081-the-site-switch-by-majority.md) |
| `0x01A70010` | `NvIndex::PersonsAnchor` | counter, as `0x01A70001` | the persons' records' anchor: how far their manifest has come | [0316](0316-a-person-s-credentials.md) |
| `0x01A70011` | `NvIndex::PersonsBegun` | ordinary, `AUTHWRITE\|AUTHREAD\|NO_DA` | the count the persons' records' anchor was begun at | [0316](0316-a-person-s-credentials.md) |
| `0x01A70012` | `NvIndex::DeviceVaultAnchor` | counter, as `0x01A70001` | the device vault's anchor: how far its file has come | [0019](0019-the-vault-sealed-whole.md) |
| `0x01A70013` | `NvIndex::DeviceVaultBegun` | ordinary, `AUTHWRITE\|AUTHREAD\|NO_DA` | the count the device vault's anchor was begun at | [0019](0019-the-vault-sealed-whole.md) |

No index takes `0x01A70005` to `0x01A70008`, `0x01A7000C` or
`0x01A7000D`: the vault's former mark (below), which a TPM laid before may
still hold, and the handles the blocks sealermoment (`0x01A70006`,
coretech-r61 P3), sealroot (`0x01A70007` and `0x01A70008`, coretech-r64,
and its gate `0x01A7000C`, the coordinator's reservation of 2026-12-29
23:04) and tpmservicecore (`0x01A7000D`, D-20261230-0516-8) claim before
they land. The code names them, with whose each is, as
`atomos_cryptography::tpm_policy::nv::Reserved`; an index at one reds the
test of `NvIndex::ALL`, and a block that lands its index moves the handle
from there into `NvIndex`.

Amended 2026-12-26 (roadmap M18.4, the block tpmnv; archreview-r8 R8-6,
archreview-r35 R35-2): the table is one type in the code,
`atomos_cryptography::tpm_policy::nv::NvIndex`, a `#[repr(u32)]` enum whose
discriminant is each index's handle -- the compiler refuses a handle given
twice (E0081), the collision a constant per crate once hid (R8-1) -- with
each index's attributes, size and Name beside it. It links no TPM library,
so that the configuration's claims, the image's facts and `atomos-tpm`,
which acts on the TPM, read the same definition (amended 2026-12-31, the
coordinator's ruling of 09:13 on coretech-r81 S-1 and K-3: it stands in the
pure module `atomos_cryptography::tpm_policy`, outside the feature `tpm`,
beside the one reckoner of policy digests, so that the TPM's binding names
it too; the crate `atomos-tpm-model` that held it is gone); `atomos-tpm`
asks nothing of an index before its Name, which its attributes and its
write policy make, is the one this table gives it. Each is defined by
atomos Setup, under the owner hierarchy by the authorization it holds as it
installs the machine, in one function (`atomos_tpm::nv::provision`), which
counts the minimum to the installed version's day and writes the record
where PCR 7 already holds the machine's own; nothing at run time defines,
takes away or replaces an index -- one missing is said as not defined, and
the check fails closed (D-20261223-0423-2). The record's write policy stays
`PolicyPCR` over PCR 7 by value. Setup's own branch beside it -- the
`PolicyOR` with `PolicySecret` of the owner hierarchy, which the TPM needs
where Setup's boot is not the one it installs for -- comes with the owner
authorization Setup sets and escrows (roadmap M4.64): with the owner's
authorization empty, as it is until then, any system the firmware starts
would satisfy that branch and write the record lower, which `PolicyPCR`
alone keeps it from. Until then a machine Setup installs has its record
written by its first start marked good. An index of the record's shape
under another policy -- another system's, or atomos's own after a
firmware's `dbx` update changed PCR 7 -- is said and left as it is, never
taken away (archreview-r37 R37-15); the record is held to as lost then, and
a version to the minimum alone. Whether the record is bound to PCR 7 by
value is the block dbxappend's to change.

Amended 2026-12-27 (roadmap M18.54, the block tpmprovision): the indices
are laid by one call, `atomos_tpm::nv::lay` -- the TPM opened, its storage
parent taken, PCR 7 read, `provision` asked -- which atomos Setup makes as
it installs a machine that takes updates, and `atomos test`'s stand-in for
Setup at a test machine's first start -- `atomos test`'s and the
acceptance tests' alike -- only where the TPM holds no index at any of
atomos's handles; nothing else makes it. A TPM that limits its rate of NV
writes (`TPM_RC_NV_RATE`, or another warning that asks for the command
again later) is waited out by the time it names
before it accepts another (`TPM_PT_NV_WRITE_RECOVERY`), on the one
monotonic clock, and the act asked again from where it stood; a TPM busy
again with nothing written since its last wait is said busy -- a wait
bounded by the act's progress, never by a time of atomos's. Where the
record is missing, a start of atomos's writes none: "records itself again"
in the amendment of 2026-12-23 and "records itself once it is marked good"
below hold only for an index of the record's that holds no version, and a version passing with the record missing says the record is
written by nothing on the machine. A missing index is said with the way to
lay it, installing the machine with Setup; and a storage key missing where
the owner hierarchy holds an authorization nothing on the machine was given
(`ownerAuthSet`) is said as another system's authorization.

Amended 2026-12-29 (roadmap M5.179, the block clockfloor; the
coordinator's ruling of 2026-12-23 on the brief clockfloor): a fifth index,
`0x01A70009`, `NvIndex::Vouched` -- the latest time the machine vouches
for, the floor no step of an unset clock lands below ([decision
0207](0207-the-time-service.md), *The floor the machine vouches for*). An
ordinary index of eight bytes, of the anchor's begin's attributes: written
and read by its own empty authorization, not `TPMA_NV_ORDERLY`. Not under
PCR 7's policy as the record of the last version proven is: a value set
ahead must be lowered on the machine itself, a firmware's `dbx` update
would leave the index unwritable under its policy until the block
dbxappend, and another system that writes it -- what the owner's empty
authorization lets it do with every index -- lowers the floor to the
image's date at most or raises it, which the time service says. Laid by
`provision` with the others, never written there: the steerer writes the
first once the clock is set. Past every reserved handle (after the
table): not at `0x01A70005`, which a TPM laid under the vault's former
staged seal may still hold (below), nor at the three that other blocks
claim.

Amended 2026-12-31 ([decision 0304](0304-the-boot-side-heals-itself.md)
§3, roadmap M7.61, the block machinerecord): the machine record's
generations are anchored as the brake's ledger is, by the one protocol
`atomos_ledger::anchor` -- the counter `0x01A7000A` and the record of its
begin `0x01A7000B` beside it, defined by Setup with the others (they are
among `NvIndex::ALL`, which `atomos_tpm::nv::provision` defines whole) and
begun and raised by the record's writer. The handles other blocks claim
before they land are two more: `0x01A7000C`, sealroot's gate, and
`0x01A7000D`, tpmservicecore's mark of an installation (the coordinator's
reservation of 2026-12-29 23:04 and D-20261230-0516-8), among
`atomos_cryptography::tpm_policy::nv::Reserved`, the one list of them,
which no index takes.

Amended 2026-12-31 (block 03-ledgergeneration; the coordinator's answer
(d) of that day): **every way that makes a machine has its indices laid by
one function** -- atomos Setup, `atomos install`, the installer medium and
`atomos test`'s stand-in for Setup. `atomos install` writes the disk on
the administrator's machine, which reaches no TPM of the installed one;
Setup runs on the machine, but in the medium's start, whose PCR 7 the
record need not be written under (its own branch of the record's policy
comes with the owner's authorization, above). So the installed system's
first start lays them. Every disk atomos lays out with a
system carries the installation's mark on its ESP,
`EFI/ATOMOS/NV.NEW` (`atomos_image::disk::INDICES_TO_LAY`), beside the
mark that the SSH host key is to be made; the first start that finds it
asks the one lay, `atomos_tpm::nv::first_start` -- `lay`, the minimum
counted to the day of the version that runs, where the TPM holds no index
at any of atomos's handles, or to finish a lay cut off before its end (the
first indices in their order and none after, or every one with the record
never written); nothing where it holds any other set -- and takes the mark
away
(`atomos-update-lay.service`, `atomos-update floor lay`). The unit is
written on every machine whose indices are laid, by the condition the
test's stand-in is fitted by (`atomos_test_image::fitting::lays_indices`):
with the updater's units where the machine takes updates, and by a step of
its own where it takes none and its vault opens at boot, whose keyring holds
the device vault to its anchor. The test's stand-in asks the same function,
before it. **Its order is part of the
lay:** with no default dependencies, after the TPM's device and systemd's
units that measure into a PCR or make the storage key, and before
`sysinit.target` and the keyring -- so before every unit that keeps
systemd's default dependencies, everything that is not atomos's among them,
and before the device vault is held to its anchor -- and before the owner
hierarchy is closed: 06-tpmownerauth's unit, which sets the owner's
authorization, is ordered after it, as a lay after it would be refused by
the TPM (`TPM_RC_BAD_AUTH`) and leave the mark for every start after. The
modules' test of the unit holds the order. **Never for a store that holds a
record:** the lay defines each store's anchor and leaves it never begun;
only a store's making begins it, before its first copy, so that no copy
carries the begin itself (`atomos_ledger::anchor::refused`). The ESP is not signed, so the mark can be
put back: beside indices the TPM holds it lays nothing, said as a warning
(`indices-found-at-first-start`); with the TPM cleared it lays them anew,
and every store anchored before -- its anchor read as never begun -- is
refused by its holder (`atomos_tpm::anchor::taken`), never begun over, as
the TPM's oracle of the first start holds
(`the_first_start_lays_once_and_a_mark_laid_again_beside_a_store_refuses_it`).
A counter laid anew counts on from above every count the TPM ever had, so
the minimum laid again is no lower than it was, and an older version that
lays it is held below it. A lay that fails -- the TPM refused, its owner
hierarchy another system's -- leaves the mark, and the next start lays.

Amended 2026-12-23 (D-20261223-0242): `0x01A70005`, the mark that the
vault was sealed in full, is no index of atomos's any more. It ended the
staged seal's life, and there is no staged seal: atomos Setup seals the
vault once, in its final form ([0258](0258-the-vault-sealed-to-the-tpm-at-installation.md)).

Each is the owner's to take away: until the owner's authorization is set
and escrowed at installation (roadmap M4.64), it is empty (decision 0078),
and an index taken away is said at the next start, never defined again.

### Claimed

**Every kept place gets a reboot claim** (CONTRIBUTING §7):

- `storage:owned<path>`: the place's dataset is mounted there, its root its
  service's -- the storage claim every dataset atomos makes has.
- `state:outlived<path>`: what the place held at the last asking of a boot
  before this one is there on this one. Each asking writes a witness into
  the place -- the boot's id, then what of the service's own the place holds
  (Kea's leases not yet expired, each feed's zone) -- written beside itself
  and renamed, so it is bounded, all of it as the account that owns the
  place, so that root never follows a link that account laid; and says the
  boot's id in the journal,
  which the pool keeps as well. The claim holds where the witness holds the
  last boot the journal says it was asked in before this one, and every line
  of it still to be there is: a service that wrote into memory under its
  place fails it though the place is the dataset. A place in memory fails
  it at the first asking after a reboot, the disturbance `atomos test` gives
  a machine. Broken by a boot said that the witness never held.
- `state:in_memory<path>`: without a pool, nothing is mounted at the place.
- `updates:floor` and `updates:recorded`: the counter, and the record
  beside it, each the day of the version that runs, marked good -- claims of
  their own, so that each breaker bites one: an `os-release` of another day,
  and the record written a day lower under its own policy.

### Held before an image is built

The audit's rule, `atomos_engine::audit::every_state_is_classified`, is
asked of every finished image. It is asked as well, in process and before
any image, of the tree the modules write: by the modules' test of the state
model (`crates/atomos-modules/tests/state.rs`), of one configuration in
which every module of the registry plans a step -- a module added without
the configuration growing to it fails that test -- and by the pairwise test,
of each variant. Debian's own units come into a tree only with their
packages, so theirs are held by the audit of a real build alone.

## Alternatives

- **One dataset with a directory per place, bound onto each path** -- the
  first build of this decision. Rejected after its review: a bind unit, a
  tmpfiles rule and the owners copied by hand for each place, one
  reservation the fetcher could take from Kea, and no way to leave one place
  out of backups. Flat datasets, one level below the pool's root, list for a
  backup as every other does.
- **Telling each program another path.** Rejected: Kea 2.6 refuses a lease
  file outside `/var/lib/kea`, and every package's own maintenance would
  look in the wrong place.
- **chrony's state kept by `chrony.conf`** -- `driftfile` and `ntsdumpdir`
  pointed into a dataset, ordered after its mount without requiring it, so
  that chrony fails open and starts with no history where the pool is
  missing. Weighed and not chosen: a second way of keeping state beside the
  model, for one key exchange per server per start; and a dump of NTS keys
  in a dataset the backups carry off the machine.
- **The record made at the counter's first count, as none or as the day of
  the version that runs.** The first build of this decision made it as
  none (above). Made as the day of the version that runs instead, it
  records whatever version the start that defines the counter runs -- an
  older one, after the counter and the record were taken away -- and the
  hole stays open. The record's first value has to come from something an
  attacker cannot lay again: a manifest still taken (since 2026-12-23: a
  version whose own signed moment is of the last 30 days).
- **The installer writing the record.** The installer runs on another
  machine, whose TPM is not this one's (decision 0078); anything it lays
  on the ESP for the first start to write, an attacker who replays an
  older installation lays as well. The installation's build proof, taken
  on its day, is that record's carrier instead. (*Amended 2026-12-23:*
  the build proof is removed; the installed version's own signed moment,
  of the last 30 days, admits its first start, which records it.)
- **Holding a version with no record to the newest version the ESP and
  `systemd-bless-boot` say was marked good.** Rejected: whoever can take
  the record away can rewrite the ESP as well. An update's manifest is
  signed by the administrator and expires.
- **Extending the counter's meaning** -- encoding the proven day in the
  counter's count. Rejected: the counter's count is the minimum, and only
  rises; the proven version is a second fact.
- **The record on the ESP, signed under the PCR policy key.** Rejected:
  every supported machine has a TPM (Q-343), and the signed PCR policy opens
  only before `sysinit.target` (decision 0065).

## Consequences

- A machine with a pool keeps its leases and its threat zones across a
  reboot; one without has to acknowledge losing them before it builds. The
  examples' routers have a pool; the test fixtures that hand addresses out
  without one acknowledge it.
- Kea and the threat fetcher do not start where the first pool is missing.
- chrony agrees on NTS keys with each server and measures the drift again
  at every start; the clock never waits on a pool's mount by dependency.
- The record of the last version marked good outlives every start on every
  machine that takes updates, and only a start of atomos under its own
  Secure Boot state writes it.
- The raise's unit runs up to twenty minutes (`RAISE_TIMEOUT`): five for
  the clock, five for the record, five for the counter, five to spare; the
  claims wait for its end, never longer.
- No migration (decision 0082): a machine whose counter was counted before
  this version has no record, and takes its next update through the update's
  manifest, which writes it.
- There is no waiting time anywhere in this: a version marked good is held
  to at once, and a record lost closes at once.
