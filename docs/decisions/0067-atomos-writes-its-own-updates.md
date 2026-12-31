# 0067 -- atomos writes its own updates: a fetcher with the network, a writer with the slot

**Date:** 2026-12-13 · **Status:** superseded in part; accepted 2026-12-13,
by voice (Q-406); the privilege split, the formats and the order of writing
the builder's · built, part 1 (M9.1) · **superseded in part** by
[0098](0098-versions-pushed-without-a-management-server.md) (2026-12-16):
`update.from`, the update address, `atomos release`, the timer and the
fetcher's units are gone -- a version is pushed into the same writer, and
the fetcher stays in `atomos-update` for a Management Server's machines
(M9.2) · **Paragraphs:** §3, §4, §5, §12 · **Superseded in part by:**
[0098](0098-versions-pushed-without-a-management-server.md) · **Amended
by:** Q-585 (2026-12-20: every boot disk written; on a PIN machine updates
staged for a person's restart, struck 2026-12-30); [0283](0283-atomos-setup-gives-back-its-boot-counting-try.md);
the brief setupentry (2026-12-28, roadmap M8.32: the count in the name of
the version's system entry, the UKI once under `EFI/atomos/`), laid by the
brief setupentrylay (2026-12-30: Type #1 entries ranked by their own sort
key, the default a pattern of the system entries);
[0152](0152-layer-isolation.md) (2026-12-20: the vault's failure on trial
starts the fallback rather than stopping the machine);
the measurement of 2026-12-24 (systemd-boot's order, `qemu::ranked`, M9.84);
[0327](0327-who-acts-on-the-service-manager.md) (2026-12-23: the updater's
`/run` of its own is every case of root's that may open a local socket);
the version in small letters of 2026-12-25 (REQ-BOOT-207, M9.93);
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(the administrator list on a machine of a project with a plane: from the
register); roadmap M9.103 (2026-12-28: the trial's start again started by
its reason, below);
Q-410 (2026-12-13, the cryptography standard: the manifest signed by RFC
10073's composite of ML-DSA-87 and ECDSA P-384, not OpenSSH's Ed25519;
roadmap M4.41, M4.16; noted 2026-12-24);
roadmap M9.84 (2026-12-27: one model of systemd-boot's order; the rename
to `+1` taken out); the coordinator's ruling of 2026-12-27 (coretech-r30 R3: the
manifest verified, then read) and his rulings of 2026-12-28 02:47 (one
reader, the project's side verified first too); roadmap M9.105 (2026-12-30:
every image's system sorted by one key, and the writer's new version asked
to rank first); roadmap M9.63 (2026-12-29: the restart's wait of its own,
the version and its deadline in its reason);
[0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
(2026-12-30: a version reaches the writer by its assignment, fetched, or by
the stick; with a plane nothing is pushed and no receiver listens); roadmap
M4.326 (2026-12-31: the ESP the machine runs with is the one on the disk of
its verified slot, a second carrier of its GUID never mounted, read or
written; attack-r42-1);
D-20261230-0009 (the owner, 2026-12-30: no machine has a start PIN);
roadmap M9.109 (2026-12-31: the manifest a statement of the one form,
`atomos-update/manifest`, its bounds the form's)

> **Amended 2026-12-20** (reconciliation R-38; Q-585): **the writer writes
> every boot disk**, each with its own GUIDs and loader entry (the boot
> set of up to three disks, 0003 and 0061 as amended). For atomos Setup
> the accepted `loader.conf` patterns and the refusal while
> `LoaderEntryOneShot` is set are extended (research `storage-design.md`
> §14).
>
> **Amended 2026-12-30** (D-20261230-0009, the owner: no machine has a
> start PIN; D-20261230-0026, the coordinator: no field of physical
> access; [decision 0080](0080-physical-access-and-the-pin.md) as
> amended): **no update waits for a PIN.** What the amendment of
> 2026-12-20 said of a machine whose declared protection needed the PIN
> (`physical_access: open`; D-20261223-0828 of 2026-12-23) is struck --
> its update staged for the next restart a person makes, never restarted
> into unattended, and a remote restart a signed act only with the
> acknowledgement `restart-awaits-pin` (roadmap M9.65, dropped). Every
> machine restarts into a written version as the rest of this record says.
>
> **Amended 2026-12-22** ([decision 0283](0283-atomos-setup-gives-back-its-boot-counting-try.md)):
> a version's count is read and written through one state machine,
> `atomos_boot_disk::esp::boot_count`, where `TRIES` and `FALLBACK_TRIES` now
> live; a version is on trial where a start was counted since its count
> was written, and atomos Setup gives back the try its start was counted
> as.
>
> **Amended 2026-12-28** (roadmap M8.32; [decision 0260's amendment of
> that day](0260-atomos-setup-the-uki-s-second-profile.md#amendment-2026-12-28-setup-reached-by-an-entry-of-its-own);
> decision 0283 superseded): what counts a version's tries is its system
> entry, `loader/entries/atomos_<version>.conf`, not its UKI. The writer
> puts the UKI in place once, `EFI/atomos/atomos_<version>.efi`, whose name
> never changes, then writes the version's two entries, each whole and
> synced -- atomos Setup's, `atomos_<version>-setup.conf`, which counts
> nothing, and the system's last, `atomos_<version>+3-0.conf`; a version
> is in place where its UKI and a system entry starting it are there;
> tidying takes away every entry of a version not kept before its UKI.
> Wherever this record says a UKI's name counts, read the system entry's.
> atomos Setup's start counts no try, so nothing is given back.

> **Amended 2026-12-30** (the brief setupentrylay, roadmap M8.32 and M9.84:
> the amendment above laid on the line of M9.84's amendment of 2026-12-27
> below): **atomos's versions are Type #1 entries, ranked by their own sort
> key.** No UKI of atomos's lies under `EFI/Linux/` any more: each lies
> once under `EFI/ATOMOS/`, and systemd-boot makes no Type #2 entry of it,
> so what the amendments of 2026-12-24 and 2026-12-27 say of a UKI's
> `.osrel` ranking -- its `IMAGE_ID` or `ID` as the sort key, its
> `IMAGE_VERSION` as the version -- holds for the version's two `.conf`
> entries instead: each says `sort-key` and `version` itself, the system's
> `atomos` and Setup's `atomos-setup`, so the version alone ranks the
> systems and the machine's name, which the image's `IMAGE_ID` carries,
> ranks nothing. `atomos_image::boot_entries` stays the one model of
> systemd-boot's order; it reads the `.conf` entries (`of_conf`) and
> chooses the entry systemd-boot starts by the `default` pattern of
> `loader/loader.conf` (`config_select_default_entry`: the first entry of
> the menu whose ID the pattern matches by `efi_fnmatch`, else the first of
> the menu). On an ESP atomos owns that pattern is `atomos_*[0-9]z.conf`,
> every version's system entry and no Setup entry, the moment written in
> small letters (REQ-BOOT-207). The writer's rename of the running version
> stays taken out: its last step is the new version's system entry,
> `atomos_<version>+3-0.conf`. A pin is now a pattern that does not take
> every version's system entry and no Setup entry
> (`atomos_image::entries::unpinned`, the one judge of the writer, the
> claim `updates:unpinned` and the hardware harness): `*` and `atomos_*`,
> once no pin, take Setup's entries too, and where no system entry has a
> try left the first they take is Setup's, which systemd-boot would start
> unasked.

> **Amended 2026-12-22** (roadmap M4.103, its review): **the writer opens
> no socket.** Below, the writer has "Unix sockets alone" for the fetcher's
> socket, which 0098 took away with the fetcher's units: a version is pushed,
> and the writer is handed the connection systemd accepted. Every unit of
> root's the updater has is written with no socket of any family
> (`RestrictAddressFamilies=none`) -- a socket of root's could reach
> systemd's private one, where root is taken for an administrator, and
> what they ask systemd or chrony they ask by a command outside the
> sandbox. A writer of a fetched version, when a Management Server's
> machines have one (M9.2), needs the fetcher's socket, argued for that
> unit.

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155 and M5.156), in what it says of chrony:** chrony is in no image. The starter asks the kernel whether the clock is set (`atomos-time wait`, a second of error at most), which the time service's steerer alone marks and only from sources that met the quorum, where it asked `chronyc waitsync`; no socket of a clock's keeper is reached, so none needs keeping out of the writer's sandbox, and `updates:units` asks no keeper's program. `systemd-time-wait-sync` stays unused: the time service's own waiter provides `time-sync.target`, and the updater still pulls the target in nowhere. **Amended 2026-12-25 (block `clockjudge`, the owner's D-20261224-1329-4 and D-20261225-0926-5):** nothing of the updater's runs `atomos-time wait`: `atomos-update` asks the time service's interface itself (`de.ts13.atomos.Time`, its one client), the writer once -- its sandbox keeps the interface's socket and local sockets alone, every tree beyond it where another daemon may listen hidden, so it reaches the time service and no other keeper of the clock. **Amended 2026-12-31 (the coordinator's ruling on clockjudge):** where the answer cannot be undone -- the writer, the minimum's check and the raise's last step, which decide whether an older version may be written or run, and the velocity brake's keeper, which takes evidence away for its age -- the kernel's flag (`adjtimex(2)`, read only) must agree with the service's word, the guard against a service that lies ([decision 0078](0078-the-tpm-anchored-minimum-version.md)); those units read the clock's discipline (`@clock`, nothing to change it), every other unit of the updater's keeps `ProtectClock=yes`.

> **Amended 2026-12-28** (roadmap M9.103, the block earlydoneupdate; the
> study earlydone, roadmap M24.79 as amended 2026-12-28): **the trial's
> start again is started by the reason the fallback leaves, never by the
> fallback's success.** systemd 257 may count `atomos-update trial` as
> done while it still runs (`PrivatePIDs=yes`); a oneshot that did not
> stay active was then stopped and the trial killed before its reason, and
> the reboot, its `OnSuccess=`, skipped: the automatic fallback lost.
> `atomos-update-fallback.service` now stays active once it ran
> (`RemainAfterExit=yes`) and has no `OnSuccess=`; the trial writes its
> reason, `/run/atomos-update-restart/trial`, whole and last, and a path
> unit on it (`PathExists=`) reaches `atomos-update-trial-restart.target`,
> which wants the reboot -- on a server of a cluster that takes pushed
> versions, the admission ([decision 0148](0148-k3s-the-cluster-of-a-site.md),
> amended 2026-12-28). Where the amendment of 2026-12-23 below says the
> reboot is "started as their `OnSuccess=`", that holds for the writers
> alone; never give the fallback an `OnSuccess=` again
> (`updates:trial_restarts_by_its_reason` fails where it has one).

> **Amended 2026-12-23** (roadmap M4.145, the makeshift rule of the
> owner, 2026-12-23: no shell and no `+` in what atomos ships): **nothing
> of the updater's asks systemd, and nothing runs outside the sandbox to
> read the boot loader.** `atomos-update trial` runs confined as the
> fallback's command, reading `LoaderBootCountPath` and the ESP inside the
> sandbox, and where the machine is to start again it leaves its reason in
> `/run/atomos-update-restart`; each writer leaves one where it wrote.
> Each run that decides first takes away every reason left before it, and
> decides nothing and fails where it cannot, so that a reason a run cut
> short left starts the machine again for no later run's success (the
> coordinator's ruling of 2026-12-23, which confirmed this amendment). The
> reboot, `atomos-update-reboot.service` -- one unit, no longer a template
> told how the writer ended -- runs no command: `SuccessAction=reboot`,
> started as their `OnSuccess=` on `ConditionDirectoryNotEmpty=` alone. A
> condition of systemd's, not an `ExecCondition=`: a unit skipped by its
> `ExecCondition=` triggers its `OnSuccess=` and `SuccessAction=` all the
> same ([measurement 0234](../measurements/0234-what-a-skipped-unit-triggers.md),
> systemd 257). The raise's condition that
> the version is marked good is `atomos-update marked-good`, confined,
> reading the boot's assessment as `systemd-bless-boot status` does,
> through the one reader of the boot's state on trial,
> `atomos_boot_disk::esp::trial::Trial::of`, which PID 1 and the trial's
> generator read it by too. Below, "the reboot's
> `systemctl reboot --no-block`, and the fallback's", "the fallback
> unit's condition, `atomos-update trial`", "the reboot, every command of
> theirs outside the sandbox" and "the writer's
> `OnSuccess=atomos-update-reboot@%i.service`, whose condition asks the
> writer's `Result`" describe what this replaced; the starter's clock wait
> stays as written.
> **The fetcher's code leaves `atomos-update`** (C1-03): `free`, `newer`,
> `write` and `fetch`, which no unit started since 0098, and the
> `Fetcher`. A Management Server's machines (M9.2, M9.22) bring a fetcher
> back as the one way they take versions, built anew then.

> **Amended 2026-12-29** (roadmap M9.63 with M4.145 and M5.244;
> D-20261229-2152-4, the owner's answer to uo-1; the coordinator's rulings
> of 2026-12-26 that compose them and his decision of 2026-12-29 23:12;
> block updatedeadlines3): **a wait of its own decides when, and nothing
> asks anybody to restart.** `atomos-update-restart.service` runs
> `atomos-update restart`, as an account of its own (`atomos-restart`), as
> each writer's `OnSuccess=` and on the same condition of systemd's on the
> reasons as the reboot: for a version on trial it ends at once; for a
> version written it waits as a person in front of the machine and
> logind's block inhibitors decide, reading logind on the system bus, and
> then ends in success. A person in front of it is a session of logind's
> of the class `user`, at a seat and not remote -- a login over SSH is
> nobody there -- and is warned a quarter of an hour of waking time ahead;
> a machine with nobody in front of it, or with no desktop, restarts at
> once; a block inhibitor on shutdown, whoever holds it, holds either. Its
> waits -- the bus, the reasons' directory and a timer of the wall clock
> that the clock's being set wakes -- are sources of the one event loop
> (decision 0149). Its `OnSuccess=` is the reboot -- on a server of a
> site's cluster, the cluster's admission first, whose turn is held under
> a lease of half an hour that the wait would outlast -- and the reboot,
> `atomos-update-reboot.service`, keeps M4.145's shape: no command,
> `SuccessAction=reboot`. It never asks systemd's manager and never calls
> logind's `RebootWithFlags`. Every other end -- what it decides by
> unread, logind or the bus failing it, a crash, a kill -- is a failure,
> which starts nothing, after which systemd starts it again while its
> condition holds (a minute, growing to 16, never given up); a stop kills
> it at once, no success either. **Only a version marked security-critical
> has a deadline**: the moment of its publication and the standard frame
> of two days, signed in its manifest, at which every inhibitor is
> overridden. Any other version waits for the machine's next restart as
> above, held by an inhibitor for as long as it is held. Nobody marks a
> version by hand: the class is computed from facts the version's
> signature covers (05-updateclass), an input of a closed type here, and
> until that producer lands `atomos publish` signs every version with no
> deadline (`deadline none`), so that no update's restart is enforced. A
> project's own frame, its switch off with an acknowledgement and a
> stricter setting come with 05-restartrule; no maintenance window is
> built (05-updatequiet). **The version written and its deadline are in
> its reason**: the writer leaves `written` (or `risked`) with the lines
> `version <version>` and `deadline <moment>` or `deadline none`, the
> moment in the version's own spelling (`20261220t1200z`), so that the
> wait reads no ESP and no manifest; it reads them afresh before it acts.
> It watches the reasons while it waits (atomos-event-loop's `FileWatch`),
> and a change -- a later push's writer taking them away as it begins to
> overwrite the version, or leaving one -- has it decide anew by the
> version then written; where
> none is left it waits for the one that writer leaves. **The deadline
> belongs to the oldest version not yet run**: a later version takes it
> over and never moves it later -- the earlier moment, and a deadline
> where either has one -- and the warning said for the earlier version
> stands, so that nobody is warned anew; the restart moves later than
> that deadline only by the warning's quarter of an hour, where the
> deadline falls inside it. A stream of pushes so never puts a restart
> off: it comes no later than the first deadline and one warning (the
> coordinator's ruling of 2026-12-26 on the review's seventh finding).
> What is kept lasts as long as the run: one that fails and is started
> again starts from the version then written, and warns anew. **Block
> inhibitors are the one way to hold an update's restart**: a holder of a
> delay inhibitor is not told, as logind sends `PrepareForShutdown` only
> for the shutdowns it starts, and the restart is systemd's own (the
> coordinator's ruling of 2026-12-26 on the review's second finding).
> **The writer takes the reasons away only as it first changes the free
> slot** -- after the manifest, the brake, the room and the slot held are
> judged, before the UKI that starts the free slot is taken away -- and no
> sooner, so that a push refused (the brake, nothing newer, a manifest
> refused, a connection cut before a byte is written) leaves a version
> written before and its restart alone; where they cannot be taken away it
> changes nothing and fails. This amends the ruling of 2026-12-23 above
> ("each run that decides first takes away every reason left before it")
> for the writer (the coordinator's ruling of 2026-12-26 on the review's
> first finding). The fallback takes away its own reason first (`trial`),
> no longer every one: a version written keeps its reason while its
> restart waits, which the fallback's timer, a trial window after the
> boot, otherwise took away mid-wait -- and a reason `written`, even one a
> writer cut short left, names a version written whole, as a writer leaves
> it only then, in a `/run` no boot keeps: the restart it brings is that
> version's, at its own moment (acknowledged by the coordinator,
> 2026-12-26). Above, "started as their `OnSuccess=`" describes what this
> replaced for the reboot after a write: the restart's wait is.

> **Amended 2026-12-23** (the PID 1 scope, docs/boot/atomos-init.md, "What
> PID 1 does"): **the drop-ins of a version on trial are laid by a
> generator, not by `atomos-init`.** Below, `atomos-init` lays
> `on-trial.conf` over the units that stop the machine and
> `rescued-on-trial.conf` over emergency and rescue mode; that is now
> `atomos-trial-generator`, a systemd generator of atomos's own the image
> carries where it takes updates, as `systemd-bless-boot-generator` is for
> the same count: on a counted boot that is not Setup's, not marked since,
> and where a version on the ESP has a try left -- one type and one
> reader of the boot's state on trial, `atomos_boot_disk::esp::trial::Trial::of`,
> holding the Boot Loader Interface's assessment and what a start again
> starts, which PID 1, `atomos-update trial` and `atomos-update
> marked-good` read it by too; a counted boot whose state is not known
> taken, as PID 1 takes it, to have a try left where the ESP does not read,
> and to be on trial where a version keeps a try where the reader refuses
> the file counted in -- it writes them into `/run/systemd/generator`,
> by the same rule and the same files -- and over a package's unit that a
> drop-in of atomos's makes stop the machine, as decision 0065's PCR
> barrier, `systemd-pcrphase-sysinit.service`, which PID 1 passed over
> because it read unit files alone. PID 1 keeps what must come before
> the real init: it still starts the machine again a minute after a failed
> start on trial, and tells the kernel to start it again after a panic.

> **Amended 2026-12-24** (recordsconform; Q-410, the owner, voice,
> 2026-12-13, the same day as this record): **the manifest's signature is
> the composite, not OpenSSH's.** The administrator's OpenSSH Ed25519
> signature the text below has the manifest carry, and the scheme line
> naming it, are replaced by the cryptography standard the owner set that
> day: every signature atomos makes is RFC 10073's
> `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, an administrator's included
> ([decision 0074](0074-the-cryptography-crate.md), which supersedes
> [0060](0060-the-administrators-keys.md)'s Ed25519 key in part); Ed25519
> stays only where a protocol fixes it, as SSH's keys. Roadmap M4.16 builds
> the signature (its first slice built 2026-12-23), M4.41 the manifest's
> check in the writer -- signed by the composite, its version only rising,
> a revoked signer refused -- and M2.12 the release's side. M4.41 is not
> begun: until it is, the writer checks what the text below describes.

> **Amended 2026-12-23** ([decision
> 0078](0078-the-tpm-anchored-minimum-version.md) as amended that day,
> D-20261223-0641-3, roadmap M9.76): **the version that runs is the one
> its signed image says**, `IMAGE_VERSION` in the running root's
> `/usr/lib/os-release` -- the same bytes as the UKI's `.osrel` -- and no
> longer a name proven by a manifest beside the UKI. Step 1 holds a
> manifest to that version: a manifest of the running root hash is
> nothing to write, and one of another system under the running version is
> refused, said (`atomos_update::judged::Refusal::Twin`) -- two images of
> the same inputs' moment, which nothing a machine orders by tells apart.
> The administrator sees the refusal in the push's answer and the
> machine's journal, and `atomos publish` refuses such a build before it
> keeps it; they lock the inputs again (`atomos lock update`) once the
> archive moved on, for a version of its own (roadmap M9.78). Step 4 keeps no
> manifest beside the UKI (`atomos_<version>.manifest` is removed) and
> holds the staged UKI's signed sections to the manifest: its command
> line's root hash, as before; its `.osrel`'s version
> (`atomos_update::written::Error::OtherVersion`); and the digest of what
> its image declares, the administrators, the recovery key and the brake's
> limits (`Error::Understated`). **The ranking**: every UKI now says its own
> version in its `.osrel`, where systemd-boot 257 reads it and ranks the
> entries by it, so the reason given below for the writer's rename of the
> running version's UKI to `+1` (`Esp::ranked_below`) -- that every UKI
> says Debian's version -- no longer holds, and the rename is redundant.
> Its removal is a follow-up: it changes the last step of the order of
> writing and the states a cut leaves, which "The ranking is the last
> step" below weighs.

> **Amended 2026-12-25** (REQ-BOOT-207, [decision
> 0061](0061-the-system-on-partitions-of-its-own.md) amended that day;
> roadmap M9.93; measured by `qemu::ranked`): **every atomos name is in
> digits and small letters**, its moment `20261209t0130z`, so the case of
> a name decides nothing below. The amendment of 2026-12-24 says of one
> name as atomos wrote it then -- its moment's `T` and `Z` upper case --
> that the entry counting no boots starts first in either order of the
> directory; under a name with no upper-case letter the two IDs are
> equal, and systemd-boot starts the one the ESP's directory lists first
> (`qemu::ranked::of_one_version_and_name_counted_and_uncounted_the_first_the_directory_lists_starts`).
> What follows stands: the pair is the one a rename of the running
> version cut short leaves, its two names with the same proven bytes, and
> `atomos-init` makes them one at the next start by the name systemd-boot
> started and counted (below, "The pair's two names are made one"),
> whichever it was.

> **Amended 2026-12-24** (measured: the QEMU cases `qemu::ranked`, the
> fold foldz; roadmap M9.84): **systemd-boot does not rank an entry that
> counts no boots above one that does by its count.** The sentence below
> ("systemd-boot 257 ranks an entry that counts no boots above one that
> does where both say the same version") was a statement of fact about a
> program of another's, and it is wrong for two names; the measurement
> wins. systemd-boot
> 257 (`boot_entry_compare` in `src/boot/boot.c`, sorted by a stable
> insertion sort) ranks: (1) an entry with no tries left after every other;
> (2) one with a sort key -- the `.osrel`'s `IMAGE_ID`, else `ID` -- before
> one without; (3) where both have one, by the sort key, the machine ID and
> the version -- `IMAGE_VERSION`, else `VERSION`, `VERSION_ID`,
> `BUILD_ID` -- the newest first, in the UAPI Group's version order; (4) by
> the entry's ID, its file's name without the boot counter, the latest
> first; (5) by the profile of one UKI; (6) where both count their boots,
> by the more tries left and then the fewer done -- and where either counts
> none the two are equal, and stay as the ESP's directory lists them. The
> ID is folded to lower case, but where a boot counter is stripped
> (`boot_entry_parse_tries`) it is written anew from the file's name, its
> case kept; so of one name with upper-case letters -- every atomos name,
> its moment's `T` and `Z` -- the entry that counts no boots compares later
> and starts first, in either order of the directory, and only under a
> name all lower case are the two equal. The cases measured: a later
> moment built by an earlier release starts first (`VERSION_ID` decides
> nothing); a UKI named later whose `.osrel` says an earlier moment does
> not (the name decides after the version); of one moment the later name
> starts, counting its boots or not; `atomos_<v>.efi` starts before
> `atomos_<v>+3.efi` either way, and the same pair under a name all lower
> case starts as the directory lists it; and an entry with no tries left
> (`+0-3`) starts after an uncounted one, though listed first and named
> later.
> What follows: the writer is unharmed -- it takes no version not newer
> than the one that runs, a new version's `IMAGE_VERSION` ranks it first,
> one out of tries ranks last, so a fallback ends on the version before,
> and a rename of the running version cut short leaves its two names with
> the same proven bytes; its rename to `+1` stays redundant, and its
> removal is roadmap M9.84's. **A fault** (M9.84): `atomos_image::read`
> chose the UKI a disk starts by its name and ranked an entry counting no
> boots above every version, so on a disk holding the running version
> uncounted and a newer one counted, `atomos test` laid its test image
> over the running one while the firmware starts the newer. **systemd
> 263**, the coming version, compares the profile right after the version
> where both entries have a sort key -- the profiles of atomos's UKIs keep
> their order, Setup's having none -- and chooses a `preferred` entry
> (`loader.conf`, `LoaderEntryPreferred`) that has tries left, and a
> `sysfail` entry, before the default; its userland `bootctl`
> (`src/shared/bootspec.c`) compares the tries only where neither entry
> counts its boots and sorts unstably, so it is no oracle of the loader's
> order.
> **Amended 2026-12-23** ([decision 0327](0327-who-acts-on-the-service-manager.md)):
> the rule below for the updater's `/run` -- "an empty `/run` of its own
> rather than a list of sockets taken away" -- is every case of root's that
> may open a local socket, written by the unit module whatever its caller
> says.

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325): **with a plane, the writer
> reads the administrator list from the admission register, not from the
> image.** The list's grants, scopes, suspensions and removals are acts
> of the register, signed in the namespace `atomos-register-<kind>`, which
> every machine keeps as state; the writer counts only signers the
> register has not revoked. Without a plane a project has exactly one
> administrator (D-20261225-0852), and the writer reads the image's list
> as below. *Changed 2026-12-28* (adminidentity; D-20261227-1526-31,
> D-20261228-0305-4): without a plane, as many administrators as its
> owners admit, each in force once signed; the writer reads the image's
> list all the same.

> **Amended 2026-12-25** (D-20261224-0545-5, the owner's "look for old
> technology and for speed to gain", 2026-12-24; block `updatewire`): **a
> push cut while the system is written is taken up where it was cut, and a
> slot written leaves nothing in the page cache.** Step 3's "from here a failure zeroes both partitions' first and last
> mebibyte" holds for every failure but one: where the connection stops answering while the system
> is written -- more of it come than the pass took up, and not all of it --
> the writer syncs what it wrote, clears the verity partition
> -- the top block a slot is known by is still absent, so nothing takes the
> slot for a system -- and notes on the ESP, as it notes a refused version
> (`EFI/atomos/update-prefix`), the slot, the system's size and SHA-256 as
> the manifest holds them, and how many bytes are written and their
> SHA-256. Where the note cannot be written, both partitions are cleared as
> before. The next pass that writes a system of that size and SHA-256 into
> that slot -- whatever the version is called -- reads the beginning back
> from the disk past the kernel's cache, holds it to the note, and asks the
> administrator's command for the rest alone (0098's request with its
> byte); the signed manifest is the `If-Range` of RFC 9110: the beginning
> is taken up only for the very bytes it was written for, and the whole
> part, beginning and rest, is held to the manifest's SHA-256 as before,
> the slot to the root hash. A note that does not read, or a beginning the
> disk does not hold as noted, is said and the system written from its
> start; the note is taken away as a pass begins to write, so a beginning
> is taken up once at most, and a power cut or a writer stopped from
> outside leaves none. A part taken up whose whole is not the manifest's,
> or whose rest stops before a byte of it came, is refused and never
> stitched: the slot is cleared, and no version is
> noted -- one source's beginning and another's rest may each have been
> right -- so the next push writes it whole, and only a whole that fails
> notes the version. Only the system is kept: the verity partition, 1.6 %
> of the bytes, carries the slot's top block, and the UKI is staged on the
> ESP. And step 3's "read back past the cache" is complete: the part is
> read back from the disk and **leaves none of its pages in the page
> cache**, so that an update does not push a small machine's services out
> of memory. [Measurement 0371](../measurements/0371-the-update-s-slot-in-the-page-cache.md)
> chose how, of four ways, by a database's refaulted pages in a 2 GiB
> cgroup: the writer opens the free slot's partitions past the cache with
> `O_DIRECT`, as the installer opens a device -- the module moved to
> `atomos_init::direct`, the one way an image is written onto a device --
> where a drop of the cache after writing and after reading back left the
> database 10,867 to 40,733 pages refaulted and the cache full, and one
> every 64 MiB still a median of 1,799; the beginning a pass takes up is
> read back past the cache the same way. The staged UKI, a file on the
> ESP's FAT, which no device's `O_DIRECT` reaches, is settled as it is
> written and forgotten as it is read back, a few mebibytes at a time
> ([measurement 0240](../measurements/0240-the-memory-each-built-part-holds.md),
> `atomos_update::settled`).

> **Amended 2026-12-27** (roadmap M9.84): **one model of systemd-boot's
> order, and the writer's rename taken out.** `atomos_image::boot_entries`
> holds systemd-boot 257's rules -- the entries it makes of a UKI's
> `.osrel` and profiles and of a `.conf`, `boot_entry_compare` step by
> step, the stable insertion sort, and the titles its menu shows -- held to
> the measured cases of `qemu::ranked`; `atomos_image::read`, `atomos test`
> and `atomos-update`'s tests ask it. Where only the directory's order
> decides between two entries ranked first, the two are taken only where
> both files hold the same bytes, and refused otherwise, both named. **The
> writer renames the running version no more**: its last step is the new
> UKI put in place as `+3-0`, which systemd-boot starts first by its
> `IMAGE_VERSION`, three times, and then the version before, which counts
> no boots. `FALLBACK_TRIES`, `Count::fallback`, `Esp::ranked_below`,
> `Esp::unranked` and `Newest::Unranked` are gone. A pass that finds the
> new version in place and never started beside the version that runs
> counting no boots -- the machine not started again since the write, or a
> person who chose the version before at the menu once -- writes nothing
> and starts the machine again into it, as after a write
> (`Newest::Unstarted`, REQ-UPDATE-37): the update goes on as "The ranking
> is the last step" below records, only the ranking taken out of it; a
> choice at the menu is that start's alone, and one that is to hold is
> `bootctl set-default`, which the writer honours as a pin. Beside a
> running version counted, the pass writes nothing and starts nothing
> (`Newest::Passed`, "written already"). The amendment of 2026-12-26 below
> -- a version written and never started, its restart not admitted on a
> server of a cluster, taken again (`Newest::Laid`) -- is this case now:
> the restart not made leaves the version before counting no boots, and
> the pass takes the version in place again only as the very image its
> manifest is signed for, another image of the same version, built anew,
> being `Newest::Passed` (REQ-UPDATE-236); `Newest::Laid` is gone, and
> with it the refusal of a version under two names, which the start makes
> one. Every state a power cut
> leaves starts a version proven here or the new one on trial, shown cut by
> cut (`boot_entries` tests, `atomos_boot_disk::esp::trial`'s table): before the
> rename of the staged file the version that runs; both names, or the new
> one, the new version on trial; its long name's pieces lost, the alias,
> which systemd-boot starts counting none by the version its `.osrel` says
> -- a start no trial counts, the exposure "The ranking is the last step"
> names for every rename, the same with the writer's rename or without it.
> What changes: the version before's start after the new one's three tries
> is no trial either. Where it fails too -- a fault of the machine's own --
> it is not started again, as no start was counted, and stays where it is;
> the fallback its failed check starts (`OnFailure=`) says so at the
> highest priority -- the version that runs, the versions out of tries,
> and what a person can do -- and repairs nothing (REQ-UPDATE-241; detect
> and warn, never self-repair). The fallback tells a check's start from
> its timer's by `$TRIGGER_UNIT`, which systemd sets for the timer's and
> keeps for the unit's later starts in the boot; `$MONITOR_UNIT`, which
> would name the check, systemd leaves unset where several units name the
> fallback in their `OnFailure=`, as every check does. (Amended 2026-12-31,
> roadmap M22.420, [measurement 0573](../measurements/0573-several-checks-start-the-fallback-through-a-target.md):
> every check now names `atomos-update-check-failed.target`, which wants
> the fallback, and no unit names the fallback itself, so `$MONITOR_UNIT`
> is unset at every start of it; systemd 257 set it where one check alone
> had failed, and said "multiple trigger source candidates" where two had.)
> So a check that
> fails before the trial window ends is said, once for each such check --
> one, where one check fails -- and one after it is not. The trial's
> generator says nothing of it, as the boot is not counted. "Every version
> out of tries is no trial" below holds for a listing where no version
> counts none, as one `systemd-bless-boot
> bad` leaves.
>
> **Amended 2026-12-30** (roadmap M9.105, the block fixedsortkey; the
> coordinator's brief of 05:38, found by QA on the test laptop's round
> r24, the escape ledger's ESC-21): **every image's system is sorted by
> one key, and the writer asks the model whether the new version starts
> first.** systemd-boot compares the sort key before the version, and the
> sort key was the `.osrel`'s `IMAGE_ID`, the machine's name: a machine
> renamed to a name later in the alphabet started its old version before
> the new one for ever. Every version is now started by Type #1 entries
> atomos writes (roadmap M8.32), its system's sorted by one key for every
> machine and version, `atomos` (`atomos_image::entries::SYSTEM_SORT_KEY`,
> REQ-BOOT-257); its UKI lies under `EFI/ATOMOS/`, where systemd-boot
> makes no entry of it, and its `.osrel` and the image's own
> `/usr/lib/os-release` keep `IMAGE_ID`, the machine's name. (fixedsortkey
> first wrote the UKI's `.osrel` with `ID=atomos` in its place; laid with
> setupentrylay, that rewrite went, as no entry is sorted by an `.osrel`
> any more.) Before a byte is written, the writer ranks the new version's
> system entry, named as it puts it in place, against its own atomos
> Setup's and every entry of the running version by
> `atomos_image::boot_entries::compare`, and refuses a version that would
> not come first, naming the entry before it and both sort keys
> (REQ-BOOT-258, `update-ranked-behind`). A machine whose running version's
> entry is sorted by another key before `atomos` is so refused every newer
> version, and is installed anew: no compatibility before 1.0.
>
> **Amended 2026-12-31** (block onestatement, roadmap M9.109; decision
> 0349 as amended that day): **the manifest is a statement of the one
> form**, `atomos-statement`, in the namespace `atomos-update/manifest`
> -- its first two lines the form's name and that namespace, its fields
> as before, and its signature made in that namespace
> (`ssh-keygen -Y sign -n atomos-update/manifest`). Its bounds are the
> form's: at most 65,535 bytes with its signatures and at most 8
> signatures, held where the signatures are held apart by their mark
> alone (`atomos_statement::separated`), before any signature is checked;
> they replace the 64 KiB and the 4 KiB of signatures below. Verified,
> then read, as below: the lines a signature held over are read by the
> form's reader (`Statement::read`) and then by the manifest's. No
> compatibility (decision 0082): a manifest of the former form is
> refused; a machine takes a version only from a publisher of this form.
> A machine whose running image was built before this amendment has a
> writer that reads only the former form (`atomos-update` first): it
> refuses every manifest published after it, and is installed anew, not
> updated.

> **Amended 2026-12-27** (verifybeforeparse; the coordinator's ruling R3
> of coretech-r30, REQ-SIGN-215): **the manifest is verified, then
> read.** The writer reads it whole, at most 64 KiB, and holds its lines
> apart from its signatures by their mark alone: the signatures begin at
> the first line that begins `signature `, which no line of a manifest
> begins with, and are at most 4 KiB (one Ed25519 signature is about 350
> bytes); past it they are refused unread. The administrators the image
> lists check the signatures over the lines' raw bytes, and only bytes a
> signature of theirs held over reach the reader of the lines -- by
> construction, as the reader takes only what a verifier vouched for -- so
> that no line a stranger wrote is parsed on a machine. A refusal names
> the check that refused (the signatures' bound, their armour, the scheme,
> the signature, the signer), never a field of the unread lines. The
> manifest's bytes are as before: a trailer split off by its own mark, so
> no second file and no other writer. The project reads the manifests it
> keeps of its own publications (`atomos publish`, `atomos approve` and its
> `--against`, `atomos brake show`) the same way and with the same reader
> (the coordinator's ruling of 2026-12-28 02:47, REQ-SIGN-219): held to its
> owners by every key its file names for them -- a key renewed since
> included (Q-389) -- whatever the day, and only then read. Owners rather
> than every administrator admitted, as only an owner publishes (decision
> 0096); a publication kept that an owner removed since signed is said as
> an alert, `atomos publish` signs the version anew rather than pushing it
> again and counts against nothing (the machine counts by its own record),
> and `atomos approve` refuses it. The writer's judgement holds the
> signer's key to the machine's day itself, however the manifest it judges
> was vouched for. Below, "read, its signatures checked" is in this
> order.

> **Amended 2026-12-30** ([decision
> 0449](0449-the-update-path-machines-fetch-and-the-device-judges.md);
> D-20261229-2152-3, D-20261229-2152-4, D-20261229-2358-4,
> D-20261229-2350-5 item 3 as the coordinator amended it on 2026-12-30
> 09:25, D-20261230-0028, D-20261230-0623-5): **on a machine of a project
> with a management plane the push and its receiver end.** A version
> reaches the writer by its assignment, which arrives on the register's
> stream, or by the stick. Every machine, with a plane or without, fetches
> a version at its offer -- from the site's relay, from the plane where
> there is none, from the project's store without a plane -- and this
> writer writes it into the free slot then, in the background; at its
> activation the version is judged once more (the owner's withdrawal, the
> manifest's expiry, the TPM floor) before its boot entry is placed, and
> the next restart switches to it. From the offer on, the version before
> the running one, which the free slot held, is no longer kept. The manual
> path (REQ-UPDATE-168: an outage of the plane never
> blocks a security update) is an assignment an administrator signs with
> their own key and places where the machine already fetches (its relay)
> or on the stick, never handed in through a listener (D-20261229-2152-3 as
> amended at 23:58; D-20261230-0028: with a plane no machine listens for
> updates). A machine without a plane takes a version by the four ways of
> D-20261229-2358-4: from the store its project sets up, from the live
> Setup, by an administrator's command on the machine from a file, or
> handed from the administrator's project by the command line over the
> network. The fourth goes over atomos's own mutual TLS to the machine's
> receiver, where the project switches it on, never over SSH
> (D-20261230-1813-11); the receiver of decision 0098 stands on such a
> machine only where its project switches it on. `risk_quorum`
> stays, valid in an administrator-signed assignment only (decision 0449
> item 2). Below, where a version "is pushed into the same writer", this
> is what changed; the writer, its checks and its order of writing stand.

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
either. What asks systemd or chrony runs in units of their own whose
`/run` is the machine's: the starter's clock wait and its `systemctl start
--no-block` of both instances, `atomos-update-reboot@<slot>.service`'s
`systemctl reboot --no-block`, and the fallback's. Not the writer's own `+`
commands, as first built: systemd applies `TemporaryFileSystem=` to a `+`
command as well, and the first boot under QEMU (2026-12-14) found its
`systemctl` saying the machine had not been booted with systemd -- as
stage 3 at 0ee0371e found the starter's, which had an empty `/run` too. So
the writer runs no command outside its sandbox, and the starter, the
reboot and the fallback, every command of theirs outside the sandbox, are
given no `/run` of their own. Root in the writer's sandbox, whatever it was talked into,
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
   (*amended 2026-12-27*: its signatures split off by their mark and
   checked over its raw bytes first, and only then its lines read, above)
   against the administrators the build listed at `/etc/atomos/administrators`
   -- those the project's file admits -- on a day their key signs on; the
   project and the machine its own, the day no later than its expiry, the
   version built no later than tomorrow, its root hash not the running
   system's -- a version of the system that runs is that system again, and
   nothing to write -- and the version newer by its build moment than the
   one that runs: the one the manifest beside its UKI proves, or, where
   none is there and no proven version raised the minimum yet, its name
   ([decision
   0078](0078-the-tpm-anchored-minimum-version.md#the-version-that-runs-is-the-proven-one));
   one that manifest refuses, or with none there once the minimum is
   anchored, writes nothing (*amended 2026-12-23*: the one its signed image
   says, above). A version whose three tries ran out (its UKI `+0-N` on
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
   manifest's root hash. Then **the manifest kept** beside it, as it was
   signed, `atomos_<version>.manifest`, synced: what proves the version
   the UKI is once it runs, as no byte of it says (decision 0078); taken
   away again with the UKI by step 2 of a later write. *Amended
   2026-12-23* (above): no manifest is kept; the staged UKI's `.osrel` has
   to say the manifest's version and the digest of what it declares.
   *Amended 2026-12-28* (roadmap M8.51, [decision
   0078](0078-the-tpm-anchored-minimum-version.md) as amended the same
   day): the UKI is asked once step 1 holds and before step 2 takes
   anything away -- whole, into the writer's memory, held to the manifest as
   it comes -- and admitted: signed
   by a key whose certificate the running image names, its signed sections
   held to the manifest's root hash, version and declaration. Nothing is
   written before it is; step 4 stages those very bytes, read back past
   the cache and held to the manifest's SHA-256 again.
5. **The UKI put in place** last, `atomos_<version>+3-0.efi`, by a rename,
   and the directory synced -- where the sync fails, the file is taken away
   under both its names and the directory synced again, as the slot it
   would start is cleared: from here systemd-boot starts it, three tries
   counted, and `systemd-bless-boot` keeps it once `boot-complete.target`
   is reached with no unit failed.

Then the machine restarts into the new version: by the writer's
`OnSuccess=atomos-update-reboot@%i.service`, whose condition asks the
writer's `Result` -- `OnSuccess=` and `SuccessAction=` alike are started by
a pass the writer's `ExecCondition=` skipped (measured on systemd 257), so
the reboot asks whether the writer wrote. The clock is asked by the
starter before either writer runs, chrony's socket out of the writer's
reach. **Nothing is written while the
version that runs is on trial** -- its UKI's name on the ESP still counts
its boots -- as the slot it would write is the one the machine falls back
to; the program holds it to that, ordered after `boot-complete.target` and
`systemd-bless-boot`, and not required by them: a version marked good is
written over a unit that failed since, which a later version may mend.
**Nor before the clock is set** by a source that proved who it is (the
`time` module's NTS), as a manifest's day and an administrator's key's are
judged against it: the starter asks chrony (`chronyc waitsync`), outside
its sandbox, before either writer runs, for five minutes at most, and where
chrony did not set the clock says so and skips the pass -- a machine with
no network never holds the starter. The starter and not the writer, whose
empty `/run` holds no socket of chrony's, the one way `chronyc` reaches it
(`cmdport 0`). Not `systemd-time-wait-sync` (an accepted deviation from the
design as first set): it ships in `systemd-timesyncd`, which chrony's
package conflicts with, so no image carries it; and `time-sync.target`
would hold back every unit ordered after it while no server is reached.
The claim `updates:units` holds that every unit the updater's units
require or want is there, and that chrony answers. **Amended 2026-12-18**
([decision 0078](0078-the-tpm-anchored-minimum-version.md)'s amendment of
that day): where nothing the machine reaches can set its clock, the
starter asks chrony once rather than for five minutes, and `updates:units`
asks chrony nothing; the claims of the minimum hold such a machine to what
it does without a clock. **Nor is a version
written again that is written and in place**, with tries left or marked
good, while another runs: systemd-boot starts the newest version with
tries left by itself, so another was chosen over it -- writing it again
and starting the machine again would end there again, for ever. "By
itself" needs one step of the writer's (found by the stage-3 boots,
2026-12-14): systemd-boot 257 ranks an entry that counts no boots above
one that does where both say the same version *(wrong: corrected
2026-12-24, above -- of two names the later starts, counted or not; of one
name as atomos wrote it then the uncounted started first by the case of
its ID, not by its count; since 2026-12-25 every name is in small letters
and of one name the directory's order decides, above)*, and every UKI of atomos's
says Debian's -- *since 2026-12-23 (M24.56, and decision 0078 as amended
that day) its own: the UKI's `.osrel` is the image's `os-release`, whose
`IMAGE_VERSION`, the first field systemd-boot takes a version from, is the
moment of its inputs; a machine whose ESP still holds a UKI of before, one
that says Debian's `VERSION_ID`, is installed again (no compatibility
before 1.0)* -- a version of atomos's being in no byte of them (Q-325;
decision 0078 proves it by the manifest beside the UKI, which systemd-boot
does not read; *since 2026-12-23* every UKI says its own version in its
`.osrel`, and the rename below is redundant, above). So
the version marked good, uncounted, was started again in place of the new
one, every time. The writer renames the running version's UKI to
`atomos_<version>+1.efi` once the new one is in place, its last step
*(taken out 2026-12-27, M9.84, above: the new version's `IMAGE_VERSION`
ranks it first)*.
Among entries that count, the newest name is started first, and one with
no tries left last. After a fallback, the version before's boot counts its
one try, and `systemd-bless-boot` marks it good again once it completes;
a count with no boot on it (`+1`, no `-<done>`) is not on trial to the
writer.

**The ranking is the last step, and a cut one is finished** (the second
review, 2026-12-14) *(the ranking taken out 2026-12-27, M9.84, above:
there is no ranking to finish, `Newest::Unranked` and `Esp::unranked` are
gone, and the UKI put in place is the write's last step; a pass that finds
it never started beside the running version counting none starts the
machine again into it all the same (`Newest::Unstarted`); what is said here of FAT's
renames and of the 8.3 alias holds for that one)*. A rename on FAT is two writes -- the new name's
entries, then the old one's marked deleted -- which a disk with a
volatile cache may keep in either order. Ranked before the new UKI was in
place, a power cut between the two could leave `EFI/Linux/` with no UKI at
all. Ranked after it, the new UKI is whole and synced first: a cut before
the rename leaves the running version uncounted, which systemd-boot starts,
and the next pass finds the new version in place, never started, beside a
running version counting nothing -- `Newest::Unranked` -- and ranks it and
starts the machine again, nothing fetched. A person who started the
version before once at the boot loader's menu leaves the same state, and
the update goes on the same way: a choice at the menu is that start's, and
one that is to hold is `bootctl set-default`, which the writer honours as a
pin. Where the ranking fails, the new UKI is taken away and the running
one's name given back (`Esp::unranked`), so that its next start is no
trial. The residual risk: a cut inside the rename, its deletion on the disk
and its new entry not, leaves the new version alone on the ESP -- it starts,
and has no version to fall back to. Ranking by a copy rather than a rename
would close it, at the room of a third UKI, which an ESP shared with
another system, sized by `atomos install --beside` for every file twice,
does not have. **The 8.3 alias** a cut leaves where the new entry's short
name reached the disk and a piece of its long name did not --
`ATOMOS~1.EFI`, or `AT3F2A~1.EFI` -- is told apart
(`atomos_boot_disk::esp::alias_of_a_uki`): on one chain with a name of its own,
it is the one `atomos-init` forgets; alone, the writer writes and ranks
nothing while it is there, as no name says whose UKI it is. Naming such an
alias needs the name the writer meant recorded before its rename, which is
left open; systemd-boot's and `systemd-bless-boot`'s own renames carry the
same exposure.
*Amended 2026-12-30 (roadmap M0.547, measured on the update pass's disk,
write by write, in esppowercut's QEMU runs 2 and 4 of 2026-12-30 on its
base 22547345162):* on Linux's vfat a rename is **three writes**, not two:
the new name's entries -- first cluster nought, length nought -- the old
one's marked deleted, and the moved file's own entry given its first
cluster and its length by the file's write-back. A cut before the third
leaves the new name on an empty file: the brake ledger's checkpoint and
tiles, renamed into place, were found so in up to 97 cuts of one pass. The
one replacement syncs the file again once it is named (CONTRIBUTING.md §5d
rule 52), which narrows that window and cannot close it through the
kernel's driver.

*Amended 2026-12-26 (block publishquorum, roadmap M5.244):* **a version
written, ranked and never started is taken again** *(since 2026-12-27,
M9.84, above: nothing is ranked, the version before counts no boots, and
the version in place is taken again as `Newest::Unstarted`, only as the
very image its manifest is signed for)*. On a server of a
site's cluster the restart into a version written waits for the cluster's
admission ([decision 0148](0148-k3s-the-cluster-of-a-site.md), amended
2026-12-26), which may hold it: the version stays in place, ranked above
the one that runs, and is started at the machine's next start of any
kind. A push of the same version again -- the next ask -- finds it so
(`Newest::Laid`) and takes it as written: its reason to restart left
anew, nothing written again, judged as every push is before. Where its
name is doubled, a rename cut short, it is still refused until a start
repairs it.

**Every version out of tries is no trial.** *(Since 2026-12-27, M9.84,
above, the version before counts no boots, and its start is no trial;
where it fails a unit beside a version out of tries, the fallback says so
at the highest priority and repairs nothing.)* The
version before ranked `+1` spends one boot, not three, where the fault is the machine's -- the
TPM silent, a link down -- and fails both versions. Where no version's
UKI keeps a try, a start again would start the newest of those out of
tries, this one or one no better, for ever. `LoaderBootCountPath` alone
does not say so -- `+0-3` names the new version's last try as well as a
start after its tries ran out -- so the ESP is read: `atomos-init` does not
lay `on-trial.conf` over a unit, nor start the machine again, and the
fallback unit's condition, `atomos-update trial`, holds where some
version's UKI still counts none or has a try left. Otherwise both say so
at the highest priority and the machine stays where it is, a unit failed,
for a person (the stage-3 test of a check failing on both versions).

**The fallback needs no person**, where no person is asked. A version that
never completes a boot runs out of its three tries by itself:
`atomos-init`, where the entry systemd-boot started counts its tries
(`LoaderBootCountPath`), says why it cannot start the system and starts
the machine again a minute later, where it would otherwise stop; it lays
`/usr/lib/atomos/on-trial.conf` (`FailureAction=reboot`) over every unit
of atomos's that would halt the machine where it fails -- ~~the early key's;~~
none of the vault's since decision 0152 and none of the early key's since
its amendment of 2026-12-30, each of which starts
`atomos-update-fallback.service` where it fails instead -- so that a
release whose PCR policy no longer opens the vault falls back too; it tells the kernel from its first moment to start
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
on a counted boot that starts the machine again when ~~their shell~~
what they run ends and fifteen minutes after where it does not; and the
rescue shell a test image
asks for (`atomos.rescue`) is not started on trial, so that a test takes
the path a machine does. *(Amended 2026-12-24, D-20261224-1352: the boot
image carries no rescue shell any more and `atomos.rescue` is gone; a
version on trial that cannot start says so in one sentence and starts
again.)* *(Amended 2026-12-28, emergencywords; D-20261226-1715: emergency
and rescue mode run no shell -- each runs `atomos-init emergency` or
`atomos-init rescue`, which says what failed and, in one sentence, that
the machine starts again by itself within the unit's fifteen minutes and
falls back to the version before, Enter sooner; Enter ends the unit, a try
counted off.)* Each start counts a try off; once they ran out,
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

> **Amended 2026-12-31** (roadmap M4.326, the block bootedesp;
> attack-r42-1, proven in a guest): **the ESP the machine runs with is the
> one on the disk of the slot verified at this start**, by that disk, never
> by the GUID found on any disk. `LoaderDevicePartUUID`'s GUID is no
> secret -- the firmware's variable is anyone's to read, and the installer
> derives it from the host name and the disk's serial -- so a stick at a
> port at power-on could carry it, and the kernel lists a stick (`sdb`) or
> an SD card (`mmcblk0`) before a SATA, USB or virtual disk (`sda`,
> `vda`): the first carrier listed had been mounted at `/efi`, its ID the
> machine's, and `systemd-bless-boot` would have marked nothing good on the
> disk the machine started from. A partition on another disk carrying the
> GUID is never mounted, read or written, and `atomos-init` names it beside
> the machine's ESP (REQ-BOOT-268), as the journal's catalogued message
> `esp-guid-on-another-disk`, which the runtime catalogue's
> `esp-carried-twice` judges; the claim of the machine's ID judges by the
> started disk too (REQ-BOOT-269). "Two disks whose ESPs both carry the
> GUID" above are two that both hold the system: a second carrier without
> it starts nothing and stops nothing. The trial of a start that stops
> reads an ESP only where its disk is known: the verified slot's, or --
> none verified once the search waited out its patience, every disk there
> -- the one carrier of the GUID; a start that stops before then, or finds
> two carriers, reads none and is taken to have a try left, as a start
> whose ESP does not read is, the firmware -- which knows the disk -- left
> to count the try (the review's finding 1, the coordinator's ruling (b)).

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

> **Amended 2026-12-30** (roadmap M9.107, the block pinheld; attack-r4-2;
> Q-383): **a machine held back from its updates says so, whoever held it
> back.** A pin, a version renamed out of tries, a line of the ESP's
> refused list and a version below the floor are plain states on the ESP
> or in the firmware's variables that whoever stands at the machine at
> power-on, or holds its disk for a minute, can make. One judgement says
> them all (`atomos_update::held_back`): the pin as above, by where it is
> said; each version whose system entry has no try left; each line of
> `EFI/ATOMOS/update-refused`, with the version it names, as nothing signs
> the list (a store the disk holder cannot forge is not built here; the
> report names what it takes); the version that runs below its floor, as
> the floor's own check judges it (`atomos_update::floor::held`); an
> expired release -- the version that runs, as its verified root says it,
> built more than `VALID_DAYS` (thirty) days ago by a clock its keeper set,
> judged as a manifest's days are (`judged::within_its_days`), Q-383's
> "the device reports an expired release"; and an older version chosen at
> the menu (below). The writer refuses and waits by it, the claim
> `updates:unheld` (which replaces `updates:unpinned`, and is claimed where
> an administrator signs the machine's versions) asks it by running it, and
> the machine says each state with its cause and its one next step into
> its journal at every start (`atomos-update-held-back.service`, after
> `boot-complete.target`, so that no trial waits for it, and again once the
> clock is set) and at every pass of the writer -- one message of the
> journal's catalogue each (`update-held-back-*`). The journal is what
> leaves the machine unasked: `atomos-node` ships it to the project's
> telemetry receiver (roadmap M7.5), where the plane's alerts (M9.29) read
> it; nothing of its own is built for this. A push's answer says the
> refused line and the version out of tries apart, and the version that
> runs below its floor whatever the answer is (`atomos publish` says it as
> `running-below-floor`). Nothing is lifted by atomos: detect and warn.
> Acknowledging a pin set on purpose, which the brief asked for, is not
> built: decision 0154 holds acknowledgements to the configuration's
> described state, never to what happens in operation (the owner,
> 2026-12-20 23:12), and the question went to the coordinator.

> **Amended 2026-12-30 again** (the coordinator's rulings of 2026-12-30
> 18:50 and 20:45 on the block pinheld and its review): **no held state is
> acknowledged, and no field of the configuration declares a version a
> machine is held on** (decision 0154). Where `telemetry:` is not set, the
> states are read at the machine: in its journal, in the report it says to
> an administrator who asks (`atomos-update report`, a `held` line each,
> which `atomos publish` says), and by `atomos status` once that command
> is built (roadmap M9.107 names it as waiting). The expired release is
> measured as what it is: the version that runs is the newest moment of
> the inputs it was built from, and that moment is more than thirty days
> before today -- said with "lock newer inputs" as its next step, and
> failing no claim, so that the publication that cures it is never
> refused for it; `atomos validate` and `atomos publish` warn of such
> inputs before (`inputs-past-release-days`). An entry started under another
> version's name (`LoaderEntrySelected` naming a version that is not the
> one that runs) is a state of its own, said as such, and no version is
> written while it stands; the older version chosen at the menu is not
> said beside it, as the next start is that entry's again. The refused
> list is read as far as the writer keeps it (sixteen lines), a longer one
> said once as not the writer's.

> **Amended 2026-12-30** (roadmap M9.107; realuse-r10-1, measured on
> develop 36b35443e69; the coordinator's ruling of 2026-12-30,
> dispatch/notes/rulings-1230-1205.md: "(c), with one bound: the restart
> into the newest good version comes at the machine's ordinary moment for
> restarts, never over a person's work; until then nothing is written and
> the update says why it waits. A person who chose the older version chose
> it for that start."): **a version written while an older one chosen at
> the menu runs never goes over the newest version marked good.** The
> other slot then holds the newest version marked good, and a version
> written goes into it. Where the version that runs is older than a version
> whose system entry is on the ESP counting no boots (marked good) -- read
> from the ESP as `Newest::Passed` and `Newest::Unstarted` read it, never
> from a variable -- the writer writes nothing, a push's verdict and a
> fetched update's alike, and says why it waits: the version that runs,
> chosen at the menu, the newest version marked good, and that the machine
> starts into it at its next start. It asks no restart of its own
> (`Error::Waiting`, refused with no reason left in `RESTART`): the newest
> version marked good starts at the machine's next start of any cause, as
> the owner's D-20261229-2152-4 has ordinary updates wait for the next
> restart; the machine's ordinary moment for a restart is 05-restartrule's,
> which takes this state into its table. On that start the state holds no
> more, and the next pass writes a version newer than the one marked good
> (an older one offered meanwhile is said not to be written then either,
> and the version marked good offered again is said to start next). A
> version written and never started beside a running version that counts
> no boots stays `Newest::Unstarted`. Where a pin holds, the pin alone is
> said: the next start is its entry's, not the version marked good.

> **Amended 2026-12-30** (D-20261230-1159-4 as amended; the coordinator's
> rulings of 2026-12-30, dispatch/notes/rulings-1230-1205.md,
> rulings-1230-1315.md and rulings-1230-1355.md, realuse-r10-1): A choice
> at the boot menu is that start's alone. While the machine runs a version
> chosen so and a newer version marked good is on its ESP, the writer
> writes nothing and the update says why it waits; atomos asks no restart
> for it: the newest good version starts at the machine's next start of
> any cause (an ordinary update waits for the next restart,
> D-20261229-2152-4; the machine's own ordinary restarts are
> 05-restartrule's table), and the offered version is written after that
> start. A version of class security or exploited waits for no such start:
> the machine goes back to its newest good version first, by the security
> version's restart deadline, and then takes the security version; one
> restart more, and the newest good version is never written over (the
> coordinator, rulings-1230-1355.md, realuse-r10-1 (2)). Asking that
> restart is 05-restartrule's, with 05-updateclass's classes.

## What comes later

Seams the program names, each a check added where the others are:

- **The machine key's scope** (M18.30): a version signed by the machine key
  within what it may sign, beside an administrator's.
- **The TPM-anchored minimum version** (M9.19): built 2026-12-14 ([decision
  0078](0078-the-tpm-anchored-minimum-version.md)) -- a manifest of a day
  before the counter the TPM keeps is refused, whatever the running UKI is
  named; one of the same day not newer than the running version, by its
  build moment, as the manifest kept beside its UKI proves it (since
  2026-12-23: by the moment of its inputs, as its signed image says it).
- **The Management Server's revocation list** (M18.27), and its address as
  the update address's default where a project has one (M9.2).
- **A machine of several boot disks** writes the disk it started from; the
  others' slots follow from the same manifest once the writer is told of
  them (M9.1, part 4).

## Consequences

- *Amended 2026-12-30* (the coordinator's ruling, roadmap M0.547):
  **directories on the ESP are laid at installation, never made at run
  time.** A version that needs a new one makes it once, in the same ordered
  transaction as its first file (60-espcommit's). Linux's vfat names a
  directory it makes before the table holds its cluster and before that
  cluster holds `.` and `..`, whatever is synced after; a cut between
  leaves a name over a free cluster, and the next start reads the
  directory as an I/O error -- a cut of the update pass, started, could not
  look at `/efi/EFI/atomos/brake`. The sites the cuts found or the code
  shows: PID 1's `EFI/atomos` at the first start (atomos-init
  machine_id.rs:734), the vault's `EFI/atomos/vault` (atomos-tpm
  vault.rs:243), the update's directories (atomos-update esp.rs:832, :847
  and :875, `EFI/atomos`, the UKIs' too; :956, `loader/entries`), the
  brake ledger's (atomos-update ledger.rs:215 and :439; atomos-ledger
  store.rs:149, :194 and :281, its tree), the SSH host key's
  (atomos-modules ssh.rs:1232, a unit's `mkdir`) and systemd-boot's
  `loader`. The judge of every cut is built
  (REQ-TEST-897); the claim of the update pass that runs it lands with the
  last of these writers it judges, 63-espwriter.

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
  without its read-only bind of `/dev` (`BindReadOnlyPaths=/dev`: `ReadOnlyPaths=/dev` is undone by the API filesystems `ProtectKernelTunables=` and its kin mount, as the first boot under QEMU found); and `updates:units` whether every unit the
  updater's units require or want is there and chrony set the clock,
  failing where a drop-in requires a unit there is none of.
