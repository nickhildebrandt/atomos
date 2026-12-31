# 0078 -- The TPM-anchored minimum version, and the boot assessment by what the machine runs

**Date:** 2026-12-14 · **Status:** superseded in part; accepted 2026-12-14, by the
builder, as the implementation of roadmap M9.19 under Q-383 and Q-343;
built, stage 3 (the QEMU tests on the laptop) open · **Paragraphs:** §3, §7,
§12 · **Amended by:** [0094](0094-one-state-model.md) (corrected: "In its
place, the last version marked good");
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(a removed administrator reaches older images through the register);
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
(2026-12-25: a VM set's instance carries no minimum; the orchestrator and
the issuer hold it); amended 2026-12-29, the cost of a day's count
(roadmap M0.621, measurement 0522) ·
**Superseded in part by:** reconciliation R-52 (2026-12-20; noted 2026-12-24): the premise that
atomos writes no TPM code of its own is withdrawn, its own TPM code planned
as `atomos-tpm` over `tss-esapi` (roadmap M18.4, under Q-343 and Q-345)

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155 and M5.156), in what it says of chrony:** chrony is in no image. Where this record says the clock "chrony set", read the clock the time service set: the kernel marks it synchronised only through the time service's steerer, from sources that met the quorum (or the hypervisor's clock), and the units that judge by the clock ask the kernel (`atomos-time wait`, `atomos_config::schema::time::waited`) where they asked `chronyc waitsync`. The judgements themselves stand as written.

**Amended 2026-12-28 (roadmap M9.100 to M9.103, the block earlydoneupdate; the study earlydone, roadmap M24.79 as amended 2026-12-28): each act proves its own precondition, and a successor starts by the result, never by its predecessor's unit state.** systemd 257 may count a command of a unit alone in its PID namespace (`PrivatePIDs=yes`) as done while its program still runs -- about once in 13,000 starts among a boot's -- and starts what comes after it. The judgements of this record stand; how the units reach them changes: the raise's `floor record` and `floor raise` each read the boot's assessment themselves before they write the TPM, and write nothing for a version not marked good (the condition `marked-good` stays as the early skip); the check is one command and one process, `atomos-update floor check`, which reads the TPM itself (`floor read` is gone) and leaves its pass, `/run/atomos-update-floor/held`, on a passing verdict alone -- the raise's `floor held` after it touches no pass -- which `boot-complete.target` asserts (`AssertPathExists=`), so that a version is marked good on the check's own pass; and the fallback stays active once it ran, its reason left last and starting the reboot -- or a server's admission -- through a path unit and a target of its own (`atomos-update-trial-restart.target`), never through its success.

**Amended 2026-12-26 (roadmap M18.4, the block tpmnv; archreview-r22 R22-3, archreview-r35 R35-2, archreview-r37 R37-15; D-20261223-0423-2): the counter is defined by atomos Setup, and read, counted and written through `atomos-tpm`.** Every NV index of atomos's is one type, `atomos_cryptography::tpm_policy::nv::NvIndex` ([decision 0094](0094-one-state-model.md)'s table as amended the same day), and every act on one goes through `atomos-tpm`, which holds the index to the Name atomos defines it with before it reads, counts or writes it, in a session whose HMAC binds that Name. The units run the program -- `atomos-update floor read`, `floor held`, `floor record`, `floor raise` -- and no shell, no `tpm2-tools` and no `-C o`: **nothing at run time defines an index**. atomos Setup defines every one, under the owner hierarchy by the authorization it holds as it installs the machine, counts the counter to the installed version's day and writes the record beside it where PCR 7 already holds the machine's own -- its write policy stays `PolicyPCR` over PCR 7 until Setup escrows an owner authorization (decision 0094 as amended the same day) --, in one function (`atomos_tpm::nv::provision`); a missing index is said as not defined and the check fails closed, and one another program defined at atomos's handle is refused for what it is and never taken away. "This is provisioning: the first start of a machine defines the counter" below no longer holds, nor the run-time definitions and replacements of "Provisioning, raising, reading": what that section says of the units' order, their device, their group and the causes named stands. Row "Owner authorization set and forgotten" of the research is answered by Setup holding the authorization while it defines -- escrowed, roadmap M4.64 -- and persisting the storage root key while it holds it (roadmap M4.64, too); until M4.64 the owner's authorization stays empty, and root can still take an index away, which the next start says. `tpm2-tools` stays in the image for the brake's clock alone (`tpm2_readclock`) until `atomos-tpm` reads it.

> **Amended 2026-12-23** (roadmap M9.77; the owner's rule of 2026-12-23
> 07:20, D-20261223-0720-2: no mark file between two of atomos's
> programs): the root hash the running system was verified against
> (check 5, `Machine::root_hash`) is no longer a file `atomos-init` writes
> at `/run/atomos-init/root-hash` and the writer and the reporter are
> shown. `atomos-init` makes the verified root's device with the
> device-mapper identifier (`uuid`) `ATOMOS-VERITY-<root hash>`, from the
> same reading of the image's own command line its table is loaded with
> (`atomos_boot_disk::verity::Root::identifier`); the kernel never changes a
> `uuid` once set, and shows it at `/sys/block/<device>/dm/uuid`, where
> `atomos-update` reads it (`atomos_boot_disk::verity::identifier::read`). Of
> the three sources weighed (measurement
> [0227](../measurements/0227-where-the-running-root-hash-is-read.md),
> Debian's 6.12.122 kernel), it is the only one that widens no sandbox:
> the table (`DM_TABLE_STATUS`) needs `CAP_SYS_ADMIN` and the
> device-mapper's control device, and `/proc/cmdline` needs `/proc` shown
> whole (`ProcSubset=pid` hides it); `/sys` every unit already sees
> read-only. The writer and the reporter lose the `/run/atomos-init` bind;
> the other readers through `Machine::runs` -- the floor's check, the raise
> and the hardware's unit -- change nothing in their sandboxes. What they
> read is the kernel's, not another program's file, and forging it now
> needs `CAP_SYS_ADMIN` (renaming the device and making another), where
> the file was any root process's to write.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): the
boot assessment is named by what the machine runs, as its table always
read, no longer "by role".

> **Amended 2026-12-23** (roadmap M9.76; the owner's decision of
> 2026-12-23 06:40, D-20261223-0641-3, which amends Q-325 and this
> decision, with the coordinator's four rulings of the same day): **the
> version is inside the signed image, and the proof manifest is
> removed.**
>
> - **The version is the moment of the inputs.** A build's version is the
>   newest moment among its locked inputs -- today the newest `Date` of the
>   release files of the archive's state its lock holds
>   (`atomos_engine::upstream::Asked::newest`) -- written
>   `YYYYMMDDTHHMMZ`: a function of the lock alone, so that equal inputs
>   give equal bytes, the version among them. A test may still ask one
>   (`ATOMOS_BUILD_VERSION`); a build whose inputs have no moment and that
>   asks none is refused (`atomos_engine::build::Error::Unversioned`).
>   Before, the version was the moment the system was packed, which no
>   byte of the image could carry without two builds of one lock
>   differing. The minimum's day is therefore the inputs' day: a machine's
>   minimum moves with its lock, and a test machine is moved over by
>   installing it again (decision 0082).
> - **The version is in the signed image.** After every module the build
>   writes `IMAGE_VERSION=` and `ATOMOS_DECLARATION_SHA256=` -- the SHA-256
>   of the project's declaration lines: the administrators, the recovery
>   key and the velocity brake's limits
>   (`atomos_brake::declaration::Declaration`) -- into the image's
>   `/usr/lib/os-release`. Both are so in the UKI's `.osrel`, which
>   systemd-stub carries and Secure Boot's signature covers, and in the
>   root, which dm-verity holds every block of to the root hash of the
>   signed command line. `/etc/os-release` stays the image's link to
>   `/usr/lib/os-release`: `atomos-init` no longer writes a file of its own
>   there from the name of the UKI systemd-boot started (the makeshift
>   B3-27/B4-10, removed). `atomos-update` reads the version that runs from
>   the running root's `usr/lib/os-release`
>   (`atomos_update::release::Stated`), never from a UKI's name.
>   systemd-boot ranks the UKIs by the `.osrel`'s `IMAGE_VERSION`, which is
>   the moment in the UKI's name. The claim `identity:os_release` holds
>   `/etc/os-release` to be a link ending in `usr/lib/os-release` (broken by
>   the link pointed elsewhere); `updates:slot` still holds the image's
>   `IMAGE_VERSION` to be the name of the UKI systemd-boot started; and
>   `updates:floor` and `updates:recorded` read `/usr/lib/os-release`, and
>   are broken by an `os-release` bound over it that names a version of the
>   day before the minimum's epoch, the count 0.
> - **The proof manifest is removed**: the build's signed
>   `<machine>.update-manifest` and the passphrase it asked at every build,
>   `EFI/Linux/atomos_<version>.manifest` beside the UKI and the writer
>   keeping it there, and the six checks at start (`atomos_update::proof`,
>   `Unproven::*`) with the anchor that asked a manifest of every UKI once
>   the minimum was counted. Checks 1 to 5 and the anchor are succeeded by
>   the signed image itself: the version is inside what Secure Boot
>   verifies and dm-verity holds every block to. Check 6 is succeeded by the
>   writer (the coordinator's first ruling). One by one -- what each check
>   stopped, what stops it now, and the test that holds the successor:
>   1. **The manifest read whole, at most its largest.** It stopped a
>      truncated or oversized file taken for a proof. Nothing is read
>      beside the UKI any more: the version is read from the verified
>      root's `usr/lib/os-release`, and a UKI's `.osrel` by the reader the
>      writer and `atomos publish` share (`atomos_update::release::Stated`,
>      `atomos_boot_disk::slot::field`). Tests: `release::tests::*` (a text that
>      is no version names none, any text reads) and
>      `slot::tests::a_field_is_its_own_key_s_last_assignment_and_no_other_s`.
>   2. **The signer an administrator the image lists, by a key whose days
>      meet the manifest's.** It stopped a key that expired before the
>      minimum's day -- lost, or held by someone no longer trusted --
>      proving an older UKI renamed to a version of that day or after. No
>      administrator's key says what a version is any more: only the db key
>      that signs the UKI, with its `.osrel`, makes one, so an expired
>      administrator's key proves nothing newer because it proves nothing
>      at all. An update is still judged by its signer's days
>      (`judged::Refusal`). Tests:
>      `admission::an_image_the_db_key_signed_is_vouched_for_and_no_other`
>      (`atomos-image`, moved there 2026-12-28),
>      `judged::tests::a_signer_who_is_no_administrator_or_signs_no_more_is_refused`.
>   3. **For this project and this machine.** It stopped another project's
>      or another machine's manifest laid beside a UKI. Another project's
>      UKI is not signed by the db key this machine's firmware holds, and
>      does not start; another machine of the project shares the db key, but
>      its image opens nothing this machine sealed, which is sealed to the
>      machine's own PCR policy key ([decision
>      0065](0065-the-signed-pcr-policy.md)); an update for another machine
>      is refused by the writer. Tests:
>      `deliver::a_tpm_opens_what_is_sealed_to_the_policy_key_as_the_stub_leaves_it_and_never_after`,
>      `judged::tests::a_manifest_for_another_machine_or_an_older_version_is_refused`,
>      `qemu::pushed::a_publication_for_another_machine_is_refused_by_its_key_and_by_the_machine_s_receiver`.
>   4. **For the version the UKI is named for.** It stopped an older UKI
>      renamed to a newer version's name, its own manifest renamed with it.
>      A renamed UKI still says its own version in its signed `.osrel`,
>      which systemd-boot ranks by and the minimum holds it to. Tests:
>      `qemu::floor::an_older_uki_renamed_to_a_newer_version_is_held_to_its_own_on_trial_and_starts_again_at_once`,
>      `qemu::floor::an_older_uki_started_uncounted_under_an_irregular_name_says_its_own_version_and_fails_its_check`.
>   5. **The root hash the running system was verified against.** It
>      stopped another system started under a version's name beside that
>      version's manifest. The version is read from the running root,
>      which dm-verity holds to the root hash of the signed command line, so
>      another system says its own version; and the writer holds an
>      update's UKI to its manifest's root hash. Tests:
>      `qemu::versioned::a_booted_image_says_through_its_os_release_link_the_version_its_signed_uki_states`,
>      `writing::a_uki_is_held_to_its_manifest_by_its_root_hash`,
>      `judged::tests::another_system_under_the_version_that_runs_is_refused`.
>   6. **What the manifest declares is what the image carries.** It stopped
>      a manifest that declared one set of administrators, recovery key or
>      brake limits over an image of another, so that the brake counted a
>      publish's acts by one and the machine trusted the other. The build
>      stamps the digest of the declaration into the signed `.osrel`, the
>      writer refuses an update whose manifest declares otherwise before
>      the UKI is put in place (`written::Error::Understated`), the files
>      the image carries in `/etc/atomos` digest to it, and `atomos publish`
>      declares each version's own, as its build recorded it (below).
>      Tests:
>      `build::tests::a_root_is_stamped_with_its_version_and_what_it_declares_or_said_refused`,
>      `writing::a_uki_is_held_to_its_manifest_by_what_its_image_declares`,
>      `golden::what_the_image_carries_in_etc_atomos_digests_to_what_its_build_stamps`,
>      `store::tests::what_a_version_declares_is_its_own_record_s_held_to_what_its_image_says`.
>
>   **The anchor**, once a proven version raised the minimum, refused a
>   UKI whose manifest was taken away, which otherwise ran held to its
>   name alone. There is nothing left to take away: the version is in the
>   signed image, read from the verified root at every start. Tests:
>   `qemu::floor::beside_a_counter_ahead_a_record_taken_away_holds_a_version_older_than_thirty_days_closed`
>   and the claims `updates:floor` and `updates:recorded`, broken by an
>   `os-release` bound over the root's that names a version of the day
>   before the minimum's epoch.
> - **What moves with it**: a version with the record of the last proven
>   version lost and the minimum ahead of the clock is admitted where its
>   own signed moment is at most 30 days old ([decision
>   0094](0094-one-state-model.md), amended the same day); the velocity
>   brake's ledger no longer begins an epoch for a version that ran
>   unrecorded ([decision 0097](0097-the-velocity-brake.md), amended); and
>   the check at start of the running version's own hardware requirements
>   is gone ([decision 0099](0099-hardware-requirements-per-image.md),
>   amended).
> - **Open.** The configuration is not yet a locked input with a moment of
>   its own (roadmap M9.78). Until it is, two images built from one lock
>   have one version, and a configuration changed alone is refused, said,
>   never passed over: `atomos publish` refuses to keep a build whose UKI
>   is another than the one kept under its version, naming both files, and
>   to take a machine that runs another system under the target version
>   for one that runs it already (`Store::runs_kept`, by the root hash its
>   report says), and
>   the writer refuses a manifest of another system under the running
>   version (`judged::Refusal::Twin`), saying that two images of the same
>   inputs' moment are told apart by nothing a machine orders by. The
>   administrator locks the inputs again (`atomos lock update`) once the
>   archive moved on, which gives the build a version of its own. A
>   manifest of the running root hash itself stays nothing to write.
> - **Each version declares its own** (roadmap M9.79, the coordinator's
>   ruling of 2026-12-24, choice b). A build of a machine that takes
>   updates keeps its declaration's lines in its record
>   (`atomos_engine::manifest::Manifest::declaration`); `atomos publish`
>   declares each hop by its own record's lines, held to the digest its
>   signed `.osrel` carries, never by what the project declares by then. A
>   key renewed or an administrator added since a barrier was built so
>   never strands a machine behind that barrier.
>
> The sections below keep the reasoning of 2026-12-14 and 2026-12-15.
> Where they describe the manifest beside the UKI, the proof, its checks
> and its anchor, or the version as a name nothing signs, this amendment
> replaces them; each such place is marked.

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325), in "Revocation reaches no
> older image" below: with a plane, an administrator's removal reaches a
> machine started on an older image through the admission register, which
> the machine holds as state outside its image, so the older image's own
> list brings no removed key back. The epoch of the administrators' list
> (roadmap M9.69) stays for projects without a plane, whose machines read
> the image's list.

> **Amended 2026-12-27** (mediumsetup, roadmap M8.29; the coordinator's
> ruling of the same day on D-20261223-0641-3): an installer medium trusts
> what every installed machine trusts -- the UKI's signature and the
> version it carries. It holds no manifest beside a machine's UKI: atomos
> Setup, started from the medium, takes the version from the name of the
> signed UKI whose command line names the root the kernel verified, as on
> an installed disk, and nothing on the medium proves it otherwise.
>
> What holds today, and no more: the firmware judges the UKI's signer, by
> Secure Boot's db, at the machine's next start; atomos Setup judges
> neither the signer nor the version before it writes -- it writes an
> image signed by another key, or older than the project's newest, as it
> is, and only that next start refuses the one, and the TPM's minimum
> (above) the other once the machine holds one. The anchor for Setup's
> own judgement is the project's certificate inside the running, verified
> image, the version being the signed image's own, not a file's name; that admission, for
> Setup and the update alike, is roadmap M8.51 (02-imageadmission), not
> built.

> **Amended 2026-12-28** (imageadmission, roadmap M8.51; the 2026-12-27
> amendment above, now built): **atomos Setup and the update admit a UKI
> before the first byte is written, by one check.** The anchor is
> `/usr/lib/atomos/secure-boot-db.pem` in the running image's verified
> root, which the build writes there as data: the project's db
> certificate. The file is read as a list, and a version signed by any key
> it names is admitted, as a rotation needs; but no build writes a second
> certificate yet -- every image names the one key it was signed with.
> The build that lays the project's next certificate beside the present
> one is roadmap M3.345 (`key rotate secure-boot-db`); until it is built,
> a running machine whose project changes its db key admits no version the
> new key signs, and stays on the version it runs until it is installed
> again. The check is `atomos_image::admission::admitted`: the
> UKI's Authenticode signature believed by
> `atomos_image::signed_data::Vouching` -- the one reader of it, which the
> build's signer (`atomos_engine::secure_boot`) makes signatures with too
> -- and the version the UKI's signed `.osrel` says, never a file's name
> nor a manifest. It is refused, said in Setup's words and in the journal,
> as another project's image, not signed, damaged, saying no version, or,
> in Setup, older than the version the running image is; the update keeps
> its minimum (above), which judges the version after the signature is
> believed. The anchor is the image that runs, and so is the judge: a
> medium whose image is wholly another project's runs that project's
> Setup, which only the firmware's db judges; what Setup itself refuses is
> a UKI another key signed than the ones the image it runs from names --
> another project's UKI beside its own root, as a medium altered after it
> was written would be -- and one older than that image. What is admitted
> is what is written: the update holds the UKI
> in memory from its admission to its write, Setup the bytes it read.
> atomos believes less than firmware does: firmware starts any image whose
> signature chains to a certificate in db (UEFI 2.11 §32.5.3), atomos
> admits only a signature made as its own signer makes one -- the same
> `SignedData`, byte for byte, by a key the list names. Where Setup took
> the version from the UKI's file name (the amendment above), it takes it
> from the signed `.osrel`. Tests: `atomos-image`'s `tests/admission.rs`
> (the partition over signer, damage and version, and sbverify as the
> differential oracle), `atomos-setup`'s
> `started::tests::the_uki_is_admitted_by_the_running_image_s_project_and_version_before_anything_is_written`,
> `atomos-update`'s
> `writing::a_uki_the_running_image_does_not_admit_is_refused_before_anything_is_written`,
> the fuzz target `admit_uki`, and the QEMU tests
> `installed_by_setup::atomos_setup_refuses_a_uki_of_another_project_or_older_than_its_own_before_anything_is_written`
> and `pushed::a_uki_another_project_signed_is_refused_before_anything_is_written`.
> **Amended 2026-12-25** by [decision
> 0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
> (roadmap M5.121; the owner's F8, voice, 2026-12-20 about 02:50; research
> `stateless-ha.md` §4.7): **an instance of a VM set in atomos's own
> cluster carries no minimum version.** Its vTPM is made with it and gone
> with it, so an NV counter there would count nothing across instances,
> and it runs no updater to raise one. The minimum moves out of the
> instance: the orchestrator deploys only image digests at or above the
> workload's minimum, which the cluster's signed configuration holds, and
> the node's issuer refuses an identity to an instance whose image is
> below it (roadmap M11.18). Every machine with a disk -- an atomos image
> on a foreign hypervisor among them (F9) -- keeps its minimum in its TPM
> as written below.

## Context

Q-383 (the owner, 2026-12-12): once a new image has passed its boot
assessment it is the version, and there is no going back; the image before
is taken only when the new one fails to start, as systemd's boot counting,
`boot-complete.target` and `systemd-bless-boot` judge it; the checks are
derived from the role, of the device alone; counting covers a new image's
first starts alone, and on an ordinary reboot a failing check is an alert,
never a fallback; the TPM-anchored minimum version is raised when an image
is marked good, and an older image is refused. Standard facilities, no
mechanism of atomos's own.

The gap it closes (QA, confirmed): the updater held a manifest to the
version that runs, and that version is the name of the UKI on the ESP
(`atomos_boot_disk::slot::version`, `LoaderEntrySelected`), which nothing signs
-- a version is never in the image's bytes (Q-325). Whoever renames the
running version's UKI lower makes an older, validly signed release newer
than the name, and the updater wrote it. And the minimum below would be no
better held by a name: an older UKI renamed to a newer version's name would
pass the check of its start (the security review of 2026-12-15, closed by
[the version that runs is the proven one](#the-version-that-runs-is-the-proven-one)).

Already decided, and holding this design to: no TPM code of atomos's own
(`docs/planning/decided.md`, the vault's point 1); no external command in
atomos's own code (§3) -- what reaches a system facility is written in the
units (decision 0067); every device has a TPM 2.0, and there is no path
without one (Q-343, Q-405); the minimum in the sealing policy is out of
reach of systemd 257 and stays a named gap (decision 0065).

> **Superseded in part 2026-12-20** (reconciliation R-52, noted here
> 2026-12-24 by recordsconform): the first premise above, of no TPM code
> of atomos's own, is withdrawn -- `docs/planning/decided.md` records, at
> the vault's point 1, that atomos's own TPM code is planned as
> `atomos-tpm` (roadmap M18.4). The other premises stand; what this record
> built on the withdrawn one is unchanged until M18.4 is built.

What follows was measured on Debian 13's `tpm2-tools` 5.7 against `swtpm`
0.7.1 (the oracles of `atomos-update/tests/floor.rs`)
and read in TPM 2.0 Library Part 1 §37 (NV memory) and Part 3 (`NV_Increment`,
`NV_DefineSpace`, `NV_UndefineSpaceSpecial`).

## Research: where a monotonic minimum can live in a TPM

| Option | Monotonic by | Lowered by root? | Cost per raise | Standard |
| --- | --- | --- | --- | --- |
| **NV counter** (`TPM_NT_COUNTER`) | the TPM: `NV_Increment` adds one, nothing else writes it | **No.** An owner index can be taken away (`NV_UndefineSpace` with the owner's authorization, empty on every Linux machine), but a counter defined again starts above the highest count any counter of the TPM ever had -- measured: taken away at 200, defined again, first count 201. `TPM2_Clear` takes it away the same way, and takes the owner's seed, every sealed secret, with it | one increment a unit | yes: TCG's rollback counter, `tpm2_nvincrement` |
| Ordinary index, written once (`TPMA_NV_WRITEDEFINE`, `NV_WriteLock`) | nothing: locked, not ordered | yes: taken away and defined again lower | one write | yes, but not monotonic |
| Ordinary index under a policy (`PolicyNV` "current < new", `PolicyCpHash` binding the write, `PolicyAuthorize` by a key the build holds, one signature per version) | the TPM, given an authority | no | one write; a session of eight commands | the parts are; the protocol is atomos's own, the build signing every version, the session spread over eight processes |
| `TPMA_NV_POLICY_DELETE` to keep an index from being taken away | -- | -- | -- | refused for an owner index: only the platform hierarchy may define one (measured: `TPM_RC_ATTRIBUTES`) |
| Owner authorization set and forgotten | would keep root from taking any owner index away | -- | -- | takes the owner hierarchy from every other user of the TPM, `systemd-tpm2-setup` among them; and `TPM2_Clear` by the lockout's empty authorization resets it |
| NV extend index (`TPM_NT_EXTEND`) and a log | the TPM, as a PCR | no | one extend | yes, but the version is in the log, not the TPM: a log lost is a machine that never updates again |
| Bit field (`TPM_NT_BITS`) | the TPM: bits only set | no | one write | 64 bits: 65 states in order, not a version |
| systemd 257 | -- | -- | -- | nothing: `systemd-pcrlock`'s NV policy index is written with a secret root holds, and NvPCRs are systemd 258's |

**The NV counter is chosen**: the one standard object a TPM keeps
monotonic by itself, which root cannot lower even by taking it away, and
which needs no authority, no signature per version and nothing beside it
on the disk. Its only cost is that it adds one at a time.

## Decision

### The counter

- **One NV counter**, `0x01A70001` in the owner's range of NV indices
  (`0x01800000`--`0x01BFFFFF`, which no specification hands out): a counter
  (`TPM_NT_COUNTER`), counted and read by its own empty authorization value
  (`TPMA_NV_AUTHWRITE`, `TPMA_NV_AUTHREAD`) so that no hierarchy's is
  needed, no dictionary-attack lockout (`TPMA_NV_NO_DA`), eight bytes
  (`atomos_version_floor`). Anything that may open the TPM may raise it;
  nothing may lower it -- which cuts both ways: what may open the TPM may
  also raise it past every release, and nothing brings it back ([a
  minimum ahead of the clock](#a-minimum-ahead-of-the-clock)).
- **Not `TPMA_NV_ORDERLY`**: a TPM keeps an orderly counter in RAM and,
  after a shutdown it was not told of, moves it on by as many counts as it
  might have lost -- days of a minimum gone ahead of every release.
- **Checked to be the counter by its Name**: what `tpm2_nvreadpublic` says
  the TPM names the index has to be the SHA-256 Name of a counter of exactly
  these attributes, counted (`TPMA_NV_WRITTEN`), with no policy -- held to
  the Name swtpm gives such a counter. An ordinary index at the handle,
  which its owner could write lower, is refused rather than read as the
  minimum.

### The encoding: a day, from 2026-01-01

A version is its build's moment to the minute (Q-325). *Amended
2026-12-23:* the moment of its locked inputs (above); the encoding is
unchanged. A counter adds one at a time, so the unit it counts in is what a
raise costs:

| Unit | A month's raise | The first definition, in 2027 | in 2036 |
| --- | --- | --- | --- |
| minute | 43,200 increments | ~525,600 | ~5.3 million |
| hour | 720 | ~8,760 | ~87,600 |
| **day** | **30** | **~365** | **~3,650** |

An increment through `tpm2-tools` takes 9 ms on swtpm, the process's own
start most of it; a discrete TPM's NV write takes 10 to 40 ms more, and some
TPMs refuse a burst of writes for a while (`TPM_RC_NV_RATE`). A minute's
counter would hold a machine's TPM for hours after a year offline; an
hour's for minutes at every first start. **A day's count stays within
seconds for decades**: a count of 1 is 2026-01-01, before the first version
(2026-12-13); the count of a day `d` is `d - 2026-01-01 + 1`. *Amended
2026-12-26:* the cost above counted one program's start a day; the raise
starts four and sends 15 TPM commands a day, and took 35 to 71 s on a
tested machine at 359 days, 0.1 to 0.2 s more each day (measurement 0434).
A day's count is no longer within seconds; the raise counted by one
process through one TPM context (R-52's `atomos-tpm`, roadmap M18.4) is
what brings it back. *Amended 2026-12-29* (roadmap M0.621, measurement
0522): one process still took 17 to 45 s at 361 days -- seven commands
and a salted session's start for each read and each count, behind the
kernel's resource manager. The raise now holds the counter to its Name
once and counts on in one session, a read before each count: two TPM
commands a day, the stand-in for Setup's count 6 to 8 s where it took 16
to 24 s. The granularity stands.

**The granularity**: the minimum is the day of the version marked good. A
version of an earlier day is refused by the TPM's minimum whatever the
version that runs is said to be; one of the same day, older by the minute,
is refused by the version that runs, as before -- so the one rollback left
is to a release of the same UTC day as the version marked good, put on the
ESP by someone who may write it. A finer minimum would cost the raises
above; a release refused the same day it was made is a hotfix the
administrator also withdraws from the address.

### The version that runs is the proven one

*Superseded 2026-12-23* (the amendment above): the version that runs is
the `IMAGE_VERSION` of the running root's `/usr/lib/os-release`, the same
bytes as the signed UKI's `.osrel`; no manifest lies beside a UKI, and
nothing below of the proof, its checks, its anchor or `atomos-init`'s
`/etc/os-release` is built any more. The section stays for the attacks it
names, which the signed version answers.

No byte of a UKI says the version it is (Q-325, the owner's, which this
decision keeps): two builds of the same inputs are one UKI and one system,
under the newer version. What says a version is a signed statement held
outside the image -- the update's **manifest**
([decision 0067](0067-atomos-writes-its-own-updates.md)), which an
administrator signs over the project, the machine, the version, the root
hash and each part's size and SHA-256, the UKI's among them -- and, since
[decision 0099](0099-hardware-requirements-per-image.md), what the version
needs of a machine's hardware, two lines before `expires`. It lies
beside the UKI on the ESP, `EFI/Linux/atomos_<version>.manifest`
(`atomos_image::disk::boot_manifest`), which systemd-boot, taking `.efi`
files alone, leaves be -- and **no UKI is laid without it**:

- **the build** of a machine that takes updates signs one for the version
  it built, once the UKI is signed for Secure Boot, with the key of an
  administrator the project admits -- opened by the person who builds,
  its passphrase asked before the first step, as the build already holds
  the project's db key (`atomos_engine::proof::Prover`,
  `atomos_update::proof::of_a_build`) -- and lays it beside the UKI on
  every disk it writes (`atomos_image::disk::System::proof`) and beside
  its images, `<machine>.update-manifest`. It is a **proof and no
  update**: its first line, which its signature covers, is
  `atomos-proof 1` rather than `atomos-update 1`
  (`atomos_update::manifest::Purpose`), and no machine takes it as an
  update (`judged::Refusal::Proof`) -- so no build an administrator signs,
  a test build among them, is an update for every machine of its name;
  publishing a version stays `atomos publish`'s (decision 0098). It
  expires the day it is signed, which bounds the
  days its signer's key must meet (check 2), and proves the version for
  good. What it signs is held at once to what the machine will ask of it
  (`atomos_update::proof::proves`), the root hash its UKI's command line
  names among it;
- **an installation** -- onto disks of its own, or beside another system
  -- copies the build's manifest onto every ESP it writes, after holding
  it to the UKI it installs, and refuses before the first byte where there
  is none or it does not prove that UKI. It never signs: the machine
  holds no administrator's key, and root never builds;
- **the writer** keeps the manifest it took, as it was signed, beside the
  UKI it writes (`atomos_update::esp::Esp::keep_manifest`), whole and
  synced before the UKI is put in place, taken away with the UKI.

`atomos-init` writes the name of the entry systemd-boot started into
`/etc/os-release` as `IMAGE_VERSION`, as before this decision: a claim,
which nothing signs -- and only where the name is exactly a version's
UKI's, `atomos_<version>.efi` or with the boots systemd-boot counts,
`+<left>` or `+<left>-<done>`, decimal (`atomos_boot_disk::slot::version`). An
entry that begins as one and is not -- `atomos_<version>+x.efi`, whose
suffix systemd-boot does not strip, or a Type #1 `.conf` entry, which
starts whatever file it names -- names no version: said by `atomos-init`,
and the check of the boot's assessment fails for a version it cannot
name. *(Amended 2026-12-28, roadmap M8.32: the entries are atomos's own
Type #1 entries, `atomos_<version>.conf` with or without its count and
`atomos_<version>-setup.conf`, and the version is read from their IDs; a
`.efi` name, and an `@<profile>` one, name no version.)* Beside it, `atomos-init` records the root hash it gave dm-verity,
from the UKI's signed command line, at `/run/atomos-init/root-hash`
(`atomos_init::slot::ROOT_HASH`), which only root writes and the writer
is shown read-only. The **proof** is `atomos-update`'s
(`atomos_update::proof`), asked by every reader that judges by the version
that runs -- the check of the boot's assessment, the raise and the writer
(`Machine::runs`) -- in this order:

1. the manifest beside the UKI of the version named reads, whole;
2. its signature is one of the administrators the image lists -- in the
   verified root, so held by the UKI's own signed command line: the key a
   machine trusts for manifests is inside the signed image -- by a key
   whose days meet the manifest's own, from the day before its version was
   built to the day it expires, the days a writer could have taken it on
   or a build signed it on.
   Not judged on today: a signature that held does not stop holding when
   its key expires, or every version would stop being proven with its
   signer's key. So a key that expired before the minimum's day proves no
   version of that day or after it, whoever holds it now;
3. it is for this project and this machine;
4. it is signed for the version the UKI is named for -- an older UKI
   renamed to a newer version's name, its own manifest renamed with it, is
   the version its manifest names (`Unproven::Misnamed`);
5. its root hash is the one the running system was verified against, as
   `atomos-init` recorded it (`Machine::root_hash`,
   `Unproven::OtherSystem`): an older UKI started under a version's name
   beside that version's manifest starts another system.

**Bound to what booted, not to a file chosen by name** (the third review,
2026-12-15). Check 5 first hashed the UKI file on the ESP that the name
pointed at -- the file `LoaderBootCountPath` named, else the version's own
name, else the first of its other names. The firmware may have started
another: an older UKI written as `atomos_<new>+x.efi` and made loader.conf's
`default` runs uncounted, its entry naming `<new>`, while the file checked
was the genuine `atomos_<new>.efi` beside it -- the old version proven as
the new, the minimum passed in silence. The same through a Type #1 entry
naming any file, or a counted name whose rename the firmware could not
make. The root hash binds the proof to the system dm-verity verifies every
block of, and through it to the UKI: the root hash comes from the UKI's
command line, which Secure Boot's signature covers -- a UKI that names a
version's root hash is that version's build, as no other build makes one.
So no file on the ESP is read for the proof at all, and the strict entry
name above is defence in depth beside it. Cross-checked against
`StubImageIdentifier`, which systemd-stub 257 sets to the UKI's path, it
would add nothing: a path again, and the root hash already binds what it
would. The firmware's event log (PCR 4) names the UKI's Authenticode
digest, which the manifest does not carry, and would put a TCG event-log
parser on the machine; neither is built.

**The anchor.** Every UKI is laid with its manifest; so, once a version a
manifest proves was marked good, a UKI with none beside it is one whose
manifest was taken away -- an older UKI renamed newer is told from a newer
one by nothing else. The minimum says when that is: it is **anchored**
once counted past its first count (`Floor::anchored`, a count above 1),
which a TPM that never had a counter gives and no version is of -- only a
version a manifest proves raises it. From then on no manifest there is
refused as a manifest that refuses the UKI is (`Unproven::Required`).

The anchor is the counter itself, not an index of its own. A bit field
(`TPM_NT_BITS`, bits only set) was weighed and rejected: root, which holds
the owner's empty authorization, takes such an index away, and
`TPM2_Clear` -- the owner's, or the firmware setup's "clear TPM" --
removes it, and either defines it again with no bit set: the anchor gone,
the gap open again. A counter is defined again above every count it had,
through both (held to swtpm by the oracle, `tpm2_nvundefine` and
`tpm2_clear`); so the anchor is exactly as strong as the minimum it
anchors, and costs no NV index, no command and no write more. A counter
another counter ran ahead of anchors without a proven raise: a manifest
is then asked where none was needed, and every disk a build lays carries
one.

| What the proof finds | The check of the boot's assessment | The raise | The writer |
| --- | --- | --- | --- |
| Proven | the version held to the minimum | to its day | a manifest held to it and the minimum |
| Refused (2--5, or a manifest that does not read) | fails, the cause said: on trial the machine falls back | none, the unit failed | a manifest held to the minimum alone, said at the highest priority |
| **No manifest there, the minimum anchored** (`Unproven::Required`) | fails, the cause said: on trial the machine falls back | none, the unit failed | a manifest held to the minimum alone, said at the highest priority |
| **No manifest there, the minimum not anchored** (`Unproven::Absent`) | the name held to the minimum, said at the highest priority | none, said at the highest priority; the count kept | a manifest held to the minimum and the name, said at the highest priority |

**Not anchored** is a state of before the first boot marked good alone,
and practically never met: a manifest taken away before any proven
version was marked good. (A disk an older build laid, which carries no
manifest, was the other case; since decision 0082 no such disk is in
scope, and the state stays for the manifest taken away.) Its name is all there is, held to the
minimum -- its first count, the epoch's day, so held to no version -- and
it raises nothing; said at the highest priority at every start, the one
state in which a name nothing signs is believed. Installing the machine
again from a build of this atomos ends it. Failing it closed instead was
weighed and rejected: no proven version ever ran there, so nothing older
is being rolled back to, and a machine whose manifest was taken away
would stay on no version marked good.

**A refused proof locks no update out** (the third review, 2026-12-15).
The writer first wrote nothing while the version that runs was not
proven; then a manifest lost from the ESP -- fsck, a torn write, an
attacker -- on a TPM that anchored the counter at its first definition
would refuse every update for good, and only a
reinstall would recover. So the writer still writes: no version is
believed to run (`judged::Running::version` none), a manifest is held to
the minimum the TPM holds alone -- not to "newer than the version that
runs" -- and what it writes proves itself by its own manifest, kept
beside its UKI, on its trial. Said at the highest priority on every pass.
The minimum still refuses every version below it, so this opens no
rollback.

What is left: **a start that is not on trial** -- an older UKI put under an
uncounted name, or chosen at the boot loader's menu -- fails the check as
any refused proof does, an alert, and raises nothing, but is
not stopped: a version started below the minimum is said, not stopped,
as decided above for every refusal. And the firmware TPM whose NV memory
its setup erases whole, or a discrete TPM replaced: the minimum and its
anchor go together, the machine back at its first count -- the
minimum's own limit, said in "A minimum ahead of the clock".

**Revocation reaches no older image** (the third review, 2026-12-15). The
administrators a proof is held to are the list in the verified root of the
version that runs -- so an older image, started again, brings its own
list back. A key a later image removed, and that has not expired, still
proves any version up to its expiry on an image that lists it: removing an
administrator protects machines against that key only once it expires, or
once the minimum passes every version it could prove. Keep administrator
keys short-lived. Closing it needs an anchor outside the image: the
minimum version of the administrators' list -- an epoch the manifest
carries and the floor's check holds to a value only raised, beside the
counter. Not built in this decision (a follow-up).

The ways a version could be signed that this departs from:

- **The UKI's signed command line** (`atomos.version=`, built and booted
  on 2026-12-15, and withdrawn the same day): the version in the UKI's
  bytes breaks Q-325 -- two builds of one configuration are no longer one
  UKI, and the reproducibility check would compare builds asked for one
  version. The coordinator would not break Q-325 for it; the manifest
  outside the image is the same signature's strength without it.
- **`.osrel`'s `IMAGE_VERSION`**: in the UKI's bytes, as above; and
  systemd-boot 257 ranks entries by it, which the writer's rename relies on
  ([decision 0067](0067-atomos-writes-its-own-updates.md)). *Chosen
  2026-12-23* (the amendment above), with the system's own `os-release`
  below: once the version is the moment of the inputs, it no longer breaks
  Q-325, and the rename it would make redundant is a follow-up of 0067's.
- **The system's own `os-release`**: in the system's bytes, as above.
- **A statement signed by the build's db key**: covers a built disk too,
  but a second signed format beside the manifest, and the db certificate
  carried in the root to check it -- a key that signs boot code, used for
  data.

### Provisioning, raising, reading

Every command that reaches the TPM is `tpm2-tools`, written in the units
(§3, decision 0067), told the TPM's resource manager
(`TPM2TOOLS_TCTI=device:/dev/tpmrm0`); the program reads what they leave
and decides. The units are root without a capability, and Debian's
`tpm-udev` gives `/dev/tpmrm0` to the user and group `tss` (mode 0660): they
open it as members of `tss` (`SupplementaryGroups=tss`), never by
`CAP_DAC_OVERRIDE`, which would pass every file's mode. Found by the first
boot under QEMU (2026-12-14): without the group, `tpm2-tools` could not
open the device, and the floor's unit named a TPM that did not answer.

- **`atomos-update-floor.service`**, on every start, before
  `boot-complete.target`, which requires it, and after the TPM's device
  (`Wants=` and `After=tpm2.target dev-tpmrm0.device`). Each pass asks the
  TPM which NV indices it holds and takes the one step the answer calls
  for: the counter defined where the TPM has none; counted once where its
  public area does not say `written` -- the TPM then sets it above every
  count it ever had, at least 1 -- and read, with its public area, into
  `/run/atomos-update-floor` where it does. A read that fails for a moment
  is tried again, and never counts a day: only an index the TPM says was
  never written is counted. A TPM that does not answer, or refuses a step,
  is tried again for a minute -- a second's pause, doubling up to eight --
  and then the step and what `tpm2-tools` said are recorded. Then chrony
  is asked whether it set the clock ([the clock a trial is judged
  by](#the-clock-a-trial-is-judged-by)), and `atomos-update floor held`:
  the cause named, by the TPM's response code,
  where it refused -- not reached; the owner hierarchy's authorization set
  by another system (`TPM_RC_BAD_AUTH`), with `tpm2_changeauth` as the way
  back; NV memory full (`TPM_RC_NV_SPACE`); busy for the whole minute
  (`TPM_RC_NV_RATE`, `TPM_RC_RETRY`) -- otherwise the counter's Name
  checked, and the version that runs of its day or later. **This is
  provisioning**: the first start of a machine defines the counter, as
  nothing at the install can -- the installer runs on another machine, and
  its TPM is not this one's. (Amended 2026-12-26: atomos Setup defines it,
  on the machine it installs; nothing at run time does.)
- **`atomos-update-raise.service`**, once `systemd-bless-boot` says the boot
  is `good`, or `clean` -- a version never on trial, or marked good on an
  earlier start -- and chrony set the clock; where `systemd-bless-boot`
  cannot say -- the ESP not mounted -- the unit fails, said at an alert's
  priority, rather than skip as on trial: `atomos-update floor raise`
  says the **count the counter is raised to**, the day of the version that
  runs, and each pass reads the counter and counts it once where it is
  short of that. An increment whose answer was lost is read, not counted
  twice, and the counter never passes the target. A refused increment is
  tried again under five minutes of pauses, the pause reset by each
  increment that counted; a raise that counted at all when the TPM stops
  answering is progress, said, and the next start raises it on -- one that
  counted nothing fails the unit. The counter is read again last. A version
  built after tomorrow raises nothing -- a build host's clock ahead -- and
  one started under another version's name raises nothing either.
- **The writer** is shown `/run/atomos-update-floor` read-only
  (`BindReadOnlyPaths=`) and reaches no TPM itself; it judges every
  manifest by the counter (`judged::Refusal::Floor`), and refuses
  everything where the units left nothing, a refusal, or another index: no
  update is written without the minimum.

**A machine without a TPM** is not supported (Q-343): its floor unit fails,
its boot assessment with it, and no update is written. There is no
unanchored mode, and no warning to acknowledge one.

### A minimum ahead of the clock

No version is marked good on a day to come, and the raise never counts past
tomorrow -- so a counter whose day is after tomorrow was counted by
something else: a process that may open `/dev/tpmrm0` counting it, or
another counter it defined, counted -- an orderly one, cheaply, to millions
-- and took away, the TPM then starting atomos's counter above it; or a
counter another system left behind. Nothing lowers it again, and enforcing
it would refuse every update, for good. So such a minimum is **its own
state** (`atomos_update::floor::Minimum::Ahead`), judged by the clock
chrony set:

- **The raise** refuses to raise it, at the highest priority: its unit fails
  on every start, a lasting alert.
- **The writer** says it at the highest priority on every pass, and holds a
  manifest to the version that runs alone -- newer than it, as before the
  minimum was kept. Updates go on.
- **The check of the boot's assessment** never fails a trial for the
  minimum itself: the version that runs held to a minimum of its day or
  before passes without the clock asked; one of an earlier day passes as
  ahead where the minimum is after tomorrow by a clock chrony set, said at
  the highest priority, and fails below a minimum in force -- and where
  chrony did not set the clock (below).
- **Beside it, and in its place, the last version marked good**
  (the third review, 2026-12-15; corrected by decision 0094): the raise
  records it before it raises the counter, whatever the counter does, in an
  ordinary NV index of the TPM beside the counter
  (`atomos_version_floor::proven`, `0x01A70002`), written under a policy of
  PCR 7 alone -- the Secure Boot state this start measured -- never lower.
  A version of an earlier day than it fails the check at every start
  (`floor::Error::BelowProven`), whatever the minimum. The record is made,
  as none, before the counter is first counted; a counted counter with no
  record beside it is a record taken away, and one written under another
  Secure Boot state is trusted by nothing. With either, or a record the TPM
  did not answer for, and the minimum ahead, a version fails the check
  closed (`floor::Error::Unrecorded`) -- never read as none -- unless the
  manifest beside its UKI is an update an administrator signed for this
  machine and still taken, which records itself once it is marked good: so
  no update is locked out, and a rollback to an older release refused.
  (Amended 2026-12-27, decision 0094 as amended that day: it records
  itself where an index of the record's is there to write; nothing at run
  time defines one taken away.)
  *Amended 2026-12-23* (decision 0094 as amended that day): with no
  manifest beside a UKI, a version passes there where its own signed
  moment is at most 30 days old (`floor::RECENT`), said as a warning
  naming the lost record; an older one fails closed as above.
  *Corrected (decision 0094):* this paragraph first kept the record in
  `/var/lib/atomos-update-floor/proven` and said "`/var` is in the vault".
  It was not: `/var` is the writable layer in memory over the verified root
  (`docs/boot/atomos-init.md`), so the record was lost at every start and a
  missing file read as no record -- the check held to nothing after the
  first reboot. Its first correction kept it in an index any system the
  firmware starts could write -- a shim-signed live stick under the
  Microsoft UEFI CA among them, with Secure Boot on -- and said it held
  against a rollback from the boot menu; it did not. Now only a start of
  atomos under its own Secure Boot state writes it. Another system can
  still take it away and pump the counter, as the owner's authorization
  stays empty -- which closes the machine to every version but one a
  manifest still taken proves, never opens it: a record of no version is
  no record (decision 0094) -- and root on any atomos start can write it.

### The clock a trial is judged by

Whether a minimum is ahead is judged by the clock, and the firmware's clock
is whatever whoever reached its setup made it: set back a year, every
minimum looks ahead, and an older version would pass its trial. So the
check judges "ahead" only by a clock chrony set this start. The floor's unit
asks chrony, outside its sandbox -- whose `ProtectClock=` refuses even
reading the kernel's state of the clock, and whose read-only `/run` keeps
`chronyc` from binding its socket -- `chronyc waitsync` every five seconds
for two minutes at most, a second at most left to correct
(`waitsync 24 1 0 5`: with no bound, a selected source passes while a step
left to slew -- `makestep` used up, or a reference clock selected without
authentication -- still holds the clock a day off; the starter's own wait
asks the same) (`atomos_version_floor::CLOCK_PATIENCE`: chrony's
first samples set the clock within seconds of a network; a clock not set by
then is an offline machine or refused servers, and a longer wait delays
the verdict without changing it), and leaves the answer as a mark
(`synchronised`) for the program, never failing the unit itself:

| The version that runs | chrony set the clock | The check |
| --- | --- | --- |
| Of the minimum's day or later | either | passes, the clock not needed |
| Of an earlier day, the minimum after tomorrow | yes | passes as ahead, said at the highest priority |
| Of an earlier day, the minimum in force | yes | fails: below the minimum |
| Of an earlier day | no | fails, said at the highest priority (`Error::Unsynchronised`): closed, not open |

The raise and the writer judge by the clock after their units' own wait for
it (`clock_wait`), as before.

*Note of 2026-12-22 (block `oneunitbuilder`):* `clock_wait`, and the raise's
`MARKED_GOOD` condition with it, moved from `atomos_config::schema::update`
into the updates module of `atomos-modules` (`updates::units`), which now
writes the updater's units through the unit module; the engine writes none
of them. Each check's fallback (`20-atomos-check-falls-back.conf`, below)
is now `OnFailure=` in the check's own `10-atomos-boot-check.conf`, written
by the unit module's `boot_critical` where the step that makes the check
carries `falls back`; what a fallback does is unchanged. The minimum's read
is made a check by the same module's `boot_verdict`: the same link and
drop-in, and no restarts -- a version below the minimum stays below it, and
a restart would wait for the clock again, past any start limit -- so that it
falls back at once, as before. (Since 2026-12-23 the two are one function,
`boot_check`, and no check restarts: below.)

**Amended 2026-12-18 (block `fix/installation-clock`), nothing waits for a
clock nothing can set:** whether anything can set a machine's clock is known
when it is built -- a time server it has a way to, or on a virtual machine
its hypervisor's clock (`atomos_config::schema::time::settable`). Where
nothing can, chrony never sets it (measured on the pairwise variant v18: no
source at all, not synchronised, for as long as it ran), and every wait is
the verdict above delayed and never changed. So there the unit that reads
the minimum, the raise and the push's clock unit ask chrony once, and the
raise says why it raises nothing at every pass ("nothing this machine
reaches can set its clock"). The table above is unchanged: such a machine
is closed, its minimum never raised. Its claims `updates:floor` and
`updates:recorded` hold it to that: the raise loaded and its command never
started this boot, and each half still what the reading unit read at boot,
the TPM having refused it nothing, and no more than the count of the
version that runs. Not the raise's
result, which `systemctl reset-failed` forgets, nor its words, which the
journal's retention drops -- the first held to them failed on v18's
breaking run, as the run forgets every unit's result before each breaker;
what the raise said is told where they fail.

**Amended 2026-12-23 (block `clockwait`), the wait for the clock holds no
privilege:** the wait above ran outside the unit's sandbox (`+`), as did the
raise's and the push's clock unit's -- since the time service (decision
0207) `atomos-time wait` around a shell, and before it `chronyc` -- and held
every capability, `CAP_BPF` and `CAP_SYS_ADMIN` among them, for up to two
and five minutes at each boot (`ingress:privilege_unheld`). Now each unit
that waits runs `atomos-time wait` as a typed step of its own, inside its
sandbox, granted the reading of the clock's discipline and nothing to change
it (`ClockAccess::Read`: no `ProtectClock=`, `@clock` allowed, no
`CAP_SYS_TIME`): the floor's unit two minutes at most, its end never failing
the unit (`ExecStart=-`), the raise five (`ExecCondition=`, a clock not set
skipping the pass, said by the wait), once where nothing can set the clock.
No mark is left: `atomos-update floor held` asks the kernel itself, by the
time service's one rule (`STA_UNSYNC` clear, a second of error at most),
and the table above reads "the kernel says the clock is set" for "chrony
set the clock". Where nothing can set the clock, the raise's words are the
wait's ("the clock is not synchronised after 0 s"), not "nothing this
machine reaches can set its clock". `Outside::AsksTheClock` left the closed
list. The claim `updates:clock_wait_unprivileged` holds every process of
the updater's units to no capability while the floor's unit waits.

**Amended 2026-12-26 (block `raiseunsaid`), a raise the clock holds back
is said, and the clock starts it:** where something can set the clock and
nothing did within the raise's five minutes, systemd skipped the pass at
the information level, and nothing said that the minimum was left where
it was. Now `atomos-update floor outstanding` runs after every pass,
skipped among them (`ExecStopPost=`), and says one warning while the clock
is not set, the version that runs is marked good and the minimum is of an
earlier day: what is outstanding, why, and that the clock raises it --
or, where nothing the machine reaches can set its clock (the table's
closed machine), that no start raises it and a time server the
configuration gives it a way to does: the minimum is unraised there too,
and "nobody told" holds for it as well, but a raise that cannot come is
not promised (the coordinator's ruling of 2026-12-26). And
the raise is wanted by the time module's `atomos-time-synchronised.target`,
which a path unit reaches once the time service marks the clock
synchronised -- amended 2026-12-30 ([decision
0207](0207-the-time-service.md), D-20261224-1329-4): which its waiter's
success reaches once the time service says the clock synchronised over its
interface, the waiter `atomos-time wait` with no overall bound, each of its
steps with its deadline; no path unit and no mark --: a clock that comes
after the wait starts the raise again in the same start, no polling and no
privilege. The raise needs the minimum's
read by `Requisite=` rather than `Requires=`, so that this later start
never runs a read that failed at the boot again, its verdict and fallback
given once; and it stays active once it ran (`RemainAfterExit=yes`), as a
reload starts the target again and with it whatever it wants that is not
active ([measurement 0415](../measurements/0415-a-raise-the-clock-starts-later.md),
measured under the path unit), as does its waiter started again by hand.
The 300 s of the wait are unchanged.

**Amended 2026-12-26 (block `trialoffline`, roadmap M9.96), a version
proves itself without a clock:** the table above asks the clock in its last
three rows alone -- a version of an earlier day than the minimum -- yet the
floor's unit waited for it, two minutes at most, at every start, as a step
of its own before `floor held` judged: `atomos-time wait 120`, its end never
failing the unit. `boot-complete.target`, which requires the check, waited
with it, and so did `multi-user.target`, which wants the check and is
ordered after it, and with that `systemd-boot-check-no-failures`, which
the target requires and which runs after `multi-user.target`. A version on
trial whose machine reached no time server -- a laptop on a train, Wi-Fi
not joined yet -- was marked good some two minutes into its start rather
than in seconds, and a person who started it three times for less than
that got the version before back, nothing wrong with the new one (the
brief trialoffline, read from the units by raiseunsaid, and measured, see
below). Now `atomos-update floor held <clock>` judges at once and waits
for the clock in its own process, inside the unit's sandbox, only where its
verdict needs it (`floor::Error::Unsynchronised`): by the one wait for
the clock, the time service asked over its interface by its one client,
`atomos_time_interface::client::wait`, which `atomos-time wait` runs too
(amended 2026-12-30, [decision 0207](0207-the-time-service.md),
D-20261224-1329-4: in place of the time service's status record and
markers, which a wait of a crate of its own read beside the kernel's
word until then; its first answer waited for 10 s at least, and a
service not reached or not answering within that an error of its own,
the clock taken as not set, never as set; and amended 2026-12-31, below:
the service's word believed only with the kernel's flag beside it), two
minutes at most where something can set the clock, once
where nothing can -- the word `settable` or `unsettable` the module writes
from the configuration, as for `floor outstanding` -- and the version
judged again by the clock as the wait leaves it, today read anew. The
unit's step of its own is gone. A version of the minimum's day or later --
every update, which is newer than the version marked good the minimum was
raised to -- is held at once, offline as online; but under a minimum ahead
of the clock (a counter raised past today, by a clock that ran ahead or by
something else), where every version is of an earlier day than the
minimum, and the check waits for the clock as before.

What each ordering guards against, and that it still holds:

- **A rollback to an older signed version**, put on the ESP or chosen from
  the boot menu -- of an earlier day than the minimum: the check waits for
  the clock as long as before and fails closed without it, a version on
  trial falling back. It judges by the day the wall clock gives once the
  clock is said set -- by the time service, and with the kernel's flag
  beside its word (the amendment of 2026-12-31, below), read before the
  wall clock -- never by the day the program began on: the check now runs while
  the time service may make its first step, and a firmware clock set back
  a year would make any minimum look ahead (held by the program's test,
  the day the program began on set back a year, the clock set before the
  check read it and by the wait).
- **The firmware's clock set back**, so that a minimum looks ahead: it
  decides nothing but a version below the minimum, as before.
- **The minimum raised by a clock nobody proved**: the raise is unchanged
  -- after `boot-complete.target`, its condition waiting five minutes for
  the clock, raising nothing and recording nothing without it, and started
  again as the clock comes (the amendment above).
- **A version marked good before its minimum is raised**: not new. An
  offline machine marked the version good after the two minutes all the
  same, with nothing raised or recorded; the window in which the version
  before -- of the minimum's day or later -- still starts from the boot menu
  until a clock raises the minimum is the same window, reached sooner.

No verdict changes; only how long the same verdict takes. Held by
`program::the_minimum_s_check_waits_for_the_clock_where_its_verdict_needs_it_and_nowhere_else`
(every wait observed) and by the QEMU tests
`clocked::a_version_on_trial_offline_is_marked_good_without_waiting_for_the_clock_and_raises_its_minimum_later`
and `clocked::a_desktop_on_trial_offline_is_marked_good_without_waiting_for_the_clock`,
which judge by what was called -- no wait for the clock said while the
check ran -- never by how long the boot took (CONTRIBUTING.md §5d rule
45). Measured, 2026-12-26, on a bench offline -- the hypervisor's clock
hidden and the cable of its uplink pulled before its first instruction, a
version on trial with three tries -- by systemd's moments of the boot:
before, `network-online.target` was reached at 13.1 s, the check ran
121.2 s and ended at 127.0 s, `multi-user.target` at 127.06 s, and
`systemd-bless-boot` marked the version good at 127.1 s, the boot's try
counted off already (`+3` to `+2-1` as systemd-boot started it). After,
`network-online.target` at 18.2 s, `multi-user.target` at 18.2 s and
`boot-complete.target` at 18.4 s (20.8 s in a later run on a build
machine shared with other runs), the version marked good and its UKI
uncounted with the clock still not set; at the next start, its clock set,
the minimum was raised to the version's day. On a desktop
(`graphical.target`) the check ended at 9.6 s and `graphical.target` was
reached at 15.4 s. The three short starts themselves, by the measurement
`clocked::a_version_on_trial_offline_is_kept_through_three_short_starts`
(ignored, run with `--ignored`): three starts offline, each stopped by
its power button a minute after it was switched on, then a start whose
clock the hypervisor's sets. Before, no start reached the mark, and the
fourth was the version before's (systemd-boot started
`atomos_20261224t1200z.efi`, the copy ranked below the version on trial);
after, the first start was marked good 37.6 s after it was switched on,
and the fourth was the version's, uncounted, its minimum raised to its
day. A network that is plugged in and never answers is another matter:
`NetworkManager-wait-online.service` fails after its minute,
`multi-user.target` waits for it through the time service's
`After=network-online.target`, and `systemd-boot-check-no-failures` then
marks the boot bad -- measured on the version before this amendment; the
coordinator ruled on 2026-12-26 at 17:36 (the brief trialoffline's
decision 2, option (b)), under the owner's rule D-20261226-1701 (no
stopgaps), that no unit `multi-user.target` or `graphical.target` waits
for may wait for the network, a block of its own (the brief trialnetwork;
corrected 2026-12-27: this text first named the ruling the owner's).

**Amended 2026-12-25 (block `clockjudge`, laid 2026-12-31), the updater
asks the time service itself:** the owner's D-20261224-1329-4 (programs
learn the clock's state through an interface of the time service, never a
file) and D-20261225-0926-5 (the update service may always ask the time
service of its machine). `atomos-update` learns how the clock stands
from the time service (`atomos_update::clock`), by the one wait for the
clock above (`atomos_time_interface::client::wait`), as long as each
judgement may wait: **the interface is the one way to learn the clock's
state.** The minimum's check asks as the amendment above says, only
where the version that runs is of a day before the minimum.

**Amended 2026-12-31 (the coordinator's ruling on clockjudge, option b),
the kernel's flag is the guard against a service that lies:** where the
answer decides whether a version older than one already taken may run or
be written -- the minimum's check and each push's writer -- the clock is
believed only where the time service says it is synchronised **and** the
kernel's flag agrees, `adjtimex(2)` read only, `STA_UNSYNC` clear and a
second of error at most -- the error bound the kernel's own word carries
(`atomos_syscall::time::synchronised`), stricter than the ruling, which
names the flag alone: one function, beside the interface's client
(`atomos_time_interface::client::for_what_cannot_be_undone`). The owner's word is
"through a proper interface of the time service, not through files"; it
does not say the service alone. The synchronising process faces the
internet and has no right over the clock -- only the steerer, which
holds `CAP_SYS_TIME`, clears the flag -- so the service's word alone
would let it open a rollback window of up to 30 days over a firmware
clock set back, which the flag shuts. No wait is added: the service's
answer is the event, and the flag is read once as it comes. Where the
two disagree -- the flag set, or the kernel not saying -- the version is
not let in: the check holds it closed, and the writer refuses the push,
each saying both answers at an alert's priority. **And so for the
velocity brake's keeper** (the coordinator, 2026-12-31: a check is not
weakened by a tidy-up): it takes the brake's evidence away for its age,
for good, by a wall clock it counts set only where the two agree; where
they disagree it takes nothing away and moves nothing, both answers said
at an alert's priority, and a writer refuses each push by the same clock
before the brake's pass, so nothing is added either: the ledger's one
bound, the ESP's room, which no evidence is taken away to meet, comes no
nearer, and where it is reached it is said at an alert's priority. The function is the one for every judgement that
cannot be undone. Those units -- and the raise, whose last step, `floor
held`, judges the version that runs by the minimum it raised as the check
does -- are granted the reading of the clock's discipline and nothing to
change it (`ClockAccess::Read`: no `ProtectClock=`, `@clock` allowed),
each mode that reads it saying so (`atomos_update::program::Mode::reads_clocks`,
linejoin's c7e6859b16a, D-20261231-1857-2); the raise's condition
(`floor clocked`) and the brake's metrics ask the service alone or
nothing, and the brake's clock unit, which judges nothing by the wall
clock -- its anchor is the ledger's and the counter's alone -- asks
nothing and keeps `ProtectClock=yes`, as do the programs that only show
the time or wait for it. Held by the
program's tests of a service that says synchronised where the kernel's
flag is set or unread: the older version held closed, the push refused,
nothing of the ledger taken away.

The raise's
second condition is `atomos-update floor clocked <clock>` in place of
`atomos-time wait 300`, five minutes at most where something can set the
clock and the service's first answer where nothing can: a clock not set
skips the pass, said -- "nothing this machine reaches can set the clock"
and the service's reason where it says so -- and a service that would not
say how the clock stands fails the unit at an alert's priority, as a
minimum never raised and nobody told would be no minimum. A clock counts
as set where the service says `synchronised` alone: `holdover`, set since
the boot and its keeper's word lost, may be a clock another moved since.
A service that took the question and never answered is no answer. The
table above reads "the time service says the clock is synchronised, and
the kernel's flag agrees" for "the kernel says the clock is set", and the
check judges by the day read once the clock was said set, never by the
day the program began on.
`updates:clock_wait_unprivileged` finds the raise's waiting
`atomos-update` by its command line.

### The boot assessment by what the machine runs

systemd's own: `boot-complete.target` requires each check, and
`systemd-bless-boot` marks the version good once it is reached; a boot that
does not reach it falls back -- at once where a check failed for good, and
after the trial window where the boot hangs with nothing failed (decision
0067; see below). Each
module that runs a unit the machine cannot do without makes it one
of the target's requirements where it enables it
(`atomos_modules::systemd::boot_check`, as `systemctl add-requires`):

| What the machine runs, as the configuration says it | Checked | Why it is boot-critical |
| --- | --- | --- |
| Every machine on a disk | `systemd-boot-check-no-failures.service` | No unit failed (decision 0061) |
| Every machine | `chrony.service` | The clock every certificate, signature and update is judged by |
| Every machine with a network | `NetworkManager.service` | The machine's networks, and the way a fix reaches it |
| Every machine with a firewall (all, §12) | `nftables.service` | A ruleset that does not load is a machine with nothing in front of it |
| A machine that resolves names (`unbound`) | `unbound.service` | Every name it and its networks resolve |
| A machine the XDP ingress program protects (every machine with a network) | `atomos-ingress.service`, `atomos-ingress-assessment.service` | The program loaded, and every network protected where it is there, made where its card is, and served by its own Kea: a fault of the version; a card missing is the hardware's, said at critical and never failed (decision 0086) |
| SSH configured (`ssh:`) | `ssh.service` | The administrators' way in: a version without it is mended by nobody from afar |
| Takes updates (an administrator admitted) | `atomos-update-floor.service` | The minimum read: a version that cannot read it can take no update, and every fix is one |

Each is of the device alone -- a daemon started, a counter read -- and none
asks the network, a peer or a long analysis. **Each check is ordered before
the target** by a drop-in of its own (`10-atomos-boot-check.conf`,
`Before=boot-complete.target`): a target is ordered after what it requires
by the unit's default dependencies alone, which a unit of
`DefaultDependencies=no` -- `nftables.service` -- does not have, and the
version would otherwise be marked good before its check was done. The
claim `updates:checks_ordered` holds every requirement of the target to be
in its `After=`.

**A check that fails for good on trial falls back at once** (the
coordinator's decision of 2026-12-14, within Q-383). Each check carries
`OnFailure=atomos-update-fallback.service` in a drop-in of the updater's
(`20-atomos-check-falls-back.conf`, under every unit the target requires,
written where the machine takes updates): the unit whose condition is a
boot counted, not marked since, and a version's UKI on the ESP keeping a
try (`atomos-update trial`, [decision 0067](0067-atomos-writes-its-own-updates.md))
and which then starts the machine again, a try counted off --
systemd-boot's three tries unchanged, the version before taken once they
are spent, and no start again where every version is out of tries. The same fallback unit its timer starts after the trial
window, which is left for a boot that hangs: nothing reached
`boot-complete.target`, and nothing failed. A version marked good runs on
where a check fails later -- the fallback's condition does not hold -- and
the unit failed is the alert.

> **Amended 2026-12-31** (roadmap M22.420, the block quietstart;
> [measurement 0573](../measurements/0573-several-checks-start-the-fallback-through-a-target.md)):
> the judgement stands; how a check reaches the fallback changes. Each
> check's drop-in names `atomos-update-check-failed.target` in its
> `OnFailure=`, and that target wants `atomos-update-fallback.service`,
> which no unit names in its `OnFailure=`: systemd 257 said "multiple
> trigger source candidates for exit status propagation" at each start of
> the fallback -- its timer's too -- once two checks had failed. A start of
> the target starts the fallback where it is not active, so its first
> verdict stands and a run that failed is run again by the next check that
> fails, as before. `updates:checks_fall_back` holds each check's
> `OnFailure=` to the target, and the target to want the fallback.

**Amended 2026-12-23 (block `bootchecksfirst`; the owner's rule of
2026-12-23 07:20 that no makeshift ships): a check's first verdict
stands.** Each check is ordered on what it needs and judged on its first
start; nothing restarts it in place of that order. Until this amendment
the drop-in set `RestartMode=direct`, so that a failure the unit's own
`Restart=` mended told neither the target nor `OnFailure=`, and gave a
package's unit that does not restart by itself -- `nftables.service`,
chrony's -- three starts a minute, five seconds apart (the second review,
2026-12-14), for "a passing fault -- a link down a moment, the TPM
silent". Neither is a fault of the version: each is a check started before
what it needs, which an order says and a retry only hides. So:

- The drop-in holds exactly `Before=boot-complete.target`, the fallback's
  `OnFailure=` where the machine takes updates, and the check's
  prerequisites, `Wants=` and `After=` -- each declared by the module that
  makes the check (`systemd::BootCheck`, `systemd::Prerequisite`), and
  nothing else: no `Restart=`, no start limit, `RestartMode=` systemd's
  `normal`. Under `normal` a failure passes through the failed state,
  failing the target's start and starting `OnFailure=` at once. Measured
  with the drop-in of before, on systemd 257 with a user manager: under
  `normal` a check that failed once and then started failed the target;
  under `direct` the target was reached, and a check failing three times
  started the fallback once. A daemon's own `Restart=` stays its own: it
  starts a daemon that crashed again, and no longer turns a check's
  failure into a pass.
- What follows beyond the trial: every failure of a check's unit now
  starts the fallback, a crash its daemon's `Restart=` mends as well -- on
  a version marked good the fallback's condition leaves it running, and
  the failure is in the journal, as every unit's is. A crash after the
  target is reached and before `systemd-bless-boot` marked the version
  good falls back as a failed check does. A unit whose own file set `RestartMode=`
  to anything but `normal` would hide its first failure again: none does,
  and the claim below holds it on every machine.
- What each check needs, read from what it does: the minimum's read reads
  the TPM, and waits for `tpm2.target` and `/dev/tpmrm0`
  (`Prerequisite::Tpm`); every other needs nothing its own unit does not
  order it after. The ruleset matches every interface by name and the
  loopback alone by index, so `nftables.service` loads with no card there
  and no link up -- the oracle `nftables_accepts_every_ruleset_this_module_writes`
  loads each ruleset the module writes in a network namespace of the
  loopback alone; Unbound binds what it serves with `ip-freebind`; sshd
  listens on every address; NetworkManager's check is the daemon running;
  the clock's keeper, `atomos-time.service`, starts with no source
  reached, after the KVM driver's one load where there is one, and waits
  for nothing; the ingress program's loader runs
  in a namespace of its own, and its assessment after each network's unit.
  Booted on trial with the TPM's device held back half a minute by a udev
  rule, the minimum's read started once, after systemd found the device,
  and the version was marked good (`slotted::a_version_on_trial_whose_tpm_device_comes_late_waits_for_it_and_is_marked_good`,
  2026-12-23).
- Two waits stay inside checks today, each named with the change that
  ends it: the minimum's read tries any failure again for up to a minute,
  a TPM that does not answer included (`READ_PATIENCE`; ended with the
  images' generated shell programs, archreview-r1 item 3 -- ended
  2026-12-26 by the block tpmnv: `atomos-update floor read` asks once); the ingress
  assessment waits up to a minute for each protected network's Kea to
  hold its socket (`PATIENCE`; ended by atomos's own DHCP server in place
  of Kea, roadmap M21.41). A third, chrony's start after a loop in
  `/bin/sh` that looked for `/dev/ptp_kvm` for up to ten seconds on KVM,
  went with chrony: the time service ended it (M5.133, and the loop's own
  row, M4.73; folded 2026-12-24).
- None needs a link up, as none may: an update does not check whether the
  network still works before it is kept, the A/B images suffice (the
  owner, 2026-12-23 08:09, within Q-383).

The claim `updates:checks_fall_back` holds every service the target
requires to start the fallback at its first failure: `OnFailure=` naming
it, and `RestartMode=normal`.
Not covered: a check that cannot be started at all -- masked, or its unit
missing -- fails the target's job without the unit entering the failed
state, so `OnFailure=` is not started, and that boot falls back after the
trial window. **Counting is the new
version's alone**: systemd-boot counts a UKI's tries only while its name
carries a count *(since 2026-12-28 the name of the version's system entry,
roadmap M8.32)*, the target is pulled in only then
(`systemd-bless-boot-generator`), and so a check failing on an ordinary
start of a version marked good is a unit failed -- the alert monitoring
picks up (M7.7) -- never a fallback. A version that starts older than the
minimum fails `atomos-update-floor.service`: on trial it falls back at
once, and started by hand from the boot menu it is said so.

## Alternatives

- **A counter of minutes**, the version exactly: 43,200 increments a month,
  hours after a year offline (above).
- **A counter and a base index** (`floor = base + count`, the base written
  once): root takes the base away and writes it again higher, lowering the
  minimum; and `TPM2_Clear` resets both. The absolute counter needs no
  base, and survives both.
- **Several counters in a mixed radix** (minutes exact in some hundred
  increments): after one of them is taken away, it starts above the highest
  count any counter had -- another digit's -- and the minimum leaps years
  ahead of every release.
- **The `PolicyAuthorize`d ordinary index**: exact and one write, but a
  protocol of atomos's own, a signature per version the build makes and
  every install and release carries, and a policy session across eight
  processes -- Q-383's "no mechanism of our own".
- **TPM commands in atomos's own code**, or `tss-esapi` over `libtss2-esys`:
  ruled out by "no TPM code of atomos's own", and `libtss2-dev` is not on the
  build machine besides. *Superseded in part 2026-12-20* (reconciliation
  R-52, noted 2026-12-24): the first reason is withdrawn, atomos's own TPM
  code planned as `atomos-tpm` over `tss-esapi` (roadmap M18.4); whether
  the minimum is then written by it is that row's to weigh.
- **Raising at the next start, in the initramfs**, the index write-locked
  for the rest of the boot (`TPMA_NV_WRITE_STCLEAR`), as ChromeOS keeps its
  rollback version: the minimum one start late, Q-383's "raised when marked
  good" not kept, and every older signed image that does not lock it a way
  to write it.
- **Revoking old UKIs in `dbx`**: the firmware's standard, but a signed
  variable update per release and per machine, and firmware storage that
  runs out.
- **The anchor in a bit field of its own** (`TPM_NT_BITS`, set by the
  first raise): taken away by root and removed by `TPM2_Clear`, and defined
  again with no bit set -- the gap open again; the counter, defined again
  above every count it had, anchors through both ([above](#the-version-that-runs-is-the-proven-one)).
- **The first version proven by `atomos install` signing it**: the
  installer would need an administrator's key on the machine it installs
  from, and root, which writes the disk, never builds or holds the
  project's keys; the build, which holds them, signs, and an installation
  copies.
- **A built disk's version left unproven until its first update**, the
  name held to the minimum (this decision's first round): an attacker who
  deletes the manifest of an older UKI and renames it got past the minimum
  by name; closed by every disk carrying its manifest and the anchor.
- **A build's manifest kept from being an update by its day** (expired the
  day before its version): a build of an earlier moment again, signed by a
  key made since, would prove nothing -- the key's days would not meet the
  manifest's. Expiring the day it is signed instead (the second round) left
  it an update on that day, of any build an administrator signed, a test's
  among them (the third review); its own statement domain,
  `atomos-proof 1`, closes that and keeps the day.
- **The proof held to the UKI file the entry's name points at** (the
  second round): the firmware may start another file than the one a name
  picks -- a suffix systemd-boot does not count, a Type #1 entry, a rename
  it could not make; replaced by the root hash dm-verity verified (the third
  review).

## Consequences

- `tpm2-tools` joins the image of every machine that takes updates, with
  `libtss2-*` and, through it, `libcurl3t64-gnutls` (`tpm2-tools` links
  libcurl for its EK certificate tools): libraries, no service, and the
  largest addition. Gone again once a smaller standard tool reads and
  counts an NV index -- or systemd does (its 258 manages NV indices of its
  own).
- **What is still open**: the minimum in the sealing policy, so that an
  older image booted from the ESP opens no sealed secret (decision 0065,
  "The gap accepted") -- systemd 257 cannot express it, and the counter
  this decision keeps is the one such a policy would read. Until then, an
  older image signed with the machine's key still starts where someone
  puts it on the ESP, under any name: its own check holds the version its
  manifest proves to the minimum, and refuses it with none beside it once
  the minimum is anchored, and fails -- on trial it falls back, otherwise a
  unit failed -- but it runs until then, and an image built before the
  check was kept has none. (*Amended 2026-12-23:* its check holds the
  version its own signed image says to the minimum; no manifest is asked.) The minimum binds what a version does, not
  what the firmware starts. A person at the machine who clears the TPM resets
  nothing below the count a counter had -- and takes every sealed secret.
- **The residual risk: a minimum ahead of the clock.** What may open the
  TPM -- root, or a member of `tss` where the TPM's device is that group's
  -- can put the counter past every release, and nothing lowers it again:
  not taking the index away, not `TPM2_Clear`, not a reinstall. atomos
  then does not enforce it ([above](#a-minimum-ahead-of-the-clock)): the
  protection falls back to what it was before this decision -- a manifest
  held to the version that runs, as the manifest beside its UKI proves it
  (since 2026-12-23: as its signed image says it)
  -- with the last version marked good, recorded in the TPM
  beside the counter under PCR 7's policy (decision 0094), held in the
  minimum's place against a rollback by the boot menu or the ESP, and never
  to a machine that updates no more. **The recovery**: none is needed for
  updates to go on; the state ends by itself on the counter's day, so a
  counter a few days ahead heals; one years ahead stays until the machine
  has another TPM -- a firmware TPM whose NV memory the firmware's setup
  erases, or a discrete one replaced -- and is installed again, its sealed
  secrets gone with the old TPM. The alert says the state, its meaning and
  this way back on every start. The oracle
  `a_counter_another_counter_ran_ahead_of_is_ahead_and_locks_nothing_out`
  holds it to swtpm: another counter counted and taken away, atomos's
  defined above it, ahead.
- **The cost of the clock rule**: every start of the floor's unit waits
  until the time service says the clock is synchronised, two minutes at
  most (amended 2026-12-25: only a start whose version is of a day before
  the minimum, the one that needs the clock, above; it read "until chrony
  set the clock" before) -- on a counted start,
  the time the boot's assessment completes later; on others, nothing waits
  on it that does not wait for the clock anyway. (*Amended 2026-12-26:*
  only a start of a version below the minimum waits, as the amendment of
  that day in "The clock a trial is judged by" says; every other start's
  verdict is given at once.) And a machine whose
  minimum is ahead, offline or refused by its servers through a trial,
  fails the trial of every update it took -- it falls back -- until it
  reaches a server: closed rather than open, for a state that is already
  an alert on every start.
- **The copy in `/run` is root's.** The TPM lowers nothing, but
  `/run/atomos-update-floor` is a directory root may write: a root process
  can leave a lower count there before the writer reads it. That root can
  equally take a manifest away, or run a writer of its own -- the minimum
  binds what atomos's updater does with what it is shown, not root; what
  root cannot do is lower the TPM's count, which every later start reads
  anew.
- **A check that fails on trial waiting out the trial window** (decision
  0067 as first built): the target cannot be reached once a requirement
  failed, so the fifteen minutes buy nothing but three tries' worth of
  downtime. Replaced by the fallback at once above.
- **`systemd-bless-boot bad` on a failed check**, the version marked bad
  and the one before taken at the next start: rejected, as it spends all
  three tries on one failure that a start again may not repeat.
- **`FailureAction=reboot` on each check** rather than `OnFailure=` of the
  fallback unit: rejected, as it would start a version marked good again
  where a check fails later on the same boot; laid only on a counted boot
  by `atomos-trial-generator`, as `on-trial.conf` is (`atomos-init` laid
  it until decision 0067's amendment of 2026-12-23), it still would after
  `systemd-bless-boot` marked the boot good, until a reload of systemd's
  ran the generator again.
- **Stage 3** confirms, on the laptop: the units on a real systemd 257 and
  `/dev/tpmrm0` (swtpm behind QEMU's CRB), the minimum raised at the first
  start and after an update marked good (`updates:floor`), and a release
  of the day before refused on a machine running a version two days older
  (`acceptance::slots::below_the_minimum`); a version on trial below the
  minimum never marked good and started again at once, two starts within
  less than the trial window; an older UKI renamed to today's version with
  the manifest signed for it, refused on trial as the version its manifest
  names and started again at once
  (`acceptance::slots::on_trial_renamed_newer`); an older UKI written as
  `atomos_<new>+x.efi` beside the new version's UKI and manifest and made
  loader.conf's `default`, named no version and failing the check
  (`acceptance::slots::uncounted_under_an_irregular_name`); a
  TPM whose owner authorization another system set, named by the floor's
  unit and the writer, and no update written; and a counter another
  counter ran ahead of, said, and an update written, started and marked
  good all the same. *Amended 2026-12-23:* the cases that lay, rename or
  sign a manifest beside a UKI test what the amendment above removed; an
  older UKI renamed newer is now refused as the version its own `.osrel`
  says.
- The claim `updates:floor` holds the counter to the day of the version
  that runs, read with `tpm2_nvread` -- where no manifest lies beside the
  version's UKI, the floor's unit saying so instead -- and fails where an
  `os-release` of another version is bound over the machine's -- saying,
  where it fails, how the floor's unit ended and the cause it named;
  `updates:recorded` holds the record beside it the same, and fails where
  the record is written a day lower (decision 0094). Each waits for the
  raise's end, never longer than its timeout. The claim
  `updates:checks_ordered` holds `boot-complete.target` to be ordered after
  every check it requires, and `updates:checks_fall_back` each check to
  start the fallback where it fails for good. *Amended 2026-12-23:* both
  minimum claims read `/usr/lib/os-release`, ask no manifest, and are
  broken by an `os-release` bound over it naming a version of the day
  before the epoch, the count 0; `identity:os_release` holds
  `/etc/os-release` to be the image's link to it.
