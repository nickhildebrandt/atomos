// SPDX-License-Identifier: Apache-2.0

//! A machine on its pool (decisions 0054, 0094; Q-370): the pool encrypted,
//! its early datasets opened before the vault and the rest after (Q-399);
//! the OpenZFS its build signed loaded under Secure Boot (M19.2); its power
//! cut and its own pool imported again without force (M19.51); a dataset
//! its pool lost said and held, never made again (M19.68); a pool another
//! host left imported refused (M19.52); a reboot asked while the pool is
//! created (M19.58); a pool whose GUID cannot be kept let go, and kept at the
//! next start (M0.358); a mirror started without a member, imported degraded
//! and healed once it is back (Q-296); a RAIDZ2 short of a disk, absent two,
//! absent all and back (M0.358); the journal kept on the pool across a restart
//! of journald (Q-136); and a router's kept places, its leases and its threat
//! zones, through a reboot; and each kind of call the backup's programs make of
//! `zfs` answered by its OpenZFS as recorded (Q-454). And a disk of a pool
//! imported said in use by the refusal of a serial no disk has (M8.64). And
//! block cloning off, blocks cloned before still read and freed (Q-510, as
//! amended on 2026-12-24). And the server's attack round, on a start of its own
//! (decision 0152), and its base kept serving beside a run its own condition
//! skips as an attack begins (realuse-r11-9). And its power cut at a write of
//! its dataset said synced, which it keeps, and at a file of its ESP put back,
//! which it keeps only synced under its name (Q-335). And, measured and taken
//! again in stage 3's measurements stage, OpenZFS's open defects met by the
//! loads that reproduce them (measurement 0250), what a copy costs with cloning
//! off (0348), and how long an app's draft takes to be kept beside a large copy
//! (0494). And a pool's root properties and headroom held, a person's own mount
//! without set-user-ID programs or devices, a full pool given room by the
//! command its warning names (roadmap M19.20); and, measured and taken again
//! there too, what a pool of data whose every write fails does to its machine,
//! what each `failmode`, normalised names and `/dev/zfs` do, and what a
//! `/dev/zfs` of root's alone breaks (0529), and the memory bomb's stall of the
//! base at the flagship's shape (0544). And attack-r35's act on the kept
//! machine: a grant to everybody planted on its datasets, refused at ZFS's
//! device, which is root's alone (M19.76). And a cluster's founding made once:
//! a member whose etcd's data, on its pool, are lost founds nothing on empty
//! data (M19.73). And the keyring's end said, the SSH host key agent's restarts
//! served from systemd's store without it (the coordinator's ruling on
//! speed-r15 D-1 (a), 2026-12-31).

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, Machines, Said, booted_from, card, described, enclosing, workspace,
};
use atomos_testkit::simulation::{Draws, SEED_VARIABLE, seed_of_the_run};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{image_at_most, prober};
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{
    built_answering, created_on_its_member, enrolled_firmware, its_raw_disk, setup_credential,
    signing_keys, started_from,
};
use crate::acceptance::device_vault_lost::never_makes_anew_a_device_vault_it_lost;
use crate::acceptance::device_vault_remade::makes_no_device_vault_where_its_file_went_missing;
use crate::acceptance::founding_lost::founds_nothing_on_empty_data_after_its_data_are_lost;
use crate::acceptance::kept::{KEPT_CLAIMS, kept_in_its_project, machine_own, with_ssh_forwarded};
use crate::acceptance::keyring_ended::the_keyring_s_end_is_said_and_ssh_goes_on;
use crate::acceptance::login::logged_in_as;
use crate::acceptance::machine_id_lost::never_makes_anew_an_id_it_lost;
use crate::acceptance::mirrored::{self, a_mirror_absent_a_member_and_back};
use crate::acceptance::natives::keeps_an_update_on_trial_whose_pool_lost_a_dataset;
use crate::acceptance::pooled::asked_again::{
    AT_THE_FLAGSHIP_S_SHAPE, ATTACKED, attacks_asked_again_measured, console_holder_forced_measured,
};
use crate::acceptance::pooled::{
    LOADED, ORDINARY, a_move_s_place_taken_between_is_refused_on_openzfs,
    answers_the_backup_s_calls_as_openzfs_was_recorded, copies_measured,
    drafts::draft_writes_measured, imports_its_own_pool_after_its_power_is_cut,
    installer_s_refusal_held_where_zfs_is, its_pool_created_during_a_stop_is_whole_or_made_anew,
    keeps_at_the_next_start_a_pool_whose_guid_it_could_not_keep,
    keeps_its_journal_on_the_pool_across_a_restart,
    keeps_its_journal_on_the_pool_once_its_place_is_back,
    keeps_its_journal_through_a_flood_on_a_full_pool, loads_the_openzfs_its_build_signed,
    openzfs_defects_measured, reads_and_frees_what_was_cloned_before_cloning_was_off,
    refuses_a_key_that_is_not_the_dataset_s, refuses_a_pool_another_host_left_imported,
    skipped::keeps_serving_beside_a_run_its_condition_skips, withstands_the_attack_round,
};
use crate::acceptance::pooled_journal::{journal_at_its_largest_measured, journal_rooms_measured};
use crate::acceptance::pooled_lost::holds_what_needs_a_dataset_its_pool_lost;
use crate::acceptance::pooled_rest::its_pool_rests_without_a_write;
use crate::acceptance::pooled_states::{
    a_disk_that_fails_its_writes_never_takes_its_machine_down,
    a_full_pool_takes_writes_again_by_the_command_its_warning_names,
    data_pool_failing_writes_measured, dev_zfs_narrowed_measured,
    everybody_granted_snapshot_and_send, nobody_opens_zfs_s_device, pool_states_measured,
};
use crate::acceptance::power_cuts::{
    Breaking, FILES, GENERATIONS, an_esp_writer_is_held_to_its_sync_under_the_name,
    keeps_each_write_said_through_a_cut_at_it,
};
use crate::acceptance::raidz::a_raidz_short_absent_gone_and_back;
use crate::acceptance::slots::after_the_last;
use crate::acceptance::start_said::{StartOf, breaker, said_its_list_and_its_breaker};
use crate::acceptance::threats::kept_through_a_reboot;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::acceptance::vm::root_logs_in;
use crate::common;

/// The memory the machine with an encrypted pool is started with, in
/// mebibytes.
const ENCRYPTED: std::num::NonZeroU64 = machine::mebibytes(2048);

/// `count` pooled machines at once, each started with `memory` -- a shape
/// of `acceptance::pooled` -- which its build's record raises
/// (`on_what_it_needs`): declared at no less than `atomos test` gives an
/// image.
fn pooled(count: u64, memory: std::num::NonZeroU64) -> Machines {
    Machines::of(
        count,
        memory.max(image_at_most()),
        machine::Display::OF_A_MACHINE,
    )
}

#[test]
fn an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after() {
    // Q-399 and Q-370 on a booted machine: the kept machine's pool
    // encrypted, its vault opened by its TPM -- sealed by the test's
    // stand-in for atomos Setup at the first start, which starts it again,
    // the TPM the one both starts share. Its first start creates
    // the pool, derives the early key from the unlock key that opened the
    // vault the image carries -- kept nowhere (decision 0258 as amended
    // 2026-12-23) -- and makes the journal's and the device vault's
    // datasets with it, the rest with the key the vault derives for the
    // pool. The start after derives the same key the same way, loads it and
    // mounts its two datasets, opens the vault, and gives the rest its key.
    // On both, every claim of the early key's holds, and every other. Then
    // the key unit loads a key let go into its dataset again, refuses a key
    // that is no longer a dataset's, and a dataset it cannot make for want of
    // room (roadmap M0.358).
    //
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    //
    // And attack-r35's act (attack-r35-1, roadmap M19.76): the first start
    // grants everybody `snapshot` and `send` on every dataset below the
    // pool's root, as whoever holds the disk could without any key; at the
    // start after, the grants still stand and every key is loaded, ZFS's
    // device is root's alone (`storage:zfs_device` and its owner's, group's
    // and kind's claims hold), and `nobody` is refused at its open
    // (`EACCES`) -- its snapshot of each dataset with it, none made.
    // One machine at a time: each boot's is gone before the next.
    let _machines = qemu::declared(Machines::of(1, ENCRYPTED, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let configuration =
        kept_in_its_project(&at, |fixture| common::fixtures::kept_encrypted(&fixture));
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let (vault, own) = machine_own(&at, "kept");
    let file = its_raw_disk(&at);

    let installed = atomos_test_image::fitting::setup_installed();
    // The boot named `name`, the last where `last`; the first's claims read
    // from the start after the one the stand-in seals in.
    let boot = |name: &str, last: bool| {
        let sealing = !last;
        let workspace = at.join(name);
        std::fs::create_dir_all(&workspace).expect("a directory for the machine");
        let (mut machine, port) = with_ssh_forwarded(|network| {
            Machine::start(
                &enrolled_firmware(&at.join("keys"), &at),
                &workspace,
                &machine::Machine {
                    memory: ENCRYPTED,
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                    // The image's key the stand-in for atomos Setup installs
                    // its vault with at the first start, sealed to the TPM
                    // (D-20261224-0120). And the breaker of each start's list
                    // (M22.420).
                    credentials: vec![setup_credential(&at, &vault, &own), breaker()],
                    tpm: described(&at).tpm,
                    directory: enclosing(&[workspace.as_path(), &at]),
                    ..described(&workspace)
                },
            )
        });
        let since = |said: &str| -> String {
            if sealing {
                after_the_last(said, &installed).to_owned()
            } else {
                said.to_owned()
            }
        };
        let whole = machine
            .until(
                &["TESTD summary"],
                Timeout::Boot.duration() * if sealing { 2 } else { 1 },
            )
            .plain();
        // The console's words from the start after the seal, beside the
        // daemon's transcript, which is that start's alone.
        let said = Said::new(since(&whole), whole.transcript().clone());
        it_handed_over(&said);
        let answers = reported(&said);
        for claim in [
            "storage:early_encrypted/data",
            "storage:early_key_prompted/data",
            "storage:early_order/data",
            "storage:encrypted/data",
            "storage:key_not_on_disk/data",
            "storage:reserved/data",
            "storage:zfs_device",
            "storage:zfs_device_owner",
            "storage:zfs_device_group",
            "storage:zfs_device_kind",
            "journal:dataset",
            "journal:boot_kept",
        ]
        .iter()
        .chain(KEPT_CLAIMS)
        {
            assert!(
                answers
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered on the {name} boot:\n{}",
                tail(&said)
            );
        }
        every_claim_it_makes_about_itself(&said, &[], 20);
        // Each start, up to its daemon's first line, says at `warning` or
        // worse exactly the lines its list names and its breaker's
        // (M22.420): the first, which makes the pool, and the next, which
        // opens it.
        let start = if last {
            StartOf::PoolOpened
        } else {
            StartOf::PoolMade
        };
        said_its_list_and_its_breaker(start, &machine.journal());
        // The early datasets' key, available and read from no file, as
        // ZFS says it: the one derived at this start.
        let key = at.join("keys/ssh-root");
        root_logs_in(&machine, port, &key);
        let (read, status) = logged_in_as(
            "root",
            port,
            &key,
            "zfs get -H -o value keystatus,keylocation data/atomos-journal data/atomos-keyring",
        );
        assert!(read, "{status}");
        assert_eq!(
            status.split_whitespace().collect::<Vec<_>>(),
            ["available", "prompt", "available", "prompt"],
            "{status}"
        );
        if last {
            nobody_opens_zfs_s_device(port, &key);
            refuses_a_key_that_is_not_the_dataset_s(port, &key);
        } else {
            everybody_granted_snapshot_and_send(port, &key);
        }
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        whole
    };
    let first = boot("first", false);
    created_on_its_member(&first, "data", &file, "/dev/vda");
    // The second start makes nothing: the datasets the first made with the
    // key it derived open with the key this one derives -- the same.
    let again = boot("again", true);
    assert!(!again.contains("creating the pool"), "{}", tail(&again));
}

#[test]
fn a_machine_with_a_pool_loads_the_openzfs_its_build_signed() {
    // Decision 0054, M19.2: the module built for the image's kernel and
    // signed with the db key loads under Secure Boot -- lockdown and
    // `module.sig_enforce=1` -- with only the firmware's keys in db; its
    // signer is the db certificate's, nothing is tainted as unsigned, and
    // the programs are of the same build as the module. The pool's label
    // carries the host ID written to `/etc/hostid` before the pool, the
    // machine ID's.
    //
    // A machine of a project whose vault its TPM opens: its build makes the
    // machine's own passphrase, which gives the unlock key the test's
    // stand-in for atomos Setup seals to its TPM.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    loads_the_openzfs_its_build_signed(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_base_serving_beside_a_run_its_condition_skips() {
    // realuse-r11 and realuse-r20 (2026-12-30), the office's file server:
    // exhaustion:log_flood and exhaustion:disk_fill failed naming the
    // minimum's raise lost, its run skipped by its own condition as the
    // attack ran (realuse-r11-9, realuse-r21-5). Each claim asked beside a
    // oneshot of the base its condition skips as the attack begins, broken
    // without the skip and whole.
    keeps_serving_beside_a_run_its_condition_skips(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_base_serving_through_the_attack_round() {
    // Decision 0152 as amended 2026-12-25: the server's effect test of the
    // attack round -- each attack of the catalogue made after every other
    // claim, the pool filled among them, and each held -- on a start of its
    // own (measurement 0240, amended 2026-12-26).
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    withstands_the_attack_round(&workspace());
}

#[test]
fn a_machine_with_a_pool_answers_the_backup_s_calls_as_openzfs_was_recorded() {
    // Q-454, decision 0058: the differential oracle of the model of `zfs`
    // the backup's programs' tests run against, on OpenZFS -- each kind of
    // call the programs make, made by root of the machine's own OpenZFS
    // below a dataset of their own, answered as recorded; and once below
    // an encrypted parent, which answers otherwise, named by its line.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    answers_the_backup_s_calls_as_openzfs_was_recorded(&workspace());
}

#[test]
fn a_move_onto_a_place_another_writer_filled_is_refused_on_a_machine_s_pool() {
    // The fallback of a move that replaces nothing (replacement.rs, the
    // file systems without RENAME_NOREPLACE) held on OpenZFS, where
    // atomos's own data lies: a directory filled meanwhile is a name
    // taken, as a person's replace says it, whatever rename(2) answers.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    a_move_s_place_taken_between_is_refused_on_openzfs(&workspace());
}

/// Verifies: REQ-FILE-2, REQ-VAULT-57, REQ-TEST-270. Technique: fault-injection. Oracle: specification.
///
/// The specification: Q-335 (a machine cut off hard comes up whole, every
/// claim holding) and decision 0019 (a vault whose lines are not its
/// seal's does not open). The breaker of the vault case: an ESP writer
/// that does not sync the device's key under its name loses it to a cut,
/// and the vault does not open; one that does keeps it.
#[test]
fn an_esp_writer_cut_as_it_says_the_key_put_back_keeps_it_only_synced_under_its_name() {
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    an_esp_writer_is_held_to_its_sync_under_the_name(&workspace(), Breaking::TheKey);
}

/// Verifies: REQ-FILE-2, REQ-UPDATE-180, REQ-TEST-270. Technique: fault-injection. Oracle: specification.
///
/// The specification: Q-335 (a machine cut off hard comes up whole) and
/// decision 0067 (every state a cut leaves starts a version). The breaker
/// of the update case: an ESP writer that does not sync the UKI under its
/// name loses it to a cut, and no kernel starts; one that does keeps it.
#[test]
fn an_esp_writer_cut_as_it_says_the_uki_put_back_keeps_it_only_synced_under_its_name() {
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    an_esp_writer_is_held_to_its_sync_under_the_name(&workspace(), Breaking::TheUki);
}

/// Verifies: REQ-STORAGE-124, REQ-FILE-1, REQ-FILE-2, REQ-TEST-270. Technique: fault-injection, state-transition. Oracle: specification.
///
/// The specification: Q-335 (a machine cut off hard comes up whole, every
/// claim holding) and decision 0054 (the pool imported by its own machine
/// without force).
#[test]
fn a_pool_cut_off_at_a_write_said_synced_keeps_it_whole_and_imports_without_force() {
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    // Roadmap M0.31's dataset case: files of the declared dataset at /srv
    // replaced again and again, each said once synced; the power cut at
    // the replacement the run's seed draws; at the next start the pool
    // imported without force, every claim holding, and each file a
    // generation whole, at least the one said written. And the breaker:
    // the same act without its syncs loses a write it said.
    let seed = seed_of_the_run().unwrap_or_else(|why| panic!("{why}"));
    let generations = usize::try_from(GENERATIONS).expect("a count of generations");
    let further = Draws::of(seed).below(FILES.len() * generations);
    println!(
        "seed {seed} draws the cut {further} replacements after the first; \
         {SEED_VARIABLE}={seed} draws it again"
    );
    keeps_each_write_said_through_a_cut_at_it(&workspace(), further);
}

/// Verifies: M8.64. Technique: example. Oracle: observation.
#[test]
fn a_disk_of_a_pool_imported_is_said_in_use_by_the_refusal_of_a_serial_no_disk_has() {
    // Roadmap M8.64, the setupserials review's finding 1 and the
    // coordinator's ruling 1 (a): the refusal of a serial no disk has
    // offers only a disk the admission would write over, as its exclusive
    // open finds it -- a disk of a ZFS pool imported, which no mount table
    // names, said in use; a disk beside it, free. The installer's own test,
    // handed to the pooled machine and run there as root.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    installer_s_refusal_held_where_zfs_is(&workspace());
}

#[test]
fn a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force() {
    // Roadmap M19.51: the import's claim, case 2. A pool the machine
    // imported and never exported -- its power cut -- is its own: imported
    // again at the next start through ZFS's libraries, never forced, the
    // host ID the machine ID's on its ESP. And the binding's own tests
    // passing on the machine, where `/dev/zfs` opens (CONTRIBUTING §3,
    // ZF-2, ZF-9, ZF-10).
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    imports_its_own_pool_after_its_power_is_cut(&workspace());
}

/// Verifies: REQ-ZFS-20. Technique: scenario. Oracle: observation.
#[test]
fn a_dataset_its_pool_lost_is_said_and_held_and_never_made_again_empty() {
    // Roadmap M19.68, the owner's D-20261225-0413-3: a dataset the pool's
    // record says was made, destroyed and the machine stopped, is said at
    // the next start -- the journal's `dataset-missing`, the pool and the
    // dataset in its fields -- and never made again, empty: its mount is
    // held, never failed, so systemd's check of the boot's assessment
    // passes; what keeps its state there does not start, and the rest of
    // the machine does. A dataset made again by hand passes none of that,
    // and a mount that fails for another reason fails the check (the
    // breakers); every dataset is made once, at the first start, and
    // recorded; and a second image that names a new dataset makes it once.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    holds_what_needs_a_dataset_its_pool_lost(&workspace());
}

/// Verifies: REQ-ZFS-20. Technique: state transition. Oracle:
/// specification.
#[test]
fn an_update_on_trial_whose_pool_lost_a_dataset_is_kept_and_says_it() {
    // Roadmap M19.68, the coordinator's ruling 2 (a) of 2026-12-28: an
    // update does not fall back for a fault of the data. The version
    // before loses its service's dataset as it stops for the update; the
    // version after, on trial, holds the dataset's mount and its service,
    // says the dataset missing, and is marked good.
    // The version before runs its project's plane: its pooled version's memory raised to the
    // plane's floor its image carries (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::acceptance::atomos_test::PLANE),
        machine::Display::OF_A_MACHINE,
    ));
    keeps_an_update_on_trial_whose_pool_lost_a_dataset(&workspace());
}

#[test]
fn a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted() {
    // Roadmap M19.52: the import's claim, case 3. A pool another host
    // imported last and did not export -- its disks moved after a failure --
    // is refused at start by name, GUID and that host's ID, never forced,
    // and nothing of it is mounted: taking it over is a person's (M19.37).
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    refuses_a_pool_another_host_left_imported(&workspace());
}

#[test]
fn a_pool_created_during_a_shutdown_is_whole_or_made_anew_and_imported_at_the_next_start() {
    // Roadmap M19.58 and Q-370: a reboot asked by Ctrl-Alt-Del as the first
    // start creates the pool leaves the pool whole or made anew, whichever
    // end the stop took -- waited for, or, where Debian's systemd 257 took
    // the creation for none of its children, killed right after its SIGTERM
    // (roadmap M24.79), a cut the next start finishes -- and fails nothing
    // to start in the shutdown nor after -- the import, still to start, is
    // cancelled rather than started with the ESP gone -- nothing failing or
    // started in the stop, as its journal's message ids say
    // (docs/boot/testd.md, "Its stops"), and the start after imports the
    // pool, by the GUID its ESP keeps.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    its_pool_created_during_a_stop_is_whole_or_made_anew(&workspace());
}

/// Verifies: REQ-ZFS-11, REQ-ZFS-19. Technique: state-transition. Oracle: observation.
#[test]
fn a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it() {
    // Roadmap M0.358 and Q-370: a start that creates the pool but cannot
    // keep its GUID -- the record on the ESP unwritable -- lets the pool go
    // and fails, said at the error level, its device vault refused as not
    // open and the SSH server held; the next start, the record writable
    // again, keeps the pool made before as this machine's, never creating it
    // again, makes the device vault the creation planned, and every claim
    // holds; on it, the creation asked under a name a person took for a pool
    // of their own is refused by ZFS for it, and on a disk saying a physical
    // block of none is refused naming the file.
    // Two: the first start's machine, powered off, is held -- its
    // reservation with it -- until the test ends, as the next is started.
    let _machines = qemu::declared(pooled(2, ORDINARY.memory));
    keeps_at_the_next_start_a_pool_whose_guid_it_could_not_keep(&workspace());
}

#[test]
fn a_device_vault_its_pool_lost_holds_ssh_and_is_never_made_anew() {
    // Roadmap M19.69, the owner's D-20261225-0413-3: the device vault made
    // once, as its pool's record plans it at the pool's creation; a start
    // cut after the making and before the record makes nothing and records
    // it made; its file removed, the next start makes none, says it lost at
    // the error level, holds the SSH server and runs the rest; put back,
    // the host key is the one before. At every start its two units run
    // under their AppArmor profiles, enforced, and nothing is refused
    // (roadmap M4.9). Each start let go of before the next.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    never_makes_anew_a_device_vault_it_lost(&workspace());
}

/// Verifies: REQ-VAULT-342. Technique: state-transition. Oracle: observation. Escape: ESC-53.
#[test]
fn a_device_vault_whose_file_went_missing_is_not_said_made_at_the_next_start() {
    // Roadmap M19.79, the owner's D-20261225-0413-3: the device vault said
    // made once at the first start; its file removed as it runs, the next
    // start says it made not once and fails its claim
    // `vault:device_vault_kept`, read on the console alone -- no login and
    // no claim held at that start -- so that the same test runs on the
    // tree before roadmap M19.69's refusal and is red there (ESC-53).
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    makes_no_device_vault_where_its_file_went_missing(&workspace());
}

#[test]
fn a_machine_id_its_esp_lost_is_said_and_never_made_anew() {
    // Roadmap M19.73, the owner's D-20261225-0413-3: a machine that ran --
    // its ESP records the pool it created -- whose machine ID is taken off
    // the ESP makes none in its place: the loss is said with the ways back,
    // the pool is not imported, and the start after says it again; the ID
    // put back, the machine is itself again.
    // The pooled machine, each start powered off before the next.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    never_makes_anew_an_id_it_lost(&workspace());
}

#[test]
fn a_member_whose_etcd_data_are_lost_founds_nothing_and_holds_k3s_until_they_are_back() {
    // Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 1): the
    // one member of its site's cluster, which founded it and keeps an object
    // in it, its etcd's data moved aside and started again, founds nothing on
    // empty data -- k3s held, the loss said with the ways back, the rest of
    // the machine running; the data put back, k3s starts from them and the
    // object is there.
    // The member, each start let go of before the next, raised to k3s's
    // share beside its image by its build's record.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory.max(crate::member_at_most())));
    founds_nothing_on_empty_data_after_its_data_are_lost(&workspace());
}

#[test]
fn the_keyring_s_end_is_said_and_ssh_s_host_key_outlives_it() {
    // The coordinator's ruling on speed-r15 D-1 (a), 2026-12-31: the
    // keyring killed is said once, critical, on the console and in the
    // journal, by the unit it starts as it fails, and nothing says it where
    // that is taken away; the SSH host key agent killed twice after it is
    // started again each time with the key its first start kept in
    // systemd's store, and root logs in to the same host key; its store let
    // go, nobody does.
    the_keyring_s_end_is_said_and_ssh_goes_on(&workspace());
}

#[test]
fn a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back() {
    // Decision 0054 and Q-296 on a running machine (archreview-r7 R7-4): a
    // mirror of two disks started with one absent is imported without it,
    // never forced, and said at the error level; the health check fails
    // with OpenZFS's own reason, and exactly the claims of its health and
    // its disks fail, the trim trimming the disk it can write. The member
    // back, ZFS resilvers it and every claim holds. Then the pool filled
    // by hand: the catalogue's check of its room, applied to what root
    // reads of the root dataset, fine before, a fault full -- the room
    // watch failing with it -- and fine emptied, the watch passing again
    // (REQ-OBSERVE-389; measurement 0203). Then Q-265: every place it writes to filled, and
    // every claim holding again once it is emptied.
    // Three: each start of the mirror, powered off, is held -- its
    // reservation with it -- until the test ends, as the next is started.
    let _machines = qemu::declared(Machines::of(
        3,
        mirrored::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    a_mirror_absent_a_member_and_back(&workspace());
}

#[test]
fn a_raidz_is_refused_short_of_a_disk_imported_without_two_refused_without_all_and_heals() {
    // Decision 0054, Q-509 and roadmap M0.358 on a running machine: four
    // disks, one RAIDZ2 by the table. Its first start a disk short,
    // stopped by Ctrl-Alt-Del while the creation waits for the disk: it
    // ends, writing nothing, and says so -- or, where Debian's systemd 257
    // took it for none of its children, is killed at once (roadmap
    // M24.79); started so again, the creation finds nothing written and
    // refuses the pool, writing nothing; created whole, zpool
    // lists one RAIDZ2; two disks absent, imported without them, never
    // forced, exactly the claims of its health and its
    // disks failing; every disk absent, the import refuses the pool once a
    // minute has passed; all back, ZFS resilvers them and every claim holds.
    // Five: each start but the first, which is gone before the next, is
    // held powered off -- its reservation with it -- until the test ends.
    let _machines = qemu::declared(Machines::of(
        5,
        mirrored::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    a_raidz_short_absent_gone_and_back(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald() {
    // Q-136, Q-557: the journal kept on the pool, in its own dataset; who
    // reads it claimed at the first start; a line written before journald
    // restarts read from the pool after it. No seal is asked of it: journald
    // seals nothing until atomos seals the journal itself (Q-439 as amended
    // 2026-12-22, roadmap M4.123).
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    keeps_its_journal_on_the_pool_across_a_restart(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_journal_there_once_the_barrier_is_stopped_and_its_mount_back() {
    // ESC-57, open-reds bc1cd99fdb: a stop of the barrier before the pools
    // takes the journal's flush with it, and journald leaves the pool for
    // memory; the journal's mount started again starts the unit it wants,
    // which has journald flush again, and what was written in between is
    // on the pool. No breaker runs, so nothing but the product brings the
    // journal back. On a machine whose journal is not on a pool there is
    // no such mount and no such unit (atomos-modules' journal tests).
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    keeps_its_journal_on_the_pool_once_its_place_is_back(&workspace());
}

#[test]
fn a_journal_flooded_on_a_full_pool_loses_no_line_in_silence_and_takes_lines_again_by_itself() {
    // Decision 0100 as amended 2026-12-24: the journal's room is sized for
    // the claims' own load on a full pool, and a flood beyond it may lose
    // lines for seconds -- never in silence: journald, unrestarted, takes
    // lines again once the flood ends, and said what it did not keep.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    keeps_its_journal_through_a_flood_on_a_full_pool(&workspace());
}

#[test]
fn a_lid_closed_where_the_journal_is_on_the_pool_waits_for_the_way_s_own_lines() {
    // Decision 0400, item 7 (the review of sleepinmemory, finding 2): the
    // kernel's sync before the freeze writes what the way to sleep wrote to
    // a journal kept on the pool; its time and those lines measured.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    crate::acceptance::sleeping::a_closing_on_a_pool_waits_for_the_way_s_own_lines(&workspace());
}

#[test]
fn a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot() {
    // Decision 0094, the review of 2026-12-16 (finding 5): each kept place
    // claimed to outlive the reboot, what it held there after it, and each
    // claim broken and mended.
    // The gateway runs its project's plane: `atomos test` boots it on the
    // plane's floor, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            crate::acceptance::atomos_test::PLANE,
            machine::Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    kept_through_a_reboot(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when OpenZFS's pin moves or its list of known defects is read again, with ATOMOS_OPENZFS_DEFECTS_FOR set to each load's seconds; stage 3's measurements stage runs it at 600 s a load (measurement 0250)"]
fn openzfs_s_open_defects_are_met_by_their_loads_on_a_machine_with_a_pool() {
    // Measurement 0250 (zfscheck F1): OpenZFS issues 19739, 19235 and
    // 19643 each met by the load that reproduces it, on the pooled machine
    // with eight processors, its release and its kernel; and what each
    // implementation of AES-GCM costs. Every outcome is printed as
    // `MEASURED defects`, a machine a defect ended started anew.
    let _machines = qemu::declared(pooled(1, LOADED.memory));
    openzfs_defects_measured(&workspace());
}

#[test]
fn a_machine_with_a_pool_clones_no_block_and_reads_and_frees_those_cloned_before() {
    // The owner, 2026-12-24 14:24 (Q-510, as amended): block cloning off
    // until OpenZFS mends its issue 19739 -- a copy shares no block -- and a
    // pool that holds blocks cloned before reads them through a reboot and
    // frees them.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    reads_and_frees_what_was_cloned_before_cloning_was_off(&workspace());
}

#[test]
fn a_pool_full_of_what_snapshots_hold_takes_writes_again_by_the_command_its_warning_names() {
    // Roadmap M19.20 (archreview-r28): the root's properties, its
    // failmode and its headroom held by storage:properties; a person's own
    // `zfs mount` gives no set-user-ID program and no device; a pool full
    // of what snapshots hold takes a write after `zfs set
    // refreservation=none data/atomos-headroom`, as pool-full says.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    a_full_pool_takes_writes_again_by_the_command_its_warning_names(&workspace());
}

/// Verifies: REQ-STORAGE-352. Technique: scenario. Oracle: observation.
#[test]
fn a_pooled_machine_at_rest_writes_nothing_to_its_pool_while_its_journal_takes_no_line() {
    // Measurement 0577, the brief poolrest. The oracle: the pool's member
    // partitions' own count of the writes they completed, against Debian's
    // resting pool, which takes none. The pooled machine, its claims
    // answered and the test image's follower of its journal stopped --
    // which a shipped image does not carry --, rests until a rest of
    // `pooled_rest::REST` (ten minutes) in which its journal takes no line
    // and the time is not saved, `pooled_rest::RESTS` (ten) at most: its
    // pool's disk takes no write in it. Before measurement 0577 the time
    // service saved the clock every minute, some 30 writes each, and no
    // rest took none.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    let at = workspace();
    let (machine, port, root, _) = crate::acceptance::pooled::booted_on_its_pool(&at);
    its_pool_rests_without_a_write(port, &root, "data");
    drop(machine);
}

#[test]
fn a_disk_of_a_pool_that_fails_its_writes_never_takes_its_machine_down() {
    // Q-499, roadmap M19.71 (the coordinator's ruling 1 (a) of
    // 2026-12-29; writefaultbound's review, decision 1): a pool of data
    // whose disk fails every write, then one write in three, then at bad
    // sectors outside its labels (online, never degraded or suspended, the
    // probe passing, one block written again at one place), four
    // minutes each, from outside the machine: its memory never below a
    // quarter, no out-of-memory kill, no new boot, and the kernel's
    // unreclaimable memory back once the disk is whole.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    a_disk_that_fails_its_writes_never_takes_its_machine_down(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when what a pool of data whose every write fails does to its machine is asked again; stage 3's measurements stage runs it (measurement 0529)"]
fn what_a_pool_of_data_whose_writes_fail_does_to_its_machine_is_measured() {
    // Measurement 0529, the coordinator's ruling 1 of 2026-12-29: a pool
    // of data on a disk of its own, every write to it failed from outside
    // the machine, then about one in three, then at bad sectors outside its
    // labels, what holds the machine's memory
    // sampled every five seconds and what the kernel keeps pinned.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    data_pool_failing_writes_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when who needs /dev/zfs open to anybody but root is asked again; stage 3's measurements stage runs it (measurement 0529)"]
fn what_a_narrower_dev_zfs_breaks_is_measured_on_a_machine_with_a_pool() {
    // Measurement 0529, archreview-r35, and again for roadmap M19.76: the
    // pooled machine with /dev/zfs root's alone by its own rule (0660 by a
    // rule laid for it, at first), every claim asked, every failed unit
    // said.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    dev_zfs_narrowed_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when a pool role's failmode, normalised names or what /dev/zfs gives a process without privileges are asked again; stage 3's measurements stage runs it (measurement 0529)"]
fn what_each_failmode_normalised_names_and_dev_zfs_do_is_measured_on_a_machine_with_a_pool() {
    // Measurement 0529: failmode wait and continue with a pool's one
    // member gone under a writer, and the machine's own pool under failed
    // writes; names in a dataset normalised and not; what nobody reads
    // through /dev/zfs. Printed as `MEASURED`.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    pool_states_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when OpenZFS's pin carries the fix of #19739 and block cloning may come back on, or what a copy costs is asked again; stage 3's measurements stage runs it (measurement 0348)"]
fn what_a_copy_costs_with_block_cloning_on_and_off_is_measured_on_a_machine_with_a_pool() {
    // Measurement 0348: a copy of 1, 16 and 256 MiB with cloning on and
    // off, five rounds each, its time and the room it takes, printed as
    // `MEASURED cloning`.
    let _machines = qemu::declared(pooled(1, LOADED.memory));
    copies_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when how an app's draft is made durable changes, or its time beside a large copy is asked again; stage 3's measurements stage runs it (measurement 0494)"]
fn a_draft_s_write_beside_a_large_copy_is_measured_on_a_machine_with_a_pool() {
    // Measurement 0494: forty versions of a draft written into a store on
    // the pool, quiet and while a file of 384 MiB is copied again and
    // again into the same dataset, each write's time printed as
    // `MEASURED quiet` and `MEASURED beside`.
    let _machines = qemu::declared(pooled(1, LOADED.memory));
    draft_writes_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when what the journal's writes dirty on a full pool, or the rooms above what journald fills, are asked again; stage 3's measurements stage runs it (decision 0094 as amended 2026-12-25)"]
fn the_journal_s_rooms_are_measured_where_journald_s_files_are_its_largest() {
    // Decision 0094 as amended 2026-12-25: exhaustion:disk_fill asked in
    // sixteen rounds on a pool of 12 GiB, at the least room, below it, and
    // at the most with a service logging besides, printed as `MEASURED
    // journal`.
    let _machines = qemu::declared(pooled(1, ORDINARY.memory));
    journal_rooms_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when journald's file size, or the journal's least room at its largest journal, is asked again; stage 3's measurements stage runs it (decisions 0094 and 0100 as amended 2026-12-25)"]
fn what_journald_s_file_size_costs_a_reader_and_the_least_room_at_its_largest_journal_are_measured()
{
    // Decisions 0094 and 0100 as amended 2026-12-25: a journal at
    // journald's most of 4 GiB read whole at 128 MiB files and at
    // FILE_MOST, five times each, and exhaustion:disk_fill asked eight
    // times at the least room there, printed as `MEASURED`.
    let _machines = qemu::declared(pooled(1, LOADED.memory));
    journal_at_its_largest_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when exhaustion:fork_bomb's claim, its bounds or the breaking round's ask after a mend change; stage 3's measurements stage runs it (measurement 0456); red in 2 of 11 boots: once the base's start held at the serial console's lock (roadmap M4.248, M4.266), once a guest reset in a broken ask's flood of the kernel's out-of-memory reports (measurement 0484)"]
fn the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot() {
    // Decision 0152's breaking round, as measurement 0456 asks it: the fork
    // bomb's claim asked, broken, mended and asked again in twenty rounds of
    // one boot, ten quiet and ten beside processes spinning in the workload,
    // on one processor and 16 GiB.
    let _machines = qemu::declared(pooled(1, ATTACKED.memory));
    attacks_asked_again_measured(&workspace(), &["fork_bomb"], 20, ATTACKED);
}

#[test]
#[ignore = "a measurement: run it with --ignored when the workload units' processor shares, the console or the fork bomb's claim change (measurement 0590)"]
fn the_console_s_holder_beside_a_fork_bomb_is_forced_with_and_without_each_workload_unit_s_share() {
    // Roadmap M4.271: a bounded unit of the workload opens and closes the
    // console without end beside the fork bomb's four units, on one
    // processor and 16 GiB, while the base starts a unit every two seconds,
    // thirty starts in each of four arms -- every service's share said
    // empty, then as the image places it, twice -- and a slow start reads
    // who holds the console.
    console_holder_forced_measured(&workspace(), 30);
}

#[test]
#[ignore = "a measurement: run it with --ignored when an exhaustion attack's claim, its bounds or the breaking round's ask after a mend change; stage 3's measurements stage runs it (measurement 0456)"]
fn every_other_attack_s_claim_holds_asked_again_after_its_mend_four_times_in_one_boot() {
    // Decision 0152's breaking round, as measurement 0456 asks it: every
    // other attack of the catalogue asked, broken, mended and asked again in
    // four rounds of one boot, two quiet and two beside processes spinning
    // in the workload.
    let _machines = qemu::declared(pooled(1, ATTACKED.memory));
    attacks_asked_again_measured(
        &workspace(),
        &[
            "thread_bomb",
            "memory_bomb",
            "file_descriptors",
            "log_flood",
            "memory_files",
            "disk_fill",
        ],
        4,
        ATTACKED,
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when exhaustion:memory_bomb's stall of the base, the layers' bounds or the kernel's reclaim are in question, ATOMOS_ASKED_AGAIN_HOST_LOAD, ATOMOS_ASKED_AGAIN_WORKLOAD and ATOMOS_ASKED_AGAIN_WARM naming the host's load, the workload's bounds and a warm cache it is asked under; stage 3's measurements stage runs it with none of them set (measurement 0544)"]
fn the_memory_bomb_s_claim_asked_again_at_the_flagship_s_shape_sixteen_times_in_one_boot() {
    // Decision 0152's breaking round, as measurement 0456 asks it, at the
    // shape the office's gateway is tested at, one processor and 1.25 GiB:
    // the memory bomb's claim asked, broken, mended and asked again in
    // sixteen rounds of one boot, eight quiet and eight beside processes
    // spinning in the workload, each ask's stall of the base said with
    // where the kernel held it.
    let _machines = qemu::declared(pooled(1, AT_THE_FLAGSHIP_S_SHAPE.memory));
    attacks_asked_again_measured(&workspace(), &["memory_bomb"], 16, AT_THE_FLAGSHIP_S_SHAPE);
}
