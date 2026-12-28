// SPDX-License-Identifier: Apache-2.0

//! A machine on its pool (decisions 0054, 0094; Q-370): the pool encrypted,
//! its early datasets opened before the vault and the rest after (Q-399);
//! the OpenZFS its build signed loaded under Secure Boot (M19.2); a reboot
//! asked while the pool is created; a mirror started without a member,
//! imported degraded and healed once it is back (Q-296); the journal kept
//! on the pool across a restart of journald (Q-136); and a router's kept
//! places, its leases and its threat zones, through a reboot; and each
//! kind of call the backup's programs make of `zfs` answered by its OpenZFS
//! as recorded (Q-454). And block cloning off, blocks cloned before still
//! read and freed (Q-510, as amended on 2026-12-24). And the server's
//! attack round, on a start of its own (decision 0152). And, measured on
//! demand, OpenZFS's open defects met by the loads that reproduce them
//! (measurement 0250), and what a copy costs with cloning off (0348).

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, card, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{
    built_answering, created_on_its_member, enrolled_firmware, its_raw_disk, signing_keys,
    started_from,
};
use crate::acceptance::kept::{KEPT_CLAIMS, kept_in_its_project, vault_secret, with_ssh_forwarded};
use crate::acceptance::login::logged_in_as;
use crate::acceptance::mirrored::a_mirror_absent_a_member_and_back;
use crate::acceptance::pooled::{
    answers_the_backup_s_calls_as_openzfs_was_recorded, attacks_asked_again_measured,
    copies_measured, journal_at_its_largest_measured, journal_rooms_measured,
    keeps_its_journal_on_the_pool_across_a_restart,
    keeps_its_journal_through_a_flood_on_a_full_pool,
    kept_as_its_own_after_a_reboot_asked_while_it_is_created, loads_the_openzfs_its_build_signed,
    openzfs_defects_measured, reads_and_frees_what_was_cloned_before_cloning_was_off,
    withstands_the_attack_round,
};
use crate::acceptance::self_tested::held_disks_alone_self_tested;
use crate::acceptance::threats::kept_through_a_reboot;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::acceptance::vm::root_logs_in;
use crate::common;

#[test]
fn an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after() {
    // Q-399 and Q-370 on a booted machine: the kept machine's pool
    // encrypted, its vault opened by its hypervisor. Its first start creates
    // the pool, makes the early key -- once the passphrase opens the vault
    // the image carries -- keeps it sealed under the machine's own
    // passphrase in the pool's property, and makes the journal's and the
    // device vault's datasets with it, the rest with the key the vault
    // derives for the pool. The start after opens the early key the pool
    // keeps the way the vault opens, loads it and mounts its two datasets,
    // opens the vault, and gives the rest its key. On both, every claim of
    // the early key's holds, and every other.
    //
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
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
    let own = vault_secret(&at, "passphrase_kept");
    let file = its_raw_disk(&at);

    let boot = |name: &str| {
        let workspace = at.join(name);
        std::fs::create_dir_all(&workspace).expect("a directory for the machine");
        let (mut machine, port) = with_ssh_forwarded(|network| {
            Machine::start(
                &enrolled_firmware(&at.join("keys"), &at),
                &workspace,
                &machine::Machine {
                    memory: atomos_qemu::machine::mebibytes(2048),
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                    credentials: vec![credential("atomos.vault", &own)],
                    ..described(&workspace)
                },
            )
        });
        let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
        it_handed_over(&said);
        let answers = reported(&said);
        for claim in [
            "storage:early_encrypted/data",
            "storage:early_key_sealed/data",
            "storage:early_order/data",
            "storage:encrypted/data",
            "storage:key_not_on_disk/data",
            "storage:reserved/data",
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
        let key = at.join("keys/ssh-root");
        root_logs_in(&machine, port, &key);
        let (read, sealed) = logged_in_as(
            "root",
            port,
            &key,
            "zfs get -H -o value atomos:early-key data",
        );
        assert!(read, "{sealed}");
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        (said, sealed.trim().to_owned())
    };
    let (first, sealed) = boot("first");
    created_on_its_member(&first, "data", &file, "/dev/vda");
    // Sealed under the machine's own passphrase, which opens it.
    let early = atomos_vault::EarlyKey::open(&sealed, &atomos_secret::SecretBox::from(own.clone()))
        .unwrap_or_else(|why| panic!("the early key the pool keeps: {why}"));
    let (again, kept) = boot("again");
    assert!(!again.contains("creating the pool"), "{}", tail(&again));
    assert_eq!(kept, sealed, "the second boot made another early key");
    assert_eq!(early.expose_secret().len(), 32);
}

#[test]
fn a_machine_with_a_pool_loads_the_openzfs_its_build_signed() {
    // Decision 0054, M19.2: the module built for the image's kernel and
    // signed with the db key loads under Secure Boot -- lockdown and
    // `module.sig_enforce=1` -- with only the firmware's keys in db; its
    // signer is the db certificate's, nothing is tainted as unsigned, and
    // the programs are of the same build as the module.
    //
    // A machine of a project whose vault its hypervisor opens: its build
    // makes the machine's own passphrase, which the hypervisor is handed.
    loads_the_openzfs_its_build_signed(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_base_serving_through_the_attack_round() {
    // Decision 0152 as amended 2026-12-25: the server's effect test of the
    // attack round -- each attack of the catalogue made after every other
    // claim, the pool filled among them, and each held -- on a start of its
    // own (measurement 0240, amended 2026-12-26).
    withstands_the_attack_round(&workspace());
}

#[test]
fn a_machine_with_a_pool_answers_the_backup_s_calls_as_openzfs_was_recorded() {
    // Q-454, decision 0058: the differential oracle of the model of `zfs`
    // the backup's programs' tests run against, on OpenZFS -- each kind of
    // call the programs make, made by root of the machine's own OpenZFS
    // below a dataset of their own, answered as recorded; and once below
    // an encrypted parent, which answers otherwise, named by its line.
    answers_the_backup_s_calls_as_openzfs_was_recorded(&workspace());
}

#[test]
fn a_machine_rebooted_while_it_creates_its_pool_keeps_it_as_its_own_at_the_next_start() {
    // Q-370 against a reboot asked at the first start while the pool is
    // created: nothing fails to start in the shutdown nor after, and the
    // start after imports the pool by the GUID its ESP keeps.
    kept_as_its_own_after_a_reboot_asked_while_it_is_created(&workspace());
}

#[test]
fn a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back() {
    // Decision 0054 and Q-296 on a running machine (archreview-r7 R7-4): a
    // mirror of two disks started with one absent is imported without it,
    // never forced, and said at the error level; the health check fails
    // with OpenZFS's own reason, and exactly the claims of its health and
    // its disks fail. The member back, ZFS resilvers it and every claim
    // holds. Then Q-265: every place it writes to filled, the pool's room
    // watch failing with its warning while it is full, and every claim
    // holding again once it is emptied. And what OpenZFS printed held to
    // the texts the host tests of the scripts run against.
    a_mirror_absent_a_member_and_back(&workspace());
}

#[test]
fn the_disks_atomos_holds_whole_alone_are_given_their_self_test_whatever_their_names() {
    // Roadmap M7.92 (the brief smartownonly): a mirror of a SATA and an
    // NVMe disk, another system's disk beside them, on a bench. smartd
    // reads every disk and changes none; the short self-test reaches the
    // members alone, found by their partitions' GUIDs whichever names the
    // kernel gives them -- the SATA disks swapped on their ports at the
    // second start -- and the other system's self-test log is unchanged.
    held_disks_alone_self_tested(&workspace());
}

#[test]
fn a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald() {
    // Q-136, Q-557: the journal kept on the pool, in its own dataset; who
    // reads it claimed at the first start; a line written before journald
    // restarts read from the pool after it. No seal is asked of it: journald
    // seals nothing until atomos seals the journal itself (Q-439 as amended
    // 2026-12-22, roadmap M4.123).
    keeps_its_journal_on_the_pool_across_a_restart(&workspace());
}

#[test]
fn a_journal_flooded_on_a_full_pool_loses_no_line_in_silence_and_takes_lines_again_by_itself() {
    // Decision 0100 as amended 2026-12-24: the journal's room is sized for
    // the claims' own load on a full pool, and a flood beyond it may lose
    // lines for seconds -- never in silence: journald, unrestarted, takes
    // lines again once the flood ends, and said what it did not keep.
    keeps_its_journal_through_a_flood_on_a_full_pool(&workspace());
}

#[test]
fn a_lid_closed_where_the_journal_is_on_the_pool_waits_for_the_way_s_own_lines() {
    // Decision 0400, item 7 (the review of sleepinmemory, finding 2): the
    // kernel's sync before the freeze writes what the way to sleep wrote to
    // a journal kept on the pool; its time and those lines measured.
    crate::acceptance::sleeping::a_closing_on_a_pool_waits_for_the_way_s_own_lines(&workspace());
}

#[test]
fn a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot() {
    // Decision 0094, the review of 2026-12-16 (finding 5): each kept place
    // claimed to outlive the reboot, what it held there after it, and each
    // claim broken and mended.
    kept_through_a_reboot(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when OpenZFS's pin moves or its list of known defects is read again, with ATOMOS_OPENZFS_DEFECTS_FOR set to each load's seconds (measurement 0250)"]
fn openzfs_s_open_defects_are_met_by_their_loads_on_a_machine_with_a_pool() {
    // Measurement 0250 (zfscheck F1): OpenZFS issues 19739, 19235 and
    // 19643 each met by the load that reproduces it, on the pooled machine
    // with eight processors, its release and its kernel; and what each
    // implementation of AES-GCM costs. Every outcome is printed as
    // `MEASURED defects`, a machine a defect ended started anew.
    openzfs_defects_measured(&workspace());
}

#[test]
fn a_machine_with_a_pool_clones_no_block_and_reads_and_frees_those_cloned_before() {
    // The owner, 2026-12-24 14:24 (Q-510, as amended): block cloning off
    // until OpenZFS mends its issue 19739 -- a copy shares no block -- and a
    // pool that holds blocks cloned before reads them through a reboot and
    // frees them.
    reads_and_frees_what_was_cloned_before_cloning_was_off(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when OpenZFS's pin carries the fix of #19739 and block cloning may come back on, or what a copy costs is asked again (measurement 0348)"]
fn what_a_copy_costs_with_block_cloning_on_and_off_is_measured_on_a_machine_with_a_pool() {
    // Measurement 0348: a copy of 1, 16 and 256 MiB with cloning on and
    // off, five rounds each, its time and the room it takes, printed as
    // `MEASURED cloning`.
    copies_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when what the journal's writes dirty on a full pool, or the rooms above what journald fills, are asked again (decision 0094 as amended 2026-12-25)"]
fn the_journal_s_rooms_are_measured_where_journald_s_files_are_its_largest() {
    // Decision 0094 as amended 2026-12-25: exhaustion:disk_fill asked in
    // sixteen rounds on a pool of 12 GiB, at the least room, below it, and
    // at the most with a service logging besides, printed as `MEASURED
    // journal`.
    journal_rooms_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when journald's file size, or the journal's least room at its largest journal, is asked again (decisions 0094 and 0100 as amended 2026-12-25)"]
fn what_journald_s_file_size_costs_a_reader_and_the_least_room_at_its_largest_journal_are_measured()
{
    // Decisions 0094 and 0100 as amended 2026-12-25: a journal at
    // journald's most of 4 GiB read whole at 128 MiB files and at
    // FILE_MOST, five times each, and exhaustion:disk_fill asked eight
    // times at the least room there, printed as `MEASURED`.
    journal_at_its_largest_measured(&workspace());
}

#[test]
#[ignore = "a measurement: run it with --ignored when exhaustion:fork_bomb's claim, its bounds or the breaking round's ask after a mend change (measurement 0456); red in about one boot of three, the base's start held at the serial console's lock, until roadmap M4.248 is mended"]
fn the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot() {
    // Decision 0152's breaking round, as measurement 0456 asks it: the fork
    // bomb's claim asked, broken, mended and asked again in twenty rounds of
    // one boot, ten quiet and ten beside processes spinning in the workload,
    // on one processor and 16 GiB.
    attacks_asked_again_measured(&workspace(), &["fork_bomb"], 20);
}

#[test]
#[ignore = "a measurement: run it with --ignored when an exhaustion attack's claim, its bounds or the breaking round's ask after a mend change (measurement 0456)"]
fn every_other_attack_s_claim_holds_asked_again_after_its_mend_four_times_in_one_boot() {
    // Decision 0152's breaking round, as measurement 0456 asks it: every
    // other attack of the catalogue asked, broken, mended and asked again in
    // four rounds of one boot, two quiet and two beside processes spinning
    // in the workload.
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
    );
}
