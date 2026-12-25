// SPDX-License-Identifier: Apache-2.0

//! A machine on its pool (decisions 0054, 0094; Q-370): the pool encrypted,
//! its early datasets opened before the vault and the rest after (Q-399);
//! the OpenZFS its build signed loaded under Secure Boot (M19.2); its power
//! cut and its own pool imported again without force (M19.51); a pool
//! another host left imported refused (M19.52); a reboot asked while the
//! pool is created (M19.58); a pool whose GUID cannot be kept let go, and
//! kept at the next start (M0.358); a mirror started without a member,
//! imported degraded and healed once it is back (Q-296); a RAIDZ2 short of
//! a disk, absent two, absent all and back (M0.358); the journal kept
//! on the pool across a restart of journald (Q-136); and a router's kept
//! places, its leases and its threat zones, through a reboot; and each
//! kind of call the backup's programs make of `zfs` answered by its OpenZFS
//! as recorded (Q-454).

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
    answers_the_backup_s_calls_as_openzfs_was_recorded, halts_where_its_early_key_cannot_be_kept,
    imports_its_own_pool_after_its_power_is_cut,
    keeps_at_the_next_start_a_pool_whose_guid_it_could_not_keep,
    keeps_its_journal_on_the_pool_across_a_restart, loads_the_openzfs_its_build_signed,
    refuses_a_key_that_is_not_the_dataset_s, refuses_a_pool_another_host_left_imported,
    waits_for_its_pools_creation_when_it_is_stopped,
};
use crate::acceptance::raidz::a_raidz_short_absent_gone_and_back;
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
    // runtime vault's datasets with it, the rest with the key the vault
    // derives for the pool. The start after opens the early key the pool
    // keeps the way the vault opens, loads it and mounts its two datasets,
    // opens the vault, and gives the rest its key. On both, every claim of
    // the early key's holds, and every other. Then the key unit loads a
    // key let go into its dataset again, refuses a key that is no longer a
    // dataset's, and a dataset it cannot make for want of room; and the
    // early key's unit, asked to keep the early key on a pool imported
    // read-only, halts the machine, the reason on its console (roadmap
    // M0.358).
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

    let boot = |name: &str, last: bool| {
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
        if last {
            refuses_a_key_that_is_not_the_dataset_s(port, &key);
            halts_where_its_early_key_cannot_be_kept(&machine, port, &key);
        } else {
            machine
                .power_off(Timeout::Boot.duration())
                .unwrap_or_else(|why| panic!("{why}"));
        }
        (said, sealed.trim().to_owned())
    };
    let (first, sealed) = boot("first", false);
    created_on_its_member(&first, "data", &file, "/dev/vda");
    // Sealed under the machine's own passphrase, which opens it.
    let early = atomos_vault::EarlyKey::open(&sealed, &atomos_secret::SecretBox::from(own.clone()))
        .unwrap_or_else(|why| panic!("the early key the pool keeps: {why}"));
    let (again, kept) = boot("again", true);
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
fn a_machine_with_a_pool_answers_the_backup_s_calls_as_openzfs_was_recorded() {
    // Q-454, decision 0058: the differential oracle of the model of `zfs`
    // the backup's programs' tests run against, on OpenZFS -- each kind of
    // call the programs make, made by root of the machine's own OpenZFS
    // below a dataset of their own, answered as recorded; and once below
    // an encrypted parent, which answers otherwise, named by its line.
    answers_the_backup_s_calls_as_openzfs_was_recorded(&workspace());
}

#[test]
fn a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force() {
    // Roadmap M19.51: the import's claim, case 2. A pool the machine
    // imported and never exported -- its power cut -- is its own: imported
    // again at the next start through ZFS's libraries, never forced, the
    // host ID the machine ID's on its ESP. And the binding's own tests
    // passing on the machine, where `/dev/zfs` opens (CONTRIBUTING §3,
    // ZF-2, ZF-9, ZF-10).
    imports_its_own_pool_after_its_power_is_cut(&workspace());
}

#[test]
fn a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted() {
    // Roadmap M19.52: the import's claim, case 3. A pool another host
    // imported last and did not export -- its disks moved after a failure --
    // is refused at start by name, GUID and that host's ID, never forced,
    // and nothing of it is mounted: taking it over is a person's (M19.37).
    refuses_a_pool_another_host_left_imported(&workspace());
}

#[test]
fn a_shutdown_while_the_pool_is_created_waits_for_it_and_the_next_start_imports_it() {
    // Roadmap M19.58 and Q-370: a reboot asked by Ctrl-Alt-Del as the first
    // start creates the pool -- the creation started among the boot's
    // units, which Debian's systemd 257 waits for as its own child (roadmap
    // M24.79) -- never cuts the creation and fails nothing to
    // start in the shutdown nor after -- the import, still to start, is
    // cancelled rather than started with the ESP gone -- and the start
    // after imports the pool made, by the GUID its ESP keeps.
    waits_for_its_pools_creation_when_it_is_stopped(&workspace());
}

#[test]
fn a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it() {
    // Roadmap M0.358 and Q-370: a start that creates the pool but cannot
    // keep its GUID -- the record on the ESP unwritable -- lets the pool go
    // and fails, said at the error level; the creation asked under a name a
    // person took for a pool of their own is refused by ZFS for it, and on a
    // disk saying a physical block of none is refused naming the file; and
    // the next start, the record writable again, keeps the pool made before as
    // this machine's, never creating it again, and every claim holds.
    keeps_at_the_next_start_a_pool_whose_guid_it_could_not_keep(&workspace());
}

#[test]
fn a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back() {
    // Decision 0054 and Q-296 on a running machine (archreview-r7 R7-4): a
    // mirror of two disks started with one absent is imported without it,
    // never forced, and said at the error level; the health check fails
    // with OpenZFS's own reason, and exactly the claims of its health and
    // its disks fail, the trim trimming the disk it can write. The member
    // back, ZFS resilvers it and every claim holds. Then Q-265: every place
    // it writes to filled, and every claim holding again once it is
    // emptied.
    a_mirror_absent_a_member_and_back(&workspace());
}

#[test]
fn a_raidz_is_refused_short_of_a_disk_imported_without_two_refused_without_all_and_heals() {
    // Decision 0054, Q-509 and roadmap M0.358 on a running machine: four
    // disks, one RAIDZ2 by the table. Its first start a disk short,
    // stopped by Ctrl-Alt-Del while the creation waits for the disk: it
    // ends, writing nothing, and says so; started so again, the creation
    // refuses the pool, writing nothing; created whole, zpool
    // lists one RAIDZ2; two disks absent, imported without them, never
    // forced, exactly the claims of its health and its
    // disks failing; every disk absent, the import refuses the pool once a
    // minute has passed; all back, ZFS resilvers them and every claim holds.
    a_raidz_short_absent_gone_and_back(&workspace());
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
fn a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot() {
    // Decision 0094, the review of 2026-12-16 (finding 5): each kept place
    // claimed to outlive the reboot, what it held there after it, and each
    // claim broken and mended.
    kept_through_a_reboot(&workspace());
}
