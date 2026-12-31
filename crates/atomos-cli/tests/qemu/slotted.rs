// SPDX-License-Identifier: Apache-2.0

//! The system in its slot (decisions 0061, 0067, 0098, 0133, 0141; roadmap
//! M15.87): a bit flipped and repaired by the parity, a system read through
//! the best hash its processor has, a system spoiled past the parity and
//! refused, and a newer version pushed into the other slot -- started and
//! marked good on every disk layout, or fallen back from; and two checks of
//! the boot's assessment each judged on its first start (decision 0078,
//! amended 2026-12-23): one that waits for the TPM's device that comes
//! late, and one whose ruleset does not load. And the power cut in a push,
//! after which either version starts and the push goes on (Q-335).

use atomos_fat::boot::State;
use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machine, Machines, booted_from, described, plain, workspace};
use atomos_testkit::simulation::{Draws, SEED_VARIABLE, seed_of_the_run};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{a_boot_of_atomos_test, atomos_test_told};
use crate::acceptance::boot_checks::{
    with_its_ruleset_unloadable_fell_back, with_its_tpm_late_marked_good,
};
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, hashed_by, it_handed_over, tail, the_best_sha256_of,
};
use crate::acceptance::building::enrolled_firmware;
use crate::acceptance::power_cuts::{UPDATE_WRITES, starts_either_version_after_a_cut_in_a_push};
use crate::acceptance::slots::{
    HELD, Laying, Started, Update, a_pin_made_at_the_menu_or_on_the_esp_is_said_at_every_start,
    a_version_offered_while_an_older_one_chosen_at_the_menu_runs_waits,
    fell_back_after_three_tries, in_its_slot, pushed_started_and_marked_good,
    started_into_once_the_version_before_was_chosen, until_said, updated, updated_on,
    with_its_system_spoiled,
};
use crate::acceptance::vaulted::PASSPHRASE;

/// The one machine a test here starts itself, as the harness describes it.
fn as_described() -> Machines {
    Machines::of(1, qemu::MEMORY, machine::Display::OF_A_MACHINE)
}

#[test]
fn a_flipped_bit_in_the_system_is_repaired_by_its_parity_and_the_machine_starts() {
    // Decision 0061, stage 3: one bit of the system's first block -- the
    // squashfs's superblock, read as the root is mounted -- flipped on the
    // disk. dm-verity finds the block does not hash to the tree, the parity
    // on the verity partition repairs it, and the kernel says so; the
    // machine starts, and every claim holds, the root's among them.
    let _machines = qemu::declared(as_described());
    let at = workspace();
    let disk = with_its_system_spoiled(&at, |system| system[0x200] ^= 0x01);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    assert!(
        said.contains("verity-fec") && said.contains("corrected"),
        "the kernel did not say it repaired the block:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 10);
}

#[test]
fn a_processor_without_sha_extensions_reads_its_system_hashed_by_the_best_it_has() {
    // Roadmap M15.87, stage 3: the machine's processor without SHA-NI, on
    // a host that has it. `sha256_ssse3` loads and registers what the
    // processor runs -- on the build hosts AVX2 -- and the kernel hands
    // dm-verity the best of it. VIA's hash engine's driver (`padlock_sha`),
    // carried beside it, refuses to load on this processor as on every one
    // but VIA's and Zhaoxin's, and the boot goes on: the machine starts,
    // and every claim holds, the root's hash driver among them.
    let _machines = qemu::declared(as_described());
    let withheld = [machine::Extension::Sha];
    let at = workspace();
    let disk = in_its_slot(&at);
    let description = machine::Machine {
        withheld: withheld.to_vec(),
        disks: vec![booted_from(&disk)],
        ..described(&at)
    };
    let machine = Machine::start(&enrolled_firmware(&at.join("keys"), &at), &at, &description);
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    hashed_by(&said, &description);
    every_claim_it_makes_about_itself(&said, &[], 10);
}

#[test]
fn the_best_sha256_is_the_one_linux_registers_first_for_each_processor_atomos_runs_on() {
    // The oracle of the machines hashed by the processor's instructions --
    // the flagship's and the one above -- held to the order of Linux 6.12's
    // `sha256_ssse3` at each step from the x86-64-v2 baseline up -- what
    // each processor's `/proc/crypto` lists of the highest priority.
    for (flags, best) in [
        ("fpu sse2 ssse3 sse4_1 sse4_2 popcnt", "sha256-ssse3"),
        ("fpu sse2 ssse3 sse4_2 avx", "sha256-avx"),
        ("fpu ssse3 avx avx2", "sha256-avx"),
        ("fpu ssse3 avx avx2 bmi2", "sha256-avx2"),
        ("fpu ssse3 avx avx2 bmi2 sha_ni", "sha256-ni"),
        ("fpu ssse3 sha_ni", "sha256-ni"),
        ("fpu sse2", "sha256-generic"),
    ] {
        assert_eq!(the_best_sha256_of(flags), best, "{flags}");
    }
}

#[test]
fn a_system_spoiled_past_its_parity_is_refused_and_the_machine_says_so() {
    // Decision 0061, stage 3: every byte of the system changed, past what
    // two roots of parity repair -- each codeword wrong in every byte. Under
    // the policy the table is loaded with -- dm-verity's own, no restart and
    // no panic -- a block that is neither the tree's nor repairable is an
    // I/O error: the root is never mounted, and the init says why in one
    // sentence that names the version before or its atomos Setup in the
    // boot menu as what comes next, and stops with it on the screen: no
    // version before is on the disk to start by itself (D-20261224-1352).
    let _machines = qemu::declared(as_described());
    let at = workspace();
    let disk = with_its_system_spoiled(&at, |system| {
        for byte in system.iter_mut() {
            *byte ^= 0xff;
        }
    });
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = machine
        .until_any(
            &["reboot: System halted", "TESTD summary"],
            Timeout::Boot.duration(),
        )
        .plain();
    assert!(
        !said
            .transcript()
            .lines()
            .any(|line| line.starts_with("TESTD summary")),
        "a spoiled system was started:\n{}\nits daemon said:\n{}",
        tail(&said),
        tail(said.transcript())
    );
    assert!(
        said.contains("is corrupted"),
        "dm-verity did not refuse the block:\n{}",
        tail(&said)
    );
    let sentence = said
        .lines()
        .find(|line| line.starts_with("atomos cannot start: "))
        .unwrap_or_default();
    assert!(
        sentence.starts_with("atomos cannot start: mounting the root filesystem failed (")
            && sentence.ends_with(
                "choose the version before or its atomos Setup in the boot menu, which \
                 holding the space bar shows as the machine starts; if neither starts, start \
                 the machine from an atomos installation medium."
            ),
        "the init did not say what it could not do and what comes next:\n{}",
        tail(&said)
    );
}

#[test]
fn a_version_pushed_into_the_other_slot_starts_and_is_marked_good() {
    // Decisions 0061, 0067 and 0098, stage 3: a newer version pushed with
    // `atomos publish`, written, started by systemd-boot after the restart,
    // marked good, kept -- and the publication waits for it. The restart
    // stops the firewall, which every machine keeps on while it runs
    // (decision 0086 as amended 2026-12-24): the machine's own stop is not
    // refused.
    // Verifies: REQ-FIREWALL-198
    let _machines = qemu::declared(super::flipped_as_updated());
    pushed_started_and_marked_good(
        &workspace(),
        (atomos_boot_disk::sector::Size::Bytes512, Laying::ByTheTest),
    );
}

/// Verifies: REQ-UPDATE-180, REQ-TEST-270. Technique: fault-injection, state-transition. Oracle: specification.
///
/// The specification: decision 0067 (every state a cut leaves starts the
/// version that ran or the new one on trial) and Q-335 (a machine cut off
/// hard comes up whole, every claim holding).
#[test]
fn a_machine_cut_off_in_a_push_starts_the_version_before_or_after_and_the_push_goes_on() {
    // Roadmap M0.31's update case: the power cut as the updater says it
    // took the push, or as it says the version is written -- the one the
    // run's seed draws; the next start is of either version, never
    // neither, every claim holding, and the push made again brings the
    // newer version up, marked good.
    let _machines = qemu::declared(super::flipped_as_updated());
    let seed = seed_of_the_run().unwrap_or_else(|why| panic!("{why}"));
    let moment = UPDATE_WRITES[Draws::of(seed).below(UPDATE_WRITES.len())];
    println!("seed {seed} draws the cut after {moment:?}; {SEED_VARIABLE}={seed} draws it again");
    starts_either_version_after_a_cut_in_a_push(&workspace(), &moment);
}

#[test]
fn a_version_pushed_onto_a_disk_of_4096_byte_sectors_starts_and_is_marked_good() {
    // Decision 0133: an update is unaffected by the disk's sectors -- the
    // daemon reads the table in the disk's own, writes the free slot through
    // its partition and its ESP through the kernel's FAT -- on a disk laid
    // out in 4096-byte sectors and presented to the machine in them.
    let _machines = qemu::declared(super::flipped_as_updated());
    pushed_started_and_marked_good(
        &workspace(),
        (atomos_boot_disk::sector::Size::Bytes4096, Laying::ByTheTest),
    );
}

#[test]
fn a_version_pushed_onto_a_virtual_machine_s_disk_the_installer_wrote_is_marked_good() {
    // Decision 0141, M8.28: the virtual machine's disk as `atomos installer
    // write` writes it from the build -- installed -- started, and a newer
    // version pushed onto it, started after the restart and marked good.
    let _machines = qemu::declared(super::flipped_as_updated());
    pushed_started_and_marked_good(
        &workspace(),
        (
            atomos_boot_disk::sector::Size::Bytes512,
            Laying::ByTheInstaller,
        ),
    );
}

#[test]
fn a_version_pushed_onto_a_vm_disk_of_4096_byte_sectors_the_installer_wrote_is_marked_good() {
    // Decisions 0133 and 0141: the same on the disk the installer laid out
    // in 4096-byte sectors, presented to the machine in them.
    let _machines = qemu::declared(super::flipped_as_updated());
    pushed_started_and_marked_good(
        &workspace(),
        (
            atomos_boot_disk::sector::Size::Bytes4096,
            Laying::ByTheInstaller,
        ),
    );
}

/// Verifies: REQ-UPDATE-37. Technique: scenario. Oracle: observation.
#[test]
fn a_version_written_and_passed_over_at_the_menu_once_is_started_into_by_the_next_pass() {
    // Decision 0067 as amended 2026-12-27: the version before chosen at the
    // boot loader's menu once after the write, then the pass. One machine
    // at a time, the first dropped before the next starts.
    let _machines = qemu::declared(super::flipped_as_updated());
    started_into_once_the_version_before_was_chosen(&workspace());
}

/// Verifies: Q-383, decision 0067 as amended 2026-12-30 (M9.107).
/// Technique: scenario with a breaker. Oracle: observation.
#[test]
fn a_pin_made_at_the_menu_or_on_the_esp_is_said_at_every_start_and_lifted_by_its_removal() {
    // The menu's `d` measured: it writes LoaderEntryDefault, which the
    // next start, nothing pressed, follows and says.
    a_pin_made_at_the_menu_or_on_the_esp_is_said_at_every_start(&workspace());
}

/// Verifies: decision 0067 as amended 2026-12-30 (realuse-r10-1, the
/// coordinator's ruling of 2026-12-30). Technique: scenario. Oracle:
/// observation.
#[test]
fn a_version_offered_while_an_older_one_chosen_at_the_menu_runs_waits_for_the_next_start() {
    a_version_offered_while_an_older_one_chosen_at_the_menu_runs_waits(&workspace());
}

#[test]
fn a_version_pushed_that_never_starts_falls_back_to_the_version_before_said() {
    // Decisions 0061, 0067 and 0098, stage 3: a version spoiled past its
    // parity, its record holding it, pushed; each start fails, and PID 1
    // starts the machine again itself after a minute -- as a machine does,
    // nobody typing: after three, the version before, kept, and the
    // publication says it fell back (D-20261224-1352).
    let _machines = qemu::declared(super::flipped_as_updated());
    let at = workspace();
    let update = updated(&at, Update::Spoiled);
    // Fallen back, the version out of tries holds it back: told, so that
    // its daemon waits for it no longer than for any other.
    let Started { machine, port } = update.started_failing(&at, HELD);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    fell_back_after_three_tries(&update, &machine);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", update.before)),
        "{publication}"
    );
}

#[test]
fn a_clean_stop_lets_the_esp_go_and_a_cut_power_leaves_a_mark_linux_keeps() {
    // Decision 0061, the ESP at /efi: what the volume records of how it was
    // let go, read off the disk after each stop (fatgen103's boot-sector
    // state byte and FAT[1]), and what the kernel says of it at the next
    // start. Two clean stops -- each the power button, and systemd's
    // shutdown after it, the path `systemctl reboot` takes too, which
    // unmounts /efi -- leave it let go, and the starts after them hear
    // nothing of it. Its breaker: the power cut while the ESP is mounted
    // leaves it held for writing; the next start's kernel warns once -- one
    // mount, atomos-init's -- and Linux keeps the mark through that start's
    // clean stop, which is why a machine cut off once warned at every start
    // after (espdirty, the test laptop, 2026-12-22). Linux never clears the
    // mark itself: atomos's healing of its boot partition will (roadmap
    // M7.60-M7.67, 64-bootheal), and turns the last assertion into a clean
    // volume.
    // A volume let go cleanly, with no disk error met.
    const CLEAN: State = State {
        held_for_writing: false,
        shut_down_uncleanly: false,
        disk_error: false,
    };
    // One machine at a time: each stopped or cut off before the next.
    let _machines = qemu::declared(as_described());
    let at = workspace();
    // Nothing spoiled: the system as built, in slot A.
    let disk = with_its_system_spoiled(&at, |_| {});
    let state = || {
        atomos_image::read::esp(&disk)
            .expect("the disk's ESP")
            .state
    };
    assert_eq!(state(), CLEAN, "as built");
    let start = || {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                disks: vec![booted_from(&disk)],
                ..described(&at)
            },
        )
    };
    // What the kernel says of the ESP's volume, a line each time.
    let of_the_volume = |said: &str| -> Vec<String> {
        said.lines()
            .filter_map(|line| line.split_once("FAT-fs (vda1): "))
            .map(|(_, what)| what.to_owned())
            .collect()
    };
    for which in ["first", "second"] {
        let mut machine = start();
        let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
        it_handed_over(&said);
        assert_eq!(
            of_the_volume(&said),
            Vec::<String>::new(),
            "the {which} start:\n{}",
            tail(&said)
        );
        let stopped = plain(
            &machine
                .power_off(Timeout::Boot.duration())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        );
        assert!(
            stopped.contains("Unmounted efi.mount"),
            "the {which} stop did not let the ESP go:\n{}",
            tail(&stopped)
        );
        assert_eq!(state(), CLEAN, "after the {which} stop");
    }

    // The power cut, once the ESP is mounted -- by a start that heard
    // nothing of it either, so that the one warning after comes of the cut.
    let machine = start();
    let said = plain(&machine.until(
        &["which is at /efi for the machine"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    assert_eq!(
        of_the_volume(&said),
        Vec::<String>::new(),
        "the start before the cut:\n{}",
        tail(&said)
    );
    drop(machine);
    assert_eq!(
        state(),
        State {
            held_for_writing: true,
            ..CLEAN
        },
        "after the power cut"
    );

    let mut machine = start();
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    assert_eq!(
        of_the_volume(&said),
        [
            "Volume was not properly unmounted. Some data may be corrupt. Please run fsck."
                .to_owned()
        ],
        "{}",
        tail(&said)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        state(),
        State {
            held_for_writing: true,
            ..CLEAN
        },
        "Linux let the mark go at a clean stop, or something healed it: 64-bootheal turns \
         this into a clean volume"
    );
}

#[test]
fn a_version_on_trial_whose_tpm_device_comes_late_waits_for_it_and_is_marked_good() {
    // Decision 0078, amended 2026-12-23: the minimum's read is ordered
    // after the TPM's device, and judged on its first start -- with the
    // device held back half a minute, it starts once, after it, passes,
    // and the version is marked good.
    let _machines = qemu::declared(super::flipped_as_updated());
    with_its_tpm_late_marked_good(&workspace());
}

#[test]
fn a_version_on_trial_whose_ruleset_does_not_load_falls_back_at_the_check_s_first_failure() {
    // Decision 0078, amended 2026-12-23: `nftables.service` is a check
    // judged on its first start -- nothing restarts it -- so each try of a
    // version whose ruleset does not load fails it once and starts the
    // machine again at once; the version before then starts, kept.
    let _machines = qemu::declared(super::flipped_as_updated());
    with_its_ruleset_unloadable_fell_back(&workspace());
}

/// Verifies: REQ-UPDATE-264, REQ-UPDATE-265, REQ-UPDATE-267, REQ-UPDATE-279. Technique: scenario.
/// Oracle: observation.
#[test]
fn a_machine_started_at_its_field_version_runs_the_version_and_root_hash_its_record_names() {
    // Roadmap M16.3, item 1 (the field versions), stage 3: a version pushed
    // with `atomos publish` and marked good leaves in the machine's store
    // the report the machine said settled on it and the finished build of
    // it, under the version's name. `atomos test --field-version` of the
    // machine -- as a rehearsal starts a machine at the version it runs in
    // the field, from the store's bytes and nothing built again -- asks the
    // store what the machine runs, and starts that version, under the
    // machine's keys, through dm-verity against the root hash the record
    // and the report name.
    // One start at a time, each gone before the next: the updated
    // machine, then `atomos test`'s boot of it beside its prober.
    let _machines = qemu::declared(super::flipped_as_updated().or(a_boot_of_atomos_test()));
    let at = workspace();
    let update = updated_on(
        &at,
        Update::AsBuilt,
        (atomos_boot_disk::sector::Size::Bytes512, Laying::ByTheTest),
    );
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(published, "{publication}");
    drop(machine);
    // What the publication kept: the report, and the finished build.
    let keys = update.second.join("keys");
    let store = keys.join("published");
    let report = atomos_update::report::read(&std::fs::read(store.join("report")).expect("kept"))
        .expect("the machine's report as it said it");
    assert_eq!(
        (report.version.as_str(), report.boot),
        (update.after.as_str(), atomos_update::report::Boot::Good)
    );
    let kept = store
        .join(&update.after)
        .join(format!("{}.efi", update.after));
    let record: atomos_json::Value = atomos_json::from_str(
        &std::fs::read_to_string(kept.with_extension("manifest.json")).expect("its record"),
    )
    .expect("a record");
    assert_eq!(record["version"], update.after.as_str());
    assert_eq!(
        record["image"]["root_hash"],
        atomos_hexadecimal::encode(report.root_hash).as_str(),
        "the root hash the machine said is its record's"
    );
    // The machine tested at the version it runs in the field: what the
    // store says it runs, started from the kept build alone.
    let configuration = update.second.join(update.slotted.file_name());
    let keys_named = keys.display().to_string();
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--field-version",
            "--keys",
            &keys_named,
            "--leave-out",
            "breaking",
        ],
        &[PASSPHRASE],
    );
    let started = format!(
        " runs {} in the field, as a publication from here last read it: its finished build is \
         kept whole at {}, held to its build's record and to the root hash {} it said: started \
         at that version, nothing built",
        update.after,
        kept.display(),
        atomos_hexadecimal::encode(report.root_hash)
    );
    assert!(said.contains(&started), "{}", tail(&said));
    assert!(passed, "{}", tail(&said));
}
