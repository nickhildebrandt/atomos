// SPDX-License-Identifier: Apache-2.0

//! The system in its slot (decisions 0061, 0067, 0098, 0133, 0141; roadmap
//! M15.87): a bit flipped and repaired by the parity, a system read through
//! the best hash its processor has, a system spoiled past the parity and
//! refused, and a newer version pushed into the other slot -- started and
//! marked good on every disk layout, or fallen back from; and two checks of
//! the boot's assessment each judged on its first start (decision 0078,
//! amended 2026-12-23): one that waits for the TPM's device that comes
//! late, and one whose ruleset does not load.

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, hashed_by, it_handed_over, tail, the_best_sha256_of,
};
use crate::acceptance::building::enrolled_firmware;
use crate::acceptance::slots::{
    Laying, Started, Update, fell_back_after_three_tries, in_its_slot,
    pushed_started_and_marked_good, until_said, updated, with_its_ruleset_unloadable_fell_back,
    with_its_system_spoiled, with_its_tpm_late_marked_good,
};

#[test]
fn a_flipped_bit_in_the_system_is_repaired_by_its_parity_and_the_machine_starts() {
    // Decision 0061, stage 3: one bit of the system's first block -- the
    // squashfs's superblock, read as the root is mounted -- flipped on the
    // disk. dm-verity finds the block does not hash to the tree, the parity
    // on the verity partition repairs it, and the kernel says so; the
    // machine starts, and every claim holds, the root's among them.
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
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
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
    // processor runs -- on the build machines AVX2 -- and the kernel hands
    // dm-verity the best of it. VIA's hash engine's driver (`padlock_sha`),
    // carried beside it, refuses to load on this processor as on every one
    // but VIA's and Zhaoxin's, and the boot goes on: the machine starts,
    // and every claim holds, the root's hash driver among them.
    let withheld = [machine::Extension::Sha];
    let at = workspace();
    let disk = in_its_slot(&at);
    let description = machine::Machine {
        withheld: withheld.to_vec(),
        disks: vec![booted_from(&disk)],
        ..described(&at)
    };
    let machine = Machine::start(&enrolled_firmware(&at.join("keys"), &at), &at, &description);
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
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
    // I/O error: the root is never mounted, and the init says why and stops,
    // at the rescue shell a test image asks for.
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
    let said = plain(&machine.until_any(
        &["A rescue shell was asked for", "TESTD summary"],
        Timeout::Boot.duration(),
    ));
    assert!(
        !said.contains("TESTD summary"),
        "a spoiled system was started:\n{}",
        tail(&said)
    );
    assert!(
        said.contains("is corrupted"),
        "dm-verity did not refuse the block:\n{}",
        tail(&said)
    );
    assert!(
        said.contains("cannot start this system")
            && said.contains("while: mounting the root filesystem"),
        "the init did not say what it could not do:\n{}",
        tail(&said)
    );
}

#[test]
fn a_version_pushed_into_the_other_slot_starts_and_is_marked_good() {
    // Decisions 0061, 0067 and 0098, stage 3: a newer version pushed with
    // `atomos publish`, written, started by systemd-boot after the restart,
    // marked good, kept -- and the publication waits for it.
    pushed_started_and_marked_good(
        &workspace(),
        (atomos_image::sector::Size::Bytes512, Laying::ByTheTest),
    );
}

#[test]
fn a_version_pushed_onto_a_disk_of_4096_byte_sectors_starts_and_is_marked_good() {
    // Decision 0133: an update is unaffected by the disk's sectors -- the
    // daemon reads the table in the disk's own, writes the free slot through
    // its partition and its ESP through the kernel's FAT -- on a disk laid
    // out in 4096-byte sectors and presented to the machine in them.
    pushed_started_and_marked_good(
        &workspace(),
        (atomos_image::sector::Size::Bytes4096, Laying::ByTheTest),
    );
}

#[test]
fn a_version_pushed_onto_a_virtual_machine_s_disk_the_installer_wrote_is_marked_good() {
    // Decision 0141, M8.28: the virtual machine's disk as `atomos installer
    // write` writes it from the build -- installed -- started, and a newer
    // version pushed onto it, started after the restart and marked good.
    pushed_started_and_marked_good(
        &workspace(),
        (atomos_image::sector::Size::Bytes512, Laying::ByTheInstaller),
    );
}

#[test]
fn a_version_pushed_onto_a_vm_disk_of_4096_byte_sectors_the_installer_wrote_is_marked_good() {
    // Decisions 0133 and 0141: the same on the disk the installer laid out
    // in 4096-byte sectors, presented to the machine in them.
    pushed_started_and_marked_good(
        &workspace(),
        (
            atomos_image::sector::Size::Bytes4096,
            Laying::ByTheInstaller,
        ),
    );
}

#[test]
fn a_version_pushed_that_never_starts_falls_back_to_the_version_before_said() {
    // Decisions 0061, 0067 and 0098, stage 3: a version spoiled past its
    // parity, its record holding it, pushed; each start fails, and PID 1
    // starts the machine again itself after a minute -- as a machine does,
    // the rescue shell a test image asks for not started on trial: after
    // three, the version before, kept, and the publication says it fell
    // back.
    let at = workspace();
    let update = updated(&at, Update::Spoiled);
    let Started { machine, port } = update.started(&at);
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
fn a_version_on_trial_whose_tpm_device_comes_late_waits_for_it_and_is_marked_good() {
    // Decision 0078, amended 2026-12-23: the minimum's read is ordered
    // after the TPM's device, and judged on its first start -- with the
    // device held back half a minute, it starts once, after it, passes,
    // and the version is marked good.
    with_its_tpm_late_marked_good(&workspace());
}

#[test]
fn a_version_on_trial_whose_ruleset_does_not_load_falls_back_at_the_check_s_first_failure() {
    // Decision 0078, amended 2026-12-23: `nftables.service` is a check
    // judged on its first start -- nothing restarts it -- so each try of a
    // version whose ruleset does not load fails it once and starts the
    // machine again at once; the version before then starts, kept.
    with_its_ruleset_unloadable_fell_back(&workspace());
}
