// SPDX-License-Identifier: Apache-2.0

//! The Management Plane's machine below its floor and on it (Q-513, decision
//! 0099, roadmap M9.56): the vaulted fixture's machine, which runs its
//! project's plane, booted from one build in 8 GiB with no `NVMe` disk and
//! then on its floor, beside a disk of each class QEMU makes, which its
//! hardware unit records (roadmap M19.16).

use atomos_journal::message::update::HARDWARE_RECORDED;
use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card};
use atomos_test_world::early::EarlyTasks;
use atomos_testkit::qemu::{
    self, Machine, Machines, Said, Transcript, booted_from, described, enclosing, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{claim_held, it_handed_over, reported, tail};
use crate::acceptance::building::{
    enrolled_firmware, its_raw_disk, on_what_it_needs, setup_credential, started_from,
};
use crate::acceptance::kept::machine_vault;
use crate::acceptance::slots::after_the_last;
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, its_provider, named, vaulted, vaulted_built, vaulted_card, vaulted_office,
};

/// The memory the machine is booted in, in mebibytes: 8 GiB, short of the
/// plane's floor, which its breaker raises it to.
const BOOTED_IN: u64 = 8192;

/// The claims of the machine's hardware reader, each of which holds the
/// machine to the floor its image carries (`atomos-update hardware`).
const HARDWARE: [&str; 4] = [
    "updates:hardware",
    "updates:hardware_secure_boot",
    "updates:hardware_disks",
    "updates:hardware_memory",
];

/// That the machine whose daemon `said` it, as its transcript holds it,
/// bounded its early units' tasks at the default every later unit has: the
/// test daemon's reading as it started, before any claim reloaded systemd
/// (roadmap M4.231, decision 0152 §4), which proves the start -- the
/// journal made before `systemd-sysctl`, and no reload since -- or the test
/// fails saying why.
fn the_early_units_share_one_figure(said: &Transcript, machine: &str) {
    let line = reported(said)
        .into_iter()
        .find(|line| line.starts_with(atomos_test_world::early::PREFIX))
        .unwrap_or_else(|| {
            panic!(
                "the {machine} machine's daemon read no early bound:\n{}",
                tail(said)
            )
        });
    let early = EarlyTasks::read(line)
        .unwrap_or_else(|| panic!("the {machine} machine's daemon read no early bound: {line}"));
    if let Err(why) = early.proves() {
        panic!(
            "on the {machine} machine {}: {line}",
            atomos_error::said(&why)
        );
    }
}

/// The vaulted machine built in `at`, its own vault's passphrase `own`,
/// booted in `memory` mebibytes -- on its floor where `floored` -- behind its
/// provider, from its overlay in `at`, its own files in `at`'s `name`, on
/// the TPM of `at` every start of it shares: what it said until its daemon
/// summed its claims up -- its console's words, where `sealing` from the
/// start after the one the test's stand-in for atomos Setup seals its vault
/// in, and its daemon's transcript, which is that start's alone.
fn the_vaulted_machine_booted(
    at: &std::path::Path,
    (name, sealing): (&str, bool),
    own: &str,
    (memory, floored): (u64, bool),
) -> Said {
    let vault = machine_vault(at, "vaulted");
    let here = at.join(name);
    std::fs::create_dir_all(&here).expect("a directory for the machine");
    let provider = its_provider(&here, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let described = machine::Machine {
        memory: machine::mebibytes(memory),
        disks: vec![booted_from(&started_from(at))],
        cards: vec![
            Card {
                network: provider.card().clone(),
                ..vaulted_card()
            },
            vaulted_office(),
        ],
        // The image's key the stand-in for atomos Setup installs its vault
        // with at the first start, sealed to the TPM (D-20261224-0120).
        credentials: std::iter::once(setup_credential(at, &vault, own))
            .chain(qemu::failing(&behind_the_provider))
            .collect(),
        tpm: described(at).tpm,
        directory: enclosing(&[&here, at]),
        ..described(&here)
    };
    let described = if floored {
        with_the_disk_classes(&here, on_what_it_needs(at, described))
    } else {
        described
    };
    let mut started = Machine::start(
        &enrolled_firmware(&at.join("keys"), &here),
        &here,
        &described,
    );
    let said = started
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration() * if sealing { 2 } else { 1 },
        )
        .plain();
    let said = if sealing {
        let installed = atomos_test_image::fitting::setup_installed();
        Said::new(
            after_the_last(&said, &installed).to_owned(),
            said.transcript().clone(),
        )
    } else {
        said
    };
    it_handed_over(&said);
    started
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    said
}

/// `described` with a disk of each class QEMU makes beside its own (the
/// research zfs-tuning §12.1): a SATA disk at QEMU's rotation rate, which
/// says none and is counted rotating, and an `NVMe` namespace of native
/// 4 KiB sectors; its virtio disk is the one it starts from. A flash disk
/// on SATA waits for `atomos_qemu::machine::Disk` to say a rotation rate.
fn with_the_disk_classes(here: &std::path::Path, described: machine::Machine) -> machine::Machine {
    let mut held = described;
    for (file, bus, block) in [
        ("rotating.sata.raw", machine::Bus::Sata, machine::BLOCK),
        ("native.nvme.raw", machine::Bus::Nvme, 4096),
    ] {
        let disk = here.join(file);
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(8 << 30))
            .expect("a sparse disk");
        let n = held.disks.len();
        held.disks.push(machine::Disk {
            block,
            ..qemu::beside(&disk, bus, n)
        });
    }
    held
}

/// The facts of each disk the machine's hardware unit recorded, as it
/// says them, an entry of [`HARDWARE_RECORDED`] each, its message named at
/// the head of its words on the console (`[hardware-recorded] recorded
/// disk ...`): the words after the disk's name, its bytes and its
/// identity.
fn recorded_disks(said: &str) -> Vec<Vec<&str>> {
    let recorded = format!("[{}] recorded disk ", HARDWARE_RECORDED.id);
    said.lines()
        .filter_map(|line| line.split_once(recorded.as_str()).map(|(_, disk)| disk))
        .map(|disk| disk.split(' ').skip(3).take(6).collect())
        .collect()
}

/// The disk classes a QEMU machine has, read by its own kernel and the
/// confined hardware unit: a rotating SATA disk `hdd` of 512-byte sectors
/// whose error recovery is read from libata's IDENTIFY, an `NVMe`
/// namespace of 4 KiB sectors `nvme`, its virtio disk `virtual` with every
/// fact of its medium the host's -- no fact unread.
fn the_disk_classes_are_recorded_as_the_kernel_shows_them(said: &str) {
    let recorded = recorded_disks(said);
    let with = |class: &str, sectors: &str| {
        recorded
            .iter()
            .find(|facts| facts.first() == Some(&class) && facts.get(1) == Some(&sectors))
            .unwrap_or_else(|| panic!("no {class} disk of {sectors} recorded: {recorded:?}"))
    };
    let sata = with("hdd", "512/512");
    assert!(
        ["supported", "unsupported"].contains(&sata[4]),
        "the SATA disk's IDENTIFY unread: {sata:?}"
    );
    with("nvme", "4096/4096");
    assert_eq!(
        with("virtual", "host").as_slice(),
        ["virtual", "host", "host", "host", "host", "host"]
    );
    assert!(
        recorded.iter().flatten().all(|fact| *fact != "unread"),
        "a fact unread: {recorded:?}"
    );
}

/// Verifies: REQ-PLANE-14, REQ-PLANE-15, REQ-BOOT-209, REQ-BOOT-213, REQ-STORAGE-341, REQ-STORAGE-342, REQ-STORAGE-344. Technique: boundary-value, partition. Oracle: specification.
#[test]
fn a_plane_machine_of_8_gib_is_told_short_of_its_floor_and_on_its_floor_is_not() {
    // Q-513 through decision 0099, by the comparison the installer, `atomos
    // doctor` and the machine's own reader share: the machine its project's
    // plane runs on, booted from its build in 8 GiB with no NVMe disk, is
    // read to lack what the version it runs needs -- 16 GiB and a local NVMe
    // disk of 256 GB -- and its hardware reader says so at the highest
    // priority, each of its claims failing. The breaker is the same build
    // on the same overlay, given what its record and its floor ask and
    // nothing else: every one of them holds.
    // On both, a machine of more than 4 GiB, the journal's unit -- made
    // before systemd-sysctl ran -- is bounded at the default every later
    // unit has, as the daemon read it before anything reloaded systemd:
    // the command line set `pid_max` first. Its breaker is the command line
    // without `sysctl.kernel.pid_max=`, which leaves the journal 4,915 tasks
    // against 9,441 (decision 0152 §4).
    // One machine at a time: in 8 GiB, then on its floor.
    let _machines = qemu::declared(
        Machines::of(
            1,
            machine::mebibytes(BOOTED_IN),
            machine::Display::OF_A_MACHINE,
        )
        .or(Machines::of(
            1,
            crate::acceptance::atomos_test::PLANE,
            machine::Display::OF_A_MACHINE,
        )),
    );
    let at = workspace();
    let configuration = vaulted(&at, |fixture| fixture);
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    let short = the_vaulted_machine_booted(&at, ("short", true), &own, (BOOTED_IN, false));
    the_early_units_share_one_figure(short.transcript(), "short");
    for claim in HARDWARE {
        assert!(
            !claim_held(&short, claim),
            "{claim} held on 8 GiB:\n{}",
            tail(&short)
        );
    }
    let told: Vec<&str> = reported(&short)
        .into_iter()
        .filter(|line| line.starts_with("TESTD failed updates:hardware "))
        .collect();
    assert!(
        told.iter().any(|line| {
            line.contains("memory: 16\u{a0}GiB at the minimum, and the machine has ")
                && line.contains("NVMe")
        }),
        "the reader did not say the floor it fell short of: {told:?}"
    );

    let floored = the_vaulted_machine_booted(&at, ("floored", false), &own, (BOOTED_IN, true));
    the_early_units_share_one_figure(floored.transcript(), "floored");
    the_disk_classes_are_recorded_as_the_kernel_shows_them(&floored);
    for claim in HARDWARE {
        assert!(
            claim_held(&floored, claim),
            "{claim} failed on its floor:\n{}",
            tail(&floored)
        );
    }
}
