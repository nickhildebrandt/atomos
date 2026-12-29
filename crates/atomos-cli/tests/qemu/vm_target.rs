// SPDX-License-Identifier: Apache-2.0

//! The vm target end to end (Q-070, Q-071, decision 0141): a configuration
//! built, its disk written by the installer as the one raw image every
//! hypervisor imports, in each sector size, and a hypervisor starting the
//! machine from it.

use std::num::NonZeroU64;

use atomos_qemu::machine::{self, Bus, Display};
use atomos_testkit::qemu::{
    self, Machine, Machines, Said, bench, booted_from, described, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported, tail,
};
use crate::acceptance::building::{
    build_from, created_on_its_member, enrolled_firmware, its_raw_disk, signing_keys, started_from,
};
use crate::acceptance::vm::{
    ANSWERED_ON_ITS_DISK, CACHE_UUID, VM_CONFIGURATION, broken_again, empty_disk, filesystem,
    in_its_project, smartd_watches_both, the_watchdog_is_kept, written_raw_and_booted,
};

/// What a virtual machine's image with no server to ask claims untrue on
/// a bench: its clock synchronised, where the bench gives it no
/// hypervisor's clock and nothing else can set it. Its waiter, told so by
/// the time service, ends at once, so that `time-sync.target` and the
/// calendar timers behind it hold (decision 0207); and nothing marks its
/// clock synchronised, so the target of the clock synchronised, which waits
/// for no wait to run out, is never reached (the brief raiseunsaid). And
/// the journal's retention, which judges its files by the clock, judges
/// none while the clock is not set, so it gives no verdict.
const UNSET_ON_A_BENCH: [(&str, &str); 3] = [
    (
        "time:synchronised",
        "a bench has no hypervisor's clock, and the image no server to ask",
    ),
    (
        "time:synchronised_target",
        "nothing sets the clock on a bench, so no mark of it reaches the target",
    ),
    (
        "journal:keep",
        "nothing sets the clock on a bench, so the retention judges no file and gives no verdict",
    ),
];

/// The memory the virtual machine on a bench is given, at each of its
/// starts, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(2048);

/// What a virtual machine's image claims on a bench that no breaker can
/// take away there: that it reads its hypervisor's clock where that is KVM,
/// which holds wherever it is not.
const UNBREAKABLE_ON_A_BENCH: [(&str, &str); 1] = [(
    "time:hypervisor_clock",
    "a bench has no hypervisor's clock for its breaker to take away",
)];

#[test]
fn a_virtual_machine_boots_from_the_disk_the_installer_wrote() {
    // The vm target end to end (Q-070, Q-071, decision 0141): the
    // configuration is built, the installer writes its disk from the build
    // into one raw file, and a hypervisor with nothing but that file on a
    // virtio disk starts it -- firmware, partition table, ESP, UKI, kernel,
    // systemd -- and the machine answers its own claims, including its
    // console.
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    // The runner as it ships, and two filesystems somebody else made for it,
    // mounted by what they are (Q-114): one by its UUID, and a subvolume of a
    // btrfs one by its label. And a kiosk on its console, in text, with no
    // display server (Q-113).
    let configuration = at.join("runner.atomos.yaml");
    in_its_project(&at, VM_CONFIGURATION);
    std::fs::write(
        &configuration,
        format!(
            "{}\nmounts:\n  - path: /srv/cache\n    uuid: {CACHE_UUID}\n  \
             - path: /var/lib/builds\n    label: scratch\n    subvolume: builds\n\
             packages: [procps]\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  \
             user: kiosk\n  command: [/usr/bin/top, -b, -d, '5']\n  display: text\n",
            std::fs::read_to_string(VM_CONFIGURATION).expect("the example")
        ),
    )
    .expect("a writable configuration");
    let cache = filesystem(
        &at,
        "cache.img",
        &["/usr/sbin/mkfs.ext4", "-q", "-U", CACHE_UUID],
    );
    let scratch = at.join("scratch.root");
    std::fs::create_dir_all(scratch.join("builds")).expect("a subvolume's directory");
    let scratch = filesystem(
        &at,
        "scratch.img",
        &[
            "/usr/sbin/mkfs.btrfs",
            "-q",
            "-L",
            "scratch",
            "-r",
            &scratch.display().to_string(),
            "-u",
            "rw:builds",
        ],
    );
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());
    let file = its_raw_disk(&at);

    let (sata, nvme) = (empty_disk(&at, "sata.img"), empty_disk(&at, "nvme.img"));
    let beside = [
        qemu::beside(&cache, Bus::Virtio, 0),
        qemu::beside(&scratch, Bus::Virtio, 1),
        qemu::beside(&sata, Bus::Sata, 2),
        qemu::beside(&nvme, Bus::Nvme, 3),
    ];
    // On a bench, which systemd takes for hardware: what runs on real
    // hardware alone runs, and is asked (V5). A virtual machine's image
    // with no server to ask, there it has no hypervisor's clock: nothing
    // can set its clock, which the bench's honest fact is (UNSET_ON_A_BENCH).
    // And as every PC atomos runs on, it has an IOMMU (Intel's, as QEMU
    // emulates it): a machine that shows no sign of a hypervisor is judged
    // as one of its own, whose devices the IOMMU must translate
    // (`hardening:kernel/devices_translated`, REQ-PERIPHERAL-101).
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: MEMORY,
            identity: bench(&at),
            iommu: machine::Iommu::Intel,
            credentials: qemu::failing(&UNSET_ON_A_BENCH.map(|(claim, _)| claim))
                .into_iter()
                .collect(),
            disks: [vec![booted_from(&started_from(&at))], beside.to_vec()].concat(),
            ..described(&at)
        },
    );
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();

    it_handed_over(&said);
    smartd_watches_both(&said);
    the_watchdog_is_kept(&said);
    assert!(
        said.contains("vda: vda1 vda2"),
        "the kernel did not find the ESP and the pool's partition:\n{}",
        tail(&said)
    );
    // Asked, and answered: not only claims that did not fail.
    each_answered(&said, &ANSWERED_ON_ITS_DISK);
    // The pool created on the partition the installer marked as its member,
    // at this first start (Q-370), and nothing failed to start: every mount was
    // made, the pool's and both filesystems somebody else made.
    created_on_its_member(&said, "data", &file, "/dev/vda");
    nothing_failed_to_start(&said);
    every_claim_it_makes_about_itself(&said, &UNSET_ON_A_BENCH, 30);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    // Gone before the next start, and its memory given back with it: one
    // machine at a time.
    drop(machine);

    // Booted once more, made to break what it claims (Q-230): the
    // filesystems somebody else made, the kiosk on its console.
    broken_again(
        &file,
        machine::Machine {
            memory: MEMORY,
            identity: bench(&at),
            iommu: machine::Iommu::Intel,
            disks: beside.to_vec(),
            ..described(&at)
        },
        &at,
        (&UNSET_ON_A_BENCH, &UNBREAKABLE_ON_A_BENCH),
    );
}

/// That the machine which said `said` answered each of `claims` held:
/// asked, and not only not failed.
fn each_answered(said: &Said, claims: &[&str]) {
    for claim in claims {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said)
        );
    }
}

#[test]
fn a_virtual_machine_s_raw_disk_the_installer_wrote_boots() {
    // Decision 0141 as amended (Q-427), M8.28, M11.12: the one image every
    // hypervisor takes, written by `atomos installer write` from the build
    // as a sparse raw disk, in the 512-byte sectors a hypervisor presents a
    // disk in unless told otherwise, with the descriptor VMware reads it
    // through beside it; read through that descriptor by QEMU, and a machine
    // started from it.
    // As `acceptance::vm::written_raw_and_booted` gives its one machine.
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::vm::MEMORY,
        Display::OF_A_MACHINE,
    ));
    written_raw_and_booted(&workspace(), atomos_image::sector::Size::Bytes512);
}

#[test]
fn a_virtual_machine_s_raw_disk_of_4096_byte_sectors_boots() {
    // Decisions 0133 and 0141: the same, laid out in 4096-byte sectors
    // (`--sector-size 4096`) for a hypervisor told to present the disk in
    // them, and presented so.
    // As `acceptance::vm::written_raw_and_booted` gives its one machine.
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::vm::MEMORY,
        Display::OF_A_MACHINE,
    ));
    written_raw_and_booted(&workspace(), atomos_image::sector::Size::Bytes4096);
}
