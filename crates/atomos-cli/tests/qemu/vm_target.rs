// SPDX-License-Identifier: Apache-2.0

//! The vm target end to end (Q-070, Q-071, decision 0141): a configuration
//! built, its disk written by the installer in each format and sector
//! size, and a hypervisor starting the machine from it.

use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{self, Machine, bench, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported, tail,
};
use crate::acceptance::building::{
    build_from, created_on_its_member, enrolled_firmware, signing_keys, started_from,
};
use crate::acceptance::vm::{
    ANSWERED_ON_ITS_DISK, CACHE_UUID, VM_CONFIGURATION, broken_again, empty_disk, filesystem,
    in_its_project, smartd_watches_both, the_watchdog_is_kept, written_in_each_format_and_booted,
};

#[test]
fn a_virtual_machine_boots_from_the_disk_the_installer_wrote() {
    // The vm target end to end (Q-070, Q-071, decision 0141): the
    // configuration is built, the installer writes its disk from the build
    // into one qcow2 file, and a hypervisor with nothing but that file on a
    // virtio disk starts it -- firmware, partition table, ESP, UKI, kernel,
    // systemd -- and the machine answers its own claims, including its
    // console.
    let at = workspace("built-vm");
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
    let disk = build_from(&at, &configuration.display().to_string());
    assert_eq!(&disk[..4], b"QFI\xfb", "what came out is a qcow2 disk");
    let file = at.join("runner.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

    let (sata, nvme) = (empty_disk(&at, "sata.img"), empty_disk(&at, "nvme.img"));
    let beside = [
        qemu::beside(&cache, Bus::Virtio, 0),
        qemu::beside(&scratch, Bus::Virtio, 1),
        qemu::beside(&sata, Bus::Sata, 2),
        qemu::beside(&nvme, Bus::Nvme, 3),
    ];
    // On a bench, which systemd takes for hardware: what runs on real
    // hardware alone runs, and is asked (V5).
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            identity: bench(&at),
            disks: [vec![booted_from(&started_from(&at))], beside.to_vec()].concat(),
            ..described(&at)
        },
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));

    it_handed_over(&said);
    smartd_watches_both(&said);
    the_watchdog_is_kept(&said);
    assert!(
        said.contains("vda: vda1 vda2"),
        "the kernel did not find the ESP and the pool's partition:\n{}",
        tail(&said)
    );
    // Asked, and answered: not only claims that did not fail.
    for claim in ANSWERED_ON_ITS_DISK {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    // The pool created on the partition the installer marked as its member,
    // at this first start (Q-370), and nothing failed to start: every mount was
    // made, the pool's and both filesystems somebody else made.
    created_on_its_member(&said, "data", &file, "/dev/vda");
    nothing_failed_to_start(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // Booted once more, made to break what it claims (Q-230): the
    // filesystems somebody else made, the kiosk on its console.
    broken_again(
        &file,
        machine::Machine {
            memory: machine::mebibytes(2048),
            disks: beside.to_vec(),
            ..described(&at)
        },
        &at,
    );
}

#[test]
fn a_virtual_machine_s_disk_the_installer_wrote_in_each_format_boots() {
    // Decision 0141, M8.28: the disk a hypervisor takes, written by `atomos
    // installer write` from the build in each format -- qcow2, vmdk, vhd,
    // raw -- told by the file's ending, in the 512-byte sectors a hypervisor
    // presents a disk in unless told otherwise; each read back by QEMU, and
    // a machine started from each.
    written_in_each_format_and_booted(
        &workspace("vm-disk-formats"),
        atomos_image::sector::Size::Bytes512,
    );
}

#[test]
fn a_virtual_machine_s_disk_of_4096_byte_sectors_in_each_format_boots() {
    // Decisions 0133 and 0141: the same, laid out in 4096-byte sectors
    // (`--sector-size 4096`) for a hypervisor told to present the disk in
    // them, and presented so.
    written_in_each_format_and_booted(
        &workspace("vm-disk-formats-4kn"),
        atomos_image::sector::Size::Bytes4096,
    );
}
