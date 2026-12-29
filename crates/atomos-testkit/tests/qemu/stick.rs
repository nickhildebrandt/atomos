// SPDX-License-Identifier: Apache-2.0

//! A machine started from a USB stick, as from an installation medium:
//! PID 1 waits for the stick's disk on the kernel's announcements (B4-12,
//! docs/boot/atomos-init.md "The wait for the disk") -- the drivers a
//! guest carries for it, and the boot that finds the slot on it.

use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::initramfs_modules;
use super::{GUEST_MEMORY, Parts, firmware, image_with_the_shipped_init, reported};

#[test]
fn a_usb_stick_s_drivers_are_carried_with_what_they_need_and_the_devices_they_are_for() {
    // The workspace first, so that the fetch is in the test's record.
    let _at = workspace();
    let parts = Parts::fetched();
    let drivers = initramfs_modules(&parts);
    let listed = |name: &str| {
        drivers.iter().find(|(path, _)| path == name).map_or_else(
            || panic!("no {name}"),
            |(_, bytes)| String::from_utf8_lossy(bytes).into_owned(),
        )
    };
    let dependencies = listed("modules.dep");
    // A USB stick's: its storage after USB's core and SCSI's, and each
    // driver by the devices it is for -- the xHCI controller's class, mass
    // storage's interface, a SCSI disk.
    let stick = dependencies
        .lines()
        .find(|line| line.starts_with("kernel/drivers/usb/storage/usb-storage.ko.xz:"))
        .unwrap_or_else(|| panic!("usb-storage is not in modules.dep:\n{dependencies}"));
    for needed in ["usbcore", "usb-common", "scsi_mod", "scsi_common"] {
        assert!(stick.contains(&format!("/{needed}.ko.xz")), "{stick}");
    }
    let aliases = atomos_kernel_modules::aliases::read(&listed("modules.alias"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (driver, device) in [
        (
            "xhci_pci",
            "pci:v00001B36d0000000Dsv00001AF4sd00001100bc0Csc03i30",
        ),
        (
            "usb_storage",
            "usb:v46F4p0001d0000dc00dsc00dp00ic08isc06ip50in00",
        ),
        ("sd_mod", "scsi:t-0x00"),
    ] {
        assert!(
            aliases
                .modules(device)
                .iter()
                .any(|module| module.as_str() == driver),
            "{driver} is not the driver of {device}"
        );
    }
}

/// The seconds since the kernel started of the first line of `said` -- the
/// serial console's copy of the kernel's log, which journald reads in on a
/// machine -- that holds `text`, by the stamp the kernel gives each line:
/// `[    2.345678] `.
fn logged_at(said: &str, text: &str) -> f64 {
    stamped_at(said, text).unwrap_or_else(|| panic!("no stamped line holds {text:?}:\n{said}"))
}

/// [`logged_at`], or none where no stamped line holds `text`.
pub(super) fn stamped_at(said: &str, text: &str) -> Option<f64> {
    said.lines()
        .find(|line| line.contains(text))
        .and_then(|line| line.trim_start().strip_prefix('['))
        .and_then(|line| line.split_once(']'))
        .and_then(|(stamp, _)| stamp.trim().parse().ok())
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_init_finds_its_slot_on_a_usb_stick_as_soon_as_the_kernel_announces_its_disk() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let disk = image_with_the_shipped_init(&parts, &at);
    // The machine started from a USB stick, as from an installation medium:
    // the firmware reads it, and the kernel counts its disk only once its
    // controller's, USB's and SCSI's drivers have found it, a second and
    // more after PID 1 loaded the first of them -- each step announced.
    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![machine::Disk {
                bus: Bus::Usb,
                boot_order: Some(0),
                ..booted_from(&disk)
            }],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    assert!(
        reported(&said).get("handover").copied() == Some("1"),
        "the system on the stick was not started:\n{said}"
    );
    // Found at a look an announcement called for, not the first: PID 1
    // waited, and what it waited on was the kernel's word.
    let found = said
        .lines()
        .find_map(|line| line.split_once("atomos-init: the system's slot is on /dev/sd"))
        .map_or_else(
            || panic!("the slot was not found on an announcement:\n{said}"),
            |(_, rest)| rest,
        );
    let (looks, after) = found
        .split_once(", found at look ")
        .and_then(|(_, rest)| rest.split_once(", "))
        .and_then(|(looks, rest)| {
            let micros = rest.strip_suffix(" us after the announcement that called for it")?;
            Some((looks.parse::<u32>().ok()?, micros.parse::<u64>().ok()?))
        })
        .unwrap_or_else(|| panic!("the line does not say its look and its time: {found}"));
    // The first look, which loads the controller's driver, then a look for
    // each burst of announcements on the way to the disk: USB devices added
    // -- the controller's root hubs, the stick -- whose interfaces show once
    // each is authorised; the stick's mass-storage interface, whose look
    // loads USB storage's driver; and its SCSI disk, whose look loads SCSI
    // disks' and finds the slot on the disk that driver shows. Four
    // measured, fewer where bursts come together, one more where they come
    // apart; none for the other devices the kernel announces.
    assert!((2..=5).contains(&looks), "found at look {looks}:\n{said}");
    // Over a wait a timer would have looked through again and again: from
    // USB storage's driver taking the stick to the find, the second the
    // driver waits before it asks a stick for its disks (`delay_use`).
    let detected = logged_at(&said, "USB Mass Storage device detected");
    let announced = logged_at(&said, "atomos-init: the system's slot is on /dev/sd");
    assert!(
        announced - detected > 0.5,
        "{} s from the stick's driver to the find, no wait:\n{said}",
        announced - detected
    );
    // And by the kernel's own clock, from its line that the disk is
    // attached -- written as it announces the disk -- to PID 1's that it
    // found the slot on it: the rest of the look, the partition table and
    // the verity partition's top block read over USB and hashed; 2.3 to
    // 3.6 ms measured on build machines' guests; bounded at 50 ms, half the
    // period of the poll this replaced.
    let attached = logged_at(&said, "Attached SCSI");
    let waited = announced - attached;
    assert!(
        (0.0..0.05).contains(&waited),
        "{waited} s from the disk's line to PID 1's:\n{said}"
    );
    eprintln!(
        "the stick's slot found at look {looks} after a wait of {:.3} s, {after} us after the \
         announcement that called for the look, {:.1} ms after the kernel's line that the disk \
         is attached",
        announced - detected,
        waited * 1000.0
    );
}
