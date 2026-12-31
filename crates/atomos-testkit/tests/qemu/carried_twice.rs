// SPDX-License-Identifier: Apache-2.0

//! A disk at the machine's ports at power-on whose one partition carries the
//! GUID of the machine's ESP -- the GUID is no secret: the firmware's
//! variable is anyone's to read, and udev lists it -- and a FAT holding a
//! machine ID of its own: never the machine's ESP, whichever port it is on
//! and wherever the kernel lists it (attack-r42-1; decision 0067, amended
//! 2026-12-31; REQ-BOOT-268). The machine starts from a USB disk, as the
//! test laptop does: its ID is the one on its own ESP, which is at `/efi`;
//! PID 1 names the other carrier beside it; nothing of the other is written;
//! and a version on trial counts its tries and is marked good on the
//! machine's own ESP, and the trial of a start that finds no slot reads an
//! ESP only once the search spent its patience, and only the one carrier
//! where a single disk carries the GUID.
//!
//! The kernel lists `/sys/block` by the hash of the names (fs/kernfs,
//! `kernfs_name_hash`): `nvme0n1`, `sdb`, `mmcblk0`, `sdc`, `nvme1n1`,
//! `sda`, `vda`. The carrier on `NVMe` lists before the machine's `sda`
//! and is there long before a USB disk is, so a choice by the first match
//! takes it every time; a stick on the port after the machine's comes as
//! the kernel counts it, before PID 1's look or after.

#![expect(
    clippy::print_stderr,
    clippy::disallowed_macros,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{
    self as kit, Machine, Machines, booted_from, declared, described, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::drivers::{FOR_THE_ESP, FOR_THE_INITRAMFS, FOR_THE_SHARE, drivers_of};
use super::setup::every_image_s_uki;
use super::setup_entry::{ACT, ACT_VARIABLES, last_try_broken, root_probing_the_entries};
use super::stick::stamped_at;
use super::{
    GUEST_MEMORY, Parts, VERSION, firmware, guid, handed_over_with, reported, root_of, slot_disk,
    the_shipped_init_starting_with, uki_of, utf_16,
};

/// The machine's own ID, on its own ESP.
const OWN_ID: &str = "0123456789abcdef0123456789abcdef";

/// The ID the other carrier's FAT holds.
const FORGED_ID: &str = "a42a42a42a42a42a42a42a42a42a42a4";

/// `NVMe`'s drivers, which an image's initramfs carries for a machine whose
/// disk is on it.
const NVME: [&str; 3] = [
    "drivers/nvme/common/nvme-auth.ko.xz",
    "drivers/nvme/host/nvme-core.ko.xz",
    "drivers/nvme/host/nvme.ko.xz",
];

/// The drivers of the initramfs: an image's, `NVMe`'s with them, and in a
/// measured run the share's.
fn initramfs_drivers(parts: &Parts) -> Vec<(String, Vec<u8>)> {
    let mut wanted: Vec<&str> = FOR_THE_INITRAMFS.iter().chain(&NVME).copied().collect();
    if atomos_testkit::measured::measurement().is_some() {
        wanted.extend(FOR_THE_SHARE);
    }
    drivers_of(parts, &wanted)
}

/// A disk at `path` whose one partition carries the GUID of the ESP
/// [`slot_disk`] lays, holding a FAT of the ESP's format with
/// [`FORGED_ID`] where a machine keeps its ID.
fn a_carrier(path: &Path) {
    use std::os::unix::fs::FileExt as _;
    const FIRST: u64 = 2048;
    // FAT32 asks 65,525 clusters at the least: of half a kibibyte here,
    // as small a carrier as FAT32 makes beside the machine record's two
    // rooms of 4 MiB the ESP's format keeps, compared whole before and
    // after.
    const SECTORS: u64 = 90_112;
    const DISK: u64 = FIRST + SECTORS + 2048;
    let file = std::fs::File::create(path).expect("the carrier's file");
    file.set_len(DISK * 512).expect("sized");
    let table = atomos_boot_disk::gpt::write(&atomos_boot_disk::gpt::Table {
        guid: guid(0x42),
        sector: atomos_boot_disk::sector::Size::Bytes512,
        sectors: DISK,
        partitions: vec![atomos_boot_disk::gpt::Partition {
            kind: atomos_boot_disk::gpt::Kind::EfiSystem,
            guid: guid(1),
            first: FIRST,
            sectors: SECTORS,
            name: "ESP".to_owned(),
        }],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (DISK - 33) * 512)
        .expect("written");
    let id = format!("{FORGED_ID}\n");
    let volume = atomos_fat::write::write(
        &[atomos_fat::write::File {
            path: atomos_boot_disk::esp::ID_FILE,
            contents: id.as_bytes(),
        }],
        atomos_fat::write::Layout {
            hidden: u32::try_from(FIRST).expect("few"),
            sectors: u32::try_from(SECTORS).expect("few"),
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        &atomos_fat::write::Format {
            cluster: Some(512),
            ..atomos_fat::write::Format::ESP
        },
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, FIRST * 512 + piece.at)
            .expect("written");
    }
}

/// The machine's disk on USB, the firmware's first to start, the way the
/// test laptop's is.
fn on_usb(disk: &Path) -> machine::Disk {
    machine::Disk {
        bus: Bus::Usb,
        boot_order: Some(0),
        ..booted_from(disk)
    }
}

/// The disk the slot was read from, as atomos-init says it: `sda` of
/// "the system is read from /dev/sda2".
fn slot_s_disk(said: &str) -> String {
    said.lines()
        .find_map(|line| line.split_once("atomos-init: the system is read from /dev/"))
        .and_then(|(_, rest)| rest.split_once(' '))
        .map(|(partition, _)| partition.trim_end_matches(|c: char| c.is_ascii_digit()))
        .map_or_else(
            || panic!("atomos-init did not say where the system is read from:\n{said}"),
            str::to_owned,
        )
}

/// What the machine in `at`, started from `system` with `beside` at its
/// ports -- `beside` first where `before` -- said, once its probe powered it
/// off.
fn started_beside(at: &Path, system: &Path, beside: machine::Disk, before: bool) -> String {
    let disks = if before {
        vec![beside, on_usb(system)]
    } else {
        vec![on_usb(system), beside]
    };
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks,
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    eprintln!("{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its probe:\n{said}"
    );
    said
}

/// Whether PID 1 is to have named `other`, the USB stick carrying the GUID
/// on another disk, by when the kernel attached it: PID 1 names the carriers
/// the look that found the slot read, and that look comes after `own`, the
/// disk of the slot, is attached. Named where attached before `own`; not
/// where never, nor after the system was read from the slot, which comes
/// after that look; either in between, as the look may come before the
/// stick or after it.
fn named_where(said: &str, other: &str, own: &str) -> Option<bool> {
    let attached = |disk: &str| stamped_at(said, &format!("[{disk}] Attached SCSI"));
    let Some(stick) = attached(other) else {
        return Some(false);
    };
    if attached(own).is_some_and(|own| stick < own) {
        return Some(true);
    }
    let read = stamped_at(said, "atomos-init: the system is read from ")?;
    (stick > read).then_some(false)
}

/// That the machine which said `said` runs with [`OWN_ID`], kept on its own
/// ESP -- partition 1 of the disk its slot is on -- which is at `/efi`; and
/// that PID 1 named `other`, the carrier on another disk, beside it where
/// `named` says it must, and did not where it says it must not.
fn kept_on_its_own(said: &str, other: &str, named: Option<bool>) {
    let disk = slot_s_disk(said);
    let own = format!("/dev/{disk}1");
    let probe = reported(said);
    assert!(
        said.contains(&format!(
            "atomos-init: the machine ID is {OWN_ID}, kept on {own}, which is at /efi for the \
             machine"
        )),
        "the ID is not the one on the machine's own ESP, {own}:\n{said}"
    );
    assert_eq!(probe.get("machine_id").copied(), Some(OWN_ID), "{said}");
    assert_eq!(
        probe.get("efi_source").copied(),
        Some(own.as_str()),
        "{said}"
    );
    assert!(
        !said.contains(FORGED_ID),
        "the other carrier's ID was read:\n{said}"
    );
    let line = format!("atomos-init: [esp-guid-on-another-disk] {other} on another disk");
    if named == Some(true) {
        assert!(
            said.contains(&format!(
                "atomos-init: [esp-guid-on-another-disk] {other} on another disk carries the \
                 GUID of the machine's ESP, {own}, on the disk of the slot verified at this \
                 start, too: it is never mounted, read or written"
            )),
            "PID 1 did not name {other} beside {own}:\n{said}"
        );
    } else if named == Some(false) {
        assert!(
            !said.contains(&line),
            "PID 1 named a carrier that was not there when it looked:\n{said}"
        );
    }
}

/// Verifies: REQ-BOOT-268. Technique: example, of the ports and buses a
/// second carrier of the GUID is at. Oracle: decision 0067 as amended
/// 2026-12-31 -- the ESP is the one on the disk of the slot verified at
/// this start -- and the bytes of the other carrier, which nothing writes.
#[test]
fn a_disk_carrying_the_esp_s_guid_is_never_the_machine_s_esp_whichever_port_it_is_on() {
    // One guest at a time: each start ended and dropped before the next.
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let wanted: Vec<&str> = FOR_THE_INITRAMFS
        .iter()
        .chain(&FOR_THE_ESP)
        .copied()
        .collect();
    let modules: Vec<(String, Vec<u8>)> = drivers_of(&parts, &wanted)
        .into_iter()
        .map(|(path, bytes)| (format!("usr/lib/modules/{}/{path}", parts.release), bytes))
        .collect();
    let (archive, line, system, written) = the_shipped_init_starting_with(
        &root_of(&parts.busybox, super::PROBE, &modules),
        initramfs_drivers(&parts),
    );
    let image = uki_of(&parts, &archive, b"ID=atomos\n", line.as_bytes());
    let own_id = format!("{OWN_ID}\n");
    let kept = [atomos_fat::write::File {
        path: atomos_boot_disk::esp::ID_FILE,
        contents: own_id.as_bytes(),
    }];
    let carrier = at.join("carrier.img");
    a_carrier(&carrier);
    let before = std::fs::read(&carrier).expect("the carrier");

    // On NVMe: listed before the machine's disk, there long before it.
    let nvme = at.directory("nvme");
    let disk = slot_disk(&parts, &nvme, &image, (&system, &written), &kept);
    let said = started_beside(&nvme, &disk, kit::beside(&carrier, Bus::Nvme, 0), false);
    kept_on_its_own(&said, "/dev/nvme0n1p1", Some(true));

    // A USB stick on the port before the machine's disk: counted first,
    // most times, and named where it was.
    let first = at.directory("stick-before");
    let disk = slot_disk(&parts, &first, &image, (&system, &written), &kept);
    let said = started_beside(&first, &disk, kit::beside(&carrier, Bus::Usb, 1), true);
    let own = slot_s_disk(&said);
    let other = if own == "sda" { "sdb" } else { "sda" };
    kept_on_its_own(
        &said,
        &format!("/dev/{other}1"),
        named_where(&said, other, &own),
    );

    // A USB stick on the port after it, attack-r42's: named where the
    // kernel attached it before PID 1 looked, as it did there.
    let after = at.directory("stick-after");
    let disk = slot_disk(&parts, &after, &image, (&system, &written), &kept);
    let said = started_beside(&after, &disk, kit::beside(&carrier, Bus::Usb, 1), false);
    let own = slot_s_disk(&said);
    let other = if own == "sda" { "sdb" } else { "sda" };
    kept_on_its_own(
        &said,
        &format!("/dev/{other}1"),
        named_where(&said, other, &own),
    );

    assert!(
        std::fs::read(&carrier).expect("the carrier") == before,
        "the other carrier was written"
    );
}

/// What the machine in `at`, started from `system` on USB with `carrier`
/// on `NVMe` beside it, said, its probe asked to do `act`
/// (`setup_entry`'s [`ACT`]).
fn counted_beside(at: &Path, system: &Path, carrier: &Path, act: &str) -> String {
    let mut machine = counted_start(at, system, Some(carrier), act);
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    eprintln!("{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its probe:\n{said}"
    );
    said
}

/// The machine in `at` started from `system` on USB, with `carrier` on
/// `NVMe` beside it where there is one, its probe asked to do `act`
/// (`setup_entry`'s [`ACT`]).
fn counted_start(at: &Path, system: &Path, carrier: Option<&Path>, act: &str) -> Machine {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = firmware(at).changed(at, "act.vars.fd", |store| {
        store
            .set(
                ACT,
                ACT_VARIABLES,
                atomos_qemu::variables::BOOT,
                &utf_16(&format!("{act}\0")),
            )
            .expect("room");
    });
    let mut disks = vec![on_usb(system)];
    disks.extend(carrier.map(|carrier| kit::beside(carrier, Bus::Nvme, 0)));
    Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks,
            ..described(at)
        },
    )
}

/// Verifies: REQ-BOOT-268. Technique: scenario, a version's trial and its
/// mark of good with a second carrier of the ESP's GUID beside the machine,
/// then the trial of a start that finds no slot, alone and beside it.
/// Oracle: decision 0067 as amended 2026-12-31 and D-20261229-2100-6 -- the
/// started entry is renamed good on the ESP the machine started from; a
/// failed start reads the one carrier only once the search spent its
/// patience, and neither of two -- and the bytes of the other carrier,
/// which nothing writes.
#[test]
fn a_counted_start_beside_a_disk_carrying_the_esp_s_guid_is_marked_good_on_the_machine_s_esp() {
    use atomos_image::entries::{self, Kind, Version};
    // One guest at a time: each start ended and dropped before the next.
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let policy = atomos_engine::pcr_policy::PolicyKeys::generate().expect("keys of the run's own");
    let (archive, line, system, written) = the_shipped_init_starting_with(
        &root_probing_the_entries(&parts, &[last_try_broken("last-broken")]),
        initramfs_drivers(&parts),
    );
    let image = every_image_s_uki(&parts, &archive, &line, &policy);
    let disk = slot_disk(&parts, &at, &image, (&system, &written), &[]);
    let carrier = at.join("carrier.img");
    a_carrier(&carrier);
    let before = std::fs::read(&carrier).expect("the carrier");
    let version = Version::new(VERSION).expect("a version");
    let system_id = entries::id(version, Kind::System);
    let setup_id = entries::id(version, Kind::Setup);
    let counted = |count: &str| {
        format!(
            "{}{count}{}",
            system_id.trim_end_matches(entries::ENDING),
            entries::ENDING
        )
    };
    // The entries the probe listed and those asked of it, each in the
    // order of their bytes, as the listing is.
    let listed = |said: &str| -> Vec<String> {
        let mut names: Vec<String> = reported(said)["entries"]
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        names.sort();
        names
    };
    let sorted = |mut names: Vec<String>| {
        names.sort();
        names
    };

    // Put on trial with its three tries, as an update puts a version.
    let said = counted_beside(&at.join("trial"), &disk, &carrier, "trial");
    handed_over_with(&said, &line);
    assert_eq!(
        listed(&said),
        sorted(vec![counted("+3-0"), setup_id.clone()]),
        "{said}"
    );

    // Its first try, counted, and marked good, as `systemd-bless-boot
    // good` marks it: on the machine's ESP, not the other carrier.
    let said = counted_beside(&at.join("first-try"), &disk, &carrier, "bless");
    handed_over_with(&said, &line);
    let probe = reported(&said);
    assert!(
        probe["LoaderBootCountPath"]
            .trim()
            .ends_with(&counted("+2-1")),
        "{said}"
    );
    assert_eq!(
        listed(&said),
        sorted(vec![system_id.clone(), setup_id.clone()]),
        "{said}"
    );
    assert!(
        said.contains("on another disk carries the GUID of the machine's ESP"),
        "PID 1 did not name the other carrier:\n{said}"
    );

    // On the machine's own ESP, read from its disk: the version good, no
    // try counted any more.
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    let on_the_esp: Vec<String> = esp
        .files
        .iter()
        .map(|(path, _)| path.to_ascii_lowercase())
        .filter(|path| path.starts_with("loader/entries/"))
        .collect();
    assert_eq!(
        sorted(on_the_esp),
        sorted(vec![
            format!("loader/entries/{}", system_id.to_ascii_lowercase()),
            format!("loader/entries/{}", setup_id.to_ascii_lowercase()),
        ])
    );

    // Put on trial with its last try, and its slot taken away: the next
    // start counts that try and stops before a slot is verified, so its
    // trial reads the names of an ESP no slot points to.
    let said = counted_beside(&at.join("last-broken"), &disk, &carrier, "last-broken");
    handed_over_with(&said, &line);
    assert!(reported(&said).contains_key("broken"), "{said}");
    assert_eq!(
        listed(&said),
        sorted(vec![counted("+1-2"), setup_id.clone()]),
        "{said}"
    );

    a_failed_start_reads_one_carrier_alone_and_neither_of_two(&at, &disk, &carrier);

    assert!(
        std::fs::read(&carrier).expect("the carrier") == before,
        "the other carrier was written"
    );
}

/// The starts after a version's last try was put on trial and its slot
/// broken, from `disk` in `at`: alone, once the search for the slot spent
/// its patience, the one carrier of the GUID read for the trial, and the
/// machine stopped for a person; beside `carrier`, neither read, each
/// named, and the start taken to have a try left.
fn a_failed_start_reads_one_carrier_alone_and_neither_of_two(
    at: &Path,
    disk: &Path,
    carrier: &Path,
) {
    // Alone, once the search for the slot spent its patience, the one
    // carrier of the GUID is the ESP it reads: no version has a try left,
    // and the machine stops where it is, for a person. Each machine in a
    // block of its own: one halted holds its disk until it is dropped.
    let said = {
        let machine = counted_start(&at.join("spent"), disk, None, "none");
        plain(&machine.until_any(&["reboot: System halted"], Timeout::Boot.duration()))
    };
    eprintln!("{said}");
    assert!(
        said.contains("no version on the ESP has a try left"),
        "the spent version's trial did not read the machine's ESP:\n{said}"
    );
    assert!(
        said.contains(
            "atomos-init: no slot was verified within 15 s; /dev/sda1 alone carries the GUID \
             of the ESP the machine started from, and its versions are read for the trial"
        ),
        "{said}"
    );
    assert!(
        said.contains(atomos_init::boot::ATOMOS_CANNOT_START),
        "{said}"
    );

    // Beside the other carrier, which disk the machine started from is not
    // known without a slot: neither is read, each named, and the start is
    // taken to have a try left -- the firmware, which knows, starts the
    // next.
    let said = {
        let machine = counted_start(&at.join("spent-beside"), disk, Some(carrier), "none");
        plain(&machine.until_any(
            &[
                atomos_init::boot::VERSION_CANNOT_START,
                "reboot: System halted",
            ],
            Timeout::Boot.duration(),
        ))
    };
    eprintln!("{said}");
    assert!(
        said.contains(
            "/dev/nvme0n1p1 and /dev/sda1 carry the GUID of the ESP the machine started from, \
             and no slot was verified at this start to tell which disk it is: none is read"
        ) || said.contains(
            "/dev/sda1 and /dev/nvme0n1p1 carry the GUID of the ESP the machine started from, \
             and no slot was verified at this start to tell which disk it is: none is read"
        ),
        "PID 1 did not refuse to read either carrier:\n{said}"
    );
    assert!(
        said.contains(atomos_init::boot::VERSION_CANNOT_START),
        "{said}"
    );
}
