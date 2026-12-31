// SPDX-License-Identifier: Apache-2.0

//! An archive of the start's own beside the image's (REQ-BOOT-254; roadmap
//! M4.304; the bootcredentials study's §6): a test's parts planted in the
//! initramfs of a signed image whose own line is no test image's, under
//! Secure Boot, are never laid over its root.
//!
//! A boot loader may hand the kernel an initrd of its own before the
//! image's: systemd-boot loads a Boot Loader Specification Type #1 entry's
//! `initrd` from the ESP unverified, Secure Boot or not, and registers it on
//! `LINUX_INITRD_MEDIA` before it starts the entry's `linux` -- which may be
//! a signed UKI of atomos's. systemd's stub of release 257 refuses to start
//! where one is registered (`initrd_register`, `EFI_ALREADY_STARTED`); from
//! release 261 on it takes it, before the UKI's own archive
//! (`acquire_previous_initrd`), whose files stand wherever the image's own
//! archive lays nothing. `atomos-init` therefore lays a test's parts only
//! under a test image's own line, and stops a start whose initramfs holds
//! them anywhere else, said ([`atomos_init::boot::Options::laid`]).
//!
//! Two starts: the entry as such a loader takes it, run on whatever stub
//! the image carries -- refused by the stub, or stopped by `atomos-init` --
//! and the archive placed ahead of the image's own inside a UKI this test
//! signs with its own enrolled key, which is what a stub that takes a
//! registered initrd makes of it: the files reach `atomos-init` on every
//! stub, and the start stops.

use std::num::NonZeroU64;
use std::path::Path;

use atomos_boot_disk::uki::{Payload, Section};
use atomos_image::initramfs::{Content, Initramfs};
use atomos_init::boot::{ATOMOS_CANNOT_START, TEST_LAID};
use atomos_qemu::machine::{self, Display};
use atomos_qemu::variables::{BOOT, LOADER};
use atomos_testkit::qemu::{self, Machine, Machines, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    SIGNED_CONFIGURATION, around_with, built, enrolled_firmware, output, signed_as_built,
};
use crate::acceptance::vm::changed_in_its_project;
use crate::common::utf16;

/// The unit the planted archive enables, as a foreign party's would be: a
/// program of the image's run as root before anything else of the system.
const MARK: &str = "planted-mark.service";

/// The memory each start's machine is given, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(2048);

/// Where the planted entry's copy of the signed UKI is on the ESP.
const PLANTED_UKI: &str = "EFI/planted/atomos.efi";

/// Where the planted archive is on the ESP.
const PLANTED_ARCHIVE: &str = "EFI/planted/planted.cpio";

/// The planted Type #1 entry's ID, as systemd-boot names it: its file's
/// name, in small letters (systemd-boot folds the case of a pattern it is
/// told and matches it case-sensitively).
const ENTRY: &str = "planted.conf";

/// What systemd 257's stub says where a boot loader registered an initrd
/// before it (src/boot/linux.c:139-141@v257.13).
const REFUSED_BY_THE_STUB: &str = "Error registering initrd";

/// How `atomos-init` begins the sentence of a start it stops for a test's
/// parts under a line that is no test image's.
fn the_guard_s_sentence() -> String {
    format!(
        "{ATOMOS_CANNOT_START}: holding the initramfs to the image's own failed (the initramfs \
         holds a test's parts at /atomos/test, and the image's own command line is no test \
         image's"
    )
}

/// Verifies: REQ-BOOT-254. Technique: scenario -- a Type #1 entry on the
/// ESP of a signed image, its `linux` the image's own signed UKI and its
/// `initrd` an archive holding a test's parts and a unit, named by the
/// one-shot and started by the image's signed systemd-boot under Secure
/// Boot with the run's keys enrolled. Oracle: decision 0062 and Q-184 (only
/// a test image lays a test's parts), and what the stub and `atomos-init`
/// say: the stub refuses the start (systemd 257) or `atomos-init` stops it
/// (a stub that takes a registered initrd), and nothing of the archive is
/// laid.
#[test]
fn a_boot_entry_s_initrd_lays_no_test_s_parts_on_a_signed_image() {
    // One machine at a time, each ended before the next starts.
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let uki = signed_as_it_ships(&at);
    let archive = a_test_s_layer_planted();
    let entry = format!(
        "title planted beside the image\nlinux /{PLANTED_UKI}\ninitrd /{PLANTED_ARCHIVE}\n"
    );
    let disk = at.join("planted.qcow2");
    around_with(
        &disk,
        &uki,
        &output(&at, "efi"),
        &[
            atomos_fat::write::File {
                path: PLANTED_UKI,
                contents: &uki,
            },
            atomos_fat::write::File {
                path: PLANTED_ARCHIVE,
                contents: &archive,
            },
            atomos_fat::write::File {
                path: &format!("loader/entries/{ENTRY}"),
                contents: entry.as_bytes(),
            },
        ],
    );
    let firmware =
        enrolled_firmware(&at.join("keys"), &at).changed(&at, "planted.vars.fd", |store| {
            store
                .set("LoaderEntryOneShot", LOADER, BOOT, &utf16(ENTRY))
                .expect("room for the one-shot");
        });
    let stopped = the_guard_s_sentence();
    let said = said_on_its_start(
        &at,
        &firmware,
        &disk,
        &[REFUSED_BY_THE_STUB, &stopped, TEST_LAID],
    );
    let (refused, held) = (said.contains(REFUSED_BY_THE_STUB), said.contains(&stopped));
    println!(
        "the planted entry's start: refused by the stub {refused}, stopped by atomos-init {held}, \
         a test's parts laid {}",
        said.contains(TEST_LAID)
    );
    assert!(
        !said.contains(TEST_LAID) && (refused || held),
        "a Type #1 entry's initrd beside a signed image's own was neither refused by the stub nor \
         stopped by atomos-init:\n{}",
        tail(&said)
    );
}

/// Verifies: REQ-BOOT-254. Technique: scenario -- the signed image's UKI
/// laid out again with an archive holding a test's parts and a unit ahead
/// of its own, its command line and every other section as the build wrote
/// them, signed with the run's enrolled key: what systemd's stub from
/// release 261 hands the kernel of an initrd a boot loader registered.
/// Oracle: decision 0062 and Q-184 -- the start stops, saying why, and
/// nothing of the archive is laid.
#[test]
fn an_archive_ahead_of_a_signed_image_s_own_stops_its_start() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let uki = signed_as_it_ships(&at);
    let ahead = signed_as_built(&at, &ahead_of_its_own(&uki, &a_test_s_layer_planted()));
    let disk = at.join("ahead.qcow2");
    around_with(&disk, &ahead, &output(&at, "efi"), &[]);
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let stopped = the_guard_s_sentence();
    let said = said_on_its_start(&at, &firmware, &disk, &[&stopped, TEST_LAID]);
    assert!(
        said.contains(&stopped) && !said.contains(TEST_LAID),
        "a test's parts ahead of a signed image's own archive did not stop its start:\n{}",
        tail(&said)
    );
}

/// [`SIGNED_CONFIGURATION`] built into `at` as it ships, signed with the
/// run's db key: its UKI, whose line is no test image's.
fn signed_as_it_ships(at: &Path) -> Vec<u8> {
    let configuration = changed_in_its_project(at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(at, &configuration.display().to_string(), false, None);
    std::fs::read(output(at, "efi")).expect("the UKI as it ships")
}

/// The planted archive: a test's layer ([`atomos_engine::deliver::TEST_LAYER`])
/// holding a unit, [`MARK`], enabled for the system's start.
fn a_test_s_layer_planted() -> Vec<u8> {
    let layer = atomos_engine::deliver::TEST_LAYER;
    let unit = "[Unit]\nDescription=A unit an archive beside the image's planted\n\
                DefaultDependencies=no\n\n[Service]\nType=oneshot\n\
                ExecStart=/usr/bin/systemctl --version\n";
    let mut archive = Initramfs::new();
    archive
        .add(
            &format!("{layer}/etc/systemd/system/{MARK}"),
            0o644,
            Content::File(unit.as_bytes().to_vec()),
        )
        .expect("the unit");
    archive
        .add(
            &format!("{layer}/etc/systemd/system/sysinit.target.wants/{MARK}"),
            0o777,
            Content::Symlink(format!("/etc/systemd/system/{MARK}")),
        )
        .expect("its link");
    let mut bytes = Vec::new();
    archive.write(&mut bytes).expect("the archive");
    bytes
}

/// `shipped` laid out again on its own stub with `planted` ahead of its
/// archive in `.initrd`, every other section as it carries it: unsigned,
/// with no policy.
fn ahead_of_its_own(shipped: &[u8], planted: &[u8]) -> Vec<u8> {
    use atomos_engine::deliver;
    let section = |section: Section| {
        deliver::section_of(shipped, section)
            .unwrap_or_else(|why| panic!("its {} section: {why}", section.word()))
    };
    let mut initrd = planted.to_vec();
    initrd.extend_from_slice(section(Section::Initrd));
    let measured: Vec<Payload<'_>> = deliver::SECTIONS
        .into_iter()
        .map(|kind| Payload {
            section: kind,
            data: section(kind),
        })
        .collect();
    deliver::laid_out(
        &atomos_boot_disk::uki::stub_of(shipped).expect("its stub"),
        &measured,
        (
            (section(Section::Linux), &initrd),
            &deliver::setup_line(section(Section::Cmdline)),
        ),
        None,
    )
    .unwrap_or_else(|why| panic!("the UKI laid out again: {why}"))
}

/// The machine started from `disk` on `firmware`, in `at`, until it says one
/// of `markers` or comes up: what it said, plain.
fn said_on_its_start(
    at: &Path,
    firmware: &atomos_testkit::qemu::Firmware,
    disk: &Path,
    markers: &[&str],
) -> String {
    let markers: Vec<&str> = markers
        .iter()
        .copied()
        .chain(["Reached target multi-user.target"])
        .collect();
    let machine = Machine::start(
        firmware,
        at,
        &machine::Machine {
            memory: MEMORY,
            disks: vec![booted_from(disk)],
            ..described(at)
        },
    );
    plain(&machine.until_any(&markers, Timeout::Boot.duration()))
}
