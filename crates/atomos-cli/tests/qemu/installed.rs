// SPDX-License-Identifier: Apache-2.0

//! `atomos install` from the build PC, stage 3: a machine written onto a
//! disk of its own -- a file standing for it -- laid out in the disk's own
//! logical sectors, 512 bytes or 4096 (decision 0133), and booted in them;
//! and a machine installed beside another system, whose partition is the
//! same bytes after (decision 0061). Each disk is booted by `atomos test`,
//! every claim holding.

use std::path::Path;

use atomos_testkit::qemu::{self, workspace};

use crate::acceptance::atomos_test::{
    a_boot_of_atomos_test, atomos_test_told, shared_with_every_test, the_prober_held_its_own_claims,
};
use crate::acceptance::beside::{installed_beside_another_system, read_at};
use crate::acceptance::building::{every_machine_keyed, machine_keys};
use crate::acceptance::projects::INSTALLED;
use crate::acceptance::vaulted::atomos_installed;

#[test]
fn atomos_install_writes_a_machine_onto_its_disk_and_the_disk_boots() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    // V4, the installer's command-line path (docs/planning/the-installer.md's
    // 5a): the machine built bound to its settings, its pool's disk -- a file
    // standing for it, named by its serial -- written as a disk of its own,
    // the system in slot A, and booted as `atomos test` boots a disk image:
    // every claim holds on what was installed.
    installed_and_booted(atomos_boot_disk::sector::Size::Bytes512);
}

#[test]
fn atomos_install_lays_a_disk_of_4096_byte_sectors_out_in_its_own_and_the_disk_boots() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    // Decision 0133: the installer lays a disk out in the disk's own logical
    // sectors -- its GPT counted in them, its ESP's FAT built in them -- a
    // disk of 4096-byte sectors as one of 512, by the one path; and the
    // firmware, the kernel and every claim on it read it in them, the disk
    // presented to the machine in 4096-byte sectors.
    installed_and_booted(atomos_boot_disk::sector::Size::Bytes4096);
}

/// `atomos install` of the installed fixture onto a disk that is a file,
/// laid out in `sector` sectors (`--sector-size`, given only where they are
/// not 512, the default), its build-PC warning
/// said, and the disk booted in those sectors by `atomos test`: every
/// claim holds.
fn installed_and_booted(sector: atomos_boot_disk::sector::Size) {
    let at = workspace();
    let project = at.join("box");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in ["atomos.project.yaml", "box.atomos.yaml", "settings.yaml"] {
        std::fs::copy(Path::new(INSTALLED).join(file), project.join(file)).expect("the fixture");
    }
    // Its db key where the project keeps it, which the install signs with.
    every_machine_keyed(&project);
    shared_with_every_test(&at.join("cache"));
    // A boot disk holds the ESP and both slots before its pool (decision
    // 0061): sparse, so it takes on the host what was written.
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a disk of twenty-four gibibytes");
    let named = format!("TEST-DISK-1={}", disk.display());
    let (machine, settings) = (
        project.join("box.atomos.yaml"),
        project.join("settings.yaml"),
    );
    let (cache, programs) = (at.join("cache"), crate::common::released::programs());
    let bytes = sector.bytes().to_string();
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "install".as_ref(),
        machine.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--disk".as_ref(),
        named.as_ref(),
        "--cache".as_ref(),
        cache.as_os_str(),
    ];
    // 512 where nothing is said: only a disk of other sectors is named so.
    if sector != atomos_boot_disk::sector::Size::Bytes512 {
        arguments.extend([std::ffi::OsStr::new("--sector-size"), bytes.as_ref()]);
    }
    arguments.extend(programs.iter().map(std::ffi::OsString::as_os_str));
    let said = atomos_installed(&arguments);
    assert!(said.contains("Installed"), "{said}");
    assert!(said.contains("Read every disk back"), "{said}");
    // Installed from the build PC onto a disk that is a file: the hardware
    // selection is the machine's settings', and said to be not detected
    // here, with what to check on the machine (decision 0133).
    assert!(
        said.contains("hardware-selection-not-detected")
            && said.contains("was NOT DETECTED on the machine installing it")
            && said.contains("the disks are for another machine"),
        "the build PC's install did not say its selection was not detected:\n{said}"
    );
    // Laid out in the sectors asked for: the GPT's header in the second of
    // them, the ESP's FAT counting in them.
    assert_eq!(
        atomos_image::read::sector(&disk).expect("a disk laid out"),
        sector,
        "the disk's sectors"
    );
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    assert_eq!(esp.sector, sector, "the ESP's sectors");
    // What was installed is what the firmware starts: the UKI on the disk's
    // ESP, the machine's ID beside it.
    let read = atomos_image::read::image(&disk).expect("a disk image with a UKI");
    assert_eq!(read.format, atomos_image::read::Format::Raw);
    // Under the keys it was installed with, whose db certificate signed its
    // boot loader (commit 91718bcc).
    let keys = machine_keys(&project, "box").display().to_string();
    let (said, passed) = atomos_test_told(
        &disk,
        &at,
        &[
            "--keys",
            &keys,
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
}

#[test]
fn atomos_install_beside_another_system_leaves_its_partition_as_it_was_and_starts() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    // Decision 0061, stage 3: a disk holding another system -- its ESP, its
    // own filesystem -- and atomos installed beside it, a machine without a
    // pool: the other system's partition is the same bytes after, and the
    // disk starts atomos, every claim holding.
    let at = workspace();
    let (disk, keys, theirs, theirs_at) = installed_beside_another_system(&at);
    assert!(
        read_at(&disk, theirs_at, &theirs) == theirs,
        "their partition changed"
    );
    // Under the keys it was installed with, whose db certificate signed its
    // boot loader (commit 91718bcc).
    let keys = keys.display().to_string();
    let (said, passed) = atomos_test_told(
        &disk,
        &at,
        &[
            "--keys",
            &keys,
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    // Its disk, which the run starts from beneath an overlay, never written
    // to; and the prober, started from its own disk the same way, holding
    // its own claims.
    the_prober_held_its_own_claims(&said);
    assert!(
        read_at(&disk, theirs_at, &theirs) == theirs,
        "their partition changed"
    );
}
