// SPDX-License-Identifier: Apache-2.0

//! A signed image under Secure Boot (Q-137): the build signs the UKI with
//! the db key of its project's keys, and firmware that enforces Secure Boot,
//! the key's certificate enrolled, starts it; the same UKI with one byte of
//! its initramfs changed is refused before a byte of it runs.

use atomos_qemu::machine::{self, Display};
use atomos_testkit::qemu::{self, Machine, Machines, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::building::{
    SIGNED_CONFIGURATION, Starting, around, built, enrolled_firmware, listed_on, output, shipped,
    signed_as_built, signing_keys, started_from,
};
use crate::acceptance::vm::changed_in_its_project;

/// Verifies: C-HARDENING-22.
#[test]
fn a_signed_image_boots_under_secure_boot_and_one_changed_byte_does_not() {
    // Q-137 end to end: the build signs the UKI with the db key it finds
    // in its project's keys -- here one of the test's own --
    // and firmware that enforces Secure Boot, its variables enrolling the
    // key's certificate (M0.47), starts it. The same UKI with one byte of its
    // initramfs changed is refused before a byte of it runs. The system in
    // its slot is outside the UKI, held by dm-verity to the root hash on the
    // signed command line (decision 0061), which reads a changed block there
    // as an error, or corrects it by its parity, and never as it was changed.
    // Each of its three machines, one after another, given as much.
    const GIVEN: std::num::NonZeroU64 = machine::mebibytes(2048);
    let _machines = qemu::declared(Machines::of(1, GIVEN, Display::OF_A_MACHINE));
    let at = workspace();
    let keys = at.join("keys");
    signing_keys(&keys);
    let configuration = changed_in_its_project(&at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(&at, &configuration.display().to_string(), false, None);

    // The disk the installer wrote from the build, signed: it starts, and
    // comes up.
    let shipped_at = at.join("shipped-machine");
    std::fs::create_dir_all(&shipped_at).expect("a directory for the machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &shipped_at,
        &machine::Machine {
            memory: GIVEN,
            // The raw disk itself, as its hypervisor imports it (Q-427).
            disks: vec![machine::Disk {
                format: machine::Format::Raw,
                ..booted_from(&output(&at, "img"))
            }],
            ..described(&shipped_at)
        },
    );
    let said = plain(&machine.until(
        &["Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    assert!(
        said.contains("Secure boot enabled") && said.contains("Reached target multi-user.target"),
        "the signed image did not come up with Secure Boot on:\n{}",
        tail(&said)
    );
    // Stopped rather than powered off: a machine with nothing on it has no
    // D-Bus, so nothing answers its power button (Q-165).
    drop(machine);

    // And what it claims about itself, asked under the lockdown Secure Boot
    // puts it in: from the image made from it for a test, signed here with
    // the same key. A build never signs a test image -- one with a daemon
    // that runs what it is asked would start on every machine that trusts
    // the key -- and the test's
    // key is trusted by nothing but this firmware.
    let fitted = atomos_test_image::tested(
        &std::fs::read(output(&at, "efi")).expect("the UKI"),
        &atomos_test_image::fitting::TestFitting::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    around(
        &started_from(&at),
        &signed_as_built(&at, &fitted),
        &listed_on(&output(&at, "img")),
        Starting::Disk(&output(&at, "img")),
    );
    let tested_at = at.join("tested-machine");
    std::fs::create_dir_all(&tested_at).expect("a directory for the machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &tested_at,
        &machine::Machine {
            memory: GIVEN,
            disks: vec![booted_from(&started_from(&at))],
            ..described(&tested_at)
        },
    );
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 10);
    drop(machine);

    // The UKI on its own, one byte of its initramfs at its end changed: the
    // certificate table follows the initramfs, and the byte is a page before
    // it.
    let mut uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    let pe = u32::from_le_bytes(uki[0x3C..0x40].try_into().expect("four bytes")) as usize;
    let entry = pe + 24 + 112 + 4 * 8;
    let table = u32::from_le_bytes(uki[entry..entry + 4].try_into().expect("four bytes")) as usize;
    assert!(table > 0, "the UKI carries a signature");
    uki[table - 4096] ^= 0x01;
    let esp = at.join("changed");
    std::fs::create_dir_all(esp.join("EFI/BOOT")).expect("an ESP");
    std::fs::write(esp.join("EFI/BOOT/BOOTX64.EFI"), &uki).expect("the changed UKI");
    let changed_at = at.join("changed-machine");
    std::fs::create_dir_all(&changed_at).expect("a directory for the second machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &changed_at,
        &machine::Machine {
            memory: GIVEN,
            disks: vec![qemu::esp(&esp)],
            ..described(&changed_at)
        },
    );
    let said = plain(&machine.until_any(
        &["Linux version", "Access Denied"],
        Timeout::Boot.duration(),
    ));
    assert!(
        said.contains("Access Denied") && !said.contains("Linux version"),
        "a changed UKI was not refused:\n{}",
        tail(&said)
    );
}
