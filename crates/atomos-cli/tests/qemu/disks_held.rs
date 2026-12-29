// SPDX-License-Identifier: Apache-2.0

//! What a program run as a person may do to the machine's own disks is
//! held by the machine's rights, never by leaving the program out (decision
//! 0300, point 4 as amended 2026-12-28; D-20261227-2310): util-linux is
//! built whole, its fdisk, sfdisk and wipefs among it, and the kernel
//! refuses a person's process every disk of the machine -- the disks' nodes
//! are root's and the `disk` group's, no person is in it, and nothing a
//! person runs raises a privilege (decision 0325).

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, Machines, asked, booted_from, card, described, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    claim_held, every_claim_it_makes_about_itself, it_handed_over, tail,
};
use crate::acceptance::building::{build_from, enrolled_firmware, its_raw_disk, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::login::{BOUNDED_CONFIGURATION, logged_in_as};
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// The person [`BOUNDED_CONFIGURATION`] declares, and the claim the
/// configuration makes of her and the machine's disks.
const REFUSED: &str = "users:disks_refused/ada";

/// The disk the machine is started from, its first on virtio: the
/// machine's own.
const ITS_DISK: &str = "/dev/vda";

/// The memory the machine is given, in mebibytes: what the test declares
/// it at.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(1024);

/// Verifies: REQ-PERM-282. Technique: scenario. Oracle: observation.
///
/// A person's process is refused the machine's own disk by the kernel --
/// util-linux's wipefs asked to erase it run as the person fails with
/// "Permission denied" and erases nothing -- while root reads it with the
/// same program; and the claim the configuration makes of it,
/// `users:disks_refused/ada`, holds on the machine's own start (decision
/// 0300, point 4 as amended 2026-12-28). The bounded machine is built and
/// started from its raw disk, every claim it makes answered by its daemon,
/// then root logged in by SSH runs wipefs as ada (`setpriv` with the
/// account's ids and groups) and as itself; what decides is the kernel's
/// answer to the open, as wipefs reports it, and the disk's partition
/// table still read after the attempt.
#[test]
fn a_person_s_programs_are_refused_the_machine_s_own_disk_by_its_rights() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let configuration = changed_in_its_project(&at, BOUNDED_CONFIGURATION, |fixture| fixture);
    build_from(&at, &configuration.display().to_string());
    its_raw_disk(&at);
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                ports: vec![asked(&at)],
                ..described(&at)
            },
        )
    });
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    assert!(
        claim_held(&said, REFUSED),
        "{REFUSED} did not hold on the machine's own start:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 20);

    let key = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &key);
    // wipefs opens a disk it is to erase for reading and writing, and
    // exclusively: the kernel's refusal of ada comes before any of it.
    let (_, as_ada) = logged_in_as(
        "root",
        port,
        &key,
        &format!(
            "setpriv --reuid=ada --regid=\"$(id -g ada)\" --init-groups wipefs --all {ITS_DISK} \
             2>&1; echo \"ended $?\""
        ),
    );
    assert!(
        as_ada.contains(&format!(
            "{ITS_DISK}: probing initialization failed: Permission denied"
        )) && !as_ada.contains("ended 0"),
        "wipefs run as ada was not refused the disk by the kernel: {as_ada}"
    );
    // The same program, as root, lists the disk's signatures without
    // erasing any: its GUID partition table is still there.
    let (read, as_root) = logged_in_as("root", port, &key, &format!("wipefs {ITS_DISK}"));
    assert!(
        read && as_root.lines().any(|line| line.contains(" gpt")),
        "root's wipefs did not read the disk's table: {as_root}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
