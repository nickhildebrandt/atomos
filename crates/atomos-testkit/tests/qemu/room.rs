// SPDX-License-Identifier: Apache-2.0

//! A run's room held to what its control group lets the build take (Q-308,
//! the coordinator's ruling of 2026-12-25 on the review's finding 1): what
//! only a machine whose control groups a test may set can show -- a test
//! on the build machine asks its service manager for nothing, and is given
//! no group of its own. A guest of Debian's kernel mounts the control
//! groups' hierarchy, makes a group of a small `memory.max` and moves
//! itself into it, as root, and asks whether a step that installs packages
//! may run there, as the sandbox asks before each run: refused under a
//! group of 96 MiB, where the guest's memory alone would hold the step's
//! 128 MiB, and let run once the group's limit is raised past it.
//!
//! The guest's first process is this very test, run again there with the
//! libraries it needs: the kernel starts it with the test named and the
//! guest's variable set, and the guest restarts once it has said what it
//! found, which ends its QEMU ([`machine::Reboot::Ends`]).

use atomos_error::said;
use atomos_image::initramfs::Initramfs;
use atomos_qemu::machine;
use atomos_syscall::mount::{MountFlags, mount};
use atomos_syscall::system::{RebootCommand, reboot};
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::measured_script;
use super::{GUEST_MEMORY, Parts, add_with_its_libraries, firmware, uki_of, vm_disk};

/// Set in the guest's environment, by the kernel's command line: the test
/// runs there as the guest's part.
const GUEST: &str = "ATOMOS_TESTKIT_ROOM_GUEST";

/// What each of the guest's findings follows on its console.
const SAID: &str = "@@room ";

/// The test, as the guest's first process is asked to run it.
const NAME: &str = "room::a_run_s_room_is_held_to_what_its_control_group_lets_it_take";

/// Where the guest mounts the control groups, where the sandbox reads them.
const GROUPS: &str = "/sys/fs/cgroup";

/// The group the guest moves itself into.
const GROUP: &str = "build";

/// Verifies: Q-308. Technique: boundary (a group's limit below the room, then above it). Oracle: specification (the coordinator's ruling of 2026-12-25: the room held to `MemAvailable` plus `SwapFree`, capped by the cgroup's `memory.max`).
/// A step that installs packages, whose room is 128 MiB, is refused under
/// a control group whose `memory.max` is 96 MiB, though the guest's own
/// memory would hold it, naming the group, its limit and what it lets the
/// build take; and runs once the limit is 256 MiB.
#[test]
fn a_run_s_room_is_held_to_what_its_control_group_lets_it_take() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    if std::env::var_os(GUEST).is_some() {
        room_guest();
    }
    let at = workspace();
    let parts = Parts::fetched();
    let disk = vm_disk(&at, &room_guest_image(&parts), Vec::new());
    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            // The image holds this very test: its init is the test's own
            // program, 215 MB with its debug data, which the firmware and
            // the stub hold several times over while they load the UKI.
            // Measured on build12 (2026-12-28): 832 MiB and less never
            // started ("Failed to load initrd: 0x8000000000000009"), 896
            // one time in two, 960 and more did there, and 1024 failed
            // twice in the looks of 2026-12-28: what the firmware takes
            // varies from boot to boot. Twice that is room.
            memory: GUEST_MEMORY,
            reboot: machine::Reboot::Ends,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let console = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    let found = |what: &str| {
        console
            .lines()
            .find_map(|line| {
                line.split_once(&format!("{SAID}{what}: "))
                    .map(|(_, said)| said.to_owned())
            })
            .unwrap_or_else(|| panic!("the guest said nothing of {what}:\n{console}"))
    };
    let refused = found("under 96MiB");
    println!("the guest, under 96 MiB: {refused}");
    assert!(
        refused.starts_with(
            "a step's programs may write 128MiB in 65536 files, more than this machine has free \
             for them now: "
        ),
        "{refused}\n{console}"
    );
    assert!(
        refused.contains(
            " of swap free, under its control group /sys/fs/cgroup/build, whose memory.max of 96MiB \
             lets it take "
        ),
        "{refused}\n{console}"
    );
    assert_eq!(found("under 256MiB"), "held", "{console}");
}

/// The guest's UKI: this test as its first process, with the libraries it
/// needs. Its line names the test, which the kernel hands the first
/// process as its arguments, and sets [`GUEST`] in its environment.
fn room_guest_image(parts: &Parts) -> Vec<u8> {
    let me = std::fs::read(std::env::current_exe().expect("the test's own binary"))
        .expect("the test's own binary is readable");
    let mut fs = Initramfs::new();
    add_with_its_libraries(&mut fs, "init", me);
    // A name without `=` the kernel does not know is the first process's
    // argument, one with it a variable of its environment.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {GUEST}=1 RUST_TEST_THREADS=1 --exact {NAME} --nocapture"),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// The guest's part, as its first process: what it found on the console,
/// then the machine restarted, which ends its QEMU. Never returns.
#[expect(
    clippy::print_stdout,
    reason = "the guest's findings, on the console the kernel gave its first process, which the test outside reads: no tool's output (CONTRIBUTING.md §6b)"
)]
fn room_guest() -> ! {
    // A line of its own each: the kernel's may have left one unended.
    for (what, found) in rooms_found_in_the_guest() {
        println!("\n{SAID}{what}: {found}");
    }
    atomos_syscall::system::sync();
    let refused = reboot(RebootCommand::Restart);
    panic!("the guest was not restarted: {refused}");
}

/// What the guest found: the step's room asked of what is free under a
/// group of 96 MiB and then of 256 MiB, each the refusal as the sandbox
/// says it or `held`; or the first thing on the way that failed.
fn rooms_found_in_the_guest() -> Vec<(String, String)> {
    let laid = || -> Result<(), String> {
        for place in ["/proc", GROUPS] {
            std::fs::create_dir_all(place).map_err(|error| format!("{place}: {}", said(&error)))?;
        }
        mount("proc", "/proc", "proc", MountFlags::empty(), "")
            .map_err(|error| format!("/proc not mounted: {}", said(&error)))?;
        mount("cgroup2", GROUPS, "cgroup2", MountFlags::empty(), "")
            .map_err(|error| format!("{GROUPS} not mounted: {}", said(&error)))?;
        let group = format!("{GROUPS}/{GROUP}");
        let write = |file: &str, text: &str| {
            std::fs::write(file, text).map_err(|error| format!("{file}: {}", said(&error)))
        };
        write(&format!("{GROUPS}/cgroup.subtree_control"), "+memory")?;
        std::fs::create_dir(&group).map_err(|error| format!("{group}: {}", said(&error)))?;
        write(&format!("{group}/memory.max"), &(96u64 << 20).to_string())?;
        // The whole process, every thread of it, by its ID as the writer.
        write(&format!("{group}/cgroup.procs"), "0")
    };
    if let Err(why) = laid() {
        return vec![("the group".to_owned(), why)];
    }
    let asked = || {
        atomos_engine::sandbox::room::Free::now()
            .map_err(|unread| said(&unread))
            .and_then(|free| {
                free.holds(atomos_modules::rooms::INSTALLS)
                    .map_err(|crowded| said(&crowded))
            })
            .map_or_else(|why| why, |()| "held".to_owned())
    };
    let mut found = vec![("under 96MiB".to_owned(), asked())];
    let raised = format!("{GROUPS}/{GROUP}/memory.max");
    found.push((
        "under 256MiB".to_owned(),
        match std::fs::write(&raised, (256u64 << 20).to_string()) {
            Ok(()) => asked(),
            Err(error) => format!("{raised}: {}", said(&error)),
        },
    ));
    found
}
