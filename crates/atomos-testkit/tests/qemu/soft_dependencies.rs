// SPDX-License-Identifier: Apache-2.0

//! A module the kernel refuses, in the shipped initramfs's tree (roadmap
//! M15.71): placed by a soft dependency, it is said and passed over, as
//! modprobe passes it over, and the system starts; on a driver's own line
//! of `modules.dep`, it stops the boot, named.

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::initramfs_modules;
use super::{
    GUEST_MEMORY, PROBE, Parts, SMALL_GUEST_MEMORY, boot, firmware, reported, root_named,
    slot_disk, the_shipped_init_starting_with, uki_of,
};

/// A module no kernel loads: the start of an object and nothing more, as a
/// driver for another processor's instructions refuses a machine.
const REFUSED: &str = "kernel/drivers/md/refused.ko";

/// The shipped tree of modules with [`REFUSED`] in it, named by dm-mod's
/// soft dependency before it -- or, `as_a_need`, on dm-mod's own line of
/// `modules.dep`, which `atomos-init` loads dm-verity's modules by.
fn modules_with_a_refused_one(parts: &Parts, as_a_need: bool) -> Vec<(String, Vec<u8>)> {
    let mut modules = initramfs_modules(parts);
    for (path, bytes) in &mut modules {
        let mut text = String::from_utf8_lossy(bytes).into_owned();
        match path.as_str() {
            "modules.dep" => {
                text = text
                    .lines()
                    .map(|line| {
                        if as_a_need && line.starts_with("kernel/drivers/md/dm-mod.") {
                            format!("{line} {REFUSED}\n")
                        } else {
                            format!("{line}\n")
                        }
                    })
                    .collect();
                text.push_str(REFUSED);
                text.push_str(":\n");
            }
            "modules.softdep" if !as_a_need => text.push_str("softdep dm_mod pre: refused\n"),
            _ => continue,
        }
        *bytes = text.into_bytes();
    }
    modules.push((REFUSED.to_owned(), b"\x7fELF\x02\x01\x01".to_vec()));
    modules
}

/// The shipped init's system on a slot, its initramfs carrying `modules`.
fn image_with_the_modules(parts: &Parts, at: &Path, modules: Vec<(String, Vec<u8>)>) -> PathBuf {
    let (fs, line, system, written) =
        the_shipped_init_starting_with(&root_named(&parts.busybox, PROBE), modules);
    let image = uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes());
    slot_disk(parts, at, &image, (&system, &written), &[])
}

#[test]
fn a_module_only_a_soft_dependency_asks_for_may_fail_and_the_system_starts() {
    // Requirement: M15.71 -- PID 1 loads as modprobe does: what only a soft
    // dependency places may refuse the machine, said at Notice, and the
    // module asked for loads anyway (kmod's `required`; the review of
    // 2026-12-23, finding 3). Technique: fault injection, a module no
    // kernel loads placed before dm-mod; oracle: the slot found and the
    // system handed over, and the line naming the module.
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let disk = image_with_the_modules(&parts, &at, modules_with_a_refused_one(&parts, false));
    let said = boot(&at, &disk);
    assert!(
        said.contains(&format!(
            "{REFUSED} did not load, which only dm-mod's soft dependency asks for, and dm-mod \
             loads without it"
        )),
        "the module a soft dependency asked for was not said:\n{said}"
    );
    assert!(
        said.contains("through dm-verity, root hash"),
        "the system was not read from its slot:\n{said}"
    );
    assert_eq!(
        reported(&said).get("handover").copied(),
        Some("1"),
        "the system was not handed over:\n{said}"
    );
}

#[test]
fn a_module_a_driver_needs_that_fails_stops_the_boot_naming_its_file() {
    // Requirement: M15.71 -- the reverse of the claim above: a module on a
    // driver's own line of modules.dep is required, and one that does not
    // load stops the boot, saying which. Technique: fault injection, the
    // same module as dm-mod's need; oracle: the init's last words.
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let disk = image_with_the_modules(&parts, &at, modules_with_a_refused_one(&parts, true));
    let machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until_any(&["reboot: System halted"], Timeout::Boot.duration()));
    assert!(
        said.contains("atomos cannot start: loading the dm-mod driver failed (")
            && said.contains(&format!("loading {REFUSED}")),
        "the boot did not stop naming the module that failed:\n{said}"
    );
    assert!(
        !said.contains("did not load, which only"),
        "a required module was passed over as a soft dependency's:\n{said}"
    );
    // Stopped at once, as every stop on purpose is: nothing holds a halt up
    // (measurement 0358).
    atomos_testkit::timed::stopped_within(&said, atomos_init::boot::ATOMOS_CANNOT_START)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));
}
