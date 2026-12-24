// SPDX-License-Identifier: Apache-2.0

//! The desktop's claim that the control group hierarchy favours dynamic
//! modifications (`desktop:cgroup/favordynmods`, rule R22.51) judged on a
//! kernel's own mount table, and its breaker: a guest booted with every
//! word of a desktop machine's line mounts the cgroup2 hierarchy, and the
//! kernel shows `favordynmods` among the hierarchy's own options; the same
//! guest, its line without the word, shows it not -- so that the claim
//! holds where the image has the switch and fails where it lacks it.
//!
//! The claim's check is `mount-option` of the hierarchy's place, its type
//! and the option (`atomos_config::expectations`), which the test daemon
//! answers by the one parser of the table, `atomos_mounts`: the guest says
//! its table, and the test reads it with the same parser and asks the same
//! question of it. The hierarchy is mounted by the guest's PID 1 with no
//! option of its own: what it shows is the kernel's default, the word's.

use atomos_config::expectations::{
    CONTROL_GROUP_FILE_SYSTEM, CONTROL_GROUP_HIERARCHY, DESKTOP_COMMAND_LINE,
    FAVOURED_DYNAMIC_MODIFICATIONS, FAVOURED_MOUNT_OPTION, kernel_command_line,
};
use atomos_image::initramfs::Content as Entry;
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::{Parts, disk_guest, firmware, reported, uki_of, vm_disk};

/// What PID 1 does: mounts the control group hierarchy where systemd
/// mounts it, says whether that worked, and says its mount table, each
/// line after `TABLE `.
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t cgroup2 cgroup2 /sys/fs/cgroup
echo "PROBE mounted $?"
$B sed 's/^/TABLE /' /proc/self/mountinfo
echo PROBE done
$B poweroff -f
"#;

/// Whether the guest of [`GUEST`], booted with `words` after the serial
/// console's and its level in a workspace of its own below `at`, holds the
/// claim: its hierarchy seen at its place has the option among its own.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn holds_with(parts: &Parts, at: &std::path::Path, words: &[&str]) -> bool {
    let mut fs = disk_guest(parts, GUEST);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .expect("busybox in the guest");
    let line = format!("console=ttyS0 panic=1 loglevel=6 {}", words.join(" "));
    let uki = uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes());
    std::fs::create_dir_all(at).expect("a directory for the boot");
    let disk = vm_disk(at, &uki, Vec::new());
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: machine::mebibytes(1024),
            disks: vec![booted_from(&disk)],
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    // The whole console, kept in the run's log as its evidence.
    eprintln!("the guest booted with {line}:\n{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    assert_eq!(reported(&said).get("mounted"), Some(&"0"), "{said}");
    let table = said
        .lines()
        .filter_map(|line| line.trim().strip_prefix("TABLE "))
        .collect::<Vec<_>>()
        .join("\n");
    let table = atomos_mounts::read(table.as_bytes()).expect("the guest's mount table");
    let options = atomos_mounts::file_system_options(
        &table,
        std::path::Path::new(CONTROL_GROUP_HIERARCHY),
        CONTROL_GROUP_FILE_SYSTEM,
    )
    .unwrap_or_else(|| panic!("no hierarchy at {CONTROL_GROUP_HIERARCHY}:\n{said}"));
    options.iter().any(|option| option == FAVOURED_MOUNT_OPTION)
}

#[test]
fn the_hierarchy_favours_dynamic_modifications_where_the_desktop_s_line_asks_it_and_not_without() {
    let at = workspace();
    let parts = Parts::fetched();

    // A desktop machine's line: every word that hardens its kernel, as its
    // configuration decides them, and the desktop's own.
    let configured = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let desktop: Vec<&str> = kernel_command_line(&configured)
        .into_iter()
        .chain(DESKTOP_COMMAND_LINE.iter().copied())
        .collect();
    assert!(desktop.contains(&FAVOURED_DYNAMIC_MODIFICATIONS));
    assert!(holds_with(&parts, &at.join("favoured"), &desktop));

    // The breaker: the same line without the word.
    let without: Vec<&str> = desktop
        .iter()
        .copied()
        .filter(|word| *word != FAVOURED_DYNAMIC_MODIFICATIONS)
        .collect();
    assert_eq!(without.len(), desktop.len() - 1);
    assert!(!holds_with(&parts, &at.join("plain"), &without));
}
