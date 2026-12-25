// SPDX-License-Identifier: Apache-2.0

//! A module every image blocks, refused by the kernel by its name
//! (`module_blacklist=`, the blocklist's page in `atomos_config`): loaded
//! by hand with `insmod` from a path of the guest's own, as root -- the
//! way kmod's old `install <module> /bin/false` never stopped -- it is
//! refused with `EPERM`, and the kernel says why; a module the list does
//! not name loads beside it. And the breaker: the same guest, its line
//! without the word, loads the blocked module.
//!
//! The blocked module is Debian's own `minix`, signed with Debian's key as
//! the kernel's package carries it -- a module no image ships (dpkg leaves
//! it out), so this guest carries it, out of the package, itself. It needs
//! no other module, and neither does the control, `fat`: what refuses the
//! one and loads the other is the name alone, after both signatures held
//! (`lockdown=integrity`, `module.sig_enforce=1`, every word the image's
//! line hardens the kernel with).

use atomos_config::expectations::{KERNEL_COMMAND_LINE, blocklist};
use atomos_image::initramfs::Content as Entry;
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::{Parts, disk_guest, firmware, reported, uki_of, vm_disk};

/// What PID 1 does: says the list the kernel was booted with, loads the
/// blocked module and the control by hand, each with what `insmod` ended
/// with, says which of the two the kernel holds, and the kernel's own last
/// line about the blocked one.
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
echo "PROBE listed $($B cat /sys/module/kernel/parameters/module_blacklist)"
$B insmod /modules/minix.ko.xz
echo "PROBE blocked $?"
$B insmod /modules/fat.ko.xz
echo "PROBE control $?"
for module in minix fat; do
    [ -d /sys/module/$module ] && echo "PROBE loaded-$module"
done
echo "PROBE said $($B dmesg | $B grep -F 'Module minix' | $B tail -n 1 | $B sed 's/^\[[^]]*\] //')"
echo PROBE done
# Stopped on the host's word, once it has read every line said before
# (`Machine::finished_after`).
read -r _ < /dev/console
$B poweroff -f
"#;

/// What the guest of [`GUEST`] said, booted with `words` after the serial
/// console's and its level, in a workspace of its own below `at`.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn booted_with(parts: &Parts, at: &std::path::Path, words: &[&str]) -> String {
    let mut fs = disk_guest(parts, GUEST);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    for (relative, name) in [
        ("fs/minix/minix.ko.xz", "minix.ko.xz"),
        ("fs/fat/fat.ko.xz", "fat.ko.xz"),
    ] {
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(parts.module(relative)),
        )
        .unwrap();
    }
    // The console told the kernel's notices too, the level its audit
    // records are printed at, so that the serial line judges the boot
    // (roadmap M4.97); the guest's lines are read as whole lines, and what
    // the kernel says of the module is read back from its log.
    let line = format!(
        "console=ttyS0 panic=1 {} loglevel=6 {}",
        atomos_testkit::qemu::FITTING,
        words.join(" ")
    );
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
    let said = plain(&machine.finished_after("PROBE done", Timeout::Boot.duration()));
    // The whole console, kept in the run's log as its evidence.
    eprintln!("the guest booted with {line}:\n{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    said
}

#[test]
fn a_blocked_module_is_refused_by_the_kernel_by_its_name_and_loads_where_the_line_leaves_it_out() {
    let at = workspace();
    let parts = Parts::fetched();

    // The image's line: every word that hardens the kernel, the
    // blocklist's among them.
    let said = booted_with(&parts, &at.join("blocked"), KERNEL_COMMAND_LINE);
    let probe = reported(&said);
    assert_eq!(probe.get("listed"), Some(&blocklist::LISTED), "{said}");
    assert!(
        blocklist::LISTED.split(',').any(|name| name == "minix"),
        "minix is a module every image blocks"
    );
    // Refused: `insmod` fails with the kernel's `EPERM`, the kernel says
    // the module is blacklisted, and holds no module of the name.
    assert_eq!(probe.get("blocked"), Some(&"1"), "{said}");
    assert!(said.contains("Operation not permitted"), "{said}");
    assert_eq!(
        probe.get("said"),
        Some(&"Module minix is blacklisted"),
        "{said}"
    );
    assert!(!probe.contains_key("loaded-minix"), "{said}");
    // And a module the list does not name, as signed and as free of needs,
    // loads beside it.
    assert_eq!(probe.get("control"), Some(&"0"), "{said}");
    assert!(probe.contains_key("loaded-fat"), "{said}");

    // The breaker: the same line without the word, the switch left out.
    // The kernel lists nothing, and the same file loads -- signed, so
    // nothing but the word refused it.
    let without: Vec<&str> = KERNEL_COMMAND_LINE
        .iter()
        .copied()
        .filter(|word| *word != blocklist::WORD)
        .collect();
    assert_eq!(without.len(), KERNEL_COMMAND_LINE.len() - 1);
    let said = booted_with(&parts, &at.join("broken"), &without);
    let probe = reported(&said);
    assert_eq!(probe.get("listed"), Some(&"(null)"), "{said}");
    assert_eq!(probe.get("blocked"), Some(&"0"), "{said}");
    assert!(probe.contains_key("loaded-minix"), "{said}");
    assert_eq!(probe.get("control"), Some(&"0"), "{said}");
    assert!(probe.contains_key("loaded-fat"), "{said}");
}
