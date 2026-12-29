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

use atomos_config::expectations::{PtraceScope, blocklist, kernel_command_line};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machines, declared, workspace};

use super::{Parts, SMALL_GUEST_MEMORY, busybox_guest_said, reported};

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
$B poweroff -f
"#;

/// What the guest of [`GUEST`] said, booted with `words`, in a workspace
/// of its own below `at`, carrying the blocked module and the control.
fn booted_with(parts: &Parts, at: &std::path::Path, words: &[&str]) -> String {
    let modules = [
        ("fs/minix/minix.ko.xz", "minix.ko.xz"),
        ("fs/fat/fat.ko.xz", "fat.ko.xz"),
    ]
    .into_iter()
    .map(|(relative, name)| (format!("modules/{name}"), parts.module(relative)))
    .collect();
    busybox_guest_said(parts, at, GUEST, modules, words)
}

#[test]
fn a_blocked_module_is_refused_by_the_kernel_by_its_name_and_loads_where_the_line_leaves_it_out() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();

    // The image's line: every word that hardens the kernel of a machine
    // without a desktop session, the blocklist's among them.
    let line = kernel_command_line(PtraceScope::Administrators);
    let said = booted_with(&parts, &at.join("blocked"), &line);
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
    let without: Vec<&str> = line
        .iter()
        .copied()
        .filter(|word| *word != blocklist::WORD)
        .collect();
    assert_eq!(without.len(), line.len() - 1);
    let said = booted_with(&parts, &at.join("broken"), &without);
    let probe = reported(&said);
    assert_eq!(probe.get("listed"), Some(&"(null)"), "{said}");
    assert_eq!(probe.get("blocked"), Some(&"0"), "{said}");
    assert!(probe.contains_key("loaded-minix"), "{said}");
    assert_eq!(probe.get("control"), Some(&"0"), "{said}");
    assert!(probe.contains_key("loaded-fat"), "{said}");
}
