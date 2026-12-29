// SPDX-License-Identifier: Apache-2.0

//! The security module Debian's kernel starts in a busybox guest, by the
//! words on its line (roadmap M24.103, D-20261229-2247): with the image's
//! own hardening words and the word a test image starts `SELinux` first by
//! (`atomos_image_names::SELINUX_FIRST`, the test fitting's `SelinuxFirst`),
//! `SELinux` is the exclusive module started, in the order the word names,
//! and with no policy loaded yet -- the context it gives every process is
//! the kernel's initial one, `kernel`, as `SELinux` answers before a policy
//! exists; with the image's own words alone, as an image ships, `AppArmor`
//! is the one started.
//!
//! The guest is no test image: its line is the words themselves, not one a
//! fitting wrote and `atomos-init` held. The whole path -- a test image made
//! with `ExclusiveModule::Selinux`, its signed line held by `atomos-init`
//! (decision 0102), the claims of `AppArmor` left out, systemd's line about
//! the policy read -- is booted by the block that brings the first policy
//! (brief selinuxbase1, its addendum of 2026-12-30). The kernel is the one
//! every test image boots today: Debian's (`linux-image-amd64`, which
//! atomos-modules lays), not yet the line's (`atomos-base-line`'s
//! `linux.yaml`), whose switches no booted guest carries before the images
//! and these guests move onto it (roadmap M24.13, "Waits"). What the word
//! asks is the same of both: the kernel reads `lsm=` as it starts, before
//! any policy.

use atomos_config::expectations::{PtraceScope, kernel_command_line};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machines, declared, workspace};

use super::{Parts, SMALL_GUEST_MEMORY, busybox_guest_said, reported};

/// The module the kernel starts before it reads any order, Debian's
/// kernel building lockdown early (`CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`).
const EARLY: &str = "lockdown";

/// The modules the kernel starts last whatever the order names (their
/// `LSM_ORDER_LAST`), Debian's kernel building both: IMA's and EVM's.
const LAST: &str = "ima,evm";

/// What Debian's kernel starts from its own order (its `CONFIG_LSM`:
/// landlock, lockdown, yama, loadpin, safesetid, integrity, apparmor,
/// selinux, smack, tomoyo, bpf, ipe), where no `lsm=` names another: those
/// of it the kernel builds, `AppArmor` the exclusive one, as the first
/// named, and TOMOYO, which stacks beside it, with the early and the last
/// ones around them.
const SHIPPED: &str = "lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm";

/// What PID 1 does: says the security modules the kernel started, in its
/// order, the context the module that answers for a process gives this
/// one, and the kernel's own line of each exclusive module started.
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t securityfs securityfs /sys/kernel/security
echo "PROBE started $($B cat /sys/kernel/security/lsm)"
echo "PROBE context $($B cat /proc/self/attr/current | $B tr -d '\000')"
echo "PROBE selinux $($B dmesg | $B grep -F 'SELinux:  Initializing.' | $B sed 's/^\[[^]]*\] //')"
echo "PROBE apparmor $($B dmesg | $B grep -F 'AppArmor: AppArmor initialized' | $B sed 's/^\[[^]]*\] //')"
echo PROBE done
$B poweroff -f
"#;

/// Verifies: REQ-TESTIMAGE-15, M24.103. Technique: partition -- the image's
/// own words with the word, and without it. Oracle: the kernel's own list of
/// the modules it started (`/sys/kernel/security/lsm`), the context the
/// started module gives a process, and the kernel's line of each.
#[test]
fn debian_s_kernel_starts_selinux_with_no_policy_by_the_word_and_apparmor_by_an_image_s_own_words()
{
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();

    // A test image's line: the image's own words -- a machine's without a
    // desktop session -- then the fitting's.
    let line = kernel_command_line(PtraceScope::Administrators);
    let mut words = line.clone();
    words.push(atomos_image_names::SELINUX_FIRST);
    let said = busybox_guest_said(&parts, &at.join("selinux"), GUEST, Vec::new(), &words);
    let probe = reported(&said);
    // The order the word names, as the kernel lists what it started: the
    // early lockdown before every other, since `LOCKDOWN_LSM_EARLY` starts it
    // before the order is read, then the capabilities, then the word's
    // others in its order, then the ones the kernel starts last whatever the
    // order says, IMA's and EVM's.
    let named: Vec<&str> = atomos_image_names::SELINUX_FIRST
        .strip_prefix("lsm=")
        .expect("the kernel's order")
        .split(',')
        .filter(|module| *module != EARLY)
        .collect();
    assert_eq!(
        probe.get("started").copied(),
        Some(format!("{EARLY},capability,{},{LAST}", named.join(",")).as_str()),
        "{said}"
    );
    // `SELinux` answers for the process, with the kernel's initial context:
    // no policy is loaded.
    assert_eq!(probe.get("context"), Some(&"kernel"), "{said}");
    assert_eq!(
        probe.get("selinux"),
        Some(&"SELinux:  Initializing."),
        "{said}"
    );

    // An image's own line: the kernel's order as Debian built it, of which
    // `AppArmor` is the exclusive module started -- `SELinux`, named after
    // it, is not -- and answers for the process, which no profile confines.
    let said = busybox_guest_said(&parts, &at.join("shipped"), GUEST, Vec::new(), &line);
    let probe = reported(&said);
    assert_eq!(probe.get("started"), Some(&SHIPPED), "{said}");
    assert_eq!(probe.get("context"), Some(&"unconfined"), "{said}");
    assert_eq!(
        probe.get("apparmor"),
        Some(&"AppArmor: AppArmor initialized"),
        "{said}"
    );
}
