// SPDX-License-Identifier: Apache-2.0

//! A test image whose kernel starts `SELinux` in `AppArmor`'s place, booted
//! whole with the base policy (roadmap M24.103, M4.327; the brief
//! selinuxbase1, its addendum of 2026-12-30): the bounded machine's test
//! image made with `ExclusiveModule::Selinux`, so that the word
//! `atomos_image_names::SELINUX_FIRST` goes from the fitting into the test
//! UKI's signed line, is held there by `atomos-init` (decision 0102) and
//! read by the kernel; the policy laid over its root by the test's layer,
//! loaded by PID 1 before any unit -- systemd says so -- and PID 1 in
//! `init_t` from that load on, by the initial identifier `init` and the
//! capability `userspace_initial_context` (selinuxhardening §3 N5). Every
//! file system the machine mounts is one the base labels, its root of the
//! base's type for it, and nothing is refused that the kernel enforces: the
//! harness's judge of the kernel's records, read from the journal as the
//! console interleaves them, fails the test at a denial the kernel
//! enforced, as at `AppArmor`'s. Every process of the boot runs in
//! `kernel_t` or `init_t`, both permissive in the test's policy (below), so
//! that judge holds only what no domain asks -- a file's
//! `filesystem associate` above all, which the base grants -- and the
//! denials of the domains are recorded and let through; that the base boots
//! without denials, its domains enforcing, is 05-selinuxbase2's. The claims
//! that read `AppArmor`, which is not running, are left out (Q-187), among
//! them `hardening:nothing_refused`, which reads its audit mode; the daemon
//! answers every other.
//!
//! The breaker: the same policy without `userspace_initial_context`, and
//! PID 1 is in `kernel_t` after the load -- the kernel's context, which
//! systemd's `setcon` to the label it computes for itself keeps, as no
//! transition names another. That `setcon` asks `setcurrent` and
//! `dyntransition` in both cases, which `kernel_t` and `init_t`, both
//! permissive here, record and let through: the brief's refused
//! `dyntransition` is no breaker while they are permissive, and the premise
//! of selinuxhardening's N5, that PID 1 needs neither, does not hold for
//! systemd, which asks them whether or not its label changes (put to
//! 05-selinuxbase2 and 08-selinuxinvariants; the coordinator's ruling of
//! 2026-12-31 on the review's decision 2).
//!
//! **The policy is the base as the oracle compiled it, with three changes
//! of the test's own** (`tests/common/selinux_first.rs`, which says them),
//! its text held by its SHA-256 to the base's print as it is now; a test of
//! its own target holds that in every stage, without booting a machine
//! (`tests/selinux_first.rs`).

use std::path::Path;

use atomos_qemu::machine;
use atomos_selinux_compiler::base::file_systems;
use atomos_testkit::qemu::{Machine, Said, asked, booted_from, card, described, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, left_out_of, tail,
};
use crate::acceptance::building::{
    build_from, enrolled_firmware, its_raw_disk, laying_selinux_first, on_what_it_needs, output,
    started_from,
};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::login::{BOUNDED_CONFIGURATION, logged_in_as};
use crate::acceptance::vm::changed_in_its_project;
use crate::common::selinux_first::the_policy_laid;

/// Why the machine is judged by its journal: every process is in a
/// permissive domain, and the records of what the policy would refuse come
/// faster than the console keeps each on a line of its own.
const BY_THE_JOURNAL: &str = "a boot with every process in a permissive domain, whose records \
                              the console cannot keep each on a line of its own";

/// The claims a machine without `AppArmor` cannot hold, left out of its
/// run, each with why.
const WITHOUT_APPARMOR: [(&str, &str); 2] = [
    (
        "hardening:apparmor/",
        "SELinux is the exclusive security module started in AppArmor's place: AppArmor is \
         not running",
    ),
    (
        "hardening:nothing_refused",
        "it reads AppArmor's audit mode, which the kernel refuses to say while AppArmor is not \
         running (security/apparmor/lsm.c, param_get_audit); the harness's judge of the \
         journal reads the kernel's records of the boot in its place",
    ),
];

/// What a root login on the machine says of it, a line each: the security
/// modules the kernel started, PID 1's context, whether `SELinux`
/// enforces, and the file system, place and context of each place
/// something is mounted on -- the last mounted there, which is what a path
/// reaches.
const ASKED: &str = "echo \"lsm $(cat /sys/kernel/security/lsm)\"; \
                     echo \"pid1 $(tr -d '\\000' < /proc/1/attr/current)\"; \
                     echo \"enforce $(cat /sys/fs/selinux/enforce)\"; \
                     awk '{for (i = 7; i <= NF; i++) if ($i == \"-\") top[$5] = $(i + 1)} \
                     END {for (place in top) print top[place], place}' \
                     /proc/self/mountinfo | sort | while read -r kind place; do \
                     echo \"mount $kind $place $(stat -c %C \"$place\")\"; done";

/// The bounded machine built in `at` of the configuration at
/// `configuration`, its test image made with `SELinux` first and the case
/// `case`'s policy laid, started in `workspace` with the claims that read
/// `AppArmor` left out; what it said to its daemon's summary, and what a
/// root login says of it, a line each.
fn started_selinux_first(
    (at, configuration): (&Path, &Path),
    workspace: &Path,
    case: &str,
) -> (Said, Vec<String>) {
    laying_selinux_first(at, configuration, &the_policy_laid(case));
    let image = std::fs::read(output(at, "efi")).expect("the UKI the build wrote");
    let left = workspace.join("left-out.credential");
    left_out_of(&image, &WITHOUT_APPARMOR, &left);
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), workspace),
            workspace,
            &on_what_it_needs(
                at,
                machine::Machine {
                    memory: machine::mebibytes(1024),
                    disks: vec![booted_from(&started_from(at))],
                    cards: vec![card("52:54:00:00:04:02", Some(0x10), network)],
                    ports: vec![asked(workspace)],
                    credentials: vec![machine::Credential::File(left.clone())],
                    ..described(workspace)
                },
            ),
        )
    });
    machine.judged_by_its_journal(BY_THE_JOURNAL);
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 1);
    let (logged, told) = logged_in_as("root", port, &at.join("keys/ssh-root"), ASKED);
    assert!(logged, "root did not log in: {told}");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    (said, told.lines().map(str::to_owned).collect())
}

/// Whether `mount`, a file system's kind, its place and its root's
/// context, is of a file system the base labels, its root of the base's
/// type for it -- or `file_t` on one that stores labels, where the root
/// carries none, and on the root's overlay its upper layer's type, which
/// the root directory is read from.
fn labelled_as_the_base_says(mount: &str) -> bool {
    let mut words = mount.split(' ');
    let (Some(kind), Some(_), Some(context), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return false;
    };
    let labelled = |of: &str| context == format!("system_u:object_r:{of}:s0");
    file_systems::FILE_SYSTEMS
        .iter()
        .find(|system| system.name == kind)
        .is_some_and(|system| {
            let (root, upper) = file_systems::ROOT_S_UPPER;
            labelled(system.kind)
                || (system.stores_labels() && labelled("file_t"))
                || (system.kind == root && labelled(upper))
        })
}

/// What a line of `told` that begins `key` says after it.
fn told_of<'a>(told: &'a [String], key: &str) -> Vec<&'a str> {
    told.iter()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        .collect()
}

/// Verifies: M24.103, M4.327, REQ-TESTIMAGE-15. Technique: scenario, and a
/// breaker. Oracle: the kernel's list of the modules it started, PID 1's
/// context as the kernel says it, systemd's own line of the load, and the
/// file systems' labels as the kernel gives them.
///
/// The bounded machine's test image with `SELinux` first and the base:
/// `SELinux` started in `AppArmor`'s place, the policy loaded before any
/// unit and enforced, PID 1 in `init_t`, every file system mounted one the
/// base labels, its root of the type the base gives it, and nothing
/// refused that the kernel enforces, every domain of the boot permissive
/// in the test's policy. The breaker: without `userspace_initial_context`,
/// PID 1 is in `kernel_t`.
#[test]
fn a_test_image_with_selinux_first_loads_the_base_and_pid_1_runs_in_init_t() {
    let at = workspace();
    let configuration = changed_in_its_project(&at, BOUNDED_CONFIGURATION, |fixture| fixture);
    build_from(&at, &configuration.display().to_string());
    its_raw_disk(&at);

    let (said, told) = started_selinux_first((&at, &configuration), &at, "booted");
    let lsm = told_of(&told, "lsm");
    assert!(
        lsm.iter()
            .any(|list| list.split(',').any(|module| module == "selinux")
                && !list.split(',').any(|module| module == "apparmor")),
        "SELinux is not the exclusive module started: {told:?}"
    );
    assert!(
        said.contains("systemd[1]: Successfully loaded SELinux policy in"),
        "systemd did not say it loaded the policy:\n{}",
        tail(&said)
    );
    assert_eq!(told_of(&told, "pid1"), ["system_u:system_r:init_t:s0"]);
    assert_eq!(told_of(&told, "enforce"), ["1"]);
    let mounts = told_of(&told, "mount");
    assert_ne!(mounts.len(), 0, "no mount said: {told:?}");
    let mislabelled: Vec<&str> = mounts
        .into_iter()
        .filter(|mount| !labelled_as_the_base_says(mount))
        .collect();
    assert!(
        mislabelled.is_empty(),
        "mounts the base does not label, or labelled otherwise: {mislabelled:#?}"
    );

    // The breaker: without the capability, PID 1 stays in the kernel's
    // domain after the load.
    let breaker = at.join("without-initial-context");
    std::fs::create_dir_all(&breaker).expect("a directory for the breaker's machine");
    let (_, told) =
        started_selinux_first((&at, &configuration), &breaker, "without-initial-context");
    assert_eq!(told_of(&told, "pid1"), ["system_u:system_r:kernel_t:s0"]);
}
