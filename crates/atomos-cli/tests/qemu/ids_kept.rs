// SPDX-License-Identifier: Apache-2.0

//! A person's numbers are their entry's alone (Q-125, amended 2026-12-24;
//! roadmap M4.190): a person added whose name leads to another's id is
//! refused until written apart, and the files the first one keeps on a disk
//! that outlives the image stay theirs, and closed to the newcomer.

use std::path::Path;

use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{
    self, Machine, Machines, asked, booted_from, card, described, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{build_from, enrolled_firmware, its_raw_disk, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::login::{BOUNDED_CONFIGURATION, logged_in_as};
use crate::acceptance::vm::{changed_in_its_project, filesystem, root_logs_in};
use crate::common::fixtures::edited;

/// The memory the machine is started with, at each start
/// ([`started_with_its_files`]), in mebibytes: what the test declares it at.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(1024);

/// ada's files, on a filesystem of its own found by its label: what
/// outlives every image the machine is built anew with. Outside her home,
/// which no mount may hold (D-20261229-1348).
const KEPT: &str = "\nmounts:\n  - path: /srv/kept\n    label: atomos-kept\n";

/// A person whose name leads to ada's id, 36398, and comes before hers by
/// name: given the next free id in the order of the names, as ids were
/// until 2026-12-24, aabdo took 36398 and ada's files with it.
const NEWCOMER: &str = "  - name: aabdo\n    shell: /bin/bash\n    service: false\n";

/// The id written apart for [`NEWCOMER`]: the one the refusal proposes.
const APART: &str = "    uid: 36399\n";

/// The claim that her filesystem is mounted.
const KEPT_CLAIM: &str = "mounts:mounted/srv/kept";

#[test]
fn a_person_added_whose_name_leads_to_another_s_id_leaves_the_first_one_s_files_theirs() {
    // Started twice, the first let go of before the second starts.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    // Made by whoever makes it, and given to ada then.
    let kept = filesystem(
        &at,
        "kept.img",
        &[
            "/usr/sbin/mkfs.ext4",
            "-q",
            "-L",
            "atomos-kept",
            "-E",
            "root_owner=36398:36398,root_perms=0700",
        ],
    );
    // Each version a build of its own, each in a project of its own: what
    // outlives them is her filesystem alone. Root logs in by the key its build
    // makes; ada's own is the fixture's, which nobody uses.
    let (before, after) = (at.join("before"), at.join("after"));
    let machine = changed_in_its_project(&before, BOUNDED_CONFIGURATION, |fixture| {
        format!("{fixture}{KEPT}")
    });
    build_from(&before, &machine.display().to_string());
    its_raw_disk(&before);
    let written = started_with_its_files(&before, &kept, |port, key| {
        let (written, said) = logged_in_as(
            "root",
            port,
            key,
            "runuser -u ada -- sh -c 'echo kept > /srv/kept/kept' && stat -c %u /srv/kept/kept \
             && id -u ada",
        );
        assert!(written, "ada's file was not written: {said}");
        said
    });
    let ids: Vec<&str> = written.split_whitespace().collect();
    assert_eq!(ids, ["36398", "36398"], "ada's file is hers: {written}");

    // The newcomer, as anybody would add them: refused, naming both and a
    // free id, before anything is built.
    let added = |fixture: String| {
        edited(
            &format!("{fixture}{KEPT}"),
            "    service: false\n",
            &format!("    service: false\n{NEWCOMER}"),
        )
    };
    let machine = changed_in_its_project(&after, BOUNDED_CONFIGURATION, added);
    let refused = crate::common::atomos()
        .args(["validate".as_ref(), after.as_os_str()])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && said.contains("\"ada\" and \"aabdo\" would both have the id 36398")
            && said.contains("`uid: 36399` is free"),
        "{said}"
    );

    // Written apart, built, and started on the same filesystem.
    let written = std::fs::read_to_string(&machine).expect("the machine");
    std::fs::write(
        &machine,
        edited(&written, NEWCOMER, &format!("{NEWCOMER}{APART}")),
    )
    .expect("the machine, the person written apart");
    build_from(&after, &machine.display().to_string());
    its_raw_disk(&after);
    let asked = started_with_its_files(&after, &kept, |port, key| {
        let (read, said) = logged_in_as(
            "root",
            port,
            key,
            "stat -c %u /srv/kept/kept && id -u ada && id -u aabdo && \
             if setpriv --reuid=aabdo --regid=aabdo --clear-groups cat /srv/kept/kept 2>&1; \
             then echo opened; else echo closed; fi",
        );
        assert!(read, "the second start could not be asked: {said}");
        said
    });
    let lines: Vec<&str> = asked.lines().map(str::trim).collect();
    assert_eq!(
        lines,
        [
            "36398",
            "36398",
            "36399",
            "cat: /srv/kept/kept: Permission denied",
            "closed"
        ],
        "ada's file is still hers, and closed to the newcomer: {asked}"
    );
}

/// The machine built in `at` started from its disk with `kept` beside it,
/// once every claim it makes held -- the one of its mount among them -- and
/// root logs in: what `asked_of` says of it, given the port its SSH is
/// reached at and root's key; then powered off.
fn started_with_its_files<T>(at: &Path, kept: &Path, asked_of: impl FnOnce(u16, &Path) -> T) -> T {
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![
                    booted_from(&started_from(at)),
                    qemu::beside(kept, Bus::Virtio, 0),
                ],
                cards: vec![card("52:54:00:00:04:02", Some(0x10), network)],
                ports: vec![asked(at)],
                ..described(at)
            },
        )
    });
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with(&format!("TESTD ok {KEPT_CLAIM} "))),
        "the claim of ada's filesystem did not hold on the start of {}:\n{}",
        at.display(),
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 20);
    let key = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &key);
    let answer = asked_of(port, &key);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    answer
}
