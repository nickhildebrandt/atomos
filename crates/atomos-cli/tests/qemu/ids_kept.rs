// SPDX-License-Identifier: Apache-2.0

//! A person's numbers are their entry's alone (Q-125, amended 2026-12-24;
//! roadmap M4.190): a person added whose name leads to another's id is
//! refused until written apart, and the files the first one keeps on a disk
//! that outlives the image stay theirs, and closed to the newcomer. And no
//! start gives a home's top to anybody: whoever made the filesystem gave it
//! once, and a top another's stays another's -- the claim of the home fails,
//! and the person opens nothing of it (§11e).

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{self, Machine, asked, booted_from, card, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{build_from, enrolled_firmware, its_raw_disk, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in_as};
use crate::acceptance::vm::{changed_in_its_project, filesystem, root_logs_in};
use crate::common::fixtures::edited;

/// ada's home, a filesystem of its own found by its label: what outlives
/// every image the machine is built anew with.
const HOME: &str = "\nmounts:\n  - path: /home/ada\n    label: atomos-home\n";

/// A person whose name leads to ada's id, 36398, and comes before hers by
/// name: given the next free id in the order of the names, as ids were
/// until 2026-12-24, aabdo took 36398 and ada's files with it.
const NEWCOMER: &str = "  - name: aabdo\n    shell: /bin/bash\n    service: false\n";

/// The id written apart for [`NEWCOMER`]: the one the refusal proposes.
const APART: &str = "    uid: 36399\n";

/// An id no account of the machine has, its home's top given to it while
/// the machine was off: as a disk would come whose top another's files are
/// under.
const ANOTHER: &str = "4242";

/// The claim of ada's home.
const HOME_CLAIM: &str = "mounts:home/home/ada";

#[test]
fn a_person_added_whose_name_leads_to_another_s_id_leaves_the_first_one_s_files_theirs() {
    let at = workspace();
    // Made by whoever makes it, and given to ada then, once: no start of
    // the machine gives its top to anybody.
    let home = filesystem(
        &at,
        "home.img",
        &[
            "/usr/sbin/mkfs.ext4",
            "-q",
            "-L",
            "atomos-home",
            "-E",
            "root_owner=36398:36398,root_perms=0700",
        ],
    );
    // Each version a build of its own, each in a project of its own: what
    // outlives them is the home alone. Root logs in by the key its build
    // makes; ada's own is the fixture's, which nobody uses.
    let (before, after) = (at.join("before"), at.join("after"));
    let machine = changed_in_its_project(&before, BOUNDED_CONFIGURATION, |fixture| {
        format!("{fixture}{HOME}")
    });
    build_from(&before, &machine.display().to_string());
    its_raw_disk(&before);
    let kept = started_with_its_home(&before, &home, true, |port, key| {
        let (written, said) = logged_in_as(
            "root",
            port,
            key,
            "runuser -u ada -- sh -c 'echo kept > /home/ada/kept' && stat -c %u /home/ada/kept \
             && id -u ada",
        );
        assert!(written, "ada's file was not written: {said}");
        said
    });
    let ids: Vec<&str> = kept.split_whitespace().collect();
    assert_eq!(ids, ["36398", "36398"], "ada's file is hers: {kept}");

    // The newcomer, as anybody would add them: refused, naming both and a
    // free id, before anything is built.
    let added = |fixture: String| {
        edited(
            &format!("{fixture}{HOME}"),
            "    service: false\n",
            &format!("    service: false\n{NEWCOMER}"),
        )
    };
    // ada logs in by a key of her own on the later version.
    let ada = key_in(&at);
    let public = std::fs::read_to_string(ada.with_extension("pub")).expect("its public half");
    let machine = changed_in_its_project(&after, BOUNDED_CONFIGURATION, |fixture| {
        added(edited(&fixture, EXAMPLE_KEY, public.trim()))
    });
    let refused = crate::common::atomos(crate::common::released::alone())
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

    // Written apart, built, and started on the same home.
    let written = std::fs::read_to_string(&machine).expect("the machine");
    std::fs::write(
        &machine,
        edited(&written, NEWCOMER, &format!("{NEWCOMER}{APART}")),
    )
    .expect("the machine, the person written apart");
    build_from(&after, &machine.display().to_string());
    its_raw_disk(&after);
    let asked = started_with_its_home(&after, &home, true, |port, key| {
        let (read, said) = logged_in_as(
            "root",
            port,
            key,
            "stat -c %u /home/ada/kept && id -u ada && id -u aabdo && \
             if setpriv --reuid=aabdo --regid=aabdo --clear-groups cat /home/ada/kept 2>&1; \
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
            "cat: /home/ada/kept: Permission denied",
            "closed"
        ],
        "ada's file is still hers, and closed to the newcomer: {asked}"
    );

    another_s_top_stays_another_s(&after, &home, &ada);
}

/// The top of `home` given to another id while the machine is off, and the
/// version built in `after` started again: nothing gives it back, the claim
/// of the home fails, and ada -- who logs in by `ada`'s key -- opens nothing
/// of it.
fn another_s_top_stays_another_s(after: &Path, home: &Path, ada: &Path) {
    for field in ["uid", "gid"] {
        let given = atomos_testkit::run::command("/usr/sbin/debugfs")
            .args(["-w", "-R", &format!("set_inode_field / {field} {ANOTHER}")])
            .arg(home)
            .output()
            .expect("debugfs runs");
        assert!(
            given.status.success(),
            "{}",
            String::from_utf8_lossy(&given.stderr)
        );
    }
    let (asked, login) = started_with_its_home(after, home, false, |port, key| {
        let (read, said) = logged_in_as(
            "root",
            port,
            key,
            "stat -c '%u %g %a' /home/ada && \
             if runuser -u ada -- cat /home/ada/kept 2>&1; then echo opened; else echo closed; fi",
        );
        assert!(read, "the third start could not be asked: {said}");
        let login = logged_in_as("ada", port, ada, "pwd; id -u");
        (said, login)
    });
    let lines: Vec<&str> = asked.lines().map(str::trim).collect();
    assert_eq!(
        lines,
        [
            "4242 4242 700",
            "cat: /home/ada/kept: Permission denied",
            "closed"
        ],
        "the top is another's still, and closed to ada: {asked}"
    );
    // The login does not refuse: OpenSSH says to her that it could not
    // enter the home, and starts her in `/` (session.c), with her own id.
    let (logged, said) = login;
    let said_lines: Vec<&str> = said.lines().map(str::trim).collect();
    assert!(
        logged
            && said.contains("Could not chdir to home directory /home/ada: Permission denied")
            && said_lines.contains(&"/")
            && said_lines.contains(&"36398"),
        "ada's login, her home's top another's: {said}"
    );
}

/// A key pair made in `at`, by `ssh-keygen`: the private half's path.
fn key_in(at: &Path) -> PathBuf {
    let key = at.join("ada-key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "ada@ids-kept", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    key
}

/// The machine built in `at` started from its disk with `home` beside it,
/// once every claim it makes held -- the one of the home failed, where it is
/// not `ada_s` -- and root logs in: what `asked_of` says of it, given the
/// port its SSH is reached at and root's key; then powered off.
fn started_with_its_home<T>(
    at: &Path,
    home: &Path,
    ada_s: bool,
    asked_of: impl FnOnce(u16, &Path) -> T,
) -> T {
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                memory: machine::mebibytes(1024),
                disks: vec![
                    booted_from(&started_from(at)),
                    qemu::beside(home, Bus::Virtio, 0),
                ],
                cards: vec![card("52:54:00:00:04:02", Some(0x10), network)],
                ports: vec![asked(at)],
                ..described(at)
            },
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    let held = if ada_s { "ok" } else { "failed" };
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with(&format!("TESTD {held} {HOME_CLAIM} "))),
        "the claim of ada's home was not {held} on the start of {}:\n{}",
        at.display(),
        tail(&said)
    );
    let failing: &[(&str, &str)] = if ada_s {
        &[]
    } else {
        &[(
            HOME_CLAIM,
            "its top given to another id while the machine was off",
        )]
    };
    every_claim_it_makes_about_itself(&said, failing, 20);
    let key = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &key);
    let answer = asked_of(port, &key);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    answer
}
