// SPDX-License-Identifier: Apache-2.0

//! A developer's program as realuse-r4 saw it misbehave, booted: a service
//! that its manager starts again every three seconds is not steady, one
//! that listens on another port than `speaks` says does not listen there,
//! and one that ends at its start does not run -- each failure saying why
//! in the program's own words -- while the right program holds all three
//! claims through the whole run (REQ-SERVICES-35 to 37).

use atomos_testkit::qemu::{self, workspace};

use crate::acceptance::atomos_test::{a_boot_of_atomos_test, atomos_test_told, broken_because};
use crate::acceptance::vm::changed_in_its_project;

/// A virtual machine with the developer's program in four forms, a service
/// each: `greeter` right, `crashing` ending three seconds after each start,
/// `unread` ending at its start and `misplaced` listening on 9090.
const WITNESSED: &str = "data/machines/witnessed/witnessed.atomos.yaml";

/// Why `said` says `claim` failed, each time it says so: its cross-marked
/// line and the lines its reason is wrapped onto, as one, its spaces
/// collapsed.
fn failed_because(said: &str, claim: &str) -> Vec<String> {
    let marked = format!("\u{2717} {claim} ");
    let mut found = Vec::new();
    let mut lines = said.lines().peekable();
    while let Some(line) = lines.next() {
        if !line.contains(&marked) {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let mut because = line.trim().to_owned();
        while let Some(next) = lines.next_if(|next| {
            let rest = next.trim_start();
            next.len() - rest.len() > indent && !rest.is_empty()
        }) {
            because.push(' ');
            because.push_str(next.trim());
        }
        found.push(
            because
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    found
}

/// That `said` says `claim` failed, every time for each of `parts`.
fn failed_saying(said: &str, claim: &str, parts: &[&str]) {
    let failed = failed_because(said, claim);
    assert!(!failed.is_empty(), "{claim} did not fail:\n{said}");
    for because in &failed {
        for part in parts {
            assert!(because.contains(part), "{claim}: {part}:\n{because}");
        }
    }
}

/// Verifies: REQ-SERVICES-35, REQ-SERVICES-36, REQ-SERVICES-37. Technique:
/// scenario. Oracle: observation. `atomos test` of a machine whose services
/// are the developer's program in the forms the brief saw: the one that
/// ends three seconds after each start -- coreutils' `timeout`, exit
/// status 124 -- fails `services:steady`, naming its restarts, made or
/// about to be, and, in its manager's word of each end, its last exit; the
/// one that listens on 9090 fails `services:listens` naming the port it
/// does listen on beside what `speaks` declares; the one whose
/// configuration is not there fails `services:running` with `cat`'s own
/// sentence. The right program, beside them on the same machine, holds
/// them all.
#[test]
fn a_program_that_restarts_listens_elsewhere_or_ends_at_once_fails_in_its_own_words() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    let at = workspace();
    let configuration = changed_in_its_project(&at, WITNESSED, |fixture| fixture);
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &["--leave-out", "breaking", "--leave-out", "disturbing"],
        &[],
    );
    assert!(!passed, "a program that misbehaves passed:\n{said}");
    failed_saying(
        &said,
        "services:steady/crashing",
        &[
            // Asked while it runs, its restarts made; asked between two runs,
            // the one its manager is about to make (`auto-restart`): the same
            // words of its manager's either way.
            "crashing.service ",
            "started again by its manager",
            // Its manager's word of each end, among what it said last: the
            // unit asked between two runs or during one, its last exit is
            // there either way.
            "status=124",
        ],
    );
    failed_saying(
        &said,
        "services:listens/misplaced/tcp/8083",
        &["misplaced.service listens on tcp/9090; `speaks` declares http/8083"],
    );
    failed_saying(
        &said,
        "services:running/unread",
        &[
            "unread.service is failed",
            "exit status 1",
            "it said last:",
            "/etc/greeter/greeter.toml: No such file or directory",
        ],
    );
    for claim in [
        "services:running/greeter",
        "services:steady/greeter",
        "services:listens/greeter/tcp/8080",
        "tests:greets-in-time",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim} did not hold:\n{said}"
        );
        assert!(
            failed_because(&said, claim).is_empty(),
            "{claim} failed:\n{said}"
        );
    }
}

/// Verifies: REQ-SERVICES-35, REQ-SERVICES-36. Technique: scenario. Oracle:
/// observation. The right program alone, through the whole run -- the steady
/// pass, every disturbance and every claim broken and mended, `steady` by
/// the daemon ending each of its runs a moment after it starts: it is
/// steady and listens where `speaks` says at every ask, and holds every
/// claim.
#[test]
fn the_right_program_is_steady_and_listens_where_it_speaks_through_the_whole_run() {
    let _machines = qemu::declared(a_boot_of_atomos_test());
    let at = workspace();
    let configuration = changed_in_its_project(&at, WITNESSED, |fixture| {
        let (head, rest) = fixture
            .split_once("  - name: crashing\n")
            .expect("the fixture's second service");
        let (_, tail) = rest
            .split_once("\n# The project's test")
            .expect("the fixture's tests");
        format!("{head}\n# The project's test{tail}")
    });
    let (said, passed) = atomos_test_told(&configuration, &at, &[], &[]);
    assert!(passed, "the right program did not hold:\n{said}");
    for claim in [
        "services:running/greeter",
        "services:steady/greeter",
        "services:listens/greeter/tcp/8080",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim} did not hold:\n{said}"
        );
    }
    let broken = broken_because(&said, "services:steady/greeter");
    assert_eq!(broken.len(), 1, "{said}");
    assert!(
        broken[0].contains("greeter.service ")
            && broken[0].contains("started again by its manager"),
        "{broken:?}"
    );
}
