// SPDX-License-Identifier: Apache-2.0

//! A test's steps (decision 0277 §3, roadmap M3.152) end to end: each test
//! of steps taken in a world of its own, its checks asked once, each act
//! done and the machine settled after it -- every derived claim that held
//! asked again until it holds again, after a reboot from the machine's
//! first round of the new boot -- and a machine that does not settle
//! failing the act at the bound, naming the claim that did not hold again;
//! the worlds beside each other, as many at once as the host holds.

use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    FIREWALL_ANSWERS, atomos_test_told, broken_because, held_when_first_told, prober,
};
use crate::acceptance::vm::changed_in_its_project;

/// A virtual machine with two services of its operator's and tests of
/// steps: one seeded, restarted and its lease's server taken away; two
/// writing one file each.
const STEPPED: &str = "data/machines/stepped/stepped.atomos.yaml";

/// The tests of [`STEPPED`], each with how many steps it has.
const TESTS: [(&str, usize); 3] = [
    ("a-seed-is-answered-after-a-restart", 5),
    ("the-first-sees-its-own-line-alone", 2),
    ("the-second-sees-its-own-line-alone", 2),
];

/// The machines `atomos test` boots for [`STEPPED`]: the machine, its
/// project's Management Plane (`plane: stepped`), so held to the plane's
/// floor, and the prober beside it.
fn the_plane_and_its_prober() -> Machines {
    super::the_plane().and(prober())
}

/// The machines `atomos test` boots for [`STEPPED`] at once at the most
/// where `worlds` tests of steps take a world each: the plane and its
/// prober ([`the_plane_and_its_prober`]) of each world, all beside each
/// other where the host holds them (REQ-TEST-876); the main world's ended
/// before the first of them starts.
fn the_worlds_of(worlds: usize) -> Machines {
    (1..worlds).fold(the_plane_and_its_prober(), |all, _| {
        all.and(the_plane_and_its_prober())
    })
}

#[test]
fn a_test_s_steps_are_taken_in_a_world_of_its_own_each_act_settled_and_its_last_check_broken() {
    // Roadmap M3.152 -- requirement: a test of steps starts from the
    // settled world, its own; a check is asked once, an act is done and the
    // machine settled after it before the next step is asked; tests that
    // write one file see only their own write; and a breaking run breaks a
    // test of steps by breaking its last check. Technique: an end-to-end
    // test of `atomos test` on a machine built for it. Oracles: each step's
    // and each test's own line, told and counted as it is answered; the
    // prober's answer of the service's port after the restart and after
    // DHCP came back; the shell's `test` of the shared file's whole content
    // in each world; and the breaking run's line of the seed's test.
    let _machines = qemu::declared(the_worlds_of(TESTS.len()));
    let at = workspace();
    let configuration = changed_in_its_project(&at, STEPPED, |fixture| fixture);
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &["--unbroken", FIREWALL_ANSWERS, "--leave-out", "disturbing"],
        &[],
    );
    assert!(
        passed,
        "the stepped machine's claims did not all hold:\n{said}"
    );
    for (test, steps) in TESTS {
        assert!(
            said.contains(&format!("Take tests:{test} in a world of its own")),
            "{test} had no world of its own:\n{said}"
        );
        assert_eq!(
            held_when_first_told(&said, &format!("tests:{test}")),
            1,
            "{test}:\n{said}"
        );
        for step in 1..=steps {
            assert_eq!(
                held_when_first_told(&said, &format!("tests:{test}/{step}")),
                1,
                "{test}/{step}:\n{said}"
            );
        }
    }
    // The worlds beside each other, as many at once as the host held; the
    // two tests that write one file each still saw their own line alone.
    let tests = TESTS.map(|(test, _)| format!("tests:{test}"));
    worlds_beside_each_other(&said, &tests.each_ref().map(String::as_str));
    // The service answered from the network after its restart, and after
    // DHCP was taken away and came back: the act settled, then the check.
    assert!(said.contains("tests.steps.latency"), "{said}");
    // Broken by its last check, the seed moved aside: it failed, and held
    // again once mended.
    let broken = broken_because(&said, "tests:a-seed-is-answered-after-a-restart");
    assert_eq!(broken.len(), 1, "{said}");
    assert!(
        broken[0].contains("its last check, tests:a-seed-is-answered-after-a-restart/5"),
        "{broken:?}"
    );
}

#[test]
fn a_machine_that_does_not_settle_after_a_step_fails_it_naming_the_claim_that_did_not_hold_again() {
    // Roadmap M3.152, F2 (b) -- requirement: after an act the machine's
    // derived claims are asked again until they hold, five minutes at most;
    // one that does not hold by then fails the act, naming it, and ends the
    // test. Technique: an end-to-end test of `atomos test` whose test stops
    // a service of the machine's and never starts it again. Oracle: the
    // derivation's claim that the service runs, which can never hold again,
    // named in the failed step's reason; and the step after it, not asked.
    let _machines = qemu::declared(the_plane_and_its_prober());
    let at = workspace();
    let configuration = changed_in_its_project(&at, STEPPED, |fixture| {
        let (head, _) = fixture.split_once("tests:\n").expect("the fixture's tests");
        format!(
            "{head}tests:\n  - name: the-spare-is-stopped-for-good\n    steps:\n      - command: \
             [/usr/bin/systemctl, stop, spare.service]\n      - unit: spare.service\n        \
             holds: false\nkeyboard: us\nlocale: C.UTF-8\n"
        )
    });
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &["--leave-out", "breaking", "--leave-out", "disturbing"],
        &[],
    );
    assert!(!passed, "a machine that never settled passed:\n{said}");
    let collapsed = said.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    for part in [
        "tests:the-spare-is-stopped-for-good/1",
        "the machine did not settle after it within 5 minutes:",
        "services:running/spare",
        "did not hold again",
        "step 1 before it did not hold",
    ] {
        assert!(collapsed.contains(part), "{part}:\n{said}");
    }
    // One world, sized and timed as every run of tests of steps is.
    worlds_beside_each_other(&said, &["tests:the-spare-is-stopped-for-good"]);
}

/// Verifies: REQ-TEST-909. Technique: an end-to-end test of `atomos
/// test` whose test asks a command, reboots the machine and asks its
/// service from the network. Oracle: each step's and the test's own line,
/// the prober's answer of the service's port after the reboot, and the
/// run's note of each settling's first round. Escape: ESC-65.
#[test]
fn the_round_after_a_step_s_reboot_is_waited_for_as_the_first_round_of_a_boot() {
    // A test of steps that reboots its machine holds, the settling after
    // the reboot beginning with the machine's first round of the new boot,
    // waited for a first round's fifteen minutes as the main world's is,
    // even where a command's settling before it took the world's first
    // boot (rebootsettles, realuse-r11 story 7). Both settlings begin with
    // the first round of a boot, as a world held to the main world's
    // record asks none as its machine starts (docs/boot/testd.md,
    // `atomos.unasked`). The machine has no pool, so nothing it wrote
    // outlives the reboot.
    let _machines = qemu::declared(the_plane_and_its_prober());
    let at = workspace();
    let configuration = changed_in_its_project(&at, STEPPED, |fixture| {
        let (head, _) = fixture.split_once("tests:\n").expect("the fixture's tests");
        format!(
            "{head}tests:\n  - name: the-service-answers-after-a-reboot\n    steps:\n      - \
             command: [/usr/bin/systemctl, is-active, --quiet, answers.service]\n      - \
             disturb: reboot\n      - latency: tcp/8080\n        within: 1s\n        from: \
             lan\nkeyboard: us\nlocale: C.UTF-8\n"
        )
    });
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &["--leave-out", "breaking", "--leave-out", "disturbing"],
        &[],
    );
    assert!(passed, "the reboot's test did not hold:\n{said}");
    let test = "tests:the-service-answers-after-a-reboot";
    assert_eq!(held_when_first_told(&said, test), 1, "{test}:\n{said}");
    for step in 1..=3 {
        assert_eq!(
            held_when_first_told(&said, &format!("{test}/{step}")),
            1,
            "{test}/{step}:\n{said}"
        );
    }
    // The command's settling and the reboot's each began with the
    // machine's first round of a boot.
    let collapsed = said.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    let first = "the settling after it began with the machines' first round of the boot, waited \
                 for up to 15 min 00 s";
    for step in [1, 2] {
        let note = format!("note: {test}/{step}: {first}");
        assert!(collapsed.contains(&note), "{note}:\n{said}");
    }
    worlds_beside_each_other(&said, &[test]);
}

/// Verifies: REQ-TEST-889, roadmap M0.78 (the review of block longrun,
/// finding 3). Technique: an end-to-end test of `atomos test` whose test's
/// step crashes every service of the machine's own. Oracles: systemd's
/// count of each operator's service started again after it ended unasked
/// (`NRestarts`), which a crash of the services the daemon names leaves at
/// one or more and nothing else in the world of the test does; the step's
/// own line, which holds only where every derived claim that held before
/// it held again in the round after it; and the prober's answer of the
/// service's port after it.
#[test]
fn a_step_crashes_every_service_of_the_machine_s_own_and_the_machine_comes_back() {
    let _machines = qemu::declared(the_plane_and_its_prober());
    let at = workspace();
    let configuration = changed_in_its_project(&at, STEPPED, |fixture| {
        let (head, _) = fixture.split_once("tests:\n").expect("the fixture's tests");
        format!(
            "{head}tests:\n  - name: {CRASHED}\n    steps:\n      - disturb: crash\n      - \
             command: [/bin/sh, -c, 'for unit in answers spare; do test \"$(systemctl show -P \
             NRestarts $unit.service)\" -ge 1 || exit 1; done']\n      - latency: tcp/8080\n        \
             within: 2s\n        from: lan\nkeyboard: us\nlocale: C.UTF-8\n"
        )
    });
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &["--leave-out", "breaking", "--leave-out", "disturbing"],
        &[],
    );
    assert!(
        passed,
        "a machine whose services crashed did not come back:\n{said}"
    );
    let test = format!("tests:{CRASHED}");
    assert!(
        said.contains(&format!("Take {test} in a world of its own")),
        "{said}"
    );
    for step in 1..=3 {
        assert_eq!(
            held_when_first_told(&said, &format!("{test}/{step}")),
            1,
            "{test}/{step}:\n{said}"
        );
    }
    worlds_beside_each_other(&said, &[test.as_str()]);
}

/// The test of steps that crashes the machine's services.
const CRASHED: &str = "every-service-crashed-comes-back";

/// The seconds of a span as `atomos test` says it at the start of `said`
/// -- `12.0 s` or `7 min 05 s` -- and what follows it.
fn seconds_said(said: &str) -> Option<(f64, &str)> {
    let (first, rest) = said.split_once(' ')?;
    if let Some(rest) = rest.strip_prefix('s') {
        return Some((first.parse().ok()?, rest));
    }
    let (seconds, rest) = rest.strip_prefix("min ")?.split_once(' ')?;
    let rest = rest.strip_prefix('s')?;
    let whole = first.parse::<u32>().ok()? * 60 + seconds.parse::<u32>().ok()?;
    Some((f64::from(whole), rest))
}

/// That a run, which said `said`, took the tests of steps `tests` in worlds
/// beside each other, as many at once as the host held (REQ-TEST-876): it
/// said how many and by what, and each world's own time -- and as many
/// worlds began before the first of them ended as it said it would take at
/// once: those of the first wave, read from when each world began and how
/// long it took, not from its start being the first's.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are \
              no tool's output (CONTRIBUTING.md §6b)"
)]
fn worlds_beside_each_other(said: &str, tests: &[&str]) {
    let collapsed = said.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    let worlds = tests.len();
    let plural = if worlds == 1 { "" } else { "s" };
    let sized = format!("note: {worlds} world{plural} of tests of steps, ");
    let at_once = collapsed
        .split_once(&sized)
        .and_then(|(_, rest)| rest.split_once(" at once at the most: the host has "))
        .and_then(|(count, _)| count.parse::<usize>().ok());
    let Some(at_once) = at_once else {
        panic!("no sizing of the worlds:\n{said}");
    };
    // When each world began, from when the first began, and when it ended.
    let spans: Vec<(f64, f64)> = tests
        .iter()
        .map(|test| {
            collapsed
                .split_once(&format!("note: {test}'s world began "))
                .and_then(|(_, rest)| seconds_said(rest))
                .and_then(|(began, rest)| {
                    let (took, _) = seconds_said(rest.strip_prefix(" after the first and took ")?)?;
                    Some((began, began + took))
                })
                .unwrap_or_else(|| panic!("{test}'s world's time was not said:\n{said}"))
        })
        .collect();
    let first_ended = spans
        .iter()
        .map(|(_, ended)| *ended)
        .fold(f64::INFINITY, f64::min);
    let together = spans
        .iter()
        .filter(|(began, _)| *began < first_ended)
        .count();
    assert_eq!(
        together,
        at_once.min(worlds),
        "the worlds that began before the first ended ({spans:?}):\n{said}"
    );
    // What the run said of its worlds, kept in the test's own output as
    // well: a run that passed keeps no workspace, and measurement 0435
    // reads each world's time from here.
    for note in collapsed
        .split("note: ")
        .filter(|note| note.contains("world"))
    {
        eprintln!("note: {}", note.trim_end());
    }
}
