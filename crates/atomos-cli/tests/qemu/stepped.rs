// SPDX-License-Identifier: Apache-2.0

//! A test's steps (decision 0277 §3, roadmap M3.152) end to end: each test
//! of steps taken in a world of its own, its checks asked once, each act
//! done and the machine settled after it -- every derived claim that held
//! asked again until it holds again -- and a machine that does not settle
//! failing the act at the bound, naming the claim that did not hold again;
//! the worlds beside each other, as many at once as the host holds.

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::{
    FIREWALL_ANSWERS, atomos_test_told, broken_because, held_when_first_told,
};
use crate::acceptance::threats::worlds_beside_each_other;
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
    let collapsed = said.split_whitespace().collect::<Vec<_>>().join(" ");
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
