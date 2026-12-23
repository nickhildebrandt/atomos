// SPDX-License-Identifier: Apache-2.0

//! Which claims a round asks: every claim but a test's steps and the steps
//! themselves, which the run asks one by one in the test's own world
//! (decision 0277 §3).

use atomos_test_world::claim::{Check, Claim};

/// Whether `claim` is a test's steps, or one of its steps (decision 0277
/// §3): a claim of kind `steps`, or one whose id is a step's,
/// `tests:<name>/<number>` -- a name holds no `/`. Never asked in a round:
/// the run asks each step by its id, in the test's own world.
pub(crate) fn stepped(claim: &Claim) -> bool {
    matches!(claim.check, Check::Steps(_)) || atomos_test_world::steps::a_step(&claim.id)
}

/// Whether `claim` is a step among a test's steps: one whose id is a step's.
pub(crate) fn a_step(claim: &Claim) -> bool {
    stepped(claim) && !matches!(claim.check, Check::Steps(_))
}

/// `claims` without a test's steps and the steps themselves, which a round
/// leaves to the run ([`stepped`]).
pub(crate) fn in_rounds(claims: &[Claim]) -> Vec<Claim> {
    claims
        .iter()
        .filter(|claim| !stepped(claim))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_test_world::claim::read;

    #[test]
    fn a_test_s_steps_and_each_step_are_left_to_the_run_and_every_other_claim_to_a_round() {
        // Requirement: decision 0277 §3 -- a test's steps are asked one by
        // one by the run, never in a round. Technique: example-based,
        // partitions of the id and the kind; oracle: docs/boot/testd.md's
        // rule (a step's id is tests:<name>/<number>, a name holds no `/`).
        let (claims, unreadable) = read(
            "tests:calibration\t3\ttests.steps:9:5\tsteps\tcheck\tact\n\
             tests:calibration/1\t4\ttests.steps.http:10:9\thttp\tplant\tplant\t\
             https://plant.example/\t200\t10\tGET\t-\t-\t-\n\
             tests:calibration/2\t3\ttests.steps.restart:15:18\trestart\treadings.service\n\
             tests:plain\t3\ttests.unit:20:11\tcommand-succeeds\ttrue\n\
             services:running/a/b\t3\tservices:4\tcommand-succeeds\ttrue\n",
        );
        assert_eq!(unreadable, []);
        let stepped: Vec<(&str, bool, bool)> = claims
            .iter()
            .map(|claim| {
                (
                    claim.id.as_str(),
                    super::stepped(claim),
                    super::a_step(claim),
                )
            })
            .collect();
        assert_eq!(
            stepped,
            [
                ("tests:calibration", true, false),
                ("tests:calibration/1", true, true),
                ("tests:calibration/2", true, true),
                ("tests:plain", false, false),
                ("services:running/a/b", false, false),
            ]
        );
        let rounds: Vec<String> = super::in_rounds(&claims)
            .into_iter()
            .map(|claim| claim.id)
            .collect();
        assert_eq!(rounds, ["tests:plain", "services:running/a/b"]);
    }
}
