// SPDX-License-Identifier: Apache-2.0

//! What a machine built from a file is asked.

use atomos_config::expectations::{Breaker, CEILING, Expectation, derive};
use atomos_test_answer::Outcome;
use atomos_test_world::claim::Check;

use super::projects::{alone, on};

/// Every claim the machine `gw`, built from its file `source` alone, is
/// asked.
pub(crate) fn claims(source: &str) -> Vec<Expectation> {
    derive(
        &alone(source).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error))),
    )
}

/// Every claim the machine `gw`, built from its file `source` in a project
/// of `blocks`, is asked.
pub(crate) fn claims_on(blocks: &str, source: &str) -> Vec<Expectation> {
    derive(
        &on(blocks, source)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error))),
    )
}

/// Whether `check` holds `unit` under the exposure ceiling its unit file
/// states ([`CEILING`]): the one script of the confined families, `sh -c`
/// run with the unit as its `$0`, which reads the ceiling and hands it
/// `systemd-analyze security` -- the claim's behaviour the crate's own
/// tests hold word for word.
pub(crate) fn held_under_its_ceiling(check: &Check, unit: &str) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        return false;
    };
    matches!(&argv[..], [shell, line, script, named]
        if shell == "sh" && line == "-c" && named == unit
            && script.contains(CEILING) && script.contains("systemd-analyze security"))
}

/// The claim `id` among `claims`.
pub(crate) fn claim<'a>(claims: &'a [Expectation], id: &str) -> &'a Expectation {
    claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| {
            panic!(
                "no claim {id} among {:?}",
                claims.iter().map(|claim| &claim.id).collect::<Vec<_>>()
            )
        })
}

/// The commands a module breaks a claim by, `breaker`, the one that mends
/// it and the outcome its fault makes of the claim (M3.226): the test
/// that asks for them panics where the breaker is no module's commands, or
/// commands that take this server's voter.
pub(crate) fn commands(breaker: &Breaker) -> (&str, &str, Outcome) {
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = breaker
    else {
        panic!("no module's commands: {breaker:?}");
    };
    (breaks, mends, *outcome)
}

/// The script a breaker of `claim` breaks it with.
pub(crate) fn breaks(claim: &Expectation) -> &str {
    commands(&claim.breaker).0
}
