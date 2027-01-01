// SPDX-License-Identifier: Apache-2.0

//! What a machine built from a file is asked.

use atomos_config::expectations::{Breaker, Expectation, derive};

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

/// The script a breaker of `claim` breaks it with.
pub(crate) fn breaks(claim: &Expectation) -> &str {
    match &claim.breaker {
        Breaker::Commands { breaks, .. } => breaks,
        other => panic!("{}: {other:?}", claim.id),
    }
}
