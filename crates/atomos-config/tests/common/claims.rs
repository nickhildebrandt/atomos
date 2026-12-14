// SPDX-License-Identifier: Apache-2.0

//! What a machine built from a file is asked.

use atomos_config::expectations::{Expectation, derive};
use atomos_config::read;

/// Every claim a machine built from `source` is asked.
pub(crate) fn claims(source: &str) -> Vec<Expectation> {
    derive(
        &read("gw.yaml", source)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error))),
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
