// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: the work every decode spends (decision 0254, REQ-PDF-18),
// which replaces hayro-jpeg2000's `cancel` module.

//! The work units a decode spends as it computes: one unit per 1,024
//! samples a pass computes, and at least one per row, per code-block, per
//! packet, per tile-part and per tile, spent before the work it pays for
//! ([`spend`], [`spend_rows`]). The lists a decode grows hold their bytes
//! of the same budget as [`atomos_budget::HeldVec`]s.

use atomos_budget::Budget;

use crate::Error;

/// The samples one work unit pays for.
const SAMPLES_PER_UNIT: u64 = 1_024;

/// `count` as a `u64`; a `usize` fits on every target atomos builds for.
pub(crate) fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Spends the work of `samples` samples: one unit per 1,024, at least one.
///
/// # Errors
///
/// [`Error::Stopped`] when the budget refuses the work or the request is
/// stale.
pub(crate) fn spend(budget: &Budget, samples: u64) -> Result<(), Error> {
    budget.spend((samples / SAMPLES_PER_UNIT).max(1))?;
    Ok(())
}

/// Spends the work of `rows` rows of `width` samples: one unit per 1,024
/// samples of a row, at least one a row.
///
/// # Errors
///
/// [`Error::Stopped`] as [`spend`] stops.
pub(crate) fn spend_rows(budget: &Budget, width: u64, rows: u64) -> Result<(), Error> {
    let per_row = (width / SAMPLES_PER_UNIT).max(1);
    budget.spend(per_row.saturating_mul(rows))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::{spend, spend_rows};

    /// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
    /// (One unit per 1,024 samples, at least one; for rows, one at least
    /// a row.)
    #[test]
    fn rows_spend_a_unit_per_1024_samples_and_one_at_least() {
        let budget = Budget::new(Limits::UNLIMITED);
        spend_rows(&budget, 1, 3).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 3);
        spend_rows(&budget, 2_048, 2).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 7);
        spend(&budget, 1_023).expect("unlimited");
        spend(&budget, 3_072).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 11);
    }
}
