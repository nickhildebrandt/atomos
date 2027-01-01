// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The work units a decode spends as it computes: one unit per 1,024
//! samples a pass computes or nodes of a tag tree it builds, a row of a
//! pass counted as [`ROW_SAMPLES`] samples more, and at least one per pass,
//! per code-block, per tag tree, per packet, per tile-part and per tile,
//! spent before the work it pays for ([`spend`], [`spend_rows`]). The lists
//! a decode grows hold their bytes of the same budget as
//! [`atomos_budget::HeldVec`]s.

use atomos_budget::Budget;

use crate::Error;

/// The samples one work unit pays for.
const SAMPLES_PER_UNIT: u64 = 1_024;

/// The samples a row's own work in a pass is counted as, beside its
/// samples: its setup, priced as the PDF image codecs price a row
/// (`atomos-pdf-image`'s `ROW_SAMPLES`, from atomos-jbig2's measured row).
/// A row of one sample once cost a whole unit, so a tall image one sample
/// wide spent a unit a row in each pass for a few nanoseconds of work
/// (archreview-r184 Q2-7).
const ROW_SAMPLES: u64 = 16;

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

/// Spends the work of a pass over `rows` rows of `width` samples: one
/// unit per 1,024 of their samples, each row counted as [`ROW_SAMPLES`]
/// samples more, and one at least.
///
/// # Errors
///
/// [`Error::Stopped`] as [`spend`] stops.
pub(crate) fn spend_rows(budget: &Budget, width: u64, rows: u64) -> Result<(), Error> {
    spend(
        budget,
        width.saturating_add(ROW_SAMPLES).saturating_mul(rows),
    )
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::{spend, spend_rows};

    /// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
    /// (One unit per 1,024 samples, at least one; a row counted as 16
    /// samples more: three rows of one sample are one unit, 2,048 rows of
    /// one sample 34 -- not a unit a row --, and two rows of 2,048 four.)
    #[test]
    fn rows_spend_a_unit_per_1024_samples_and_one_at_least() {
        let budget = Budget::new(Limits::UNLIMITED);
        spend_rows(&budget, 1, 3).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 1);
        spend_rows(&budget, 1, 2_048).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 35);
        spend_rows(&budget, 2_048, 2).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 39);
        spend(&budget, 1_023).expect("unlimited");
        spend(&budget, 3_072).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 43);
    }
}
