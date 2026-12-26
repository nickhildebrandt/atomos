// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: the fuel of a decode, in place of hayro-jbig2's
// `cancel.rs`, whose work counter checked a cancel flag every 65,536
// units of work and spent nothing.

//! The work a decode spends as it computes (REQ-PDF-18).
//!
//! A JBIG2 stream chooses how often each of the decoder's loops runs: the
//! rows of a region, the symbols of a dictionary, the instances of a text
//! region, the cells of a halftone grid, the segments of a page. A stream
//! of a few hundred bytes can ask for billions of decoded pixels or of
//! placed symbols, each placing a symbol that refines the one before (the
//! class of CVE-2021-30860, FORCEDENTRY, whose exploit computed with the
//! segments of a JBIG2 stream). So every such loop spends work of the
//! decode's budget: one unit per 1,024 pixels it computes, and at least
//! one per row, per symbol, per instance, per cell and per segment. A
//! spend also checks the request's ticket, so a decode for a request gone
//! stale stops at its next row.

use atomos_budget::{Budget, Stop};

/// The pixels one unit of work pays for.
pub(crate) const PIXELS_PER_UNIT: u64 = 1024;

/// The units of work of `pixels` pixels: one per 1,024 started, and at
/// least one.
pub(crate) fn units(pixels: u64) -> u64 {
    pixels.div_ceil(PIXELS_PER_UNIT).max(1)
}

/// Spends the work of `pixels` pixels, at least one unit.
///
/// # Errors
///
/// The budget's [`Stop`] when it refuses the work or the request is stale.
pub(crate) fn spend(budget: &Budget, pixels: u64) -> Result<(), Stop> {
    budget.spend(units(pixels))
}

/// Spends the work of `rows` rows of `width` pixels: each row at least
/// one unit.
///
/// # Errors
///
/// The budget's [`Stop`] when it refuses the work or the request is stale.
pub(crate) fn spend_rows(budget: &Budget, width: u32, rows: u32) -> Result<(), Stop> {
    budget.spend(units(u64::from(width)).saturating_mul(u64::from(rows)))
}

#[cfg(test)]
mod tests {
    use super::units;

    /// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
    /// (No pixel, one, 1,024, 1,025: one unit per 1,024 pixels started,
    /// at least one.)
    #[test]
    fn a_unit_pays_for_up_to_1024_pixels_and_every_spend_costs_one() {
        assert_eq!(units(0), 1);
        assert_eq!(units(1), 1);
        assert_eq!(units(1024), 1);
        assert_eq!(units(1025), 2);
        assert_eq!(units(u64::MAX), u64::MAX.div_ceil(1024));
    }
}
