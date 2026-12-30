// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: the fuel of a decode, in place of hayro-jbig2's
// `cancel.rs`, whose work counter checked a cancel flag every 65,536
// units of work and spent nothing.

//! The work a decode spends as it computes (REQ-PDF-18), priced by time.
//!
//! A JBIG2 stream chooses how often each of the decoder's loops runs: the
//! rows of a region, the symbols of a dictionary, the instances of a text
//! region, the cells of a halftone grid, the segments of a page. A stream
//! of a few hundred bytes can ask for billions of decoded pixels or of
//! placed symbols, each placing a symbol that refines the one before (the
//! class of CVE-2021-30860, FORCEDENTRY, whose exploit computed with the
//! segments of a JBIG2 stream). So every such loop spends work of the
//! decode's budget, and a spend also checks the request's ticket, so a
//! decode for a request gone stale stops within a unit.
//!
//! **The unit is a time.** One unit is the work of decoding
//! [`PIXELS_PER_UNIT`] pixels with the arithmetic decoder, the dearest step
//! per pixel the decoder has, measured on a build VM in the workspace's
//! release profile, its overflow checks on, at 5.5 to 7.8 us. Every other
//! step is priced in such pixels by its own measured time, so that no loop
//! buys more time with a unit than that: a decode of `n` units ends within
//! about `n` times 10 us of such a machine whatever the stream holds, and a
//! cheap step is not charged as a dear one. When every step cost a whole
//! unit at least, one unit bought 0.015 us in a halftone grid's cells and
//! 7.8 us in a generic region: a page other decoders draw in half a second
//! was refused, and a few hundred bytes bought seconds.
//!
//! What a step costs below a unit is carried to the next ([`Fuel`]), so a
//! loop of cheap steps pays for every one of them.

use std::cell::Cell;
use std::ops::Deref;

use atomos_budget::{Budget, Stop};

/// The pixels the arithmetic decoder decodes for one unit of work.
pub(crate) const PIXELS_PER_UNIT: u64 = 1024;

/// What a row costs beyond its pixels: its words and its contexts set up,
/// about 0.1 us (the rows of refinements a few pixels wide, measured at
/// 0.10 to 0.13 us a row).
pub(crate) const ROW: u64 = 16;

/// What a step of a loop over a stream's records costs beyond the pixels
/// it decodes or copies: a text region's instance or strip, a symbol, an
/// export run (a few integers decoded, about 0.1 us).
pub(crate) const STEP: u64 = 16;

/// What a halftone grid's cell costs beyond its pattern's words, and a
/// symbol gathered for a segment: a value read or a place reckoned
/// (measured at 0.015 us a cell).
pub(crate) const CELL: u64 = 2;

/// What a pixel of template 0 whose context is gathered pixel by pixel
/// (its adaptive pixels off their usual places) costs, in pixels: about
/// twice the smaller templates' (measured at 9.6 us a unit when priced as
/// one).
pub(crate) const GATHERED_TEMPLATE0: u64 = 2;

/// What a pixel of the extended template (section 6.2.5.3, its twelve
/// adaptive pixels read one by one) costs, in pixels (measured at 22.6 us
/// a unit when priced as one).
pub(crate) const GATHERED_EXTENDED: u64 = 3;

/// The pixel-equivalents of copying or combining `rows` rows of `width`
/// pixels a word at a time: a word costs about what a decoded pixel does.
pub(crate) fn words(width: u32, rows: u32) -> u64 {
    u64::from(width.div_ceil(32))
        .saturating_add(2)
        .saturating_mul(u64::from(rows))
}

/// The pixel-equivalents of decoding `rows` rows of `width` pixels with the
/// arithmetic decoder, or of filling them from MMR's runs.
pub(crate) fn rows(width: u32, rows: u32) -> u64 {
    u64::from(width)
        .saturating_add(ROW)
        .saturating_mul(u64::from(rows))
}

/// A decode's account of its work: the budget it spends, and what has
/// been charged below a whole unit, carried to the next charge. It derefs
/// to the budget, which the decode's reservations draw on too.
#[derive(Debug)]
pub(crate) struct Fuel<'a> {
    budget: &'a Budget,
    /// Pixel-equivalents charged and not yet spent: fewer than
    /// [`PIXELS_PER_UNIT`].
    owed: Cell<u64>,
}

impl<'a> Fuel<'a> {
    /// The fuel of a decode drawing on `budget`, nothing owed.
    pub(crate) fn new(budget: &'a Budget) -> Self {
        Self {
            budget,
            owed: Cell::new(0),
        }
    }

    /// Charges `pixels` pixel-equivalents of work: the whole units of what
    /// is owed with them are spent, the rest carried.
    ///
    /// # Errors
    ///
    /// The budget's [`Stop`] when it refuses the work or the request is
    /// stale.
    pub(crate) fn charge(&self, pixels: u64) -> Result<(), Stop> {
        let owed = self.owed.get().saturating_add(pixels);
        self.owed.set(owed % PIXELS_PER_UNIT);
        match owed / PIXELS_PER_UNIT {
            0 => Ok(()),
            units => self.budget.spend(units),
        }
    }
}

impl Deref for Fuel<'_> {
    type Target = Budget;

    fn deref(&self) -> &Budget {
        self.budget
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource, Stop};

    use super::{Fuel, PIXELS_PER_UNIT, ROW, rows, words};

    /// Verifies: REQ-PDF-18. Technique: boundary value analysis (charges
    /// that end one pixel short of a unit, on it, and past it). Oracle:
    /// specification (what is owed below a unit is carried, never lost
    /// between charges and never charged twice).
    #[test]
    fn what_is_owed_below_a_unit_is_carried_to_the_next_charge() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        for _ in 0..1023 {
            assert_eq!(fuel.charge(1), Ok(()));
        }
        assert_eq!(budget.drawn(Resource::Work), 0);
        assert_eq!(fuel.charge(1), Ok(()));
        assert_eq!(budget.drawn(Resource::Work), 1);
        assert_eq!(fuel.charge(3 * PIXELS_PER_UNIT + 5), Ok(()));
        assert_eq!(budget.drawn(Resource::Work), 4);
        assert_eq!(fuel.charge(PIXELS_PER_UNIT - 5), Ok(()));
        assert_eq!(budget.drawn(Resource::Work), 5);
        assert_eq!(fuel.charge(0), Ok(()));
        assert_eq!(budget.drawn(Resource::Work), 5);
    }

    /// Verifies: REQ-PDF-18. Technique: boundary value analysis (a budget
    /// of one unit). Oracle: specification (the charge that crosses the
    /// limit stops the decode; the fuel is the budget for its
    /// reservations too).
    #[test]
    fn a_charge_past_the_budget_stops() {
        let budget = Budget::new(Limits { bytes: 8, work: 1 });
        let fuel = Fuel::new(&budget);
        assert_eq!(fuel.charge(PIXELS_PER_UNIT), Ok(()));
        assert!(matches!(
            fuel.charge(PIXELS_PER_UNIT),
            Err(Stop::Exhausted(refusal)) if refusal.resource == Resource::Work
        ));
        assert!(fuel.reserve(8).is_ok());
    }

    /// Verifies: REQ-PDF-18. Technique: equivalence partitioning (a word
    /// and a part of one, no rows, the widest rows). Oracle: specification
    /// (a row costs its pixels and [`ROW`]; a copied row its words and
    /// two; a count past `u64` saturates).
    #[test]
    fn rows_cost_their_pixels_and_copies_their_words() {
        assert_eq!(rows(10, 3), 3 * (10 + ROW));
        assert_eq!(rows(1, 0), 0);
        assert_eq!(words(32, 2), 2 * 3);
        assert_eq!(words(33, 1), 4);
        assert_eq!(words(1, 0), 0);
        assert_eq!(rows(u32::MAX, u32::MAX), u64::MAX);
    }
}
