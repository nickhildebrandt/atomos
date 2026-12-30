// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `context.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the change lists reserved of the budget, the fuel, the damaged rows of
// ISO 32000-2 table 11 and the names are atomos's own.

//! The decoder's state: the reference row and the coding row as the
//! positions where their colour changes, the changing elements `a0`, `b1`
//! and `b2` of T.4 4.2.1.3.1, and the rows' coding in one and in two
//! dimensions (T.4 4.1 and 4.2, T.6 2.2).

use atomos_budget::{Budget, Reservation, Stop};

use crate::bit_reader::BitReader;
use crate::codes::Mode;
use crate::tables::{BLACK_LOOKUP, WHITE_LOOKUP};
use crate::{Error, Parameters, RowSink};

/// The pixels one work unit pays for.
const PIXELS_PER_UNIT: u32 = 1024;

/// The codes one work unit pays for.
const CODES_PER_UNIT: usize = 1024;

/// The colour of a run or a pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Colour {
    White,
    Black,
}

impl Colour {
    fn opposite(self) -> Self {
        match self {
            Self::White => Self::Black,
            Self::Black => Self::White,
        }
    }
}

/// The decoder's state between rows and within one.
#[derive(Debug)]
pub(crate) struct Decoder<'a> {
    /// The reference row's changes: an even index is a change to black, an
    /// odd one to white.
    reference: Vec<u32>,
    /// Where the search for `b1` resumes in `reference`.
    reference_position: usize,
    /// The index of `b1` in `reference`.
    b1_index: usize,
    /// The coding row's changes so far.
    coding: Vec<u32>,
    /// The pixels of the coding row decoded so far: `a0`.
    pub(crate) decoded: u32,
    /// The colour of the next run, `a0`'s.
    colour: Colour,
    /// The rows given to the sink.
    pub(crate) rows: u32,
    /// Whether the data ended inside a row.
    pub(crate) truncated: bool,
    /// The rows to decode at most.
    rows_wanted: u32,
    pub(crate) parameters: &'a Parameters,
    /// Whether the rows are found by their end-of-line codes.
    pub(crate) has_end_of_lines: bool,
    /// Damaged rows one after another, this one counted.
    damaged: u32,
    budget: &'a Budget,
    /// The work units a row costs.
    row_units: u64,
    /// The codes read and not yet paid for.
    unpaid_codes: usize,
    /// The bytes of the two change lists.
    _lists: Reservation,
}

impl<'a> Decoder<'a> {
    /// A decoder at the first row, its two change lists reserved of
    /// `budget` before they are made.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses the lists.
    pub(crate) fn new(parameters: &'a Parameters, budget: &'a Budget) -> Result<Self, Error> {
        // Each change is a distinct column, so a list holds at most
        // `columns` positions of 4 bytes and never grows past them.
        let capacity = usize::try_from(parameters.columns).unwrap_or(usize::MAX);
        let lists = budget
            .reserve(u64::from(parameters.columns).saturating_mul(2 * 4))
            .map_err(Stop::from)?;
        Ok(Self {
            reference: Vec::with_capacity(capacity),
            reference_position: 0,
            b1_index: 0,
            coding: Vec::with_capacity(capacity),
            decoded: 0,
            colour: Colour::White,
            rows: 0,
            truncated: false,
            rows_wanted: parameters.rows.unwrap_or(u32::MAX),
            parameters,
            has_end_of_lines: false,
            damaged: 0,
            budget,
            row_units: u64::from(parameters.columns.div_ceil(PIXELS_PER_UNIT).max(1)),
            unpaid_codes: 0,
            _lists: lists,
        })
    }

    /// Pays for a row before it is decoded: one work unit per 1,024 of its
    /// pixels, and one at least.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses or the request is stale.
    pub(crate) fn begin_row(&mut self) -> Result<(), Error> {
        Ok(self.budget.spend(self.row_units)?)
    }

    /// Counts `count` codes read, and pays one work unit for each 1,024.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses or the request is stale.
    pub(crate) fn count_codes(&mut self, count: usize) -> Result<(), Error> {
        self.unpaid_codes = self.unpaid_codes.saturating_add(count);
        if self.unpaid_codes >= CODES_PER_UNIT {
            let units = self.unpaid_codes / CODES_PER_UNIT;
            self.unpaid_codes %= CODES_PER_UNIT;
            self.budget
                .spend(u64::try_from(units).unwrap_or(u64::MAX))?;
        }
        Ok(())
    }

    /// Whether every row asked for has been given.
    pub(crate) fn all_rows_decoded(&self) -> bool {
        self.rows >= self.rows_wanted
    }

    /// Gives the coding row to `sink` and makes it the reference row of
    /// the next.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the sink's budget refuses the row.
    pub(crate) fn next_row(&mut self, sink: &mut dyn RowSink) -> Result<(), Error> {
        sink.row(&self.coding)?;
        std::mem::swap(&mut self.reference, &mut self.coding);
        self.coding.clear();
        self.decoded = 0;
        self.reference_position = 0;
        self.b1_index = 0;
        self.colour = Colour::White;
        self.rows = self.rows.saturating_add(1);
        self.update_b();
        Ok(())
    }

    /// Fills the rest of the coding row white.
    pub(crate) fn fill_row_white(&mut self) {
        self.colour = Colour::White;
        self.push_run(self.parameters.columns - self.decoded);
    }

    /// Counts the coding row as damaged and, when no more damaged rows
    /// have followed one another than `/DamagedRowsBeforeError`
    /// tolerates, puts in its place what ISO 32000-2 table 11 says
    /// "tolerating a damaged row" means: "substituting decoded data from
    /// the previous row if the previous row was not damaged, or a white
    /// scan line if the previous row was also damaged" -- the first row's
    /// previous row being T.4's imaginary white line (4.2.1.3.1).
    ///
    /// # Errors
    ///
    /// [`Error::DamagedRows`] when one damaged row more followed than are
    /// tolerated.
    pub(crate) fn replace_damaged_row(&mut self) -> Result<(), Error> {
        self.damaged = self.damaged.saturating_add(1);
        if self.damaged > self.parameters.damaged_rows_before_error {
            return Err(Error::DamagedRows);
        }
        self.coding.clear();
        if self.damaged == 1 {
            // Within the capacity: the reference row is a row as well.
            self.coding.extend_from_slice(&self.reference);
        }
        self.decoded = self.parameters.columns;
        Ok(())
    }

    /// Ends a run of damaged rows: the coding row decoded whole.
    pub(crate) fn row_undamaged(&mut self) {
        self.damaged = 0;
    }

    /// Adds `count` pixels of the current colour to the coding row, no
    /// more than its rest: a run past the row's end is cut at it.
    fn push_pixels(&mut self, count: u32) {
        let rest = self.parameters.columns - self.decoded;
        self.push_run(count.min(rest));
    }

    /// The changing element `b1`, or the row's end where there is none.
    fn b1(&self) -> u32 {
        self.reference
            .get(self.b1_index)
            .copied()
            .unwrap_or(self.parameters.columns)
    }

    /// The changing element `b2`, or the row's end where there is none.
    fn b2(&self) -> u32 {
        self.reference
            .get(self.b1_index.saturating_add(1))
            .copied()
            .unwrap_or(self.parameters.columns)
    }

    /// Finds `b1`: the first change of the reference row right of `a0`
    /// (at or right of the row's start before its first pixel) to the
    /// colour opposite `a0`'s.
    fn update_b(&mut self) {
        let least = if self.decoded == 0 {
            0
        } else {
            self.decoded.saturating_add(1)
        };
        let mut index = self.reference_position;
        while self
            .reference
            .get(index)
            .is_some_and(|&change| change < least)
        {
            index += 1;
        }
        self.reference_position = index;
        // An even index is a change to black, which white's `b1` is.
        if index.is_multiple_of(2) != (self.colour == Colour::White) {
            index += 1;
        }
        self.b1_index = index;
    }

    /// Whether the coding row is whole.
    fn row_complete(&self) -> bool {
        self.decoded == self.parameters.columns
    }

    /// Adds `count` pixels of the current colour, a change where the
    /// colour differs from the last.
    fn push_run(&mut self, count: u32) {
        if count > 0 {
            let last_is_white = self.coding.len().is_multiple_of(2);
            if last_is_white != (self.colour == Colour::White) {
                // Within the capacity: each change is a distinct column.
                self.coding.push(self.decoded);
            }
            self.decoded += count;
        }
    }

    /// The run of the current colour: make-up codes, then a terminating
    /// code (T.4 4.1.1), each code paid for.
    fn run(&mut self, reader: &mut BitReader<'_>) -> Result<u32, Error> {
        let lookup: &[u32] = match self.colour {
            Colour::White => &WHITE_LOOKUP,
            Colour::Black => &BLACK_LOOKUP,
        };
        let mut total: u32 = 0;
        loop {
            self.count_codes(1)?;
            let run = reader.run_code(lookup)?;
            total = total.checked_add(run).ok_or(Error::InvalidCode)?;
            if run < 64 {
                return Ok(total);
            }
        }
    }

    /// Decodes a row coded in one dimension (T.4 4.1).
    pub(crate) fn one_dimensional_row(&mut self, reader: &mut BitReader<'_>) -> Result<(), Error> {
        while !self.row_complete() {
            let run = self.run(reader)?;
            self.push_pixels(run);
            self.colour = self.colour.opposite();
        }
        Ok(())
    }

    /// Decodes a row coded in two dimensions (T.4 4.2, T.6 2.2).
    pub(crate) fn two_dimensional_row(&mut self, reader: &mut BitReader<'_>) -> Result<(), Error> {
        while !self.row_complete() {
            self.count_codes(1)?;
            match reader.mode()? {
                Mode::Pass => {
                    // `b2` lies right of `a0`, or is the row's end.
                    self.push_pixels(self.b2().saturating_sub(self.decoded));
                    self.update_b();
                }
                Mode::Vertical(offset) => {
                    let a1 = self
                        .b1()
                        .checked_add_signed(i32::from(offset))
                        .ok_or(Error::InvalidCode)?;
                    let a0_a1 = a1.checked_sub(self.decoded).ok_or(Error::InvalidCode)?;
                    self.push_pixels(a0_a1);
                    self.colour = self.colour.opposite();
                    self.update_b();
                }
                Mode::Horizontal => {
                    let a0_a1 = self.run(reader)?;
                    self.push_pixels(a0_a1);
                    self.colour = self.colour.opposite();
                    let a1_a2 = self.run(reader)?;
                    self.push_pixels(a1_a2);
                    self.colour = self.colour.opposite();
                    self.update_b();
                }
            }
        }
        Ok(())
    }
}
