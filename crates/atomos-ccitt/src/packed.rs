// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter/ccitt.rs` (its `BitPackDecoder`) at upstream
// commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the strips reserved of the budget
// the painting without indexing and the white rows filled in one step,
// their work spent before they are made, are atomos's own.

//! A sink that keeps the rows packed, one bit a pixel (REQ-PDF-24).

use atomos_budget::{Budget, Reservation, Stop};

use crate::RowSink;

/// The most rows one strip adds: the held rows double from one up to this
/// step, then grow by it.
const STRIP_ROWS: u32 = 64;

/// The pixels of a row one work unit pays for, as a decoded row's
/// (REQ-PDF-18): a filled row costs what a decoded one of its width does.
const PIXELS_PER_UNIT: u32 = 1024;

/// A sink that keeps the rows packed one bit a pixel, most significant bit
/// first, each row padded to a whole byte with zero bits, a black pixel
/// written as `black` (true: 1) and a white one as its opposite.
///
/// Its bytes are reserved of the budget in strips of rows as the rows come,
/// before the buffer grows (REQ-PDF-17): the rows held double, from one,
/// until a strip is 64 rows, and grow by that strip after, so
/// a row not given never takes memory and the rows held past those given
/// are never more than 64 nor more than those given. A refused strip stops
/// the decode with the budget's [`Stop`], and the rows before it stand.
#[derive(Debug)]
pub struct PackedRows {
    columns: u32,
    black: bool,
    /// The bytes of one row.
    stride: usize,
    data: Vec<u8>,
    rows: u32,
    /// The rows the reservation and the buffer's capacity hold.
    held: u32,
    reservation: Reservation,
    /// The account the rows' bytes are reserved of and the filled rows'
    /// work spent from.
    budget: Budget,
}

impl PackedRows {
    /// An empty image of rows of `columns` pixels, drawing on `budget`.
    #[must_use]
    pub fn new(columns: u32, black: bool, budget: &Budget) -> Self {
        Self {
            columns,
            black,
            stride: usize::try_from(columns.div_ceil(8)).unwrap_or(usize::MAX),
            data: Vec::new(),
            rows: 0,
            held: 0,
            reservation: budget.nothing(),
            budget: budget.clone(),
        }
    }

    /// The rows given so far.
    #[must_use]
    pub fn rows(&self) -> u32 {
        self.rows
    }

    /// The packed rows, and the reservation that holds their bytes: the
    /// rows' bytes and no strip past them.
    pub fn into_parts(mut self) -> (Vec<u8>, Reservation) {
        self.data.shrink_to_fit();
        self.reservation
            .shrink_to(u64::try_from(self.data.capacity()).unwrap_or(u64::MAX));
        (self.data, self.reservation)
    }

    /// Appends white rows until the sink holds `rows`, none when it holds
    /// that many already: the height a picture states where its data ended
    /// early. Their work -- one unit per 1,024 pixels of a row, at least one
    /// a row, as a decoded row's (REQ-PDF-18) -- is spent first and their
    /// bytes reserved next, each in one step, so a stated height the budget
    /// does not pay for is refused before a row is made; the rows are then
    /// made in one fill.
    ///
    /// # Errors
    ///
    /// A [`Stop`] when the budget refuses the rows' work or their bytes, or
    /// the request is stale; the sink is then as it was.
    pub fn fill_to(&mut self, rows: u32) -> Result<(), Stop> {
        let more = rows.saturating_sub(self.rows);
        if more == 0 {
            return Ok(());
        }
        let units = u64::from(self.columns.div_ceil(PIXELS_PER_UNIT).max(1));
        self.budget.spend(u64::from(more).saturating_mul(units))?;
        if rows > self.held {
            self.grow(rows - self.held)?;
        }
        let white = if self.black { 0x00 } else { 0xFF };
        let start = self.data.len();
        let bytes = usize::try_from(more)
            .unwrap_or(usize::MAX)
            .saturating_mul(self.stride);
        self.data.resize(start.saturating_add(bytes), white);
        // The bits past the last column are zero, whatever white is: white
        // as ones leaves them to clear in each row's last byte.
        let padding = 0xFF_u8 << ((8 - self.columns % 8) % 8);
        if white != 0 && padding != 0xFF {
            let filled = self.data.get_mut(start..).unwrap_or_default();
            for last in filled
                .chunks_exact_mut(self.stride)
                .filter_map(<[u8]>::last_mut)
            {
                *last &= padding;
            }
        }
        self.rows = rows;
        Ok(())
    }

    /// Reserves the bytes of `rows` more rows, then makes room for them.
    fn grow(&mut self, rows: u32) -> Result<(), Stop> {
        let bytes = u64::from(rows).saturating_mul(u64::try_from(self.stride).unwrap_or(u64::MAX));
        // Rows past the address space are bytes no budget grants: the
        // reservation refuses them before the buffer is asked.
        self.reservation.grow(bytes)?;
        self.data
            .reserve_exact(usize::try_from(bytes).unwrap_or(usize::MAX));
        self.held = self.held.saturating_add(rows);
        Ok(())
    }
}

impl RowSink for PackedRows {
    fn row(&mut self, changes: &[u32]) -> Result<(), Stop> {
        if self.rows == self.held {
            self.grow(self.held.clamp(1, STRIP_ROWS))?;
        }
        let white = if self.black { 0x00 } else { 0xFF };
        let start = self.data.len();
        self.data.resize(start.saturating_add(self.stride), white);
        // The row just made: never empty but for no columns.
        let row = self.data.get_mut(start..).unwrap_or_default();
        // The changes come in pairs: to black, then back to white; a last
        // change without its pair runs black to the row's end.
        for span in changes.chunks(2) {
            let from = span.first().copied().unwrap_or(self.columns);
            let to = span.get(1).copied().unwrap_or(self.columns);
            paint(row, from, to.min(self.columns), self.black);
        }
        // The bits past the last column are zero, whatever white is.
        if let Some(last) = row.last_mut() {
            *last &= 0xFF_u8 << ((8 - self.columns % 8) % 8);
        }
        self.rows = self.rows.saturating_add(1);
        Ok(())
    }
}

/// Paints the pixels `from` to `to` (exclusive) of `row` black: their bits
/// set to `black`. An empty or reversed span paints nothing.
fn paint(row: &mut [u8], from: u32, to: u32, black: bool) {
    if from >= to {
        return;
    }
    let first = usize::try_from(from / 8).unwrap_or(usize::MAX);
    let last = usize::try_from((to - 1) / 8).unwrap_or(usize::MAX);
    let first_mask = 0xFF_u8 >> (from % 8);
    let last_mask = 0xFF_u8 << (7 - (to - 1) % 8);
    for (index, byte) in row
        .iter_mut()
        .enumerate()
        .take(last.saturating_add(1))
        .skip(first)
    {
        let mut mask = 0xFF_u8;
        if index == first {
            mask &= first_mask;
        }
        if index == last {
            mask &= last_mask;
        }
        if black {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}
