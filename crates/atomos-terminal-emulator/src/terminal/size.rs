// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vtedefines.hh), by Red Hat, Inc., under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of
// the LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for
// atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vtedefines.hh`; its least width and default size,
//! with a size refused past a bound of cells and rows.
//!
//! The size of a terminal: its columns and rows, each at least VTE's
//! least, and its cells and rows at most a bound named by today's largest
//! screens, past which a size is refused (departure 51 of the port's
//! page). VTE takes any size its widget is given; the emulator's size
//! comes from a view over input events (06-terminald2) that names no
//! bound, and a screen of 0xfffe by 0xfffe cells would hold 86 GB after a
//! three-byte `ESC # 8`.

/// The fewest columns a terminal has: one wide character's (VTE's
/// `VTE_MIN_GRID_WIDTH`).
pub const COLUMNS_MIN: u16 = 2;

/// The most columns a terminal has: a row holds at most
/// [`crate::row::ROW_LENGTH_MAX`] cells, VTE's 16-bit bound.
pub const COLUMNS_MAX: u16 = 0xfffe;

/// The most columns or rows a terminal has, either: the columns' bound,
/// above the rows' ([`ROWS_MAX`]) -- what the shown screen's encoding and
/// its damage hold a row's or a column's number to ([`crate::shown`]).
pub const SIZE_MAX: u16 = COLUMNS_MAX;

/// The long side, in pixels, of today's largest screens: 8K UHD's 7680 by
/// 4320.
const SCREEN_LONG_SIDE: u32 = 7680;

/// The short side, in pixels, of today's largest screens.
const SCREEN_SHORT_SIDE: u32 = 4320;

/// The narrowest cell, in pixels: X.Org's smallest fixed font, `4x6`,
/// the least a character is still told apart in.
const CELL_WIDTH_MIN: u32 = 4;

/// The lowest cell, in pixels, of that font.
const CELL_HEIGHT_MIN: u32 = 6;

/// How many of today's largest screens a terminal may cover: two, room
/// for a larger screen to come or a view spanning two.
const SCREENS_MAX: u32 = 2;

/// The most cells a terminal has: twice the cells of an 8K screen at the
/// smallest cell, 2 x (7680 / 4) x (4320 / 6) = 2,764,800. The cells are
/// what the terminal holds twice, a screen each, 20 bytes a cell (55 MB a
/// screen at the bound), and what a function over the screen -- DECALN,
/// ED, a scroll -- works on (REQ-TERMINAL-2).
pub const CELLS_MAX: u32 =
    SCREENS_MAX * (SCREEN_LONG_SIDE / CELL_WIDTH_MIN) * (SCREEN_SHORT_SIDE / CELL_HEIGHT_MIN);

/// The most rows a terminal has: twice the rows of an 8K screen stood on
/// its short side at the smallest cell, 2 x 7680 / 6 = 2,560. A function
/// that inserts, deletes or scrolls lines (IL, DL, SU, SD) moves up to a
/// screen's rows for each of up to as many lines, so the rows bound its
/// work by their square, 6.6 million row moves, where the cells alone
/// would let a screen of two columns have 1,382,400 rows and one such
/// function of 14 bytes move rows 10^12 times.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion before the cast holds the rows within u16"
)]
pub const ROWS_MAX: u16 = {
    let rows = SCREENS_MAX * (SCREEN_LONG_SIDE / CELL_HEIGHT_MIN);
    assert!(rows <= u16::MAX as u32);
    rows as u16
};

/// The columns and rows a terminal has unless told otherwise (VTE's
/// `VTE_COLUMNS` and `VTE_ROWS`).
pub const DEFAULT_SIZE: Size = Size {
    columns: 80,
    rows: 24,
};

/// A size a terminal may have: at least [`COLUMNS_MIN`] columns and one
/// row, at most [`COLUMNS_MAX`] columns, [`ROWS_MAX`] rows and
/// [`CELLS_MAX`] cells.
///
/// # Examples
///
/// ```
/// use atomos_terminal_emulator::terminal::{Size, SizeRefused};
///
/// let size = Size::new(300, 80)?;
/// assert_eq!((size.columns(), size.rows()), (300, 80));
/// assert_eq!(Size::new(0, 0)?, Size::new(2, 1)?);
/// assert_eq!(
///     Size::new(0xfffe, 0xfffe),
///     Err(SizeRefused::Rows { rows: 0xfffe })
/// );
/// # Ok::<(), SizeRefused>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// The columns.
    columns: u16,
    /// The rows.
    rows: u16,
}

impl Size {
    /// A size of `columns` and `rows`: fewer than [`COLUMNS_MIN`] columns
    /// or than one row taken as that least, as VTE's widget takes them
    /// (departure 34 of the port's page).
    ///
    /// # Errors
    ///
    /// [`SizeRefused`] past [`COLUMNS_MAX`] columns, [`ROWS_MAX`] rows or
    /// [`CELLS_MAX`] cells.
    pub fn new(columns: u16, rows: u16) -> Result<Self, SizeRefused> {
        let (columns, rows) = (columns.max(COLUMNS_MIN), rows.max(1));
        if columns > COLUMNS_MAX {
            Err(SizeRefused::Columns { columns })
        } else if rows > ROWS_MAX {
            Err(SizeRefused::Rows { rows })
        } else if u32::from(columns) * u32::from(rows) > CELLS_MAX {
            Err(SizeRefused::Cells { columns, rows })
        } else {
            Ok(Self { columns, rows })
        }
    }

    /// The columns.
    #[must_use]
    pub const fn columns(self) -> u16 {
        self.columns
    }

    /// The rows.
    #[must_use]
    pub const fn rows(self) -> u16 {
        self.rows
    }
}

/// Why a size was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SizeRefused {
    /// More columns than a row holds.
    #[error(
        "a terminal of {columns} columns is refused: a row holds at most {max} cells",
        max = COLUMNS_MAX
    )]
    Columns {
        /// The columns asked for.
        columns: u16,
    },
    /// More rows than [`ROWS_MAX`].
    #[error(
        "a terminal of {rows} rows is refused: at most {max}, twice the rows of an 8K screen stood on end at the smallest cell",
        max = ROWS_MAX
    )]
    Rows {
        /// The rows asked for.
        rows: u16,
    },
    /// More cells than [`CELLS_MAX`].
    #[error(
        "a terminal of {columns} columns and {rows} rows is refused: at most {max} cells, twice those of an 8K screen at the smallest cell",
        max = CELLS_MAX
    )]
    Cells {
        /// The columns asked for.
        columns: u16,
        /// The rows asked for.
        rows: u16,
    },
}

#[cfg(test)]
mod tests {
    use super::{CELLS_MAX, COLUMNS_MAX, COLUMNS_MIN, ROWS_MAX, Size, SizeRefused};
    use crate::row::ROW_LENGTH_MAX;

    /// Verifies: REQ-TERMINAL-21. Technique: boundary. Oracle: specification
    /// (departure 51 of the port's page, the bounds' derivations): each
    /// bound is taken at it and refused one past it, said with the size
    /// asked for; the least is taken for less.
    #[test]
    fn a_size_is_taken_up_to_each_bound_and_refused_past_it() {
        assert_eq!(CELLS_MAX, 2_764_800);
        assert_eq!(ROWS_MAX, 2_560);
        assert_eq!(usize::from(COLUMNS_MAX), ROW_LENGTH_MAX);
        let least = Size::new(0, 0).unwrap();
        assert_eq!((least.columns(), least.rows()), (COLUMNS_MIN, 1));
        assert!(Size::new(COLUMNS_MAX, 42).is_ok());
        assert_eq!(
            Size::new(COLUMNS_MAX + 1, 1),
            Err(SizeRefused::Columns {
                columns: COLUMNS_MAX + 1
            })
        );
        assert!(Size::new(1080, ROWS_MAX).is_ok());
        assert_eq!(
            Size::new(2, ROWS_MAX + 1),
            Err(SizeRefused::Rows { rows: ROWS_MAX + 1 })
        );
        // 3840 x 720 is the bound exactly; a row more is past it.
        assert!(Size::new(3840, 720).is_ok());
        assert_eq!(
            Size::new(3840, 721),
            Err(SizeRefused::Cells {
                columns: 3840,
                rows: 721
            })
        );
        assert_eq!(
            SizeRefused::Cells {
                columns: 3840,
                rows: 721
            }
            .to_string(),
            "a terminal of 3840 columns and 721 rows is refused: at most 2764800 cells, twice those of an 8K screen at the smallest cell"
        );
        assert_eq!(
            SizeRefused::Rows { rows: 2561 }.to_string(),
            "a terminal of 2561 rows is refused: at most 2560, twice the rows of an 8K screen stood on end at the smallest cell"
        );
        assert_eq!(
            SizeRefused::Columns { columns: 0xffff }.to_string(),
            "a terminal of 65535 columns is refused: a row holds at most 65534 cells"
        );
    }
}
