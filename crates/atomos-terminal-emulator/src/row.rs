// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vterowdata.cc, src/vterowdata.hh), by Behdad
// Esfahbod and Christian Persch, under the LGPL-3.0-or-later, conveyed under
// the GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vterowdata.cc`, `src/vterowdata.hh`; translated into
//! Rust.
//!
//! A row of the screen: its cells, as long as written, and whether it
//! wraps softly into the next.

use crate::cell::Cell;

/// The most cells a row holds, VTE's bound of its 16-bit length.
pub const ROW_LENGTH_MAX: usize = 0xfffe;

/// A row (VTE's `VteRowData`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the cells keep their bound behind methods; the two flags are plain values"
)]
pub struct Row {
    /// The cells written; the cells beyond are empty.
    cells: Vec<Cell>,
    /// Whether the row's text goes on in the next row, wrapped by the
    /// terminal rather than by a line feed.
    pub soft_wrapped: bool,
    /// The row's bidirectional flags (VTE's four bits; B3 reads them).
    pub bidi_flags: u8,
}

impl Row {
    /// An empty row.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cells: Vec::new(),
            soft_wrapped: false,
            bidi_flags: 0,
        }
    }

    /// How many cells are written.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// Whether no cell is written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// The cells written.
    #[must_use]
    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }

    /// The cell at `column`, if written.
    #[must_use]
    pub fn get(&self, column: usize) -> Option<&Cell> {
        self.cells.get(column)
    }

    /// The cell at `column` to change, if written.
    pub fn get_mut(&mut self, column: usize) -> Option<&mut Cell> {
        self.cells.get_mut(column)
    }

    /// The cells written, to change.
    pub(crate) fn cells_mut(&mut self) -> &mut [Cell] {
        &mut self.cells
    }

    /// Empties the row and its attributes, keeping its room
    /// (`_vte_row_data_clear`).
    pub fn clear(&mut self) {
        self.cells.clear();
        self.soft_wrapped = false;
        self.bidi_flags = 0;
    }

    /// Inserts `cell` at `column`, the cells from it moving right; nothing
    /// at the row's bound (`_vte_row_data_insert`).
    pub fn insert(&mut self, column: usize, cell: Cell) {
        if self.cells.len() >= ROW_LENGTH_MAX {
            return;
        }
        let column = column.min(self.cells.len());
        self.cells.insert(column, cell);
    }

    /// Appends `cell`; nothing at the row's bound (`_vte_row_data_append`).
    pub fn append(&mut self, cell: Cell) {
        if self.cells.len() < ROW_LENGTH_MAX {
            self.cells.push(cell);
        }
    }

    /// Removes the cell at `column`, the cells after it moving left
    /// (`_vte_row_data_remove`).
    pub fn remove(&mut self, column: usize) {
        if column < self.cells.len() {
            self.cells.remove(column);
        }
    }

    /// Writes `cell` into every cell up to `length` not yet written
    /// (`_vte_row_data_fill`).
    pub fn fill(&mut self, cell: Cell, length: usize) {
        let length = length.min(ROW_LENGTH_MAX);
        if self.cells.len() < length {
            self.cells.resize(length, cell);
        }
    }

    /// Cuts the row to at most `length` cells (`_vte_row_data_shrink`).
    pub fn shrink(&mut self, length: usize) {
        self.cells.truncate(length);
    }

    /// Gives back the room beyond the cells written.
    pub fn give_back(&mut self) {
        self.cells.shrink_to_fit();
    }

    /// The bytes the row's cells take, the room beyond those written
    /// included.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.cells.capacity().saturating_mul(size_of::<Cell>())
    }

    /// Writes `cells` from `start`, the cells before it not yet written
    /// filled with `fill` (`_vte_row_data_fill_cells`).
    pub fn fill_cells(&mut self, start: usize, fill: Cell, cells: &[Cell]) {
        let needed = start.saturating_add(cells.len());
        if needed > ROW_LENGTH_MAX {
            return;
        }
        self.fill(fill, start);
        if self.cells.len() < needed {
            self.cells.resize(needed, fill);
        }
        // The row holds `needed` cells now.
        for (target, &cell) in self.cells.iter_mut().skip(start).zip(cells) {
            *target = cell;
        }
    }

    /// How many cells are written, trailing empty cells not counted
    /// (`_vte_row_data_nonempty_length`).
    #[must_use]
    pub fn nonempty_length(&self) -> usize {
        self.cells
            .iter()
            .rposition(|cell| cell.attr.fragment() || cell.c != 0)
            .map_or(0, |at| at + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::{ROW_LENGTH_MAX, Row};
    use crate::cell::Cell;

    /// A cell holding `character`.
    fn cell(character: char) -> Cell {
        Cell {
            c: u32::from(character),
            ..Cell::BASIC
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE
    /// 0.80.1's vterowdata.cc.
    #[test]
    fn cells_are_inserted_removed_filled_and_cut_as_vte_s_row_does() {
        let mut row = Row::new();
        assert!(row.is_empty());
        row.append(cell('a'));
        row.append(cell('c'));
        row.insert(1, cell('b'));
        assert_eq!(row.len(), 3);
        assert_eq!(row.get(1), Some(&cell('b')));
        row.remove(0);
        row.remove(9);
        assert_eq!(row.cells(), [cell('b'), cell('c')]);
        row.fill(Cell::BASIC, 5);
        assert_eq!(row.len(), 5);
        assert_eq!(row.nonempty_length(), 2);
        row.fill(cell('x'), 3);
        assert_eq!(row.len(), 5);
        row.shrink(1);
        assert_eq!(row.cells(), [cell('b')]);
        assert!(row.held_bytes() >= 5 * 20, "the room of five kept");
        row.give_back();
        assert_eq!(row.held_bytes(), 20);
        row.fill_cells(3, Cell::BASIC, &[cell('y'), cell('z')]);
        assert_eq!(
            row.cells(),
            [cell('b'), Cell::BASIC, Cell::BASIC, cell('y'), cell('z')]
        );
        row.fill_cells(1, Cell::BASIC, &[cell('q')]);
        assert_eq!(row.get(1), Some(&cell('q')));
        assert!(
            row.get_mut(0)
                .map(|changed| changed.c = u32::from('p'))
                .is_some()
        );
        assert_eq!(row.cells_mut().first(), Some(&cell('p')));
        row.soft_wrapped = true;
        row.clear();
        assert!(row.is_empty() && !row.soft_wrapped);
        assert_eq!(row.nonempty_length(), 0);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
    /// vterowdata.cc (`len >= 0xFFFF` refused).
    #[test]
    fn a_row_holds_no_more_cells_than_vte_s_bound() {
        let mut row = Row::new();
        row.fill(Cell::BASIC, ROW_LENGTH_MAX + 10);
        assert_eq!(row.len(), ROW_LENGTH_MAX);
        row.append(cell('a'));
        row.insert(0, cell('a'));
        assert_eq!(row.len(), ROW_LENGTH_MAX);
        row.fill_cells(ROW_LENGTH_MAX, Cell::BASIC, &[cell('a')]);
        assert_eq!(row.len(), ROW_LENGTH_MAX);
    }
}
