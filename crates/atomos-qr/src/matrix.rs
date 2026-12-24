// SPDX-License-Identifier: Apache-2.0
//
// After rqrr 0.11.0's `BitGrid`, `SimpleGrid` and `MirroredGrid` by
// WanzenBug, under the MIT licence (ATTRIBUTION.md): the modules sampled
// once into a matrix, rather than looked up through the homography at
// every read, are atomos's own.

//! A symbol's modules, sampled: a square of dark and light, read by row
//! and column.

/// A symbol's modules: `side` rows of `side` columns, each dark or light.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Matrix {
    /// The modules a side.
    side: usize,
    /// Whether each module is dark, row after row.
    modules: Vec<bool>,
}

impl Matrix {
    /// The matrix of `side` modules a side, `modules` row after row; a
    /// module missing is light.
    pub(crate) fn new(side: usize, modules: Vec<bool>) -> Self {
        Self { side, modules }
    }

    /// The modules a side.
    pub(crate) fn side(&self) -> usize {
        self.side
    }

    /// Whether the module in `row` and `column` is dark; a module outside
    /// the matrix is light.
    pub(crate) fn is_dark(&self, row: usize, column: usize) -> bool {
        if column >= self.side {
            return false;
        }
        row.checked_mul(self.side)
            .and_then(|start| self.modules.get(start + column))
            .copied()
            .unwrap_or(false)
    }

    /// The matrix mirrored about its main diagonal, rows and columns
    /// swapped: how a symbol seen from behind reads.
    pub(crate) fn transposed(&self) -> Self {
        let mut modules = Vec::with_capacity(self.modules.len());
        for row in 0..self.side {
            for column in 0..self.side {
                modules.push(self.is_dark(column, row));
            }
        }
        Self::new(self.side, modules)
    }
}

#[cfg(test)]
mod tests {
    use super::Matrix;

    /// Verifies: REQ-QR-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_module_is_read_by_row_and_column_and_light_outside() {
        let matrix = Matrix::new(2, vec![true, false, false, false]);
        assert_eq!(matrix.side(), 2);
        assert!(matrix.is_dark(0, 0));
        assert!(!matrix.is_dark(0, 1));
        assert!(!matrix.is_dark(0, 2), "past the row's end");
        assert!(!matrix.is_dark(2, 0), "past the last row");
        assert!(!matrix.is_dark(usize::MAX, 0));
    }

    /// Verifies: REQ-QR-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_transpose_swaps_rows_and_columns() {
        let matrix = Matrix::new(2, vec![false, true, false, false]);
        let transposed = matrix.transposed();
        assert!(transposed.is_dark(1, 0));
        assert!(!transposed.is_dark(0, 1));
        assert_eq!(transposed.transposed(), matrix);
    }
}
