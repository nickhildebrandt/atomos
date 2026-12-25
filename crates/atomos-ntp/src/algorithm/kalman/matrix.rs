// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/kalman/matrix.rs`, which it
//! follows no longer: Statime replaced that algorithm by statime-algo's
//! (decision 0153 item 12); what atomos changed from it is in the crate's
//! `ATTRIBUTION.md`.
//!
//! The small fixed-size matrices the Kalman filter is written in: a state
//! of two (offset and frequency), its 2x2 covariance, and the 1x2
//! measurement of the offset alone.

use std::ops::{Add, Mul, Sub};

/// An `N` by `M` matrix of floats.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Matrix<const N: usize, const M: usize> {
    /// The entries, row by row.
    data: [[f64; M]; N],
}

/// A column of `N`.
pub(super) type Vector<const N: usize> = Matrix<N, 1>;

impl<const N: usize, const M: usize> Matrix<N, M> {
    /// The matrix of these rows.
    pub(super) const fn new(data: [[f64; M]; N]) -> Self {
        Self { data }
    }

    /// Its transpose.
    pub(super) fn transpose(self) -> Matrix<M, N> {
        Matrix {
            data: std::array::from_fn(|row| std::array::from_fn(|column| self.data[column][row])),
        }
    }

    /// The entry at `row` and `column`.
    pub(super) const fn entry(&self, row: usize, column: usize) -> f64 {
        self.data[row][column]
    }
}

impl<const N: usize> Vector<N> {
    /// The column of these entries.
    pub(super) fn new_vector(data: [f64; N]) -> Self {
        Self {
            data: std::array::from_fn(|row| [data[row]]),
        }
    }

    /// The entry at `row`.
    pub(super) const fn ventry(&self, row: usize) -> f64 {
        self.data[row][0]
    }

    /// The inner product with `other`.
    pub(super) fn inner(&self, other: Self) -> f64 {
        (0..N)
            .map(|row| self.data[row][0] * other.data[row][0])
            .sum()
    }
}

impl<const N: usize> Matrix<N, N> {
    /// The mean of it and its transpose, which a covariance is: what
    /// rounding left unsymmetric made symmetric again.
    pub(super) fn symmetrise(self) -> Self {
        Self {
            data: std::array::from_fn(|row| {
                std::array::from_fn(|column| {
                    f64::midpoint(self.data[row][column], self.data[column][row])
                })
            }),
        }
    }

    /// The identity.
    pub(super) fn unit() -> Self {
        Self {
            data: std::array::from_fn(|row| {
                std::array::from_fn(|column| if row == column { 1.0 } else { 0.0 })
            }),
        }
    }
}

impl Matrix<1, 1> {
    /// Its inverse.
    pub(super) const fn inverse(self) -> Self {
        Self {
            data: [[1. / self.data[0][0]]],
        }
    }

    /// Its determinant.
    pub(super) const fn determinant(self) -> f64 {
        self.data[0][0]
    }
}

impl Matrix<2, 2> {
    /// Its inverse.
    pub(super) fn inverse(self) -> Self {
        let scale = 1. / self.determinant();
        Self {
            data: [
                [scale * self.data[1][1], -scale * self.data[0][1]],
                [-scale * self.data[1][0], scale * self.data[0][0]],
            ],
        }
    }

    /// Its determinant.
    pub(super) fn determinant(self) -> f64 {
        self.data[0][0] * self.data[1][1] - self.data[0][1] * self.data[1][0]
    }
}

impl<const K: usize, const N: usize, const M: usize> Mul<Matrix<K, M>> for Matrix<N, K> {
    type Output = Matrix<N, M>;

    fn mul(self, other: Matrix<K, M>) -> Matrix<N, M> {
        Matrix {
            data: std::array::from_fn(|row| {
                std::array::from_fn(|column| {
                    (0..K)
                        .map(|inner| self.data[row][inner] * other.data[inner][column])
                        .sum()
                })
            }),
        }
    }
}

impl<const N: usize, const M: usize> Add<Self> for Matrix<N, M> {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            data: std::array::from_fn(|row| {
                std::array::from_fn(|column| self.data[row][column] + other.data[row][column])
            }),
        }
    }
}

impl<const N: usize, const M: usize> Sub<Self> for Matrix<N, M> {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self {
            data: std::array::from_fn(|row| {
                std::array::from_fn(|column| self.data[row][column] - other.data[row][column])
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Matrix, Vector};

    /// Verifies: REQ-TIME-242. Technique: partition. Oracle: specification.
    #[test]
    fn products_sums_and_differences_are_those_of_linear_algebra() {
        let left = Matrix::new([[1., 2.], [3., 4.]]);
        let right = Matrix::new([[5., 6.], [7., 8.]]);
        assert_eq!(left * right, Matrix::new([[19., 22.], [43., 50.]]));
        assert_eq!(left + right, Matrix::new([[6., 8.], [10., 12.]]));
        assert_eq!(right - left, Matrix::new([[4., 4.], [4., 4.]]));
        assert_eq!(left.transpose(), Matrix::new([[1., 3.], [2., 4.]]));
        assert_eq!(left.entry(1, 0), 3.);
        assert_eq!(left.symmetrise(), Matrix::new([[1., 2.5], [2.5, 4.]]));
        assert_eq!(Matrix::<2, 2>::unit(), Matrix::new([[1., 0.], [0., 1.]]));
    }

    /// Verifies: REQ-TIME-242. Technique: partition. Oracle: specification.
    #[test]
    fn an_inverse_times_its_matrix_is_the_identity() {
        let matrix = Matrix::new([[4., 7.], [2., 6.]]);
        assert_eq!(matrix.determinant(), 10.);
        let product = matrix * matrix.inverse();
        for row in 0..2 {
            for column in 0..2 {
                let expected = if row == column { 1. } else { 0. };
                assert!((product.entry(row, column) - expected).abs() < 1e-12);
            }
        }
        let one = Matrix::new([[4.]]);
        assert_eq!(one.inverse(), Matrix::new([[0.25]]));
        assert_eq!(one.determinant(), 4.);
    }

    /// Verifies: REQ-TIME-242. Technique: partition. Oracle: specification.
    #[test]
    fn vectors_have_entries_and_an_inner_product() {
        let vector = Vector::new_vector([1., 2.]);
        assert_eq!(vector.ventry(1), 2.);
        assert_eq!(vector.inner(Vector::new_vector([3., 4.])), 11.);
    }
}
