// SPDX-License-Identifier: Apache-2.0

//! The code's matrices over GF(2^8): the parity rows of the generator, and
//! the inverse a reconstruction solves with.
//!
//! **The generator.** A code of `k` data shards and `m` parity shards is
//! systematic: its first `k` rows are the identity, and parity row `j`
//! holds the coefficients of the data shards in parity shard `j`. Those
//! rows are a Cauchy matrix, `1 / (x_j xor y_i)` -- the field's sum is the
//! exclusive or -- with `y_i = i` for data shard `i` and `x_j = k + j`,
//! an integer sum of at most 255, for parity row `j`, all distinct while
//! `k + m <= 256`. Every square submatrix of a Cauchy matrix is
//! invertible, so every `k` rows of the generator are: any `k` shards
//! determine the data (a maximum distance separable code; "The Theory of
//! Error-Correcting Codes", chapter 11). Scaling a row or a column by a
//! nonzero element keeps that, and two scalings make the matrix cheap and
//! its parity stable:
//!
//! - **Columns.** Column `i` is multiplied by `x_0 xor y_i = k xor i`, so
//!   that parity row 0 is all ones: parity shard 0 is the exclusive or of
//!   the data shards.
//! - **Rows.** Each row `j` is multiplied by the nonzero element that
//!   makes the ones of its bit matrices fewest, the smallest such element
//!   where several do (Plank and Xu, NCA 2006): each one is an exclusive
//!   or of packets. Row 0 keeps its ones (`lightest_scale`).
//!
//! Each parity row depends on `k` and `j` alone, never on `m`, so the
//! parity shards of `(k, m)` are the first `m` of `(k, m + 1)`'s: a parity
//! shard can be added to a blob without touching those it has.

use crate::field;

/// The coefficient of data shard `data` in parity row `parity` of a code
/// of `data_shards` data shards, before its row's scaling: column-scaled
/// so that row 0 is all ones.
fn cauchy(data_shards: u8, parity: u8, data: u8) -> u8 {
    // x_j = k + j, y_i = i; their sum in GF(2^8) is the exclusive or.
    let column = data_shards ^ data;
    let entry = field::inverse((data_shards + parity) ^ data);
    field::product(column, entry)
}

/// The parity rows of the generator of `data_shards` and `parity_shards`
/// shards, row by row: `parity_shards` rows of `data_shards` coefficients
/// each. The caller holds the shape to `data_shards >= 1`,
/// `parity_shards >= 1` and `data_shards + parity_shards <= 256`.
pub(crate) fn generator(data_shards: u8, parity_shards: u8) -> Vec<u8> {
    let width = usize::from(data_shards);
    let mut rows = Vec::with_capacity(width * usize::from(parity_shards));
    for parity in 0..parity_shards {
        let row: Vec<u8> = (0..data_shards)
            .map(|data| cauchy(data_shards, parity, data))
            .collect();
        let scale = lightest_scale(&row);
        rows.extend(row.iter().map(|&entry| field::product(scale, entry)));
    }
    rows
}

/// The nonzero element whose product with `row` has the fewest ones in
/// its bit matrices, the smallest of several. For parity row 0, all ones,
/// it is one, which leaves the row the exclusive or: the bit matrix of one
/// is the identity's eight ones, every other element's has more (its
/// product with alpha^7 is reduced by the field's polynomial into several
/// bits), and a bit matrix of a nonzero element, invertible, has at least
/// one in each row.
fn lightest_scale(row: &[u8]) -> u8 {
    let ones = |scale: u8| -> u32 {
        row.iter()
            .map(|&entry| field::weight(field::product(scale, entry)))
            .sum()
    };
    let mut best = 1;
    let mut fewest = ones(1);
    for scale in 2..=u8::MAX {
        let count = ones(scale);
        if count < fewest {
            best = scale;
            fewest = count;
        }
    }
    best
}

/// The inverse of the `order` x `order` matrix `matrix`, row by row, by
/// Gauss-Jordan elimination over GF(2^8).
///
/// The matrices the code inverts are `k` distinct rows of its generator,
/// invertible by its construction (the module's documentation); for a
/// singular one the answer has no meaning. That is why it is total: a
/// pivot column without a nonzero entry, which only a singular matrix has,
/// is eliminated with nought.
pub(crate) fn inverse(matrix: &[u8], order: usize) -> Vec<u8> {
    let mut left = matrix.to_vec();
    let mut right = vec![0; order * order];
    for diagonal in 0..order {
        right[diagonal * order + diagonal] = 1;
    }
    for column in 0..order {
        let pivot = (column..order)
            .find(|&row| left[row * order + column] != 0)
            .unwrap_or(column);
        swap_rows(&mut left, order, column, pivot);
        swap_rows(&mut right, order, column, pivot);
        let factor = field::inverse(left[column * order + column]);
        for place in column * order..(column + 1) * order {
            left[place] = field::product(left[place], factor);
            right[place] = field::product(right[place], factor);
        }
        for row in (0..order).filter(|&row| row != column) {
            let multiple = left[row * order + column];
            for offset in 0..order {
                let (target, source) = (row * order + offset, column * order + offset);
                left[target] ^= field::product(multiple, left[source]);
                right[target] ^= field::product(multiple, right[source]);
            }
        }
    }
    right
}

/// Rows `first` and `second` of the `order`-wide `matrix` exchanged.
fn swap_rows(matrix: &mut [u8], order: usize, first: usize, second: usize) {
    for offset in 0..order {
        matrix.swap(first * order + offset, second * order + offset);
    }
}

/// The product of the row vector `row` with the `order` x `order` matrix
/// `matrix`.
pub(crate) fn row_product(row: &[u8], matrix: &[u8], order: usize) -> Vec<u8> {
    (0..order)
        .map(|column| {
            row.iter().enumerate().fold(0, |sum, (place, &entry)| {
                sum ^ field::product(entry, matrix[place * order + column])
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{generator, inverse, row_product};
    use crate::field;

    /// The product of two square matrices of `order`.
    fn product(first: &[u8], second: &[u8], order: usize) -> Vec<u8> {
        (0..order)
            .flat_map(|row| row_product(&first[row * order..(row + 1) * order], second, order))
            .collect()
    }

    fn identity(order: usize) -> Vec<u8> {
        (0..order * order)
            .map(|place| u8::from(place / order == place % order))
            .collect()
    }

    /// Verifies: REQ-ERASURE-13, REQ-ERASURE-15. Technique: exhaustive,
    /// boundary. Oracle: specification -- parity row 0 all ones, no
    /// coefficient nought, and the rows of (k, m) the first of
    /// (k, m + 1)'s: for every k with m up to three, and at the widest
    /// shapes the field allows, k + m = 256, with k at its ends and middle.
    #[test]
    fn every_shape_s_first_parity_row_is_ones_and_its_rows_are_its_wider_shape_s() {
        let holds = |data_shards: u8, parity_shards: u8| {
            let wide = generator(data_shards, parity_shards);
            let width = usize::from(data_shards);
            assert!(wide[..width].iter().all(|&entry| entry == 1));
            assert!(wide.iter().all(|&entry| entry != 0));
            for narrower in [1, parity_shards / 2, parity_shards - 1]
                .into_iter()
                .filter(|&count| count >= 1)
            {
                let narrow = generator(data_shards, narrower);
                assert_eq!(
                    narrow[..],
                    wide[..narrow.len()],
                    "({data_shards}, {narrower})"
                );
            }
        };
        for data_shards in 1..=u8::MAX {
            holds(data_shards, (u8::MAX - data_shards + 1).min(3));
        }
        for data_shards in [1, 2, 128, 254, 255] {
            holds(data_shards, u8::MAX - data_shards + 1);
        }
    }

    /// Verifies: REQ-ERASURE-14. Technique: exhaustive. Oracle:
    /// specification -- M * M^-1 = I for every set of k rows of the
    /// generator of every shape of the scheme table and beyond (k up to
    /// 12, m up to 4).
    #[test]
    fn every_k_rows_of_every_scheme_s_generator_are_inverted() {
        for data_shards in 1..=12_u8 {
            for parity_shards in 1..=4_u8 {
                let order = usize::from(data_shards);
                let shards = order + usize::from(parity_shards);
                let parity = generator(data_shards, parity_shards);
                let row = |shard: usize| -> Vec<u8> {
                    if shard < order {
                        (0..order).map(|place| u8::from(place == shard)).collect()
                    } else {
                        parity[(shard - order) * order..(shard - order + 1) * order].to_vec()
                    }
                };
                for mask in 0_u32..1 << shards {
                    if mask.count_ones() as usize != order {
                        continue;
                    }
                    let matrix: Vec<u8> = (0..shards)
                        .filter(|shard| mask >> shard & 1 == 1)
                        .flat_map(&row)
                        .collect();
                    let inverted = inverse(&matrix, order);
                    assert_eq!(
                        product(&matrix, &inverted, order),
                        identity(order),
                        "({data_shards}, {parity_shards}) rows {mask:b}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-ERASURE-14. Technique: partition (a singular matrix).
    /// Oracle: specification -- the inverse of a singular matrix is
    /// answered, a matrix of the same order, and no panic.
    #[test]
    fn a_singular_matrix_is_answered_without_a_panic() {
        let singular = [1, 2, 1, 2];
        assert_eq!(inverse(&singular, 2).len(), 4);
        let zero = [0; 9];
        assert_eq!(inverse(&zero, 3).len(), 9);
    }

    /// The product by shift and add, with no table, and the ones of the
    /// bit matrix of an element from it: the eight products by the powers
    /// of two.
    fn reference_ones(element: u8) -> u32 {
        let product = |factor: u8, other: u8| -> u8 {
            let (mut result, mut factor, mut other) = (0_u16, u16::from(factor), other);
            while other != 0 {
                if other & 1 == 1 {
                    result ^= factor;
                }
                factor <<= 1;
                if factor & 0x100 != 0 {
                    factor ^= 0x11d;
                }
                other >>= 1;
            }
            result.to_le_bytes()[0]
        };
        (0..8)
            .map(|bit| product(element, 1 << bit).count_ones())
            .sum()
    }

    /// Verifies: REQ-ERASURE-16. Technique: exhaustive. Oracle:
    /// reference -- Plank and Xu's choice, counted by shift and add: no
    /// nonzero scaling of a parity row has fewer ones than the row chosen,
    /// and parity row 0, all ones, has the eight of the identity per
    /// coefficient, the fewest any element has.
    #[test]
    fn every_parity_row_has_the_fewest_ones_of_its_scalings() {
        assert!((2..=u8::MAX).all(|element| reference_ones(element) > 8));
        assert_eq!(reference_ones(1), 8);
        for data_shards in 1..=16_u8 {
            let parity = generator(data_shards, 4);
            let width = usize::from(data_shards);
            for row in parity.chunks(width) {
                let ones = |scale: u8| -> u32 {
                    row.iter()
                        .map(|&entry| reference_ones(field::product(scale, entry)))
                        .sum()
                };
                let chosen = ones(1);
                for scale in 2..=u8::MAX {
                    assert!(ones(scale) >= chosen, "k {data_shards} scale {scale}");
                }
            }
        }
    }
}
