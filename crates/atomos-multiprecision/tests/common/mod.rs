// SPDX-License-Identifier: GPL-3.0-or-later

//! What the integration tests share: the arithmetic of the primitive
//! integers the libraries' results are held to.

/// The greatest common divisor by Euclid's algorithm; zero for two zeros.
pub(crate) fn euclid(left: u128, right: u128) -> u128 {
    if right == 0 {
        left
    } else {
        euclid(right, left % right)
    }
}
