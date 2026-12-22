// SPDX-License-Identifier: Apache-2.0
//
// From rqrr 0.11.0's `decode` by WanzenBug, under the MIT licence, and
// quirc's `quirc_decode` by Daniel Beer, under the ISC licence, whose
// notices are in this crate's ATTRIBUTION.md: the steps and the mirror
// image tried after the symbol are theirs; the version information asked
// where both fail is atomos's own.

//! A symbol's matrix read: its format, its codewords, corrected, and its
//! segments; and its mirror image where the symbol itself does not read.

use crate::codewords;
use crate::format::{self, FIRST_WITH_VERSION};
use crate::matrix::Matrix;
use crate::segments::{self, Payload};
use crate::versions;
use crate::{EccLevel, Error};

/// What a matrix reads as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoded {
    /// The version its side is.
    pub(crate) version: u8,
    /// Its error correction level.
    pub(crate) ecc: EccLevel,
    /// Its data mask.
    pub(crate) mask: u8,
    /// Whether it was read from its mirror image.
    pub(crate) mirrored: bool,
    /// Its payload.
    pub(crate) payload: Payload,
}

/// The matrix read, or its mirror image where it does not read.
///
/// # Errors
///
/// The error reading the matrix itself failed with -- but
/// [`Error::VersionMismatch`] where its version information names another
/// version than its side.
pub(crate) fn decoded(matrix: &Matrix) -> Result<Decoded, Error> {
    let version = versions::of_side(matrix.side()).ok_or(Error::Format)?;
    let error = match read(matrix, version, false) {
        Ok(decoded) => return Ok(decoded),
        Err(error) => error,
    };
    let mirrored = matrix.transposed();
    if let Ok(decoded) = read(&mirrored, version, true) {
        return Ok(decoded);
    }
    if version >= FIRST_WITH_VERSION
        && let Some(encoded) = format::version(matrix).or_else(|| format::version(&mirrored))
        && encoded != version
    {
        return Err(Error::VersionMismatch {
            measured: version,
            encoded,
        });
    }
    Err(error)
}

/// The matrix of a symbol of `version` read as it is.
fn read(matrix: &Matrix, version: u8, mirrored: bool) -> Result<Decoded, Error> {
    let held = versions::version(version).ok_or(Error::Format)?;
    let format = format::format(matrix).ok_or(Error::Format)?;
    let codewords = codewords::read(matrix, version, format.mask, held.codewords);
    let data = codewords::data(held, format, &codewords)?;
    Ok(Decoded {
        version,
        ecc: format.ecc,
        mask: format.mask,
        mirrored,
        payload: segments::decoded(&data, version)?,
    })
}

#[cfg(test)]
mod tests {
    use super::decoded;
    use crate::Error;
    use crate::format::version_codeword;
    use crate::matrix::Matrix;

    #[test]
    fn a_matrix_of_no_version_s_side_has_no_format() {
        assert_eq!(decoded(&Matrix::new(22, Vec::new())), Err(Error::Format));
    }

    #[test]
    fn version_information_naming_another_version_is_the_reason_said() {
        // A matrix of version 7's side that reads no other way, its
        // version information naming version 8.
        let side = 45;
        let mut modules = vec![false; side * side];
        let word = version_codeword(8);
        for bit in 0..18 {
            modules[(bit / 3) * side + side - 11 + bit % 3] = word & (1 << bit) != 0;
        }
        assert_eq!(
            decoded(&Matrix::new(side, modules)),
            Err(Error::VersionMismatch {
                measured: 7,
                encoded: 8
            })
        );
        // Naming its own version, the reason is the one the read failed
        // with.
        let mut modules = vec![false; side * side];
        let word = version_codeword(7);
        for bit in 0..18 {
            modules[(bit / 3) * side + side - 11 + bit % 3] = word & (1 << bit) != 0;
        }
        assert_eq!(decoded(&Matrix::new(side, modules)), Err(Error::Format));
    }

    #[test]
    fn a_blank_matrix_has_no_format() {
        assert_eq!(
            decoded(&Matrix::new(21, vec![false; 21 * 21])),
            Err(Error::Format)
        );
    }
}
