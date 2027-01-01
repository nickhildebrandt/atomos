// SPDX-License-Identifier: Apache-2.0

//! Whether a client's pixels fit what they claim to be: the check before
//! any of them reaches GL (desktop-quality US-11). Its numbers come from
//! another process, so every product is checked and none may overflow.

use crate::format::Format;
use crate::geometry::Size;

atomos_error::error! {
    /// Why pixels do not fit their geometry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Misfit {
        /// The size holds no pixel.
        #[error("the size {size} holds no pixel")]
        Empty {
            /// The size.
            size: Size,
        },
        /// A row's stride is shorter than its pixels.
        #[error("a stride of {stride} bytes is shorter than a row of {row} bytes")]
        StrideShort {
            /// The stride.
            stride: usize,
            /// The bytes of a row's pixels.
            row: usize,
        },
        /// The stride does not hold a whole number of pixels.
        #[error("a stride of {stride} bytes is not a whole number of {bytes_per_pixel}-byte pixels")]
        StrideUneven {
            /// The stride.
            stride: usize,
            /// The bytes of a pixel.
            bytes_per_pixel: usize,
        },
        /// The memory is shorter than its rows.
        #[error("{length} bytes are short of the {needed} the rows take")]
        Short {
            /// The bytes there are.
            length: usize,
            /// The bytes the rows take.
            needed: usize,
        },
        /// The rows' bytes do not fit a number.
        #[error("the rows' bytes do not fit a number")]
        Overflow,
    }
}

/// Whether `length` bytes hold `size` pixels of `format`, a row every
/// `stride` bytes: the last row needs its pixels only, not its stride.
///
/// # Errors
///
/// Each way the geometry does not fit, as [`Misfit`] names them.
///
/// ```
/// use atomos_graphics::{Format, Size, Misfit, check_upload};
///
/// let size = Size { width: 2, height: 2 };
/// assert_eq!(check_upload(Format::Argb8888, size, 12, 20), Ok(()));
/// assert_eq!(
///     check_upload(Format::Argb8888, size, 12, 19),
///     Err(Misfit::Short { length: 19, needed: 20 })
/// );
/// ```
pub fn check_upload(
    format: Format,
    size: Size,
    stride: usize,
    length: usize,
) -> Result<(), Misfit> {
    if size.is_empty() {
        return Err(Misfit::Empty { size });
    }
    let bytes_per_pixel = format.bytes_per_pixel();
    let width = usize::try_from(size.width).map_err(|_| Misfit::Overflow)?;
    let row = width.checked_mul(bytes_per_pixel).ok_or(Misfit::Overflow)?;
    if stride < row {
        return Err(Misfit::StrideShort { stride, row });
    }
    if !stride.is_multiple_of(bytes_per_pixel) {
        return Err(Misfit::StrideUneven {
            stride,
            bytes_per_pixel,
        });
    }
    let rows = usize::try_from(size.height - 1).map_err(|_| Misfit::Overflow)?;
    let needed = rows
        .checked_mul(stride)
        .and_then(|bytes| bytes.checked_add(row))
        .ok_or(Misfit::Overflow)?;
    if length < needed {
        return Err(Misfit::Short { length, needed });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Misfit, check_upload};
    use crate::format::Format;
    use crate::geometry::Size;

    #[test]
    fn each_misfit_is_named() {
        let size = Size {
            width: 4,
            height: 3,
        };
        assert_eq!(
            check_upload(
                Format::Xrgb8888,
                Size {
                    width: 0,
                    height: 3
                },
                16,
                64
            ),
            Err(Misfit::Empty {
                size: Size {
                    width: 0,
                    height: 3
                }
            })
        );
        assert_eq!(
            check_upload(Format::Xrgb8888, size, 15, 64),
            Err(Misfit::StrideShort {
                stride: 15,
                row: 16
            })
        );
        assert_eq!(
            check_upload(Format::Xrgb8888, size, 18, 64),
            Err(Misfit::StrideUneven {
                stride: 18,
                bytes_per_pixel: 4
            })
        );
        assert_eq!(
            check_upload(Format::Xrgb8888, size, 20, 55),
            Err(Misfit::Short {
                length: 55,
                needed: 56
            })
        );
        assert_eq!(check_upload(Format::Xrgb8888, size, 20, 56), Ok(()));
        assert_eq!(
            check_upload(Format::Xrgb8888, size, usize::MAX - 3, usize::MAX),
            Err(Misfit::Overflow)
        );
    }

    #[test]
    fn each_misfit_says_its_numbers() {
        assert_eq!(
            Misfit::Empty {
                size: Size {
                    width: 0,
                    height: 1
                }
            }
            .to_string(),
            "the size 0x1 holds no pixel"
        );
        assert_eq!(
            Misfit::StrideShort { stride: 3, row: 4 }.to_string(),
            "a stride of 3 bytes is shorter than a row of 4 bytes"
        );
        assert_eq!(
            Misfit::StrideUneven {
                stride: 6,
                bytes_per_pixel: 4
            }
            .to_string(),
            "a stride of 6 bytes is not a whole number of 4-byte pixels"
        );
        assert_eq!(
            Misfit::Short {
                length: 1,
                needed: 2
            }
            .to_string(),
            "1 bytes are short of the 2 the rows take"
        );
        assert_eq!(
            Misfit::Overflow.to_string(),
            "the rows' bytes do not fit a number"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn exactly_the_geometry_that_fits_is_accepted(
            width in 0_u32..5000,
            height in 0_u32..5000,
            stride in 0_usize..30_000,
            length in 0_usize..200_000_000,
        ) {
            let size = Size { width, height };
            let fits = width > 0
                && height > 0
                && stride >= width as usize * 4
                && stride.is_multiple_of(4)
                && length >= (height as usize - 1) * stride + width as usize * 4;
            prop_assert_eq!(check_upload(Format::Argb8888, size, stride, length).is_ok(), fits);
        }

        #[test]
        fn no_geometry_makes_it_panic(width: u32, height: u32, stride: usize, length: usize) {
            let accepted = check_upload(Format::Abgr8888, Size { width, height }, stride, length).is_ok();
            // What is accepted holds at least one whole row, at its stride.
            let row = u64::from(width) * 4;
            prop_assert!(!accepted || (row <= length as u64 && row <= stride as u64 && height > 0));
        }
    }
}
