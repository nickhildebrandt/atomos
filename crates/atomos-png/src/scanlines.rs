// SPDX-License-Identifier: Apache-2.0

//! What a picture's image data inflates to (W3C PNG Specification, third
//! edition, sections 7.2 and 8.2): the one statement of it, for a reader
//! that judges a PNG by its header before it holds the rest -- how large
//! the file may be, how far its rows may inflate.

/// Adam7's seven passes (section 8.2), each where it begins and how far
/// apart its pixels lie: the column, the row, the columns across and the
/// rows down.
const ADAM7: [(u32, u32, u32, u32); 7] = [
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
];

/// The bytes the image data of a picture `width` by `height` pixels of
/// `bits` bits each inflates to: each scanline its filter type's byte and
/// its pixels, filled to a whole byte (section 7.2); of each of Adam7's
/// seven passes where the picture is `interlaced`, a pass of no pixels
/// having no scanline and so no filter byte either (section 8.2). A
/// picture's bits a pixel are its bit depth times its samples: at most 64.
/// Past 64 bits of bytes -- sides near 2^31 -- it is `u64::MAX`, more than
/// any bound.
#[must_use]
pub fn filtered_bytes(width: u32, height: u32, bits: u32, interlaced: bool) -> u64 {
    if !interlaced {
        return scanlines(width, height, bits);
    }
    ADAM7
        .iter()
        .map(|&(column, row, across, down)| {
            scanlines(
                width.saturating_sub(column).div_ceil(across),
                height.saturating_sub(row).div_ceil(down),
                bits,
            )
        })
        .fold(0, u64::saturating_add)
}

/// The bytes of `height` scanlines of `width` pixels of `bits` bits each,
/// each with its filter type's byte: none where there is no pixel.
fn scanlines(width: u32, height: u32, bits: u32) -> u64 {
    if width == 0 {
        return 0;
    }
    let row = (u64::from(width) * u64::from(bits)).div_ceil(8) + 1;
    row.saturating_mul(u64::from(height))
}

#[cfg(test)]
mod tests {
    use super::filtered_bytes;

    /// Verifies: REQ-FORMAT-316. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn a_picture_row_after_row_is_its_rows_each_with_its_filter_byte() {
        // Three pixels of eight-bit RGB with opacity, two rows.
        assert_eq!(filtered_bytes(3, 2, 32, false), 2 * (1 + 12));
        // Bits that fill no whole byte are filled to one: five pixels of
        // one bit are a byte.
        assert_eq!(filtered_bytes(5, 1, 1, false), 2);
        assert_eq!(filtered_bytes(9, 1, 1, false), 3);
        // Sixteen-bit RGB with opacity: eight bytes a pixel.
        assert_eq!(filtered_bytes(65_535, 1, 64, false), 1 + 65_535 * 8);
    }

    /// Verifies: REQ-FORMAT-316. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn an_interlaced_picture_is_the_scanlines_of_its_seven_passes() {
        // One pixel lies in the first pass alone: one scanline.
        assert_eq!(filtered_bytes(1, 1, 8, true), 2);
        // Eight by eight pixels of a byte: the passes are 1x1, 1x1, 2x1,
        // 2x2, 4x2, 4x4 and 8x4 -- 15 scanlines and 64 pixels.
        assert_eq!(filtered_bytes(8, 8, 8, true), 15 + 64);
        // Two by two of a bit: passes 1 (1x1), 6 (1x1) and 7 (2x1) --
        // three scanlines, each filled to a byte after its filter byte.
        assert_eq!(filtered_bytes(2, 2, 1, true), 3 * 2);
        // A row of no pixels in a pass is no scanline: a picture one pixel
        // tall has no second row, and its passes 3, 5 and 7 none.
        assert_eq!(
            filtered_bytes(8, 1, 8, true),
            [1, 1, 0, 2, 0, 4, 0]
                .iter()
                .map(|pixels| if *pixels == 0 { 0 } else { 1 + pixels })
                .sum::<u64>()
        );
    }

    /// Verifies: REQ-FORMAT-316. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn a_picture_past_sixty_four_bits_of_bytes_is_more_than_any_bound() {
        let largest = 0x7fff_ffff;
        assert_eq!(filtered_bytes(largest, largest, 64, false), u64::MAX);
        assert_eq!(filtered_bytes(largest, largest, 64, true), u64::MAX);
        assert_eq!(filtered_bytes(0, 5, 8, false), 0);
    }
}
