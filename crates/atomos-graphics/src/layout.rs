// SPDX-License-Identifier: Apache-2.0

//! Where each plane of a client's DMA-BUF lies, checked before the buffer
//! reaches EGL: a check of memory safety, not of courtesy. A GPU's driver
//! imports a DMA-BUF through the kernel, and the GPU's own page tables
//! bound what it reads; Mesa's software rasteriser maps the buffer and reads
//! it with the CPU, as far as the planes' offsets and strides say -- a plane
//! that claims more rows than its buffer holds is a read past the mapping,
//! and the compositor's end by `SIGBUS`. The software rasteriser reads a
//! buffer of the implicit modifier as a linear one. So a buffer read in rows
//! -- linear, or of the implicit modifier -- is taken only in a format whose
//! planes this module knows -- each plane's bytes per block of pixels and
//! its subsampling, as `drm_fourcc.h` defines them and the kernel's
//! `drm_format_info` lists them -- and only where every plane's last row
//! ends inside its DMA-BUF. A buffer in a tiled or compressed layout (an
//! explicit modifier other than linear) is only a GPU's: its layout is the
//! driver's, the kernel and the GPU hold the reads to the buffer, and what
//! is checked is what holds for every layout -- the first plane's rows
//! inside its buffer, and each other plane's first row inside its own
//! (wlroots' check).
//!
//! Its numbers come from another process, so every product is checked and
//! none may overflow. It is pure: the fuzz target `check_dmabuf_layout`
//! drives it.

use crate::geometry::Size;
use crate::renderer::IMPLICIT_MODIFIER;

/// `DRM_FORMAT_MOD_LINEAR`: rows one after another, no tiling.
pub const LINEAR_MODIFIER: u64 = 0;

/// One plane's place in its DMA-BUF, and how long that DMA-BUF is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedPlane {
    /// Where the plane begins, in bytes.
    pub offset: u32,
    /// The bytes from one row's start to the next's.
    pub stride: u32,
    /// The bytes its DMA-BUF holds.
    pub length: u64,
}

atomos_error::error! {
    /// Why a DMA-BUF's planes do not hold the buffer they describe.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Misplaced {
        /// A linear buffer of a format whose planes are not known here.
        #[error("the format {fourcc:#010x} has no plane layout known for a linear buffer")]
        Unknown {
            /// The DRM format.
            fourcc: u32,
        },
        /// The format has another number of planes.
        #[error("{given} planes, where the format has {planes}")]
        Planes {
            /// The planes given.
            given: usize,
            /// The planes the format has.
            planes: usize,
        },
        /// A plane's stride is shorter than its row.
        #[error("plane {plane}'s stride of {stride} bytes is shorter than its row of {row}")]
        StrideShort {
            /// The plane.
            plane: usize,
            /// Its stride.
            stride: u32,
            /// The bytes of its row.
            row: u64,
        },
        /// A plane's last byte lies past the end of its DMA-BUF.
        #[error("plane {plane} ends at byte {end}, past its DMA-BUF's {length}")]
        Outside {
            /// The plane.
            plane: usize,
            /// Where its last row ends.
            end: u64,
            /// The bytes its DMA-BUF holds.
            length: u64,
        },
    }
}

/// A plane of a format: the bytes of a block of pixels, the block's width,
/// and how many rows of the image a row of the plane covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plane {
    bytes: u64,
    across: u32,
    down: u32,
}

/// A plane of `bytes` a pixel, neither subsampled.
const fn whole(bytes: u64) -> Plane {
    Plane {
        bytes,
        across: 1,
        down: 1,
    }
}

/// A plane of `bytes` a block `across` pixels wide, a row of it covering
/// `down` rows of the image.
const fn sampled(bytes: u64, across: u32, down: u32) -> Plane {
    Plane {
        bytes,
        across,
        down,
    }
}

/// The formats whose planes are known, as `drm_fourcc.h` defines them: what
/// Mesa imports in a linear layout.
const FORMATS: &[([u8; 4], &[Plane])] = &[
    // Eight bits a channel, and ten, packed in four bytes.
    (*b"AR24", &[whole(4)]),
    (*b"XR24", &[whole(4)]),
    (*b"AB24", &[whole(4)]),
    (*b"XB24", &[whole(4)]),
    (*b"RA24", &[whole(4)]),
    (*b"RX24", &[whole(4)]),
    (*b"BA24", &[whole(4)]),
    (*b"BX24", &[whole(4)]),
    (*b"AR30", &[whole(4)]),
    (*b"XR30", &[whole(4)]),
    (*b"AB30", &[whole(4)]),
    (*b"XB30", &[whole(4)]),
    // Three bytes, two, one.
    (*b"RG24", &[whole(3)]),
    (*b"BG24", &[whole(3)]),
    (*b"RG16", &[whole(2)]),
    (*b"AR15", &[whole(2)]),
    (*b"AB15", &[whole(2)]),
    (*b"AR12", &[whole(2)]),
    (*b"AB12", &[whole(2)]),
    (*b"GR88", &[whole(2)]),
    (*b"R16 ", &[whole(2)]),
    (*b"R8  ", &[whole(1)]),
    (*b"GR32", &[whole(4)]),
    // Sixteen bits a channel: half floats, and integers.
    (*b"AB4H", &[whole(8)]),
    (*b"XB4H", &[whole(8)]),
    (*b"AR4H", &[whole(8)]),
    (*b"XR4H", &[whole(8)]),
    (*b"AB48", &[whole(8)]),
    (*b"XB48", &[whole(8)]),
    // Packed YUV: two pixels in four bytes or eight, one in four or eight.
    (*b"YUYV", &[sampled(4, 2, 1)]),
    (*b"YVYU", &[sampled(4, 2, 1)]),
    (*b"UYVY", &[sampled(4, 2, 1)]),
    (*b"VYUY", &[sampled(4, 2, 1)]),
    (*b"Y210", &[sampled(8, 2, 1)]),
    (*b"Y212", &[sampled(8, 2, 1)]),
    (*b"Y216", &[sampled(8, 2, 1)]),
    (*b"AYUV", &[whole(4)]),
    (*b"XYUV", &[whole(4)]),
    (*b"Y410", &[whole(4)]),
    (*b"Y412", &[whole(8)]),
    (*b"Y416", &[whole(8)]),
    // Luma, then chroma interleaved: halved down and across, or across.
    (*b"NV12", &[whole(1), sampled(2, 2, 2)]),
    (*b"NV21", &[whole(1), sampled(2, 2, 2)]),
    (*b"NV16", &[whole(1), sampled(2, 2, 1)]),
    (*b"P010", &[whole(2), sampled(4, 2, 2)]),
    (*b"P012", &[whole(2), sampled(4, 2, 2)]),
    (*b"P016", &[whole(2), sampled(4, 2, 2)]),
    // Ten bits packed: four luma samples in five bytes, and four chroma
    // values -- two pairs, of four pixels -- in five.
    (*b"NV15", &[sampled(5, 4, 1), sampled(5, 4, 2)]),
    (*b"NV20", &[sampled(5, 4, 1), sampled(5, 4, 1)]),
    // Luma, then each chroma alone.
    (*b"YU12", &[whole(1), sampled(1, 2, 2), sampled(1, 2, 2)]),
    (*b"YV12", &[whole(1), sampled(1, 2, 2), sampled(1, 2, 2)]),
    (*b"YU16", &[whole(1), sampled(1, 2, 1), sampled(1, 2, 1)]),
    (*b"YV16", &[whole(1), sampled(1, 2, 1), sampled(1, 2, 1)]),
    (*b"YU24", &[whole(1), whole(1), whole(1)]),
    (*b"YV24", &[whole(1), whole(1), whole(1)]),
    (*b"YU11", &[whole(1), sampled(1, 4, 1), sampled(1, 4, 1)]),
    (*b"YV11", &[whole(1), sampled(1, 4, 1), sampled(1, 4, 1)]),
    (*b"YUV9", &[whole(1), sampled(1, 4, 4), sampled(1, 4, 4)]),
    (*b"YVU9", &[whole(1), sampled(1, 4, 4), sampled(1, 4, 4)]),
];

/// The planes of `fourcc`, where they are known.
fn planes_of(fourcc: u32) -> Option<&'static [Plane]> {
    FORMATS
        .iter()
        .find(|(code, _)| u32::from_le_bytes(*code) == fourcc)
        .map(|(_, planes)| *planes)
}

/// Whether a buffer of `modifier` is read in rows, as a linear one: a
/// linear buffer, and one of the implicit modifier, which the software
/// rasteriser reads as linear.
#[must_use]
pub(crate) fn is_read_in_rows(modifier: u64) -> bool {
    matches!(modifier, LINEAR_MODIFIER | IMPLICIT_MODIFIER)
}

/// Whether a buffer of `fourcc` is one whose planes are known: the only
/// buffers read in rows ([`is_read_in_rows`]) imported.
#[must_use]
pub(crate) fn is_placed(fourcc: u32) -> bool {
    planes_of(fourcc).is_some()
}

/// Whether `planes`, each in its DMA-BUF, hold a buffer of `size` pixels of
/// `fourcc` in the layout `modifier` names. A size of no pixel -- which the
/// importer refuses before -- needs no row of any plane.
///
/// # Errors
///
/// [`Misplaced`], naming the plane that does not fit and how.
///
/// ```
/// use atomos_graphics::{LINEAR_MODIFIER, Misplaced, PlacedPlane, Size, check_dmabuf_layout};
///
/// let nv12 = u32::from_le_bytes(*b"NV12");
/// let size = Size { width: 4, height: 4 };
/// let luma = PlacedPlane { offset: 0, stride: 4, length: 24 };
/// let chroma = PlacedPlane { offset: 16, stride: 4, length: 24 };
/// assert_eq!(check_dmabuf_layout(nv12, LINEAR_MODIFIER, size, &[luma, chroma]), Ok(()));
/// let short = PlacedPlane { length: 23, ..chroma };
/// assert_eq!(
///     check_dmabuf_layout(nv12, LINEAR_MODIFIER, size, &[luma, short]),
///     Err(Misplaced::Outside { plane: 1, end: 24, length: 23 })
/// );
/// ```
pub fn check_dmabuf_layout(
    fourcc: u32,
    modifier: u64,
    size: Size,
    planes: &[PlacedPlane],
) -> Result<(), Misplaced> {
    if !is_read_in_rows(modifier) {
        return opaque(size, planes);
    }
    let known = planes_of(fourcc).ok_or(Misplaced::Unknown { fourcc })?;
    if known.len() != planes.len() {
        return Err(Misplaced::Planes {
            given: planes.len(),
            planes: known.len(),
        });
    }
    for (index, (plane, placed)) in known.iter().zip(planes).enumerate() {
        // A block of pixels is `across` wide: a row holds as many blocks as
        // it takes to cover the width, and the plane as many rows as it
        // takes to cover the height. A stride under 2^32 holds the row, so
        // the offset, 2^32 - 1 strides and a row stay within 64 bits.
        let row = u64::from(size.width.div_ceil(plane.across)) * plane.bytes;
        let rows = u64::from(size.height.div_ceil(plane.down));
        let stride = u64::from(placed.stride);
        if stride < row {
            return Err(Misplaced::StrideShort {
                plane: index,
                stride: placed.stride,
                row,
            });
        }
        // A plane of no row holds nothing past its offset.
        let end = u64::from(placed.offset)
            + match rows {
                0 => 0,
                _ => stride * (rows - 1) + row,
            };
        inside(index, end, placed.length)?;
    }
    Ok(())
}

/// What holds for a buffer of any layout: the first plane's rows lie inside
/// its DMA-BUF, at its stride, and each other plane's first row inside its
/// own -- a plane of no stride at least its first byte.
fn opaque(size: Size, planes: &[PlacedPlane]) -> Result<(), Misplaced> {
    for (index, placed) in planes.iter().enumerate() {
        let rows = if index == 0 { size.height } else { 1 };
        let end = u64::from(placed.offset) + u64::from(placed.stride) * u64::from(rows);
        inside(index, end.max(u64::from(placed.offset) + 1), placed.length)?;
    }
    Ok(())
}

/// Whether plane `plane`, ending at byte `end`, lies inside its DMA-BUF of
/// `length` bytes.
fn inside(plane: usize, end: u64, length: u64) -> Result<(), Misplaced> {
    if end > length {
        return Err(Misplaced::Outside { plane, end, length });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{
        LINEAR_MODIFIER, Misplaced, PlacedPlane, Plane, check_dmabuf_layout, is_placed,
        is_read_in_rows, planes_of, sampled, whole,
    };
    use crate::geometry::Size;
    use crate::renderer::IMPLICIT_MODIFIER;

    fn fourcc(code: [u8; 4]) -> u32 {
        u32::from_le_bytes(code)
    }

    const FOUR: Size = Size {
        width: 4,
        height: 4,
    };

    fn plane(offset: u32, stride: u32, length: u64) -> PlacedPlane {
        PlacedPlane {
            offset,
            stride,
            length,
        }
    }

    #[test]
    fn the_planes_are_those_the_kernel_lists() {
        // The kernel's drm_format_info (drivers/gpu/drm/drm_fourcc.c):
        // ARGB8888 4 bytes a pixel; YUYV 4 bytes a block 2 pixels wide;
        // NV12 a byte of luma a pixel and 2 bytes of chroma a 2x2 block;
        // P010 2 and 4; YUV410 a byte a pixel and a byte a 4x4 block twice.
        let pixel = |bytes| Plane {
            bytes,
            across: 1,
            down: 1,
        };
        let block = |bytes, across, down| Plane {
            bytes,
            across,
            down,
        };
        assert_eq!(whole(4), pixel(4));
        assert_eq!(sampled(2, 2, 2), block(2, 2, 2));
        for (code, planes) in [
            (*b"AR24", vec![pixel(4)]),
            (*b"YUYV", vec![block(4, 2, 1)]),
            (*b"NV12", vec![pixel(1), block(2, 2, 2)]),
            (*b"P010", vec![pixel(2), block(4, 2, 2)]),
            (*b"YUV9", vec![pixel(1), block(1, 4, 4), block(1, 4, 4)]),
        ] {
            assert_eq!(planes_of(fourcc(code)), Some(&planes[..]), "{code:?}");
        }
        assert_eq!(planes_of(fourcc(*b"ZZ99")), None);
    }

    #[test]
    fn a_buffer_of_the_implicit_modifier_is_held_to_the_linear_layout() {
        // The software rasteriser reads it as linear: ARGB8888, 4x4 at a
        // stride of 20, ends at 3 * 20 + 16 as a linear one does, where a
        // tiled one need only hold its four strides.
        let argb = fourcc(*b"AR24");
        assert_eq!(
            check_dmabuf_layout(argb, IMPLICIT_MODIFIER, FOUR, &[plane(0, 20, 75)]),
            Err(Misplaced::Outside {
                plane: 0,
                end: 76,
                length: 75
            })
        );
        assert_eq!(
            check_dmabuf_layout(argb, IMPLICIT_MODIFIER, FOUR, &[plane(0, 20, 76)]),
            Ok(())
        );
        assert_eq!(
            check_dmabuf_layout(
                fourcc(*b"ZZ99"),
                IMPLICIT_MODIFIER,
                FOUR,
                &[plane(0, 20, 76)]
            ),
            Err(Misplaced::Unknown {
                fourcc: fourcc(*b"ZZ99")
            })
        );
        assert!(is_read_in_rows(IMPLICIT_MODIFIER) && is_read_in_rows(LINEAR_MODIFIER));
        assert!(!is_read_in_rows((1 << 56) | 2));
    }

    #[test]
    fn a_linear_buffer_whose_last_row_ends_inside_is_taken_and_one_byte_less_is_not() {
        // ARGB8888, 4x4 at a stride of 20: the last row ends at 3 * 20 + 16.
        let argb = fourcc(*b"AR24");
        assert_eq!(
            check_dmabuf_layout(argb, LINEAR_MODIFIER, FOUR, &[plane(0, 20, 76)]),
            Ok(())
        );
        assert_eq!(
            check_dmabuf_layout(argb, LINEAR_MODIFIER, FOUR, &[plane(0, 20, 75)]),
            Err(Misplaced::Outside {
                plane: 0,
                end: 76,
                length: 75
            })
        );
        assert_eq!(
            check_dmabuf_layout(argb, LINEAR_MODIFIER, FOUR, &[plane(0, 15, 1 << 20)]),
            Err(Misplaced::StrideShort {
                plane: 0,
                stride: 15,
                row: 16
            })
        );
    }

    #[test]
    fn subsampled_planes_take_their_rows_and_blocks_rounded_up() {
        // NV12 of 5x3: luma 5 bytes a row, 3 rows; chroma 3 pairs a row
        // (6 bytes), 2 rows.
        let size = Size {
            width: 5,
            height: 3,
        };
        let nv12 = fourcc(*b"NV12");
        let luma = plane(0, 8, 64);
        assert_eq!(
            check_dmabuf_layout(nv12, LINEAR_MODIFIER, size, &[luma, plane(24, 8, 38)]),
            Ok(())
        );
        assert_eq!(
            check_dmabuf_layout(nv12, LINEAR_MODIFIER, size, &[luma, plane(24, 5, 64)]),
            Err(Misplaced::StrideShort {
                plane: 1,
                stride: 5,
                row: 6
            })
        );
        assert_eq!(
            check_dmabuf_layout(nv12, LINEAR_MODIFIER, size, &[luma, plane(24, 8, 37)]),
            Err(Misplaced::Outside {
                plane: 1,
                end: 38,
                length: 37
            })
        );
        // YUYV: two pixels in four bytes, so five take six blocks' bytes.
        assert_eq!(
            check_dmabuf_layout(fourcc(*b"YUYV"), LINEAR_MODIFIER, size, &[plane(0, 11, 64)]),
            Err(Misplaced::StrideShort {
                plane: 0,
                stride: 11,
                row: 12
            })
        );
        // YUV9: a chroma sample for each 4x4 block.
        let yuv9 = [plane(0, 5, 15), plane(0, 2, 2), plane(0, 2, 2)];
        assert_eq!(
            check_dmabuf_layout(fourcc(*b"YUV9"), LINEAR_MODIFIER, size, &yuv9),
            Ok(())
        );
    }

    #[test]
    fn a_linear_buffer_of_an_unknown_format_or_planes_miscounted_is_refused() {
        assert_eq!(
            check_dmabuf_layout(
                fourcc(*b"P030"),
                LINEAR_MODIFIER,
                FOUR,
                &[plane(0, 64, 1 << 20)]
            ),
            Err(Misplaced::Unknown {
                fourcc: fourcc(*b"P030")
            })
        );
        assert!(!is_placed(fourcc(*b"P030")));
        assert!(is_placed(fourcc(*b"NV12")));
        assert_eq!(
            check_dmabuf_layout(fourcc(*b"NV12"), LINEAR_MODIFIER, FOUR, &[plane(0, 4, 64)]),
            Err(Misplaced::Planes {
                given: 1,
                planes: 2
            })
        );
    }

    #[test]
    fn a_buffer_of_an_opaque_layout_keeps_its_first_plane_s_rows_and_every_start_inside() {
        // I915_FORMAT_MOD_Y_TILED: its layout is the driver's.
        let tiled = 0x0100_0000_0000_0002;
        let argb = fourcc(*b"AR24");
        let ccs = |offset| plane(offset, 128, 4096);
        assert_eq!(
            check_dmabuf_layout(argb, tiled, FOUR, &[plane(0, 512, 2048), ccs(3968)]),
            Ok(())
        );
        assert_eq!(
            check_dmabuf_layout(argb, tiled, FOUR, &[plane(0, 512, 2048), ccs(3969)]),
            Err(Misplaced::Outside {
                plane: 1,
                end: 4097,
                length: 4096
            })
        );
        assert_eq!(
            check_dmabuf_layout(argb, tiled, FOUR, &[plane(0, 512, 2047)]),
            Err(Misplaced::Outside {
                plane: 0,
                end: 2048,
                length: 2047
            })
        );
        // A plane that begins at its buffer's end, even of no stride.
        assert_eq!(
            check_dmabuf_layout(
                argb,
                tiled,
                FOUR,
                &[plane(0, 512, 2048), plane(4096, 0, 4096)]
            ),
            Err(Misplaced::Outside {
                plane: 1,
                end: 4097,
                length: 4096
            })
        );
    }

    #[test]
    fn a_size_of_no_pixel_needs_no_row_and_overflows_nothing() {
        let argb = fourcc(*b"AR24");
        for size in [
            Size {
                width: 0,
                height: 0,
            },
            Size {
                width: 4,
                height: 0,
            },
        ] {
            assert_eq!(
                check_dmabuf_layout(argb, LINEAR_MODIFIER, size, &[plane(0, 16, 0)]),
                Ok(()),
                "{size:?}"
            );
        }
        // The largest numbers: a stride that holds the row keeps the end
        // within 64 bits.
        let most = Size {
            width: u32::MAX / 4,
            height: u32::MAX,
        };
        assert_eq!(
            check_dmabuf_layout(
                argb,
                LINEAR_MODIFIER,
                most,
                &[plane(u32::MAX, u32::MAX, u64::MAX)]
            ),
            Ok(())
        );
    }

    #[test]
    fn each_refusal_is_said() {
        let said: Vec<String> = [
            Misplaced::Unknown {
                fourcc: 0x3033_3050,
            },
            Misplaced::Planes {
                given: 1,
                planes: 2,
            },
            Misplaced::StrideShort {
                plane: 1,
                stride: 5,
                row: 6,
            },
            Misplaced::Outside {
                plane: 0,
                end: 76,
                length: 75,
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the format 0x30333050 has no plane layout known for a linear buffer",
                "1 planes, where the format has 2",
                "plane 1's stride of 5 bytes is shorter than its row of 6",
                "plane 0 ends at byte 76, past its DMA-BUF's 75",
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_linear_plane_taken_holds_every_byte_of_its_rows(
            width in 1u32..=u32::MAX,
            height in 1u32..=u32::MAX,
            offset in any::<u32>(),
            stride in any::<u32>(),
            length in any::<u64>(),
        ) {
            // ARGB8888: a row is the width's four bytes.
            let size = Size { width, height };
            let placed = PlacedPlane { offset, stride, length };
            if check_dmabuf_layout(fourcc(*b"AR24"), LINEAR_MODIFIER, size, &[placed]).is_ok() {
                let row = u128::from(width) * 4;
                let end = u128::from(offset)
                    + u128::from(stride) * u128::from(height - 1)
                    + row;
                prop_assert!(u128::from(stride) >= row);
                prop_assert!(end <= u128::from(length));
            }
        }
    }
}
