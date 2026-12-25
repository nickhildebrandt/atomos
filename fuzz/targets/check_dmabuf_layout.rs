// SPDX-License-Identifier: Apache-2.0

//! Where each plane of a client's DMA-BUF lies, checked before the buffer
//! reaches EGL (§7: every parser boundary; decision 0113): the check that
//! keeps Mesa's software rasteriser, which maps a DMA-BUF and reads it as
//! far as its planes say, inside the memory it mapped. A format, a
//! modifier, a size, and up to four planes, each an offset, a stride and
//! its DMA-BUF's length, as a client chooses them. Whatever they are, the
//! check ends in an acceptance or a refusal -- never in a panic or an
//! overflow -- and it accepts only planes whose bytes lie inside their
//! DMA-BUFs: of a buffer read in rows (linear, or of the implicit modifier)
//! the first plane, which no format subsamples, its offset, its stride for
//! each row but the last and a row of a byte per pixel, and every other
//! plane its offset, its stride for each row but the last a quarter of the
//! height needs at the least, and a byte; a buffer of any other layout its
//! first plane's rows and every plane's first byte. Each refusal says what
//! it found, and said again the same.
//!
//! The input is read as a byte that picks the format -- one of a list of
//! the formats `drm_fourcc.h` defines, or one it does not -- a byte whose
//! low two bits pick the layout -- linear, the implicit modifier, or a
//! tiled one -- the width and the height as
//! little-endian `u32`s, a byte whose low two bits are the planes given
//! less one, then four planes of the offset and the stride as
//! little-endian `u32`s and the length as a little-endian `u64`; an input
//! that is shorter reads zeros for the rest.
//!
//! Checksums: none.

use atomos_graphics::{
    IMPLICIT_MODIFIER, LINEAR_MODIFIER, Misplaced, PlacedPlane, Size, check_dmabuf_layout,
};

/// The bytes of one plane.
const PLANE: usize = 4 + 4 + 8;

/// The bytes one input is read from.
const INPUT: usize = 1 + 1 + 4 + 4 + 1 + 4 * PLANE;

/// Formats a client may name: packed, semi-planar and planar ones, and one
/// `drm_fourcc.h` does not define.
const FORMATS: [&[u8; 4]; 8] = [
    b"AR24", b"RG16", b"YUYV", b"NV12", b"P010", b"YU12", b"YUV9", b"ZZ99",
];

/// `I915_FORMAT_MOD_Y_TILED`: a layout only a GPU's driver knows.
const TILED: u64 = (1 << 56) | 2;

/// The most rows of the image one row of a plane covers in any format
/// `drm_fourcc.h` defines (`YUV410`'s chroma).
const DEEPEST: u32 = 4;

/// One run: the check, and what its verdict promises, held to it.
fn exercise(data: &[u8]) {
    let mut bytes = [0; INPUT];
    let taken = data.len().min(INPUT);
    bytes[..taken].copy_from_slice(&data[..taken]);
    let word =
        |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let fourcc = u32::from_le_bytes(*FORMATS[usize::from(bytes[0]) % FORMATS.len()]);
    let modifier = match bytes[1] & 3 {
        0 => LINEAR_MODIFIER,
        1 => IMPLICIT_MODIFIER,
        _ => TILED,
    };
    let linear = modifier != TILED;
    let size = Size {
        width: word(2),
        height: word(6),
    };
    let count = usize::from(bytes[10] & 3) + 1;
    let planes: Vec<PlacedPlane> = (0..count)
        .map(|index| {
            let at = 11 + index * PLANE;
            let mut length = [0; 8];
            length.copy_from_slice(&bytes[at + 8..at + 16]);
            PlacedPlane {
                offset: word(at),
                stride: word(at + 4),
                length: u64::from_le_bytes(length),
            }
        })
        .collect();
    let verdict = check_dmabuf_layout(fourcc, modifier, size, &planes);
    // Said again the same: the check holds no state.
    assert_eq!(
        verdict,
        check_dmabuf_layout(fourcc, modifier, size, &planes)
    );
    match verdict {
        Ok(()) if linear => {
            let some = size.width > 0 && size.height > 0;
            for (index, plane) in planes.iter().enumerate() {
                let (rows, row) = match index {
                    0 => (i128::from(size.height), i128::from(size.width)),
                    _ => (i128::from(size.height.div_ceil(DEEPEST)), 1),
                };
                let least = i128::from(plane.offset)
                    + i128::from(plane.stride) * (rows - 1).max(0)
                    + if some { row } else { 0 };
                assert!(least <= i128::from(plane.length), "{plane:?} of {size:?}");
            }
        }
        Ok(()) => {
            for (index, plane) in planes.iter().enumerate() {
                let rows = if index == 0 {
                    i128::from(size.height)
                } else {
                    1
                };
                let end = (i128::from(plane.offset) + i128::from(plane.stride) * rows)
                    .max(i128::from(plane.offset) + 1);
                assert!(end <= i128::from(plane.length), "{plane:?} of {size:?}");
            }
        }
        Err(Misplaced::Unknown { fourcc: said }) => {
            assert!(linear);
            assert_eq!(said, fourcc);
        }
        Err(Misplaced::Planes {
            given,
            planes: wanted,
        }) => {
            assert!(linear);
            assert_eq!(given, planes.len());
            assert_ne!(given, wanted);
            assert!((1..=3).contains(&wanted));
        }
        Err(Misplaced::StrideShort { plane, stride, row }) => {
            assert!(linear);
            assert_eq!(stride, planes[plane].stride);
            assert!(u64::from(stride) < row);
        }
        Err(Misplaced::Outside { plane, end, length }) => {
            assert_eq!(length, planes[plane].length);
            assert!(end > length);
            assert!(end >= u64::from(planes[plane].offset));
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_dmabuf_layout: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
