// SPDX-License-Identifier: Apache-2.0

//! The buffer a Wayland client asks to be made of the DMA-BUF planes it
//! added (`zwp_linux_buffer_params_v1.create` and `create_immed`), checked
//! as the protocol has it before the compositor imports a byte of it (§7:
//! every parser boundary; roadmap M22.5): up to four planes, each with an
//! offset, a stride, a modifier and its DMA-BUF's length, or none where its
//! descriptor is no DMA-BUF; a width, a height, a format, the flags, and
//! whether the format is served. Whatever they are, the check ends in an
//! acceptance or a refusal -- never in a panic or an overflow -- and its
//! verdict is the one done again here, in a width nothing can overflow.
//!
//! The input is read as four planes of 19 bytes -- whether it was added,
//! the offset and the stride as little-endian `u32`s, the modifier's low
//! byte, whether its descriptor is a DMA-BUF, the length's low 32 bits as
//! a little-endian `u32` and its high byte -- then the width and the height
//! as little-endian `i32`s, the format and the flags as little-endian
//! `u32`s, and a byte whose lowest bit says whether the format is served;
//! an input that is shorter reads zeros for the rest.

use atomos_wayland::geometry::Size;
use atomos_wayland::linux_dmabuf::{Added, Checked, MOST_PLANES, Refused, check_params};

/// The bytes of one plane.
const PLANE: usize = 1 + 4 + 4 + 1 + 1 + 4 + 1;

/// The bytes one input is read from.
const INPUT: usize = MOST_PLANES * PLANE + 4 * 4 + 1;

/// `zwp_linux_buffer_params_v1.flags`: `y_invert`, the one taken.
const Y_INVERT: u32 = 1;

/// The verdict, reckoned again: the protocol's checks in its order.
fn reckoned(
    planes: &[Option<Added>; MOST_PLANES],
    (width, height): (i32, i32),
    fourcc: u32,
    flags: u32,
    served: bool,
) -> Result<Checked, Refused> {
    if width <= 0 || height <= 0 {
        return Err(Refused::Dimensions { width, height });
    }
    let first_gap = planes
        .iter()
        .position(Option::is_none)
        .unwrap_or(MOST_PLANES);
    if first_gap == 0 || planes[first_gap..].iter().any(Option::is_some) {
        return Err(Refused::Incomplete(first_gap));
    }
    let added = &planes[..first_gap];
    let modifier = added[0].map(|plane| plane.modifier).unwrap_or_default();
    if added
        .iter()
        .flatten()
        .any(|plane| plane.modifier != modifier)
    {
        return Err(Refused::Mixed);
    }
    let format = atomos_wayland::linux_dmabuf::Format { fourcc, modifier };
    if !served {
        return Err(Refused::Unadvertised(format));
    }
    for (index, plane) in added.iter().flatten().enumerate() {
        let length = plane.length.ok_or(Refused::NotDmabuf(index))?;
        let rows = if index == 0 { i128::from(height) } else { 1 };
        let end = i128::from(plane.offset) + i128::from(plane.stride) * rows;
        if end > i128::from(length) {
            return Err(Refused::Outside {
                plane: index,
                end: u64::try_from(end).expect("under 2^64"),
                length,
            });
        }
    }
    if flags & !Y_INVERT != 0 {
        return Err(Refused::Flags(flags));
    }
    Ok(Checked {
        size: Size::new(width, height),
        format,
        planes: first_gap,
        y_inverted: flags == Y_INVERT,
    })
}

/// One run: the check against the verdict reckoned again.
fn exercise(data: &[u8]) {
    let mut bytes = [0; INPUT];
    let taken = data.len().min(INPUT);
    bytes[..taken].copy_from_slice(&data[..taken]);
    let word = |at: usize| [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    let planes: [Option<Added>; MOST_PLANES] = std::array::from_fn(|index| {
        let at = index * PLANE;
        (bytes[at] & 1 == 1).then(|| Added {
            offset: u32::from_le_bytes(word(at + 1)),
            stride: u32::from_le_bytes(word(at + 5)),
            modifier: u64::from(bytes[at + 9]),
            length: (bytes[at + 10] & 1 == 1).then(|| {
                u64::from(u32::from_le_bytes(word(at + 11))) | u64::from(bytes[at + 15]) << 32
            }),
        })
    });
    let at = MOST_PLANES * PLANE;
    let (width, height) = (
        i32::from_le_bytes(word(at)),
        i32::from_le_bytes(word(at + 4)),
    );
    let fourcc = u32::from_le_bytes(word(at + 8));
    let flags = u32::from_le_bytes(word(at + 12));
    let served = bytes[at + 16] & 1 == 1;
    let checked = check_params(&planes, Size::new(width, height), fourcc, flags, |format| {
        assert_eq!(format.fourcc, fourcc);
        served
    });
    assert_eq!(
        checked,
        reckoned(&planes, (width, height), fourcc, flags, served)
    );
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
        eprintln!("check_dmabuf_params: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
