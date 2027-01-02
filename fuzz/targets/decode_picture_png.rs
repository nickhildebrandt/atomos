// SPDX-License-Identifier: GPL-3.0-or-later

//! A PNG a program must not trust, worked by the decode helper as it works
//! one under its confinement -- format, metadata by the one reader, the
//! decoding by `png`, the colour management of its code points or its
//! profile by `moxcms` (decisions 0233, 0235 and 0247;
//! CONTRIBUTING.md 7: every parser boundary). The first byte chooses the
//! box, the region and the pixels asked for, the rest is the picture; a picture that
//! is no PNG is the JPEG target's. What is checked, and nothing more:
//!
//! - the picture is a frame or refused, never a panic, and refused only as
//!   too many pixels, corrupt, of colours that do not convert or of a
//!   region outside the picture -- the
//!   reasons of the work, not of the reading;
//! - a frame holds to the protocol: of the region asked for, at a
//!   reduction whose size of it holds the fit of the region into the box
//!   turned by its orientation, the region itself where the whole was
//!   asked for; its pixels its header's length, its header written and
//!   read back as itself; finished pixels in the space asked for;
//! - its orientation is written as a metadata block that reads back as
//!   itself.
//!
//! Checksums: the CRC32 of each PNG chunk that atomos-png's reader of the
//! picture's metadata checks, a chunk refused there dropping the metadata
//! alone; the png crate checks none in a fuzzing build.

use atomos_picture::protocol::{self, Colour, Format, Message, Pixels, Refusal, Request, Size};
use atomos_picture_loader::answer;
use atomos_raster::{CodePoints, Region};

/// The boxes asked for: a thumbnail's, a window's, a large screen's, and
/// none -- the picture whole.
const BOXES: [Option<(u32, u32)>; 4] = [Some((64, 64)), Some((320, 200)), Some((2560, 1600)), None];

/// The pixels asked for.
const PIXELS: [Pixels; 5] = [
    Pixels::Finished(Colour::Native),
    Pixels::Finished(Colour::Into(CodePoints::SRGB)),
    Pixels::Finished(Colour::Into(CodePoints::DISPLAY_P3)),
    Pixels::Finished(Colour::Into(CodePoints::BT2020_SRGB_TRANSFER)),
    Pixels::Planes,
];

/// The regions asked for: the whole picture, a corner, and one away from
/// the corner.
const REGIONS: [Option<Region>; 3] = [
    None,
    Some(Region {
        x: 0,
        y: 0,
        width: 7,
        height: 5,
    }),
    Some(Region {
        x: 3,
        y: 9,
        width: 40,
        height: 17,
    }),
];

/// One run.
fn exercise(data: &[u8]) {
    let Some((&chosen, picture)) = data.split_first() else {
        return;
    };
    if Format::of_signature(picture) != Some(Format::Png) {
        return;
    }
    let pixels = PIXELS[usize::from(chosen >> 4) % PIXELS.len()];
    let region = REGIONS[usize::from(chosen >> 2) % REGIONS.len()];
    let Ok(whole) = Request::whole(pixels) else {
        return;
    };
    let request = match BOXES[usize::from(chosen) % BOXES.len()] {
        Some((width, height)) => Request::fitted(width, height, pixels).unwrap_or(whole),
        None => whole,
    };
    let request = match region {
        Some(region) => request.of_region(region).unwrap_or(request),
        None => request,
    };
    match answer(picture, request) {
        Ok(made) => {
            let header = made.header;
            let asked = request
                .region()
                .unwrap_or_else(|| Region::whole(header.stored_width, header.stored_height));
            assert_eq!(header.region, asked, "the region asked for");
            assert_eq!(
                (header.width, header.height),
                protocol::reduced(header.region, header.reduction),
                "the region at its reduction"
            );
            let (width, height) = (header.region.width, header.region.height);
            match request.size() {
                Size::Fitted {
                    width: wide,
                    height: high,
                } => {
                    let (wide, high) = if made.orientation.transposes() {
                        (high, wide)
                    } else {
                        (wide, high)
                    };
                    let fit = protocol::fitted(width, height, wide, high);
                    assert!(
                        header.width >= fit.0 && header.height >= fit.1,
                        "the fit held"
                    );
                }
                Size::Whole => assert_eq!(header.reduction, 1, "the whole at its own scale"),
            }
            assert_eq!(
                made.pixels.len() as u64,
                header.length(),
                "the planes whole"
            );
            assert_eq!(
                protocol::read(&Message::Frame(header).bytes()),
                Ok(Message::Frame(header)),
                "a header in the protocol's bounds"
            );
            if let Pixels::Finished(Colour::Into(points)) = pixels {
                assert_eq!(header.colour, points, "the space asked for");
            }
            assert_eq!(
                protocol::orientation(&made.metadata()),
                Some(made.orientation),
                "the orientation written as a metadata block"
            );
        }
        Err(refusal) => assert!(
            matches!(
                refusal,
                Refusal::SideTooLong(_)
                    | Refusal::TooManyPixels(_)
                    | Refusal::Corrupt
                    | Refusal::Colour
                    | Refusal::Region
            ),
            "a refusal of the work: {refusal:?}"
        ),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
