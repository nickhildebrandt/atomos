// SPDX-License-Identifier: GPL-3.0-or-later

//! A PNG a program must not trust, worked by the decode helper as it works
//! one under its confinement -- format, metadata by the one reader, the
//! decoding by `png`, the resize, the colour management of its code points
//! or its profile by `moxcms` (decisions 0233, 0235 and 0247;
//! CONTRIBUTING.md 7: every parser boundary). The first byte chooses the
//! box and the colour asked for, the rest is the picture; a picture that
//! is no PNG is the JPEG target's. What is checked, and nothing more:
//!
//! - the picture is a frame or refused, never a panic, and refused only as
//!   too many pixels, corrupt or of colours that do not convert -- the
//!   reasons of the work, not of the reading;
//! - a frame holds to the protocol: exactly the fit of the picture into
//!   the box turned by its orientation, its pixels its header's length,
//!   its header written and read back as itself, the space asked for;
//! - its record is written as a metadata block.
//!
//! Checksums: the CRC32 of each PNG chunk that atomos-png's reader of the
//! picture's metadata checks, a chunk refused there dropping the metadata
//! alone; the png crate checks none in a fuzzing build.

use atomos_picture::protocol::{self, Colour, Format, Message, Refusal, Request, Size, Space};
use atomos_picture_loader::answer;

/// The boxes asked for: a thumbnail's, a window's, a large screen's, and
/// none -- the picture whole.
const BOXES: [Option<(u32, u32)>; 4] = [Some((64, 64)), Some((320, 200)), Some((2560, 1600)), None];

/// The colours asked for.
const COLOURS: [Colour; 4] = [
    Colour::Native,
    Colour::Into(Space::Srgb),
    Colour::Into(Space::DisplayP3),
    Colour::Into(Space::Rec2020),
];

/// One run.
fn exercise(data: &[u8]) {
    let Some((&chosen, picture)) = data.split_first() else {
        return;
    };
    if Format::of_signature(picture) != Some(Format::Png) {
        return;
    }
    let colour = COLOURS[usize::from(chosen >> 4) % COLOURS.len()];
    let request = match BOXES[usize::from(chosen) % BOXES.len()] {
        Some((width, height)) => Request::fitted(width, height, colour).unwrap_or(Request::whole(colour)),
        None => Request::whole(colour),
    };
    match answer(picture, request) {
        Ok(made) => {
            let header = made.header;
            let size = match request.size() {
                Size::Fitted { width, height } if made.record.file_orientation().transposes() => {
                    protocol::fitted(header.stored_width, header.stored_height, height, width)
                }
                Size::Fitted { width, height } => {
                    protocol::fitted(header.stored_width, header.stored_height, width, height)
                }
                Size::Whole => (header.stored_width, header.stored_height),
            };
            assert_eq!((header.width, header.height), size, "the fit");
            assert_eq!(made.pixels.len() as u64, header.length(), "the rows whole");
            assert_eq!(
                protocol::read(&Message::Frame(header).bytes()),
                Ok(Message::Frame(header)),
                "a header in the protocol's bounds"
            );
            if let Colour::Into(space) = colour {
                assert_eq!(header.space, space, "the space asked for");
            }
            assert!(made.metadata().is_ok(), "a record written");
        }
        Err(refusal) => assert!(
            matches!(
                refusal,
                Refusal::TooManyPixels | Refusal::Corrupt | Refusal::Colour
            ),
            "a refusal of the work: {refusal:?}"
        ),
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
        eprintln!("decode_picture_png: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
