// SPDX-License-Identifier: GPL-3.0-or-later

//! A page a scanner sent the Document Scanner, decoded by
//! `atomos-document-scanner-model`'s `pixels` with `png` and `zune-jpeg`
//! (decision 0246; CONTRIBUTING.md 7: every parser boundary): the bytes
//! come from a network scanner nobody vouches for. The first byte chooses
//! the media type the service named and the turn, the rest is the page.
//! What is checked, beside no panic:
//!
//! - a header read is one of pixels within the bound, and a page refused
//!   is refused as the decoding's reasons say -- no PNG and no JPEG, too
//!   many pixels, or corrupt;
//! - a page decoded is the size and samples its header said, its rows
//!   whole;
//! - turned, it keeps its pixels and swaps its sides where a quarter turn
//!   does; cropped to its own middle, it is that rectangle; reduced, no
//!   side is longer than asked, and its colours are as many as before.

use atomos_document_scanner_model::pixels::{self, MAXIMUM_PIXELS, Rectangle, Rotation};

/// The media types the service names a page by, the last none it reads.
const MEDIA: [&str; 3] = ["image/png", "image/jpeg", "image/tiff"];

/// The turns a page may be given.
const TURNS: [Rotation; 4] = [
    Rotation::Upright,
    Rotation::Right,
    Rotation::Half,
    Rotation::Left,
];

/// Pages decoded at most, in pixels, so that a run stays fast: the bound
/// of the header itself is checked for every input.
const DECODED: u64 = 1 << 20;

/// One run.
fn exercise(data: &[u8]) {
    let Some((&chosen, page)) = data.split_first() else {
        return;
    };
    let media = MEDIA[usize::from(chosen & 3) % MEDIA.len()];
    let turn = TURNS[usize::from(chosen >> 2) % TURNS.len()];
    let header = match pixels::header(media, page) {
        Ok(header) => header,
        Err(refused) => {
            assert!(
                matches!(
                    refused,
                    pixels::Undecodable::Format { .. }
                        | pixels::Undecodable::TooLarge { .. }
                        | pixels::Undecodable::Corrupt(_)
                ),
                "refused for a reason of the decoding"
            );
            return;
        }
    };
    let area = u64::from(header.width) * u64::from(header.height);
    assert!(
        area > 0 && area <= MAXIMUM_PIXELS,
        "a header within the bound"
    );
    if area > DECODED {
        return;
    }
    let Ok(decoded) = pixels::decode(media, page) else {
        return;
    };
    assert_eq!(
        (decoded.width, decoded.height, decoded.colour),
        (header.width, header.height, header.colour),
        "decoded as the header said"
    );
    let row = usize::try_from(decoded.width).unwrap_or(usize::MAX) * decoded.colour.samples();
    assert_eq!(
        decoded.samples.len(),
        row * usize::try_from(decoded.height).unwrap_or(usize::MAX),
        "rows whole"
    );
    let turned = decoded.rotated(turn);
    assert_eq!(
        turned.samples.len(),
        decoded.samples.len(),
        "turned, its pixels kept"
    );
    if turn.sideways() {
        assert_eq!(
            (turned.width, turned.height),
            (decoded.height, decoded.width)
        );
    }
    let middle = Rectangle {
        x: turned.width / 4,
        y: turned.height / 4,
        width: (turned.width / 2).max(1),
        height: (turned.height / 2).max(1),
    };
    if let Some(cropped) = turned.cropped(middle) {
        assert_eq!(
            (cropped.width, cropped.height),
            (middle.width, middle.height)
        );
    }
    let reduced = turned.reduced(16);
    assert!(
        reduced.width <= 16 && reduced.height <= 16,
        "reduced to what was asked"
    );
    assert_eq!(reduced.colour, turned.colour, "reduced, its colours kept");
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("decode_scanned_page: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
