// SPDX-License-Identifier: GPL-3.0-or-later

//! A photo's metadata, read by `atomos-image-viewer-model` through its
//! allow-list from a JPEG, PNG or TIFF a person opens, which anyone may
//! have made (§7: every parser boundary). The reading ends in a record or
//! a refusal, never in a panic; a record written without its location
//! reads back without it, and a JPEG given its metadata afresh -- the
//! lossless save of a turned photo -- reads back with that orientation.
//!
//! Checksums: the CRC32 of each PNG chunk of a PNG picture; JPEG and TIFF
//! carry none.

use atomos_image_viewer_model::metadata::{self, Privacy, exif, jpeg};
use atomos_image_viewer_model::saving::Location;

/// One run: the bytes read as metadata; the record written again without
/// its location, its public entries read back unchanged and fitting a
/// JPEG's segment; written with it, every entry read back unchanged; and,
/// for a JPEG, written into the bytes as the lossless save of a turned
/// photo, which reads back with that orientation.
fn exercise(data: &[u8]) {
    let Ok(record) = metadata::read(data) else {
        return;
    };
    let public: Vec<&exif::Entry> = record
        .entries
        .iter()
        .filter(|entry| metadata::privacy(entry.directory, entry.tag) == Some(Privacy::Public))
        .collect();
    let written = record
        .exif(Location::Removed, 1)
        .expect("a record read is written");
    assert!(
        written.len() <= jpeg::LARGEST_BLOCK,
        "a record read fits its segment"
    );
    let again = exif::read(&written).expect("a block the model wrote reads back");
    assert_eq!(
        again.entries.iter().collect::<Vec<_>>(),
        public,
        "the public entries stay"
    );
    assert_eq!(again.orientation, Some(1));
    let kept = exif::read(
        &record
            .exif(Location::Kept, 6)
            .expect("a record read is written"),
    )
    .expect("a block the model wrote");
    assert_eq!(
        kept.entries, record.entries,
        "every entry stays with the location"
    );
    if data.starts_with(&jpeg::START) {
        let turned = jpeg::with_exif(
            data,
            &record
                .exif(Location::Kept, 6)
                .expect("a record read is written"),
        )
        .expect("a JPEG whose metadata was read is written");
        let read = metadata::read(&turned).map(|record| record.orientation);
        assert_eq!(read, Ok(Some(6)), "a turned JPEG says its orientation");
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
        eprintln!("read_picture_metadata: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
