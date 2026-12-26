// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/main.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the budget every decode draws on, its bytes checked
// to come back, and the decode's own width and height are atomos's own.

//! What the crate's integration tests share: the streams and reference
//! pictures of `fixtures/`, a decode on a budget that checks its bytes
//! come back, and the comparison of a decode with its reference, sample
//! by sample within a tolerance, interleaved or its components side by
//! side.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::io::Cursor;
use std::path::PathBuf;

use atomos_budget::{Budget, Limits, Resource};
use atomos_error::said;
use atomos_jpeg2000::{ColourSpace, Error, Image, Settings};

/// The fixtures' directory.
fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

/// The stream `fixtures/streams/<name>.j2k` or `<name>.jp2`.
pub(crate) fn stream(name: &str) -> Vec<u8> {
    let path = ["j2k", "jp2"]
        .iter()
        .map(|extension| {
            fixtures()
                .join("streams")
                .join(format!("{name}.{extension}"))
        })
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("no stream named {name}"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
}

/// A budget with no limit of its own.
pub(crate) fn unlimited() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// A picture: its size, channels and samples, interleaved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Picture {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) channels: usize,
    pub(crate) samples: Vec<u8>,
}

/// A reference picture and how far a decode may differ from it.
pub(crate) struct Reference {
    name: String,
    picture: Picture,
    tolerance: u8,
}

/// The reference picture `fixtures/references/<name>.png`, 8 bits a
/// sample.
pub(crate) fn reference(name: &str) -> Reference {
    let path = fixtures().join("references").join(format!("{name}.png"));
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    let mut reader = png::Decoder::new(Cursor::new(bytes))
        .read_info()
        .expect("the reference is a PNG");
    let mut samples = vec![0; reader.output_buffer_size().expect("its size fits")];
    let frame = reader.next_frame(&mut samples).expect("its frame decodes");
    assert_eq!(frame.bit_depth, png::BitDepth::Eight, "{name}: 8 bits");
    samples.truncate(frame.buffer_size());
    // A row of 8-bit samples holds a byte for each channel of each pixel.
    let width = usize::try_from(frame.width).expect("a width fits");
    Reference {
        name: name.to_owned(),
        picture: Picture {
            width: frame.width,
            height: frame.height,
            channels: frame.line_size / width.max(1),
            samples,
        },
        tolerance: 0,
    }
}

impl Reference {
    /// The reference with `tolerance` the largest difference allowed.
    pub(crate) fn tolerance(mut self, tolerance: u8) -> Self {
        self.tolerance = tolerance;
        self
    }

    /// Asserts that `actual`, decoded from `stream`, is the reference
    /// within its tolerance.
    pub(crate) fn compare(&self, stream: &str, actual: &Picture) {
        let expected = &self.picture;
        assert_eq!(
            (actual.width, actual.height),
            (expected.width, expected.height),
            "{stream}: the size of {}",
            self.name
        );
        assert_eq!(
            actual.channels, expected.channels,
            "{stream}: the channels of {}",
            self.name
        );
        assert_eq!(actual.samples.len(), expected.samples.len());
        let mismatch = actual
            .samples
            .iter()
            .zip(&expected.samples)
            .position(|(actual, expected)| actual.abs_diff(*expected) > self.tolerance);
        if let Some(index) = mismatch {
            let pixel = index / actual.channels;
            let width = usize::try_from(actual.width).expect("a width fits");
            panic!(
                "{stream}: component {} at row {}, column {}: {} where {} has {}",
                index % actual.channels,
                pixel / width,
                pixel % width,
                actual.samples[index],
                self.name,
                expected.samples[index],
            );
        }
    }
}

/// `image` decoded on a budget of its own, whose bytes all come back
/// when the decode is dropped.
pub(crate) fn decode_image(image: &Image<'_>) -> Result<Picture, Error> {
    let budget = unlimited();
    let decoded = image.decode(&budget)?;
    assert_eq!(
        (decoded.width(), decoded.height()),
        image.decoded_size(),
        "the decode has the size the image says"
    );
    let picture = Picture {
        width: decoded.width(),
        height: decoded.height(),
        channels: decoded.channels(),
        samples: decoded.samples().to_vec(),
    };
    let (samples, reservation) = decoded.into_parts();
    assert_eq!(
        reservation.bytes(),
        u64::try_from(samples.len()).expect("a length fits"),
        "the decode holds the bytes of its samples"
    );
    drop(reservation);
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte comes back");
    Ok(picture)
}

/// The stream `name` read with `settings` and decoded.
pub(crate) fn decode(name: &str, settings: &Settings) -> Result<Picture, Error> {
    let data = stream(name);
    let budget = unlimited();
    let image = Image::read(&data, settings, &budget)?;
    decode_image(&image)
}

/// Asserts that the stream `name` decodes to `expected`.
pub(crate) fn check(name: &str, expected: &Reference) {
    check_with(name, &Settings::default(), expected);
}

/// Asserts that the stream `name` read with `settings` decodes to
/// `expected`.
pub(crate) fn check_with(name: &str, settings: &Settings, expected: &Reference) {
    let actual = decode(name, settings).unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    expected.compare(name, &actual);
}

/// Asserts that the stream `name`'s components, side by side in each
/// row, are `expected`, a picture of one channel.
pub(crate) fn check_components(name: &str, expected: &Reference) {
    let actual = decode(name, &Settings::default())
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    expected.compare(name, &side_by_side(&actual));
}

/// Asserts that the raw codestream `name`, read as of `colour_channels`
/// colour channels, has its components side by side as `expected`.
pub(crate) fn check_codestream_components(name: &str, colour_channels: u8, expected: &Reference) {
    let data = stream(name);
    let budget = unlimited();
    let actual = Image::read_codestream(&data, colour_channels, &Settings::default(), &budget)
        .and_then(|image| decode_image(&image))
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    expected.compare(name, &side_by_side(&actual));
}

/// `picture`'s channels side by side in each row: one channel, as wide
/// as the picture times its channels.
pub(crate) fn side_by_side(picture: &Picture) -> Picture {
    let channels = picture.channels;
    let width = usize::try_from(picture.width).expect("a width fits");
    let samples = picture
        .samples
        .chunks_exact(width * channels)
        .flat_map(|row| {
            (0..channels).flat_map(move |channel| row.iter().skip(channel).step_by(channels))
        })
        .copied()
        .collect();
    Picture {
        width: picture.width * u32::try_from(channels).expect("channels fit"),
        height: picture.height,
        channels: 1,
        samples,
    }
}

/// Asserts that the stream `name` read with `settings` fails with
/// `expected`.
pub(crate) fn check_error(name: &str, settings: &Settings, expected: &Error) {
    match decode(name, settings) {
        Ok(_) => panic!("{name}: decoded where it should fail"),
        Err(error) => assert_eq!(&error, expected, "{name}"),
    }
}

/// Asserts that the header of the stream `name` gives a colour space
/// that `expected` accepts and, where `alpha`, an opacity last.
pub(crate) fn assert_header(name: &str, expected: impl Fn(&ColourSpace<'_>) -> bool, alpha: bool) {
    let data = stream(name);
    let budget = unlimited();
    let image = Image::read(&data, &Settings::default(), &budget)
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    assert!(
        expected(image.colour_space()),
        "{name}: {:?}",
        image.colour_space()
    );
    assert_eq!(image.has_alpha(), alpha, "{name}");
}
