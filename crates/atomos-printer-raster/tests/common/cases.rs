// SPDX-License-Identifier: Apache-2.0

//! The compression's cases, shared by the tests that hold their streams
//! to the standard's octets (`compression.rs`) and to libcups's own reader
//! (`oracle.rs`): the standard's three samples, a line of one colour and
//! one of alternating pixels at the run's limits, a line repeated at the
//! repeat count's limits, a line that differs from the one before, and a
//! wide page of lines repeated past the limit that are not white.

use atomos_printer_raster::{Encoding, Halftone, Tone};

/// A page's worth of pixels and what it is.
pub(crate) struct Case {
    /// What the case is, for a failure's message.
    pub(crate) name: String,
    /// The page's width in pixels.
    pub(crate) columns: u32,
    /// The page's height in pixels.
    pub(crate) lines: u32,
    /// The encoding it is written in.
    pub(crate) encoding: Encoding,
    /// Its band, in the encoding's space.
    pub(crate) band: Vec<u8>,
}

/// `count` as a page's size.
fn size(count: usize) -> u32 {
    u32::try_from(count).expect("a page's size")
}

/// Section 4.4.1's 23 by 8 pixels of one-bit sGray, 1 white, as the band
/// of grey that writes them as black: every bit inverted, so 0 is white.
pub(crate) fn grey_sample_as_black() -> Case {
    let sample: [[u8; 3]; 8] = [
        [0x8F, 0x78, 0xF7],
        [0x76, 0x77, 0x67],
        [0x77; 3],
        [0x77; 3],
        [0x77; 3],
        [0x77; 3],
        [0x8E, 0x38, 0xE3],
        [0xFF; 3],
    ];
    let band = sample
        .iter()
        .flat_map(|line| {
            (0..23).map(move |pixel| {
                if line[pixel / 8] & (0x80 >> (pixel % 8)) == 0 {
                    0
                } else {
                    255
                }
            })
        })
        .collect();
    Case {
        name: "the standard's grey sample as black".to_owned(),
        columns: 23,
        lines: 8,
        encoding: Encoding::Black(Halftone::Threshold),
        band,
    }
}

/// The 8 by 8 figure of sections 4.4.2 and 4.4.3, in pixels of the five
/// colours its text names.
fn figure<const N: usize>(colours: [[u8; N]; 5]) -> Vec<u8> {
    let [white, yellow, blue, green, red] = colours;
    [
        [white, yellow, yellow, yellow, white, white, white, white],
        [yellow, blue, yellow, white, white, white, green, white],
        [yellow, yellow, white, white, white, green, green, green],
        [yellow, yellow, yellow, white, white, white, green, white],
        [white, yellow, yellow, yellow, white, white, white, white],
        [white; 8],
        [red; 8],
        [red; 8],
    ]
    .as_flattened()
    .as_flattened()
    .to_vec()
}

/// Section 4.4.2's sample in sRGB.
pub(crate) fn colour_sample() -> Case {
    Case {
        name: "the standard's sRGB sample".to_owned(),
        columns: 8,
        lines: 8,
        encoding: Encoding::Rgb(Tone::Continuous),
        band: figure([
            [0xFF, 0xFF, 0xFF],
            [0xFF, 0xFF, 0x00],
            [0x00, 0x00, 0xFF],
            [0x00, 0xFF, 0x00],
            [0xFF, 0x00, 0x00],
        ]),
    }
}

/// Section 4.4.3's sample in device CMYK.
pub(crate) fn cmyk_sample() -> Case {
    Case {
        name: "the standard's CMYK sample".to_owned(),
        columns: 8,
        lines: 8,
        encoding: Encoding::Cmyk(Tone::Continuous),
        band: figure([
            [0x00, 0x00, 0x00, 0x00],
            [0x00, 0x00, 0xFF, 0x00],
            [0xFF, 0xFF, 0x00, 0x00],
            [0xFF, 0x00, 0xFF, 0x00],
            [0x00, 0xFF, 0xFF, 0x00],
        ]),
    }
}

/// A line of `columns` pixels of one grey.
pub(crate) fn one_colour(columns: usize) -> Case {
    Case {
        name: format!("a line of {columns} pixels of one grey"),
        columns: size(columns),
        lines: 1,
        encoding: Encoding::Grey(Tone::Continuous),
        band: vec![0x30; columns],
    }
}

/// A line of `columns` pixels alternately black and white.
pub(crate) fn alternating(columns: usize) -> Case {
    Case {
        name: format!("a line of {columns} alternating pixels"),
        columns: size(columns),
        lines: 1,
        encoding: Encoding::Grey(Tone::Continuous),
        band: (0..columns)
            .map(|pixel| if pixel % 2 == 0 { 0 } else { 255 })
            .collect(),
    }
}

/// `lines` lines of one sRGB pixel, all one grey that is not white.
pub(crate) fn repeated(lines: usize) -> Case {
    Case {
        name: format!("{lines} equal lines of one pixel"),
        columns: 1,
        lines: size(lines),
        encoding: Encoding::Rgb(Tone::Continuous),
        band: vec![0x80; 3 * lines],
    }
}

/// Four lines of two pixels, the third unlike the others.
pub(crate) fn differing() -> Case {
    Case {
        name: "a line unlike the one before".to_owned(),
        columns: 2,
        lines: 4,
        encoding: Encoding::Grey(Tone::Continuous),
        band: [[0x10, 0x10], [0x10, 0x10], [0x20, 0x20], [0x10, 0x10]]
            .as_flattened()
            .to_vec(),
    }
}

/// A page 300 pixels wide of 600 lines in `encoding`: blocks of 257, 300
/// and 43 equal lines, none white, each of its own pattern.
pub(crate) fn wide_repeats(encoding: Encoding) -> Case {
    let samples = encoding.space().samples();
    let pattern =
        |block: usize, x: usize| u8::try_from((x / 3 + block * 50) % 200 + 20).expect("a sample");
    let mut band = Vec::new();
    for (block, count) in [257, 300, 43].into_iter().enumerate() {
        let line: Vec<u8> = (0..300 * samples).map(|x| pattern(block, x)).collect();
        for _ in 0..count {
            band.extend_from_slice(&line);
        }
    }
    Case {
        name: format!("600 lines of 300 pixels in {encoding:?}, repeated past the limit"),
        columns: 300,
        lines: 600,
        encoding,
        band,
    }
}

/// Every case.
pub(crate) fn every() -> Vec<Case> {
    let mut cases = vec![
        grey_sample_as_black(),
        colour_sample(),
        cmyk_sample(),
        differing(),
    ];
    for columns in [1, 2, 127, 128, 129, 256, 257] {
        cases.push(one_colour(columns));
        cases.push(alternating(columns));
    }
    for lines in [1, 2, 256, 257, 513] {
        cases.push(repeated(lines));
    }
    for encoding in [
        Encoding::Grey(Tone::Continuous),
        Encoding::Rgb(Tone::Continuous),
        Encoding::Black(Halftone::Threshold),
    ] {
        cases.push(wide_repeats(encoding));
    }
    cases
}
