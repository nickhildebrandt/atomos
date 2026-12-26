// SPDX-License-Identifier: Apache-2.0

//! What the decoder's tests share: the JPEGs of `data/pictures`,
//! the pictures they were written from, and the decode of one.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_budget::{Budget, Limits};
use atomos_jpeg::{Damage, Decoded, Error, Jpeg, Output, Size};

/// The colours of the blocks, in the order the fixtures' writer used.
pub(crate) const COLOURS: [[u8; 3]; 8] = [
    [200, 30, 40],
    [20, 180, 60],
    [30, 40, 210],
    [240, 240, 20],
    [10, 10, 10],
    [250, 250, 250],
    [128, 64, 192],
    [90, 200, 200],
];

/// The inks of the blocks of `cmyk-inks.jpg`, cyan, magenta, yellow and
/// black, in the order its writer used: K of every level.
pub(crate) const INKS: [[u8; 4]; 8] = [
    [200, 30, 40, 0],
    [20, 180, 60, 64],
    [30, 40, 210, 128],
    [240, 240, 20, 192],
    [10, 10, 10, 255],
    [250, 250, 250, 32],
    [128, 64, 192, 96],
    [90, 200, 200, 160],
];

/// How far a sample of a flat block of a quality-100 JPEG may lie from the
/// block's colour: the rounding of the colour transform and of the
/// quantisation by ones (ITU-T T.81 A.3.4), for every fixture here.
pub(crate) const TOLERANCE: u8 = 3;

/// The bytes of `data/pictures/<name>`.
pub(crate) fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/data/pictures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a fixture")
}

/// The colour of the block that holds pixel (`x`, `y`) of a picture of
/// blocks `size` pixels a side.
pub(crate) fn colour(x: u32, y: u32, size: u32) -> [u8; 3] {
    let index = usize::try_from(x / size + 3 * (y / size)).expect("small");
    COLOURS[index % COLOURS.len()]
}

/// The grey ITU-R BT.601's weights give `rgb`, as Pillow converts.
pub(crate) fn grey(rgb: [u8; 3]) -> u8 {
    let [red, green, blue] = rgb.map(u32::from);
    u8::try_from((red * 299 + green * 587 + blue * 114 + 500) / 1000).expect("a byte")
}

/// The picture the fixtures were written from, `width` by `height`, in
/// `components` components: RGB as it is, grey by ITU-R BT.601's weights
/// as Pillow converts, CMYK as Pillow converts (C, M, Y the complements of
/// R, G, B; K nought).
pub(crate) fn source(width: u32, height: u32, components: u8) -> Vec<u8> {
    let mut samples = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let rgb = colour(x, y, 8);
            match components {
                1 => samples.push(grey(rgb)),
                3 => samples.extend_from_slice(&rgb),
                _ => samples.extend_from_slice(&[255 - rgb[0], 255 - rgb[1], 255 - rgb[2], 0]),
            }
        }
    }
    samples
}

/// The picture of inks `cmyk-inks.jpg` was written from, `width` by
/// `height`, as Adobe stores it: each ink inverted.
pub(crate) fn stored_inks(width: u32, height: u32) -> Vec<u8> {
    let mut samples = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let index = usize::try_from(x / 8 + 3 * (y / 8)).expect("small");
            samples.extend(INKS[index % INKS.len()].map(|ink| 255 - ink));
        }
    }
    samples
}

/// `value` times `by`, over 255, rounded to the nearest.
pub(crate) fn scaled(value: u8, by: u8) -> u8 {
    u8::try_from((u32::from(value) * u32::from(by) + 127) / 255).expect("a byte")
}

/// `rgb` in YCbCr by ITU-T T.871's equations, in millionths, rounded to
/// the nearest.
pub(crate) fn ycbcr(rgb: [u8; 3]) -> [u8; 3] {
    let [red, green, blue] = rgb.map(i64::from);
    let luma = 299_000 * red + 587_000 * green + 114_000 * blue;
    let blue_difference = 128_000_000 - 168_736 * red - 331_264 * green + 500_000 * blue;
    let red_difference = 128_000_000 + 500_000 * red - 418_688 * green - 81_312 * blue;
    [luma, blue_difference, red_difference]
        .map(|value| u8::try_from(((value + 500_000) / 1_000_000).clamp(0, 255)).expect("a byte"))
}

/// `ycc` turned to RGB by ITU-T T.871's equations, in millionths.
pub(crate) fn rgb_of(ycc: [u8; 3]) -> [u8; 3] {
    let [luma, blue, red] = ycc.map(i64::from);
    [
        luma * 1_000_000 + 1_402_000 * (red - 128),
        luma * 1_000_000 - 344_136 * (blue - 128) - 714_136 * (red - 128),
        luma * 1_000_000 + 1_772_000 * (blue - 128),
    ]
    .map(|value| u8::try_from((value / 1_000_000).clamp(0, 255)).expect("a byte"))
}

/// Whether every sample of `decoded` lies within [`TOLERANCE`] of
/// `expected`'s.
pub(crate) fn close(decoded: &[u8], expected: &[u8]) -> bool {
    decoded.len() == expected.len()
        && decoded
            .iter()
            .zip(expected)
            .all(|(decoded, expected)| decoded.abs_diff(*expected) <= TOLERANCE)
}

/// A budget of `bytes` and `work`.
pub(crate) fn budget(bytes: u64, work: u64) -> Budget {
    Budget::new(Limits { bytes, work })
}

/// A budget with no limit of its own.
pub(crate) fn unlimited() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// `data` read with damage refused and decoded in `output` at `size`, on
/// a budget without limits.
pub(crate) fn decoded(data: &[u8], output: Output, size: Size) -> Result<Decoded, Error> {
    let budget = unlimited();
    Jpeg::read(data, Damage::Refused, &budget)?.decode(output, size, &budget)
}

/// `data` with its Adobe `APP14` marker's transform code set to `code`, or
/// the marker taken out where `code` is `None`.
pub(crate) fn with_adobe(mut data: Vec<u8>, code: Option<u8>) -> Vec<u8> {
    let adobe = data
        .windows(5)
        .position(|window| window == b"Adobe")
        .expect("the fixture carries an Adobe marker");
    if let Some(code) = code {
        // "Adobe", the version (2 bytes), two flag words (4), the code.
        data[adobe + 11] = code;
    } else {
        // The marker (2 bytes) and its length (2), which counts itself.
        let length = usize::from(u16::from_be_bytes([data[adobe - 2], data[adobe - 1]]));
        data.drain(adobe - 4..adobe - 2 + length);
    }
    data
}

/// The offset of the first marker `code` in `data`.
pub(crate) fn marker(data: &[u8], code: u8) -> usize {
    data.windows(2)
        .position(|window| window == [0xFF, code])
        .expect("the marker")
}
