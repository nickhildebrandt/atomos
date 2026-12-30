// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/main.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the reference pictures read by the png crate, the
// budget, the bits written by hand and the packed rows unpacked are
// atomos's own.

//! What the crate's integration tests share: the streams and reference
//! pictures of `fixtures/`, a sink that keeps each row as pixels and holds
//! the decoder to its contract, the comparison of a decode with its
//! reference, and a writer of coded bits for the streams a test states
//! itself.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::io::Cursor;
use std::path::PathBuf;

use atomos_budget::{Budget, Limits, Stop};
use atomos_ccitt::{Coding, Decoded, Error, Parameters, RowSink, decode};
use atomos_error::said;

/// A picture as rows of pixels, true for white.
pub(crate) type Bitmap = Vec<Vec<bool>>;

/// The fixtures' directory.
fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

/// The coded stream `fixtures/streams/<name>.hex`: upstream's bytes
/// written as hexadecimal digits, two a byte, in lines of 64 digits.
pub(crate) fn stream(name: &str) -> Vec<u8> {
    let path = fixtures().join("streams").join(format!("{name}.hex"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    let digits: String = text.split_whitespace().collect();
    atomos_hexadecimal::decode(digits)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
}

/// The reference picture `fixtures/references/<name>.png`, each pixel white
/// where its first sample is above half.
pub(crate) fn reference(name: &str) -> Bitmap {
    let path = fixtures().join("references").join(format!("{name}.png"));
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().expect("the reference is a PNG");
    let mut pixels = vec![0; reader.output_buffer_size().expect("its size fits")];
    let frame = reader.next_frame(&mut pixels).expect("its frame decodes");
    let width = usize::try_from(frame.width).expect("a width fits");
    // Expanded to 8 bits a sample, a line holds the samples of each pixel
    // in turn: grey, grey and alpha, or red, green and blue.
    let samples = frame.line_size / width;
    pixels
        .chunks(frame.line_size)
        .take(usize::try_from(frame.height).expect("a height fits"))
        .map(|line| {
            line.chunks(samples)
                .take(width)
                .map(|pixel| pixel[0] > 127)
                .collect()
        })
        .collect()
}

/// A budget with no limit of its own.
pub(crate) fn unlimited() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// Group 4 parameters for a picture of `columns` and `rows`, nothing else
/// set: the base every test changes.
pub(crate) fn parameters(columns: u32, rows: u32) -> Parameters {
    Parameters {
        columns,
        rows: Some(rows),
        coding: Coding::Group4,
        end_of_line: false,
        encoded_byte_align: false,
        end_of_block: false,
        damaged_rows_before_error: 0,
    }
}

/// A sink that keeps each row as pixels and holds the decoder to the
/// contract of [`RowSink`]: changes ascending, each inside the row.
#[derive(Debug)]
pub(crate) struct Collector {
    columns: u32,
    pub(crate) rows: Bitmap,
}

impl Collector {
    /// An empty picture of rows of `columns` pixels.
    pub(crate) fn new(columns: u32) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }
}

impl RowSink for Collector {
    fn row(&mut self, changes: &[u32]) -> Result<(), Stop> {
        assert!(
            changes.windows(2).all(|pair| pair[0] < pair[1]),
            "{changes:?}"
        );
        assert!(
            changes.iter().all(|&change| change < self.columns),
            "{changes:?}"
        );
        self.rows.push(pixels(changes, self.columns));
        Ok(())
    }
}

/// The pixels of a row of `columns` from its changes, true for white.
pub(crate) fn pixels(changes: &[u32], columns: u32) -> Vec<bool> {
    (0..columns)
        .map(|column| changes.partition_point(|&change| change <= column) % 2 == 0)
        .collect()
}

/// `data` decoded under `parameters` into a [`Collector`], with no budget
/// of its own.
pub(crate) fn decoded(data: &[u8], parameters: &Parameters) -> (Result<Decoded, Error>, Bitmap) {
    let mut collector = Collector::new(parameters.columns);
    let result = decode(data, parameters, &mut collector, &unlimited());
    (result, collector.rows)
}

/// Asserts that `stream` decodes under the parameters `change` makes of
/// the reference's size to `reference`, reading every byte.
pub(crate) fn check(stream_name: &str, reference_name: &str, change: impl FnOnce(&mut Parameters)) {
    check_consumed(stream_name, reference_name, None, change);
}

/// Asserts that `stream` decodes under the parameters `change` makes of
/// the reference's size to `reference`'s first rows -- as many as the
/// parameters ask for -- reading `consumed` bytes, or every byte.
pub(crate) fn check_consumed(
    stream_name: &str,
    reference_name: &str,
    consumed: Option<usize>,
    change: impl FnOnce(&mut Parameters),
) {
    let data = stream(stream_name);
    let reference = reference(reference_name);
    let mut parameters = parameters(
        u32::try_from(reference[0].len()).expect("a width fits"),
        u32::try_from(reference.len()).expect("a height fits"),
    );
    change(&mut parameters);
    let (result, rows) = decoded(&data, &parameters);
    let decoded = result.unwrap_or_else(|error| panic!("{stream_name}: {}", said(&error)));
    let expected = parameters.rows.map_or(reference.len(), |wanted| {
        reference
            .len()
            .min(usize::try_from(wanted).expect("rows fit"))
    });
    assert_eq!(rows.len(), expected, "{stream_name}: the rows");
    assert_eq!(decoded.rows, u32::try_from(expected).expect("rows fit"));
    assert_same(&rows, &reference, stream_name);
    assert_eq!(
        decoded.consumed,
        consumed.unwrap_or(data.len()),
        "{stream_name}: the bytes read"
    );
}

/// Asserts that every row of `rows` is its row of `reference`, naming the
/// first pixel that differs.
pub(crate) fn assert_same(rows: &[Vec<bool>], reference: &[Vec<bool>], what: &str) {
    for (y, (actual, expected)) in rows.iter().zip(reference).enumerate() {
        assert_eq!(actual.len(), expected.len(), "{what}: row {y}'s length");
        if let Some(x) = actual
            .iter()
            .zip(expected)
            .position(|(actual_pixel, expected_pixel)| actual_pixel != expected_pixel)
        {
            panic!("{what}: the first difference is at row {y}, column {x}");
        }
    }
}

/// Bytes of the bits written as `0` and `1`, padded with zeros to a whole
/// byte; any other character is a separator for the reader's eye.
pub(crate) fn bits(written: &str) -> Vec<u8> {
    let bits: Vec<bool> = written
        .chars()
        .filter_map(|character| match character {
            '0' => Some(false),
            '1' => Some(true),
            _ => None,
        })
        .collect();
    bits.chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0, |byte, (index, &bit)| byte | u8::from(bit) << (7 - index))
        })
        .collect()
}

/// T.4's end-of-line code (4.1.2).
pub(crate) const END_OF_LINE: &str = "000000000001";
