// SPDX-License-Identifier: Apache-2.0

//! The lines compressed as PWG 5102.4 section 4.4 compresses them: the
//! standard's three samples written byte for byte, and the runs and the
//! repeats at their limits, each stream read back by the printer
//! simulator's reader as the band it was written from.
//!
//! Oracle: the standard's own octets (sections 4.4.1 to 4.4.3) and its
//! rules of the runs.

mod common;

use atomos_printer_raster::{Encoding, Format, Tone};

use common::cases::{self, Case};

/// Where a one-page PWG Raster stream's lines begin: its synchronisation
/// word and the page's header before them.
const LINES: usize = 4 + 1796;

/// The lines of a PWG Raster stream of `case`, the stream read back.
fn compressed(case: &Case) -> Vec<u8> {
    let stream = read_back(Format::Pwg, case);
    stream[LINES..].to_vec()
}

/// A one-page stream in `format` of `case`, read back by the printer
/// simulator's reader as its band where its encoding is continuous.
fn read_back(format: Format, case: &Case) -> Vec<u8> {
    let page = common::page(case.columns, case.lines, case.encoding);
    let stream = common::written(format, &[(page, case.band.clone())]);
    let read = common::read(&stream);
    if let Encoding::Grey(Tone::Continuous)
    | Encoding::Rgb(Tone::Continuous)
    | Encoding::Cmyk(Tone::Continuous) = case.encoding
    {
        assert_eq!(read.pages[0].pixels, case.band, "{}", case.name);
    }
    stream
}

#[test]
fn every_case_in_either_format_reads_back_as_its_band() {
    for case in cases::every() {
        for format in [Format::Pwg, Format::Apple] {
            if case.encoding.word(format).is_some() {
                read_back(format, &case);
            }
        }
    }
}

#[test]
fn the_standard_s_grey_sample_as_black_is_written_in_its_very_runs() {
    assert_eq!(
        compressed(&cases::grey_sample_as_black()),
        [
            0x00, 0xFE, 0x70, 0x87, 0x08, 0x00, 0xFE, 0x89, 0x88, 0x98, 0x03, 0x02, 0x88, 0x00,
            0xFE, 0x71, 0xC7, 0x1C, 0x00, 0x02, 0x00,
        ]
    );
}

#[test]
fn the_standard_s_colour_sample_is_written_in_its_very_octets() {
    let written = compressed(&cases::colour_sample());
    let mut octets = vec![
        0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x02, 0xFF, 0xFF, 0x00, 0x03, 0xFF, 0xFF, 0xFF,
    ];
    octets.extend([
        0x00, 0xFE, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x00,
    ]);
    octets.extend([
        0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0xFF,
    ]);
    octets.extend([
        0x00, 0x01, 0xFF, 0xFF, 0x00, 0x02, 0xFF, 0xFF, 0xFF, 0x02, 0x00, 0xFF, 0x00,
    ]);
    octets.extend([0x00, 0x02, 0xFF, 0xFF, 0x00, 0x02, 0xFF, 0xFF, 0xFF]);
    octets.extend([0xFF, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0xFF]);
    octets.extend([
        0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x02, 0xFF, 0xFF, 0x00, 0x03, 0xFF, 0xFF, 0xFF,
    ]);
    octets.extend([0x00, 0x07, 0xFF, 0xFF, 0xFF, 0x01, 0x07, 0xFF, 0x00, 0x00]);
    assert_eq!(octets.len(), 87, "the standard counts 87 octets");
    assert_eq!(written, octets);
}

#[test]
fn the_standard_s_cmyk_sample_is_written_in_its_very_octets() {
    let written = compressed(&cases::cmyk_sample());
    let mut octets = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0xFF, 0x00,
    ];
    octets.extend([0x03, 0x00, 0x00, 0x00, 0x00]);
    octets.extend([
        0x00, 0xFE, 0x00, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF,
    ]);
    octets.extend([0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
    octets.extend([0xFF, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]);
    octets.extend([
        0x00, 0x01, 0x00, 0x00, 0xFF, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ]);
    octets.extend([0x02, 0xFF, 0x00, 0xFF, 0x00]);
    octets.extend([
        0x00, 0x02, 0x00, 0x00, 0xFF, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ]);
    octets.extend([0xFF, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]);
    octets.extend([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0xFF, 0x00,
    ]);
    octets.extend([0x03, 0x00, 0x00, 0x00, 0x00]);
    octets.extend([0x00, 0x07, 0x00, 0x00, 0x00, 0x00]);
    octets.extend([0x01, 0x07, 0x00, 0xFF, 0xFF, 0x00]);
    assert_eq!(octets.len(), 108, "the standard counts 108 octets");
    assert_eq!(written, octets);
}

#[test]
fn a_line_of_one_colour_is_one_run_a_hundred_and_twenty_eight_pixels_at_a_time() {
    for (columns, runs) in [
        (1, vec![0x00, 0x30]),
        (128, vec![0x7F, 0x30]),
        (129, vec![0x7F, 0x30, 0x00, 0x30]),
        (256, vec![0x7F, 0x30, 0x7F, 0x30]),
        (257, vec![0x7F, 0x30, 0x7F, 0x30, 0x00, 0x30]),
    ] {
        let written = compressed(&cases::one_colour(columns));
        assert_eq!(written[0], 0, "one line");
        assert_eq!(written[1..], runs, "{columns} pixels");
    }
}

#[test]
fn alternating_pixels_are_one_literal_run_a_hundred_and_twenty_eight_pixels_at_a_time() {
    for columns in [2_usize, 127, 128, 129, 256, 257] {
        let case = cases::alternating(columns);
        let written = compressed(&case);
        let mut expected = vec![0];
        for run in case.band.chunks(128) {
            if run.len() == 1 {
                expected.extend([0x00, run[0]]);
            } else {
                expected.push(u8::try_from(257 - run.len()).expect("a literal's code"));
                expected.extend(run);
            }
        }
        assert_eq!(written, expected, "{columns} pixels");
    }
}

#[test]
fn a_line_repeated_is_written_once_for_up_to_two_hundred_and_fifty_six_lines() {
    for (lines, repeats) in [
        (1, vec![0x00]),
        (2, vec![0x01]),
        (256, vec![0xFF]),
        (257, vec![0xFF, 0x00]),
        (513, vec![0xFF, 0xFF, 0x00]),
    ] {
        let written = compressed(&cases::repeated(lines));
        let expected: Vec<u8> = repeats
            .iter()
            .flat_map(|&repeat| [repeat, 0x00, 0x80, 0x80, 0x80])
            .collect();
        assert_eq!(written, expected, "{lines} lines");
    }
}

#[test]
fn a_line_that_differs_from_the_one_before_ends_its_repeats() {
    assert_eq!(
        compressed(&cases::differing()),
        [0x01, 0x01, 0x10, 0x00, 0x01, 0x20, 0x00, 0x01, 0x10]
    );
}
