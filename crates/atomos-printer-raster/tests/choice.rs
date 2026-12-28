// SPDX-License-Identifier: Apache-2.0

//! The choice rule as a decision table: printers as they state themselves
//! -- an Apple-Raster-only Samsung C43x, a printer of `black_1` alone, one
//! of `cmyk_8` and `black_1`, one of every type in both formats, one of
//! sRGB alone -- against each colour mode; and every cause the print
//! service tells a person, with its keyword.
//!
//! Oracle: the rule's table in the crate's documentation, from IPP
//! Everywhere (PWG 5100.14), PWG 5102.4 Table 12, CUPS's `ppd-cache.c` and
//! CUPS pull request 1840; the causes as the brief and its clarity round
//! list them -- a colour job printed in grey, a printer whose only raster
//! types atomos does not write -- with the printer that takes no raster at
//! all.

use atomos_printer_raster::{
    Choice, Encoding, Format, Halftone, Mode, Notice, Stated, Tone, Unprintable, choose,
};

/// Words as a printer's answer holds them.
fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|&word| word.to_owned()).collect()
}

/// The choice for a printer of `formats`, `apple` and `pwg` in `mode`.
fn chosen(
    formats: &[&str],
    apple: &[&str],
    pwg: &[&str],
    mode: Mode,
) -> Result<Choice, Unprintable> {
    let (formats, apple, pwg) = (words(formats), words(apple), words(pwg));
    choose(
        &Stated {
            formats: &formats,
            apple: &apple,
            pwg: &pwg,
        },
        mode,
    )
}

/// The choice of `format` and `encoding`, drawn in `mode`, told nothing.
fn plain(format: Format, encoding: Encoding, mode: Mode) -> Choice {
    Choice {
        format,
        encoding,
        mode,
        notice: None,
    }
}

/// A Samsung C43x's formats: Apple Raster and no PWG Raster (libcupsfilters
/// issue 435), its types as an `AirPrint` colour laser states them.
const SAMSUNG: [&str; 3] = [
    "application/octet-stream",
    "application/x-COLOR-GDI",
    "image/urf",
];

/// An `AirPrint` colour laser's `urf-supported`.
const SAMSUNG_URF: [&str; 10] = [
    "CP1", "DM1", "IS1", "MT1-3", "OB10", "PQ4", "RS600", "SRGB24", "V1.4", "W8",
];

#[test]
fn a_printer_of_apple_raster_alone_is_written_apple_raster_in_every_mode() {
    use Encoding::{Grey, Rgb};
    assert_eq!(
        chosen(&SAMSUNG, &SAMSUNG_URF, &[], Mode::Colour),
        Ok(plain(Format::Apple, Rgb(Tone::Continuous), Mode::Colour))
    );
    assert_eq!(
        chosen(&SAMSUNG, &SAMSUNG_URF, &[], Mode::Monochrome),
        Ok(plain(
            Format::Apple,
            Grey(Tone::Continuous),
            Mode::Monochrome
        ))
    );
    assert_eq!(
        chosen(&SAMSUNG, &SAMSUNG_URF, &[], Mode::BiLevel),
        Ok(plain(Format::Apple, Grey(Tone::Thresholded), Mode::BiLevel))
    );
}

#[test]
fn a_printer_of_one_bit_black_alone_is_dithered_and_a_colour_job_to_it_is_said_printed_in_grey() {
    let pwg = ["image/pwg-raster", "image/jpeg"];
    assert_eq!(
        chosen(&pwg, &[], &["black_1"], Mode::Colour),
        Ok(Choice {
            format: Format::Pwg,
            encoding: Encoding::Black(Halftone::Dither),
            mode: Mode::Monochrome,
            notice: Some(Notice::PrintedInGrey),
        })
    );
    assert_eq!(
        chosen(&pwg, &[], &["black_1"], Mode::Monochrome),
        Ok(plain(
            Format::Pwg,
            Encoding::Black(Halftone::Dither),
            Mode::Monochrome
        ))
    );
    assert_eq!(
        chosen(&pwg, &[], &["black_1"], Mode::BiLevel),
        Ok(plain(
            Format::Pwg,
            Encoding::Black(Halftone::Threshold),
            Mode::BiLevel
        ))
    );
}

#[test]
fn a_colour_job_to_a_printer_of_cmyk_and_one_bit_black_keeps_its_colour() {
    let pwg = ["image/pwg-raster"];
    let types = ["black_1", "cmyk_8"];
    assert_eq!(
        chosen(&pwg, &[], &types, Mode::Colour),
        Ok(plain(
            Format::Pwg,
            Encoding::Cmyk(Tone::Continuous),
            Mode::Colour
        ))
    );
    assert_eq!(
        chosen(&pwg, &[], &types, Mode::Monochrome),
        Ok(plain(
            Format::Pwg,
            Encoding::Black(Halftone::Dither),
            Mode::Monochrome
        ))
    );
    assert_eq!(
        chosen(&pwg, &[], &types, Mode::BiLevel),
        Ok(plain(
            Format::Pwg,
            Encoding::Black(Halftone::Threshold),
            Mode::BiLevel
        ))
    );
}

#[test]
fn apple_raster_comes_before_pwg_raster_within_one_encoding_and_one_bit_black_first_for_bi_level() {
    let both = ["application/pdf", "image/pwg-raster", "image/urf"];
    let urf = ["V1.4", "W8-16", "SRGB24-48", "DEVCMYK32-64", "DM3"];
    let pwg = ["black_1", "sgray_8", "srgb_8", "cmyk_8"];
    assert_eq!(
        chosen(&both, &urf, &pwg, Mode::Colour),
        Ok(plain(
            Format::Apple,
            Encoding::Rgb(Tone::Continuous),
            Mode::Colour
        ))
    );
    assert_eq!(
        chosen(&both, &urf, &pwg, Mode::Monochrome),
        Ok(plain(
            Format::Apple,
            Encoding::Grey(Tone::Continuous),
            Mode::Monochrome
        ))
    );
    assert_eq!(
        chosen(&both, &urf, &pwg, Mode::BiLevel),
        Ok(plain(
            Format::Pwg,
            Encoding::Black(Halftone::Threshold),
            Mode::BiLevel
        ))
    );
    // An encoding the one format has and the other not: PWG Raster's.
    assert_eq!(
        chosen(&both, &["W8"], &["srgb_8"], Mode::Colour),
        Ok(plain(
            Format::Pwg,
            Encoding::Rgb(Tone::Continuous),
            Mode::Colour
        ))
    );
    assert_eq!(
        chosen(&both, &["DEVCMYK32"], &["cmyk_8"], Mode::Colour),
        Ok(plain(
            Format::Apple,
            Encoding::Cmyk(Tone::Continuous),
            Mode::Colour
        ))
    );
}

#[test]
fn a_grey_job_to_a_printer_of_colour_alone_is_drawn_in_grey_on_its_colour() {
    let pwg = ["IMAGE/PWG-RASTER"];
    assert_eq!(
        chosen(&pwg, &[], &["srgb_8"], Mode::Monochrome),
        Ok(plain(
            Format::Pwg,
            Encoding::Rgb(Tone::Continuous),
            Mode::Monochrome
        ))
    );
    assert_eq!(
        chosen(&pwg, &[], &["cmyk_8"], Mode::BiLevel),
        Ok(plain(
            Format::Pwg,
            Encoding::Cmyk(Tone::Thresholded),
            Mode::BiLevel
        ))
    );
    assert_eq!(
        chosen(&pwg, &[], &["sgray_8"], Mode::BiLevel),
        Ok(plain(
            Format::Pwg,
            Encoding::Grey(Tone::Thresholded),
            Mode::BiLevel
        ))
    );
}

#[test]
fn apple_raster_is_taken_only_where_both_its_format_and_its_types_are_stated() {
    assert_eq!(
        chosen(
            &["image/urf", "image/pwg-raster"],
            &[],
            &["sgray_8"],
            Mode::Colour
        ),
        Ok(Choice {
            format: Format::Pwg,
            encoding: Encoding::Grey(Tone::Continuous),
            mode: Mode::Monochrome,
            notice: Some(Notice::PrintedInGrey),
        })
    );
    assert_eq!(
        chosen(&["image/urf"], &[], &[], Mode::Colour),
        Err(Unprintable::NoRasterFormat {
            formats: words(&["image/urf"])
        })
    );
    assert_eq!(
        chosen(
            &["image/pwg-raster"],
            &["W8"],
            &["srgb_8"],
            Mode::Monochrome
        ),
        Ok(plain(
            Format::Pwg,
            Encoding::Rgb(Tone::Continuous),
            Mode::Monochrome
        ))
    );
}

#[test]
fn a_printer_of_no_raster_or_none_atomos_writes_is_unprintable_naming_what_it_takes() {
    let none =
        chosen(&["application/pdf", "image/jpeg"], &[], &[], Mode::Colour).expect_err("none");
    assert_eq!(
        none,
        Unprintable::NoRasterFormat {
            formats: words(&["application/pdf", "image/jpeg"])
        }
    );
    assert_eq!(
        none.to_string(),
        "the printer takes no raster, only application/pdf, image/jpeg"
    );
    assert_eq!(
        chosen(&[], &[], &[], Mode::BiLevel)
            .expect_err("none")
            .to_string(),
        "the printer states no document format"
    );
    let others = chosen(
        &["image/urf", "image/pwg-raster"],
        &["V1.4", "ADOBERGB24", "DEVW8", "DM1", "RS300", "W", "WX8"],
        &["adobe-rgb_8", "sgray_16"],
        Mode::Monochrome,
    )
    .expect_err("others");
    assert_eq!(
        others,
        Unprintable::NoRasterType {
            types: words(&["ADOBERGB24", "DEVW8", "adobe-rgb_8", "sgray_16"])
        }
    );
    assert_eq!(
        others.to_string(),
        "the printer takes raster only as ADOBERGB24, DEVW8, adobe-rgb_8, sgray_16, none of which \
         atomos writes"
    );
    assert_eq!(
        chosen(&["image/pwg-raster"], &["W8"], &[], Mode::Colour)
            .expect_err("no types")
            .to_string(),
        "the printer takes raster but states no type of it"
    );
}

#[test]
fn every_cause_the_print_service_tells_is_sent_by_its_own_keyword() {
    let causes: [(&str, &str, String); 3] = [
        (
            "a colour job printed in grey",
            Notice::PrintedInGrey.reason(),
            Notice::PrintedInGrey.to_string(),
        ),
        (
            "a printer that takes no raster",
            Unprintable::NoRasterFormat {
                formats: Vec::new(),
            }
            .reason(),
            Unprintable::NoRasterFormat {
                formats: Vec::new(),
            }
            .to_string(),
        ),
        (
            "a printer whose raster types atomos does not write",
            Unprintable::NoRasterType { types: Vec::new() }.reason(),
            Unprintable::NoRasterType { types: Vec::new() }.to_string(),
        ),
    ];
    let expected = [
        (
            "atomos-printed-in-grey",
            "the job is printed in grey: the printer prints no colour",
        ),
        (
            "atomos-no-raster-format",
            "the printer states no document format",
        ),
        (
            "atomos-no-raster-type",
            "the printer takes raster but states no type of it",
        ),
    ];
    for ((cause, keyword, sentence), (expected_keyword, expected_sentence)) in
        causes.iter().zip(expected)
    {
        assert_eq!(*keyword, expected_keyword, "{cause}");
        assert_eq!(sentence, expected_sentence, "{cause}");
    }
}
