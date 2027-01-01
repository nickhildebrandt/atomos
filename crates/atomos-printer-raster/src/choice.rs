// SPDX-License-Identifier: Apache-2.0

//! The one rule by which a job's pages are written for a printer: the
//! format and the encoding, from what the printer states and the job's
//! colour mode.
//!
//! What a printer states, from its answer to Get-Printer-Attributes:
//! `document-format-supported`, whether it takes Apple Raster
//! (`image/urf`, its types in `urf-supported`, both needed, as CUPS's
//! `ppd-cache.c` asks) and PWG Raster (`image/pwg-raster`, its types in
//! `pwg-raster-document-type-supported`). IPP Everywhere requires PWG
//! Raster and names no type a printer must take (PWG 5100.14-2020 and the
//! draft of its version 2.0; PWG 5102.4 section 5.1.3), so a conforming
//! printer may take one-bit black alone, or device CMYK alone.
//!
//! The rule, by the colour mode first, then by the format:
//!
//! | Mode | In order |
//! |---|---|
//! | colour | `SRGB24`, `srgb_8`, `DEVCMYK32`, `cmyk_8`; then as monochrome, said |
//! | monochrome | `W8`, `sgray_8`, `black_1` by the dither; then `SRGB24`, `srgb_8`, `DEVCMYK32`, `cmyk_8`, drawn in grey |
//! | bi-level | `black_1` by the threshold; `W8`, `sgray_8`, then `SRGB24`, `srgb_8`, `DEVCMYK32`, `cmyk_8`, each thresholded and drawn in grey |
//!
//! Within one encoding, Apple Raster before PWG Raster where a printer
//! takes both: both are the printer's own, CUPS chooses Apple Raster where
//! it is offered (`ppd-cache.c`, `is_pwg` only where not `is_apple`), and
//! its maintainer gives the reason -- "many early IPP Everywhere printers
//! incorrectly implemented PWG Raster support" (CUPS pull request 1840,
//! December 2026) -- a departure, named, from "the format IPP Everywhere
//! requires first". A colour job to a printer that prints no colour is
//! printed in grey, and [`Notice::PrintedInGrey`] says so; a printer whose
//! raster types are only others -- Adobe RGB, device RGB, 16 bits alone,
//! `DeviceN` -- or that takes no raster is [`Unprintable`], naming them.
//!
//! IPP's `auto` is resolved before the rule, by the pre-pass over the
//! pages: colour where a page uses colour.

use std::fmt;

use crate::page::{Encoding, Format, Halftone, Tone};

/// The colour mode a job is printed in: IPP's `print-color-mode`, `auto`
/// resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// `color`: full colour.
    Colour,
    /// `monochrome`: shades of one colorant, black.
    Monochrome,
    /// `bi-level`: black or none, by a threshold.
    BiLevel,
}

/// What a printer states of the raster it takes, as its answer to
/// Get-Printer-Attributes says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Stated<'a> {
    /// `document-format-supported`.
    pub formats: &'a [String],
    /// `urf-supported`.
    pub apple: &'a [String],
    /// `pwg-raster-document-type-supported`.
    pub pwg: &'a [String],
}

/// How a job's pages are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Choice {
    /// The format.
    pub format: Format,
    /// The encoding.
    pub encoding: Encoding,
    /// The mode the pages are drawn in: the job's, or monochrome for a
    /// colour job printed in grey. A page in a grey mode is drawn in grey,
    /// whatever space carries it.
    pub mode: Mode,
    /// What the person is told of it, if anything.
    pub notice: Option<Notice>,
}

/// What a job's choice tells the person who printed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notice {
    /// A colour job printed in grey: the printer prints no colour.
    PrintedInGrey,
}

impl Notice {
    /// The keyword `job-state-reasons` says it with: atomos's own, as IPP
    /// registers none for it.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::PrintedInGrey => "atomos-printed-in-grey",
        }
    }
}

impl fmt::Display for Notice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrintedInGrey => {
                formatter.write_str("the job is printed in grey: the printer prints no colour")
            }
        }
    }
}

atomos_error::error! {
    /// Why no page can be written for a printer.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub enum Unprintable {
        /// It takes neither raster format.
        #[error("{}", no_format(formats))]
        NoRasterFormat {
            /// The formats it takes.
            formats: Vec<String>,
        },
        /// It takes raster only in types atomos does not write.
        #[error("{}", no_type(types))]
        NoRasterType {
            /// The types it states, of the raster formats it takes.
            types: Vec<String>,
        },
    }
}

impl Unprintable {
    /// The keyword `printer-state-reasons` says it with: atomos's own, as
    /// IPP registers none for it.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NoRasterFormat { .. } => "atomos-no-raster-format",
            Self::NoRasterType { .. } => "atomos-no-raster-type",
        }
    }
}

/// [`Unprintable::NoRasterFormat`]'s sentence, naming the `formats`.
fn no_format(formats: &[String]) -> String {
    if formats.is_empty() {
        "the printer states no document format".to_owned()
    } else {
        format!("the printer takes no raster, only {}", formats.join(", "))
    }
}

/// [`Unprintable::NoRasterType`]'s sentence, naming the `types`.
fn no_type(types: &[String]) -> String {
    if types.is_empty() {
        "the printer takes raster but states no type of it".to_owned()
    } else {
        format!(
            "the printer takes raster only as {}, none of which atomos writes",
            types.join(", ")
        )
    }
}

/// An encoding of a tone: one of the colour encodings' constructors.
type Typed = fn(Tone) -> Encoding;

/// The colour types, in order; monochrome and bi-level end with them too,
/// drawn in grey.
const COLOUR: [(Format, Typed); 4] = [
    (Format::Apple, Encoding::Rgb),
    (Format::Pwg, Encoding::Rgb),
    (Format::Apple, Encoding::Cmyk),
    (Format::Pwg, Encoding::Cmyk),
];

/// The first leading letters of the `urf-supported` keywords that name a
/// type: a space, then its bits (`W8`, `SRGB24-48`, `DEVCMYK32`).
const APPLE_SPACES: [&str; 6] = ["W", "SRGB", "ADOBERGB", "DEVW", "DEVRGB", "DEVCMYK"];

/// How a job in `mode` is written for the printer that states `stated`.
///
/// # Errors
///
/// [`Unprintable`] where the printer takes neither raster format, or
/// raster only in types atomos does not write.
pub fn choose(stated: &Stated<'_>, mode: Mode) -> Result<Choice, Unprintable> {
    let apple = takes(stated.formats, Format::Apple) && !stated.apple.is_empty();
    let pwg = takes(stated.formats, Format::Pwg);
    if !apple && !pwg {
        return Err(Unprintable::NoRasterFormat {
            formats: stated.formats.to_vec(),
        });
    }
    let offered = |format: Format, encoding: Encoding| {
        encoding.word(format).is_some_and(|word| match format {
            Format::Apple => {
                apple
                    && stated.apple.iter().any(|stated| {
                        stated == word
                            || stated
                                .strip_prefix(word)
                                .is_some_and(|rest| rest.starts_with('-'))
                    })
            }
            Format::Pwg => pwg && stated.pwg.iter().any(|stated| stated == word),
        })
    };
    let grey = |tone: Tone, halftone: Halftone| {
        let black = (Format::Pwg, Encoding::Black(halftone));
        let greys = [
            (Format::Apple, Encoding::Grey(tone)),
            (Format::Pwg, Encoding::Grey(tone)),
        ];
        // Bi-level's own type is one-bit black; monochrome's is grey.
        let first = if tone == Tone::Thresholded {
            [black, greys[0], greys[1]]
        } else {
            [greys[0], greys[1], black]
        };
        first
            .into_iter()
            .chain(COLOUR.map(|(format, encoding)| (format, encoding(tone))))
            .find(|&(format, encoding)| offered(format, encoding))
    };
    let chosen = match mode {
        Mode::Colour => COLOUR
            .map(|(format, encoding)| (format, encoding(Tone::Continuous)))
            .into_iter()
            .find(|&(format, encoding)| offered(format, encoding))
            .map(|(format, encoding)| (format, encoding, Mode::Colour, None))
            .or_else(|| {
                grey(Tone::Continuous, Halftone::Dither).map(|(format, encoding)| {
                    (
                        format,
                        encoding,
                        Mode::Monochrome,
                        Some(Notice::PrintedInGrey),
                    )
                })
            }),
        Mode::Monochrome => grey(Tone::Continuous, Halftone::Dither)
            .map(|(format, encoding)| (format, encoding, Mode::Monochrome, None)),
        Mode::BiLevel => grey(Tone::Thresholded, Halftone::Threshold)
            .map(|(format, encoding)| (format, encoding, Mode::BiLevel, None)),
    };
    chosen
        .map(|(format, encoding, mode, notice)| Choice {
            format,
            encoding,
            mode,
            notice,
        })
        .ok_or_else(|| Unprintable::NoRasterType {
            types: stated
                .apple
                .iter()
                .filter(|word| apple && apple_type(word))
                .chain(stated.pwg.iter().filter(|_| pwg))
                .cloned()
                .collect(),
        })
}

/// Whether `formats`, a printer's `document-format-supported`, holds
/// `format`'s media type, which MIME compares without regard to case.
fn takes(formats: &[String], format: Format) -> bool {
    formats
        .iter()
        .any(|stated| stated.eq_ignore_ascii_case(format.word()))
}

/// Whether `word`, a value of `urf-supported`, names a type.
fn apple_type(word: &str) -> bool {
    let letters = word.bytes().take_while(u8::is_ascii_uppercase).count();
    APPLE_SPACES.contains(&&word[..letters])
        && word[letters..].starts_with(|next: char| next.is_ascii_digit())
}
