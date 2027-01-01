// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/app-window.vala`, `src/scanner.vala`; ported to Rust, the request
//! held to the scanner's own resolutions and modes, without brightness and contrast.
//!
//! What a scan asks (upstream's `make_scan_options` in
//! `src/app-window.vala` and its `ScanOptions`): from the person's choices
//! -- a single page, the feeder, or the platen page after page; text or an
//! image; one side or both; the paper's size; a resolution for each kind --
//! and what the scanner says it can do, a request the scan service takes
//! as asked.
//!
//! The service refuses a resolution it was not offered rather than bend
//! it, so the resolution asked is the scanner's own nearest the person's
//! (a tie to the finer); text is scanned in grey, an image in colour,
//! each where the source has it, otherwise in the nearest mode it has.
//! Upstream's brightness and contrast are not asked: the interface offers
//! neither, and a scanner's eSCL may ignore both.

use crate::scanner::{Capabilities, Input, Mode, Region, Request, Source};

/// How the pages are taken (upstream's `ScanType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanType {
    /// One page from the platen.
    Single,
    /// Every page in the feeder.
    Feeder,
    /// Page after page from the platen, until the person stops.
    Batch,
}

impl ScanType {
    /// Every scan type, as the scan menu lists them.
    pub const ALL: [Self; 3] = [Self::Single, Self::Feeder, Self::Batch];

    /// The word the app's action and settings write it with, upstream's.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Feeder => "adf",
            Self::Batch => "batch",
        }
    }

    /// The scan type `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// Where its pages are taken from.
    #[must_use]
    pub fn input(self) -> Input {
        match self {
            Self::Single | Self::Batch => Input::Platen,
            Self::Feeder => Input::Feeder,
        }
    }
}

/// What the pages hold (upstream's `document-type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocumentType {
    /// Text: grey, at the text resolution.
    Text,
    /// An image: colour, at the image resolution.
    Photo,
}

impl DocumentType {
    /// Both, as the scan menu lists them.
    pub(crate) const ALL: [Self; 2] = [Self::Text, Self::Photo];

    /// The word the settings write it with, upstream's.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Photo => "photo",
        }
    }

    /// The document type `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// The modes it is scanned in, the first the source has taken.
    fn modes(self) -> [Mode; 5] {
        match self {
            Self::Text => [
                Mode::Greyscale8,
                Mode::Greyscale16,
                Mode::Rgb24,
                Mode::Rgb48,
                Mode::BlackAndWhite1,
            ],
            Self::Photo => [
                Mode::Rgb24,
                Mode::Rgb48,
                Mode::Greyscale8,
                Mode::Greyscale16,
                Mode::BlackAndWhite1,
            ],
        }
    }
}

/// Which sides of a sheet the feeder scans (upstream's `page-side`, less
/// its back side alone, which eSCL cannot ask).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PageSide {
    /// The front.
    Front,
    /// Both, where the feeder turns the sheet.
    Both,
}

impl PageSide {
    /// Both choices.
    pub(crate) const ALL: [Self; 2] = [Self::Front, Self::Both];

    /// The word the settings write it with, upstream's.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Front => "front",
            Self::Both => "both",
        }
    }

    /// The side `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|side| side.word() == word)
    }
}

/// The person's choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choices {
    /// How the pages are taken.
    pub scan_type: ScanType,
    /// What they hold.
    pub document_type: DocumentType,
    /// The resolution text is scanned at, in dots per inch.
    pub text_resolution: u32,
    /// The resolution an image is scanned at.
    pub photo_resolution: u32,
    /// Which sides the feeder scans.
    pub page_side: PageSide,
    /// The paper's width and height in tenths of a millimetre, as
    /// upstream's settings keep them; none for the whole of what the
    /// scanner scans.
    pub paper: Option<(u32, u32)>,
}

/// What the scanner does not offer for a choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unoffered {
    /// It has no such input.
    #[error("the scanner has no {} to scan from", .0.word())]
    Input(Input),
    /// The source names no mode or no resolution.
    #[error("the scanner names no colour mode or resolution for its {}", .0.word())]
    Settings(Input),
}

/// The scan `choices` ask of the scanner `scanner`, which `capabilities`
/// describe.
///
/// # Errors
///
/// [`Unoffered`] where the scanner has no source for the scan type, or the
/// source names no mode or resolution.
pub fn request(
    scanner: &str,
    capabilities: &Capabilities,
    choices: &Choices,
) -> Result<Request, Unoffered> {
    let input = choices.scan_type.input();
    // A feeder that turns the sheet is described twice, as the scan
    // service lists it: a source for one side and a source for both. Both
    // sides are asked of the source for both, where there is one.
    let both = input == Input::Feeder && choices.page_side == PageSide::Both;
    let source = capabilities
        .sources
        .iter()
        .find(|source| source.input == input && source.duplex == both)
        .or_else(|| capabilities.source(input))
        .ok_or(Unoffered::Input(input))?;
    let turns = input == Input::Feeder
        && capabilities
            .sources
            .iter()
            .any(|source| source.input == input && source.duplex);
    let mode = choices
        .document_type
        .modes()
        .into_iter()
        .find(|mode| source.modes.contains(mode))
        .ok_or(Unoffered::Settings(input))?;
    let preferred = match choices.document_type {
        DocumentType::Text => choices.text_resolution,
        DocumentType::Photo => choices.photo_resolution,
    };
    let resolution = nearest(&source.resolutions, preferred).ok_or(Unoffered::Settings(input))?;
    Ok(Request {
        scanner: scanner.to_owned(),
        input,
        duplex: turns.then_some(both),
        mode: Some(mode),
        resolution: Some(resolution),
        region: choices.paper.and_then(|paper| region(source, paper)),
    })
}

/// The resolution of `offered` nearest `preferred`, the finer of two as
/// near.
#[must_use]
pub fn nearest(offered: &[u32], preferred: u32) -> Option<u32> {
    offered
        .iter()
        .copied()
        .min_by_key(|resolution| (resolution.abs_diff(preferred), u32::MAX - resolution))
}

/// The region of a paper `(width, height)` in tenths of a millimetre at
/// the top left of `source`, in its 1/300 inch: none where it is no
/// smaller than the whole, or smaller than the source scans.
fn region(source: &Source, (width, height): (u32, u32)) -> Option<Region> {
    let width = three_hundredths(width);
    let height = three_hundredths(height);
    let smaller = width < source.max_width || height < source.max_height;
    let large_enough = width >= source.min_width && height >= source.min_height;
    (smaller && large_enough).then(|| Region {
        x: 0,
        y: 0,
        width: width.min(source.max_width),
        height: height.min(source.max_height),
    })
}

/// `tenths` of a millimetre in 1/300 inch, rounded to the nearest: an inch
/// is 254 tenths.
fn three_hundredths(tenths: u32) -> u32 {
    let scaled = (u64::from(tenths) * 300 + 127) / 254;
    u32::try_from(scaled).unwrap_or(u32::MAX)
}
