// SPDX-License-Identifier: Apache-2.0

//! The settings an app's request comes to on one scanner (SC-11): lossless
//! where the scanner offers it, and nothing the scanner did not say it
//! does.
//!
//! The format is PNG where the source offers it, then TIFF -- both
//! lossless -- then JPEG at the least compression the scanner names, then
//! PDF, which a scanner fills with JPEG, at the same: those two lossy, and
//! said so, so that the app can say a scanner offers nothing better. A
//! colour mode, resolution or region asked for is taken as asked or
//! refused, never bent to the nearest: a scan at another resolution than
//! the one asked for is a wrong scan, said nowhere. What is not asked for
//! is chosen: colour (RGB24) where the source has it, else its first mode;
//! 300 dpi where it has it, else the nearest above, else its highest; the
//! whole of what it scans.

use crate::capabilities::{Capabilities, Input, Mode, Source};
use crate::settings::{Region, Settings};

/// What an app asks for; every field optional but the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Where the paper is taken from.
    pub input: Input,
    /// The colour mode, where one is asked for.
    pub mode: Option<Mode>,
    /// The resolution in dots per inch, where one is asked for.
    pub resolution: Option<u32>,
    /// The region, where one is asked for.
    pub region: Option<Region>,
}

/// The settings chosen, and whether the format chosen loses detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// The settings.
    pub settings: Settings,
    /// Whether the format compresses with loss: JPEG, or PDF.
    pub lossy: bool,
}

atomos_error::error! {
    /// What a request asks that the scanner does not offer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unsupported {
        /// The input: the scanner has no such source.
        #[error("the scanner has no such source of paper")]
        Input,
        /// The colour mode.
        #[error("the scanner does not scan in that colour mode from this source")]
        Mode,
        /// The resolution.
        #[error("the scanner does not scan at that resolution from this source")]
        Resolution,
        /// The region: smaller or larger than the source scans, or beyond its
        /// edges.
        #[error("the region lies outside what the scanner scans from this source")]
        Region,
        /// Any format the crate takes: the source offers neither PNG, TIFF,
        /// JPEG nor PDF.
        #[error("the scanner offers no format of PNG, TIFF, JPEG and PDF from this source")]
        Format,
    }
}

/// The formats chosen, in the order they are preferred, each with whether
/// it is lossy.
const FORMATS: [(&str, bool); 4] = [
    ("image/png", false),
    ("image/tiff", false),
    ("image/jpeg", true),
    ("application/pdf", true),
];

/// The resolution chosen where none is asked for and the source has it.
const USUAL_RESOLUTION: u32 = 300;

/// The settings `request` comes to on the scanner `capabilities` describes.
///
/// # Errors
///
/// [`Unsupported`] where the scanner has no source of the input asked for,
/// or the source offers no format the crate takes, or not the mode,
/// resolution or region asked for.
pub fn chosen(capabilities: &Capabilities, request: &Request) -> Result<Chosen, Unsupported> {
    let source = capabilities
        .sources
        .iter()
        .find(|source| source.input == request.input)
        .ok_or(Unsupported::Input)?;
    let (format, lossy) = FORMATS
        .into_iter()
        .find(|(format, _)| source.formats.iter().any(|offered| offered == format))
        .ok_or(Unsupported::Format)?;
    let mode = match request.mode {
        Some(mode) if source.modes.contains(&mode) => mode,
        Some(_) => return Err(Unsupported::Mode),
        None if source.modes.contains(&Mode::Rgb24) => Mode::Rgb24,
        None => *source.modes.first().ok_or(Unsupported::Mode)?,
    };
    let resolution = match request.resolution {
        Some(resolution) if source.resolutions.contains(&resolution) => resolution,
        Some(_) => return Err(Unsupported::Resolution),
        None => source
            .resolutions
            .iter()
            .copied()
            .find(|resolution| *resolution >= USUAL_RESOLUTION)
            .or_else(|| source.resolutions.last().copied())
            .ok_or(Unsupported::Resolution)?,
    };
    let region = match request.region {
        Some(region) if within(source, region) => region,
        Some(_) => return Err(Unsupported::Region),
        None => Region {
            x: 0,
            y: 0,
            width: source.max_width,
            height: source.max_height,
        },
    };
    Ok(Chosen {
        settings: Settings {
            version: capabilities.version.clone(),
            input: request.input,
            duplex: request.input == Input::FeederDuplex,
            mode,
            format: format.to_owned(),
            resolution,
            region,
            compression: capabilities
                .compression
                .filter(|_| lossy)
                .map(|compression| compression.min),
        },
        lossy,
    })
}

/// Whether `source` offers a lossless format at all: where it does not,
/// an app says the scanner offers lossy formats only.
#[must_use]
pub fn lossless(source: &Source) -> bool {
    FORMATS
        .iter()
        .filter(|(_, lossy)| !lossy)
        .any(|(format, _)| source.formats.iter().any(|offered| offered == format))
}

/// Whether `region` is no smaller and no larger than `source` scans, and
/// within its edges.
fn within(source: &Source, region: Region) -> bool {
    (source.min_width..=source.max_width).contains(&region.width)
        && (source.min_height..=source.max_height).contains(&region.height)
        && region
            .x
            .checked_add(region.width)
            .is_some_and(|right| right <= source.max_width)
        && region
            .y
            .checked_add(region.height)
            .is_some_and(|bottom| bottom <= source.max_height)
}
