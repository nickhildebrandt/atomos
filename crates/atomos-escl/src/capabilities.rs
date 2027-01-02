// SPDX-License-Identifier: Apache-2.0

//! What a scanner says it can do, from its `ScannerCapabilities`: its
//! version of eSCL, its make and model, and each source it scans from --
//! the platen, the feeder one side at a time, the feeder both sides -- with
//! the sizes it takes, in three-hundredths of an inch, and the colour
//! modes, formats, resolutions and intents it offers there.
//!
//! A source's offers may come in several setting profiles; they are merged.
//! Formats are said twice by many devices, as `pwg:DocumentFormat` and as
//! `scan:DocumentFormatExt`, and are merged too. A resolution is taken
//! where its horizontal and vertical values are the same, from a discrete
//! list or from a range expanded at its step; a range of more than 64
//! values keeps the resolutions people scan at, and its ends. A feeder
//! that names duplex among its options without a duplex source of its own
//! scans both sides as it scans one (as some HP devices say it). A colour
//! mode eSCL names no other way is passed over, as is every element a
//! reader does not ask for.

use std::collections::BTreeSet;
use std::str::FromStr;

use crate::Malformed;
use crate::xml::{self, Element, Space};

/// A scanner's capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// The version of eSCL it speaks, as it writes it: what a job's
    /// settings say again.
    pub version: String,
    /// Its make and model, as it writes them: what its quirks are looked
    /// up by.
    pub make_and_model: String,
    /// Its serial number, where it says one.
    pub serial_number: Option<String>,
    /// Its UUID, where it says one.
    pub uuid: Option<String>,
    /// The sources it scans from, the platen first, then the feeder's one
    /// side, then its two.
    pub sources: Vec<Source>,
    /// The compression it takes for a lossy format, where it says.
    pub compression: Option<Compression>,
}

/// Where a scanner takes the paper from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    /// The glass.
    Platen,
    /// The automatic document feeder, one side of each page.
    Feeder,
    /// The automatic document feeder, both sides of each page.
    FeederDuplex,
}

impl Input {
    /// The word a job's settings name it with, `pwg:InputSource`: duplex is
    /// a flag of the settings beside it, not an input of its own.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Platen => "Platen",
            Self::Feeder | Self::FeederDuplex => "Feeder",
        }
    }
}

/// One source of a scanner's, and what it offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Which it is.
    pub input: Input,
    /// The narrowest region it scans, in three-hundredths of an inch.
    pub min_width: u32,
    /// The widest.
    pub max_width: u32,
    /// The shortest.
    pub min_height: u32,
    /// The tallest.
    pub max_height: u32,
    /// Its colour modes, in the order it names them.
    pub modes: Vec<Mode>,
    /// The formats it writes a page in, as media types in lower case, each
    /// once, in the order it names them.
    pub formats: Vec<String>,
    /// Its resolutions in dots per inch, the same across and down, from
    /// the lowest.
    pub resolutions: Vec<u32>,
    /// The intents it names (`Document`, `Photo`, ...), each once.
    pub intents: Vec<String>,
}

/// A colour mode, and the bits of each pixel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// Black and white, a bit a pixel.
    BlackAndWhite1,
    /// Grey, a byte a pixel.
    Greyscale8,
    /// Grey, two bytes a pixel.
    Greyscale16,
    /// Colour, a byte a channel.
    Rgb24,
    /// Colour, two bytes a channel.
    Rgb48,
}

/// Every colour mode, in the order of [`Mode`].
const MODES: [Mode; 5] = [
    Mode::BlackAndWhite1,
    Mode::Greyscale8,
    Mode::Greyscale16,
    Mode::Rgb24,
    Mode::Rgb48,
];

impl Mode {
    /// The word eSCL writes it with, `scan:ColorMode`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::BlackAndWhite1 => "BlackAndWhite1",
            Self::Greyscale8 => "Grayscale8",
            Self::Greyscale16 => "Grayscale16",
            Self::Rgb24 => "RGB24",
            Self::Rgb48 => "RGB48",
        }
    }
}

impl FromStr for Mode {
    type Err = Unknown;

    /// The mode eSCL writes as `word`.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        MODES
            .into_iter()
            .find(|mode| mode.word() == word)
            .ok_or(Unknown)
    }
}

atomos_error::error! {
    /// A word that is no colour mode eSCL names.
    #[error("no colour mode eSCL names")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unknown;
}

/// The compression factors a scanner takes for a lossy format: the lower,
/// the less compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compression {
    /// The least compression.
    pub min: u32,
    /// The most.
    pub max: u32,
    /// What it uses where it is not told.
    pub normal: u32,
    /// The step between two it takes.
    pub step: u32,
}

/// The most resolutions a range is expanded into.
const MOST_RESOLUTIONS: u64 = 64;

/// The resolutions a range of more than [`MOST_RESOLUTIONS`] keeps where
/// it has them: those scanning software offers.
const USUAL_RESOLUTIONS: [u32; 12] = [
    75, 100, 150, 200, 240, 300, 400, 600, 1200, 2400, 4800, 9600,
];

/// A scanner's capabilities, from its `ScannerCapabilities`.
///
/// # Errors
///
/// [`Malformed`] where `input` is no XML the crate's reader takes, its root
/// is no `scan:ScannerCapabilities`, it names no version, make and model or
/// source, a source no size, or a number is no number of its kind.
pub fn read(input: &[u8]) -> Result<Capabilities, Malformed> {
    let root = xml::read(input)?;
    if (root.space, root.name.as_str()) != (Space::Scan, "ScannerCapabilities") {
        return Err(Malformed::Unexpected {
            expected: "scan:ScannerCapabilities",
        });
    }
    let version = required(&root, Space::Pwg, "Version", "pwg:Version")?;
    let make_and_model = required(&root, Space::Pwg, "MakeAndModel", "pwg:MakeAndModel")?;
    let mut sources = Vec::new();
    if let Some(caps) = root
        .child(Space::Scan, "Platen")
        .and_then(|platen| platen.child(Space::Scan, "PlatenInputCaps"))
    {
        sources.push(source(Input::Platen, caps)?);
    }
    if let Some(feeder) = root.child(Space::Scan, "Adf") {
        let simplex = feeder
            .child(Space::Scan, "AdfSimplexInputCaps")
            .map(|caps| source(Input::Feeder, caps))
            .transpose()?;
        let duplex = match feeder.child(Space::Scan, "AdfDuplexInputCaps") {
            Some(caps) => Some(source(Input::FeederDuplex, caps)?),
            None => simplex
                .as_ref()
                .filter(|_| {
                    feeder
                        .child(Space::Scan, "AdfOptions")
                        .is_some_and(|options| {
                            options
                                .all(Space::Scan, "AdfOption")
                                .any(|option| option.text.trim() == "Duplex")
                        })
                })
                .map(|simplex| Source {
                    input: Input::FeederDuplex,
                    ..simplex.clone()
                }),
        };
        sources.extend(simplex);
        sources.extend(duplex);
    }
    if sources.is_empty() {
        return Err(Malformed::Missing {
            element: "scan:Platen or scan:Adf",
        });
    }
    let compression = root
        .child(Space::Scan, "CompressionFactorSupport")
        .map(|support| {
            let compression = Compression {
                min: number(support, Space::Scan, "Min", "scan:Min")?,
                max: number(support, Space::Scan, "Max", "scan:Max")?,
                normal: number(support, Space::Scan, "Normal", "scan:Normal")?,
                step: number(support, Space::Scan, "Step", "scan:Step")?,
            };
            if compression.min > compression.max {
                return Err(Malformed::Invalid {
                    element: "scan:CompressionFactorSupport",
                });
            }
            Ok(compression)
        })
        .transpose()?;
    Ok(Capabilities {
        version,
        make_and_model,
        serial_number: optional(&root, Space::Pwg, "SerialNumber"),
        uuid: optional(&root, Space::Scan, "UUID"),
        sources,
        compression,
    })
}

/// The source `input` as `caps` describes it.
fn source(input: Input, caps: &Element) -> Result<Source, Malformed> {
    let size = |name: &'static str, element: &'static str| number(caps, Space::Scan, name, element);
    let (min_width, max_width) = (
        size("MinWidth", "scan:MinWidth")?,
        size("MaxWidth", "scan:MaxWidth")?,
    );
    let (min_height, max_height) = (
        size("MinHeight", "scan:MinHeight")?,
        size("MaxHeight", "scan:MaxHeight")?,
    );
    if min_width > max_width || min_height > max_height {
        return Err(Malformed::Invalid {
            element: "scan:MaxWidth or scan:MaxHeight",
        });
    }
    let profiles: Vec<&Element> = caps
        .child(Space::Scan, "SettingProfiles")
        .into_iter()
        .flat_map(|profiles| profiles.all(Space::Scan, "SettingProfile"))
        .collect();
    let modes = profiles
        .iter()
        .filter_map(|profile| profile.child(Space::Scan, "ColorModes"))
        .flat_map(|modes| modes.all(Space::Scan, "ColorMode"))
        .filter_map(|mode| mode.text.trim().parse().ok());
    let formats = profiles
        .iter()
        .filter_map(|profile| profile.child(Space::Scan, "DocumentFormats"))
        .flat_map(|formats| formats.children.iter())
        .filter(|format| {
            matches!(
                (format.space, format.name.as_str()),
                (Space::Pwg, "DocumentFormat") | (Space::Scan, "DocumentFormatExt")
            )
        })
        .map(|format| format.text.trim().to_ascii_lowercase())
        .filter(|format| !format.is_empty());
    let mut offered = Vec::new();
    for supported in profiles
        .iter()
        .filter_map(|profile| profile.child(Space::Scan, "SupportedResolutions"))
    {
        resolutions(supported, &mut offered)?;
    }
    offered.sort_unstable();
    offered.dedup();
    let intents = caps
        .child(Space::Scan, "SupportedIntents")
        .into_iter()
        .flat_map(|intents| intents.all(Space::Scan, "Intent"))
        .map(|intent| intent.text.trim().to_owned())
        .filter(|intent| !intent.is_empty());
    Ok(Source {
        input,
        min_width,
        max_width,
        min_height,
        max_height,
        modes: once_each(modes),
        formats: once_each(formats),
        resolutions: offered,
        intents: once_each(intents),
    })
}

/// The resolutions `supported` names, added to `into`: each discrete one
/// the same across and down, and each range's values the same across and
/// down.
fn resolutions(supported: &Element, into: &mut Vec<u32>) -> Result<(), Malformed> {
    let discrete = supported
        .child(Space::Scan, "DiscreteResolutions")
        .into_iter()
        .flat_map(|discrete| discrete.all(Space::Scan, "DiscreteResolution"));
    for resolution in discrete {
        let across = number(resolution, Space::Scan, "XResolution", "scan:XResolution")?;
        let down = number(resolution, Space::Scan, "YResolution", "scan:YResolution")?;
        if across == down {
            into.push(across);
        }
    }
    for range in supported.all(Space::Scan, "ResolutionRange") {
        let across = stepped(range, "XResolutionRange", "scan:XResolutionRange")?;
        let down = stepped(range, "YResolutionRange", "scan:YResolutionRange")?;
        into.extend(
            expanded(across)
                .into_iter()
                .filter(|value| on_step(down, *value)),
        );
    }
    Ok(())
}

/// A range of resolutions: its least, its most and its step.
#[derive(Debug, Clone, Copy)]
struct Stepped {
    min: u32,
    max: u32,
    step: u32,
}

/// The range `name` of `range`, held to a range's form: a step of one or
/// more, its least no more than its most.
fn stepped(range: &Element, name: &str, element: &'static str) -> Result<Stepped, Malformed> {
    let values = range
        .child(Space::Scan, name)
        .ok_or(Malformed::Missing { element })?;
    let stepped = Stepped {
        min: number(values, Space::Scan, "Min", "scan:Min")?,
        max: number(values, Space::Scan, "Max", "scan:Max")?,
        step: number(values, Space::Scan, "Step", "scan:Step")?,
    };
    if stepped.step == 0 || stepped.min > stepped.max {
        return Err(Malformed::Invalid { element });
    }
    Ok(stepped)
}

/// Whether `value` is one of `range`'s.
fn on_step(range: Stepped, value: u32) -> bool {
    (range.min..=range.max).contains(&value) && (value - range.min).is_multiple_of(range.step)
}

/// `range`'s values: all of them where there are at most
/// [`MOST_RESOLUTIONS`], else the usual ones among them and its ends.
fn expanded(range: Stepped) -> Vec<u32> {
    let count = u64::from((range.max - range.min) / range.step) + 1;
    let last = range.max - (range.max - range.min) % range.step;
    let all = (range.min..=last).step_by(usize::try_from(range.step).unwrap_or(usize::MAX));
    if count <= MOST_RESOLUTIONS {
        return all.collect();
    }
    let mut values = vec![range.min, last];
    values.extend(
        USUAL_RESOLUTIONS
            .into_iter()
            .filter(|value| on_step(range, *value)),
    );
    values
}

/// `values` in their order, each once: an ordered set of those seen
/// beside the list, so that a document's 10,000 elements are not each
/// compared with every other.
fn once_each<T: Clone + Ord>(values: impl Iterator<Item = T>) -> Vec<T> {
    let mut seen = BTreeSet::new();
    values.filter(|value| seen.insert(value.clone())).collect()
}

/// The trimmed text of `parent`'s child `name` in `space`, which must be
/// there and say something.
fn required(
    parent: &Element,
    space: Space,
    name: &str,
    element: &'static str,
) -> Result<String, Malformed> {
    optional(parent, space, name).ok_or(Malformed::Missing { element })
}

/// The trimmed text of `parent`'s child `name` in `space`, where it is
/// there and says something.
fn optional(parent: &Element, space: Space, name: &str) -> Option<String> {
    parent
        .text_of(space, name)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// The number `parent`'s child `name` in `space` says, which must be
/// there and be a number of 32 bits or fewer.
pub(crate) fn number(
    parent: &Element,
    space: Space,
    name: &str,
    element: &'static str,
) -> Result<u32, Malformed> {
    required(parent, space, name, element)?
        .parse()
        .map_err(|_| Malformed::Invalid { element })
}
