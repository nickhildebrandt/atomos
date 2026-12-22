// SPDX-License-Identifier: GPL-3.0-or-later

//! A camera's modes as `GStreamer` writes them, and back: the device's caps
//! read into the model's offers, and the model's choice written as the caps
//! the camera's source is held to (upstream's `utils::caps`, which chose
//! on the caps themselves; the choice is now the model's,
//! [`atomos_camera_model::mode::chosen`]).
//!
//! A structure of the caps is one offer per pixel format it lists; its
//! frame rates are a single rate, a list or an array of rates, or a range,
//! which counts as its two ends and, where it holds it, the highest rate
//! the model takes ([`MAXIMUM_RATE`]): a camera of 5 to 60 frames a second,
//! as `PipeWire` lists libcamera's, runs at 30, not at 5. A structure without a fixed width and
//! height, or of another media type, offers nothing the model chooses.
//!
//! The mode a person chose for a camera is kept in the settings' map of
//! camera modes, by the camera's `node.name` ([`wanted`], [`want`]).

use std::collections::BTreeMap;

use atomos_camera_model::mode::{Choice, Encoding, MAXIMUM_RATE, Offer, Rate, Wanted};
use gio::prelude::*;

use crate::settings::keys;

/// The settings' map of camera modes: a camera's key to its width,
/// height, and rate's numerator and denominator.
type Modes = BTreeMap<String, (u32, u32, u32, u32)>;

/// The settings' map of camera modes; empty where it cannot be read.
fn modes(settings: &gio::Settings) -> Modes {
    settings
        .value(keys::CAMERA_MODES)
        .get::<Modes>()
        .unwrap_or_default()
}

/// The mode the person chose for the camera of `key`; none where they
/// chose the automatic one, or chose a rate of no frames.
#[must_use]
pub fn wanted(settings: &gio::Settings, key: &str) -> Option<Wanted> {
    let (width, height, numerator, denominator) = *modes(settings).get(key)?;
    Some(Wanted {
        width,
        height,
        rate: Rate::new(numerator, denominator)?,
    })
}

/// Keeps `wanted` as the mode of the camera of `key`, or the automatic
/// mode where it is none.
///
/// # Errors
///
/// Where the settings refuse the value.
pub fn want(
    settings: &gio::Settings,
    key: &str,
    wanted: Option<&Wanted>,
) -> Result<(), glib::BoolError> {
    let mut chosen = modes(settings);
    match wanted {
        Some(wanted) => {
            chosen.insert(
                key.to_owned(),
                (
                    wanted.width,
                    wanted.height,
                    wanted.rate.numerator,
                    wanted.rate.denominator,
                ),
            );
        }
        None => {
            chosen.remove(key);
        }
    }
    settings.set_value(keys::CAMERA_MODES, &chosen.to_variant())
}

/// The offers of a device's `caps`.
#[must_use]
pub fn offers(caps: &gstreamer::CapsRef) -> Vec<Offer> {
    caps.iter().flat_map(structure_offers).collect()
}

/// The offers of one structure of a device's caps.
fn structure_offers(structure: &gstreamer::StructureRef) -> Vec<Offer> {
    let Ok(encoding) = structure.name().parse::<Encoding>() else {
        return Vec::new();
    };
    let (Ok(width), Ok(height)) = (
        structure.get::<i32>("width"),
        structure.get::<i32>("height"),
    ) else {
        return Vec::new();
    };
    let (Ok(width), Ok(height)) = (u32::try_from(width), u32::try_from(height)) else {
        return Vec::new();
    };
    let rates = rates(structure);
    let formats = match encoding {
        Encoding::Jpeg => vec![None],
        Encoding::Raw => formats(structure).into_iter().map(Some).collect(),
    };
    formats
        .into_iter()
        .map(|format| Offer {
            encoding,
            format,
            width,
            height,
            rates: rates.clone(),
        })
        .collect()
}

/// The pixel formats a raw structure lists: one, or a list of them.
fn formats(structure: &gstreamer::StructureRef) -> Vec<String> {
    if let Ok(format) = structure.get::<String>("format") {
        return vec![format];
    }
    structure
        .get::<gstreamer::List>("format")
        .map_or_default(|list| {
            list.iter()
                .filter_map(|value| value.get::<String>().ok())
                .collect()
        })
}

/// The frame rates a structure offers.
fn rates(structure: &gstreamer::StructureRef) -> Vec<Rate> {
    let fractions: Vec<gstreamer::Fraction> =
        if let Ok(fraction) = structure.get::<gstreamer::Fraction>("framerate") {
            vec![fraction]
        } else if let Ok(range) = structure.get::<gstreamer::FractionRange>("framerate") {
            let highest = gstreamer::Fraction::new(
                i32::try_from(MAXIMUM_RATE.numerator).unwrap_or(i32::MAX),
                i32::try_from(MAXIMUM_RATE.denominator).unwrap_or(1),
            );
            let mut ends = vec![range.min(), range.max()];
            if range.min() <= highest && highest <= range.max() {
                ends.push(highest);
            }
            ends
        } else if let Ok(list) = structure.get::<gstreamer::List>("framerate") {
            list.iter().filter_map(|value| value.get().ok()).collect()
        } else if let Ok(array) = structure.get::<gstreamer::Array>("framerate") {
            array.iter().filter_map(|value| value.get().ok()).collect()
        } else {
            Vec::new()
        };
    fractions
        .into_iter()
        .filter_map(|fraction| {
            let numerator = u32::try_from(fraction.numer()).ok()?;
            let denominator = u32::try_from(fraction.denom()).ok()?;
            Rate::new(numerator, denominator)
        })
        .collect()
}

/// The caps that hold a camera's source to `choice`.
#[must_use]
pub fn caps(choice: &Choice) -> gstreamer::Caps {
    let numerator = i32::try_from(choice.rate.numerator).unwrap_or(i32::MAX);
    let denominator = i32::try_from(choice.rate.denominator).unwrap_or(i32::MAX);
    let mut caps = gstreamer::Caps::builder(choice.encoding.word())
        .field("width", i32::try_from(choice.width).unwrap_or(i32::MAX))
        .field("height", i32::try_from(choice.height).unwrap_or(i32::MAX))
        .field(
            "framerate",
            gstreamer::Fraction::new(numerator, denominator),
        )
        .build();
    if let (Some(format), Some(structure)) = (&choice.format, caps.make_mut().structure_mut(0)) {
        structure.set("format", format.as_str());
    }
    caps
}

#[cfg(test)]
mod tests {
    use atomos_camera_model::mode::{Choice, Encoding, Offer, Rate};

    use super::{caps, offers};

    /// The offers of the caps `written` in `GStreamer`'s own notation.
    fn read(written: &str) -> Vec<Offer> {
        if let Err(error) = gstreamer::init() {
            panic!("GStreamer does not start: {}", atomos_error::said(&error));
        }
        let caps = match written.parse::<gstreamer::Caps>() {
            Ok(caps) => caps,
            Err(error) => panic!("{written} is no caps: {}", atomos_error::said(&error)),
        };
        offers(&caps)
    }

    /// A rate the model accepts.
    fn rate(numerator: u32, denominator: u32) -> Rate {
        match Rate::new(numerator, denominator) {
            Some(rate) => rate,
            None => panic!("{numerator}/{denominator} is no rate"),
        }
    }

    /// One offer as the model reads it.
    fn offer(encoding: Encoding, format: Option<&str>, rates: Vec<Rate>) -> Offer {
        Offer {
            encoding,
            format: format.map(str::to_owned),
            width: 640,
            height: 480,
            rates,
        }
    }

    #[test]
    fn a_raw_structure_offers_one_mode_per_format_it_lists() {
        assert_eq!(
            read(
                "video/x-raw, format=(string){ YUY2, NV12 }, width=(int)640, height=(int)480, framerate=(fraction)30/1"
            ),
            vec![
                offer(Encoding::Raw, Some("YUY2"), vec![rate(30, 1)]),
                offer(Encoding::Raw, Some("NV12"), vec![rate(30, 1)]),
            ]
        );
    }

    #[test]
    fn a_single_format_and_a_motion_jpeg_structure_are_read() {
        assert_eq!(
            read(
                "video/x-raw, format=(string)YUY2, width=(int)640, height=(int)480, framerate=(fraction){ 30/1, 15/1 }; \
                 image/jpeg, width=(int)640, height=(int)480, framerate=(fraction)< 30/1, 60/1 >"
            ),
            vec![
                offer(Encoding::Raw, Some("YUY2"), vec![rate(30, 1), rate(15, 1)]),
                offer(Encoding::Jpeg, None, vec![rate(30, 1), rate(60, 1)]),
            ]
        );
    }

    #[test]
    fn a_rate_range_counts_as_its_ends_and_the_highest_rate_it_holds() {
        assert_eq!(
            read("image/jpeg, width=(int)640, height=(int)480, framerate=(fraction)[ 5/1, 60/1 ]"),
            vec![offer(
                Encoding::Jpeg,
                None,
                vec![rate(5, 1), rate(60, 1), rate(30, 1)]
            )]
        );
        assert_eq!(
            read("image/jpeg, width=(int)640, height=(int)480, framerate=(fraction)[ 0/1, 120/1 ]"),
            vec![offer(Encoding::Jpeg, None, vec![rate(120, 1), rate(30, 1)])],
            "a variable rate is none"
        );
        assert_eq!(
            read(
                "image/jpeg, width=(int)640, height=(int)480, framerate=(fraction)[ 60/1, 120/1 ]"
            ),
            vec![offer(Encoding::Jpeg, None, vec![rate(60, 1), rate(120, 1)])]
        );
    }

    #[test]
    fn rates_the_model_refuses_and_a_missing_rate_leave_no_rate() {
        assert_eq!(
            read(
                "image/jpeg, width=(int)640, height=(int)480, framerate=(fraction){ 0/1, -30/1, 30/1 }"
            ),
            vec![offer(Encoding::Jpeg, None, vec![rate(30, 1)])]
        );
        assert_eq!(
            read("image/jpeg, width=(int)640, height=(int)480"),
            vec![offer(Encoding::Jpeg, None, Vec::new())]
        );
        assert_eq!(
            read("video/x-raw, width=(int)640, height=(int)480"),
            Vec::new(),
            "a raw structure without a format offers nothing"
        );
    }

    #[test]
    fn a_structure_without_a_fixed_size_or_of_another_type_offers_nothing() {
        for written in [
            "video/x-bayer, width=(int)640, height=(int)480",
            "video/x-raw, format=(string)YUY2, width=(int)[ 1, 640 ], height=(int)480",
            "video/x-raw, format=(string)YUY2, height=(int)480",
            "video/x-raw, format=(string)YUY2, width=(int)-640, height=(int)480",
        ] {
            assert_eq!(read(written), Vec::new(), "{written}");
        }
    }

    #[test]
    fn a_choice_is_written_as_the_caps_that_hold_the_source_to_it() {
        if let Err(error) = gstreamer::init() {
            panic!("GStreamer does not start: {}", atomos_error::said(&error));
        }
        let raw = Choice {
            encoding: Encoding::Raw,
            format: Some("NV12".to_owned()),
            width: 1280,
            height: 720,
            rate: rate(30, 1),
        };
        assert_eq!(
            caps(&raw).to_string(),
            "video/x-raw, width=(int)1280, height=(int)720, framerate=(fraction)30/1, format=(string)NV12"
        );
        let jpeg = Choice {
            encoding: Encoding::Jpeg,
            format: None,
            width: u32::MAX,
            height: 480,
            rate: rate(u32::MAX, 1),
        };
        assert_eq!(
            caps(&jpeg).to_string(),
            "image/jpeg, width=(int)2147483647, height=(int)480, framerate=(fraction)2147483647/1"
        );
    }
}
