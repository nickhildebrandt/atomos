// SPDX-License-Identifier: GPL-3.0-or-later

//! The cameras `PipeWire` lists, as `atomos-camera-model` describes and
//! chooses them: a node's display name and properties and its modes are
//! another process's to write (§7: every parser boundary), and the model
//! reads the rotation and location from their text, the encoding from a
//! caps name. The input is cameras apart by blank lines, each its display
//! name, then `key=value` properties and `mode` lines --
//! `mode <encoding> <format or -> <width> <height> <rate>...`, a rate
//! `numerator/denominator`. Describing, listing and choosing end in an
//! answer, never a panic: the list holds each camera once and no infrared
//! one, a camera is chosen where any is listed and the failed one only
//! alone, and a mode chosen is one offered, at most the model's highest
//! rate, encoded at every row and step of the catalogue of encodings at a
//! bit rate that rises with the step and a key frame distance in its
//! bounds.

use std::collections::BTreeMap;

use atomos_camera_model::camera::{self, Camera};
use atomos_camera_model::mode::{self, Encoding, MAXIMUM_RATE, Offer, Rate};
use atomos_camera_model::orientation;
use atomos_encoding::codec::SoundCodec;
use atomos_encoding::recording::{self, Recording};
use atomos_encoding::step::Step;

/// The modes of one `mode` line's fields, after its word.
fn offers(fields: &[&str]) -> Option<Offer> {
    let encoding = fields.first()?.parse::<Encoding>().ok()?;
    let format = fields
        .get(1)
        .filter(|format| **format != "-")
        .map(|format| (*format).to_owned());
    let width = fields.get(2)?.parse().ok()?;
    let height = fields.get(3)?.parse().ok()?;
    let rates = fields
        .iter()
        .skip(4)
        .filter_map(|rate| {
            let (numerator, denominator) = rate.split_once('/')?;
            Rate::new(numerator.parse().ok()?, denominator.parse().ok()?)
        })
        .collect();
    Some(Offer {
        encoding,
        format,
        width,
        height,
        rates,
    })
}

/// One camera's text: described, with its modes.
fn described(text: &str) -> Option<(Camera, Vec<Offer>)> {
    let mut lines = text.lines();
    let name = lines.next().unwrap_or_default();
    let mut properties = BTreeMap::new();
    let mut modes = Vec::new();
    for line in lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() == Some(&"mode") {
            modes.extend(offers(&fields[1..]));
        } else if let Some((key, value)) = line.split_once('=') {
            properties.insert(key.to_owned(), value.to_owned());
        }
    }
    camera::described(name, &properties, &modes).map(|camera| (camera, modes))
}

/// One run: every camera described, the list made and held, a camera and
/// each one's mode chosen and held.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let cameras: Vec<(Camera, Vec<Offer>)> = text.split("\n\n").filter_map(described).collect();
    let list = camera::listed(cameras.iter().map(|(camera, _)| camera.clone()).collect());
    let mut keys: Vec<&str> = list.iter().map(|camera| camera.key.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), list.len(), "a camera is listed once");
    assert!(
        list.iter().all(|camera| !camera.infrared),
        "no infrared camera is listed"
    );
    let last = list.first().map_or("", |camera| camera.key.as_str());
    let failed = list.last().map_or("", |camera| camera.key.as_str());
    let chosen = camera::chosen(&list, last, failed);
    assert_eq!(chosen.is_some(), !list.is_empty());
    if let Some(chosen) = chosen {
        assert!(
            chosen.key != failed || list.len() == 1,
            "the failed camera only alone"
        );
        let _ = camera::following(&list, &chosen.key);
        let _ = orientation::saved(chosen);
        let _ = orientation::viewfinder_mirrored(chosen, true);
        assert!(
            !orientation::viewfinder_mirrored(chosen, false),
            "the mirror turned off mirrors nothing"
        );
    }
    for (_, modes) in &cameras {
        let Some(choice) = mode::chosen(modes) else {
            continue;
        };
        assert!(
            choice.rate <= MAXIMUM_RATE,
            "{} is above the highest rate",
            choice.rate
        );
        assert!(
            modes.iter().any(|offer| offer.encoding == choice.encoding
                && offer.format == choice.format
                && offer.width == choice.width
                && offer.height == choice.height
                && offer.rates.contains(&choice.rate)),
            "the choice is one offered"
        );
        // The person's choice of a size and rate the camera offers is held.
        for (width, height) in mode::sizes(modes) {
            for rate in mode::rates(modes, width, height) {
                let wanted = mode::Wanted {
                    width,
                    height,
                    rate,
                };
                let held = mode::preferred(modes, Some(&wanted));
                assert_eq!(
                    held.map(|held| (held.width, held.height, held.rate)),
                    Some((width, height, rate)),
                    "a wanted mode that is offered is held"
                );
            }
        }
        let frames = choice.frames();
        for row in recording::ROWS {
            let mut last = 0;
            for step in Step::ALL {
                let video = Recording::new(
                    row,
                    SoundCodec::Opus,
                    (step, step),
                    &frames,
                    u32::try_from(data.len()).unwrap_or(u32::MAX),
                );
                assert!((1..=recording::MAXIMUM_THREADS).contains(&video.context.threads));
                assert!(video.context.keyframe_distance >= 1);
                assert_eq!(
                    video.bitrate,
                    recording::bitrate(row.encoder.codec, step, &frames)
                );
                assert!(video.bitrate >= last, "a higher step records no fewer bits");
                last = video.bitrate;
                assert!(!video.settings().is_empty());
            }
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("describe_camera: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
