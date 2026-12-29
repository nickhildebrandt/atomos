// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `aperture/src/camera.rs`, `aperture/src/device_provider.rs`,
//! `aperture/src/enums.rs`, `aperture/src/utils.rs`; ported to Rust, a camera known by more
//! than its `object.serial`.
//!
//! A camera as `PipeWire` describes it, which of them are listed and in
//! what order, the one chosen first and the one after another
//! (Aperture's `Camera`, `aperture/src/camera.rs:55-163`, and its device
//! provider's `is_camera`, `is_ir_camera` and `contains_ir`,
//! `aperture/src/device_provider.rs:403-430`).
//!
//! The program lists the session's video sources by `GStreamer`'s
//! `PipeWire` device provider and hands each one's display name, its
//! properties and its modes here; [`described`] makes a [`Camera`] of
//! them, and [`listed`] the cameras a person chooses from.
//!
//! Where the port departs from upstream (**F**):
//!
//! - upstream knows a camera by its `object.serial`, the `target-object`
//!   its source connects to (`camera.rs:134-146`), which `PipeWire` numbers
//!   anew each time it starts, so the camera it remembers as the last one
//!   used is lost at the next login. Here a camera is known by its
//!   `node.name`, which names the device and stays;
//! - upstream lists the cameras in the order the provider reports them,
//!   which differs from one start to the next. Here they are in one order
//!   -- facing the person, facing away, external, unknown, then by name --
//!   whatever the order they arrive in (CONTRIBUTING §5d rule 41).

use std::collections::{BTreeMap, BTreeSet};

use crate::mode::Offer;
use crate::orientation::Rotation;

/// Where a camera faces (Aperture's `CameraLocation`,
/// `aperture/src/enums.rs`): what libcamera says of a built-in camera.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Location {
    /// Built in, facing the person.
    Front,
    /// Built in, facing away from the person.
    Back,
    /// Plugged in, with no position.
    External,
    /// Not said: every camera `PipeWire` reads through V4L2.
    #[default]
    Unknown,
}

impl Location {
    /// Every location, in the order the cameras are listed in.
    pub const ALL: [Self; 4] = [Self::Front, Self::Back, Self::External, Self::Unknown];

    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Front => "front",
            Self::Back => "back",
            Self::External => "external",
            Self::Unknown => "unknown",
        }
    }

    /// The location `PipeWire`'s `api.libcamera.location` says: its words
    /// in either case or libcamera's numbers, as upstream reads them
    /// (`aperture/src/enums.rs`); anything else is [`Location::Unknown`].
    #[must_use]
    pub fn of(value: &str) -> Self {
        match value {
            "Front" | "front" | "0" => Self::Front,
            "Back" | "back" | "1" => Self::Back,
            "External" | "external" | "2" => Self::External,
            _ => Self::Unknown,
        }
    }
}

/// The node property that names a camera's device, which stays.
pub const NODE_NAME: &str = "node.name";
/// The node property of the name a person gave it.
pub const NODE_NICK: &str = "node.nick";
/// The node property of where libcamera says it faces.
pub const LOCATION: &str = "api.libcamera.location";
/// The node property of how libcamera says it is mounted.
pub const ROTATION: &str = "api.libcamera.rotation";

/// The pixel format of an infrared camera's frames (upstream's `IR_CAPS`,
/// `aperture/src/utils.rs:13-21`).
pub const INFRARED_FORMAT: &str = "GRAY8";

/// One camera.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Camera {
    /// What it is known by: its `node.name`.
    pub key: String,
    /// What a person reads: its display name.
    pub name: String,
    /// Where it faces.
    pub location: Location,
    /// How its sensor is mounted.
    pub rotation: Rotation,
    /// Whether it sees only infrared: a face-recognition camera, which no
    /// person wants to take a picture with.
    pub infrared: bool,
}

/// Whether a camera's name says it sees infrared (upstream's
/// `contains_ir`, `device_provider.rs:428-430`).
fn names_infrared(name: &str) -> bool {
    name.starts_with("IR ") || name.contains(" IR ") || name.ends_with(" IR")
}

/// The camera of a video source: `name` its display name, `properties`
/// its node's, `offers` its modes. Nothing where it has no `node.name`.
///
/// Its name is the display name, or its `node.name` where that is empty;
/// it is infrared where it offers only grey frames (upstream's
/// `is_infrared`, `utils.rs:23-25`: its caps a subset of grey ones), or
/// where its display name or its nick says IR (`is_ir_camera`,
/// `device_provider.rs:418-426`). A rotation libcamera does not write is
/// none.
#[must_use]
pub fn described(
    name: &str,
    properties: &BTreeMap<String, String>,
    offers: &[Offer],
) -> Option<Camera> {
    let key = properties.get(NODE_NAME).filter(|key| !key.is_empty())?;
    let grey = !offers.is_empty()
        && offers
            .iter()
            .all(|offer| offer.format.as_deref() == Some(INFRARED_FORMAT));
    let nick = properties.get(NODE_NICK).map_or("", String::as_str);
    Some(Camera {
        key: key.clone(),
        name: if name.is_empty() {
            key.clone()
        } else {
            name.to_owned()
        },
        location: properties
            .get(LOCATION)
            .map_or(Location::Unknown, |value| Location::of(value)),
        rotation: properties
            .get(ROTATION)
            .and_then(|value| value.parse().ok())
            .unwrap_or_default(),
        infrared: grey || names_infrared(name) || names_infrared(nick),
    })
}

/// The cameras a person chooses from: the infrared ones left out, each
/// device once, in the order of [`Location::ALL`], then by name in the
/// desktop's one order of names ([`atomos_matching::compare_names`],
/// decision 0205).
///
/// The same cameras give the same list in every order they arrive in;
/// where two say the same key, the first of them in that order stays.
#[must_use]
pub fn listed(mut cameras: Vec<Camera>) -> Vec<Camera> {
    cameras.retain(|camera| !camera.infrared);
    cameras.sort_by(|first, second| {
        first
            .location
            .cmp(&second.location)
            .then_with(|| atomos_matching::compare_names(&first.name, &second.name))
            .then_with(|| first.key.cmp(&second.key))
            .then_with(|| first.cmp(second))
    });
    let mut seen = BTreeSet::new();
    cameras.retain(|camera| seen.insert(camera.key.clone()));
    cameras
}

/// The camera to show first: the one known by `last`, the one last used;
/// else the first facing the person; else the first -- among the cameras
/// but the one known by `failed`, which failed as it was shown, where any
/// other is listed.
#[must_use]
pub fn chosen<'a>(cameras: &'a [Camera], last: &str, failed: &str) -> Option<&'a Camera> {
    let others = || cameras.iter().filter(|camera| camera.key != failed);
    let candidates: Vec<&Camera> = if others().next().is_some() {
        others().collect()
    } else {
        cameras.iter().collect()
    };
    candidates
        .iter()
        .find(|camera| camera.key == last)
        .or_else(|| {
            candidates
                .iter()
                .find(|camera| camera.location == Location::Front)
        })
        .or_else(|| candidates.first())
        .copied()
}

/// The camera after the one known by `current`, the last followed by the
/// first; the first where `current` is not listed; nothing where none is.
#[must_use]
pub fn following<'a>(cameras: &'a [Camera], current: &str) -> Option<&'a Camera> {
    let next = cameras
        .iter()
        .position(|camera| camera.key == current)
        .map_or(0, |place| place + 1);
    cameras.get(next).or_else(|| cameras.first())
}
