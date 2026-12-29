// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `aperture/src/viewfinder.rs`; ported to Rust, the mirror a setting and a
//! sensor's mounting corrected.
//!
//! How a camera's frames are turned before they are shown or written: the
//! correction of the sensor's mounting, and the mirror of the viewfinder.
//!
//! A camera driven by libcamera says how its sensor is mounted, and
//! `PipeWire` hands it on as the node's `api.libcamera.rotation`: 0, 90,
//! 180 or 270 degrees. libcamera defines it
//! (`src/libcamera/property_ids_core.yaml`, `Rotation`) as the angle
//! between the sensor's pixel array and the scene, so that a rotation of N
//! degrees is corrected by turning the image N degrees counter-clockwise.
//! A camera that says nothing -- every UVC camera, which `PipeWire` reads
//! through V4L2 -- is upright.
//!
//! **F** (upstream issue #364): Aperture reads no rotation at all, and a
//! laptop's sensor mounted upside down shows its scene upside down. Here
//! the correction is applied to every frame shown and written: by GTK as
//! it draws the viewfinder -- a transform of the graphics processor, which
//! leaves the camera's frame untouched and lets GTK hand it to the
//! compositor as it is -- and by `GStreamer`'s `videoflip` in a picture's
//! and a video's own branch, whose `video-direction` [`Orientation::word`]
//! names: their frames are encoded by the processor anyway.
//!
//! The viewfinder mirrors every camera but one facing away from the person
//! (`aperture/src/viewfinder.rs:1245, 452-458`: a widget's drawing,
//! scaled by -1), so that a person sees themselves as in a mirror, unless
//! the person turned the mirror off (`mirror-viewfinder`, new in the port:
//! upstream #261 and #72 ask for it) ([`viewfinder`]); a picture or a
//! video is written as the scene is, never mirrored ([`saved`], upstream
//! issue #360).

use std::str::FromStr;

use crate::camera::{Camera, Location};

/// How a sensor is mounted: the angle its image is corrected by,
/// counter-clockwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Rotation {
    /// 0 degrees: no correction.
    #[default]
    Upright,
    /// 90 degrees.
    Quarter,
    /// 180 degrees.
    Half,
    /// 270 degrees.
    ThreeQuarters,
}

impl Rotation {
    /// Every rotation, by its angle.
    pub const ALL: [Self; 4] = [
        Self::Upright,
        Self::Quarter,
        Self::Half,
        Self::ThreeQuarters,
    ];

    /// Its angle in degrees, as libcamera writes it.
    #[must_use]
    pub const fn degrees(self) -> u32 {
        match self {
            Self::Upright => 0,
            Self::Quarter => 90,
            Self::Half => 180,
            Self::ThreeQuarters => 270,
        }
    }
}

/// A rotation libcamera does not write.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{written} is no rotation of a camera: libcamera writes 0, 90, 180 or 270")]
pub struct Error {
    /// The rotation as it was written.
    pub written: String,
}

impl FromStr for Rotation {
    type Err = Error;

    /// `0`, `90`, `180` or `270`, exactly.
    fn from_str(written: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|rotation| rotation.degrees().to_string() == written)
            .ok_or_else(|| Error {
                written: written.to_owned(),
            })
    }
}

/// What is done to a frame: turned counter-clockwise by its rotation, then
/// mirrored left to right where it is mirrored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Orientation {
    /// The correction of the sensor's mounting.
    pub rotation: Rotation,
    /// Whether the turned frame is mirrored left to right.
    pub mirrored: bool,
}

impl Orientation {
    /// `videoflip`'s `video-direction` that does it: one of `GStreamer`'s
    /// eight `GstVideoOrientationMethod` nicks.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match (self.rotation, self.mirrored) {
            (Rotation::Upright, false) => "identity",
            (Rotation::Quarter, false) => "90l",
            (Rotation::Half, false) => "180",
            (Rotation::ThreeQuarters, false) => "90r",
            (Rotation::Upright, true) => "horiz",
            (Rotation::Quarter, true) => "ur-ll",
            (Rotation::Half, true) => "vert",
            (Rotation::ThreeQuarters, true) => "ul-lr",
        }
    }
}

/// How a picture or a video of `camera` is written: its rotation
/// corrected, never mirrored.
#[must_use]
pub const fn saved(camera: &Camera) -> Orientation {
    Orientation {
        rotation: camera.rotation,
        mirrored: false,
    }
}

/// Whether the viewfinder shows `camera` mirrored where the person's
/// `mirror` setting is on: every camera but one facing away from the
/// person; none where it is off (the port's D2, the coordinator's
/// 2026-12-22 "a mirror toggle for the preview, on by default").
#[must_use]
pub const fn viewfinder_mirrored(camera: &Camera, mirror: bool) -> bool {
    mirror && !matches!(camera.location, Location::Back)
}

/// How the viewfinder shows `camera` where the person's `mirror` setting
/// is as given: its rotation corrected, and mirrored where
/// [`viewfinder_mirrored`] says.
#[must_use]
pub const fn viewfinder(camera: &Camera, mirror: bool) -> Orientation {
    Orientation {
        rotation: camera.rotation,
        mirrored: viewfinder_mirrored(camera, mirror),
    }
}
