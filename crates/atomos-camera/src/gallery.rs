// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/gallery_button.rs`; ported to Rust, a capture opened in its
//! type's app, its thumbnail kept in memory.
//!
//! The gallery: the last picture or video the Camera wrote, shown round
//! beside the shutter and opened in its type's app (roadmap M22.91: the
//! Image Viewer, M22.27, and the Video Player, M22.28).
//!
//! Upstream keeps a gallery of its own (`src/widgets/gallery*.rs`, a
//! sliding view with a video player), which loads every picture of its
//! folders through glycin. The atomos Desktop has an app for each kind, so
//! the port hands the capture to it -- by D-Bus activation, the one way
//! every launcher of the desktop opens a file (decision 0239, the one
//! launcher [`atomos_activation`]) -- and the viewer goes through the
//! folder's other pictures itself. The button's thumbnail is the middle of
//! the frame the viewfinder showed as the capture began, drawn at the
//! button's size ([`atomos_camera_model::thumbnail`]) and kept in memory:
//! no file is read back and no image decoded for it. At the window's start
//! the newest capture of the person's folders is the gallery's, shown by
//! its kind's icon until a capture of this window gives it a thumbnail.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_activation::{self as activation, Request};

use crate::places::Places;

/// A capture the gallery opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// Its file.
    pub path: PathBuf,
    /// Its media type.
    pub media_type: &'static str,
}

impl Capture {
    /// The capture at `path`, where its extension is one of a format the
    /// Camera writes.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?;
        Some(Self {
            path: path.to_owned(),
            media_type: atomos_encoding::recording::media_type(extension)?,
        })
    }

    /// The icon of its kind: a picture's or a video's.
    #[must_use]
    pub fn icon(&self) -> &'static str {
        if self.media_type.starts_with("video/") {
            "video-x-generic-symbolic"
        } else {
            "image-x-generic-symbolic"
        }
    }
}

/// The newest capture in `places`' folders, by its time of modification;
/// nothing where they hold none, or cannot be read.
#[must_use]
pub fn newest(places: &Places) -> Option<Capture> {
    places
        .folders()
        .into_iter()
        .flat_map(std::fs::read_dir)
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let modified = entry
                .metadata()
                .ok()
                .filter(std::fs::Metadata::is_file)
                .and_then(|metadata| metadata.modified().ok());
            modified.zip(Capture::of(&entry.path()))
        })
        .max_by(|(first, one), (second, other)| (first, &one.path).cmp(&(second, &other.path)))
        .map(|(_, capture)| capture)
}

/// Why a capture could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No app that opens its type is reached on the bus.
    #[error("no app opens {media_type} by D-Bus activation")]
    NoApp {
        /// The capture's media type.
        media_type: &'static str,
    },
    /// The session bus could not be reached, or the app refused.
    #[error("the app could not open the capture")]
    Refused(#[source] glib::Error),
}

/// Opens `capture` in its type's app, with an activation token of
/// `widget`'s display.
///
/// # Errors
///
/// Where no app of its type is activatable, the bus cannot be reached, or
/// the app does not start or refuses.
pub async fn open(widget: &impl IsA<gtk::Widget>, capture: &Capture) -> Result<(), Error> {
    let (app, bus_name) = activation::for_content_type(capture.media_type).ok_or(Error::NoApp {
        media_type: capture.media_type,
    })?;
    let file = gio::File::for_path(&capture.path);
    let context = widget.as_ref().display().app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        Some(&app),
        std::slice::from_ref(&file),
    );
    let uris = vec![file.uri().to_string()];
    activation::ask(&bus_name, Request::Open(&uris), token.as_deref())
        .await
        .map_err(Error::Refused)
}
