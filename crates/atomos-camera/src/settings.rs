// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Camera.gschema.xml`, ported from GNOME Camera's
//! `data/org.gnome.Snapshot.gschema.xml.in`).
//!
//! The capture mode is bound to the window's mode toggles; the last camera
//! is written as a camera is chosen, so that the next start opens it again.
//! The window's size and whether it is maximised are the kit's keys
//! (`atomos_desktop_kit::window_state`).

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.Camera";

/// The keys of the schema.
pub mod keys {
    /// Whether pictures or videos are taken: `picture` or `video`.
    pub const CAPTURE_MODE: &str = "capture-mode";
    /// The `PipeWire` node name of the camera last chosen; empty for none.
    pub const LAST_CAMERA: &str = "last-camera-id";
}
