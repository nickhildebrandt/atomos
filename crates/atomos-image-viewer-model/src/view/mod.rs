// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The view mode, without a screen: GNOME Image Viewer's (Loupe)
//! decisions of what a picture's window shows of it and where, ported as
//! values the program asks (roadmap M22.27's view mode; the rulebook,
//! R4.1).
//!
//! - [`viewport`]: the picture's zoom, its position in the area it is
//!   drawn in and its turns -- Loupe's `src/widgets/image/zoom.rs`,
//!   `scrollable.rs` and `rotation.rs`, whose widget kept them in GTK's
//!   adjustments;
//! - [`folder`]: the pictures beside the one opened, in the order a person
//!   reads their names, and the steps between them -- Loupe's
//!   `src/file_model.rs` and the navigation of `src/widgets/image_view.rs`.
//!
//! The program draws what [`viewport::Viewport::placement`] says and asks
//! the decode helper for a frame of
//! [`viewport::Viewport::wanted_pixels`]; it lists a folder by
//! [`folder::Folder::read`] on a thread of its own (R4.6).

pub mod folder;
pub mod viewport;
