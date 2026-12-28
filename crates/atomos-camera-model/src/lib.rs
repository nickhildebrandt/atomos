// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's model, without a screen: what GNOME Camera (Snapshot,
//! `main` at 6a81ba8908c2) and its camera library Aperture decide without
//! `GStreamer`, `PipeWire` or GTK, ported to Rust.
//!
//! Upstream decides these inside its widgets and its `GStreamer` caps; here
//! each is a value or a pure function the program (`atomos-camera`) asks,
//! tested without a display or a camera:
//!
//! - which camera: the [`camera`]s `PipeWire` describes, the infrared ones
//!   left out, in one order, the one chosen first and the one after it;
//! - how it is read: the [`mode`] -- size, rate and pixel format -- the
//!   viewfinder and every capture use, and the bit rate a video is
//!   encoded at;
//! - how a frame is turned: the [`orientation`] that corrects a sensor's
//!   mounting, and the mirror the viewfinder alone shows;
//! - how a frame reaches the screen: the [`path`] -- a DMA-BUF handed to
//!   GTK as it is wherever the camera, its decoder and GTK allow -- and
//!   the line the journal is told of it;
//! - what a capture is called: its [`naming`] -- what it is encoded as is
//!   the catalogue of encodings' (`atomos-encoding`): the picture formats,
//!   the one table a video's encoder is chosen from, the quality steps and
//!   the sentences that explain them;
//! - what may happen next: the [`capture`]'s states and the commands each
//!   allows, and the [`countdown`] before the shutter's command;
//! - what a QR code the viewfinder read says, and whether it may be opened:
//!   its [`code`];
//! - what the gallery's button shows of the last capture: its
//!   [`thumbnail`], the frame's middle at the button's size;
//! - what a person reads: the [`text`] of every message, untranslated;
//! - what the program is started with: its [`command_line`].
//!
//! The crate translates nothing: every message is upstream's untranslated
//! `msgid`, which the program looks up in the catalogues it inherits.

#![forbid(unsafe_code)]

pub mod camera;
pub mod capture;
pub mod code;
pub mod command_line;
pub mod countdown;
pub mod mode;
pub mod naming;
pub mod orientation;
pub mod origin;
pub mod path;
pub mod text;
pub mod thumbnail;
