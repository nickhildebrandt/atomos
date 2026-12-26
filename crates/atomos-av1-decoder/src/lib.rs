// SPDX-License-Identifier: Apache-2.0
//
// In part from gst-plugin-dav1d 0.15.4 (gst-plugins-rs), Copyright (C)
// 2019 Philippe Normand and the gst-plugins-rs contributors, under MIT OR
// Apache-2.0, taken under Apache-2.0; the notices are in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0272 records:
// the crate root of `src/lib.rs`, without the plugin it defined; the seam
// and the choice of a stream's decoder are atomos's own.

//! The AV1 decoder of every player of the atomos Desktop
//! ([decision 0272](../../../docs/decisions/0272-playback-stays-with-gstreamer-in-an-explicit-graph.md),
//! rulebook R22.18): the one place a player asks which element decodes an
//! AV1 stream, so that a decoder in its place -- rav1d, were it ever taken
//! -- changes this crate and nothing else.
//!
//! - **atomos's own element over dav1d** ([`element`]): gst-plugins-rs's
//!   `dav1ddec` adopted, without its picture allocator and so without
//!   `unsafe` -- each picture written straight into a pool downstream
//!   offers, which is the upload, and lent in dav1d's own memory where it
//!   offers none and reads a video meta -- under a name of atomos's own
//!   ([`SOFTWARE`]), registered by the program that
//!   decodes and in its process alone ([`register`]): no plugin file,
//!   nothing another program's registry finds, at rank none. It always
//!   gives the pictures AV1 defines: every in-loop filter and film grain,
//!   the highest spatial layer, monochrome as 4:2:0 with neutral chroma;
//!   and none of more samples than AV1's largest level allows,
//!   35,651,584, such as 8192 by 4352 ([`picture::FRAME_SIZE_LIMIT`]):
//!   a frame whose size exceeds it is refused, however large a stream
//!   says its pictures are. It bounds a picture, not a stream -- a file
//!   of a few kilobytes of pictures within it took 1.7 GB (measurement
//!   0422, section 5) -- so the memory bound of the program the element
//!   runs in is what ends a greedier stream: the confined media worker's
//!   per plan (roadmap M22.214), open until it is built.
//!   dav1d is the base's shared library, asked of `pkg-config` through
//!   `dav1d-sys`, and called through the `dav1d` crate alone
//!   (CONTRIBUTING §3).
//! - **The graphics card's own decoder first**, `GStreamer`'s `va`
//!   plugin's, where its sink takes the stream; dav1d otherwise
//!   ([`choice`]).
//! - **libaom's `av1dec` never**: it is no kind of decoder a choice can
//!   name.
//!
//! [`decoder`] is what a player calls: it registers the element where that
//! has not happened yet, reads what the registry offers, and makes the
//! chosen decoder's element.

#![forbid(unsafe_code)]

pub mod choice;
pub mod element;
pub mod picture;
mod registry;

pub use registry::{Decoder, Error, FRAMING, SOFTWARE, decoder, register, software};
