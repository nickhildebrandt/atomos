// SPDX-License-Identifier: Apache-2.0
//
// From gst-plugin-dav1d 0.15.4 (gst-plugins-rs), Copyright (C) 2019
// Philippe Normand and the gst-plugins-rs contributors, under MIT OR
// Apache-2.0, taken under Apache-2.0; the notices are in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0272 records:
// the element's public type of `src/dav1ddec/mod.rs`, under a name of
// atomos's own and registered by the program that decodes, not by a plugin.

//! atomos's AV1 decoder, a `GStreamer` element over dav1d: gst-plugins-rs's
//! `dav1ddec` adopted, without its picture allocator -- each picture
//! written into a pool downstream offers, or lent in dav1d's own memory
//! where it offers none and reads a video meta -- and always as AV1
//! defines its
//! pictures: every in-loop filter, film grain, the highest spatial layer,
//! monochrome as 4:2:0.

mod imp;

use gstreamer as gst;
use gstreamer::glib;
use gstreamer_video as video;

glib::wrapper! {
    /// The element, a video decoder of `GStreamer`'s.
    pub struct Av1Decoder(ObjectSubclass<imp::Av1Decoder>)
        @extends video::VideoDecoder, gst::Element, gst::Object;
}
