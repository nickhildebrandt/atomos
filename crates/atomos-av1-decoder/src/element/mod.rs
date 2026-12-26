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
//! defines its pictures: every in-loop filter, film grain, the highest
//! spatial layer, monochrome as 4:2:0; and no picture of more samples
//! than AV1's largest level allows, 35,651,584, such as 8192 by 4352
//! ([`crate::picture::FRAME_SIZE_LIMIT`]): a frame whose size exceeds it
//! is refused before dav1d takes a picture's memory. The bound is a
//! picture's, not a stream's: a file of a few kilobytes of pictures
//! within it took 1.7 GB (measurement 0422, section 5), and what ends a
//! greedier stream is the memory bound of the program the element runs
//! in -- the confined media worker's per plan, roadmap M22.214, open.

mod imp;

use gstreamer as gst;
use gstreamer::glib;
use gstreamer_video as video;

glib::wrapper! {
    /// The element, a video decoder of `GStreamer`'s.
    pub struct Av1Decoder(ObjectSubclass<imp::Av1Decoder>)
        @extends video::VideoDecoder, gst::Element, gst::Object;
}
