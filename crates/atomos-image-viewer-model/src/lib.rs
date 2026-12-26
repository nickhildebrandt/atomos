// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer's model, without a screen: what the Image Viewer's
//! view mode and its photo editor decide without GTK, as values and pure
//! functions the program asks, each tested without a display.
//!
//! The design is the image-editor research's (M22.27 extended): an edit
//! is a set of parameters, never pixels, and one render function turns a
//! source and an edit into the pixels of any region at any scale -- the
//! proxy at fit, the visible region when zoomed, a stripe of the export.
//! Preview, zoom and export run the same code, so what is shown is what is
//! saved.
//!
//! - [`picture`]: the pixels a decoder hands over and the ones a render
//!   returns, and the rectangles of a region;
//! - [`colour`]: the sRGB transfer, luminance and `OKLab`, in which the
//!   adjustments are defined;
//! - [`edit`]: the parameters, their neutral values, their ranges, and the
//!   words they are written with in a draft;
//! - [`auto`]: the automatic correction, a white balance and light measured
//!   on the photo;
//! - [`style`]: the styles, adjustments saved under a name and laid over a
//!   photo's at an intensity;
//! - [`geometry`]: orientation, perspective, straightening, crop and resize
//!   composed into one projective mapping of the canvas onto the source;
//! - [`curve`]: the monotone cubic of the tone curve;
//! - [`pipeline`]: the render in the fixed order, its caches, and its
//!   kernels;
//! - [`histogram`]: the luminance and the channels of a render;
//! - [`history`]: undo and redo over parameter states;
//! - [`draft`]: the edit kept between runs, read and written;
//! - [`notation`]: the text a draft and a style are written in;
//! - [`saving`]: what Save, Save a Copy and Export write, and whether it
//!   is lossless (the owner's IQ-1);
//! - [`metadata`]: the allow-listed record of a photo's metadata, read
//!   from its EXIF and written fresh, the location removed on export;
//! - [`view`]: the view mode, Loupe's -- a picture's zoom, its place in the
//!   window and its turns, and the pictures of its folder in order.
//!
//! The model spawns no thread and is bounded in its work (rulebook R4.6):
//! the program splits a render into regions and runs them on its own
//! threads, and a renderer stops when its cancel flag is set. The render
//! runs on the CPU, not on the GPU the brief named: the research's §2.2
//! found no shader path in GTK 4 as Debian 13 ships it that is not
//! deprecated, and llvmpipe slower than this code where there is no GPU.
//!
//! [`metadata`] is the one reader of a picture's metadata (decision 0233):
//! the sandboxed decode helper runs it beside the decoder, and both the
//! orientation a photo is shown in -- a [`pipeline::Source`]'s -- and the
//! one a save writes -- a [`saving::plan`]'s -- are its
//! `Record::file_orientation`, so they never disagree. It reads the
//! structure that holds the metadata, bounded and fuzzed, never pixels
//! (rule R22.6).

#![forbid(unsafe_code)]

pub mod auto;
pub mod colour;
pub mod curve;
pub mod draft;
pub mod edit;
pub mod geometry;
pub mod histogram;
pub mod history;
pub mod metadata;
pub mod notation;
pub mod picture;
pub mod pipeline;
pub mod saving;
pub mod style;
pub mod view;
