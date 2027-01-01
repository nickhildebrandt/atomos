// SPDX-License-Identifier: GPL-3.0-or-later

//! JPEG encoded as upstream encodes it (`compress_jpeg`, `src/book.vala`):
//! by `GdkPixbuf`'s saver, Debian's libjpeg-turbo, which GTK links already.
//! What it encodes are the app's own pixels, decoded by the confined
//! decode helper: no untrusted byte reaches the C library (decision 0235
//! keeps C decoders from untrusted images; an encoder reads none). It
//! writes RGB, a grey page's sample repeated, as upstream's does.

use std::io;

use atomos_document_scanner_model::export::{Encoded, JpegEncoder};
use atomos_document_scanner_model::pixels::{Colour, Pixels};
use gtk::gdk_pixbuf;

/// `GdkPixbuf`'s JPEG saver.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pixbuf;

impl JpegEncoder for Pixbuf {
    fn encode(&self, pixels: &Pixels, quality: u8, resolution: u32) -> Result<Encoded, io::Error> {
        let width = i32::try_from(pixels.width).map_err(io::Error::other)?;
        let height = i32::try_from(pixels.height).map_err(io::Error::other)?;
        let stride = width
            .checked_mul(3)
            .ok_or_else(|| io::Error::other("a row too long"))?;
        let pixbuf = gdk_pixbuf::Pixbuf::from_bytes(
            &glib::Bytes::from_owned(pixels.rgb()),
            gdk_pixbuf::Colorspace::Rgb,
            false,
            8,
            width,
            height,
            stride,
        );
        let quality = quality.clamp(1, 100).to_string();
        let resolution = resolution.to_string();
        pixbuf
            .save_to_bufferv(
                "jpeg",
                &[
                    ("quality", quality.as_str()),
                    ("x-dpi", resolution.as_str()),
                    ("y-dpi", resolution.as_str()),
                ],
            )
            .map(|bytes| Encoded {
                bytes,
                colour: Colour::Rgb,
            })
            .map_err(io::Error::other)
    }
}
