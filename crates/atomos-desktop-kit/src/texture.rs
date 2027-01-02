// SPDX-License-Identifier: Apache-2.0

//! The memory format a texture of an app's own pixels is made with: GDK's
//! name for pixels laid as atomos lays them -- grey or colour, with alpha
//! or without, eight or sixteen bits a sample --, written once for every
//! app that shows a decoded picture (decision 0350): Files' thumbnails and
//! the Settings' portrait, as the decode helper lays a frame (interleaved
//! channels and samples of `atomos_raster`), and the Document Scanner's
//! pages, as its model keeps them.
//!
//! The alpha is straight, GDK's formats without `_PREMULTIPLIED`, and a
//! sixteen-bit sample is little-endian, as the decode helper writes it,
//! which is the machine's own order -- GDK's -- on every architecture
//! atomos is built for. The function goes with GTK, for the one renderer
//! of the interface library (decision 0247, M22.112).

/// How pixels lie in memory: what [`memory_format`] names in GDK's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Layout {
    /// Whether a pixel is one grey sample, not three of colour.
    pub grey: bool,
    /// Whether an alpha sample follows a pixel's grey or its colour.
    pub alpha: bool,
    /// Whether a sample is sixteen bits, little-endian, not eight.
    pub sixteen: bool,
}

// A sixteen-bit sample is laid little-endian, GDK reads the machine's own
// order: the two are one on every architecture atomos is built for.
const _: () = assert!(
    cfg!(target_endian = "little"),
    "a sixteen-bit sample is little-endian, as GDK reads it here"
);

/// GDK's memory format of pixels laid as `layout` says: the same samples in
/// the same order, the alpha straight.
#[must_use]
pub fn memory_format(layout: Layout) -> gtk::gdk::MemoryFormat {
    use gtk::gdk::MemoryFormat;
    match (layout.grey, layout.alpha, layout.sixteen) {
        (true, false, false) => MemoryFormat::G8,
        (true, true, false) => MemoryFormat::G8a8,
        (false, false, false) => MemoryFormat::R8g8b8,
        (false, true, false) => MemoryFormat::R8g8b8a8,
        (true, false, true) => MemoryFormat::G16,
        (true, true, true) => MemoryFormat::G16a16,
        (false, false, true) => MemoryFormat::R16g16b16,
        (false, true, true) => MemoryFormat::R16g16b16a16,
    }
}

#[cfg(test)]
mod tests {
    //! Every layout's format, held to what GDK reads of a pixel laid so.

    use gtk::glib;

    use super::{Layout, memory_format};

    /// Two pixels laid as `layout` says, each of `pixels`' samples --
    /// grey or red, green and blue, then an opaque alpha where it has one
    /// -- at eight bits or sixteen, little-endian, downloaded by GDK as
    /// straight eight-bit red, green, blue and alpha.
    fn read_back(layout: Layout, pixels: [&[u16]; 2]) -> Vec<u8> {
        let samples: Vec<u16> = pixels
            .iter()
            .flat_map(|pixel| {
                let alpha: &[u16] = if layout.alpha { &[0xffff] } else { &[] };
                pixel.iter().chain(alpha).copied()
            })
            .collect();
        let bytes: Vec<u8> = if layout.sixteen {
            samples
                .iter()
                .flat_map(|sample| sample.to_le_bytes())
                .collect()
        } else {
            samples
                .iter()
                .map(|sample| sample.to_be_bytes()[0])
                .collect()
        };
        let stride = bytes.len();
        let texture = gtk::gdk::MemoryTexture::new(
            2,
            1,
            memory_format(layout),
            &glib::Bytes::from_owned(bytes),
            stride,
        );
        let mut downloader = gtk::gdk::TextureDownloader::new(&texture);
        downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
        let (pixels, _) = downloader.download_bytes();
        pixels.to_vec()
    }

    /// Verifies: decision 0350 -- the one memory format of an app's pixels
    /// names each of the eight layouts as GDK reads it: grey or colour,
    /// with alpha or without, at eight bits or sixteen. Technique:
    /// exhaustive over the layouts, two pixels of distinct samples in
    /// each, so that a format of another size of pixel reads the second
    /// from the first's bytes. Oracle: GDK's own download of the pixels as
    /// straight eight-bit RGBA -- grey spread over the three colours, a
    /// sixteen-bit sample of `v * 257` read as `v`.
    #[test]
    fn each_layout_of_pixels_is_read_by_gdk_as_its_samples() {
        for grey in [true, false] {
            for alpha in [true, false] {
                for sixteen in [true, false] {
                    let layout = Layout {
                        grey,
                        alpha,
                        sixteen,
                    };
                    let (pixels, expected): ([&[u16]; 2], [u8; 8]) = if grey {
                        (
                            [&[0x4040], &[0xc0c0]],
                            [0x40, 0x40, 0x40, 0xff, 0xc0, 0xc0, 0xc0, 0xff],
                        )
                    } else {
                        (
                            [&[0xc0c0, 0x4040, 0x8080], &[0x2020, 0xe0e0, 0x6060]],
                            [0xc0, 0x40, 0x80, 0xff, 0x20, 0xe0, 0x60, 0xff],
                        )
                    };
                    assert_eq!(read_back(layout, pixels), expected, "{layout:?}");
                }
            }
        }
    }
}
