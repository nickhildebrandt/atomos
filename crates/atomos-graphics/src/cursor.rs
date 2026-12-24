// SPDX-License-Identifier: Apache-2.0

//! The pointer's own buffers, which a KMS backend's cursor plane scans out
//! (desktop-quality FL-8, decision 0289): linear ARGB8888 buffer objects on
//! the display's GBM device, written by the processor, as Mutter's and
//! wlroots's cursor buffers are. A cursor plane takes no tiling and a
//! stride of exactly its width (i915's `i9xx_check_cursor`), so the buffer
//! is linear and made at the plane's own size, the image in its top left
//! corner and the rest transparent; whether the device takes the stride
//! GBM gave is its own to say, when the plane is first tested. It is written through GBM's mapping
//! (`gbm_bo_map`, which Mesa answers for a buffer of a render node too),
//! never drawn by GL: a cursor plane blends ARGB, and the renderer's
//! config draws XRGB.
//!
//! The buffer's life is held by the raw module's types (its GR-18): made
//! on a device it keeps alive, so that the display and its renderer may go
//! before it; mapped only for the length of one write, with the buffer
//! borrowed mutably, so that it is never mapped twice at once nor
//! destroyed while mapped; destroyed once, when it is dropped.
//!
//! Like [`crate::GbmTarget`], it needs a DRM node with a GPU behind it,
//! which no build machine has: what it decides -- how rows of one stride
//! go into rows of another, and whether pixels are a picture of its size
//! -- is [`copy_rows`] and [`picture_bytes`], tested here; the buffer
//! itself is made where a cursor plane is, on the hardware the release
//! tests measure (`ci/coverage-machines.tsv`).

use std::os::fd::OwnedFd;

use crate::error::Error;
use crate::format::Format;
use crate::geometry::Size;
use crate::raw;
use crate::renderer::Renderer;

/// The format of every cursor buffer: ARGB8888, which a cursor plane
/// blends, and the one a buffer object made alone is made in (GR-18).
const CURSOR: Format = raw::OBJECT_FORMAT;

/// A buffer a cursor plane scans out: linear ARGB8888, premultiplied, at
/// the plane's size. It is `!Send`, as the GBM device it keeps is the
/// renderer's thread's.
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<atomos_graphics::CursorBuffer>(); // GR-18: it stays with its device.
/// ```
#[derive(Debug)]
pub struct CursorBuffer {
    object: raw::GbmObject,
    size: Size,
    render_node: bool,
}

impl CursorBuffer {
    /// A transparent buffer of `size` on `renderer`'s GBM device.
    ///
    /// # Errors
    ///
    /// When the renderer's display is not a GBM display, or GBM cannot make
    /// or write the buffer.
    pub fn new(renderer: &Renderer, size: Size) -> Result<Self, Error> {
        let display = renderer.context.display();
        let Some(device) = &display.device else {
            return Err(Error::EglExtension {
                name: "EGL_KHR_platform_gbm",
            });
        };
        let object = raw::create_object(&device.gbm, size.width, size.height)
            .map_err(|source| Error::CursorBuffer { size, source })?;
        let mut made = Self {
            object,
            size,
            render_node: crate::gbm::is_render_number(device.number),
        };
        // What a new buffer holds is the driver's: on a GPU's memory, what
        // was there before. A size past the address space has no picture,
        // and is refused as pixels of another size.
        let transparent = picture_bytes(size).map_or_else(Vec::new, |(_, bytes)| vec![0; bytes]);
        made.write(&transparent)?;
        Ok(made)
    }

    /// The buffer's pixels made `pixels`: its rows from the top, each its
    /// width of ARGB8888 pixels, premultiplied -- in memory blue, green,
    /// red and alpha.
    ///
    /// # Errors
    ///
    /// When `pixels` are not its size, or GBM cannot map the buffer.
    pub fn write(&mut self, pixels: &[u8]) -> Result<(), Error> {
        let size = self.size;
        let Some((row, _)) = picture_bytes(size).filter(|&(_, bytes)| bytes == pixels.len()) else {
            return Err(Error::CursorPixels {
                size,
                bytes: pixels.len(),
            });
        };
        raw::write_mapped(&mut self.object, |mapped, stride| {
            copy_rows(pixels, row, mapped, stride);
        })
        .map_err(|source| Error::CursorBuffer { size, source })
    }

    /// Its size, the plane's.
    #[must_use]
    pub const fn size(&self) -> Size {
        self.size
    }

    /// Its pixel format: ARGB8888.
    #[must_use]
    pub const fn format(&self) -> Format {
        CURSOR
    }

    /// The bytes from one row to the next.
    #[must_use]
    pub fn stride(&self) -> u32 {
        raw::buffer_stride(self.object.object())
    }

    /// Whether it is on a render node: a KMS backend then shares it
    /// ([`CursorBuffer::share`]) to make a framebuffer of it on the card's
    /// own open, as it does a [`crate::ScanoutBuffer`].
    #[must_use]
    pub const fn is_on_render_node(&self) -> bool {
        self.render_node
    }

    /// The buffer as a DMA-BUF, which the card's own open imports.
    ///
    /// # Errors
    ///
    /// When GBM cannot export it.
    pub fn share(&self) -> Result<OwnedFd, Error> {
        raw::buffer_fd(self.object.object())
    }

    /// Its GEM handle on the DRM device the GBM display was made on: valid
    /// while the buffer lives, and GBM's, never closed by its user (GR-13).
    #[must_use]
    pub fn handle(&self) -> u32 {
        raw::buffer_handle(self.object.object())
    }
}

/// The bytes of a row and of the whole of a picture of `size` in
/// ARGB8888, four a pixel; none where a count does not fit.
fn picture_bytes(size: Size) -> Option<(usize, usize)> {
    let row = usize::try_from(size.width)
        .ok()?
        .checked_mul(CURSOR.bytes_per_pixel())?;
    Some((row, row.checked_mul(usize::try_from(size.height).ok()?)?))
}

/// `source`'s rows, `row` bytes each, written into `target`'s rows of
/// `stride` bytes each, from the top: as many as both hold, the bytes of a
/// target row past `row` left as they are.
fn copy_rows(source: &[u8], row: usize, target: &mut [u8], stride: usize) {
    if row == 0 || stride < row {
        return;
    }
    for (from, to) in source.chunks_exact(row).zip(target.chunks_mut(stride)) {
        if let Some(to) = to.get_mut(..row) {
            to.copy_from_slice(from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{copy_rows, picture_bytes};
    use crate::geometry::Size;

    /// Technique: equivalence partitioning of a target's stride against
    /// the source's row -- wider, equal. Oracle: the rows land from the
    /// top at the stride's distance, the padding as it was.
    #[test]
    fn rows_go_into_a_wider_stride_from_the_top_and_leave_its_padding() {
        let source = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut target = [0xEE; 12];
        copy_rows(&source, 4, &mut target, 6);
        assert_eq!(target, [1, 2, 3, 4, 0xEE, 0xEE, 5, 6, 7, 8, 0xEE, 0xEE]);
    }

    #[test]
    fn rows_of_the_same_stride_are_a_plain_copy() {
        let source = [9, 8, 7, 6, 5, 4];
        let mut target = [0; 6];
        copy_rows(&source, 3, &mut target, 3);
        assert_eq!(target, source);
    }

    /// Technique: boundary values of the two lengths. Oracle: only whole
    /// rows both hold are written -- the mapping GR-18 hands over ends at
    /// the last row's last byte, short of a stride's padding.
    #[test]
    fn only_as_many_rows_as_both_hold_are_written() {
        let mut short = [0; 4];
        copy_rows(&[1, 2, 3, 4, 5, 6, 7, 8], 4, &mut short, 4);
        assert_eq!(short, [1, 2, 3, 4], "the target holds one row");
        let mut long = [0; 8];
        copy_rows(&[1, 2, 3, 4], 4, &mut long, 4);
        assert_eq!(long, [1, 2, 3, 4, 0, 0, 0, 0], "the source holds one");
        // A last row the target holds only in part is not written.
        let mut partial = [0; 6];
        copy_rows(&[1, 2, 3, 4, 5, 6, 7, 8], 4, &mut partial, 4);
        assert_eq!(partial, [1, 2, 3, 4, 0, 0]);
        // A mapping of two rows six apart ends four past the second's
        // start: both rows are written, no padding after the last.
        let mut mapped = [0xEE; 10];
        copy_rows(&[1, 2, 3, 4, 5, 6, 7, 8], 4, &mut mapped, 6);
        assert_eq!(mapped, [1, 2, 3, 4, 0xEE, 0xEE, 5, 6, 7, 8]);
    }

    #[test]
    fn a_stride_narrower_than_a_row_or_an_empty_row_writes_nothing() {
        let mut target = [0; 8];
        copy_rows(&[1, 2, 3, 4, 5, 6, 7, 8], 4, &mut target, 3);
        assert_eq!(target, [0; 8]);
        copy_rows(&[1, 2, 3, 4], 0, &mut target, 4);
        assert_eq!(target, [0; 8]);
    }

    /// Technique: boundary values. Oracle: four bytes a pixel, none for an
    /// empty side, and none where the count passes the address space.
    #[test]
    fn a_picture_is_four_bytes_a_pixel_or_none_past_the_address_space() {
        let size = |width, height| Size { width, height };
        assert_eq!(picture_bytes(size(64, 64)), Some((256, 16_384)));
        assert_eq!(picture_bytes(size(256, 128)), Some((1_024, 131_072)));
        assert_eq!(picture_bytes(size(0, 64)), Some((0, 0)));
        assert_eq!(picture_bytes(size(u32::MAX, u32::MAX)), None);
    }
}
