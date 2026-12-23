// SPDX-License-Identifier: Apache-2.0

//! The pointer's own buffers, which a KMS backend's cursor plane scans out
//! (desktop-quality FL-8): linear ARGB8888 buffer objects on the display's
//! GBM device, written by the processor, as Mutter's and wlroots's cursor
//! buffers are. A cursor plane takes no tiling and a stride of exactly its
//! width (i915's `i9xx_check_cursor`), so the buffer is linear and made at
//! the plane's own size, the image in its top left corner and the rest
//! transparent. It is written through GBM's mapping
//! (`gbm_bo_map`, which Mesa answers for a buffer of a render node too),
//! never drawn by GL: a cursor plane blends ARGB, and the renderer's
//! config draws XRGB.
//!
//! Like [`crate::GbmTarget`], it needs a DRM node with a GPU behind it,
//! which no build machine has: what it decides -- how rows of one stride
//! go into rows of another -- is [`copy_rows`], tested here; the buffer
//! itself is made where a cursor plane is, on the hardware the release
//! tests measure (`ci/coverage-machines.tsv`).

use std::os::fd::OwnedFd;

use crate::error::Error;
use crate::geometry::Size;
use crate::raw;
use crate::renderer::Renderer;

/// Bytes a pixel of ARGB8888.
const PIXEL: usize = 4;

/// A buffer a cursor plane scans out: linear ARGB8888, premultiplied, at
/// the plane's size.
#[derive(Debug)]
pub struct CursorBuffer {
    buffer: gbm::BufferObject<()>,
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
        let buffer = device
            .gbm
            .create_buffer_object::<()>(
                size.width,
                size.height,
                gbm::Format::Argb8888,
                gbm::BufferObjectFlags::SCANOUT | gbm::BufferObjectFlags::LINEAR,
            )
            .map_err(|source| Error::CursorBuffer { size, source })?;
        let mut made = Self {
            buffer,
            size,
            render_node: crate::gbm::is_render_node(device.number),
        };
        made.write(&vec![0; size.width as usize * size.height as usize * PIXEL])?;
        Ok(made)
    }

    /// The buffer's pixels made `pixels`: its rows from the top, each its
    /// width of ARGB8888 pixels, premultiplied -- in memory blue, green,
    /// red and alpha.
    ///
    /// # Errors
    ///
    /// When GBM cannot map the buffer, or `pixels` are not its size.
    pub fn write(&mut self, pixels: &[u8]) -> Result<(), Error> {
        let Size { width, height } = self.size;
        let row = width as usize * PIXEL;
        if pixels.len() != row * height as usize {
            return Err(Error::CursorPixels {
                size: self.size,
                bytes: pixels.len(),
            });
        }
        self.buffer
            .map_mut(0, 0, width, height, |mapped| {
                let stride = mapped.stride() as usize;
                copy_rows(pixels, row, mapped.buffer_mut(), stride);
            })
            .map_err(|source| Error::CursorBuffer {
                size: self.size,
                source,
            })
    }

    /// Its size, the plane's.
    #[must_use]
    pub const fn size(&self) -> Size {
        self.size
    }

    /// The bytes from one row to the next.
    #[must_use]
    pub fn stride(&self) -> u32 {
        self.buffer.stride()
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
        self.buffer.fd().map_err(|_| Error::Share)
    }

    /// Its GEM handle on the DRM device the GBM display was made on: valid
    /// while the buffer lives, and GBM's, never closed by its user (GR-13).
    #[must_use]
    pub fn handle(&self) -> u32 {
        raw::buffer_handle(&self.buffer)
    }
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
    use super::copy_rows;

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
    }

    #[test]
    fn a_stride_narrower_than_a_row_or_an_empty_row_writes_nothing() {
        let mut target = [0; 8];
        copy_rows(&[1, 2, 3, 4, 5, 6, 7, 8], 4, &mut target, 3);
        assert_eq!(target, [0; 8]);
        copy_rows(&[1, 2, 3, 4], 0, &mut target, 4);
        assert_eq!(target, [0; 8]);
    }
}
