// SPDX-License-Identifier: Apache-2.0

//! The pointer's own buffers, which a KMS backend's cursor plane scans out
//! (desktop-quality FL-8, decision 0289): linear ARGB8888 buffer objects on
//! the display's GBM device, written by the processor, as Mutter's and
//! wlroots's cursor buffers are. A cursor plane takes no tiling and a
//! stride of exactly its width (i915's `i9xx_check_cursor`), so the buffer
//! is linear and made at the plane's own size, the image in its top left
//! corner and the rest transparent; whether the device takes the stride
//! GBM gave is its own to say, when the plane is first tested. It is
//! written through GBM's mapping (`gbm_bo_map`, which Mesa answers for a
//! buffer of a render node too), never drawn by GL: a cursor plane blends
//! ARGB, and the renderer's config draws XRGB.
//!
//! The buffer's life is held by the raw module's types (its GR-18): made
//! on a device it keeps alive, so that the display and its renderer may go
//! before it; mapped only for the length of one write, with the buffer
//! borrowed mutably, so that it is never mapped twice at once nor
//! destroyed while mapped; destroyed once, when it is dropped.
//!
//! GBM's calls a buffer makes are one trait's, [`CursorDevice`], whose one
//! implementation on a machine is a renderer on a GBM display (in
//! [`crate::gbm`], with the rest of what needs a DRM node, which no build
//! machine has). What a buffer does with their answers -- refused where
//! the display has no GBM device, where GBM refuses the buffer or its
//! mapping, or where the pixels are not its size; how rows of one stride
//! go into rows of another -- is this file's, tested here on a device of
//! the tests' own that refuses as it is told.

use std::io;
use std::os::fd::OwnedFd;

use crate::error::Error;
use crate::format::Format;
use crate::geometry::Size;
use crate::raw;
use crate::renderer::Renderer;

/// The format of every cursor buffer: ARGB8888, which a cursor plane
/// blends, and the one a buffer object made alone is made in (GR-18).
const CURSOR: Format = raw::OBJECT_FORMAT;

/// Leave to make a buffer object of a [`CursorDevice`], which only
/// [`CursorBuffer::new`] has: an object is had only inside a buffer, which
/// clears it before anything else can map it, so that no caller reads
/// what the driver's memory held before.
///
/// ```compile_fail
/// let _granted = atomos_graphics::Granted(()); // a cursor buffer's alone
/// ```
#[derive(Debug)]
pub struct Granted(());

/// The GBM calls a cursor buffer makes: its buffer object made on the
/// device (`gbm_bo_create`), mapped for one write (`gbm_bo_map` and
/// `gbm_bo_unmap`), and asked its stride, its handle and a DMA-BUF of it.
/// A [`Renderer`] on a GBM display is the one device on a machine. An
/// object is made only with leave ([`Granted`]) that a [`CursorBuffer`]
/// alone gives, so the calls on an object are a buffer's alone; a test's
/// device implements them to answer as it is told.
pub trait CursorDevice {
    /// A buffer object made on the device, destroyed when dropped.
    type Object: std::fmt::Debug;

    /// A linear ARGB8888 buffer object of `size` for scanout, made with
    /// `granted` leave: none where the device has no GBM device, GBM's
    /// refusal where it refuses one.
    fn create(&self, size: Size, granted: &Granted) -> Option<Result<Self::Object, io::Error>>;

    /// Whether the device is a render node, whose buffers a KMS backend
    /// shares with the card's own open.
    fn is_on_render_node(&self) -> bool;

    /// `object` mapped whole for writing, `write` handed the mapping --
    /// its bytes and the stride from one row to the next --, then
    /// unmapped; `write` is not called where the mapping is refused.
    ///
    /// # Errors
    ///
    /// GBM's refusal of the mapping.
    fn write_mapped(
        object: &mut Self::Object,
        write: impl FnOnce(&mut [u8], usize),
    ) -> Result<(), io::Error>;

    /// The bytes from one row of `object` to the next.
    fn stride(object: &Self::Object) -> u32;

    /// `object`'s GEM handle on the device, the device's own (GR-13).
    fn handle(object: &Self::Object) -> u32;

    /// `object` as a DMA-BUF.
    ///
    /// # Errors
    ///
    /// When GBM cannot export it.
    fn share(object: &Self::Object) -> Result<OwnedFd, Error>;
}

/// A buffer a cursor plane scans out: linear ARGB8888, premultiplied, at
/// the plane's size, made on `D`, a renderer's GBM device unless named. A
/// renderer's is `!Send`, as the GBM device it keeps is the renderer's
/// thread's.
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<atomos_graphics::CursorBuffer>(); // GR-18: it stays with its device.
/// ```
#[derive(Debug)]
pub struct CursorBuffer<D: CursorDevice = Renderer> {
    object: D::Object,
    size: Size,
    render_node: bool,
}

impl<D: CursorDevice> CursorBuffer<D> {
    /// A transparent buffer of `size` on `device`.
    ///
    /// # Errors
    ///
    /// When the device has no GBM device -- a renderer's display is not a
    /// GBM display --, or GBM cannot make or write the buffer.
    pub fn new(device: &D, size: Size) -> Result<Self, Error> {
        let Some(made) = device.create(size, &Granted(())) else {
            return Err(Error::EglExtension {
                name: "EGL_KHR_platform_gbm",
            });
        };
        let object = made.map_err(|source| Error::CursorBuffer { size, source })?;
        let mut made = Self {
            object,
            size,
            render_node: device.is_on_render_node(),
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
        D::write_mapped(&mut self.object, |mapped, stride| {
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
        D::stride(&self.object)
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
        D::share(&self.object)
    }

    /// Its GEM handle on the DRM device the GBM display was made on: valid
    /// while the buffer lives, and GBM's, never closed by its user (GR-13).
    #[must_use]
    pub fn handle(&self) -> u32 {
        D::handle(&self.object)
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
    use std::cell::RefCell;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::rc::Rc;

    use super::{CursorBuffer, CursorDevice, Granted, copy_rows, picture_bytes};
    use crate::error::Error;
    use crate::format::Format;
    use crate::geometry::Size;
    use crate::{Display, Renderer};

    /// What the tests' device is told to refuse, by errno, and what it was
    /// asked: shared by the device and every object it made.
    #[derive(Debug, Default)]
    struct Told {
        /// `gbm_bo_create`'s refusal.
        create: Option<i32>,
        /// `gbm_bo_map`'s refusal.
        map: Option<i32>,
        /// `gbm_bo_get_fd`'s refusal.
        share: bool,
        /// Every object asked for, made or refused, by its size.
        asked: Vec<Size>,
        /// How many mappings were asked for, made or refused.
        mappings: usize,
    }

    /// A GBM device of the tests' own: its objects are memory of a stride
    /// two pixels wider than a row, as a driver that pads its rows gives,
    /// and it refuses as [`Told`] says.
    #[derive(Debug, Clone, Default)]
    struct Memory {
        told: Rc<RefCell<Told>>,
        render_node: bool,
    }

    /// An object of [`Memory`]: its size, its bytes -- had at its first
    /// mapping, filled with `0xEE`, as a driver's memory holds what it
    /// held --, and its handle.
    #[derive(Debug)]
    struct Object {
        size: Size,
        bytes: Vec<u8>,
        handle: u32,
        told: Rc<RefCell<Told>>,
    }

    impl Object {
        /// The bytes from one row to the next: two pixels more than a row.
        fn stride(&self) -> usize {
            (usize::try_from(self.size.width).expect("a small width") + 2) * 4
        }
    }

    impl CursorDevice for Memory {
        type Object = Object;

        fn create(&self, size: Size, _granted: &Granted) -> Option<Result<Object, io::Error>> {
            let mut told = self.told.borrow_mut();
            told.asked.push(size);
            if let Some(errno) = told.create {
                return Some(Err(io::Error::from_raw_os_error(errno)));
            }
            Some(Ok(Object {
                size,
                bytes: Vec::new(),
                handle: u32::try_from(told.asked.len()).expect("a few objects"),
                told: Rc::clone(&self.told),
            }))
        }

        fn is_on_render_node(&self) -> bool {
            self.render_node
        }

        fn write_mapped(
            object: &mut Object,
            write: impl FnOnce(&mut [u8], usize),
        ) -> Result<(), io::Error> {
            let mut told = object.told.borrow_mut();
            told.mappings += 1;
            if let Some(errno) = told.map {
                return Err(io::Error::from_raw_os_error(errno));
            }
            drop(told);
            if object.bytes.is_empty() {
                let rows = usize::try_from(object.size.height).expect("a small height");
                object.bytes = vec![0xEE; object.stride() * rows];
            }
            let stride = object.stride();
            write(&mut object.bytes, stride);
            Ok(())
        }

        fn stride(object: &Object) -> u32 {
            u32::try_from(object.stride()).expect("a small stride")
        }

        fn handle(object: &Object) -> u32 {
            object.handle
        }

        fn share(object: &Object) -> Result<OwnedFd, Error> {
            if object.told.borrow().share {
                return Err(Error::Share);
            }
            Ok(std::fs::File::open("/dev/null")
                .expect("the null device")
                .into())
        }
    }

    /// A buffer's size: two pixels across, one down.
    const SMALL: Size = Size {
        width: 2,
        height: 1,
    };

    /// Technique: a fault injected at each of GBM's calls. Oracle: a
    /// renderer whose display has no GBM device -- the surfaceless one --
    /// makes no buffer, and says what its display lacks.
    #[test]
    fn a_renderer_without_a_gbm_display_makes_no_cursor_buffer() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let renderer = Renderer::new(&display).expect("a renderer");
        let refused = CursorBuffer::new(&renderer, SMALL).expect_err("no GBM device");
        assert!(matches!(
            refused,
            Error::EglExtension {
                name: "EGL_KHR_platform_gbm"
            }
        ));
    }

    /// Oracle: GBM's refusal of the buffer, asked once at the buffer's
    /// size, is said with its size and its errno, and nothing is mapped.
    #[test]
    fn a_buffer_gbm_refuses_is_said_with_its_size_and_why() {
        let device = Memory::default();
        device.told.borrow_mut().create = Some(ENOMEM);
        let refused = CursorBuffer::new(&device, SMALL).expect_err("refused");
        let Error::CursorBuffer { size, source } = &refused else {
            panic!("a cursor buffer's refusal, not {refused:?}");
        };
        assert_eq!(*size, SMALL);
        assert_eq!(source.raw_os_error(), Some(ENOMEM));
        assert_eq!(
            refused.to_string(),
            "a cursor buffer of 2x1 could not be made or written"
        );
        let told = device.told.borrow();
        assert_eq!(told.asked, [SMALL], "asked once, at its size");
        assert_eq!(told.mappings, 0, "nothing mapped");
    }

    /// Oracle: a new buffer is written transparent at once, its padding
    /// left; a mapping refused then refuses the buffer, and a later write
    /// is refused the same way.
    #[test]
    fn a_new_buffer_is_transparent_and_a_mapping_refused_refuses_the_write() {
        let device = Memory::default();
        let mut buffer = CursorBuffer::new(&device, SMALL).expect("a buffer");
        assert_eq!(
            buffer.object.bytes,
            [[0; 8].as_slice(), &[0xEE; 8]].concat(),
            "the row cleared, its padding as it was"
        );
        device.told.borrow_mut().map = Some(EIO);
        let refused = buffer.write(&[1; 8]).expect_err("the mapping refused");
        assert!(matches!(
            &refused,
            Error::CursorBuffer { size, source }
                if *size == SMALL && source.raw_os_error() == Some(EIO)
        ));
        assert_eq!(buffer.object.bytes[..8], [0; 8], "nothing written");
        let again = CursorBuffer::new(&device, SMALL).expect_err("refused at once");
        assert!(matches!(again, Error::CursorBuffer { .. }));
    }

    /// Technique: boundary values of the pixels' length. Oracle: pixels of
    /// another size than the buffer's are refused, saying how many bytes
    /// came, and the buffer keeps what it held; pixels of its size go into
    /// its rows at its stride.
    #[test]
    fn pixels_of_another_size_are_refused_and_pixels_of_its_size_written() {
        let device = Memory::default();
        let mut buffer = CursorBuffer::new(&device, SMALL).expect("a buffer");
        for bytes in [7, 9, 0] {
            let refused = buffer.write(&vec![1; bytes]).expect_err("another size");
            assert!(matches!(
                refused,
                Error::CursorPixels { size, bytes: said } if size == SMALL && said == bytes
            ));
        }
        assert_eq!(buffer.object.bytes[..8], [0; 8]);
        buffer
            .write(&[1, 2, 3, 4, 5, 6, 7, 8])
            .expect("pixels of its size");
        assert_eq!(buffer.object.bytes[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    /// Oracle: a size past the address space has no picture, and its
    /// buffer is refused as pixels of another size: none of the pixels it
    /// would need can be had.
    #[test]
    fn a_buffer_past_the_address_space_is_refused_as_pixels_of_another_size() {
        let device = Memory::default();
        let huge = Size {
            width: u32::MAX,
            height: u32::MAX,
        };
        let refused = CursorBuffer::new(&device, huge).expect_err("no picture");
        assert!(matches!(refused, Error::CursorPixels { size, bytes: 0 } if size == huge));
    }

    /// Oracle: the buffer says what its device said of it -- its size and
    /// format, its stride, its handle, whether on a render node -- and
    /// shares it as a DMA-BUF, or says GBM could not.
    #[test]
    fn a_buffer_says_what_its_device_says_and_shares_it_as_a_dmabuf() {
        let device = Memory {
            render_node: true,
            ..Memory::default()
        };
        let buffer = CursorBuffer::new(&device, SMALL).expect("a buffer");
        assert_eq!(buffer.size(), SMALL);
        assert_eq!(buffer.format(), Format::Argb8888);
        assert_eq!(buffer.stride(), 16, "two pixels and two of padding");
        assert_eq!(buffer.handle(), 1);
        assert!(buffer.is_on_render_node());
        assert!(buffer.share().is_ok());
        device.told.borrow_mut().share = true;
        assert!(matches!(buffer.share(), Err(Error::Share)));
        let card = CursorBuffer::new(&Memory::default(), SMALL).expect("a buffer");
        assert!(!card.is_on_render_node());
    }

    /// `ENOMEM`, as GBM leaves it where it cannot make a buffer.
    const ENOMEM: i32 = 12;

    /// `EIO`, a mapping refused.
    const EIO: i32 = 5;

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
