// SPDX-License-Identifier: Apache-2.0

//! A client's DMA-BUFs imported as a texture, sampled where they lie: no
//! byte of them is copied (`EGL_EXT_image_dma_buf_import` and
//! `_modifiers`, `GL_OES_EGL_image`).
//!
//! A compositor serving `zwp_linux_dmabuf_v1` hands each buffer a client
//! made to an [`Importer`] when the buffer is made: the planes' descriptors,
//! offsets and strides, the DRM format and modifier, its size. What the
//! importer refuses before EGL is asked is decided here: a format and
//! modifier the display does not import, a buffer of no pixel, larger than
//! GL's largest texture, of no plane or more than four; a descriptor that is
//! no DMA-BUF; planes that do not lie inside their DMA-BUFs
//! ([`check_dmabuf_layout`](crate::check_dmabuf_layout)). The last two are
//! the import's memory safety, not courtesy: Mesa's software rasteriser
//! takes any descriptor EGL is handed -- an eventfd among them, measured --
//! and reads the memory it maps as far as the planes say. What EGL refuses
//! besides is EGL's code.
//!
//! A descriptor is asked what it is by `atomos_syscall::dmabuf::length`,
//! in an order that cannot wait on another process: an inode of no type --
//! an anonymous inode, which a DMA-BUF's is and no file system's file can
//! be -- and its length, which a DMA-BUF says as its size and another
//! anonymous inode as nought.
//!
//! The image EGL makes lives only while its texture is bound to it
//! (GR-15): the texture keeps the buffer's storage, as `EGL_KHR_image_base`
//! has an image's siblings keep it, so nothing but the texture outlives the
//! import.
//!
//! Synchronisation is implicit (the protocol's default): the kernel orders
//! the GPU's reads of the texture after the client's writes through the
//! fences the buffer carries, and nothing here waits on the CPU.

use std::os::fd::{AsRawFd, BorrowedFd};
use std::rc::Rc;

use crate::error::{Error, Operation};
use crate::geometry::Size;
use crate::khronos;
use crate::layout::{PlacedPlane, check_dmabuf_layout, is_placed, is_read_in_rows};
use crate::raw;
use crate::renderer::{
    DmabufFormat, EglContext, IMPLICIT_MODIFIER, Program, Renderer, Sampling, Texture, checked,
};

/// The most planes a DMA-BUF of one buffer has: `EGL_DMA_BUF_PLANE0` to
/// `PLANE3`, and `zwp_linux_buffer_params_v1`'s plane indices 0 to 3.
pub const MOST_PLANES: usize = 4;

/// One plane of a client's buffer: its DMA-BUF, where in it the plane
/// begins, and the bytes from one row's start to the next's.
#[derive(Debug, Clone, Copy)]
pub struct DmabufPlane<'a> {
    /// The plane's DMA-BUF.
    pub fd: BorrowedFd<'a>,
    /// Where the plane begins, in bytes.
    pub offset: u32,
    /// The bytes of a row, its padding counted.
    pub stride: u32,
}

/// A client's buffer as its DMA-BUFs describe it.
#[derive(Debug, Clone, Copy)]
pub struct Dmabuf<'a> {
    /// Its size in pixels, its first plane's.
    pub size: Size,
    /// Its DRM format (`drm_fourcc.h`).
    pub fourcc: u32,
    /// Its DRM format modifier, every plane's; [`IMPLICIT_MODIFIER`] where
    /// the driver reads it from the buffer itself.
    pub modifier: u64,
    /// Its planes, in their order.
    pub planes: &'a [DmabufPlane<'a>],
    /// Whether its first row is the bottom one
    /// (`zwp_linux_buffer_params_v1`'s `y_invert`).
    pub y_inverted: bool,
}

/// The attribute list of `dmabuf`'s EGL image: its size and format, each
/// plane's descriptor, offset and pitch, and -- where it names one -- each
/// plane's modifier, ended by `EGL_NONE`. At most [`MOST_PLANES`] planes are
/// listed; the importer refuses more before it gets here.
pub(crate) fn attributes(dmabuf: &Dmabuf<'_>) -> Vec<isize> {
    let number = |value: i64| isize::try_from(value).unwrap_or(isize::MAX);
    let mut list = vec![
        number(khronos::EGL_WIDTH.into()),
        number(dmabuf.size.width.into()),
        number(khronos::EGL_HEIGHT.into()),
        number(dmabuf.size.height.into()),
        number(khronos::EGL_LINUX_DRM_FOURCC_EXT.into()),
        number(dmabuf.fourcc.into()),
    ];
    // EGL takes each half of the modifier as an EGLint's bits.
    let [low, high] = [dmabuf.modifier & 0xffff_ffff, dmabuf.modifier >> 32]
        .map(|half| i64::from(u32::try_from(half).unwrap_or_default()));
    for (plane, [fd, offset, pitch, modifier_low, modifier_high]) in
        dmabuf.planes.iter().zip(khronos::DMABUF_PLANE_ATTRIBUTES)
    {
        list.extend([
            number(fd.into()),
            number(plane.fd.as_raw_fd().into()),
            number(offset.into()),
            number(plane.offset.into()),
            number(pitch.into()),
            number(plane.stride.into()),
        ]);
        if dmabuf.modifier != IMPLICIT_MODIFIER {
            list.extend([
                number(modifier_low.into()),
                number(low),
                number(modifier_high.into()),
                number(high),
            ]);
        }
    }
    list.push(number(khronos::EGL_NONE.into()));
    list
}

/// What imports clients' DMA-BUFs for one renderer, and every texture it
/// makes is that renderer's: it shares the renderer's context, which it
/// makes current before each import (GR-3). It is `!Send`, as the renderer
/// is.
#[derive(Debug, Clone)]
pub struct Importer {
    context: Rc<EglContext>,
    targets: raw::ImageTargets,
    /// The renderer's program of `samplerExternalOES`.
    external: Program,
    formats: Rc<[DmabufFormat]>,
    maximum: u32,
    /// The device clients are told ([`Renderer::node`]).
    device: Option<u64>,
}

impl Renderer {
    /// The importer of clients' DMA-BUFs into this renderer's textures,
    /// with every format and modifier its display imports.
    ///
    /// # Errors
    ///
    /// When the context lacks `GL_OES_EGL_image` or
    /// `GL_OES_EGL_image_external`, the display lacks
    /// `EGL_EXT_image_dma_buf_import_modifiers`, or EGL fails to say its
    /// formats: the renderer draws on, and clients draw into shared memory.
    pub fn importer(&self) -> Result<Importer, Error> {
        let targets = self.targets.ok_or(Error::GlExtension {
            name: "GL_OES_EGL_image",
        })?;
        let external = self.external.ok_or(Error::GlExtension {
            name: "GL_OES_EGL_image_external",
        })?;
        let formats: Vec<DmabufFormat> = self
            .dmabuf_formats()?
            .into_iter()
            .filter(|format| !is_read_in_rows(format.modifier) || is_placed(format.fourcc))
            .collect();
        Ok(Importer {
            context: Rc::clone(&self.context),
            targets,
            external,
            formats: formats.into(),
            maximum: self.maximum_texture(),
            device: self.node().ok(),
        })
    }
}

impl Importer {
    /// Every format and modifier the display imports, each once, a format
    /// sampled only as an external texture among them -- but a linear
    /// layout, or the implicit one, only of a format whose planes are known
    /// ([`check_dmabuf_layout`](crate::check_dmabuf_layout)).
    #[must_use]
    pub fn formats(&self) -> &[DmabufFormat] {
        &self.formats
    }

    /// The device number (`st_rdev`) of the DRM node the renderer's
    /// clients are told to draw on ([`Renderer::node`]): the render node of
    /// the GPU the display is made on, or its card where the GPU has none;
    /// none where they draw in software.
    #[must_use]
    pub fn device(&self) -> Option<u64> {
        self.device
    }

    /// `dmabuf` as a texture of the renderer's, sampled where it lies.
    ///
    /// # Errors
    ///
    /// Before EGL is asked: [`Error::Planes`] for no plane or more than
    /// [`MOST_PLANES`], [`Error::Empty`] for a size of no pixel,
    /// [`Error::TooLarge`] for one larger than GL's largest texture,
    /// [`Error::Unimported`] for a format and modifier the display does not
    /// import, [`Error::NotDmabuf`] for a plane's descriptor that is no
    /// DMA-BUF, [`Error::Misplaced`] for planes outside their DMA-BUFs. Then
    /// [`Error::Import`] for a buffer EGL refuses, or [`Error::Current`] and
    /// [`Error::Gl`] for a context that cannot draw.
    pub fn import(&self, dmabuf: &Dmabuf<'_>) -> Result<Texture, Error> {
        let count = dmabuf.planes.len();
        if count == 0 || count > MOST_PLANES {
            return Err(Error::Planes { count });
        }
        if dmabuf.size.is_empty() {
            return Err(Error::Empty { size: dmabuf.size });
        }
        if dmabuf.size.width > self.maximum || dmabuf.size.height > self.maximum {
            return Err(Error::TooLarge {
                size: dmabuf.size,
                maximum: self.maximum,
            });
        }
        let format = self
            .formats
            .iter()
            .find(|format| format.fourcc == dmabuf.fourcc && format.modifier == dmabuf.modifier)
            .ok_or(Error::Unimported {
                fourcc: dmabuf.fourcc,
                modifier: dmabuf.modifier,
            })?;
        let mut placed = [PlacedPlane {
            offset: 0,
            stride: 0,
            length: 0,
        }; MOST_PLANES];
        for (index, (plane, place)) in dmabuf.planes.iter().zip(&mut placed).enumerate() {
            *place = PlacedPlane {
                offset: plane.offset,
                stride: plane.stride,
                length: atomos_syscall::dmabuf::length(plane.fd)
                    .ok_or(Error::NotDmabuf { plane: index })?,
            };
        }
        check_dmabuf_layout(
            dmabuf.fourcc,
            dmabuf.modifier,
            dmabuf.size,
            &placed[..count],
        )?;
        let sampling = Sampling::Image {
            external: format.external_only.then_some(self.external),
            y_inverted: dmabuf.y_inverted,
        };
        self.context.current(None)?;
        let attributes = raw::ImageAttributes::of(dmabuf);
        let texture =
            raw::with_dmabuf_image(&self.context.display().handle, &attributes, |image| {
                let texture = Texture::bound(&self.context, sampling, dmabuf.size);
                self.targets.texture(sampling.target(), image);
                texture
            })?;
        checked(Operation::Import)?;
        Ok(texture)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd, AsRawFd};

    use super::{Dmabuf, DmabufPlane, attributes};
    use crate::display::Display;
    use crate::error::Error;
    use crate::geometry::Size;
    use crate::khronos;
    use crate::renderer::{IMPLICIT_MODIFIER, Renderer};

    #[test]
    fn a_context_without_gl_s_image_extensions_draws_and_imports_nothing() {
        // As a driver lacking GL_OES_EGL_image, or GL_OES_EGL_image_external,
        // makes the renderer: it is made, and only its importer is refused.
        let display = Display::surfaceless().expect("the surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        assert!(renderer.importer().is_ok());
        let external = renderer.external.take();
        assert!(matches!(
            renderer.importer(),
            Err(Error::GlExtension {
                name: "GL_OES_EGL_image_external"
            })
        ));
        renderer.external = external;
        renderer.targets = None;
        assert!(matches!(
            renderer.importer(),
            Err(Error::GlExtension {
                name: "GL_OES_EGL_image"
            })
        ));
    }

    #[test]
    fn an_image_s_attributes_are_its_size_format_planes_and_modifier_ended_by_none() {
        let file = std::fs::File::open("/dev/null").expect("a descriptor");
        let fd = file.as_fd();
        let planes = [
            DmabufPlane {
                fd,
                offset: 0,
                stride: 256,
            },
            DmabufPlane {
                fd,
                offset: 16_384,
                stride: 128,
            },
        ];
        let nv12 = u32::from_le_bytes(*b"NV12");
        let mut dmabuf = Dmabuf {
            size: Size {
                width: 64,
                height: 32,
            },
            fourcc: nv12,
            modifier: 0x0100_0000_0000_0002,
            planes: &planes,
            y_inverted: false,
        };
        let raw_fd = isize::try_from(fd.as_raw_fd()).expect("a descriptor's number");
        let fourcc = isize::try_from(nv12).expect("a fourcc");
        assert_eq!(
            attributes(&dmabuf),
            [
                0x3057,
                64,
                0x3056,
                32,
                0x3271,
                fourcc, //
                0x3272,
                raw_fd,
                0x3273,
                0,
                0x3274,
                256,
                0x3443,
                2,
                0x3444,
                0x0100_0000, //
                0x3275,
                raw_fd,
                0x3276,
                16_384,
                0x3277,
                128,
                0x3445,
                2,
                0x3446,
                0x0100_0000, //
                0x3038,
            ]
        );
        // The implicit modifier is named by naming none.
        dmabuf.modifier = IMPLICIT_MODIFIER;
        dmabuf.planes = &planes[..1];
        assert_eq!(
            attributes(&dmabuf),
            [
                0x3057, 64, 0x3056, 32, 0x3271, fourcc, 0x3272, raw_fd, 0x3273, 0, 0x3274, 256,
                0x3038
            ]
        );
        assert_eq!(
            attributes(&dmabuf).last(),
            Some(&isize::try_from(khronos::EGL_NONE).expect("EGL_NONE"))
        );
    }
}
