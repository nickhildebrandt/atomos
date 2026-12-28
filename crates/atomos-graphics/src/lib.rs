// SPDX-License-Identifier: Apache-2.0

//! The one place atomos talks to Mesa: an EGL display, surfaceless on a
//! device this crate chooses or on a GBM device, an OpenGL ES 3 context on
//! it -- the compositor's [`Renderer`], or an application's [`Context`] for
//! the programs it brings --, the textures client pixels are uploaded into,
//! the frames drawn of them into an offscreen framebuffer or a GBM surface
//! whose buffers are scanned out, and their pixels read back.
//!
//! A frame's pixels are read back in one of two ways: at once, waiting for
//! the GPU ([`Renderer::read`] and [`Frame::read`]: what a test, or the
//! compositor's check of its own frames, compares), or without the
//! renderer's thread waiting ([`Readbacks`]), which every capture of the
//! compositor takes.
//!
//! A client's buffer reaches a texture in one of two ways: its pixels in
//! shared memory uploaded ([`Renderer::upload`]), or its DMA-BUFs imported
//! where they lie ([`Importer::import`]), which copies nothing.
//!
//! It is one of the two crates CONTRIBUTING §3 lets say `unsafe` (decision
//! 0113): every call into libEGL, libGLESv2 and libgbm is in its `raw`
//! module, one call to a function, each under the preconditions that module
//! names and its tests hold; everything else here is safe Rust that decides
//! what those calls are given. libEGL, libGLESv2 and libgbm are Debian's,
//! linked (never `dlopen`ed) and declared by hand, and no C is compiled.
//!
//! ```
//! use atomos_graphics::{Colour, Display, Format, Rect, Renderer, Size};
//!
//! let display = Display::surfaceless()?;
//! let mut renderer = Renderer::new(&display)?;
//! let size = Size { width: 64, height: 64 };
//! let mut output = renderer.offscreen(size)?;
//! let texture = renderer.upload(Format::Argb8888, Size { width: 1, height: 1 }, 4, &[0, 0, 255, 255])?;
//! let whole = [Rect::of(size)];
//! let mut frame = renderer.frame(&mut output)?;
//! frame.clear(Colour::BLACK, &whole);
//! frame.draw(&texture, Rect { x: 0, y: 0, width: 1, height: 1 }, Rect { x: 8, y: 8, width: 16, height: 16 }, 1.0, &whole);
//! frame.finish()?;
//! let pixels = renderer.read(&output, Rect::of(size))?;
//! // ARGB8888's bytes are blue, green, red, alpha: the texel is red, and
//! // what is read back is RGBA.
//! assert_eq!(&pixels[(8 * 64 + 8) * 4..][..4], [255, 0, 0, 255]);
//! assert_eq!(&pixels[..4], [0, 0, 0, 255]);
//! # Ok::<(), atomos_graphics::Error>(())
//! ```

#![deny(unsafe_code)]

mod age;
mod context;
mod cursor;
mod display;
mod dmabuf;
mod error;
mod format;
mod gbm;
mod geometry;
mod khronos;
mod layout;
mod raw;
mod readback;
mod renderer;
mod revision;
mod shader;
mod upload;

pub use context::{
    Attribute, Blend, Component, Context, Draw, Floor, GLES_FLOOR, Instances, Pass, Program, Reset,
    Shortfall, TextureTarget,
};
pub use cursor::{CursorBuffer, CursorDevice, Granted};
pub use display::{DeviceFiles, Display, Nodeless};
pub use dmabuf::{Dmabuf, DmabufPlane, Importer, MOST_PLANES};
pub use error::{Error, Operation};
pub use format::Format;
pub use gbm::{GbmTarget, ImportedBuffer, ScanoutBuffer};
pub use geometry::{Colour, Rect, Size};
pub use layout::{LINEAR_MODIFIER, Misplaced, PlacedPlane, check_dmabuf_layout};
pub use readback::{FINISHED_WITHIN, Finished, Readbacks, Ticket};
pub use renderer::{Canvas, DmabufFormat, Frame, IMPLICIT_MODIFIER, Offscreen, Renderer, Texture};
pub use revision::{Changed, KEPT_REVISIONS};
pub use upload::{Misfit, check_upload};
