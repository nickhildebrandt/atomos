// SPDX-License-Identifier: Apache-2.0

//! The one place atomos talks to Mesa: an EGL display, on the surfaceless
//! platform or on a GBM device, a GLES 2 context on it, the textures client
//! pixels are uploaded into, the frames drawn of them into an offscreen
//! framebuffer or a GBM surface whose buffers are scanned out, and their
//! pixels read back.
//!
//! It is one of the two crates CONTRIBUTING §3 lets say `unsafe` (decision
//! 0113): every call into libEGL, libGLESv2 and libgbm is in its `raw`
//! module, one call to a function, each under the preconditions that module
//! names and its tests hold; everything else here is safe Rust that decides
//! what those calls are given. libEGL and libGLESv2 are Debian's, linked
//! (never `dlopen`ed), and no C is compiled.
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
#![warn(missing_docs)]

mod age;
mod display;
mod error;
mod format;
mod gbm;
mod geometry;
mod raw;
mod renderer;
mod revision;
mod shader;
mod upload;

pub use display::Display;
pub use error::{Error, Operation};
pub use format::Format;
pub use gbm::{GbmTarget, ScanoutBuffer};
pub use geometry::{Colour, Rect, Size};
pub use renderer::{DmabufFormat, Frame, IMPLICIT_MODIFIER, Offscreen, Renderer, Texture};
pub use revision::{Changed, KEPT_REVISIONS};
pub use upload::{Misfit, check_upload};
