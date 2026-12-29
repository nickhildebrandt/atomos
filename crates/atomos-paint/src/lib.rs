// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one display list of atomos's PDF engine and drawing kit, and its
//! rasteriser on the CPU (decision 0254 §2 to §4).
//!
//! A page is interpreted once into a [`list::DisplayList`]; the drawing
//! kit's objects render into the same list; rendering, text extraction,
//! search, selection and accessibility read that one list. Its items are
//! PDF's imaging model -- paths filled and stroked, clips, images, glyph
//! runs, gradients, shadings and tiling patterns, transparency groups with
//! their blend modes, isolation, knockout and soft masks -- each with its
//! [`list::Provenance`], its colours in their source space and a group's
//! in its blending space. Paint knows no PDF: what it is handed is the
//! producer's.
//!
//! The [`raster::Rasteriser`] draws a region of a list into premultiplied
//! RGBA by `vello_cpu`, exact-area anti-aliasing on sparse strips, block by
//! block of a fixed grid -- so any tiling of a page is the same pixels --
//! within a document's budget and its request's generation
//! (`atomos-budget`). The [`pool::Pool`] spreads blocks over a fixed set of
//! threads that a confined helper makes once it has confined itself.
//!
//! Per-object transparency of PDF's graphics state is said in the list's
//! own terms: a constant alpha is the paint's colour's alpha, and a blend
//! mode or a soft mask of a single object is a group of that one item,
//! which composites as the object would (ISO 32000-2 §11.6.3).
//!
//! ```
//! use std::sync::Arc;
//!
//! use atomos_budget::{Budget, Limits, Store};
//! use atomos_paint::kurbo::{Affine, Rect, Shape as _};
//! use atomos_paint::list::colour::Colour;
//! use atomos_paint::list::paint::Paint;
//! use atomos_paint::list::{DisplayList, FillRule, Item, Kind, Provenance};
//! use atomos_paint::raster::{Precision, Rasteriser, Region, Request};
//!
//! // A red square on a page, drawn into a region of eight by eight pixels.
//! let list = DisplayList {
//!     items: vec![Item {
//!         kind: Kind::Fill {
//!             path: Rect::new(2.0, 2.0, 6.0, 6.0).to_path(0.1),
//!             rule: FillRule::NonZero,
//!             paint: Paint::Solid(Colour::rgb(1.0, 0.0, 0.0)),
//!             transform: Affine::IDENTITY,
//!         },
//!         provenance: Provenance::default(),
//!     }],
//! };
//! let budget = Budget::new(Limits { bytes: 1 << 26, work: 1 << 20 });
//! let rasteriser = Rasteriser::new(budget.clone(), Store::new(&budget));
//! let tile = rasteriser.draw(
//!     &list,
//!     &Request {
//!         transform: Affine::IDENTITY,
//!         region: Region { x: 0, y: 0, width: 8, height: 8 },
//!         background: [1.0, 1.0, 1.0, 1.0],
//!         precision: Precision::Eight,
//!     },
//! )?;
//! // The pixel at (3, 3) is red, the one at (0, 0) the white background.
//! assert_eq!(&tile.pixels[(3 * 8 + 3) * 4..][..4], &[255, 0, 0, 255]);
//! assert_eq!(&tile.pixels[..4], &[255, 255, 255, 255]);
//! # Ok::<(), atomos_budget::Stop>(())
//! ```

#![forbid(unsafe_code)]

pub mod list;
pub mod pool;
pub mod raster;

/// The geometry of the list's public types -- paths, transforms, points,
/// rectangles -- is kurbo's, the crate `vello_cpu` draws: re-exported once
/// here, so that a producer builds its items with the very types paint
/// draws, at the version paint links.
pub use vello_cpu::kurbo;
