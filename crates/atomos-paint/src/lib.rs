// SPDX-License-Identifier: Apache-2.0

//! The one display list of atomos's PDF engine and drawing kit (decision
//! 0254 §2 and §3, amended by decision 0423).
//!
//! A page is interpreted once into a [`list::DisplayList`]; the drawing
//! kit's objects render into the same list; drawing, text extraction,
//! search, selection and accessibility read that one list. Its items are
//! PDF's imaging model -- paths filled and stroked, clips, images, glyph
//! runs, gradients, shadings and tiling patterns, transparency groups with
//! their blend modes, isolation, knockout and soft masks -- each with its
//! [`list::Provenance`], its colours in their source space and a group's
//! in its blending space, its geometry atomos's one plane geometry
//! (`atomos-geometry`). Paint knows no PDF: what it is handed is the
//! producer's.
//!
//! Paint draws nothing. The graphics card draws a list, and for printing
//! the processor does, through the tile programs its encoder is to make
//! (decision 0423 points 2 to 6; 01-tileprogram). The rasteriser on
//! `vello_cpu` that drew it before is removed; every scene its tests drew
//! is kept as it drew it, the oracle of both drawers that follow it.
//!
//! Per-object transparency of PDF's graphics state is said in the list's
//! own terms: a constant alpha is the paint's colour's alpha, and a blend
//! mode or a soft mask of a single object is a group of that one item,
//! which composites as the object would (ISO 32000-2 §11.6.3).
//!
//! ```
//! use atomos_geometry::{Affine, Rect, Shape as _};
//! use atomos_paint::list::colour::Colour;
//! use atomos_paint::list::paint::Paint;
//! use atomos_paint::list::{DisplayList, FillRule, Item, Kind, Provenance};
//!
//! // A red square on a page, moved two units across: the list's bounds
//! // are where it can mark.
//! let list = DisplayList {
//!     items: vec![Item {
//!         kind: Kind::Fill {
//!             path: Rect::new(2.0, 2.0, 6.0, 6.0).to_path(0.1),
//!             rule: FillRule::NonZero,
//!             paint: Paint::Solid(Colour::rgb(1.0, 0.0, 0.0)),
//!             transform: Affine::translate((2.0, 0.0)),
//!         },
//!         provenance: Provenance::default(),
//!     }],
//! };
//! assert_eq!(list.bounds(), Some(Rect::new(4.0, 2.0, 8.0, 6.0)));
//! ```

#![forbid(unsafe_code)]

pub mod list;
