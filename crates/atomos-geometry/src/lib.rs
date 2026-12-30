// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/lib.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): the crate's description and
// its re-exports at the root; the bounds of a stroke and a dash, and the
// conversion of the scene's fixed-point transform, are atomos's own.

//! Plane geometry: points, vectors, rectangles, affine transforms, Bezier
//! paths, their stroking and dashing (adopted from kurbo), and their
//! flattening and binning for the card's scan converter.
//!
//! atomos's one plane geometry (decision 0423 point 5): the document
//! helper's display list, the PDF engine's glyph outlines, the icon
//! pack's shapes and the renderer's paths are written in these types and
//! no other. The geometry is computed in `f64`; what the graphics card
//! takes is converted where it is handed over. A stroke and a dash of a
//! path a document or a file chose are bounded by the segments they may
//! make and stop with the caller's budget, so that no input makes either
//! grow without end. Flattening and binning come with the card's scan
//! converter (01-cardcoverage).
//!
//! ```
//! use atomos_geometry::{Affine, BezPath, Rect, Shape as _};
//!
//! let mut path = BezPath::new();
//! path.move_to((0.0, 0.0));
//! path.line_to((4.0, 0.0));
//! path.line_to((4.0, 2.0));
//! path.close_path();
//! let moved = Affine::translate((1.0, 1.0)) * path;
//! assert_eq!(moved.bounding_box(), Rect::new(1.0, 1.0, 5.0, 3.0));
//! ```

#![forbid(unsafe_code)]

mod affine;
mod arc;
mod bezpath;
mod circle;
mod cubicbez;
mod ellipse;
mod line;
mod param_curve;
mod point;
mod quadbez;
mod rect;
mod roots;
mod rounded_rect;
mod shape;
mod stroke;
mod vec2;

pub use crate::affine::Affine;
pub use crate::arc::{Arc, SvgArc};
pub(crate) use crate::bezpath::PathSeg;
pub use crate::bezpath::{BezPath, PathEl};
pub use crate::circle::Circle;
pub(crate) use crate::cubicbez::CubicBez;
pub use crate::ellipse::Ellipse;
pub(crate) use crate::line::Line;
pub(crate) use crate::param_curve::{ParamCurve, ParamCurveArclen, ParamCurveDeriv};
pub use crate::point::Point;
pub(crate) use crate::quadbez::QuadBez;
pub use crate::rect::Rect;
pub use crate::rounded_rect::RoundedRect;
pub use crate::shape::Shape;
pub use crate::stroke::{Bound, Cap, Join, Quantity, Refusal, Stroke, dash, stroke};
pub use crate::vec2::Vec2;
