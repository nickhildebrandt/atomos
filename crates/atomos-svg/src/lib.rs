// SPDX-License-Identifier: Apache-2.0

//! SVG read once: path data -- its commands as written, under the
//! caller's budget -- and their conversion into atomos-geometry's paths,
//! endpoint arcs included (the coordinator's ruling R10 (a) under decision
//! 0423).
//!
//! - [`read`]: the text of a `d` attribute read by SVG 2's grammar into
//!   [`PathData`], each [`Command`] as written -- its letter, absolute or
//!   relative, its numbers, the byte it begins at -- a work unit of the
//!   caller's budget spent on each and the bytes of the list reserved. A
//!   refusal ([`Error::Malformed`]) says the byte and what was expected,
//!   and hands over the commands before it, which SVG 2 draws.
//! - [`PathData::converted`]: the commands made the one geometry's
//!   [`BezPath`](atomos_geometry::BezPath): relative numbers resolved,
//!   smooth curves reflected, closepaths followed, and every elliptical
//!   arc converted by SVG's implementation notes (SVG 1.1's sections F.6.2,
//!   F.6.5 and F.6.6, SVG 2's appendix B.2) into cubic Bezier curves
//!   within the caller's tolerance.
//!
//! The commands are SVG's syntax, not a second path type; the geometry
//! is atomos-geometry's alone.
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_geometry::{PathEl, Point};
//!
//! let budget = Budget::new(Limits { bytes: 1 << 16, work: 1_000 });
//! let data = atomos_svg::read("M10 10 h20 v20 l-20 0z", &budget)?;
//! let letters: String = data.commands().iter().map(|command| command.letter()).collect();
//! assert_eq!(letters, "Mhvlz");
//! let (path, _held) = data.converted(0.1, &budget)?;
//! assert_eq!(path.elements()[2], PathEl::LineTo(Point::new(30.0, 30.0)));
//!
//! // A path drawn up to its first error, as SVG 2 draws it.
//! let Err(atomos_svg::Error::Malformed { malformed, before }) =
//!     atomos_svg::read("M0 0 L10 0 L20", &budget)
//! else {
//!     panic!("the last lineto lacks its second number");
//! };
//! assert_eq!(malformed.to_string(), "path data: a number is expected at byte 14");
//! assert_eq!(before.commands().len(), 2);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod conversion;
mod path_data;

pub use conversion::Unconvertible;
pub use path_data::{
    Command, Coordinates, Error, Expected, Malformed, Pair, Parameters, PathData, read,
};
