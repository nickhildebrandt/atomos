// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! The icon pack format: symbolic icons as paths, colour icons as
//! pictures, looked up by name, size and scale (decision 0393).
//!
//! The atomos user interface library draws no icon from an SVG or a PNG
//! file at run time. `cargo xtask build generated icons` reads the icon
//! theme the images ship (Adwaita) and the icons of atomos's own
//! applications once, at build time, and writes what they draw into one pack, compiled into
//! this crate ([`shipped`]). A symbolic icon is its outlines, which the
//! renderer's one rasteriser fills into its atlas at the size it is drawn
//! at and its mask program colours: sharp at every scale, recoloured for
//! nothing. A full-colour icon is a picture at each of a few sizes.
//!
//! # The format
//!
//! Numbers of fixed width are little-endian. A *number* is unsigned
//! LEB128, and a *difference* LEB128 of its zigzag form (0, -1, 1, -2 as
//! 0, 1, 2, 3), each of 32 bits, in its shortest form and so at most five
//! bytes, read and written by the workspace's one LEB128 (`atomos-leb128`).
//!
//! ```text
//! pack      = "atomos-icon-pack" count:number icon*      (count icons, nothing after)
//! icon      = length:u8 name kind:u8 (symbolic | colour)  (names ascending by their bytes)
//! symbolic  = width:u16 height:u16 count:number layer*    (kind 0)
//! layer     = role:u8 alpha:u8 rule:u8 count:number segment*
//! segment   = verb:u8 (x:difference y:difference)*        (move 1, line 1, quad 2, cubic 3, close 0 points)
//! colour    = count:number picture*                       (kind 1; pictures ascending by size)
//! picture   = width:u16 height:u16 length:number deflated (a DEFLATE stream of the pixels, RFC 1951)
//! ```
//!
//! A role is the foreground's (0), success's (1), a warning's (2) or an
//! error's (3); a fill rule nonzero (0) or even-odd (1); a verb a move
//! (0), a line (1), a quadratic curve (2), a cubic curve (3) or a close
//! (4). A layer's first segment is a move. A point is counted in 1024ths
//! of a design pixel ([`UNITS_PER_PIXEL`]), each coordinate as its
//! difference from the one before it in the layer, the first from the
//! design's top left corner. A picture's pixels are red, green, blue and
//! alpha in eight bits each, in sRGB, premultiplied by alpha, rows from
//! the top.
//!
//! Every length the reader reads is bounded: the icons
//! ([`MOST_ICONS`]), a name ([`LONGEST_NAME`]), the layers
//! ([`MOST_LAYERS`]), the segments ([`MOST_SEGMENTS`]), the pictures (1 to
//! [`MOST_PICTURES`]), a side ([`LARGEST_SIDE`]), a coordinate
//! ([`FARTHEST_COORDINATE`]) and a picture's deflated bytes (its pixels'
//! length, a 1,024th of it and 64 bytes more: DEFLATE's stored blocks'
//! heads); a picture inflates to exactly its width by its height by four
//! bytes, or is refused.
//!
//! # Use
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_icon_pack::{
//!     FillRule, Found, Icon, IconPack, Layer, Point, Request, Role, Segment, Symbolic,
//!     UNSCALED, read, write,
//! };
//!
//! let triangle = vec![
//!     Segment::Move(Point { x: 0, y: 0 }),
//!     Segment::Line(Point { x: 16 * 1024, y: 0 }),
//!     Segment::Line(Point { x: 8 * 1024, y: 16 * 1024 }),
//!     Segment::Close,
//! ];
//! let icon = Icon::Symbolic(Symbolic {
//!     width: 16,
//!     height: 16,
//!     layers: vec![Layer {
//!         role: Role::Foreground,
//!         alpha: 255,
//!         fill_rule: FillRule::NonZero,
//!         segments: triangle,
//!     }],
//! });
//! let pack = IconPack {
//!     icons: BTreeMap::from([("pan-down-symbolic".to_owned(), icon)]),
//! };
//! let bytes = write(&pack)?;
//! let read = read(&bytes)?;
//!
//! // A generic name's symbolic icon, found for a name the pack lacks.
//! let request = Request {
//!     name: "pan-down-wide-symbolic",
//!     size: 16,
//!     scale: 2 * UNSCALED,
//! };
//! let Some(Found::Symbolic { name, icon }) = read.lookup(&request) else {
//!     panic!("the generic name's icon");
//! };
//! assert_eq!(name, "pan-down-symbolic");
//! assert_eq!(icon.layers().count(), 1);
//! assert_eq!(request.device_size(), 32);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod lookup;
mod model;
mod read;
mod write;

pub use lookup::{DIRECTED, Found, Request, UNSCALED};
pub use model::{
    FARTHEST_COORDINATE, FillRule, Icon, IconPack, LARGEST_SIDE, LONGEST_NAME, Layer, MOST_ICONS,
    MOST_LAYERS, MOST_PICTURES, MOST_SEGMENTS, Picture, Point, Role, Segment, Symbolic,
    UNITS_PER_PIXEL,
};
pub use read::{
    Error, Field, LayerRef, Layers, Pack, PictureRef, Quantity, Segments, SymbolicRef, read,
};
pub use write::{Past, Unwritable, write};

/// The format's name, which every pack begins with (CONTRIBUTING.md §13a).
pub const MAGIC: &[u8; 16] = b"atomos-icon-pack";

/// The kind of a symbolic icon.
const SYMBOLIC: u8 = 0;

/// The kind of a full-colour icon.
const COLOUR: u8 = 1;

/// The pack the images ship, as `cargo xtask build generated icons` writes
/// it: Adwaita's icons and those of atomos's applications.
const SHIPPED: &[u8] = include_bytes!("../data/icons.pack");

/// The pack the images ship, read from the bytes compiled in. Each call
/// reads it again and holds nothing: the caller keeps what it is given,
/// as no global of a crate of the user interface library holds state
/// (C-GLOBALS-1).
///
/// # Errors
///
/// [`Error`] where the pack compiled in is not one: the generator's own
/// check and this crate's tests hold it to the format, so a build that
/// reaches this is not one `cargo xtask build generated icons` wrote.
pub fn shipped() -> Result<Pack<'static>, Error> {
    read(SHIPPED)
}
