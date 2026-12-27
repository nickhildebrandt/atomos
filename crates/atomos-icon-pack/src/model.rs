// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! The icon pack as values: what [`crate::write`] writes and
//! [`crate::Pack::owned`] gives back, and the bounds both hold every
//! value to.

use std::collections::BTreeMap;

/// The most icons a pack holds.
pub const MOST_ICONS: usize = 16_384;

/// The longest an icon's name may be, in bytes.
pub const LONGEST_NAME: usize = 255;

/// The most layers a symbolic icon holds.
pub const MOST_LAYERS: usize = 64;

/// The most segments one layer holds.
pub const MOST_SEGMENTS: usize = 65_536;

/// The most pictures a full-colour icon holds.
pub const MOST_PICTURES: usize = 16;

/// The widest and tallest a symbolic icon's design or a picture may be, in
/// pixels.
pub const LARGEST_SIDE: u16 = 1024;

/// The units a design pixel is divided into: a point's coordinates are
/// counted in them, as a font's are in its units per em.
pub const UNITS_PER_PIXEL: i32 = 1024;

/// The farthest a coordinate may lie from the design's origin, in units:
/// a design pixel's 1024 units times the largest side.
pub const FARTHEST_COORDINATE: i32 = UNITS_PER_PIXEL * LARGEST_SIDE as i32;

/// An icon pack: every icon by its name, in the order of the names' bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IconPack {
    /// The icons, by name.
    pub icons: BTreeMap<String, Icon>,
}

/// An icon: drawn from paths in the foreground's colour, or a full-colour
/// picture at each of its sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Icon {
    /// A symbolic icon, recoloured where it is drawn.
    Symbolic(Symbolic),
    /// A full-colour icon's pictures, from the smallest to the largest.
    Colour(Vec<Picture>),
}

/// A symbolic icon: its design's size, and its layers in painting order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbolic {
    /// The design's width, in design pixels.
    pub width: u16,
    /// The design's height, in design pixels.
    pub height: u16,
    /// The layers, the first painted first.
    pub layers: Vec<Layer>,
}

/// The colour a layer of a symbolic icon is painted in, as GTK's symbolic
/// icons name them by the classes of their shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The foreground: the text's colour where the icon stands.
    Foreground,
    /// The colour of success (GTK's class `success`).
    Success,
    /// The colour of a warning (GTK's class `warning`).
    Warning,
    /// The colour of an error (GTK's class `error`).
    Error,
}

impl Role {
    /// Every role, by its code in a pack.
    pub const ALL: [Self; 4] = [Self::Foreground, Self::Success, Self::Warning, Self::Error];

    /// The word the role is said with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// How a layer's inside is decided (SVG 1.1, 11.3, `fill-rule`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FillRule {
    /// The nonzero winding number rule.
    NonZero,
    /// The even-odd rule.
    EvenOdd,
}

impl FillRule {
    /// Every fill rule, by its code in a pack.
    pub const ALL: [Self; 2] = [Self::NonZero, Self::EvenOdd];
}

/// One layer of a symbolic icon: an outline filled in one role's colour at
/// one opacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// The colour it is filled in.
    pub role: Role,
    /// Its opacity, from 0 (none) to 255 (opaque).
    pub alpha: u8,
    /// How its inside is decided.
    pub fill_rule: FillRule,
    /// Its outline, which begins with a move.
    pub segments: Vec<Segment>,
}

/// A point of an outline, in units of a design pixel
/// ([`UNITS_PER_PIXEL`]), x to the right and y down from the design's
/// top left corner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Point {
    /// Across.
    pub x: i32,
    /// Down.
    pub y: i32,
}

/// One segment of an outline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Segment {
    /// A new subpath, begun at the point.
    Move(Point),
    /// A straight line to the point.
    Line(Point),
    /// A quadratic Bezier curve by its control point to the point.
    Quad(Point, Point),
    /// A cubic Bezier curve by its two control points to the point.
    Cubic(Point, Point, Point),
    /// The subpath closed by a line back to where it began.
    Close,
}

impl Segment {
    /// The points the segment names, in the order a pack writes them.
    pub(crate) fn points(self) -> impl Iterator<Item = Point> {
        let (points, count) = match self {
            Self::Move(point) | Self::Line(point) => ([point; 3], 1),
            Self::Quad(control, point) => ([control, point, point], 2),
            Self::Cubic(first, second, point) => ([first, second, point], 3),
            Self::Close => ([ORIGIN; 3], 0),
        };
        points.into_iter().take(count)
    }
}

/// The design's top left corner, where every layer's outline is counted
/// from.
pub(crate) const ORIGIN: Point = Point { x: 0, y: 0 };

/// A full-colour icon's picture at one size: its pixels as rows from the
/// top, each pixel red, green, blue and alpha in eight bits, the colours in
/// sRGB and premultiplied by alpha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its width, in pixels.
    pub width: u16,
    /// Its height, in pixels.
    pub height: u16,
    /// Its pixels, four bytes each.
    pub pixels: Vec<u8>,
}

/// The bytes a picture of `width` by `height` pixels holds.
pub(crate) fn picture_length(width: u16, height: u16) -> usize {
    usize::from(width) * usize::from(height) * 4
}

/// The most a picture's pixels of `length` bytes deflate to: their own
/// length, which DEFLATE stores where it cannot make them smaller, and a
/// stored block's head of 5 bytes for every block zlib ends -- every
/// 16,384 symbols at the most -- bounded by a 1,024th of the length and 64
/// bytes more (RFC 1951 section 3.2.4).
pub(crate) fn deflated_bound(length: usize) -> usize {
    length + length / 1024 + 64
}

/// Whether `name` is a name an icon may have: 1 to [`LONGEST_NAME`] bytes
/// of ASCII letters, digits, `.`, `_`, `-` and `+`, as the names of the
/// freedesktop.org icon naming specification, of application IDs and of
/// MIME types' icons (`application-rss+xml`) are.
pub(crate) fn is_name(name: &[u8]) -> bool {
    (1..=LONGEST_NAME).contains(&name.len())
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
}

/// Whether `side` is a side a design or a picture may have.
pub(crate) fn is_side(side: u16) -> bool {
    (1..=LARGEST_SIDE).contains(&side)
}

/// Whether `point` lies within the farthest a coordinate may lie.
pub(crate) fn is_near(point: Point) -> bool {
    point.x.unsigned_abs() <= FARTHEST_COORDINATE.unsigned_abs()
        && point.y.unsigned_abs() <= FARTHEST_COORDINATE.unsigned_abs()
}
