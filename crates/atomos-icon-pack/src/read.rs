// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! The reader: a pack's bytes held to the format and to every bound before
//! a name is looked up, and read in place -- no outline is copied, and a
//! picture's pixels are inflated only when they are asked for.

use atomos_archive_decoder::Bounds;
use atomos_archive_methods::Deflate;

use crate::model::{
    self, FillRule, Icon, IconPack, Layer, MOST_ICONS, MOST_LAYERS, MOST_PICTURES, MOST_SEGMENTS,
    ORIGIN, Picture, Point, Role, Segment, Symbolic,
};
use atomos_leb128::{Fault, Form};

use crate::{MAGIC, SYMBOLIC};

/// The width of every number of variable length a pack holds, in bits.
const BITS: u32 = 32;

/// The most bytes a number of [`BITS`] takes, seven bits to a byte.
const LONGEST: usize = BITS.div_ceil(7) as usize;

/// The memory a picture's DEFLATE stream may make its decoder take: the
/// format's window, 32 KiB (RFC 1951, section 2), the least the decoder
/// takes for any stream.
const WINDOW: u64 = 32 << 10;

/// What a count or a size of a pack is the count or the size of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantity {
    /// The icons of the pack.
    Icons,
    /// The layers of a symbolic icon.
    Layers,
    /// The segments of a layer.
    Segments,
    /// The pictures of a full-colour icon.
    Pictures,
    /// A picture's deflated bytes.
    Deflated,
    /// A side of a design or a picture.
    Side,
    /// A coordinate of a point.
    Coordinate,
}

impl Quantity {
    /// The word the quantity is said with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Icons => "icons",
            Self::Layers => "layers",
            Self::Segments => "segments",
            Self::Pictures => "pictures",
            Self::Deflated => "deflated bytes",
            Self::Side => "side",
            Self::Coordinate => "coordinate",
        }
    }
}

/// What in a pack a code names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The kind of an icon: symbolic or full-colour.
    Kind,
    /// The role of a layer.
    Role,
    /// The fill rule of a layer.
    Rule,
    /// The kind of a segment.
    Verb,
}

impl Field {
    /// The word the field is said with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Kind => "kind",
            Self::Role => "role",
            Self::Rule => "fill rule",
            Self::Verb => "segment",
        }
    }
}

/// Why a pack was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes do not begin with the pack's magic.
    #[error("is no icon pack: it does not begin with `atomos-icon-pack`")]
    Magic,
    /// The bytes end inside a field.
    #[error("is cut short at byte {at}")]
    Cut {
        /// Where the field begins.
        at: usize,
    },
    /// A number takes more than five bytes, more than 32 bits, or a longer
    /// form than its value needs.
    #[error("has a number at byte {at} that is not one in its shortest form")]
    Number {
        /// Where the number begins.
        at: usize,
    },
    /// A count or a size past its bound.
    #[error("has {} at byte {at} past its bound", .quantity.word())]
    Bound {
        /// Where it is.
        at: usize,
        /// What it counts or measures.
        quantity: Quantity,
    },
    /// A name that is no icon's name: empty, or with a byte other than an
    /// ASCII letter, a digit, `.`, `_`, `-` or `+`.
    #[error("has a name at byte {at} that is no icon's name")]
    Name {
        /// Where the name begins.
        at: usize,
    },
    /// A name not after the name before it in the order of their bytes:
    /// out of order, or twice.
    #[error("has a name at byte {at} out of order or twice")]
    Order {
        /// Where the name begins.
        at: usize,
    },
    /// A code that names nothing of its field.
    #[error("has an unknown {} at byte {at}", .field.word())]
    Code {
        /// Where the code is.
        at: usize,
        /// Of what.
        field: Field,
    },
    /// A layer without a segment, or whose first segment is not a move.
    #[error("has a layer at byte {at} that does not begin with a move")]
    Outline {
        /// Where the layer begins.
        at: usize,
    },
    /// The pictures of an icon not each larger than the one before it.
    #[error("has a picture at byte {at} no larger than the one before it")]
    Sizes {
        /// Where the picture begins.
        at: usize,
    },
    /// A picture's pixels that do not inflate to exactly its size.
    #[error("has a picture at byte {at} whose pixels do not inflate to its size")]
    Pixels {
        /// Where the picture's deflated pixels begin.
        at: usize,
    },
    /// Bytes after the last icon.
    #[error("has bytes after its last icon, at byte {at}")]
    Trailing {
        /// Where they begin.
        at: usize,
    },
}

/// An icon pack as read: its icons in the order of their names, each read
/// in place.
#[derive(Debug, Clone)]
pub struct Pack<'a> {
    icons: Vec<(&'a str, Entry<'a>)>,
}

/// An icon of a pack as read.
#[derive(Debug, Clone)]
pub(crate) enum Entry<'a> {
    /// A symbolic icon.
    Symbolic(SymbolicRef<'a>),
    /// A full-colour icon's pictures, from the smallest.
    Colour(Vec<PictureRef<'a>>),
}

/// A symbolic icon as read: its design's size and its layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolicRef<'a> {
    width: u16,
    height: u16,
    layers: usize,
    bytes: &'a [u8],
    at: usize,
}

/// A layer of a symbolic icon as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerRef<'a> {
    /// The colour it is filled in.
    pub role: Role,
    /// Its opacity, from 0 (none) to 255 (opaque).
    pub alpha: u8,
    /// How its inside is decided.
    pub fill_rule: FillRule,
    /// Its outline.
    pub segments: Segments<'a>,
}

/// The segments of a layer's outline as read, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segments<'a> {
    cursor: Cursor<'a>,
    left: usize,
    last: Point,
}

/// The layers of a symbolic icon as read, in painting order.
#[derive(Debug, Clone)]
pub struct Layers<'a> {
    cursor: Cursor<'a>,
    left: usize,
}

/// A picture of a full-colour icon as read: its size, and its pixels
/// deflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureRef<'a> {
    width: u16,
    height: u16,
    deflated: &'a [u8],
    at: usize,
}

/// `bytes` read as an icon pack, held to the format and every bound.
///
/// # Errors
///
/// [`Error`] where the bytes are no pack, are cut short, break a bound or
/// the order of the names, or hold an unknown code or bytes after the last
/// icon. A picture's deflated pixels are inflated by
/// [`PictureRef::pixels`], which says where they are wrong.
pub fn read(bytes: &[u8]) -> Result<Pack<'_>, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    if cursor.take(MAGIC.len())? != MAGIC {
        return Err(Error::Magic);
    }
    let count = cursor.count(MOST_ICONS, Quantity::Icons)?;
    let mut icons: Vec<(&str, Entry<'_>)> = Vec::with_capacity(count);
    for _ in 0..count {
        let at = cursor.at;
        let length = usize::from(cursor.byte()?);
        let name = cursor.take(length)?;
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|name| model::is_name(name.as_bytes()))
            .ok_or(Error::Name { at })?;
        if icons.last().is_some_and(|(before, _)| *before >= name) {
            return Err(Error::Order { at });
        }
        // A kind is one of two codes: the symbolic icon's, or the
        // full-colour icon's.
        let entry = if cursor.code(Field::Kind)? == SYMBOLIC {
            Entry::Symbolic(cursor.symbolic()?)
        } else {
            Entry::Colour(cursor.pictures()?)
        };
        icons.push((name, entry));
    }
    if cursor.at != bytes.len() {
        return Err(Error::Trailing { at: cursor.at });
    }
    Ok(Pack { icons })
}

impl<'a> Pack<'a> {
    /// How many icons the pack holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.icons.len()
    }

    /// Whether the pack holds no icon.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.icons.is_empty()
    }

    /// Every icon's name, in the order of their bytes.
    pub fn names(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.icons.iter().map(|(name, _)| *name)
    }

    /// The icon named `name` exactly, if the pack holds one, with its
    /// name as the pack holds it.
    pub(crate) fn entry(&self, name: &str) -> Option<(&'a str, &Entry<'a>)> {
        self.icons
            .binary_search_by(|(held, _)| (*held).cmp(name))
            .ok()
            .map(|place| (self.icons[place].0, &self.icons[place].1))
    }

    /// The pack as values, every picture's pixels inflated.
    ///
    /// # Errors
    ///
    /// [`Error::Pixels`] where a picture's pixels do not inflate to its
    /// size.
    pub fn owned(&self) -> Result<IconPack, Error> {
        let mut pack = IconPack::default();
        for (name, entry) in &self.icons {
            let icon = match entry {
                Entry::Symbolic(symbolic) => Icon::Symbolic(symbolic.owned()),
                Entry::Colour(pictures) => Icon::Colour(
                    pictures
                        .iter()
                        .map(PictureRef::owned)
                        .collect::<Result<_, _>>()?,
                ),
            };
            pack.icons.insert((*name).to_owned(), icon);
        }
        Ok(pack)
    }
}

impl<'a> SymbolicRef<'a> {
    /// The design's width, in design pixels.
    #[must_use]
    pub fn width(&self) -> u16 {
        self.width
    }

    /// The design's height, in design pixels.
    #[must_use]
    pub fn height(&self) -> u16 {
        self.height
    }

    /// The layers, in painting order.
    #[must_use]
    pub fn layers(&self) -> Layers<'a> {
        Layers {
            cursor: Cursor {
                bytes: self.bytes,
                at: self.at,
            },
            left: self.layers,
        }
    }

    /// The icon as a value.
    #[must_use]
    pub fn owned(&self) -> Symbolic {
        Symbolic {
            width: self.width,
            height: self.height,
            layers: self
                .layers()
                .map(|layer| Layer {
                    role: layer.role,
                    alpha: layer.alpha,
                    fill_rule: layer.fill_rule,
                    segments: layer.segments.collect(),
                })
                .collect(),
        }
    }
}

impl<'a> Iterator for Layers<'a> {
    type Item = LayerRef<'a>;

    fn next(&mut self) -> Option<LayerRef<'a>> {
        // The reader held every layer to the format before it handed the
        // icon out, so a layer read again reads as it did then.
        self.left = self.left.checked_sub(1)?;
        self.cursor.layer().ok()
    }
}

impl Iterator for Segments<'_> {
    type Item = Segment;

    fn next(&mut self) -> Option<Segment> {
        self.left = self.left.checked_sub(1)?;
        self.cursor.segment(&mut self.last).ok()
    }
}

impl PictureRef<'_> {
    /// Its width, in pixels.
    #[must_use]
    pub fn width(&self) -> u16 {
        self.width
    }

    /// Its height, in pixels.
    #[must_use]
    pub fn height(&self) -> u16 {
        self.height
    }

    /// Its pixels inflated: rows from the top, four bytes a pixel, red,
    /// green, blue and alpha, the colours in sRGB premultiplied by alpha.
    ///
    /// # Errors
    ///
    /// [`Error::Pixels`] where the deflated pixels are no DEFLATE stream
    /// (RFC 1951) that holds exactly the picture's bytes and ends where
    /// they end.
    pub fn pixels(&self) -> Result<Vec<u8>, Error> {
        let length = model::picture_length(self.width, self.height);
        let refused = Error::Pixels { at: self.at };
        // The one bounded decoder: exactly the picture's bytes may come
        // out, a byte more is refused, and the stream must end where the
        // deflated bytes end.
        let bounds = Bounds {
            expanded_bytes: u64::try_from(length).map_err(|_| refused)?,
            memory_bytes: WINDOW,
        };
        let pixels = atomos_archive_decoder::decode(Deflate::default(), self.deflated, bounds)
            .map_err(|_| refused)?;
        if pixels.len() != length {
            return Err(refused);
        }
        Ok(pixels)
    }

    /// The picture as a value.
    ///
    /// # Errors
    ///
    /// As [`PictureRef::pixels`].
    pub fn owned(&self) -> Result<Picture, Error> {
        Ok(Picture {
            width: self.width,
            height: self.height,
            pixels: self.pixels()?,
        })
    }
}

/// A place in a pack's bytes, read forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let taken = self
            .at
            .checked_add(length)
            .and_then(|end| self.bytes.get(self.at..end))
            .ok_or(Error::Cut { at: self.at })?;
        self.at += length;
        Ok(taken)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// The next two bytes, little-endian.
    fn two_bytes(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// The next code of `field`: a byte below its count of codes.
    fn code(&mut self, field: Field) -> Result<u8, Error> {
        let at = self.at;
        let code = self.byte()?;
        let codes = match field {
            Field::Kind => 2,
            Field::Role => Role::ALL.len(),
            Field::Rule => FillRule::ALL.len(),
            Field::Verb => VERBS,
        };
        if usize::from(code) < codes {
            Ok(code)
        } else {
            Err(Error::Code { at, field })
        }
    }

    /// The next unsigned number of variable length.
    fn number(&mut self) -> Result<u32, Error> {
        let (value, length) = atomos_leb128::read_unsigned(self.rest(), BITS, Form::Shortest)
            .map_err(|fault| self.unread_number(fault))?;
        // Read to 32 bits, so always within one.
        let value = u32::try_from(value).map_err(|_| Error::Number { at: self.at })?;
        self.at += length;
        Ok(value)
    }

    /// The next signed number of variable length.
    fn signed(&mut self) -> Result<i32, Error> {
        let (value, length) = atomos_leb128::read_signed(self.rest(), BITS, Form::Shortest)
            .map_err(|fault| self.unread_number(fault))?;
        // The zigzag form of 32 bits, so always within an i32.
        let value = i32::try_from(value).map_err(|_| Error::Number { at: self.at })?;
        self.at += length;
        Ok(value)
    }

    /// The bytes not yet read.
    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    /// Why the number at the cursor could not be read, by `fault`: the
    /// bytes end inside it, or it is too long or not in its shortest form.
    /// [`LONGEST`] bytes that each say more follow are too long whatever
    /// follows them, as no number of [`BITS`] takes another.
    fn unread_number(&self, fault: Fault) -> Error {
        match fault {
            Fault::CutShort if self.rest().len() < LONGEST => Error::Cut { at: self.at },
            Fault::CutShort | Fault::Overflow { .. } | Fault::Overlong => {
                Error::Number { at: self.at }
            }
        }
    }

    /// The next count, at most `most`.
    fn count(&mut self, most: usize, quantity: Quantity) -> Result<usize, Error> {
        let at = self.at;
        usize::try_from(self.number()?)
            .ok()
            .filter(|count| *count <= most)
            .ok_or(Error::Bound { at, quantity })
    }

    /// The next side of a design or a picture.
    fn side(&mut self) -> Result<u16, Error> {
        let at = self.at;
        let side = self.two_bytes()?;
        if model::is_side(side) {
            Ok(side)
        } else {
            Err(Error::Bound {
                at,
                quantity: Quantity::Side,
            })
        }
    }

    /// A symbolic icon's body, held to the format.
    fn symbolic(&mut self) -> Result<SymbolicRef<'a>, Error> {
        let width = self.side()?;
        let height = self.side()?;
        let layers = self.count(MOST_LAYERS, Quantity::Layers)?;
        let symbolic = SymbolicRef {
            width,
            height,
            layers,
            bytes: self.bytes,
            at: self.at,
        };
        for _ in 0..layers {
            self.layer()?;
        }
        Ok(symbolic)
    }

    /// The next layer's head; its segments follow it.
    fn layer(&mut self) -> Result<LayerRef<'a>, Error> {
        let at = self.at;
        let role = Role::ALL[usize::from(self.code(Field::Role)?)];
        let alpha = self.byte()?;
        let fill_rule = FillRule::ALL[usize::from(self.code(Field::Rule)?)];
        let count = self.count(MOST_SEGMENTS, Quantity::Segments)?;
        let mut look = *self;
        if count == 0 || look.byte()? != MOVE {
            return Err(Error::Outline { at });
        }
        let segments = Segments {
            cursor: *self,
            left: count,
            last: ORIGIN,
        };
        // The layer's segments are the next reader's to walk: the icon's
        // reader walks them to the layer after, the iterator one at a time.
        let mut after = segments.clone();
        for _ in 0..count {
            after.cursor.segment(&mut after.last)?;
        }
        self.at = after.cursor.at;
        Ok(LayerRef {
            role,
            alpha,
            fill_rule,
            segments,
        })
    }

    /// The next segment; `last` is the point before it, and becomes its
    /// last point.
    fn segment(&mut self, last: &mut Point) -> Result<Segment, Error> {
        // A verb is one of the five codes below VERBS; the last is the
        // close's.
        Ok(match self.code(Field::Verb)? {
            MOVE => Segment::Move(self.point(last)?),
            LINE => Segment::Line(self.point(last)?),
            QUAD => Segment::Quad(self.point(last)?, self.point(last)?),
            CUBIC => Segment::Cubic(self.point(last)?, self.point(last)?, self.point(last)?),
            _ => Segment::Close,
        })
    }

    /// The next point, as its difference from `last`, which it becomes.
    fn point(&mut self, last: &mut Point) -> Result<Point, Error> {
        let at = self.at;
        let x = self.difference(last.x)?;
        let y = self.difference(last.y)?;
        let point = Point { x, y };
        if !model::is_near(point) {
            return Err(Error::Bound {
                at,
                quantity: Quantity::Coordinate,
            });
        }
        *last = point;
        Ok(point)
    }

    /// The next coordinate, as its difference from `last`.
    fn difference(&mut self, last: i32) -> Result<i32, Error> {
        let at = self.at;
        let difference = self.signed()?;
        last.checked_add(difference).ok_or(Error::Bound {
            at,
            quantity: Quantity::Coordinate,
        })
    }

    /// A full-colour icon's pictures, held to the format; their pixels
    /// are inflated only when asked for.
    fn pictures(&mut self) -> Result<Vec<PictureRef<'a>>, Error> {
        let at = self.at;
        let count = self.count(MOST_PICTURES, Quantity::Pictures)?;
        if count == 0 {
            return Err(Error::Bound {
                at,
                quantity: Quantity::Pictures,
            });
        }
        let mut pictures: Vec<PictureRef<'a>> = Vec::with_capacity(count);
        for _ in 0..count {
            let at = self.at;
            let width = self.side()?;
            let height = self.side()?;
            if pictures
                .last()
                .is_some_and(|before| (before.width, before.height) >= (width, height))
            {
                return Err(Error::Sizes { at });
            }
            let most = model::deflated_bound(model::picture_length(width, height));
            let length = self.count(most, Quantity::Deflated)?;
            let at = self.at;
            let deflated = self.take(length)?;
            pictures.push(PictureRef {
                width,
                height,
                deflated,
                at,
            });
        }
        Ok(pictures)
    }
}

/// The code of a move.
pub(crate) const MOVE: u8 = 0;
/// A line.
pub(crate) const LINE: u8 = 1;
/// A quadratic curve.
pub(crate) const QUAD: u8 = 2;
/// A cubic curve.
pub(crate) const CUBIC: u8 = 3;
/// A close.
pub(crate) const CLOSE: u8 = 4;
/// How many kinds of segment there are.
const VERBS: usize = 5;
