// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! The writer: an icon pack's values written in the one form the reader
//! takes, after every value is held to the bounds the reader holds it to.

use atomos_archive_methods::Deflate;

use crate::model::{
    self, FillRule, Icon, IconPack, Layer, MOST_ICONS, MOST_LAYERS, MOST_PICTURES, MOST_SEGMENTS,
    ORIGIN, Picture, Role, Segment, Symbolic,
};
use crate::read::{CLOSE, CUBIC, LINE, MOVE, QUAD};
use crate::{COLOUR, MAGIC, SYMBOLIC, varint};

atomos_error::error! {
    /// Why a pack could not be written: a value the reader would refuse.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// More icons than a pack holds.
        #[error("{count} icons are more than a pack holds")]
        Icons {
            /// How many.
            count: usize,
        },
        /// A name that is no icon's name.
        #[error("`{name}` is no icon's name")]
        Name {
            /// It.
            name: String,
        },
        /// An icon past one of its bounds: more layers, segments or pictures
        /// than one holds, a side or a coordinate past its bound, a layer that
        /// does not begin with a move, pictures not each larger than the one
        /// before, or pixels other than a picture's size.
        #[error("the icon `{name}` is past a bound of the pack: {what}")]
        Icon {
            /// Its name.
            name: String,
            /// What of it.
            what: Past,
        },
    }
}

atomos_error::error! {
    /// What of an icon is past a bound the reader holds it to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Past {
        /// More layers than an icon holds.
        #[error("more layers than an icon holds")]
        Layers,
        /// More segments than a layer holds.
        #[error("more segments than a layer holds")]
        Segments,
        /// A layer whose first segment is no move.
        #[error("a layer that does not begin with a move")]
        Unmoved,
        /// A coordinate past its bound.
        #[error("a coordinate past its bound")]
        Coordinate,
        /// No picture, or more than an icon holds.
        #[error("no picture, or more than an icon holds")]
        Pictures,
        /// Pictures not each larger than the one before.
        #[error("pictures not each larger than the one before")]
        Unordered,
        /// Pixels other than the picture's size.
        #[error("pixels other than the picture's size")]
        Pixels,
        /// A side past its bound.
        #[error("a side past its bound")]
        Side,
    }
}

/// `pack` written as the reader reads it.
///
/// # Errors
///
/// [`Unwritable`] where a value is past a bound the reader holds it to.
pub fn write(pack: &IconPack) -> Result<Vec<u8>, Unwritable> {
    if pack.icons.len() > MOST_ICONS {
        return Err(Unwritable::Icons {
            count: pack.icons.len(),
        });
    }
    let mut bytes = MAGIC.to_vec();
    varint::put(&mut bytes, counted(pack.icons.len()));
    for (name, icon) in &pack.icons {
        if !model::is_name(name.as_bytes()) {
            return Err(Unwritable::Name { name: name.clone() });
        }
        bytes.push(u8::try_from(name.len()).unwrap_or_default());
        bytes.extend_from_slice(name.as_bytes());
        let refused = |what| Unwritable::Icon {
            name: name.clone(),
            what,
        };
        match icon {
            Icon::Symbolic(symbolic) => {
                bytes.push(SYMBOLIC);
                symbolic_written(&mut bytes, symbolic).map_err(refused)?;
            }
            Icon::Colour(pictures) => {
                bytes.push(COLOUR);
                pictures_written(&mut bytes, pictures).map_err(refused)?;
            }
        }
    }
    Ok(bytes)
}

/// `symbolic` appended to `bytes`, or what of it is past its bound.
fn symbolic_written(bytes: &mut Vec<u8>, symbolic: &Symbolic) -> Result<(), Past> {
    side_written(bytes, symbolic.width)?;
    side_written(bytes, symbolic.height)?;
    if symbolic.layers.len() > MOST_LAYERS {
        return Err(Past::Layers);
    }
    varint::put(bytes, counted(symbolic.layers.len()));
    for layer in &symbolic.layers {
        layer_written(bytes, layer)?;
    }
    Ok(())
}

/// `layer` appended to `bytes`, or what of it is past its bound.
fn layer_written(bytes: &mut Vec<u8>, layer: &Layer) -> Result<(), Past> {
    if layer.segments.len() > MOST_SEGMENTS {
        return Err(Past::Segments);
    }
    if !matches!(layer.segments.first(), Some(Segment::Move(_))) {
        return Err(Past::Unmoved);
    }
    bytes.push(role_code(layer.role));
    bytes.push(layer.alpha);
    bytes.push(rule_code(layer.fill_rule));
    varint::put(bytes, counted(layer.segments.len()));
    let mut last = ORIGIN;
    for segment in &layer.segments {
        bytes.push(verb(*segment));
        for point in segment.points() {
            if !model::is_near(point) {
                return Err(Past::Coordinate);
            }
            varint::put_signed(bytes, point.x - last.x);
            varint::put_signed(bytes, point.y - last.y);
            last = point;
        }
    }
    Ok(())
}

/// `pictures` appended to `bytes`, each deflated, or what of them is past
/// its bound.
fn pictures_written(bytes: &mut Vec<u8>, pictures: &[Picture]) -> Result<(), Past> {
    if !(1..=MOST_PICTURES).contains(&pictures.len()) {
        return Err(Past::Pictures);
    }
    varint::put(bytes, counted(pictures.len()));
    let mut before: Option<(u16, u16)> = None;
    for picture in pictures {
        if before.is_some_and(|before| before >= (picture.width, picture.height)) {
            return Err(Past::Unordered);
        }
        before = Some((picture.width, picture.height));
        side_written(bytes, picture.width)?;
        side_written(bytes, picture.height)?;
        if picture.pixels.len() != model::picture_length(picture.width, picture.height) {
            return Err(Past::Pixels);
        }
        let deflated = deflated(&picture.pixels);
        varint::put(bytes, counted(deflated.len()));
        bytes.extend_from_slice(&deflated);
    }
    Ok(())
}

/// `side` appended to `bytes`, little-endian, or that it is past its
/// bound.
fn side_written(bytes: &mut Vec<u8>, side: u16) -> Result<(), Past> {
    if !model::is_side(side) {
        return Err(Past::Side);
    }
    bytes.extend_from_slice(&side.to_le_bytes());
    Ok(())
}

/// zlib's best compression, the level the pack's pictures are deflated at.
const BEST: u32 = 9;

/// `pixels` deflated as a DEFLATE stream (RFC 1951), with no header or
/// checksum of zlib's -- the pack is compiled into the program that reads
/// it, which no checksum would add to -- at zlib's best compression, by
/// the one encoder: written once, and inflated wherever an app draws it.
fn deflated(pixels: &[u8]) -> Vec<u8> {
    // Level 9 is one DEFLATE has, and writing to memory cannot fail.
    atomos_archive_encoder::compressed(Deflate(BEST), pixels).unwrap_or_default()
}

/// `count` as the number a pack writes. Every count is bounded far below
/// 2^32 before it is written -- the icons, layers, segments and pictures
/// by the pack's bounds, a deflated picture by DEFLATE's bound on what
/// 1024 by 1024 pixels deflate to -- so none is ever cut to fit.
fn counted(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// The code of `role`.
fn role_code(role: Role) -> u8 {
    match role {
        Role::Foreground => 0,
        Role::Success => 1,
        Role::Warning => 2,
        Role::Error => 3,
    }
}

/// The code of `rule`.
fn rule_code(rule: FillRule) -> u8 {
    match rule {
        FillRule::NonZero => 0,
        FillRule::EvenOdd => 1,
    }
}

/// The code of `segment`'s kind.
fn verb(segment: Segment) -> u8 {
    match segment {
        Segment::Move(_) => MOVE,
        Segment::Line(_) => LINE,
        Segment::Quad(..) => QUAD,
        Segment::Cubic(..) => CUBIC,
        Segment::Close => CLOSE,
    }
}

#[cfg(test)]
mod tests {
    use super::{role_code, rule_code};
    use crate::model::{FillRule, Role};

    #[test]
    fn every_role_and_fill_rule_is_written_as_its_place_among_them() {
        for (code, role) in Role::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(role_code(role)), code);
        }
        for (code, rule) in FillRule::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(rule_code(rule)), code);
        }
    }
}
