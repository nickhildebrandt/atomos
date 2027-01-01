// SPDX-License-Identifier: Apache-2.0

//! The reader of the serial form: any bytes read as the scene the writer
//! wrote them for, or refused at the byte that breaks a rule.
//!
//! Nothing read is believed of a length it states: a count makes nothing
//! before the items it counts are read, each from at least a byte of the
//! input, and the scene's bounds are counted as items are read, so that
//! what a reading holds is bounded by the input's length and by the
//! bounds, whichever is less.

use atomos_display_scale::Scale;
use atomos_leb128::{Fault as Leb128Fault, Form};

use crate::write::tag;
use crate::{
    Affine, Area, Border, Clip, ClipShape, Colour, Error, Fault, Fragment, Item, Layer, MOST_DEPTH,
    MOST_ITEMS, MOST_MASKS, Mask, MaskKind, MaskRun, Node, Opacity, Outline, Radii, Rectangle,
    Reference, RoundedRectangle, Scene, Shadow, Texture, TextureHandle, TextureKind, Transform,
    Widths,
};

/// The scene `input` is the serial form of.
///
/// # Errors
///
/// [`Error`], at the byte that breaks a rule, where `input` is not what
/// [`write`](crate::write) writes for any scene: cut short or longer, a
/// number written longer than it is or past its field, a tag that names
/// nothing, a value that is no part of a scene ([`Fault`] says which), a
/// scene past its bounds, or fragments out of the order the writer writes
/// them in.
pub fn read(input: &[u8]) -> Result<Scene, Error> {
    let mut reader = Reader {
        input,
        at: 0,
        items: 0,
        masks: 0,
    };
    let scale =
        Scale::from_120ths(reader.u32()?).ok_or_else(|| Error::new(0, Fault::ScaleOutOfRange))?;
    let root = Node(reader.u32()?);
    let mut scene = Scene::new(scale, root);
    let count = reader.u32()?;
    let mut nodes = Vec::new();
    for _ in 0..count {
        let start = reader.at;
        let node = Node(reader.u32()?);
        let bounds = reader.area()?;
        let items = reader.items(0)?;
        let refused = |fault| Error::new(start, fault);
        let fragment = Fragment::new(bounds, items).map_err(refused)?;
        if scene.fragment(node).is_some() {
            return Err(refused(Fault::FragmentTwice(node)));
        }
        scene.insert(node, fragment).map_err(refused)?;
        nodes.push((start, node));
    }
    if reader.at != input.len() {
        return Err(Error::new(reader.at, Fault::TrailingBytes));
    }
    let order = scene.order();
    if let Some(&(start, _)) = nodes
        .iter()
        .zip(&order)
        .find(|&(&(_, node), &(written, _))| node != written)
        .map(|(read, _)| read)
    {
        return Err(Error::new(start, Fault::OutOfOrder));
    }
    Ok(scene)
}

/// Where reading is, and what it has read so far of the scene's bounds.
struct Reader<'input> {
    input: &'input [u8],
    at: usize,
    /// The items read, groups and references among them.
    items: usize,
    /// The masks read.
    masks: usize,
}

impl Reader<'_> {
    /// The next byte.
    fn byte(&mut self) -> Result<u8, Error> {
        let byte = self
            .input
            .get(self.at)
            .copied()
            .ok_or_else(|| Error::new(self.at, Fault::CutShort))?;
        self.at += 1;
        Ok(byte)
    }

    /// A number in LEB128, no wider than `bits` and in its fewest bytes,
    /// read by the one reader of the encoding: refused at its first byte,
    /// or at the input's end where it is cut short there.
    fn unsigned(&mut self, bits: u32) -> Result<u64, Error> {
        let start = self.at;
        let rest = self.input.get(start..).unwrap_or_default();
        let (value, length) = atomos_leb128::read_unsigned(rest, bits, Form::Shortest).map_err(
            |fault| match fault {
                Leb128Fault::CutShort => Error::new(self.input.len(), Fault::CutShort),
                Leb128Fault::Overflow { .. } => Error::new(start, Fault::Overflow),
                Leb128Fault::Overlong => Error::new(start, Fault::Overlong),
            },
        )?;
        self.at += length;
        Ok(value)
    }

    /// A number of 32 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a number read no wider than 32 bits"
    )]
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(self.unsigned(32)? as u32)
    }

    /// A signed number of 32 bits, zigzagged.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a zigzagged number of 32 bits is a signed number of 32 bits"
    )]
    fn i32(&mut self) -> Result<i32, Error> {
        Ok(atomos_leb128::unzigzag(self.unsigned(32)?) as i32)
    }

    /// A step between two 32-bit places: a signed number of at most 33
    /// bits, zigzagged, which no 32-bit place plus it overflows.
    fn step(&mut self) -> Result<i64, Error> {
        Ok(atomos_leb128::unzigzag(self.unsigned(33)?))
    }

    /// `value` as a coordinate, or unrepresentable at `start`.
    fn coordinate(value: i64, start: usize) -> Result<i32, Error> {
        i32::try_from(value).map_err(|_| Error::new(start, Fault::Unrepresentable))
    }

    /// An area: its left and top edges, its width and its height.
    fn area(&mut self) -> Result<Area, Error> {
        let start = self.at;
        let left = self.i32()?;
        let top = self.i32()?;
        let width = self.u32()?;
        let height = self.u32()?;
        Area::sized(left, top, width, height).map_err(|fault| Error::new(start, fault))
    }

    /// An outline: its area and its radii, which fit it.
    fn outline(&mut self) -> Result<Outline, Error> {
        let start = self.at;
        let area = self.area()?;
        let radii = Radii {
            top_left: self.u32()?,
            top_right: self.u32()?,
            bottom_right: self.u32()?,
            bottom_left: self.u32()?,
        };
        Outline::fitted(area, radii).map_err(|fault| Error::new(start, fault))
    }

    /// A colour, premultiplied.
    fn colour(&mut self) -> Result<Colour, Error> {
        let start = self.at;
        let [red, green, blue, alpha] = [self.byte()?, self.byte()?, self.byte()?, self.byte()?];
        Colour::premultiplied(red, green, blue, alpha).map_err(|fault| Error::new(start, fault))
    }

    /// A tag below `kinds`.
    fn tag(&mut self, kinds: u8) -> Result<u8, Error> {
        let start = self.at;
        let tag = self.byte()?;
        if tag < kinds {
            Ok(tag)
        } else {
            Err(Error::new(start, Fault::UnknownTag(tag)))
        }
    }

    /// A count of items at `depth`, and each.
    fn items(&mut self, depth: u32) -> Result<Vec<Item>, Error> {
        let start = self.at;
        let count = self.u32()?;
        if count > 0 && depth > MOST_DEPTH {
            return Err(Error::new(start, Fault::TooDeep));
        }
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(self.item(depth)?);
        }
        Ok(items)
    }

    /// An item at `depth`.
    fn item(&mut self, depth: u32) -> Result<Item, Error> {
        let start = self.at;
        self.items += 1;
        if self.items > MOST_ITEMS {
            return Err(Error::new(start, Fault::TooManyItems));
        }
        Ok(match self.tag(tag::NODE + 1)? {
            tag::RECTANGLE => Item::Rectangle(Rectangle {
                area: self.area()?,
                colour: self.colour()?,
            }),
            tag::ROUNDED_RECTANGLE => Item::RoundedRectangle(RoundedRectangle {
                outline: self.outline()?,
                colour: self.colour()?,
            }),
            tag::BORDER => {
                let outline = self.outline()?;
                let widths = Widths {
                    top: self.u32()?,
                    right: self.u32()?,
                    bottom: self.u32()?,
                    left: self.u32()?,
                };
                let colour = self.colour()?;
                Item::Border(
                    Border::new(outline, widths, colour)
                        .map_err(|fault| Error::new(start, fault))?,
                )
            }
            tag::SHADOW => Item::Shadow(Shadow {
                outline: self.outline()?,
                colour: self.colour()?,
                x: self.i32()?,
                y: self.i32()?,
                spread: self.i32()?,
                blur: self.u32()?,
                inset: self.tag(2)? == 1,
            }),
            tag::MASKS => Item::Masks(self.masks()?),
            tag::TEXTURE => Item::Texture(self.texture()?),
            tag::CLIP => {
                let shape = match self.tag(2)? {
                    0 => ClipShape::Rectangle(self.area()?),
                    _ => ClipShape::RoundedRectangle(self.outline()?),
                };
                Item::Clip(Clip {
                    shape,
                    items: self.items(depth + 1)?,
                })
            }
            tag::TRANSFORM => Item::Transform(Transform {
                affine: Affine {
                    xx: self.i32()?,
                    yx: self.i32()?,
                    xy: self.i32()?,
                    yy: self.i32()?,
                    x: self.i32()?,
                    y: self.i32()?,
                },
                items: self.items(depth + 1)?,
            }),
            tag::OPACITY => Item::Opacity(Opacity {
                alpha: self.byte()?,
                items: self.items(depth + 1)?,
            }),
            tag::LAYER => Item::Layer(Layer {
                key: self.u32()?,
                area: self.area()?,
                items: self.items(depth + 1)?,
            }),
            _ => Item::Node(Reference {
                node: Node(self.u32()?),
                x: self.i32()?,
                y: self.i32()?,
            }),
        })
    }

    /// A run of masks, each place its step from the place before.
    fn masks(&mut self) -> Result<MaskRun, Error> {
        let kind = match self.tag(3)? {
            0 => MaskKind::Glyph {
                face: self.u32()?,
                size: self.u32()?,
            },
            1 => MaskKind::Icon { size: self.u32()? },
            _ => MaskKind::Path,
        };
        let colour = self.colour()?;
        let count = self.u32()?;
        let mut masks = Vec::new();
        let mut before = (0, 0);
        for _ in 0..count {
            let start = self.at;
            self.masks += 1;
            if self.masks > MOST_MASKS {
                return Err(Error::new(start, Fault::TooManyMasks));
            }
            let key = self.u32()?;
            let x = Self::coordinate(i64::from(before.0) + self.step()?, start)?;
            let y = Self::coordinate(i64::from(before.1) + self.step()?, start)?;
            masks.push(Mask { key, x, y });
            before = (x, y);
        }
        Ok(MaskRun {
            kind,
            colour,
            masks,
        })
    }

    /// A texture: its handle and its area.
    fn texture(&mut self) -> Result<Texture, Error> {
        let kind = match self.tag(3)? {
            0 => TextureKind::Picture,
            1 => TextureKind::DmaBuffer,
            _ => TextureKind::Tile,
        };
        Ok(Texture {
            handle: TextureHandle {
                kind,
                number: self.u32()?,
            },
            area: self.area()?,
        })
    }
}
