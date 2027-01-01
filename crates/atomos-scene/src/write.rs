// SPDX-License-Identifier: Apache-2.0

//! The writer of the serial form: one writing of each scene, the one the
//! reader takes (the crate's page says the form).

use atomos_leb128::{write_signed, write_unsigned};

use crate::{
    Area, Clip, ClipShape, Colour, Item, Layer, Mask, MaskKind, MaskRun, Node, Opacity, Outline,
    Reference, Scene, Shadow, Texture, TextureKind, Transform,
};

/// The item tags, in the order the crate's page lists the items: the
/// writer writes them and the reader reads them, so both say each once.
pub(crate) mod tag {
    /// The tag of a [`crate::Rectangle`].
    pub(crate) const RECTANGLE: u8 = 0;
    /// The tag of a [`crate::RoundedRectangle`].
    pub(crate) const ROUNDED_RECTANGLE: u8 = 1;
    /// The tag of a [`crate::Border`].
    pub(crate) const BORDER: u8 = 2;
    /// The tag of a [`crate::Shadow`].
    pub(crate) const SHADOW: u8 = 3;
    /// The tag of a [`crate::MaskRun`].
    pub(crate) const MASKS: u8 = 4;
    /// The tag of a [`crate::Texture`].
    pub(crate) const TEXTURE: u8 = 5;
    /// The tag of a [`crate::Clip`].
    pub(crate) const CLIP: u8 = 6;
    /// The tag of a [`crate::Transform`].
    pub(crate) const TRANSFORM: u8 = 7;
    /// The tag of an [`crate::Opacity`] group.
    pub(crate) const OPACITY: u8 = 8;
    /// The tag of a [`crate::Layer`].
    pub(crate) const LAYER: u8 = 9;
    /// The tag of a [`crate::Reference`] to a node's fragment; the last
    /// tag, so the reader knows `NODE + 1` kinds.
    pub(crate) const NODE: u8 = 10;
}

/// `scene` in its serial form.
#[must_use]
pub fn write(scene: &Scene) -> Vec<u8> {
    let mut out = Vec::new();
    write_unsigned(&mut out, scene.scale().in_120ths().into());
    write_unsigned(&mut out, scene.root().0.into());
    let order = scene.order();
    write_unsigned(&mut out, length(order.len()));
    for (node, fragment) in order {
        write_unsigned(&mut out, node.0.into());
        area(&mut out, fragment.bounds());
        items(&mut out, fragment.items());
    }
    out
}

/// `count` as the number it is: a `usize` is at most 64 bits wide.
const fn length(count: usize) -> u64 {
    count as u64
}

/// An area: its left and top edges, its width and its height.
fn area(out: &mut Vec<u8>, area: Area) {
    write_signed(out, area.left().into());
    write_signed(out, area.top().into());
    write_unsigned(out, area.width().into());
    write_unsigned(out, area.height().into());
}

/// An outline: its area and its four radii, clockwise from the top left.
fn outline(out: &mut Vec<u8>, outline: Outline) {
    area(out, outline.area());
    for radius in outline.radii().clockwise() {
        write_unsigned(out, radius.into());
    }
}

/// A colour: red, green, blue and alpha, a byte each.
fn colour(out: &mut Vec<u8>, colour: Colour) {
    out.extend([colour.red(), colour.green(), colour.blue(), colour.alpha()]);
}

/// A count of items, and each.
fn items(out: &mut Vec<u8>, items: &[Item]) {
    write_unsigned(out, length(items.len()));
    for item in items {
        self::item(out, item);
    }
}

/// An item: its tag, and what it holds.
fn item(out: &mut Vec<u8>, item: &Item) {
    match item {
        Item::Rectangle(rectangle) => {
            out.push(tag::RECTANGLE);
            area(out, rectangle.area);
            colour(out, rectangle.colour);
        }
        Item::RoundedRectangle(rounded) => {
            out.push(tag::ROUNDED_RECTANGLE);
            outline(out, rounded.outline);
            colour(out, rounded.colour);
        }
        Item::Border(border) => {
            out.push(tag::BORDER);
            outline(out, border.outline());
            let widths = border.widths();
            for width in [widths.top, widths.right, widths.bottom, widths.left] {
                write_unsigned(out, width.into());
            }
            colour(out, border.colour());
        }
        Item::Shadow(shadow) => {
            out.push(tag::SHADOW);
            self::shadow(out, shadow);
        }
        Item::Masks(run) => {
            out.push(tag::MASKS);
            masks(out, run);
        }
        Item::Texture(texture) => {
            out.push(tag::TEXTURE);
            self::texture(out, texture);
        }
        Item::Clip(Clip { shape, items }) => {
            out.push(tag::CLIP);
            match *shape {
                ClipShape::Rectangle(shape) => {
                    out.push(0);
                    area(out, shape);
                }
                ClipShape::RoundedRectangle(shape) => {
                    out.push(1);
                    outline(out, shape);
                }
            }
            self::items(out, items);
        }
        Item::Transform(Transform { affine, items }) => {
            out.push(tag::TRANSFORM);
            for coefficient in [
                affine.xx, affine.yx, affine.xy, affine.yy, affine.x, affine.y,
            ] {
                write_signed(out, coefficient.into());
            }
            self::items(out, items);
        }
        Item::Opacity(Opacity { alpha, items }) => {
            out.push(tag::OPACITY);
            out.push(*alpha);
            self::items(out, items);
        }
        Item::Layer(Layer { key, area, items }) => {
            out.push(tag::LAYER);
            write_unsigned(out, (*key).into());
            self::area(out, *area);
            self::items(out, items);
        }
        Item::Node(Reference {
            node: Node(node),
            x,
            y,
        }) => {
            out.push(tag::NODE);
            write_unsigned(out, (*node).into());
            write_signed(out, (*x).into());
            write_signed(out, (*y).into());
        }
    }
}

/// A shadow: its outline, colour, offset, spread, blur and whether it is
/// inset.
fn shadow(out: &mut Vec<u8>, shadow: &Shadow) {
    outline(out, shadow.outline);
    colour(out, shadow.colour);
    write_signed(out, shadow.x.into());
    write_signed(out, shadow.y.into());
    write_signed(out, shadow.spread.into());
    write_unsigned(out, shadow.blur.into());
    out.push(shadow.inset.into());
}

/// A run: its kind, its colour, and its masks, each place written as its
/// step from the place before (from nought for the first), so that a line
/// of text costs a byte or two a place.
fn masks(out: &mut Vec<u8>, run: &MaskRun) {
    match run.kind {
        MaskKind::Glyph { face, size } => {
            out.push(0);
            write_unsigned(out, face.into());
            write_unsigned(out, size.into());
        }
        MaskKind::Icon { size } => {
            out.push(1);
            write_unsigned(out, size.into());
        }
        MaskKind::Path => out.push(2),
    }
    colour(out, run.colour);
    write_unsigned(out, length(run.masks.len()));
    let mut before = (0, 0);
    for &Mask { key, x, y } in &run.masks {
        write_unsigned(out, key.into());
        write_signed(out, i64::from(x) - before.0);
        write_signed(out, i64::from(y) - before.1);
        before = (x.into(), y.into());
    }
}

/// A texture: its handle's kind and number, and its area.
fn texture(out: &mut Vec<u8>, texture: &Texture) {
    out.push(match texture.handle.kind {
        TextureKind::Picture => 0,
        TextureKind::DmaBuffer => 1,
        TextureKind::Tile => 2,
    });
    write_unsigned(out, texture.handle.number.into());
    area(out, texture.area);
}
