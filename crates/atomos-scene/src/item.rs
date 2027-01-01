// SPDX-License-Identifier: Apache-2.0

//! The closed set of what a scene draws: six primitives, four groups and a
//! node's fragment, and nothing else. A new kind is a change of this
//! module, argued against the shader program it costs the renderer.

use crate::{Area, Colour, Fault, Outline};

/// One thing a fragment draws, in painter's order: each over the ones
/// before it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Item {
    /// An area filled with one colour: the renderer's plain fill, no
    /// distance computed anywhere.
    Rectangle(Rectangle),
    /// A rectangle with rounded corners, filled with one colour.
    RoundedRectangle(RoundedRectangle),
    /// A band of one colour along the inside of an outline.
    Border(Border),
    /// A box's shadow, cast outwards or inwards.
    Shadow(Shadow),
    /// Masks from the atlas -- glyphs, symbolic icons, paths -- in one
    /// colour.
    Masks(MaskRun),
    /// A picture the scene names by its handle.
    Texture(Texture),
    /// Items drawn only inside a shape.
    Clip(Clip),
    /// Items drawn through an affine transform.
    Transform(Transform),
    /// Items drawn together, then laid over what is below at one opacity.
    Opacity(Opacity),
    /// Items that are a layer of their own: a subsurface where the display
    /// can make one.
    Layer(Layer),
    /// Another node's fragment, drawn here with its origin at a whole
    /// device pixel.
    Node(Reference),
}

/// A node's number, which its fragment is held by: the runtime's own, and
/// nothing else in the scene's eyes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Node(pub u32);

impl Node {
    /// The node's fragment drawn with its origin at `x` across and `y`
    /// down, in whole device pixels.
    #[must_use]
    pub const fn at(self, x: i32, y: i32) -> Reference {
        Reference { node: self, x, y }
    }
}

/// Another node's fragment drawn by reference, placed by the fragment that
/// draws it: the node's fragment is in the node's own coordinates, and its
/// origin lands on `x`, `y` of the space around the reference. A whole
/// device pixel, so that a fragment's every edge stays on a device pixel
/// wherever it is placed. A row moved by an insertion above it, or a list
/// scrolled, is placed anew by the fragment that draws it, and its own
/// fragment is kept as it was (drawing §4 rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reference {
    /// Whose fragment.
    pub node: Node,
    /// Where its origin lies across, in whole device pixels.
    pub x: i32,
    /// Where its origin lies down, in whole device pixels.
    pub y: i32,
}

/// An area filled with one colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rectangle {
    /// Where.
    pub area: Area,
    /// In which colour.
    pub colour: Colour,
}

/// A rectangle with rounded corners filled with one colour: a card, a
/// button, an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoundedRectangle {
    /// Its shape.
    pub outline: Outline,
    /// In which colour.
    pub colour: Colour,
}

/// The width of each side of a border, in whole device pixels: its inner
/// edges are edges too, snapped as every edge is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Widths {
    /// The top side's.
    pub top: u32,
    /// The right side's.
    pub right: u32,
    /// The bottom side's.
    pub bottom: u32,
    /// The left side's.
    pub left: u32,
}

impl Widths {
    /// Every side `width` wide.
    #[must_use]
    pub const fn uniform(width: u32) -> Self {
        Self {
            top: width,
            right: width,
            bottom: width,
            left: width,
        }
    }
}

/// A band of one colour along the inside of an outline, its sides as wide
/// as their widths say and its corners following the outline's radii, as
/// CSS draws a solid border.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Border {
    outline: Outline,
    widths: Widths,
    colour: Colour,
}

impl Border {
    /// The border of `widths` inside `outline`, in `colour`.
    ///
    /// # Errors
    ///
    /// [`Fault::BorderWiderThanArea`] where the top and bottom widths
    /// together are more than the outline's height, or the left and right
    /// more than its width.
    pub fn new(outline: Outline, widths: Widths, colour: Colour) -> Result<Self, Fault> {
        let area = outline.area();
        if u64::from(widths.top) + u64::from(widths.bottom) > u64::from(area.height())
            || u64::from(widths.left) + u64::from(widths.right) > u64::from(area.width())
        {
            return Err(Fault::BorderWiderThanArea);
        }
        Ok(Self {
            outline,
            widths,
            colour,
        })
    }

    /// Its outer edge.
    #[must_use]
    pub const fn outline(self) -> Outline {
        self.outline
    }

    /// Its sides' widths.
    #[must_use]
    pub const fn widths(self) -> Widths {
        self.widths
    }

    /// Its colour.
    #[must_use]
    pub const fn colour(self) -> Colour {
        self.colour
    }
}

/// A box's shadow as CSS's `box-shadow` casts it (CSS Backgrounds and
/// Borders Level 3 §7.1), and GTK after it: the outline moved by the offset
/// and grown by the spread, blurred by a Gaussian whose standard deviation
/// is half the blur. An outset shadow is drawn outside the outline alone,
/// an inset one inside it alone, as a hole of that shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Shadow {
    /// The box that casts it.
    pub outline: Outline,
    /// The shadow's colour.
    pub colour: Colour,
    /// How far it falls across, in whole device pixels.
    pub x: i32,
    /// How far it falls down, in whole device pixels.
    pub y: i32,
    /// How far it grows past the outline before the blur, in whole device
    /// pixels: shrinks it where below nought.
    pub spread: i32,
    /// The blur's radius, in sixty-fourths of a device pixel.
    pub blur: u32,
    /// Whether it falls inside the box rather than outside it.
    pub inset: bool,
}

/// What a run's masks are, and so which part of the atlas holds them: the
/// atlas's key of a mask is its kind with the mask's own key and the
/// quarter pixel it begins at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MaskKind {
    /// Glyphs of one face at one size, each mask's key its glyph.
    Glyph {
        /// The face, by its number in the program's table of faces.
        face: u32,
        /// The size, its em in sixty-fourths of a device pixel.
        size: u32,
    },
    /// Symbolic icons at one size, each mask's key the icon's number in
    /// the icon pack.
    Icon {
        /// The icon's side in whole device pixels.
        size: u32,
    },
    /// Paths filled at device size, each mask's key the path's number in
    /// the program's table of them.
    Path,
}

/// One mask of a run, where it is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mask {
    /// Which, within the run's kind.
    pub key: u32,
    /// Where its origin lies across, in quarters of a device pixel: its
    /// pixel is the quotient by four, the atlas's quarter the remainder.
    pub x: i32,
    /// Where its origin lies down, in whole device pixels.
    pub y: i32,
}

/// Masks of one kind in one colour: a line of text, an icon, a filled
/// path. The renderer recolours each from the atlas, which holds coverage
/// alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MaskRun {
    /// What the masks are.
    pub kind: MaskKind,
    /// Their colour.
    pub colour: Colour,
    /// The masks, in the order they are drawn.
    pub masks: Vec<Mask>,
}

/// Where a texture's pixels are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TextureKind {
    /// A picture in sealed memory, as the decode helper hands one over.
    Picture,
    /// A DMA-BUF: a camera's or a video's frame.
    DmaBuffer,
    /// A tile of a document's page, drawn by `atomos-paint`.
    Tile,
}

/// A texture by its handle: its kind and the number the runtime gave it.
/// The pixels themselves never travel in a scene: they are the runtime's
/// and the renderer's, handed over beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TextureHandle {
    /// Where its pixels are held.
    pub kind: TextureKind,
    /// Its number among textures of its kind.
    pub number: u32,
}

/// A texture drawn over an area, scaled to it whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Texture {
    /// Which.
    pub handle: TextureHandle,
    /// Where.
    pub area: Area,
}

/// The shape a clip lets items through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClipShape {
    /// A rectangle, which the renderer clips by its scissor.
    Rectangle(Area),
    /// A rectangle with rounded corners: an avatar, a card's picture.
    RoundedRectangle(Outline),
}

/// Items drawn only where they fall inside a shape, which lies within
/// every clip around it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Clip {
    /// The shape.
    pub shape: ClipShape,
    /// What it clips.
    pub items: Vec<Item>,
}

/// Items drawn through an affine transform, composed after every
/// transform around it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Transform {
    /// The transform.
    pub affine: crate::Affine,
    /// What it transforms.
    pub items: Vec<Item>,
}

/// Items drawn together, and the result laid over what is below at one
/// opacity: a fading popover, a dimmed page.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Opacity {
    /// The group's opacity: 255 is opaque, nought invisible.
    pub alpha: u8,
    /// What it holds.
    pub items: Vec<Item>,
}

/// Items that are a layer of their own: the boundary of a subsurface,
/// where a scrolled view or an animated part is drawn into a buffer of
/// its own and moved or faded by the compositor. Its items lie in the
/// space around it; its area is where the layer is and what it shows.
/// Whether the display makes a subsurface of it -- it cannot where a
/// transform turns or shears it -- is the display's: the renderer draws it
/// in place where it does not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Layer {
    /// The layer's number, the same from scene to scene as long as it is
    /// the same layer, and held by one layer of a scene alone.
    pub key: u32,
    /// Where it is, and what of its items it shows.
    pub area: Area,
    /// What it holds.
    pub items: Vec<Item>,
}

#[cfg(test)]
mod tests {
    use super::{Border, Widths};
    use crate::{Area, Colour, Fault, Outline, Radii};

    /// A 10 by 6 outline with square corners.
    fn outline() -> Outline {
        Outline::new(Area::new(0, 0, 10, 6).expect("ordered"), Radii::uniform(0))
    }

    /// Verifies: REQ-SCENE-1. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_border_fits_its_outline_up_to_filling_it() {
        let colour = Colour::straight(0xd8, 0xd8, 0xdc, 255);
        let filled = Border::new(
            outline(),
            Widths {
                top: 3,
                right: 5,
                bottom: 3,
                left: 5,
            },
            colour,
        )
        .expect("as wide as the outline");
        assert_eq!(
            (filled.outline(), filled.widths(), filled.colour()),
            (
                outline(),
                Widths {
                    top: 3,
                    right: 5,
                    bottom: 3,
                    left: 5
                },
                colour
            )
        );
        assert_eq!(
            Widths::uniform(2),
            Widths {
                top: 2,
                right: 2,
                bottom: 2,
                left: 2
            }
        );
        for widths in [
            Widths {
                top: 4,
                bottom: 3,
                ..Widths::default()
            },
            Widths {
                left: 6,
                right: 5,
                ..Widths::default()
            },
            Widths {
                top: u32::MAX,
                bottom: u32::MAX,
                ..Widths::default()
            },
        ] {
            assert_eq!(
                Border::new(outline(), widths, colour),
                Err(Fault::BorderWiderThanArea)
            );
        }
    }
}
