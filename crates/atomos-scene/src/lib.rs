// SPDX-License-Identifier: Apache-2.0

//! The user interface's drawing primitives as one closed, serialisable type
//! (decision 0393; roadmap M22.473): what a window draws, handed from the
//! runtime to the renderer, and one day from an application to a confined
//! drawing service.
//!
//! # The closed set
//!
//! A [`Scene`] draws with eleven kinds of [`Item`] and with nothing else:
//!
//! - six primitives: a [`Rectangle`], a [`RoundedRectangle`] with a radius
//!   for each corner, a [`Border`] with a width for each side, a box's
//!   [`Shadow`] (offset, blur, spread, inset), a [`MaskRun`] of glyphs,
//!   symbolic icons or paths from the atlas by their keys, and a
//!   [`Texture`] by its handle -- a picture in sealed memory, a DMA-BUF, a
//!   document's tile;
//! - four groups around items: a [`Clip`] to a rectangle or a rounded one,
//!   a [`Transform`] by an [`Affine`] transform, an [`Opacity`] group, and
//!   a [`Layer`], the boundary of a subsurface for a scrolled view or an
//!   animated part;
//! - and a [`Node`]'s fragment, drawn by [`Reference`] at a whole device
//!   pixel.
//!
//! The set is small and closed because it bounds the renderer: a fixed
//! fragment program per kind of primitive, written by hand and never
//! generated per widget, so that the shaders a start compiles are the same
//! few whatever an application draws -- Impeller's lesson (drawing §2.3:
//! three programs drew a whole libadwaita-like window, where GSK on
//! llvmpipe spent 1.3 s compiling its shaders). A new kind is a change of
//! this crate, argued against the program it costs. There are no trait
//! objects and no callbacks: a scene is data. PDF's open imaging model --
//! soft masks, knockout groups, shadings -- stays `atomos-paint`'s, and a
//! document reaches a window as textures of its tiles (decision 0254;
//! design C8).
//!
//! # Device pixels, snapped
//!
//! A view lays out in logical units, and a scene holds whole device pixels
//! at its scale: `atomos-display-scale`'s `Scale`, in 120ths from 1 to 4
//! as `wp_fractional_scale_v1` gives it, the one type of a scale in atomos
//! and the one home of its rounding (decision 0341). Every edge -- of an
//! area, a border's sides, a clip, a texture, a layer -- is snapped to the
//! nearest device pixel when the scene is built, edge by edge
//! ([`Area::snapped`]), so that two areas that meet in logical units meet
//! in device pixels at every scale, with no seam and no overlap (drawing
//! §3.8); a half rounds away from nought, as the compositor rounds.
//! Corners' radii and a shadow's blur are curves, not edges, and are held
//! in sixty-fourths of a device pixel; a mask is placed at a quarter pixel
//! across and a whole pixel down, as GSK places glyphs -- each snapped by
//! the scale's `physical_in_parts`. Every number is a whole number, so
//! that a scene is equal to itself, its writing is exact, and nothing in
//! it is "not a number". Colours are sRGB with premultiplied alpha.
//!
//! # Fragments
//!
//! A scene is the [`Fragment`]s of its nodes, each with its bounds, drawn
//! from the root's: a fragment draws its children's fragments by
//! reference ([`Item::Node`]), so that the runtime draws a node whose
//! paint changed again alone and [`Scene::insert`]s its fragment in place
//! of the old (drawing §4 rule 3), and a renderer passes over a fragment
//! whose bounds miss its damage, children and all. The references form a
//! tree: each node is drawn once at most, so drawing a scene takes as long
//! as its items and never more.
//!
//! # A node's own coordinates
//!
//! A fragment is in its node's own coordinates, and the reference that
//! draws it places its origin at a whole device pixel of the space around
//! it ([`Reference`]): so a scrolled list re-records the fragment that
//! holds the scroll alone, and a row inserted above others the list's
//! fragment and its own, never the rows it moves. The root's origin is
//! the window's.
//!
//! A node's origin is snapped as an edge is, and its fragment holds every
//! edge snapped where it lies in the window, less that origin
//! ([`Area::translated`]); the reference places the child at its origin
//! less its parent's. The origins taken away and added back cancel along
//! every path from the root, so every edge lands on the device pixel a
//! fragment in the window's coordinates gave it -- with no seam between
//! two nodes that meet, at every scale and by any rounding. A whole offset
//! rather than a [`Transform`] around the reference: it cannot place a
//! fragment between two pixels, and a reference costs its node and two
//! small numbers.
//!
//! A fragment so recorded holds the same edges wherever its node moves by
//! whole device pixels, but for one case its rounding makes: a half is
//! rounded away from nought, so an edge -- or the node's origin -- on a
//! half pixel rounds the other way once it crosses the window's left or
//! top edge, as it does in the window's coordinates, and a node so moved
//! is recorded again to land where they put it. A move by part of a
//! pixel, which only a fractional scale makes, records a node again.
//!
//! # What changed
//!
//! The scene says what changed, so that no consumer compares fragments:
//! [`Scene::changes`] are the nodes of the open frame whose fragments
//! differ from what they were as it began, each with its fragment then and
//! now -- an insertion equal to what it replaces is no change, nor is a
//! fragment put back as the frame began. [`Scene::next_frame`] closes the
//! frame once it is drawn. A node's [`Scene::revision`] is the frame its
//! fragment took its content in, so that a renderer keeps what it made of
//! a fragment by node and revision. A frame keeps the fragments it began
//! with until it closes, at most a scene's worth beside the scene. A
//! renderer's damage is the bounds, before and after, of each change none
//! of whose nodes above changed, where the node lies now; a change the
//! root no longer reaches is passed over. A fragment draws nothing past
//! its bounds, its children included, and a node none of whose nodes
//! above changed lies where it lay as the frame began.
//!
//! # The serial form
//!
//! [`write`](fn@write) writes a scene and [`read`] reads it, both here, so
//! that a later drawing service reads the very form the applications
//! write. A number is written in LEB128 in its fewest bytes, a signed one
//! zigzagged first (0, -1, 1, -2 as 0, 1, 2, 3), by `atomos-leb128`, the
//! one writer and reader of that encoding; a colour as its four
//! bytes; a scale as its 120ths, from 120 to 480. In order:
//!
//! ```text
//! scene     = scale root count fragment*          (count fragments)
//! fragment  = node area items
//! items     = count item*
//! area      = left top width height               (signed, signed, unsigned, unsigned)
//! outline   = area radius radius radius radius    (clockwise from the top left)
//! item      = 0 area colour                       a rectangle
//!           | 1 outline colour                    a rounded rectangle
//!           | 2 outline top right bottom left colour     a border
//!           | 3 outline colour x y spread blur inset     a shadow (inset: 0 or 1)
//!           | 4 kind colour count (key dx dy)*    a run of masks
//!           | 5 texture-kind number area          a texture (0 picture, 1 DMA-BUF, 2 tile)
//!           | 6 (0 area | 1 outline) items        a clip
//!           | 7 xx yx xy yy x y items             a transform
//!           | 8 alpha items                       an opacity group (alpha: a byte)
//!           | 9 key area items                    a layer
//!           | 10 node x y                         a node's fragment, its origin at x, y (signed)
//! kind      = 0 face size | 1 size | 2            glyphs, icons, paths
//! ```
//!
//! A mask's place is written as its step from the place before it, from
//! nought for a run's first, so that a line of text costs three or four
//! bytes a glyph; a step between two 32-bit places is a number of at most
//! 33 bits, zigzagged, and a wider one is refused. The fragments stand in
//! one order, each node's children before it in the order it draws them,
//! from the root, then the nodes no fragment draws by their numbers: so a
//! reader inserts each into a scene that holds everything it draws. The
//! form is canonical: [`read`] takes exactly what [`write`](fn@write)
//! writes -- every number in its fewest bytes, every radius fitted, every
//! colour premultiplied, the fragments in their order -- so that bytes
//! read are written back as the same bytes. It is bounded
//! by [`MOST_DEPTH`], [`MOST_FRAGMENTS`], [`MOST_ITEMS`] and [`MOST_MASKS`],
//! checked as it is read, and holds no version: atomos keeps no
//! compatibility before 1.0 (decision 0082).
//!
//! # An example
//!
//! A row with a line of text, in its own coordinates, drawn on a card by
//! a list's fragment, and then scrolled:
//!
//! ```
//! use atomos_display_scale::Scale;
//! use atomos_scene::{
//!     Area, Colour, Fragment, Item, Mask, MaskKind, MaskRun, Node, Outline, Radii,
//!     RoundedRectangle, Scene, read, write,
//! };
//!
//! let scale = Scale::from_120ths(150).ok_or("a scale")?;
//! // A place or a length in whole pixels (1), quarters (4) or 64ths (64).
//! let parts = |logical, parts| scale.physical_in_parts(logical, parts).ok_or("too far");
//! let length = |logical| u32::try_from(parts(logical, 64)?).map_err(|_| "below nought");
//! let card = Area::snapped(scale, 12.0, 12.0, 788.0, 72.0)?;
//! // The row's origin is snapped as an edge is; its drawing is in the
//! // window's pixels less it.
//! let (x, y) = (parts(12.0, 1)?, parts(12.0, 1)?);
//! let title = Item::Masks(MaskRun {
//!     kind: MaskKind::Glyph { face: 0, size: length(14.67)? },
//!     colour: Colour::straight(0x1e, 0x1e, 0x22, 255),
//!     masks: vec![
//!         Mask { key: 53, x: parts(24.0, 4)? - 4 * x, y: parts(38.0, 1)? - y },
//!         Mask { key: 82, x: parts(33.5, 4)? - 4 * x, y: parts(38.0, 1)? - y },
//!     ],
//! });
//! let row = Fragment::new(card.translated(-x, -y)?, vec![title])?;
//! // The list draws within the window, wherever it places the row.
//! let window = Area::snapped(scale, 0.0, 0.0, 800.0, 600.0)?;
//! let list = |scrolled: i32| {
//!     Fragment::new(
//!         window,
//!         vec![
//!             Item::RoundedRectangle(RoundedRectangle {
//!                 outline: Outline::new(card, Radii::uniform(length(12.0)?)),
//!                 colour: Colour::straight(255, 255, 255, 255),
//!             }),
//!             Item::Node(Node(2).at(x, y - scrolled)),
//!         ],
//!     )
//!     .map_err(|_| "a fragment")
//! };
//! let mut scene = Scene::new(scale, Node(1));
//! scene.insert(Node(2), row)?;
//! scene.insert(Node(1), list(0)?)?;
//! assert_eq!(read(&write(&scene))?, scene);
//! scene.next_frame();
//! // Scrolled by four device pixels: the list places its row anew, and the
//! // row keeps its fragment and its revision.
//! scene.insert(Node(1), list(4)?)?;
//! let changed: Vec<Node> = scene.changes().map(|change| change.node).collect();
//! assert_eq!(changed, [Node(1)]);
//! assert_eq!((scene.revision(Node(1)), scene.revision(Node(2))), (Some(1), Some(0)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod colour;
mod error;
mod geometry;
mod item;
mod read;
mod scene;
mod write;

pub use colour::Colour;
pub use error::{Error, Fault};
pub use geometry::{Affine, Area, Outline, Radii};
pub use item::{
    Border, Clip, ClipShape, Item, Layer, Mask, MaskKind, MaskRun, Node, Opacity, Rectangle,
    Reference, RoundedRectangle, Shadow, Texture, TextureHandle, TextureKind, Transform, Widths,
};
pub use read::read;
pub use scene::{
    Change, Fragment, MOST_DEPTH, MOST_FRAGMENTS, MOST_ITEMS, MOST_MASKS, Scene, Totals,
};
pub use write::write;
