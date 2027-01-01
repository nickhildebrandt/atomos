// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: the items a test draws, a
//! font whose glyphs are boxes, an image source of given pixels, and the
//! pixels of a tile; and the scenes the tests draw, frozen as the removed
//! rasteriser drew them ([`frozen`]).

#![allow(
    dead_code,
    reason = "each test target uses the part of the helpers it needs"
)]

pub(crate) mod frozen;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_budget::{Budget, Limits, Stop, Store};
use atomos_geometry::{Affine, BezPath, Rect, Shape as _};
use atomos_paint::list::colour::Colour;
use atomos_paint::list::glyph::Font;
use atomos_paint::list::image::Source;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Blend, DisplayList, FillRule, Group, Item, Kind, Provenance};
use atomos_resample::Raster;

/// A list of `items`.
pub(crate) fn list(items: Vec<Item>) -> DisplayList {
    DisplayList { items }
}

/// An item of `kind` from the source `source`.
pub(crate) fn item(kind: Kind, source: u64) -> Item {
    Item {
        kind,
        provenance: Provenance {
            source,
            bytes: source..source + 1,
            tag: 0,
        },
    }
}

/// An opaque colour of sRGB.
pub(crate) fn rgb(red: f32, green: f32, blue: f32) -> Colour {
    Colour::rgb(red, green, blue)
}

/// A colour of sRGB with `alpha`.
pub(crate) fn rgba(red: f32, green: f32, blue: f32, alpha: f32) -> Colour {
    Colour {
        alpha,
        ..Colour::rgb(red, green, blue)
    }
}

/// `rect` filled with `colour`.
pub(crate) fn filled(rect: Rect, colour: Colour) -> Item {
    item(
        Kind::Fill {
            path: rect.to_path(0.1),
            rule: FillRule::NonZero,
            paint: Paint::Solid(colour),
            transform: Affine::IDENTITY,
        },
        0,
    )
}

/// `path` stroked with `stroke` and `colour`.
pub(crate) fn stroked(path: BezPath, stroke: Stroke, colour: Colour) -> Item {
    item(
        Kind::Stroke {
            path,
            stroke,
            paint: Paint::Solid(colour),
            transform: Affine::IDENTITY,
        },
        0,
    )
}

/// A group of `items` with `blend`, isolated or not, a knockout group or
/// not, opaque and unmasked.
pub(crate) fn group(items: Vec<Item>, blend: Blend, isolated: bool, knockout: bool) -> Group {
    Group {
        items,
        blend,
        opacity: 1.0,
        mask: None,
        isolated,
        knockout,
        space: None,
    }
}

/// The pixel at `(x, y)` of a tile of `width`: premultiplied RGBA.
pub(crate) fn pixel(pixels: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let at = ((y * width + x) * 4) as usize;
    [pixels[at], pixels[at + 1], pixels[at + 2], pixels[at + 3]]
}

/// A font whose every glyph is a box with a counter, but for glyph 0,
/// which has no outline, glyph 8, whose outline is empty, and glyph 9,
/// whose outline runs a thousand ems; it counts the outlines it is asked
/// for.
#[derive(Default)]
pub(crate) struct Boxes {
    /// How many outlines were asked for.
    pub(crate) asked: AtomicUsize,
}

impl fmt::Debug for Boxes {
    /// Its name alone: how many outlines it was asked for is no part of a
    /// frozen scene's list ([`frozen`]).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Boxes").finish_non_exhaustive()
    }
}

impl Font for Boxes {
    fn identity(&self) -> u64 {
        7
    }

    fn outline(&self, glyph: u32) -> Option<BezPath> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match glyph {
            0 => None,
            8 => Some(BezPath::new()),
            9 => Some(Rect::new(0.0, 0.0, 1000.0, 1.0).to_path(0.01)),
            _ => {
                // A box with a hole: the counter of an "o".
                let mut path = Rect::new(0.05, 0.05, 0.6, 0.75).to_path(0.01);
                path.extend(
                    Rect::new(0.2, 0.2, 0.45, 0.6)
                        .to_path(0.01)
                        .reverse_subpaths(),
                );
                Some(path)
            }
        }
    }
}

/// An image source of given pixels, which decodes at its stored size
/// whatever it is asked.
pub(crate) struct Pixels {
    /// Its identity in its document.
    pub(crate) identity: u64,
    /// The raster it decodes to.
    pub(crate) raster: Raster,
    /// The size it says it has, which a broken source may say wrongly.
    pub(crate) size: (u32, u32),
}

impl Pixels {
    /// A source of `raster`, saying its size.
    pub(crate) fn new(identity: u64, raster: Raster) -> Arc<Self> {
        Arc::new(Self {
            identity,
            size: (raster.width, raster.height),
            raster,
        })
    }
}

impl fmt::Debug for Pixels {
    /// Its identity, its size and its raster, the raster's samples in
    /// lines of 32 bytes in hexadecimal, as the frozen scenes' lists were
    /// written ([`frozen`]).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let samples: Vec<String> = self
            .raster
            .pixels
            .chunks(32)
            .map(atomos_hexadecimal::encode)
            .collect();
        formatter
            .debug_struct("Pixels")
            .field("identity", &self.identity)
            .field("size", &self.size)
            .field("width", &self.raster.width)
            .field("height", &self.raster.height)
            .field("layout", &self.raster.layout)
            .field("samples", &samples)
            .finish_non_exhaustive()
    }
}

impl Source for Pixels {
    fn identity(&self) -> u64 {
        self.identity
    }

    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn decoded(&self, _width: u32, _height: u32, budget: &Budget) -> Result<Raster, Stop> {
        budget.check()?;
        Ok(self.raster.clone())
    }
}

/// A store of an ample budget, for the colours a test converts.
pub(crate) fn transforms() -> Arc<Store> {
    Store::new(&Budget::new(Limits {
        bytes: 1 << 30,
        work: 1 << 20,
    }))
}

/// The transform of the unit square onto `rect`, the image's first row
/// at the rectangle's top.
pub(crate) fn onto(rect: Rect) -> Affine {
    Affine::new([rect.width(), 0.0, 0.0, rect.height(), rect.x0, rect.y0])
}
