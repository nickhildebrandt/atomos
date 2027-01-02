// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a document's rasteriser, a
//! request, the items a test draws, a font whose glyphs are boxes, a
//! raster of given samples and an image source of it, and the pixels of a
//! tile.

#![allow(
    dead_code,
    reason = "each test target uses the part of the helpers it needs"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_budget::{Budget, Limits, Stop, Store};
use atomos_error::said;
use atomos_paint::kurbo::{Affine, BezPath, Rect, Shape as _};
use atomos_paint::list::colour::Colour;
use atomos_paint::list::glyph::Font;
use atomos_paint::list::image::Source;
use atomos_paint::list::paint::Paint;
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Blend, DisplayList, FillRule, Group, Item, Kind, Provenance};
use atomos_paint::raster::{Precision, Rasteriser, Region, Request};
use atomos_raster::{Alpha, Channels, Form, Layout, Raster, Sample};

/// A rasteriser of a document whose budget has `bytes` bytes and ample
/// work, with its store.
pub(crate) fn rasteriser(bytes: u64) -> Rasteriser {
    let budget = Budget::new(Limits {
        bytes,
        work: 1 << 40,
    });
    Rasteriser::new(budget.clone(), Store::new(&budget))
}

/// A rasteriser of a document with room enough for any test.
pub(crate) fn ample() -> Rasteriser {
    rasteriser(1 << 31)
}

/// A request for `region` of a list in device pixels, over white.
pub(crate) fn request(x: i32, y: i32, width: u32, height: u32) -> Request {
    Request {
        transform: Affine::IDENTITY,
        region: Region {
            x,
            y,
            width,
            height,
        },
        background: [1.0, 1.0, 1.0, 1.0],
        precision: Precision::Eight,
    }
}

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

/// The tile of `region` of `list`, drawn whole.
pub(crate) fn drawn(list: &DisplayList, request: &Request) -> Vec<u8> {
    match ample().draw(list, request) {
        Ok(tile) => tile.pixels,
        Err(stop) => panic!("stopped: {}", said(&stop)),
    }
}

/// A font whose every glyph is a box with a counter, but for glyph 0,
/// which has no outline, glyph 8, whose outline is empty, and glyph 9,
/// whose outline runs a thousand ems; it counts the outlines it is asked
/// for.
#[derive(Debug, Default)]
pub(crate) struct Boxes {
    /// How many outlines were asked for.
    pub(crate) asked: AtomicUsize,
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

/// The raster of `width` by `height` pixels of interleaved `channels`,
/// each sample `sample`, its alpha straight where the channels have one,
/// of `colour`, `bytes` its rows without padding.
pub(crate) fn raster(
    (width, height): (u32, u32),
    channels: Channels,
    sample: Sample,
    colour: atomos_raster::Colour,
    bytes: Vec<u8>,
) -> Raster<'static> {
    let form = Form {
        width,
        height,
        layout: Layout::Interleaved(channels),
        sample,
        alpha: if channels.alpha().is_some() {
            Alpha::Straight
        } else {
            Alpha::None
        },
        colour,
    };
    Raster::packed(form, bytes).expect("the bytes hold the raster")
}

/// The raster of `width` by `height` pixels of interleaved `channels` of
/// eight bits in sRGB, as [`raster`] makes it.
pub(crate) fn srgb_raster(
    (width, height): (u32, u32),
    channels: Channels,
    bytes: Vec<u8>,
) -> Raster<'static> {
    raster(
        (width, height),
        channels,
        Sample::U8,
        atomos_raster::Colour::SRGB,
        bytes,
    )
}

/// An image source of given pixels, which decodes at its stored size
/// whatever it is asked, and counts its decodes.
#[derive(Debug)]
pub(crate) struct Pixels {
    /// Its identity in its document.
    pub(crate) identity: u64,
    /// The raster it decodes to: none for a source with nothing to draw.
    pub(crate) raster: Option<Raster<'static>>,
    /// The size it says it has, which a broken source may say wrongly.
    pub(crate) size: (u32, u32),
    /// How many decodes it was asked for.
    pub(crate) decodes: AtomicUsize,
}

impl Pixels {
    /// A source of `raster`, saying its size.
    pub(crate) fn new(identity: u64, raster: Raster<'static>) -> Arc<Self> {
        Arc::new(Self {
            identity,
            size: (raster.width(), raster.height()),
            raster: Some(raster),
            decodes: AtomicUsize::new(0),
        })
    }
}

impl Source for Pixels {
    fn identity(&self) -> u64 {
        self.identity
    }

    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn decoded(
        &self,
        _width: u32,
        _height: u32,
        budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop> {
        self.decodes.fetch_add(1, Ordering::SeqCst);
        budget.check()?;
        Ok(self.raster.clone())
    }
}

/// A store of an ample budget, for colours converted outside a
/// rasteriser.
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
