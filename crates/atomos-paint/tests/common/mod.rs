// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: the items a test draws, a
//! font whose glyphs are boxes, a raster of given samples and an image
//! source of it, and the pixels of a tile; and the scenes the tests draw,
//! frozen as the removed rasteriser drew them ([`frozen`]).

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
use atomos_raster::{Alpha, Channels, Form, Raster, Sample};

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

/// A raster of `width` by `height` interleaved `channels` of `sample`, in
/// `colour`, its alpha straight where it has one, of `bytes`.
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
        layout: atomos_raster::Layout::Interleaved(channels),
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

/// The memory formats the frozen scenes' rasters were written in, as the
/// one resampler named them before atomos-raster described every raster:
/// grey or RGB, with alpha or without, of eight bits or sixteen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// Grey, eight bits.
    G8,
    /// Grey and alpha, eight bits.
    G8a8,
    /// RGB, eight bits.
    R8g8b8,
    /// RGBA, eight bits.
    R8g8b8a8,
    /// Grey, sixteen bits.
    G16,
    /// Grey and alpha, sixteen bits.
    G16a16,
    /// RGB, sixteen bits.
    R16g16b16,
    /// RGBA, sixteen bits.
    R16g16b16a16,
}

impl Layout {
    /// Its channels and its sample.
    fn parts(self) -> (Channels, Sample) {
        match self {
            Self::G8 => (Channels::Grey, Sample::U8),
            Self::G8a8 => (Channels::GreyAlpha, Sample::U8),
            Self::R8g8b8 => (Channels::Rgb, Sample::U8),
            Self::R8g8b8a8 => (Channels::Rgba, Sample::U8),
            Self::G16 => (Channels::Grey, Sample::U16_WHOLE),
            Self::G16a16 => (Channels::GreyAlpha, Sample::U16_WHOLE),
            Self::R16g16b16 => (Channels::Rgb, Sample::U16_WHOLE),
            Self::R16g16b16a16 => (Channels::Rgba, Sample::U16_WHOLE),
        }
    }
}

/// A raster of `width` by `height` in `layout`, in sRGB, of `bytes`.
pub(crate) fn raster_of(
    width: u32,
    height: u32,
    layout: Layout,
    bytes: Vec<u8>,
) -> Raster<'static> {
    let (channels, sample) = layout.parts();
    raster(
        (width, height),
        channels,
        sample,
        atomos_raster::Colour::SRGB,
        bytes,
    )
}

/// A raster of eight-bit `channels` in sRGB, of `bytes`.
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

/// The name of the pixels' memory format the frozen scenes' lists were
/// written with (`atomos_resample::Layout`'s, before atomos-raster): grey
/// or RGB, with alpha or without, of eight bits or sixteen.
fn layout_name(raster: &Raster<'_>) -> &'static str {
    let sixteen = raster.sample() != Sample::U8;
    let channels = match raster.layout() {
        atomos_raster::Layout::Interleaved(channels) => Some(channels),
        atomos_raster::Layout::Planar(_) => None,
    };
    match (channels, sixteen) {
        (Some(Channels::Grey), false) => "G8",
        (Some(Channels::GreyAlpha), false) => "G8a8",
        (Some(Channels::Rgba), false) => "R8g8b8a8",
        (Some(Channels::Grey), true) => "G16",
        (Some(Channels::GreyAlpha), true) => "G16a16",
        (Some(Channels::Rgb), true) => "R16g16b16",
        (Some(Channels::Rgba), true) => "R16g16b16a16",
        _ => "R8g8b8",
    }
}

/// An image source of given pixels, which decodes at its stored size
/// whatever it is asked.
pub(crate) struct Pixels {
    /// Its identity in its document.
    pub(crate) identity: u64,
    /// The raster it decodes to: none for a source with nothing to draw.
    pub(crate) raster: Option<Raster<'static>>,
    /// The size it says it has, which a broken source may say wrongly.
    pub(crate) size: (u32, u32),
}

impl Pixels {
    /// A source of `raster`, saying its size.
    pub(crate) fn new(identity: u64, raster: Raster<'static>) -> Arc<Self> {
        Arc::new(Self {
            identity,
            size: (raster.width(), raster.height()),
            raster: Some(raster),
        })
    }
}

impl fmt::Debug for Pixels {
    /// Its identity, its size and its raster, the raster's samples in
    /// lines of 32 bytes in hexadecimal, as the frozen scenes' lists were
    /// written ([`frozen`]): a source with nothing to draw as a raster of
    /// no pixels of eight-bit RGB.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self
            .raster
            .as_ref()
            .map_or(Vec::new(), Raster::packed_bytes);
        let samples: Vec<String> = bytes.chunks(32).map(atomos_hexadecimal::encode).collect();
        let (width, height, layout) = self.raster.as_ref().map_or((0, 0, "R8g8b8"), |raster| {
            (raster.width(), raster.height(), layout_name(raster))
        });
        formatter
            .debug_struct("Pixels")
            .field("identity", &self.identity)
            .field("size", &self.size)
            .field("width", &width)
            .field("height", &height)
            .field("layout", &format_args!("{layout}"))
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

    fn decoded(
        &self,
        _width: u32,
        _height: u32,
        budget: &Budget,
    ) -> Result<Option<Raster<'static>>, Stop> {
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
