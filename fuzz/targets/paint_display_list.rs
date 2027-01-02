// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PAINT-5.
//!
//! A display list as atomos-paint holds it (decision 0254 §2, amended by
//! decision 0423): the input read as a list -- fills, strokes with any pen
//! and dash, images whose sources give pixels too few or too many, glyph
//! runs, clips, groups of every blend mode with soft masks and transfers,
//! gradients, shadings, patterns within patterns, colours of every kind of
//! space, coordinates not finite among them. The list is read, said and
//! bounded, never drawn: nothing draws a list on the processor any more,
//! and the target becomes the tile programs' encoder's with 01-tileprogram.
//! Its bounds, where it has any, are a rectangle of finite coordinates
//! holding every item's; nothing panics.
//!
//! Checksums: none.

use std::sync::Arc;

use atomos_budget::{Budget, Stop};
use atomos_geometry::{Affine, BezPath, Cap, Join, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace, Mapping};
use atomos_paint::list::glyph::{Font, Glyph, GlyphRun, Rendering};
use atomos_paint::list::image::{Image, Source};
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint, Pattern, Shading};
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{
    Blend, DisplayList, FillRule, Group, Item, Kind, MaskKind, Provenance, SoftMask, Transfer,
};
use atomos_raster::{Alpha, Channels, Form, Layout, Raster, Sample};

/// The deepest the list nests: groups, clips, masks and pattern cells.
const DEPTH: usize = 4;

/// The most items a list of a level holds.
const ITEMS: u8 = 4;

/// The input, read a byte at a time; nought once it is spent.
struct Input<'a> {
    bytes: &'a [u8],
}

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        match self.bytes.split_first() {
            Some((&byte, rest)) => {
                self.bytes = rest;
                byte
            }
            None => 0,
        }
    }

    fn flag(&mut self) -> bool {
        self.byte() & 1 == 1
    }

    /// A coordinate of the page, now and then one not finite, nought, or
    /// far beyond any device.
    fn coordinate(&mut self) -> f64 {
        match self.byte() {
            255 => f64::NAN,
            254 => f64::INFINITY,
            253 => -1.0e12,
            252 => 1.0e12,
            byte => f64::from(byte) - 64.0,
        }
    }

    /// A share from nought to one, now and then beyond either.
    fn share(&mut self) -> f32 {
        match self.byte() {
            255 => f32::NAN,
            254 => -0.5,
            253 => 2.0,
            byte => f32::from(byte) / 252.0,
        }
    }

    fn point(&mut self) -> Point {
        Point::new(self.coordinate(), self.coordinate())
    }

    fn transform(&mut self) -> Affine {
        match self.byte() % 4 {
            0 => Affine::IDENTITY,
            1 => Affine::translate((self.coordinate(), self.coordinate())),
            2 => Affine::scale_non_uniform(self.coordinate() / 16.0, self.coordinate() / 16.0),
            _ => Affine::new([
                self.coordinate() / 32.0,
                self.coordinate() / 32.0,
                self.coordinate() / 32.0,
                self.coordinate() / 32.0,
                self.coordinate(),
                self.coordinate(),
            ]),
        }
    }

    fn path(&mut self) -> BezPath {
        let mut path = BezPath::new();
        path.move_to(self.point());
        for _ in 0..self.byte() % 6 {
            match self.byte() % 5 {
                0 => path.line_to(self.point()),
                1 => path.quad_to(self.point(), self.point()),
                2 => path.curve_to(self.point(), self.point(), self.point()),
                3 => path.close_path(),
                _ => path.move_to(self.point()),
            }
        }
        path
    }

    fn rule(&mut self) -> FillRule {
        if self.flag() {
            FillRule::EvenOdd
        } else {
            FillRule::NonZero
        }
    }

    fn space(&mut self) -> ColourSpace {
        match self.byte() % 5 {
            0 => ColourSpace::Grey,
            1 => ColourSpace::Rgb,
            2 => ColourSpace::Cmyk,
            3 => ColourSpace::Mapped(Arc::new(Tint { onto: None })),
            // A mapping into a mapping into ... deeper than any of PDF's.
            _ => ColourSpace::Mapped(Arc::new(Tint {
                onto: Some(Arc::new(Tint { onto: None })),
            })),
        }
    }

    fn colour(&mut self) -> Colour {
        let space = self.space();
        // As many components as the space has, or one fewer or more.
        let count = (space.components() + usize::from(self.byte() % 3)).saturating_sub(1);
        let components = (0..count).map(|_| self.share()).collect::<Arc<[f32]>>();
        Colour {
            space,
            components,
            alpha: self.share(),
        }
    }

    fn stroke(&mut self) -> Stroke {
        let join = [Join::Miter, Join::Round, Join::Bevel][usize::from(self.byte() % 3)];
        let cap = [Cap::Butt, Cap::Round, Cap::Square][usize::from(self.byte() % 3)];
        let dash = self.flag().then(|| {
            let lengths = (0..self.byte() % 4)
                .map(|_| self.coordinate() / 8.0)
                .collect();
            (lengths, self.coordinate())
        });
        Stroke {
            width: self.coordinate() / 8.0,
            join,
            cap,
            miter_limit: self.coordinate() / 8.0,
            dash,
        }
    }

    fn paint(&mut self, depth: usize) -> Paint {
        match self.byte() % 4 {
            0 | 1 if depth < DEPTH => self.gradient_or_shading(),
            2 if depth < DEPTH => {
                let cell = self.list(depth + 1);
                Paint::Pattern(Arc::new(Pattern {
                    cell,
                    bounds: Rect::from_points(self.point(), self.point()),
                    step: (self.coordinate() / 4.0, self.coordinate() / 4.0),
                    transform: self.transform(),
                }))
            }
            _ => Paint::Solid(self.colour()),
        }
    }

    fn gradient_or_shading(&mut self) -> Paint {
        if self.flag() {
            return Paint::Shading(Arc::new(Bands {
                colour: self.colour(),
                width: self.coordinate(),
                bounds: self
                    .flag()
                    .then(|| Rect::from_points(self.point(), self.point())),
            }));
        }
        let geometry = if self.flag() {
            Geometry::Linear {
                start: self.point(),
                end: self.point(),
            }
        } else {
            Geometry::Radial {
                start: self.point(),
                start_radius: self.share() * 64.0,
                end: self.point(),
                end_radius: self.share() * 64.0,
            }
        };
        let stops = (0..self.byte() % 4)
            .map(|_| (self.share(), self.colour()))
            .collect();
        let extend = [Extend::Pad, Extend::Repeat, Extend::Reflect][usize::from(self.byte() % 3)];
        Paint::Gradient(Gradient {
            geometry,
            stops,
            extend,
            transform: self.transform(),
        })
    }

    fn mask(&mut self, depth: usize) -> Option<SoftMask> {
        self.flag().then(|| SoftMask {
            kind: if self.flag() {
                MaskKind::Luminosity
            } else {
                MaskKind::Alpha
            },
            group: Arc::new(self.list(depth + 1)),
            backdrop: self.flag().then(|| self.colour()),
            transfer: if self.flag() {
                Transfer::Table((0..self.byte() % 4).map(|_| self.share()).collect())
            } else {
                Transfer::Identity
            },
        })
    }

    fn image(&mut self, depth: usize) -> Image {
        let width = u32::from(self.byte() % 9);
        let height = u32::from(self.byte() % 9);
        // Grey or RGB, with an alpha or without, of eight bits or sixteen,
        // in sRGB or saying no colour of its own.
        let pick = usize::from(self.byte());
        let channels = [
            Channels::Grey,
            Channels::GreyAlpha,
            Channels::Rgb,
            Channels::Rgba,
        ][pick % 4];
        let sample = if pick / 4 % 2 == 0 {
            Sample::U8
        } else {
            Sample::U16_WHOLE
        };
        let colour = if pick / 8 % 2 == 0 {
            atomos_raster::Colour::SRGB
        } else {
            atomos_raster::Colour::Unstated
        };
        // The pixels the raster's size and layout make, or one byte fewer:
        // a raster of no pixel, or short of its size, is none, and its
        // source has nothing to draw.
        let length = (width * height) as usize * channels.count() * sample.bytes();
        let length = length.saturating_sub(usize::from(self.byte() % 2));
        let pixels: Vec<u8> = (0..length).map(|_| self.byte()).collect();
        let identity = u64::from(self.byte());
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
        Image {
            source: Arc::new(Pixels {
                identity,
                size: (width, height),
                raster: Raster::packed(form, pixels).ok(),
            }),
            space: self.space(),
            transform: self.transform(),
            interpolate: self.flag(),
            stencil: self.flag().then(|| self.paint(depth)),
        }
    }

    fn glyphs(&mut self, depth: usize) -> GlyphRun {
        let outlines = (0..self.byte() % 3).map(|_| self.path()).collect();
        let glyphs = (0..self.byte() % 4)
            .map(|_| Glyph {
                id: u32::from(self.byte() % 4),
                transform: self.transform(),
                text: Arc::from(""),
                bounds: Rect::from_points(self.point(), self.point()),
            })
            .collect();
        let fill = self.flag().then(|| self.paint(depth));
        let stroke = self.flag().then(|| (self.stroke(), self.paint(depth)));
        GlyphRun {
            font: Arc::new(Outlines { outlines }),
            glyphs,
            rendering: Rendering { fill, stroke },
        }
    }

    fn item(&mut self, depth: usize) -> Item {
        let kind = match self.byte() % 6 {
            0 => Kind::Fill {
                path: self.path(),
                rule: self.rule(),
                paint: self.paint(depth),
                transform: self.transform(),
            },
            1 => Kind::Stroke {
                path: self.path(),
                stroke: self.stroke(),
                paint: self.paint(depth),
                transform: self.transform(),
            },
            2 => Kind::Image(self.image(depth)),
            3 => Kind::Glyphs(self.glyphs(depth)),
            4 if depth < DEPTH => Kind::Clip {
                path: self.path(),
                rule: self.rule(),
                transform: self.transform(),
                items: self.list(depth + 1).items,
            },
            _ if depth < DEPTH => Kind::Group(Group {
                items: self.list(depth + 1).items,
                blend: Blend::ALL[usize::from(self.byte()) % Blend::ALL.len()],
                opacity: self.share(),
                mask: self.mask(depth),
                isolated: self.flag(),
                knockout: self.flag(),
                space: None,
            }),
            _ => Kind::Fill {
                path: self.path(),
                rule: self.rule(),
                paint: Paint::Solid(self.colour()),
                transform: Affine::IDENTITY,
            },
        };
        let source = u64::from(self.byte());
        Item {
            kind,
            provenance: Provenance {
                source,
                bytes: source..source + 1,
                tag: 0,
            },
        }
    }

    fn list(&mut self, depth: usize) -> DisplayList {
        let count = self.byte() % (ITEMS + 1);
        DisplayList {
            items: (0..count).map(|_| self.item(depth)).collect(),
        }
    }
}

/// A producer's mapping: its one component as grey, or into another
/// mapping.
#[derive(Debug)]
struct Tint {
    onto: Option<Arc<Tint>>,
}

impl Mapping for Tint {
    fn components(&self) -> usize {
        1
    }

    fn mapped(&self, components: &[f32]) -> Colour {
        let value = components.first().copied().unwrap_or(0.0);
        let space = match &self.onto {
            Some(onto) => ColourSpace::Mapped(Arc::clone(onto) as Arc<dyn Mapping>),
            None => ColourSpace::Grey,
        };
        Colour {
            space,
            components: Arc::from([value]),
            alpha: 1.0,
        }
    }
}

/// A shading of one colour left of a line, none right of it.
#[derive(Debug)]
struct Bands {
    colour: Colour,
    width: f64,
    bounds: Option<Rect>,
}

impl Shading for Bands {
    fn colour(&self, point: Point) -> Option<Colour> {
        (point.x < self.width).then(|| self.colour.clone())
    }

    fn bounds(&self) -> Option<Rect> {
        self.bounds
    }
}

/// A font of the outlines the input gave, numbered from nought.
#[derive(Debug)]
struct Outlines {
    outlines: Vec<BezPath>,
}

impl Font for Outlines {
    fn identity(&self) -> u64 {
        1
    }

    fn outline(&self, glyph: u32) -> Option<BezPath> {
        self.outlines.get(glyph as usize).cloned()
    }
}

/// An image source that gives its raster at its stored size, whatever
/// is asked, or nothing to draw where its pixels made no raster.
#[derive(Debug)]
struct Pixels {
    identity: u64,
    size: (u32, u32),
    raster: Option<Raster<'static>>,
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

fn exercise(data: &[u8]) {
    let mut input = Input { bytes: data };
    let list = input.list(0);
    // Its record says it whole, whatever it holds.
    let _ = format!("{list:?}");
    let Some(bounds) = list.bounds() else {
        return;
    };
    assert!(
        [bounds.x0, bounds.y0, bounds.x1, bounds.y1]
            .iter()
            .all(|coordinate| coordinate.is_finite())
            && bounds.x0 <= bounds.x1
            && bounds.y0 <= bounds.y1,
        "a list's bounds are a rectangle: {bounds:?}"
    );
    for item in &list.items {
        if let Some(own) = item.bounds() {
            assert!(
                bounds.x0 <= own.x0
                    && bounds.y0 <= own.y0
                    && own.x1 <= bounds.x1
                    && own.y1 <= bounds.y1,
                "an item's bounds {own:?} lie within its list's {bounds:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
