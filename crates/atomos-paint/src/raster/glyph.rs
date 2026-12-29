// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro`: `hayro/src/glyph_cache.rs`; a glyph's coverage drawn once and reused, read and
//! rewritten, no line translated, its entries held in the document's one store.
//!
//! Glyphs drawn: filled from the glyph coverage cache where they stand
//! upright at a size it keeps, as outlines otherwise.
//!
//! **The cache** is an entry kind of the document's one store
//! (`EntryKind::GlyphCoverage`, decision 0254 §2), bounded by its budget,
//! never a cache of its own (upstream hayro's unbounded one, issue 1943,
//! is what it replaces). An entry is a glyph's coverage drawn by `vello_cpu`
//! itself -- no second rasteriser -- keyed by the font's identity, the
//! glyph, its size in quarter pixels to the em, which way each axis runs
//! and its sub-pixel offset in quarters of a pixel along each axis
//! (REQ-PAINT-6). A glyph is placed by its place in the device's space,
//! quantised to the quarter pixel, so the same glyph at the same place is
//! the same pixels whichever block or thread drew it first.

use std::any::Any;
use std::sync::Arc;

use atomos_budget::{Budget, EntryKind, Key, Stop};
use vello_cpu::kurbo::{Affine, BezPath, Rect, Shape as _};
use vello_cpu::peniko::{self, ImageQuality, ImageSampler};
use vello_cpu::{
    Image as Texture, ImageSource, Pixmap, RasterizerSettings, RenderContext, RenderSettings,
    Resources, Tint, TintMode,
};

use super::draw::{Painter, alpha_colour};
use crate::list::glyph::GlyphRun;
use crate::list::paint::Paint;

/// The quarters of a pixel a glyph's size and place are quantised to.
const QUARTERS: f64 = 4.0;

/// The largest em, in pixels, whose glyphs the cache keeps: larger ones
/// are drawn as outlines, which are as fast at that size.
const LARGEST_EM: f64 = 256.0;

/// A glyph's coverage: its pixels -- alpha alone, black -- and the place
/// of their top left corner from the glyph's quantised origin.
#[derive(Debug)]
struct Coverage {
    pixmap: Option<Arc<Pixmap>>,
    left: i64,
    top: i64,
}

/// Where a cached glyph stands: its key and its quantised place in whole
/// device pixels.
struct Placed {
    key: Key,
    scale: (f64, f64),
    offset: (f64, f64),
    pixel: (i64, i64),
}

/// Where the glyph `id` of the font `font`, whose outline has `bounds`,
/// stands when `to_device` takes its glyph space to the device's, if the
/// cache keeps it there: upright, its em no larger than [`LARGEST_EM`], as
/// tall as wide, its outline within twice the em of its origin.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "a size within the largest em and a place within the device's i64, by the checks"
)]
fn placed(font: u64, id: u32, to_device: Affine, bounds: Rect) -> Option<Placed> {
    let [across, shear_y, shear_x, down, x, y] = to_device.as_coeffs();
    let upright = shear_y == 0.0 && shear_x == 0.0;
    let square = (across.abs() - down.abs()).abs() <= f64::EPSILON * across.abs().max(1.0);
    let size = down.abs();
    let place_finite = x.is_finite() && y.is_finite() && x.abs() < 1e15 && y.abs() < 1e15;
    let near = [bounds.x0, bounds.y0, bounds.x1, bounds.y1]
        .iter()
        .all(|edge| edge.is_finite() && edge.abs() <= 2.0);
    if !(upright && square && size > 0.0 && size <= LARGEST_EM && place_finite && near) {
        return None;
    }
    let quarters = (size * QUARTERS).round().max(1.0) as u64;
    let steps_x = (x * QUARTERS).round() as i64;
    let steps_y = (y * QUARTERS).round() as i64;
    let sub_x = steps_x.rem_euclid(4) as u64;
    let sub_y = steps_y.rem_euclid(4) as u64;
    let flips = u64::from(across < 0.0) << 1 | u64::from(down < 0.0);
    let part = u64::from(id) << 32 | quarters << 8 | flips << 4 | sub_y << 2 | sub_x;
    let scaled = quarters as f64 / QUARTERS;
    Some(Placed {
        key: Key {
            kind: EntryKind::GlyphCoverage,
            object: font,
            part,
        },
        scale: (scaled.copysign(across), scaled.copysign(down)),
        offset: (sub_x as f64 / QUARTERS, sub_y as f64 / QUARTERS),
        pixel: (steps_x.div_euclid(4), steps_y.div_euclid(4)),
    })
}

/// The coverage of `outline` at `placed`'s size and sub-pixel offset,
/// drawn by `vello_cpu`'s eight-bit pipeline.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a side from one to the largest em's four times and a pixel, by the cache's bound"
)]
fn covered(outline: &BezPath, placed: &Placed, budget: &Budget) -> Result<Coverage, Stop> {
    let to_pixels = Affine::new([
        placed.scale.0,
        0.0,
        0.0,
        placed.scale.1,
        placed.offset.0,
        placed.offset.1,
    ]);
    let bounds = to_pixels.transform_rect_bbox(outline.bounding_box());
    let left = bounds.x0.floor();
    let top = bounds.y0.floor();
    let width = (bounds.x1.ceil() - left).max(0.0);
    let height = (bounds.y1.ceil() - top).max(0.0);
    // The outline lies within twice the em of the origin and the em is at
    // most the largest: a side of at most four times it and a pixel, which
    // a u16 holds.
    if width < 1.0 || height < 1.0 {
        return Ok(Coverage {
            pixmap: None,
            left: 0,
            top: 0,
        });
    }
    let (width, height) = (width as u16, height as u16);
    // The coverage's pixels, reserved before they are made; the store
    // reserves them again as its entry.
    let _making = budget.reserve(u64::from(width) * u64::from(height) * 4)?;
    let mut context = RenderContext::new_with(
        width,
        height,
        RenderSettings {
            num_threads: 0,
            ..RenderSettings::default()
        },
    );
    context.set_transform(Affine::translate((-left, -top)) * to_pixels);
    context.set_paint(alpha_colour([0.0, 0.0, 0.0, 1.0]));
    context.set_fill_rule(peniko::Fill::NonZero);
    context.fill_path(outline);
    context.flush();
    let mut pixmap = Pixmap::new(width, height);
    context.render_with(
        &mut pixmap,
        &mut Resources::default(),
        RasterizerSettings::default(),
    );
    Ok(Coverage {
        pixmap: Some(Arc::new(pixmap)),
        left: left as i64,
        top: top as i64,
    })
}

impl Painter<'_> {
    /// `run` drawn: each glyph filled -- from the cache where it can be --
    /// and stroked, as its rendering says.
    pub(super) fn glyphs(&mut self, run: &GlyphRun) -> Result<(), Stop> {
        let fill = match (&run.rendering.fill, self.shape) {
            (Some(_), true) => Some(Paint::Solid(crate::list::colour::Colour::rgb(
                1.0, 1.0, 1.0,
            ))),
            (fill, _) => fill.clone(),
        };
        for glyph in &run.glyphs {
            self.raster.budget().spend(1)?;
            let Some(outline) = run.font.outline(glyph.id) else {
                continue;
            };
            let to_device = self.to_device * glyph.transform;
            let marks = self
                .to_scene()
                .transform_rect_bbox(glyph.transform.transform_rect_bbox(outline.bounding_box()))
                .inflate(1.0, 1.0)
                .overlaps(self.view());
            if let Some(paint) = &fill
                && marks
            {
                let cached = match paint {
                    Paint::Solid(colour) => placed(
                        run.font.identity(),
                        glyph.id,
                        to_device,
                        outline.bounding_box(),
                    )
                    .map(|placed| self.cached(&outline, &placed, self.srgb(colour)?))
                    .transpose()?
                    .is_some(),
                    Paint::Gradient(_) | Paint::Shading(_) | Paint::Pattern(_) => false,
                };
                if !cached && self.paint(paint, glyph.transform)? {
                    self.context
                        .set_transform(self.to_scene() * glyph.transform);
                    self.context.set_fill_rule(peniko::Fill::NonZero);
                    self.context.fill_path(&outline);
                }
            }
            if let Some((stroke, paint)) = &run.rendering.stroke {
                let placed_outline = glyph.transform * outline;
                self.stroked(&placed_outline, stroke, paint, Affine::IDENTITY)?;
            }
        }
        Ok(())
    }

    /// The glyph's coverage at `placed`, from the store or drawn and
    /// stored, filled with `colour` at its place in the scene.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a pixel's place in the scene, within its 256 pixels and a glyph's size"
    )]
    fn cached(&mut self, outline: &BezPath, placed: &Placed, colour: [f32; 4]) -> Result<(), Stop> {
        let store = self.raster.store();
        let coverage = if let Some(coverage) = store.get::<Coverage>(&placed.key) {
            coverage
        } else {
            let coverage = covered(outline, placed, self.raster.budget())?;
            let bytes = coverage.pixmap.as_ref().map_or(0, |pixmap| {
                u64::from(pixmap.width()) * u64::from(pixmap.height()) * 4
            });
            store.insert(placed.key, coverage, bytes + 64)?
        };
        self.entries
            .push(Arc::clone(&coverage) as Arc<dyn Any + Send + Sync>);
        let Some(pixmap) = &coverage.pixmap else {
            return Ok(());
        };
        let x = placed.pixel.0 + coverage.left - self.origin.0;
        let y = placed.pixel.1 + coverage.top - self.origin.1;
        let (width, height) = (f64::from(pixmap.width()), f64::from(pixmap.height()));
        // The glyph met the scene by its outline's bounds (`glyphs`): its
        // coverage is drawn, and what falls off the scene is cut there.
        self.context
            .set_transform(Affine::translate((x as f64, y as f64)));
        self.context.set_paint_transform(Affine::IDENTITY);
        self.context.set_paint(Texture {
            image: ImageSource::Pixmap(Arc::clone(pixmap)),
            sampler: ImageSampler {
                x_extend: peniko::Extend::Pad,
                y_extend: peniko::Extend::Pad,
                quality: ImageQuality::Low,
                alpha: 1.0,
            },
        });
        self.context.set_tint(Some(Tint {
            color: alpha_colour(colour),
            mode: TintMode::AlphaMask,
        }));
        self.context.fill_rect(&Rect::new(0.0, 0.0, width, height));
        self.context.set_tint(None);
        Ok(())
    }
}
