// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro`: `hayro/src/mask.rs`, `hayro/src/tiling.rs`; soft masks and tiling patterns
//! drawn as hayro draws them, read and rewritten, no line translated, every region drawn as blocks
//! of one fixed grid.
//!
//! A block drawn: the list walked item by item into a `vello_cpu` context of
//! the block's size, the list's space taken to the block by the request's
//! transform and the block's place.

use std::any::Any;
use std::sync::Arc;

use atomos_budget::{Exhausted, Reservation, Stop, Store};
use vello_cpu::color::{AlphaColor, Srgb};
use vello_cpu::kurbo::{self, Affine, BezPath, Point, Rect, Shape as _};
use vello_cpu::peniko::{self, BlendMode, Compose, ImageQuality, ImageSampler, Mix};
use vello_cpu::{
    Image as Texture, ImageSource, Mask, PixelMetadata, Pixmap, RasterizerSettings, RenderContext,
    RenderMode, RenderSettings, Resources, TargetInit,
};

use super::{
    Approximation, BLOCK, Block, Departure, PATTERN_DEPTH, Precision, Rasteriser, Request,
};
use crate::list::colour::{Colour, ColourSpace, unit};
use crate::list::paint::{Extend, Geometry, Gradient, Paint, Pattern, Shading};
use crate::list::stroke::{Cap, Join, Stroke};
use crate::list::{
    Blend, DisplayList, FillRule, Group, Item, Kind, MaskKind, NESTING, Provenance, SoftMask,
};

/// The longest side of a texture paint makes for a pattern's cell.
const LONGEST_CELL: f64 = 2048.0;

/// The block at `place`, drawn for `request`.
pub(super) fn block(
    raster: &Rasteriser,
    list: &DisplayList,
    request: &Request,
    place: (i64, i64),
) -> Result<Block, Stop> {
    let side = i64::from(BLOCK);
    let origin = (place.0 * side, place.1 * side);
    let mut painter = Painter::new(
        raster,
        (BLOCK, BLOCK),
        request.transform,
        origin,
        request.precision,
        0,
    )?;
    painter.items(&list.items)?;
    let departures = std::mem::take(&mut painter.departures);
    let (pixels, held) = painter.finished(request.background)?;
    Ok(Block {
        place,
        pixels,
        departures,
        _held: held,
    })
}

/// A scene being drawn: a block of a page, a pattern's cell, a soft mask.
pub(super) struct Painter<'a> {
    pub(super) raster: &'a Rasteriser,
    pub(super) context: RenderContext,
    /// Its width and height in pixels.
    pub(super) size: (u32, u32),
    /// The list's space into device pixels.
    pub(super) to_device: Affine,
    /// The device pixel at the scene's top left corner.
    pub(super) origin: (i64, i64),
    pub(super) precision: Precision,
    /// Whether items are drawn as their shapes alone: opaque, unblended,
    /// unmasked -- a knockout group's erasure.
    pub(super) shape: bool,
    /// The patterns and soft masks the scene is drawn within.
    pub(super) depth: usize,
    /// The clips and groups the item being drawn is within.
    pub(super) nesting: usize,
    /// The bytes of its pixels, held of the budget.
    pub(super) scene: Reservation,
    /// The bytes of the textures and masks its context holds until it is
    /// rendered.
    pub(super) held: Vec<Reservation>,
    /// The store's entries its context draws -- a glyph's coverage, an
    /// image's texture -- held until it is rendered, so that the store
    /// evicts none of them meanwhile and their bytes stay held while they
    /// are drawn (REQ-PDF-16).
    pub(super) entries: Vec<Arc<dyn Any + Send + Sync>>,
    /// The space the paint set last is in, the item's: what a stroke
    /// drawn in the scene's own space takes it from.
    pub(super) paint_space: Affine,
    pub(super) departures: Vec<Departure>,
    /// The item being drawn: what a departure names.
    pub(super) provenance: Provenance,
}

/// An `f32` colour of vello from straight sRGB components, each held to
/// nought and one (a component that is not a number nought).
pub(super) fn alpha_colour(components: [f32; 4]) -> AlphaColor<Srgb> {
    AlphaColor::new(components.map(unit))
}

/// vello's blend mode of `blend`, over the backdrop.
fn blend_mode(blend: Blend) -> BlendMode {
    let mix = match blend {
        Blend::Normal => Mix::Normal,
        Blend::Multiply => Mix::Multiply,
        Blend::Screen => Mix::Screen,
        Blend::Overlay => Mix::Overlay,
        Blend::Darken => Mix::Darken,
        Blend::Lighten => Mix::Lighten,
        Blend::ColourDodge => Mix::ColorDodge,
        Blend::ColourBurn => Mix::ColorBurn,
        Blend::HardLight => Mix::HardLight,
        Blend::SoftLight => Mix::SoftLight,
        Blend::Difference => Mix::Difference,
        Blend::Exclusion => Mix::Exclusion,
        Blend::Hue => Mix::Hue,
        Blend::Saturation => Mix::Saturation,
        Blend::Colour => Mix::Color,
        Blend::Luminosity => Mix::Luminosity,
    };
    BlendMode::new(mix, Compose::SrcOver)
}

/// vello's fill rule of `rule`.
fn fill_rule(rule: FillRule) -> peniko::Fill {
    match rule {
        FillRule::NonZero => peniko::Fill::NonZero,
        FillRule::EvenOdd => peniko::Fill::EvenOdd,
    }
}

/// vello's pen of `stroke`: a dash none of whose lengths is negative or
/// not finite, and one of which is more than nought, or a solid line.
fn pen(stroke: &Stroke) -> kurbo::Stroke {
    let join = match stroke.join {
        Join::Miter => kurbo::Join::Miter,
        Join::Round => kurbo::Join::Round,
        Join::Bevel => kurbo::Join::Bevel,
    };
    let cap = match stroke.cap {
        Cap::Butt => kurbo::Cap::Butt,
        Cap::Round => kurbo::Cap::Round,
        Cap::Square => kurbo::Cap::Square,
    };
    let mut pen = kurbo::Stroke::new(stroke.width.abs())
        .with_join(join)
        .with_caps(cap)
        .with_miter_limit(stroke.miter_limit.max(1.0));
    if let Some((lengths, phase)) = &stroke.dash {
        let usable = lengths
            .iter()
            .all(|length| length.is_finite() && *length >= 0.0)
            && lengths.iter().any(|length| *length > 0.0);
        if usable {
            pen = pen.with_dashes(*phase, lengths.iter().copied());
        }
    }
    pen
}

/// The segments `dashes` cut `path` into, in its own space: its length
/// over the dash's period, times the dash's count of lengths.
#[expect(clippy::cast_precision_loss, reason = "a dash's count of lengths")]
fn segments_of(path: &BezPath, dashes: &[f64]) -> f64 {
    let period: f64 = dashes.iter().sum();
    path.perimeter(1.0) / period * dashes.len() as f64
}

/// The most a length is stretched by `transform`: the larger singular
/// value of its linear part.
fn greatest_scale(transform: Affine) -> f64 {
    let [a, b, c, d, _, _] = transform.as_coeffs();
    let sum = (a * a + b * b + c * c + d * d) / 2.0;
    let root = (((a * a + b * b - c * c - d * d) / 2.0).powi(2) + (a * c + b * d).powi(2)).sqrt();
    (sum + root).sqrt()
}

/// Whether `transform` maps the plane onto the plane: its determinant is
/// neither nought nor infinite.
fn invertible(transform: Affine) -> bool {
    let determinant = transform.determinant();
    determinant.is_finite() && determinant != 0.0
}

/// Whether any of `items` -- or of the clips' and isolated groups' they
/// hold -- blends other than normally: what makes a non-isolated group
/// differ from an isolated one.
fn blends_otherwise(items: &[Item], nesting: usize) -> bool {
    nesting < NESTING
        && items.iter().any(|item| match &item.kind {
            Kind::Group(group) => {
                group.blend != Blend::Normal || blends_otherwise(&group.items, nesting + 1)
            }
            Kind::Clip { items, .. } => blends_otherwise(items, nesting + 1),
            Kind::Fill { .. } | Kind::Stroke { .. } | Kind::Image(_) | Kind::Glyphs(_) => false,
        })
}

/// A texture of a shading over a scene, and the place of its top left
/// pixel in the scene.
type ShadingTexture = (Texture, (f64, f64));

impl<'a> Painter<'a> {
    /// A scene of `size` pixels whose top left is the device's pixel
    /// `origin`, the list's space taken to the device by `to_device`.
    pub(super) fn new(
        raster: &'a Rasteriser,
        size: (u32, u32),
        to_device: Affine,
        origin: (i64, i64),
        precision: Precision,
        depth: usize,
    ) -> Result<Self, Stop> {
        let scene = raster
            .budget()
            .reserve(u64::from(size.0) * u64::from(size.1) * 4)?;
        let width = u16::try_from(size.0).unwrap_or(u16::MAX);
        let height = u16::try_from(size.1).unwrap_or(u16::MAX);
        let settings = RenderSettings {
            num_threads: 0,
            ..RenderSettings::default()
        };
        Ok(Self {
            raster,
            context: RenderContext::new_with(width, height, settings),
            size,
            to_device,
            origin,
            precision,
            shape: false,
            depth,
            nesting: 0,
            scene,
            held: Vec::new(),
            entries: Vec::new(),
            paint_space: Affine::IDENTITY,
            departures: Vec::new(),
            provenance: Provenance::default(),
        })
    }

    /// The list's space into the scene's pixels.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a block's origin, 256 times a place on the grid of i32's regions: within an f64's 52 bits"
    )]
    pub(super) fn to_scene(&self) -> Affine {
        Affine::translate((-(self.origin.0 as f64), -(self.origin.1 as f64))) * self.to_device
    }

    /// The scene's pixels, a pixel past each edge for anti-aliasing.
    pub(super) fn view(&self) -> Rect {
        Rect::new(
            -1.0,
            -1.0,
            f64::from(self.size.0) + 1.0,
            f64::from(self.size.1) + 1.0,
        )
    }

    /// The scene drawn over `background`: premultiplied RGBA of eight
    /// bits, and the reservation of their bytes, which the caller holds as
    /// long as it holds them.
    pub(super) fn finished(mut self, background: [f32; 4]) -> Result<(Vec<u8>, Reservation), Stop> {
        self.raster.budget().check()?;
        self.context.flush();
        let width = u16::try_from(self.size.0).unwrap_or(u16::MAX);
        let height = u16::try_from(self.size.1).unwrap_or(u16::MAX);
        let mut pixmap = Pixmap::new(width, height);
        let render_mode = match self.precision {
            Precision::Eight => RenderMode::OptimizeSpeed,
            Precision::Float => RenderMode::OptimizeQuality,
        };
        self.context.render_with(
            &mut pixmap,
            &mut Resources::default(),
            RasterizerSettings {
                render_mode,
                target_init: TargetInit::Clear(alpha_colour(background)),
                ..RasterizerSettings::default()
            },
        );
        Ok((
            pixmap.take_rgba8(peniko::ImageAlphaType::AlphaPremultiplied),
            self.scene,
        ))
    }

    /// `colour` in sRGB, converted at its item ([`Colour::srgb`]).
    pub(super) fn srgb(&self, colour: &Colour) -> Result<[f32; 4], Stop> {
        Ok(colour.srgb(self.raster.store())?)
    }

    /// `items` drawn in order, each that can mark the scene.
    pub(super) fn items(&mut self, items: &[Item]) -> Result<(), Stop> {
        for item in items {
            self.raster.budget().spend(1)?;
            let marks = item.bounds().is_some_and(|bounds| {
                self.to_scene()
                    .transform_rect_bbox(bounds)
                    .inflate(1.0, 1.0)
                    .overlaps(self.view())
            });
            if marks {
                self.item(item)?;
            }
        }
        Ok(())
    }

    /// `item` drawn.
    pub(super) fn item(&mut self, item: &Item) -> Result<(), Stop> {
        self.provenance.clone_from(&item.provenance);
        match &item.kind {
            Kind::Fill {
                path,
                rule,
                paint,
                transform,
            } => {
                if self.paint(paint, *transform)? {
                    self.context.set_transform(self.to_scene() * *transform);
                    self.context.set_fill_rule(fill_rule(*rule));
                    self.context.fill_path(path);
                }
            }
            Kind::Stroke {
                path,
                stroke,
                paint,
                transform,
            } => self.stroked(path, stroke, paint, *transform)?,
            Kind::Image(image) => self.image(image)?,
            Kind::Glyphs(run) => self.glyphs(run)?,
            Kind::Clip { .. } | Kind::Group(_) if self.nesting >= NESTING => {
                self.departed(Approximation::TooDeep);
            }
            Kind::Clip {
                path,
                rule,
                transform,
                items,
            } => {
                let to_scene = self.to_scene() * *transform;
                if invertible(to_scene) {
                    self.context.set_transform(to_scene);
                    self.context.set_fill_rule(fill_rule(*rule));
                    self.context.push_clip_layer(path);
                    self.nesting += 1;
                    let drawn = self.items(items);
                    self.nesting -= 1;
                    drawn?;
                    self.context.pop_layer();
                }
            }
            Kind::Group(group) => {
                self.nesting += 1;
                let drawn = self.group(group);
                self.nesting -= 1;
                drawn?;
            }
        }
        Ok(())
    }

    /// `path` stroked with `stroke` and `paint`, in the space `transform`
    /// takes to the list's. A line the device would draw thinner than a
    /// pixel in every direction -- a width of nought among them -- is the
    /// thinnest line the device draws: the path dashed in its own space,
    /// where the dash's lengths are, then taken to the scene and stroked
    /// there a pixel wide, undashed. A dash spends a unit of work for each
    /// thousand of its segments the path's length makes in the space it is
    /// dashed in, the item's either way; the thinnest line's dashed path is
    /// reserved of the budget while it is stroked.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a finite count of segments not below nought, which `as` saturates"
    )]
    pub(super) fn stroked(
        &mut self,
        path: &BezPath,
        stroke: &Stroke,
        paint: &Paint,
        transform: Affine,
    ) -> Result<(), Stop> {
        let to_scene = self.to_scene() * transform;
        if !invertible(to_scene) || !self.paint(paint, transform)? {
            return Ok(());
        }
        let mut pen = pen(stroke);
        if !pen.dash_pattern.is_empty() {
            let segments = segments_of(path, &pen.dash_pattern);
            // A path whose length is no number marks nothing to dash.
            if !segments.is_finite() {
                return Ok(());
            }
            self.raster
                .budget()
                .spend((segments / 1000.0).ceil() as u64)?;
        }
        // A width that is no number is the thinnest too.
        let wide = stroke.width.abs() * greatest_scale(to_scene) >= 1.0;
        if wide {
            self.context.set_transform(to_scene);
            self.context.set_stroke(pen);
            self.context.stroke_path(path);
        } else {
            let (mut dashed, _held) = if pen.dash_pattern.is_empty() {
                (path.clone(), None)
            } else {
                // Each segment's move and its line or curve, and an element
                // more where a segment runs on past one of the path's.
                let elements = (segments_of(path, &pen.dash_pattern) * 2.0).ceil() as u64;
                let elements = elements.saturating_add(path.elements().len() as u64);
                let held = self
                    .raster
                    .budget()
                    .reserve(elements.saturating_mul(size_of::<kurbo::PathEl>() as u64))?;
                let dashed: BezPath =
                    kurbo::dash(path.iter(), pen.dash_offset, &pen.dash_pattern).collect();
                (dashed, Some(held))
            };
            dashed.apply_affine(to_scene);
            pen.width = 1.0;
            pen.dash_pattern.clear();
            self.context.set_transform(Affine::IDENTITY);
            self.context
                .set_paint_transform(to_scene * self.paint_space);
            self.context.set_stroke(pen);
            self.context.stroke_path(&dashed);
        }
        Ok(())
    }

    /// `paint` set for an item in the space `transform` takes to the
    /// list's: whether it can be drawn.
    pub(super) fn paint(&mut self, paint: &Paint, transform: Affine) -> Result<bool, Stop> {
        self.context.set_paint_transform(Affine::IDENTITY);
        self.paint_space = Affine::IDENTITY;
        if self.shape {
            self.context.set_paint(alpha_colour([1.0; 4]));
            return Ok(true);
        }
        let Some(inverse) = invertible(transform).then(|| transform.inverse()) else {
            return Ok(false);
        };
        match paint {
            Paint::Solid(colour) => self.context.set_paint(alpha_colour(self.srgb(colour)?)),
            Paint::Gradient(gradient) => {
                // A gradient without a stop has no colour to paint.
                if !invertible(gradient.transform) || gradient.stops.is_empty() {
                    return Ok(false);
                }
                self.context
                    .set_paint(native(gradient, self.raster.store())?);
                self.paint_space = inverse * gradient.transform;
                self.context.set_paint_transform(self.paint_space);
            }
            Paint::Shading(shading) => {
                let Some((texture, area)) = self.shading_texture(shading.as_ref())? else {
                    return Ok(false);
                };
                self.context.set_paint(texture);
                let to_scene = self.to_scene() * transform;
                self.paint_space = to_scene.inverse() * Affine::translate(area);
                self.context.set_paint_transform(self.paint_space);
            }
            Paint::Pattern(pattern) => {
                let Some((texture, to_pattern)) = self.cell_texture(pattern)? else {
                    return Ok(false);
                };
                self.context.set_paint(texture);
                self.paint_space = inverse * pattern.transform * to_pattern;
                self.context.set_paint_transform(self.paint_space);
            }
        }
        Ok(true)
    }

    /// A texture of `shading` over the scene, sampled at each pixel's
    /// centre in the device's space, and the place of its top left pixel
    /// in the scene; `None` where the shading covers none of the scene.
    /// The texture has a transparent pixel round its edge, which its
    /// padding continues: a shading marks nothing past its bounds.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a place within the scene's pixels, by the intersection with its view, and a block's origin"
    )]
    fn shading_texture(&mut self, shading: &dyn Shading) -> Result<Option<ShadingTexture>, Stop> {
        let scene = Rect::new(0.0, 0.0, f64::from(self.size.0), f64::from(self.size.1));
        let area = match shading.bounds() {
            Some(bounds) => self.to_scene().transform_rect_bbox(bounds).intersect(scene),
            None => scene,
        };
        let area = Rect::new(
            area.x0.floor(),
            area.y0.floor(),
            area.x1.ceil(),
            area.y1.ceil(),
        );
        // A side that is no number is no side either.
        let sided = area.width() >= 1.0 && area.height() >= 1.0;
        if !sided || !invertible(self.to_device) {
            return Ok(None);
        }
        let (width, height) = (area.width() as u32 + 2, area.height() as u32 + 2);
        let held = self
            .raster
            .budget()
            .reserve(u64::from(width) * u64::from(height) * 4)?;
        self.held.push(held);
        let to_list = self.to_device.inverse();
        let mut bytes = vec![0_u8; width as usize * height as usize * 4];
        let rows = bytes
            .chunks_exact_mut(width as usize * 4)
            .skip(1)
            .take(height as usize - 2);
        for (row, line) in rows.enumerate() {
            self.raster.budget().check()?;
            let y = (self.origin.1 as f64) + area.y0 + row as f64 + 0.5;
            let pixels = line
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .skip(1)
                .take(width as usize - 2);
            for (column, pixel) in pixels.enumerate() {
                let x = (self.origin.0 as f64) + area.x0 + column as f64 + 0.5;
                if let Some(colour) = shading.colour(to_list * Point::new(x, y)) {
                    *pixel = eight_bits(self.srgb(&colour)?);
                }
            }
        }
        Ok(Some((
            texture(bytes, width, height, ImageQuality::Low),
            (area.x0 - 1.0, area.y0 - 1.0),
        )))
    }

    /// A texture of `pattern`'s cell at the device's scale, and its pixels'
    /// space into the pattern space; `None` for a cell that cannot be
    /// drawn, or one within patterns too deep.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a cell's side within one and the longest a texture may have, by the clamps"
    )]
    fn cell_texture(&mut self, pattern: &Pattern) -> Result<Option<(Texture, Affine)>, Stop> {
        if self.depth >= PATTERN_DEPTH {
            self.departed(Approximation::TooDeep);
            return Ok(None);
        }
        let (step_x, step_y) = (pattern.step.0.abs(), pattern.step.1.abs());
        let to_device = self.to_device * pattern.transform;
        let finite = step_x.is_finite() && step_y.is_finite() && step_x > 0.0 && step_y > 0.0;
        if !finite || !invertible(to_device) {
            return Ok(None);
        }
        if pattern.bounds.width() > step_x || pattern.bounds.height() > step_y {
            // Each cell is drawn within a step: what reaches into the
            // next cell is cut.
            self.departed(Approximation::OverlappingCells);
        }
        let [a, b, c, d, _, _] = to_device.as_coeffs();
        let scale_x = a.hypot(b);
        let scale_y = c.hypot(d);
        let width = (step_x * scale_x).ceil().clamp(1.0, LONGEST_CELL) as u32;
        let height = (step_y * scale_y).ceil().clamp(1.0, LONGEST_CELL) as u32;
        let to_texture =
            Affine::scale_non_uniform(f64::from(width) / step_x, f64::from(height) / step_y)
                * Affine::translate((-pattern.bounds.x0, -pattern.bounds.y0));
        let mut cell = Painter::new(
            self.raster,
            (width, height),
            to_texture,
            (0, 0),
            self.precision,
            self.depth + 1,
        )?;
        cell.context.set_transform(to_texture);
        cell.context.set_fill_rule(peniko::Fill::NonZero);
        cell.context.push_clip_layer(&pattern.bounds.to_path(0.1));
        cell.items(&pattern.cell.items)?;
        cell.context.pop_layer();
        self.departures.append(&mut cell.departures);
        let (pixels, held) = cell.finished([0.0; 4])?;
        self.held.push(held);
        let texture = Texture {
            image: ImageSource::Pixmap(Arc::new(premultiplied(pixels, width, height))),
            sampler: ImageSampler {
                x_extend: peniko::Extend::Repeat,
                y_extend: peniko::Extend::Repeat,
                quality: ImageQuality::Medium,
                alpha: 1.0,
            },
        };
        // The texture is every cell's: placed at the cell nearest the
        // scene's centre rather than at the pattern's origin, so that the
        // paint's transform holds no offset far past the scene, which
        // `vello_cpu` samples in 32-bit floats.
        let centre = (self.to_scene() * pattern.transform).inverse()
            * Point::new(f64::from(self.size.0) / 2.0, f64::from(self.size.1) / 2.0);
        let cells = (
            ((centre.x - pattern.bounds.x0) / step_x).floor(),
            ((centre.y - pattern.bounds.y0) / step_y).floor(),
        );
        let nearest = Affine::translate((whole(cells.0) * step_x, whole(cells.1) * step_y));
        Ok(Some((texture, nearest * to_texture.inverse())))
    }

    /// `group` composited.
    fn group(&mut self, group: &Group) -> Result<(), Stop> {
        if self.shape {
            return self.items(&group.items);
        }
        // An opacity outside nought and one held to them, one that is not
        // a number nought: as a colour's component is.
        let opacity = unit(group.opacity);
        let neutral = group.blend == Blend::Normal && opacity >= 1.0 && group.mask.is_none();
        if !group.isolated && !group.knockout && neutral {
            // A non-isolated group composited normally and opaquely, with
            // no mask, is its items drawn on its backdrop (ISO 32000-2
            // §11.4.8): exact, without a layer.
            return self.items(&group.items);
        }
        let mask = if let Some(mask) = &group.mask {
            let Some(mask) = self.mask(mask)? else {
                self.departed(Approximation::TooDeep);
                return Ok(());
            };
            Some(mask)
        } else {
            None
        };
        if group
            .space
            .as_ref()
            .is_some_and(|space| !matches!(space, ColourSpace::Rgb))
        {
            self.departed(Approximation::BlendingSpace);
        }
        if !group.isolated {
            if group.knockout {
                self.departed(Approximation::NonIsolatedKnockout);
            } else if blends_otherwise(&group.items, self.nesting) {
                self.departed(Approximation::NonIsolatedGroup);
            }
        }
        self.context.push_layer(
            None,
            Some(blend_mode(group.blend)),
            Some(opacity),
            mask,
            None,
        );
        if group.knockout {
            self.knocked_out(&group.items)?;
        } else {
            self.items(&group.items)?;
        }
        self.context.pop_layer();
        Ok(())
    }

    /// The items of an isolated knockout group, each composited over the
    /// group's initial backdrop -- transparency -- and replacing what the
    /// items before it left where it has shape (ISO 32000-2 §11.4.6.2):
    /// the earlier items erased by the item's shape (`DestOut`), and the
    /// item, drawn alone, added (`Plus`): `shape * item + (1 - shape) *
    /// before`, the item's own pixels being its shape times its colour.
    fn knocked_out(&mut self, items: &[Item]) -> Result<(), Stop> {
        for item in items {
            self.raster.budget().spend(1)?;
            let marks = item.bounds().is_some_and(|bounds| {
                self.to_scene()
                    .transform_rect_bbox(bounds)
                    .inflate(1.0, 1.0)
                    .overlaps(self.view())
            });
            if !marks {
                continue;
            }
            self.context.push_layer(
                None,
                Some(BlendMode::new(Mix::Normal, Compose::DestOut)),
                None,
                None,
                None,
            );
            let shaped = std::mem::replace(&mut self.shape, true);
            let drawn = self.item(item);
            self.shape = shaped;
            drawn?;
            self.context.pop_layer();
            self.context.push_layer(
                None,
                Some(BlendMode::new(Mix::Normal, Compose::Plus)),
                None,
                None,
                None,
            );
            self.item(item)?;
            self.context.pop_layer();
        }
        Ok(())
    }

    /// `mask` made for the scene: its group drawn over its backdrop and
    /// its values taken and transferred; `None` within patterns and masks
    /// too deep.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a value from nought to one, times 255, rounded"
    )]
    fn mask(&mut self, mask: &SoftMask) -> Result<Option<Mask>, Stop> {
        if self.depth >= PATTERN_DEPTH {
            return Ok(None);
        }
        let mut group = Painter::new(
            self.raster,
            self.size,
            self.to_device,
            self.origin,
            self.precision,
            self.depth + 1,
        )?;
        group.items(&mask.group.items)?;
        self.departures.append(&mut group.departures);
        let background = match mask.kind {
            MaskKind::Alpha => [0.0; 4],
            MaskKind::Luminosity => {
                let [red, green, blue, _] = match mask.backdrop.as_ref() {
                    Some(backdrop) => self.srgb(backdrop)?,
                    None => [0.0, 0.0, 0.0, 1.0],
                };
                [red, green, blue, 1.0]
            }
        };
        let (pixels, held) = group.finished(background)?;
        self.held.push(held);
        let values = pixels
            .as_chunks::<4>()
            .0
            .iter()
            .map(|pixel| {
                let value = match mask.kind {
                    MaskKind::Alpha => f32::from(pixel[3]) / 255.0,
                    MaskKind::Luminosity => {
                        (0.3 * f32::from(pixel[0])
                            + 0.59 * f32::from(pixel[1])
                            + 0.11 * f32::from(pixel[2]))
                            / 255.0
                    }
                };
                (mask.transfer.applied(value) * 255.0).round() as u8
            })
            .collect();
        let width = u16::try_from(self.size.0).unwrap_or(u16::MAX);
        let height = u16::try_from(self.size.1).unwrap_or(u16::MAX);
        Ok(Some(Mask::from_parts(values, width, height)))
    }

    /// `approximation` of the item being drawn recorded.
    pub(super) fn departed(&mut self, approximation: Approximation) {
        let departure = Departure {
            provenance: self.provenance.clone(),
            approximation,
        };
        if !self.departures.contains(&departure) {
            self.departures.push(departure);
        }
    }
}

/// `cells`, a count of whole cells, or none where it is no number.
fn whole(cells: f64) -> f64 {
    if cells.is_finite() { cells } else { 0.0 }
}

/// A colour's straight sRGB components, eight bits each, rounded.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a component from nought to one by the colour's conversion, times 255, rounded"
)]
pub(super) fn eight_bits(colour: [f32; 4]) -> [u8; 4] {
    colour.map(|component| (unit(component) * 255.0).round() as u8)
}

/// A pixmap of straight RGBA `pixels`, premultiplied.
pub(super) fn straight(pixels: Vec<u8>, width: u32, height: u32) -> Pixmap {
    Pixmap::from_parts(
        pixels,
        u16::try_from(width).unwrap_or(u16::MAX),
        u16::try_from(height).unwrap_or(u16::MAX),
        PixelMetadata {
            may_have_transparency: true,
            alpha_type: peniko::ImageAlphaType::Alpha,
        },
    )
}

/// A pixmap of premultiplied RGBA `pixels`.
pub(super) fn premultiplied(pixels: Vec<u8>, width: u32, height: u32) -> Pixmap {
    Pixmap::from_parts(
        pixels,
        u16::try_from(width).unwrap_or(u16::MAX),
        u16::try_from(height).unwrap_or(u16::MAX),
        PixelMetadata {
            may_have_transparency: true,
            alpha_type: peniko::ImageAlphaType::AlphaPremultiplied,
        },
    )
}

/// A texture of straight RGBA `pixels`, padded past its edges.
pub(super) fn texture(pixels: Vec<u8>, width: u32, height: u32, quality: ImageQuality) -> Texture {
    Texture {
        image: ImageSource::Pixmap(Arc::new(straight(pixels, width, height))),
        sampler: ImageSampler {
            x_extend: peniko::Extend::Pad,
            y_extend: peniko::Extend::Pad,
            quality,
            alpha: 1.0,
        },
    }
}

/// vello's gradient of `gradient`, its colours converted at the item.
fn native(gradient: &Gradient, store: &Store) -> Result<peniko::Gradient, Exhausted> {
    let base = match gradient.geometry {
        Geometry::Linear { start, end } => peniko::Gradient::new_linear(start, end),
        Geometry::Radial {
            start,
            start_radius,
            end,
            end_radius,
        } => peniko::Gradient::new_two_point_radial(start, start_radius, end, end_radius),
    };
    let extend = match gradient.extend {
        Extend::Pad => peniko::Extend::Pad,
        Extend::Repeat => peniko::Extend::Repeat,
        Extend::Reflect => peniko::Extend::Reflect,
    };
    let stops = gradient
        .stops
        .iter()
        .map(|(offset, colour)| {
            Ok(peniko::ColorStop {
                offset: unit(*offset),
                color: peniko::color::DynamicColor::from_alpha_color(alpha_colour(
                    colour.srgb(store)?,
                )),
            })
        })
        .collect::<Result<Vec<peniko::ColorStop>, Exhausted>>()?;
    Ok(base.with_extend(extend).with_stops(stops.as_slice()))
}
