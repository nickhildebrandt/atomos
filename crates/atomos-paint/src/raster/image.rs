// SPDX-License-Identifier: Apache-2.0

//! Images drawn: decoded at the smallest scale the codec has that holds
//! the size they are drawn at, reduced to that size by the one resampler
//! where they were decoded larger (decision 0247 §8), and kept in the
//! store at the size drawn; a stencil mask painted through its alpha.

use std::any::Any;
use std::num::NonZeroUsize;
use std::sync::Arc;

use atomos_budget::{EntryKind, Key, Stop};
use atomos_raster::{Alpha, Channels, Colour, Form, Layout, Raster, Sample};
use vello_cpu::kurbo::{Affine, Rect};
use vello_cpu::peniko::{self, ImageQuality, ImageSampler};
use vello_cpu::{Image as Texture, ImageSource, Mask, Pixmap};

use super::Approximation;
use super::draw::{Painter, alpha_colour, straight};
use crate::list::colour::ColourSpace;
use crate::list::image::Image;
use crate::list::paint::Paint;

/// The longest side an image is drawn from: a larger one on the device is
/// sampled from this many pixels, magnified.
const LONGEST_SIDE: f64 = 16_384.0;

/// Whether `raster`'s samples are sixteen bits whole rather than eight:
/// none for samples of another kind.
fn sixteen_bits(raster: &Raster<'_>) -> Option<bool> {
    match raster.sample() {
        Sample::U8 => Some(false),
        sample if sample == Sample::U16_WHOLE => Some(true),
        _ => None,
    }
}

/// `raster`'s pixels, interleaved `channels`, as straight RGBA of eight
/// bits: grey spread to red, green and blue, a missing alpha opaque,
/// sixteen bits taken to their nearest eight. For a stencil, black with
/// the alpha -- or, where the raster has none, the grey -- as its alpha.
/// `None` for other channels than grey or colour, or other samples than
/// eight bits or sixteen whole, which the resampler hands back none of.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a sixteen-bit sample divided by 257 and rounded is at most 255"
)]
fn rgba(raster: &Raster<'_>, channels: Channels, stencil: bool) -> Option<Vec<u8>> {
    let colour = channels.colour()?;
    let sixteen = sixteen_bits(raster)?;
    let pixel_bytes = channels.count() * raster.sample().bytes();
    let sample = |pixel: &[u8], channel: usize| -> u8 {
        if sixteen {
            let value = u16::from_le_bytes([pixel[2 * channel], pixel[2 * channel + 1]]);
            ((u32::from(value) + 128) / 257) as u8
        } else {
            pixel[channel]
        }
    };
    let (width, height) = (raster.width() as usize, raster.height() as usize);
    let mut out = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        for pixel in raster.row(0, y)?.chunks_exact(pixel_bytes) {
            let alpha = channels.alpha().map_or(255, |at| sample(pixel, at));
            let [red, green, blue] = colour.map(|at| sample(pixel, at));
            if stencil {
                let coverage = if channels.alpha().is_some() {
                    alpha
                } else {
                    red
                };
                out.extend([0, 0, 0, coverage]);
            } else {
                out.extend([red, green, blue, alpha]);
            }
        }
    }
    Some(out)
}

impl Painter<'_> {
    /// `raster`, decoded in `space`, in sRGB: a grey or RGB space's raster
    /// as it is, which is sRGB's already, said to be sRGB's where it says
    /// no colour of its own; any other's as straight RGBA of eight bits,
    /// each pixel's components converted at the item as a colour's are,
    /// its alpha kept. `None` for a raster whose channels are neither the
    /// space's components nor one more, in the components' order with an
    /// alpha last and straight, or whose samples are not of eight bits or
    /// sixteen whole.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a component from nought to one, times 255, rounded"
    )]
    fn in_srgb(
        &self,
        raster: Raster<'static>,
        space: &ColourSpace,
    ) -> Result<Option<Raster<'static>>, Stop> {
        if matches!(space, ColourSpace::Grey | ColourSpace::Rgb) {
            return Ok(if *raster.colour() == Colour::Unstated {
                raster.with_colour(Colour::SRGB).ok()
            } else {
                Some(raster)
            });
        }
        let Layout::Interleaved(layout) = raster.layout() else {
            return Ok(None);
        };
        let Some(sixteen) = sixteen_bits(&raster) else {
            return Ok(None);
        };
        let reordered = matches!(
            layout,
            Channels::Bgr | Channels::Bgra | Channels::Argb | Channels::Abgr
        );
        let (components, channels) = (space.components(), layout.count());
        let alpha = channels == components + 1;
        if components == 0
            || !(channels == components || alpha)
            || reordered
            || raster.alpha() == Alpha::Premultiplied
        {
            return Ok(None);
        }
        let (width, height) = (raster.width() as usize, raster.height() as usize);
        let pixel_bytes = channels * raster.sample().bytes();
        // The RGBA pixels, and a row's components and colours as floats.
        let _making = self.raster.budget().reserve(
            (width as u64 * height as u64)
                .saturating_mul(4)
                .saturating_add(width as u64 * (components as u64 + 3) * 4),
        )?;
        let most = if sixteen { 65_535.0 } else { 255.0 };
        let sample = |pixel: &[u8], channel: usize| -> f32 {
            if sixteen {
                f32::from(u16::from_le_bytes([
                    pixel[2 * channel],
                    pixel[2 * channel + 1],
                ]))
            } else {
                f32::from(pixel[channel])
            }
        };
        let mut pixels = Vec::with_capacity(width * height * 4);
        let mut source = vec![0.0_f32; width * components];
        let mut colours = vec![0.0_f32; width * 3];
        for y in 0..height {
            self.raster.budget().check()?;
            // A raster holds each of its rows; were one not held, the
            // pixels would fall short of the form below and make none.
            let row = raster.row(0, y).unwrap_or_default();
            let each = row.chunks_exact(pixel_bytes);
            for (pixel, place) in each.clone().zip(source.chunks_exact_mut(components)) {
                for (channel, value) in place.iter_mut().enumerate() {
                    *value = sample(pixel, channel) / most;
                }
            }
            space.pixels_srgb(&source, &mut colours, self.raster.store())?;
            for (pixel, colour) in each.zip(colours.as_chunks::<3>().0) {
                let opacity = if alpha {
                    sample(pixel, components) / most
                } else {
                    1.0
                };
                for value in [colour[0], colour[1], colour[2], opacity] {
                    pixels.push((value * 255.0).round() as u8);
                }
            }
        }
        let form = Form {
            width: raster.width(),
            height: raster.height(),
            layout: Layout::Interleaved(Channels::Rgba),
            sample: Sample::U8,
            alpha: Alpha::Straight,
            colour: Colour::SRGB,
        };
        // Four bytes for each of the raster's pixels: the form holds them.
        Ok(Raster::packed(form, pixels).ok())
    }

    /// `image` drawn.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a side from one to the longest an image is drawn from, by the clamps"
    )]
    pub(super) fn image(&mut self, image: &Image) -> Result<(), Stop> {
        let to_device = self.to_device * image.transform;
        let [a, b, c, d, _, _] = to_device.as_coeffs();
        let (stored_width, stored_height) = image.source.size();
        let across = a.hypot(b);
        let down = c.hypot(d);
        if !(across.is_finite() && down.is_finite() && across > 0.0 && down > 0.0)
            || stored_width == 0
            || stored_height == 0
        {
            return Ok(());
        }
        let width = (across.ceil().clamp(1.0, LONGEST_SIDE) as u32).min(stored_width);
        let height = (down.ceil().clamp(1.0, LONGEST_SIDE) as u32).min(stored_height);
        if self.shape && image.stencil.is_none() {
            // An image's shape is its square; its alpha is its opacity
            // (ISO 32000-2 §11.6.5.3).
            self.context
                .set_transform(self.to_scene() * image.transform);
            self.context.set_paint_transform(Affine::IDENTITY);
            self.context.set_paint(alpha_colour([1.0; 4]));
            self.context.fill_rect(&Rect::new(0.0, 0.0, 1.0, 1.0));
            return Ok(());
        }
        let stencil = image.stencil.is_some();
        let Some(pixmap) = self.texture(image, (width, height), stencil)? else {
            self.departed(Approximation::UnusableImage);
            return Ok(());
        };
        let (width, height) = (u32::from(pixmap.width()), u32::from(pixmap.height()));
        let unit = Affine::scale_non_uniform(1.0 / f64::from(width), 1.0 / f64::from(height));
        let magnified = across > f64::from(width) || down > f64::from(height);
        let quality = if magnified && !image.interpolate {
            ImageQuality::Low
        } else {
            ImageQuality::Medium
        };
        let texture = Texture {
            image: ImageSource::Pixmap(pixmap),
            sampler: ImageSampler {
                x_extend: peniko::Extend::Pad,
                y_extend: peniko::Extend::Pad,
                quality,
                alpha: 1.0,
            },
        };
        let quad = Rect::new(0.0, 0.0, f64::from(width), f64::from(height));
        let to_scene = self.to_scene() * image.transform * unit;
        match (&image.stencil, self.shape) {
            (None, false) => {
                self.context.set_transform(to_scene);
                self.context.set_paint_transform(Affine::IDENTITY);
                self.context.set_paint(texture);
                self.context.fill_rect(&quad);
            }
            (Some(Paint::Solid(colour)), false) => {
                let colour = self.srgb(colour)?;
                self.tinted(texture, to_scene, quad, colour);
            }
            // A stencil's shape is where it marks.
            (_, true) => self.tinted(texture, to_scene, quad, [1.0; 4]),
            (Some(paint), false) => {
                // A stencil painted with a gradient, a shading or a
                // pattern: the paint filled through the stencil's alpha
                // drawn as a mask of the scene's size.
                let mut stencil = Painter::new(
                    self.raster,
                    self.size,
                    self.to_device,
                    self.origin,
                    self.precision,
                    self.depth + 1,
                )?;
                stencil.tinted(texture, to_scene, quad, [0.0, 0.0, 0.0, 1.0]);
                let (pixels, held) = stencil.finished([0.0; 4])?;
                self.held.push(held);
                let width = u16::try_from(self.size.0).unwrap_or(u16::MAX);
                let height = u16::try_from(self.size.1).unwrap_or(u16::MAX);
                let alpha = pixels
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|pixel| pixel[3])
                    .collect();
                self.context
                    .push_mask_layer(Mask::from_parts(alpha, width, height));
                if self.paint(paint, image.transform)? {
                    self.context
                        .set_transform(self.to_scene() * image.transform);
                    self.context.fill_rect(&Rect::new(0.0, 0.0, 1.0, 1.0));
                }
                self.context.pop_layer();
            }
        }
        Ok(())
    }

    /// `texture`'s alpha filled with `colour` over `quad`.
    fn tinted(&mut self, texture: Texture, to_scene: Affine, quad: Rect, colour: [f32; 4]) {
        self.context.set_transform(to_scene);
        self.context.set_paint_transform(Affine::IDENTITY);
        self.context.set_paint(texture);
        self.context.set_tint(Some(vello_cpu::Tint {
            color: alpha_colour(colour),
            mode: vello_cpu::TintMode::AlphaMask,
        }));
        self.context.fill_rect(&quad);
        self.context.set_tint(None);
    }

    /// `image`'s pixels at `size` -- at the source's own size where it
    /// decoded smaller -- from the store, or decoded, converted from the
    /// image's space into sRGB, reduced where they were decoded larger,
    /// and stored; `None` for a source that answers nothing to draw, or
    /// whose raster's channels or samples are not its space's or the
    /// resampler's.
    fn texture(
        &mut self,
        image: &Image,
        (width, height): (u32, u32),
        stencil: bool,
    ) -> Result<Option<Arc<Pixmap>>, Stop> {
        let key = Key {
            kind: EntryKind::Image,
            object: image.source.identity(),
            part: u64::from(width) << 33 | u64::from(height) << 1 | u64::from(stencil),
        };
        let store = self.raster.store();
        if let Some(kept) = store.get::<Arc<Pixmap>>(&key) {
            let pixmap = Arc::clone(&**kept);
            self.entries.push(kept as Arc<dyn Any + Send + Sync>);
            return Ok(Some(pixmap));
        }
        let Some(decoded) = image.source.decoded(width, height, self.raster.budget())? else {
            return Ok(None);
        };
        let decoded = if stencil {
            // A mask's coverage is resized as sRGB-coded grey, as before.
            let Ok(coverage) = decoded.with_colour(Colour::SRGB) else {
                return Ok(None);
            };
            coverage
        } else {
            let Some(converted) = self.in_srgb(decoded, &image.space)? else {
                return Ok(None);
            };
            converted
        };
        // The one resampler reads interleaved samples alone.
        let Layout::Interleaved(channels) = decoded.layout() else {
            return Ok(None);
        };
        // The one resampler holds the raster to its size, and reduces it
        // where it was decoded larger than drawn.
        let (target_width, target_height) =
            (decoded.width().min(width), decoded.height().min(height));
        // The resized raster and its pixels as RGBA, reserved before they
        // are made; the store reserves the pixels again as its entry.
        let pixels = u64::from(target_width) * u64::from(target_height);
        let pixel_bytes = channels.count() * decoded.sample().bytes();
        let _making = self
            .raster
            .budget()
            .reserve(pixels * (pixel_bytes as u64 + 4))?;
        // The resized raster keeps the decoded one's channels; a side of at
        // most the longest an image is drawn from, which a texture's u16
        // holds.
        let Some((pixels, raster)) =
            atomos_resample::resized(decoded, target_width, target_height, NonZeroUsize::MIN)
                .ok()
                .and_then(|raster| rgba(&raster, channels, stencil).map(|pixels| (pixels, raster)))
        else {
            return Ok(None);
        };
        let bytes = pixels.len() as u64;
        let pixmap = Arc::new(straight(pixels, raster.width(), raster.height()));
        let kept = store.insert(key, Arc::clone(&pixmap), bytes)?;
        self.entries.push(kept as Arc<dyn Any + Send + Sync>);
        Ok(Some(pixmap))
    }
}
