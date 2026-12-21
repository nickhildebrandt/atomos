// SPDX-License-Identifier: GPL-3.0-or-later

//! The render: a source and an edit made into the pixels of a region of
//! the canvas at a scale, in the fixed order of the research's §7.3.
//!
//! 1. The framing: the source sampled once through the layout's mapping,
//!    in premultiplied linear light, with as many taps as the scale's
//!    footprint asks, so that a proxy is no aliased one; red-eye is
//!    corrected on the source's pixels as they are sampled.
//! 2. Noise reduction, early and on linear light (`denoise`).
//! 3. White balance, exposure, the light and the curves, one table per
//!    channel (`tone`).
//! 4. Saturation, vibrance and the colour mix, in `OKLCh` (`mix`).
//! 5. Sharpening of the luminance (`detail`).
//! 6. The vignette, after the crop (`effects`).
//!
//! One function serves the proxy at fit, the visible region when zoomed
//! and each stripe of an export ([`render`]); kernels whose reach depends
//! on the scale take it, and a region is rendered with a margin their
//! reach needs and cut back, so that a region is the same pixels as the
//! same place of the whole. A [`Renderer`] keeps the result of steps 1
//! and 2, so that moving a slider of steps 3 to 6 runs those alone.
//!
//! A render's time is bounded by the cancel flag a [`Renderer`] is made
//! with (the rule R4.6): the program sets it when the person moves on,
//! and the render stops after the row or step at hand. It runs on the
//! CPU, the research's §2.2 choice for GTK 4 as Debian 13 ships it: no
//! shader path that is not deprecated, and llvmpipe, where there is no
//! GPU, slower than this code. One path makes the proxy and the export,
//! so that what is seen is what is saved.

mod convolution;
mod denoise;
mod detail;
mod effects;
mod mix;
mod sampling;
mod tone;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::edit::{self, Edit};
use crate::geometry::{self, Layout, Orientation};
use crate::metadata::Record;
use crate::picture::{self, CHANNELS, Picture, Rectangle};

/// Why a render failed.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    /// The edit is out of its bounds.
    #[error("the edit cannot be rendered")]
    Edit(#[from] edit::Error),
    /// The framing cannot be laid out at the scale.
    #[error("the framing cannot be laid out")]
    Layout(#[from] geometry::Error),
    /// The region is not inside the canvas.
    #[error("the region is not inside the canvas of {width} by {height}")]
    Region {
        /// The canvas's width at the scale.
        width: u32,
        /// The canvas's height at the scale.
        height: u32,
    },
    /// The pixels of the region could not be made.
    #[error("the region's pixels cannot be made")]
    Picture(#[from] picture::Error),
    /// The program cancelled the render.
    #[error("the render was cancelled")]
    Cancelled,
}

/// A photo as the editor holds it: its decoded pixels, which never
/// change, the orientation its file asks for, and the pixels halved and
/// halved again -- a mipmap -- which a render well below the photo's own
/// scale samples instead, so that a proxy reads a sixteenth of the
/// pixels, or less, rather than every one. Its noise is estimated once,
/// for the noise reduction to be calibrated to it.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    levels: Vec<Picture>,
    orientation: Orientation,
    identity: u64,
    noise: denoise::Deviations,
}

/// The sources made in this process: the next one's identity.
static SOURCES: AtomicU64 = AtomicU64::new(0);

impl Source {
    /// The source of `picture`, decoded from the file whose metadata the
    /// one reader read as `metadata` (decision 0233), with its halved
    /// levels made: each pixel the mean of the four below it in
    /// premultiplied linear light, down to a level whose longer side is
    /// below [`SMALLEST_LEVEL`] pixels.
    #[must_use]
    pub fn new(picture: Picture, metadata: &Record) -> Self {
        let mut levels = vec![picture];
        while let Some(halved) = levels.last().and_then(sampling::halved) {
            levels.push(halved);
        }
        let noise = denoise::estimated(&levels[0]);
        Self {
            levels,
            orientation: metadata.file_orientation(),
            identity: SOURCES.fetch_add(1, Ordering::Relaxed),
            noise,
        }
    }

    /// Which source this is: a number no other source made in this
    /// process has. A clone is the same source, its pixels the same.
    #[must_use]
    pub fn identity(&self) -> u64 {
        self.identity
    }

    /// The pixels as decoded.
    #[must_use]
    pub fn picture(&self) -> &Picture {
        &self.levels[0]
    }

    /// The orientation the file's metadata asks for.
    #[must_use]
    pub fn orientation(&self) -> Orientation {
        self.orientation
    }

    /// The levels, the photo first and each the half of the one before.
    #[must_use]
    pub fn levels(&self) -> &[Picture] {
        &self.levels
    }

    /// The layout of `edit`'s framing on this source.
    ///
    /// # Errors
    ///
    /// [`geometry::Error::Perspective`] for corners that make no picture.
    pub fn layout(&self, edit: &Edit) -> Result<Layout, geometry::Error> {
        Layout::new(
            self.picture().width(),
            self.picture().height(),
            self.orientation,
            &edit.framing,
        )
    }
}

/// The longer side below which a level is not halved again.
pub const SMALLEST_LEVEL: u32 = 64;

/// The pixels of a region in linear light, one plane a channel, not
/// premultiplied: what the kernels work on.
#[derive(Debug, Clone, PartialEq)]
struct Planes {
    width: usize,
    height: usize,
    red: Vec<f32>,
    green: Vec<f32>,
    blue: Vec<f32>,
    alpha: Vec<f32>,
}

impl Planes {
    /// Planes of `width` by `height`, transparent black.
    fn new(width: usize, height: usize) -> Self {
        let length = width * height;
        Self {
            width,
            height,
            red: vec![0.0; length],
            green: vec![0.0; length],
            blue: vec![0.0; length],
            alpha: vec![0.0; length],
        }
    }
}

/// The pixels of `region` of `edit`'s canvas at `scale` (above 0, at most
/// 1), made from `source`.
///
/// # Errors
///
/// [`Error::Edit`] for an edit out of bounds, [`Error::Layout`] for a
/// framing or scale that cannot be laid out, [`Error::Region`] for a
/// region not inside the canvas, [`Error::Cancelled`] where the renderer's
/// flag is set.
pub fn render(
    source: &Source,
    edit: &Edit,
    region: Rectangle,
    scale: f64,
) -> Result<Picture, Error> {
    Renderer::default().render(source, edit, region, scale)
}

/// What a [`Renderer`] keeps: the planes after noise reduction, and what
/// they were made from -- the source by its identity, the framing, red-eye
/// and noise, and the region grown by the margin, which is the widest
/// sharpening's and so never changes with the edit's.
#[derive(Debug, Clone, PartialEq)]
struct Kept {
    source: u64,
    framing: edit::Framing,
    red_eye: Vec<edit::Circle>,
    noise: edit::Noise,
    region: Rectangle,
    scale: f64,
    planes: Planes,
}

/// A render that keeps its sampled and denoised planes, so that the next
/// render of the same framing, region and scale runs the colour steps
/// alone: a slider's drag costs the steps after it.
///
/// A renderer serves one source; a program gives each source, and each
/// thread, its own.
#[derive(Debug, Clone, Default)]
pub struct Renderer {
    kept: Option<Kept>,
    cancel: Arc<AtomicBool>,
}

impl Renderer {
    /// A renderer whose renders stop, with [`Error::Cancelled`], once
    /// `cancel` is set.
    #[must_use]
    pub fn cancelled_by(cancel: Arc<AtomicBool>) -> Self {
        Self { kept: None, cancel }
    }

    /// Whether to go on: [`Error::Cancelled`] once the flag is set.
    fn go_on(&self) -> Result<(), Error> {
        (!self.cancel.load(Ordering::Relaxed))
            .then_some(())
            .ok_or(Error::Cancelled)
    }

    /// The pixels of `region` of `edit`'s canvas at `scale`, as
    /// [`render`] makes them.
    ///
    /// # Errors
    ///
    /// As [`render`].
    pub fn render(
        &mut self,
        source: &Source,
        edit: &Edit,
        region: Rectangle,
        scale: f64,
    ) -> Result<Picture, Error> {
        edit.check()?;
        let layout = source.layout(edit)?;
        let (width, height) = layout.size_at(scale)?;
        if region.within(width, height) != Some(region) {
            return Err(Error::Region { width, height });
        }
        // The margin of the widest sharpening, whatever the edit's: a drag
        // of the sharpening runs the steps after the kept ones alone.
        let margin = denoise::reach(edit.noise) + detail::widest_reach(scale);
        let grown = region.grown(margin, width, height);
        let kept = match self.kept.take() {
            Some(kept)
                if kept.source == source.identity()
                    && kept.framing == edit.framing
                    && kept.red_eye == edit.red_eye
                    && kept.noise == edit.noise
                    && kept.region == grown
                    && kept.scale.to_bits() == scale.to_bits() =>
            {
                kept
            }
            _ => {
                let mapping = layout.to_source_at(scale)?;
                let mut planes =
                    sampling::sampled(source, &mapping, grown, width, &edit.red_eye, &self.cancel)
                        .ok_or(Error::Cancelled)?;
                self.go_on()?;
                denoise::apply(&mut planes, edit.noise, source.noise, scale);
                Kept {
                    source: source.identity(),
                    framing: edit.framing.clone(),
                    red_eye: edit.red_eye.clone(),
                    noise: edit.noise,
                    region: grown,
                    scale,
                    planes,
                }
            }
        };
        let mut planes = kept.planes.clone();
        self.kept = Some(kept);
        self.go_on()?;
        tone::Tone::new(edit).apply(&mut planes);
        self.go_on()?;
        mix::apply(&mut planes, edit.colour, &edit.mix);
        self.go_on()?;
        detail::apply(&mut planes, edit.sharpening, scale);
        self.go_on()?;
        effects::vignette(&mut planes, &edit.vignette, grown, (width, height));
        Ok(encoded(&planes, grown, region)?)
    }
}

/// The 8-bit sRGB pixels of `region`, cut from planes of `grown`.
fn encoded(
    planes: &Planes,
    grown: Rectangle,
    region: Rectangle,
) -> Result<Picture, picture::Error> {
    let table = &*tone::ENCODING;
    let left = picture::index(region.x - grown.x);
    let top = picture::index(region.y - grown.y);
    let width = picture::index(region.width);
    let mut pixels = vec![0; region.area() * CHANNELS];
    for (line, row) in pixels
        .chunks_exact_mut(width * CHANNELS)
        .zip(top..top + picture::index(region.height))
    {
        let start = row * planes.width + left;
        let range = start..start + width;
        for ((((pixel, red), green), blue), alpha) in line
            .as_chunks_mut::<CHANNELS>()
            .0
            .iter_mut()
            .zip(&planes.red[range.clone()])
            .zip(&planes.green[range.clone()])
            .zip(&planes.blue[range.clone()])
            .zip(&planes.alpha[range])
        {
            *pixel = [
                tone::encoded_byte(table, *red),
                tone::encoded_byte(table, *green),
                tone::encoded_byte(table, *blue),
                tone::alpha_byte(*alpha),
            ];
        }
    }
    Picture::new(region.width, region.height, pixels)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{Error, Renderer, Source, render};
    use crate::edit::{self, Edit};
    use crate::geometry::{self, Orientation};
    use crate::metadata::Record;
    use crate::picture::{Picture, Rectangle};

    fn source() -> Source {
        Source::new(
            Picture::filled(80, 60, [200, 100, 50, 255]).expect("a picture"),
            &Record {
                orientation: Some(Orientation::new(1, false).exif()),
                ..Record::default()
            },
        )
    }

    #[test]
    fn a_source_keeps_its_orientation_and_its_levels() {
        let source = source();
        assert_eq!(source.orientation(), Orientation::new(1, false));
        assert_eq!(source.levels().len(), 2);
        assert_eq!(source.levels()[1].width(), 40);
        let layout = source.layout(&Edit::default()).expect("a layout");
        assert_eq!((layout.width(), layout.height()), (60, 80));
    }

    #[test]
    fn a_render_refuses_a_bad_edit_scale_or_region() {
        let source = source();
        let mut bad = Edit::default();
        bad.light.exposure = 6.0;
        assert!(matches!(
            render(&source, &bad, Rectangle::whole(1, 1), 1.0),
            Err(Error::Edit(edit::Error::Range { .. }))
        ));
        assert_eq!(
            render(&source, &Edit::default(), Rectangle::whole(1, 1), 0.0),
            Err(Error::Layout(geometry::Error::Scale))
        );
        assert_eq!(
            render(&source, &Edit::default(), Rectangle::whole(61, 1), 1.0),
            Err(Error::Region {
                width: 60,
                height: 80
            })
        );
    }

    #[test]
    fn a_renderer_renders_a_changed_region_anew() {
        let source = source();
        let mut renderer = Renderer::default();
        let first = renderer
            .render(&source, &Edit::default(), Rectangle::whole(60, 80), 1.0)
            .expect("a render");
        let half = renderer
            .render(&source, &Edit::default(), Rectangle::whole(30, 40), 0.5)
            .expect("a render");
        assert_eq!(first.width(), 60);
        assert_eq!(half.width(), 30);
        assert_eq!(half.pixel(5, 5), first.pixel(5, 5));
    }

    #[test]
    fn a_cancelled_renderer_stops() {
        let source = source();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut renderer = Renderer::cancelled_by(Arc::clone(&cancel));
        let canvas = Rectangle::whole(30, 40);
        let made = renderer.render(&source, &Edit::default(), canvas, 0.5);
        assert!(made.is_ok());
        cancel.store(true, Ordering::Relaxed);
        // Another region is sampled anew, and the sampling stops.
        assert_eq!(
            renderer.render(&source, &Edit::default(), Rectangle::whole(30, 20), 0.5),
            Err(Error::Cancelled)
        );
        let mut kept = Renderer::cancelled_by(Arc::new(AtomicBool::new(false)));
        kept.render(&source, &Edit::default(), canvas, 0.5)
            .expect("a render");
        kept.cancel.store(true, Ordering::Relaxed);
        assert_eq!(
            kept.render(&source, &Edit::default(), canvas, 0.5),
            Err(Error::Cancelled)
        );
    }

    #[test]
    fn a_renderer_keeps_its_planes_while_the_sharpening_changes() {
        let source = source();
        let region = Rectangle {
            x: 10,
            y: 10,
            width: 20,
            height: 20,
        };
        let mut renderer = Renderer::default();
        let mut edit = Edit::default();
        renderer
            .render(&source, &edit, region, 1.0)
            .expect("a render");
        let kept = |renderer: &Renderer| {
            renderer
                .kept
                .as_ref()
                .map(|kept| (kept.region, kept.planes.red.as_ptr()))
        };
        let before = kept(&renderer);
        edit.sharpening.amount = 1.0;
        edit.sharpening.radius = 3.0;
        renderer
            .render(&source, &edit, region, 1.0)
            .expect("a render");
        assert_eq!(kept(&renderer), before, "the planes were sampled again");
    }

    #[test]
    fn a_renderer_samples_anew_for_another_source() {
        let edit = Edit::default();
        let canvas = Rectangle::whole(60, 80);
        let mut renderer = Renderer::default();
        renderer
            .render(&source(), &edit, canvas, 1.0)
            .expect("a render");
        let other = Source::new(
            Picture::filled(80, 60, [10, 200, 30, 255]).expect("a picture"),
            &Record {
                orientation: Some(Orientation::new(1, false).exif()),
                ..Record::default()
            },
        );
        assert_eq!(
            renderer.render(&other, &edit, canvas, 1.0),
            render(&other, &edit, canvas, 1.0)
        );
    }

    #[test]
    fn a_kept_render_is_a_fresh_one_as_the_sharpening_and_vignette_change() {
        let pixels = (0..64 * 64 * 4)
            .map(|place: u32| u8::try_from(place * 37 % 251).expect("a byte"))
            .collect();
        let source = Source::new(
            Picture::new(64, 64, pixels).expect("a picture"),
            &Record::default(),
        );
        let region = Rectangle {
            x: 20,
            y: 20,
            width: 16,
            height: 16,
        };
        let mut renderer = Renderer::default();
        let mut edit = Edit::default();
        renderer
            .render(&source, &edit, region, 1.0)
            .expect("a render");
        for amount in [1.0, 0.0] {
            edit.sharpening.amount = amount;
            edit.vignette.amount = amount - 0.5;
            assert_eq!(
                renderer.render(&source, &edit, region, 1.0),
                render(&source, &edit, region, 1.0)
            );
        }
    }
}
