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
//!    channel (`tone`); the automatic correction measured on the photo
//!    (`crate::auto`) and a style's adjustments are folded into the
//!    parameters before (`crate::edit::Edit::effective`).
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
//! What it keeps are 16 bits a channel, coded by the square root of the
//! linear value (`Coded`): half the memory of single precision, and, as
//! the precision test found (measurement 0174), at most a fiftieth of an
//! 8-bit step off in the shadows a raised exposure brings up, where the
//! same 16 bits in linear light are almost a whole step off. The steps
//! after it run in single precision: steps 3 and 4 fused, a pixel at a
//! time, into one pass the compiler runs in vector lanes (`point`), and,
//! where nothing sharpens, one pass a row on to the vignette and the 8-bit
//! encoding, so that a slider's drag reads the kept planes once and
//! writes the picture once (measurement 0175).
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
mod point;
mod sampling;
mod tone;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use atomos_metadata::Orientation;
use atomos_metadata::allowed::Record;

use crate::auto::{self, Suggestion};
use crate::edit::{self, Edit};
use crate::geometry::{self, Layout};
use crate::picture::{self, CHANNELS, Picture, Rectangle};

atomos_error::error! {
    /// Why a render failed.
    #[derive(Debug, Clone, PartialEq)]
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
            // Ordering: Relaxed -- a count that only makes each source's identity its own; the
            // read-modify-write alone yields distinct values, and nothing is published through it.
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
/// premultiplied: what sampling makes and the noise reduction works on.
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

/// The colour of a region in linear light, one plane a channel: what the
/// steps after the kept planes work on.
#[derive(Debug, Clone, PartialEq, Default)]
struct ColourPlanes {
    width: usize,
    height: usize,
    red: Vec<f32>,
    green: Vec<f32>,
    blue: Vec<f32>,
}

impl ColourPlanes {
    /// Planes of `width` by `height`, black.
    #[cfg(test)]
    fn new(width: usize, height: usize) -> Self {
        let mut planes = Self::default();
        planes.resize(width, height);
        planes
    }

    /// The planes made `width` by `height`, their memory kept.
    fn resize(&mut self, width: usize, height: usize) {
        self.width = width;
        self.height = height;
        for plane in [&mut self.red, &mut self.green, &mut self.blue] {
            plane.resize(width * height, 0.0);
        }
    }

    /// Row `row`'s three channels, from column `start` for `length`.
    fn row(
        &mut self,
        row: usize,
        start: usize,
        length: usize,
    ) -> (&mut [f32], &mut [f32], &mut [f32]) {
        let range = row * self.width + start..row * self.width + start + length;
        (
            &mut self.red[range.clone()],
            &mut self.green[range.clone()],
            &mut self.blue[range],
        )
    }
}

/// The kept planes, 16 bits a channel: the colour coded by the square
/// root of its linear value held to 0 to 1, which spends the codes on
/// the shadows where the eye sees steps, and the alpha linear.
#[derive(Debug, Clone, PartialEq)]
struct Coded {
    width: usize,
    red: Vec<u16>,
    green: Vec<u16>,
    blue: Vec<u16>,
    alpha: Vec<u16>,
}

impl Coded {
    /// `planes`, coded.
    fn of(planes: &Planes) -> Self {
        let rooted = |plane: &[f32]| {
            plane
                .iter()
                .map(|value| code(value.clamp(0.0, 1.0).sqrt()))
                .collect()
        };
        Self {
            width: planes.width,
            red: rooted(&planes.red),
            green: rooted(&planes.green),
            blue: rooted(&planes.blue),
            alpha: planes
                .alpha
                .iter()
                .map(|alpha| code(alpha.clamp(0.0, 1.0)))
                .collect(),
        }
    }

    /// Row `row`'s three colour channels, from column `start` for
    /// `length`.
    fn row(&self, row: usize, start: usize, length: usize) -> (&[u16], &[u16], &[u16]) {
        let range = row * self.width + start..row * self.width + start + length;
        (
            &self.red[range.clone()],
            &self.green[range.clone()],
            &self.blue[range],
        )
    }
}

/// The 16-bit code of a value from 0 to 1, rounded to the nearest.
fn code(value: f32) -> u16 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a value of 0 to 1 scaled to 0 to 65,535.5"
    )]
    let code = (value * tone::CODES + 0.5) as u16;
    code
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

/// What a [`Renderer`] keeps: the planes after noise reduction, coded,
/// and what they were made from -- the source by its identity, the
/// framing, red-eye and noise, and the region grown by the margin, which
/// is the widest sharpening's and so never changes with the edit's.
#[derive(Debug, Clone, PartialEq)]
struct Kept {
    source: u64,
    framing: edit::Framing,
    red_eye: Vec<edit::Circle>,
    noise: edit::Noise,
    region: Rectangle,
    scale: f64,
    coded: Coded,
}

/// What a [`Renderer`] keeps of the automatic correction: its suggestion
/// and what it was measured on.
#[derive(Debug, Clone, PartialEq)]
struct Measured {
    source: u64,
    framing: edit::Framing,
    red_eye: Vec<edit::Circle>,
    suggestion: Suggestion,
}

/// The longer side of the canvas the automatic correction measures, in
/// pixels: a fixed scale, so that every region and every stripe of a
/// render takes the same suggestion.
pub const MEASURED_SIDE: u32 = 512;

/// The automatic correction's suggestion for `edit`'s framing of
/// `source`: the canvas sampled at [`MEASURED_SIDE`] pixels on its longer
/// side, or its own size if smaller, and measured ([`auto::suggested`]).
/// What a slider shows the automatic correction's share of.
///
/// # Errors
///
/// [`Error::Layout`] for a framing that cannot be laid out.
pub fn suggestion(source: &Source, edit: &Edit) -> Result<Suggestion, Error> {
    let layout = source.layout(edit)?;
    measured(source, edit, &layout, &AtomicBool::new(false))
}

/// The suggestion for `edit`'s framing of `source`, laid out as `layout`;
/// [`Error::Cancelled`] once `cancel` is set.
fn measured(
    source: &Source,
    edit: &Edit,
    layout: &Layout,
    cancel: &AtomicBool,
) -> Result<Suggestion, Error> {
    let longer = layout.width().max(layout.height());
    let scale = (f64::from(MEASURED_SIDE) / f64::from(longer)).min(1.0);
    let (width, height) = layout.size_at(scale)?;
    let mapping = layout.to_source_at(scale)?;
    let planes = sampling::sampled(
        source,
        &mapping,
        Rectangle::whole(width, height),
        width,
        &edit.red_eye,
        cancel,
    )
    .ok_or(Error::Cancelled)?;
    Ok(auto::suggested(
        &planes.red,
        &planes.green,
        &planes.blue,
        &planes.alpha,
    ))
}

/// A render that keeps its sampled and denoised planes, so that the next
/// render of the same framing, region and scale runs the steps after them
/// alone: a slider's drag costs the steps after it. It keeps the
/// automatic correction's suggestion as long as the framing stays, and
/// the planes it works in between frames.
///
/// A renderer serves one source; a program gives each source, and each
/// thread, its own.
#[derive(Debug, Clone, Default)]
pub struct Renderer {
    kept: Option<Kept>,
    measured: Option<Measured>,
    working: ColourPlanes,
    scratch: detail::Scratch,
    cancel: Arc<AtomicBool>,
}

impl Renderer {
    /// A renderer whose renders stop, with [`Error::Cancelled`], once
    /// `cancel` is set.
    #[must_use]
    pub fn cancelled_by(cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel,
            ..Self::default()
        }
    }

    /// The automatic correction's suggestion for `edit` on `source`, as
    /// kept or measured anew.
    fn suggestion(
        &mut self,
        source: &Source,
        edit: &Edit,
        layout: &Layout,
    ) -> Result<Suggestion, Error> {
        match &self.measured {
            Some(measured)
                if measured.source == source.identity()
                    && measured.framing == edit.framing
                    && measured.red_eye == edit.red_eye =>
            {
                Ok(measured.suggestion)
            }
            _ => {
                let suggestion = measured(source, edit, layout, &self.cancel)?;
                self.measured = Some(Measured {
                    source: source.identity(),
                    framing: edit.framing.clone(),
                    red_eye: edit.red_eye.clone(),
                    suggestion,
                });
                Ok(suggestion)
            }
        }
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
        let mut pixels = vec![0; region.area() * CHANNELS];
        self.render_into(source, edit, region, scale, &mut pixels)?;
        Ok(Picture::new(region.width, region.height, pixels)?)
    }

    /// The pixels of `region` of `edit`'s canvas at `scale` written into
    /// `pixels`, four bytes a pixel, row by row, as a [`Picture`] lays them
    /// out: the memory a program keeps for its frame, each thread writing
    /// its stripe into its own part, so that a slider's drag writes no
    /// fresh frame and copies none together.
    ///
    /// # Errors
    ///
    /// As [`render`], and [`Error::Picture`] for `pixels` of another
    /// length than the region's.
    pub fn render_into(
        &mut self,
        source: &Source,
        edit: &Edit,
        region: Rectangle,
        scale: f64,
        pixels: &mut [u8],
    ) -> Result<(), Error> {
        if pixels.len() != region.area() * CHANNELS {
            return Err(Error::Picture(picture::Error::Length {
                length: pixels.len(),
                width: region.width,
                height: region.height,
            }));
        }
        edit.check()?;
        let layout = source.layout(edit)?;
        let (width, height) = layout.size_at(scale)?;
        if region.within(width, height) != Some(region) {
            return Err(Error::Region { width, height });
        }
        let suggestion = if edit.auto() > 0.0 {
            Some(self.suggestion(source, edit, &layout)?)
        } else {
            None
        };
        let adjustments = edit.effective(suggestion.as_ref());
        // The margin of the widest sharpening, whatever the edit's: a drag
        // of the sharpening runs the steps after the kept ones alone.
        let margin = denoise::reach(adjustments.noise) + detail::widest_reach(scale);
        let grown = region.grown(margin, width, height);
        let kept = match self.kept.take() {
            Some(kept)
                if kept.source == source.identity()
                    && kept.framing == edit.framing
                    && kept.red_eye == edit.red_eye
                    && kept.noise == adjustments.noise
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
                going_on(&self.cancel)?;
                denoise::apply(&mut planes, adjustments.noise, source.noise, scale);
                Kept {
                    source: source.identity(),
                    framing: edit.framing.clone(),
                    red_eye: edit.red_eye.clone(),
                    noise: adjustments.noise,
                    region: grown,
                    scale,
                    coded: Coded::of(&planes),
                }
            }
        };
        let kept = &*self.kept.insert(kept);
        going_on(&self.cancel)?;
        Steps::new(edit, &adjustments, (width, height)).write(
            kept,
            (region, (width, height)),
            (&mut self.working, &mut self.scratch),
            &self.cancel,
            pixels,
        )
    }
}

/// Whether to go on: [`Error::Cancelled`] once `cancel` is set.
fn going_on(cancel: &AtomicBool) -> Result<(), Error> {
    // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data: on
    // seeing it the render only stops, reading nothing the canceller wrote before it.
    (!cancel.load(Ordering::Relaxed))
        .then_some(())
        .ok_or(Error::Cancelled)
}

/// Where `inner` starts within `outer`, which holds it: its column and
/// row.
fn offset(outer: Rectangle, inner: Rectangle) -> (usize, usize) {
    (
        picture::index(inner.x - outer.x),
        picture::index(inner.y - outer.y),
    )
}

/// A row's place as a `u32`: a region's rows are at most 65,535.
fn to_u32(row: usize) -> u32 {
    u32::try_from(row).unwrap_or(u32::MAX)
}

/// The steps after the kept planes, made once a render from the
/// effective adjustments.
struct Steps {
    tone: tone::Tone,
    colour: mix::Step,
    sharpening: edit::Sharpening,
    vignette: Option<effects::Vignette>,
}

impl Steps {
    /// The steps of `adjustments`, `edit`'s effective ones, on a canvas of
    /// `canvas` pixels.
    fn new(edit: &Edit, adjustments: &edit::Adjustments, canvas: (u32, u32)) -> Self {
        Self {
            tone: tone::Tone::new(
                adjustments,
                edit.style.as_ref().map(|applied| tone::Curving {
                    curves: &applied.style.adjustments.curves,
                    intensity: applied.intensity,
                }),
            ),
            colour: mix::Step::new(adjustments.colour, &adjustments.mix),
            sharpening: adjustments.sharpening,
            vignette: effects::Vignette::new(&adjustments.vignette, canvas),
        }
    }

    /// The pixels of `region` of a canvas of `canvas` pixels, made from
    /// `kept` by these steps in the renderer's `working` planes and the
    /// sharpening's `scratch`, written into `pixels`;
    /// [`Error::Cancelled`] once `cancel` is set.
    fn write(
        &self,
        kept: &Kept,
        (region, canvas): (Rectangle, (u32, u32)),
        (working, scratch): (&mut ColourPlanes, &mut detail::Scratch),
        cancel: &AtomicBool,
        pixels: &mut [u8],
    ) -> Result<(), Error> {
        let reach = detail::reach(self.sharpening, kept.scale);
        let line = picture::index(region.width) * CHANNELS;
        let width = picture::index(region.width);
        let (kept_left, kept_top) = offset(kept.region, region);
        let alpha = |row: usize| {
            let start = (kept_top + row) * kept.coded.width + kept_left;
            &kept.coded.alpha[start..start + width]
        };
        if reach == 0 {
            // Nothing sharpens: each row goes from the kept planes to the
            // picture in one pass, through a row of working planes.
            working.resize(width, 1);
            for (row, output) in pixels.chunks_exact_mut(line).enumerate() {
                point::row(
                    &self.tone,
                    &self.colour,
                    kept.coded.row(kept_top + row, kept_left, width),
                    working.row(0, 0, width),
                );
                self.finish(
                    (region.y + to_u32(row), region.x),
                    working.row(0, 0, width),
                    alpha(row),
                    output,
                );
            }
        } else {
            // The sharpening reads its neighbours: the rows and columns it
            // reaches are adjusted whole first.
            let needed = region.grown(reach, canvas.0, canvas.1);
            let (left, top) = offset(kept.region, needed);
            let (columns, rows) = (picture::index(needed.width), picture::index(needed.height));
            working.resize(columns, rows);
            for row in 0..rows {
                point::row(
                    &self.tone,
                    &self.colour,
                    kept.coded.row(top + row, left, columns),
                    working.row(row, 0, columns),
                );
            }
            going_on(cancel)?;
            detail::apply(working, (self.sharpening, reach), kept.scale, scratch);
            let (inner_left, inner_top) = offset(needed, region);
            for (row, output) in pixels.chunks_exact_mut(line).enumerate() {
                self.finish(
                    (region.y + to_u32(row), region.x),
                    working.row(inner_top + row, inner_left, width),
                    alpha(row),
                    output,
                );
            }
        }
        Ok(())
    }

    /// A row of the canvas, at `(row, first column)`, finished: the
    /// vignette applied to its colour and the row encoded into `output`,
    /// 8-bit sRGB, with the kept `alpha`.
    fn finish(
        &self,
        (row, first): (u32, u32),
        (red, green, blue): (&mut [f32], &mut [f32], &mut [f32]),
        alpha: &[u16],
        output: &mut [u8],
    ) {
        if let Some(vignette) = &self.vignette {
            vignette.row(row, first, (&mut *red, &mut *green, &mut *blue));
        }
        let table = &tone::ENCODING[..];
        for ((((pixel, red), green), blue), alpha) in output
            .as_chunks_mut::<CHANNELS>()
            .0
            .iter_mut()
            .zip(&*red)
            .zip(&*green)
            .zip(&*blue)
            .zip(alpha)
        {
            *pixel = [
                tone::encoded_byte(table, *red),
                tone::encoded_byte(table, *green),
                tone::encoded_byte(table, *blue),
                alpha_byte(*alpha),
            ];
        }
    }
}

/// A 16-bit linear alpha as a byte, rounded to the nearest.
fn alpha_byte(alpha: u16) -> u8 {
    let byte = (u32::from(alpha) * 255 + 32_767) / 65_535;
    u8::try_from(byte).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_metadata::Orientation;
    use atomos_metadata::allowed::Record;

    use super::{Error, Renderer, Source, render};
    use crate::edit::{self, Edit};
    use crate::geometry;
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
        bad.adjustments.light.exposure = 6.0;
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
        // Ordering: Relaxed -- the flag is set and read on this same thread.
        cancel.store(true, Ordering::Relaxed);
        // Another region is sampled anew, and the sampling stops.
        assert_eq!(
            renderer.render(&source, &Edit::default(), Rectangle::whole(30, 20), 0.5),
            Err(Error::Cancelled)
        );
        let mut kept = Renderer::cancelled_by(Arc::new(AtomicBool::new(false)));
        kept.render(&source, &Edit::default(), canvas, 0.5)
            .expect("a render");
        // Ordering: Relaxed -- the flag is set and read on this same thread.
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
                .map(|kept| (kept.region, kept.coded.red.as_ptr()))
        };
        let before = kept(&renderer);
        edit.adjustments.sharpening.amount = 1.0;
        edit.adjustments.sharpening.radius = 3.0;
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
            edit.adjustments.sharpening.amount = amount;
            edit.adjustments.vignette.amount = amount - 0.5;
            assert_eq!(
                renderer.render(&source, &edit, region, 1.0),
                render(&source, &edit, region, 1.0)
            );
        }
    }
}
