// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Step 1: the source sampled through the framing's mapping.
//!
//! Each pixel of the canvas is the mean of `n` by `n` bilinear taps spread
//! over it: a box filter of its footprint, so that a scaled-down proxy
//! keeps its fine detail as an average rather than aliasing it. Where a
//! canvas pixel covers two source pixels or more along its longer side,
//! the taps read the source's level halved as often as that fits -- a
//! mipmap -- so that at most two taps a side read pixels that already
//! average the rest, and a proxy reads a sixteenth of a photo's pixels
//! rather than each of them. The level and the taps are chosen for a
//! whole row of the canvas, so a region of it samples as the whole does.
//! The taps are averaged in premultiplied linear light, so that a
//! transparent edge neither darkens nor fringes (the research's §7.4). A
//! tap outside the source is transparent.
//!
//! A mapping that is a whole-pixel translation at the source's own scale
//! -- an upright photo at 100 % -- puts every tap on a source pixel's
//! centre, where bilinear sampling is the pixel itself; it is read
//! directly, the same values without the arithmetic.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{Planes, SMALLEST_LEVEL, Source, tone};
use crate::edit::Circle;
use crate::geometry::Matrix;
use crate::picture::{self, CHANNELS, Picture, Rectangle};

/// The linear values of the 8-bit encoded ones.
static DECODING: LazyLock<[f32; 256]> = LazyLock::new(crate::colour::decoding_table);

/// `picture` halved, each pixel the mean of the up to four below it in
/// premultiplied linear light; `None` where its longer side is below
/// [`SMALLEST_LEVEL`].
pub(super) fn halved(picture: &Picture) -> Option<Picture> {
    let (width, height) = (picture.width(), picture.height());
    if width.max(height) < SMALLEST_LEVEL {
        return None;
    }
    let (half_width, half_height) = (width.div_ceil(2), height.div_ceil(2));
    let table = &*DECODING;
    let encoding = &tone::ENCODING[..];
    let pixels = picture.pixels();
    let stride = picture::index(width);
    let mut halved =
        Vec::with_capacity(picture::index(half_width) * picture::index(half_height) * CHANNELS);
    for row in 0..picture::index(half_height) {
        let rows = [2 * row, (2 * row + 1).min(picture::index(height) - 1)];
        for column in 0..picture::index(half_width) {
            let columns = [2 * column, (2 * column + 1).min(stride - 1)];
            let mut sum = [0.0_f32; 4];
            for source_row in rows {
                for source_column in columns {
                    let at = (source_row * stride + source_column) * CHANNELS;
                    let alpha = f32::from(pixels[at + 3]) / 255.0;
                    sum[0] += table[usize::from(pixels[at])] * alpha;
                    sum[1] += table[usize::from(pixels[at + 1])] * alpha;
                    sum[2] += table[usize::from(pixels[at + 2])] * alpha;
                    sum[3] += alpha;
                }
            }
            if sum[3] > 0.0 {
                halved.extend_from_slice(&[
                    tone::encoded_byte(encoding, sum[0] / sum[3]),
                    tone::encoded_byte(encoding, sum[1] / sum[3]),
                    tone::encoded_byte(encoding, sum[2] / sum[3]),
                    tone::alpha_byte(sum[3] / 4.0),
                ]);
            } else {
                halved.extend_from_slice(&[0; 4]);
            }
        }
    }
    Picture::new(half_width, half_height, halved).ok()
}

/// A red-eye circle in a level's pixels.
#[derive(Debug, Clone, Copy)]
struct Pupil {
    x: f32,
    y: f32,
    radius: f32,
}

/// The planes of `region` of a canvas `canvas_width` wide whose pixels
/// `mapping` takes to the source; `None` once `cancel` is set, which is
/// looked at before each row.
pub(super) fn sampled(
    source: &Source,
    mapping: &Matrix,
    region: Rectangle,
    canvas_width: u32,
    red_eye: &[Circle],
    cancel: &AtomicBool,
) -> Option<Planes> {
    let mut planes = Planes::new(picture::index(region.width), picture::index(region.height));
    let photo = source.picture();
    if red_eye.is_empty()
        && let Some((left, top)) = whole_translation(mapping, region, photo)
    {
        copied(photo, &mut planes, left, top);
        return Some(planes);
    }
    let mut place = 0;
    for row in region.y..region.y + region.height {
        // Ordering: Relaxed -- a cancel flag that is only polled and publishes no data: on
        // seeing it the sampling only stops, reading nothing the canceller wrote before it.
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let y = f64::from(row);
        let (level, taps) = level(source, mapping, y, canvas_width);
        let picture = &source.levels()[level];
        let shrink = 1.0 / f64::from(1_u32 << level);
        let mapping = Matrix::scaling(shrink, shrink).times(mapping);
        let scale = narrowed(f64::from(picture.width()));
        let pupils: Vec<Pupil> = red_eye
            .iter()
            .map(|circle| Pupil {
                x: circle.x * scale,
                y: circle.y * narrowed(f64::from(picture.height())),
                radius: circle.radius * scale,
            })
            .collect();
        let sampler = Sampler {
            picture,
            table: &DECODING,
            pupils: &pupils,
        };
        for column in region.x..region.x + region.width {
            let [red, green, blue, alpha] = sampler.pixel(&mapping, f64::from(column), y, taps);
            planes.red[place] = red;
            planes.green[place] = green;
            planes.blue[place] = blue;
            planes.alpha[place] = alpha;
            place += 1;
        }
    }
    Some(planes)
}

/// A length of the source as an `f32`, which holds every side up to
/// 65,535 exactly.
fn narrowed(length: f64) -> f32 {
    #[expect(clippy::cast_possible_truncation, reason = "a side of at most 65,535")]
    let narrow = length as f32;
    narrow
}

/// The source pixel the canvas's top-left pixel shows, where `mapping`
/// is a translation by whole pixels at scale 1 and `region` lies inside
/// `picture` under it.
fn whole_translation(
    mapping: &Matrix,
    region: Rectangle,
    picture: &Picture,
) -> Option<(usize, usize)> {
    let m = &mapping.0;
    // Exactly the unit matrix and a whole translation: only then does
    // every tap fall on a pixel's centre.
    let exactly = |value: f64, wanted: f64| value.to_bits() == wanted.to_bits();
    let unit = exactly(m[0][0], 1.0)
        && exactly(m[0][1], 0.0)
        && exactly(m[1][0], 0.0)
        && exactly(m[1][1], 1.0)
        && exactly(m[2][0], 0.0)
        && exactly(m[2][1], 0.0)
        && exactly(m[2][2], 1.0);
    let (x, y) = (m[0][2] + f64::from(region.x), m[1][2] + f64::from(region.y));
    let whole = x.fract() == 0.0
        && y.fract() == 0.0
        && x >= 0.0
        && y >= 0.0
        && x + f64::from(region.width) <= f64::from(picture.width())
        && y + f64::from(region.height) <= f64::from(picture.height());
    // The offsets are whole and at least 0 here, and below 2^32 as the
    // region's are.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "whole, at least 0, and within the source"
    )]
    let offsets = (x as usize, y as usize);
    (unit && whole).then_some(offsets)
}

/// The planes read straight from `picture` at `left`, `top`, which the
/// planes lie inside.
fn copied(picture: &Picture, planes: &mut Planes, left: usize, top: usize) {
    let table = &*DECODING;
    let source_width = picture::index(picture.width());
    let pixels = picture.pixels();
    for row in 0..planes.height {
        let from = ((top + row) * source_width + left) * CHANNELS;
        let line = &pixels[from..from + planes.width * CHANNELS];
        let start = row * planes.width;
        for (column, pixel) in line.as_chunks::<CHANNELS>().0.iter().enumerate() {
            planes.red[start + column] = table[usize::from(pixel[0])];
            planes.green[start + column] = table[usize::from(pixel[1])];
            planes.blue[start + column] = table[usize::from(pixel[2])];
            planes.alpha[start + column] = f32::from(pixel[3]) / 255.0;
        }
    }
}

/// The level a row of the canvas reads and how many taps a side: the
/// most source pixels one canvas pixel of the row covers -- at its start,
/// middle and end -- halved as often as it stays at least one.
fn level(source: &Source, mapping: &Matrix, y: f64, width: u32) -> (usize, usize) {
    let widest = footprint(mapping, y, width);
    let mut level = 0;
    while level + 1 < source.levels().len() && widest >= f64::from(2_u32 << level) {
        level += 1;
    }
    let remaining = widest / f64::from(1_u32 << level);
    // At most eight taps a side: the remaining footprint is clamped before
    // it is made a count.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 1 to 8 above"
    )]
    let taps = (remaining - 1e-6).ceil().clamp(1.0, 8.0) as usize;
    (level, taps)
}

/// The most source pixels one canvas pixel of row `y` covers along its
/// longer side, at the row's start, middle and end; at least 1.
fn footprint(mapping: &Matrix, y: f64, width: u32) -> f64 {
    let span = |x: f64| {
        let centre = mapping.apply(x + 0.5, y + 0.5)?;
        let across = mapping.apply(x + 1.5, y + 0.5)?;
        let down = mapping.apply(x + 0.5, y + 1.5)?;
        Some(
            (across.0 - centre.0)
                .hypot(across.1 - centre.1)
                .max((down.0 - centre.0).hypot(down.1 - centre.1)),
        )
    };
    [0.0, f64::from(width) / 2.0, f64::from(width) - 1.0]
        .into_iter()
        .filter_map(span)
        .fold(1.0_f64, f64::max)
}

/// What a canvas pixel is sampled from.
struct Sampler<'a> {
    picture: &'a Picture,
    table: &'a [f32; 256],
    pupils: &'a [Pupil],
}

impl Sampler<'_> {
    /// The canvas pixel at `x`, `y`: `taps` by `taps` bilinear taps,
    /// averaged premultiplied, then divided by their alpha.
    fn pixel(&self, mapping: &Matrix, x: f64, y: f64, taps: usize) -> [f32; 4] {
        let mut sum = [0.0_f32; 4];
        let taps = u32::try_from(taps).unwrap_or(1);
        let step = 1.0 / f64::from(taps);
        for down in 0..taps {
            for across in 0..taps {
                let tap_x = x + (f64::from(across) + 0.5) * step;
                let tap_y = y + (f64::from(down) + 0.5) * step;
                // A tap the mapping sends to infinity is transparent.
                let tap = mapping
                    .apply(tap_x, tap_y)
                    .map_or([0.0; 4], |(source_x, source_y)| {
                        self.bilinear(source_x, source_y)
                    });
                for (total, value) in sum.iter_mut().zip(tap) {
                    *total += value;
                }
            }
        }
        if sum[3] <= 0.0 {
            return [0.0; 4];
        }
        #[expect(clippy::cast_precision_loss, reason = "at most 64 taps")]
        let count = (taps * taps) as f32;
        [
            sum[0] / sum[3],
            sum[1] / sum[3],
            sum[2] / sum[3],
            sum[3] / count,
        ]
    }

    /// The premultiplied linear colour at the source point `x`, `y`,
    /// interpolated between the four pixels around it.
    fn bilinear(&self, x: f64, y: f64) -> [f32; 4] {
        let (x, y) = (x - 0.5, y - 0.5);
        let (left, top) = (x.floor(), y.floor());
        #[expect(clippy::cast_possible_truncation, reason = "a fraction from 0 to 1")]
        let (across, down) = ((x - left) as f32, (y - top) as f32);
        let mut sum = [0.0_f32; 4];
        for (dy, weight_y) in [(0.0, 1.0 - down), (1.0, down)] {
            for (dx, weight_x) in [(0.0, 1.0 - across), (1.0, across)] {
                let weight = weight_x * weight_y;
                if weight > 0.0 {
                    let texel = self.texel(left + dx, top + dy);
                    for (total, value) in sum.iter_mut().zip(texel) {
                        *total += weight * value;
                    }
                }
            }
        }
        sum
    }

    /// The premultiplied linear colour of the pixel at `x`, `y`, its
    /// red-eye corrected; transparent outside the picture.
    fn texel(&self, x: f64, y: f64) -> [f32; 4] {
        let picture = self.picture;
        if x < 0.0 || y < 0.0 || x >= f64::from(picture.width()) || y >= f64::from(picture.height())
        {
            return [0.0; 4];
        }
        // Inside the picture, both are whole and below 65,535.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "whole and inside the picture"
        )]
        let (column, row) = (x as usize, y as usize);
        let at = (row * picture::index(picture.width()) + column) * CHANNELS;
        let pixel = &picture.pixels()[at..at + CHANNELS];
        let mut colour = [
            self.table[usize::from(pixel[0])],
            self.table[usize::from(pixel[1])],
            self.table[usize::from(pixel[2])],
        ];
        if !self.pupils.is_empty() {
            #[expect(clippy::cast_possible_truncation, reason = "a side of at most 65,535")]
            let centre = (x as f32 + 0.5, y as f32 + 0.5);
            colour = corrected(colour, centre, self.pupils);
        }
        let alpha = f32::from(pixel[3]) / 255.0;
        [
            colour[0] * alpha,
            colour[1] * alpha,
            colour[2] * alpha,
            alpha,
        ]
    }
}

/// A linear colour at `centre` with the red of a pupil taken out: inside a
/// circle, where red outweighs green and blue by half again, red falls to
/// their mean and the pixel darkens, fading out over the circle's outer
/// fifth (Shotwell's model).
fn corrected(colour: [f32; 3], centre: (f32, f32), pupils: &[Pupil]) -> [f32; 3] {
    let mut strength = 0.0_f32;
    for pupil in pupils {
        let (dx, dy) = (centre.0 - pupil.x, centre.1 - pupil.y);
        if dx.abs() < pupil.radius && dy.abs() < pupil.radius {
            let distance = dx.hypot(dy) / pupil.radius;
            strength = strength.max(((1.0 - distance) / 0.2).clamp(0.0, 1.0));
        }
    }
    if strength == 0.0 {
        return colour;
    }
    let [red, green, blue] = colour;
    let other = f32::midpoint(green, blue);
    let redness = red / (other + 1e-4);
    let amount = strength * ((redness - 1.5) / 1.0).clamp(0.0, 1.0);
    let darkening = 1.0 - 0.2 * amount;
    [
        (red + amount * (other - red)) * darkening,
        green * darkening,
        blue * darkening,
    ]
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use atomos_metadata::allowed::Record;

    use super::{Pupil, corrected, footprint, halved, level, sampled, whole_translation};
    use crate::geometry::Matrix;
    use crate::picture::{Picture, Rectangle};
    use crate::pipeline::Source;

    #[test]
    fn a_footprint_counts_the_pixels_a_canvas_pixel_covers() {
        assert!((footprint(&Matrix::IDENTITY, 0.0, 10) - 1.0).abs() < 1e-9);
        assert!((footprint(&Matrix::scaling(3.0, 2.0), 0.0, 10) - 3.0).abs() < 1e-9);
        let infinite = Matrix([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 0.0]]);
        assert!((footprint(&infinite, 0.0, 1) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn a_pixel_whose_taps_all_miss_the_source_is_transparent() {
        let source = Source::new(
            Picture::filled(4, 4, [200, 100, 50, 255]).expect("a picture"),
            &Record::default(),
        );
        let beside = Matrix::translation(100.5, 0.0).times(&Matrix::scaling(2.0, 2.0));
        let planes = sampled(
            &source,
            &beside,
            Rectangle::whole(2, 2),
            2,
            &[],
            &AtomicBool::new(false),
        )
        .expect("planes");
        assert!(
            planes
                .alpha
                .iter()
                .all(|alpha| alpha.to_bits() == 0.0_f32.to_bits())
        );
        assert!(
            planes
                .red
                .iter()
                .all(|red| red.to_bits() == 0.0_f32.to_bits())
        );
    }

    #[test]
    fn a_level_is_chosen_for_the_footprint_and_the_taps_for_the_rest() {
        let source = Source::new(
            Picture::filled(256, 128, [9; 4]).expect("a picture"),
            &Record::default(),
        );
        assert_eq!(source.levels().len(), 4);
        assert_eq!(level(&source, &Matrix::IDENTITY, 0.0, 10), (0, 1));
        assert_eq!(level(&source, &Matrix::scaling(1.5, 1.5), 0.0, 10), (0, 2));
        assert_eq!(level(&source, &Matrix::scaling(3.0, 3.0), 0.0, 10), (1, 2));
        assert_eq!(
            level(&source, &Matrix::scaling(40.0, 40.0), 0.0, 10),
            (3, 5)
        );
        assert_eq!(
            level(&source, &Matrix::scaling(200.0, 200.0), 0.0, 10),
            (3, 8)
        );
    }

    #[test]
    fn a_halved_level_averages_in_linear_light_and_keeps_odd_edges() {
        let picture = Picture::new(
            65,
            1,
            [[0, 0, 0, 255], [255, 255, 255, 255]]
                .iter()
                .cycle()
                .take(65)
                .flatten()
                .copied()
                .collect(),
        )
        .expect("a picture");
        let half = halved(&picture).expect("a level");
        assert_eq!((half.width(), half.height()), (33, 1));
        // Black and white average to half the light: 188 encoded, not 128.
        assert_eq!(half.pixel(0, 0), Some([188, 188, 188, 255]));
        assert_eq!(half.pixel(32, 0), Some([0, 0, 0, 255]));
        let clear = Picture::filled(64, 2, [9, 9, 9, 0]).expect("a picture");
        assert_eq!(
            halved(&clear).and_then(|half| half.pixel(0, 0)),
            Some([0; 4])
        );
        assert_eq!(
            halved(&Picture::filled(63, 63, [0; 4]).expect("a picture")),
            None
        );
    }

    #[test]
    fn only_a_whole_pixel_translation_is_read_directly() {
        let region = Rectangle::whole(4, 4);
        let source = Picture::filled(8, 8, [0; 4]).expect("a picture");
        let whole = |matrix: Matrix| whole_translation(&matrix, region, &source);
        assert_eq!(whole(Matrix::translation(2.0, 3.0)), Some((2, 3)));
        assert_eq!(whole(Matrix::translation(5.0, 0.0)), None);
        assert_eq!(whole(Matrix::translation(0.0, 5.0)), None);
        assert_eq!(whole(Matrix::translation(0.5, 0.0)), None);
        assert_eq!(whole(Matrix::translation(0.0, 0.5)), None);
        assert_eq!(whole(Matrix::translation(-1.0, 0.0)), None);
        assert_eq!(whole(Matrix::translation(0.0, -1.0)), None);
        assert_eq!(whole(Matrix::scaling(2.0, 2.0)), None);
        assert_eq!(whole(Matrix::rotation(90.0)), None);
    }

    #[test]
    fn red_is_taken_out_of_a_pupil_and_nothing_else() {
        let pupils = [Pupil {
            x: 10.0,
            y: 10.0,
            radius: 5.0,
        }];
        let fixed = corrected([0.6, 0.1, 0.1], (10.0, 10.0), &pupils);
        assert!(fixed[0] < 0.15);
        let outside = corrected([0.6, 0.1, 0.1], (30.0, 10.0), &pupils);
        assert_eq!(outside, [0.6, 0.1, 0.1]);
        let corner = corrected([0.6, 0.1, 0.1], (14.0, 14.0), &pupils);
        assert_eq!(corner, [0.6, 0.1, 0.1]);
        let skin = corrected([0.5, 0.4, 0.3], (10.0, 10.0), &pupils);
        assert_eq!(skin, [0.5, 0.4, 0.3]);
    }
}
