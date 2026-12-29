// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Step 2: noise reduction by wavelet shrinkage, calibrated to the photo.
//!
//! Each channel is made roughly uniform in its noise by a square root --
//! photon noise grows with the square root of the light, as Anscombe's
//! transform has it -- and split into a luminance and two colour
//! differences. Each of those is taken apart by the undecimated "a trous"
//! wavelet transform with the B3 spline (Starck and Murtagh, 1994), four
//! scales, and every detail coefficient is shrunk towards zero (Donoho's
//! soft thresholding, 1995): noise is many small coefficients, an edge a
//! few large ones.
//!
//! **How much is noise** is measured, not assumed. The photo's noise is
//! estimated once, when its source is made ([`estimated`]): the median
//! absolute finest-scale detail over 0.6745, the median of a unit
//! Gaussian's magnitude (Donoho and Johnstone, 1994), robust against the
//! few large coefficients the edges make. A render's noise is that times
//! its scale, as a proxy has averaged its noise down by about the scale.
//!
//! **How much to shrink** depends on the place: the threshold is
//! `BayesShrink`'s, the noise's variance over the signal's standard
//! deviation (Chang, Yu and Vetterli, 2000), with the signal's variance
//! taken around each coefficient -- the local mean of the squared detail
//! less the noise's -- as their spatially adaptive variant has it. A
//! flat place, where the detail is all noise, is smoothed whole; a
//! checker or an edge, whose detail stands far above the noise, keeps
//! it. The strength scales the threshold.
//!
//! The work per pixel does not grow with the strength, unlike a bilateral
//! filter's. The methods are three decades old and free of patents in
//! force.

use atomos_statistics::{Level, Sample};

use super::Planes;
use super::convolution::{convolved, extended};
use crate::edit::Noise;
use crate::picture::{self, Picture};

/// The scales of the transform.
const SCALES: usize = 4;

/// The standard deviation of each scale's detail under unit white noise,
/// for the B3 spline (Starck, Murtagh and Bijaoui, "Image Processing and
/// Data Analysis", 1998, table 2.1).
const NOISE_PER_SCALE: [f32; SCALES] = [0.890, 0.200, 0.086, 0.041];

/// The B3 spline's taps.
const TAPS: [f32; 5] = [1.0 / 16.0, 4.0 / 16.0, 6.0 / 16.0, 4.0 / 16.0, 1.0 / 16.0];

/// The median of a unit Gaussian's magnitude.
const GAUSSIAN_MEDIAN: f32 = 0.674_49;

/// The most pixels the estimate reads: a grid over a larger photo.
const MOST_SAMPLES: usize = 1 << 20;

/// The noise of a photo: the standard deviation of the noise of its
/// luminance and its two colour differences, in the square root's units,
/// at its own scale.
pub(super) type Deviations = [f32; 3];

/// The luminance and the two colour differences of a linear colour, each
/// channel under a square root.
fn channels(red: f32, green: f32, blue: f32) -> [f32; 3] {
    let (red, green, blue) = (
        red.max(0.0).sqrt(),
        green.max(0.0).sqrt(),
        blue.max(0.0).sqrt(),
    );
    [(red + green + blue) / 3.0, red - green, blue - green]
}

/// The noise of `picture`, estimated from its finest-scale detail on a
/// grid of at most [`MOST_SAMPLES`] pixels: the detail is the pixel less
/// its B3 spline smoothing, which is the transform's first scale. Clipped
/// pixels and flat places are left out, so that a photo mostly sky or
/// paper is measured by the rest, and the estimate is never below the
/// 8-bit quantisation's.
pub(super) fn estimated(picture: &Picture) -> Deviations {
    let decoding = crate::colour::decoding_table();
    let (width, height) = (
        picture::index(picture.width()),
        picture::index(picture.height()),
    );
    let pixels = picture.pixels();
    let at = |column: usize, row: usize| {
        let place = (row * width + column) * picture::CHANNELS;
        channels(
            decoding[usize::from(pixels[place])],
            decoding[usize::from(pixels[place + 1])],
            decoding[usize::from(pixels[place + 2])],
        )
    };
    // The grid's step: the smallest that reads no more than the most.
    let mut step = 1;
    while width.div_ceil(step) * height.div_ceil(step) > MOST_SAMPLES {
        step += 1;
    }
    let mut details: [Vec<f64>; 3] = Default::default();
    for row in (0..height).step_by(step) {
        for column in (0..width).step_by(step) {
            // A clipped pixel -- every channel black or white, a blown sky
            // or a scanned page's paper -- holds no noise to measure.
            let place = (row * width + column) * picture::CHANNELS;
            if pixels[place..place + 3]
                .iter()
                .all(|byte| matches!(byte, 0 | 255))
            {
                continue;
            }
            let mut smooth = [0.0_f32; 3];
            for (vertical, down) in TAPS.iter().enumerate() {
                for (horizontal, across) in TAPS.iter().enumerate() {
                    let near = at(
                        extended(column, horizontal, TAPS.len(), 1, width),
                        extended(row, vertical, TAPS.len(), 1, height),
                    );
                    for (total, value) in smooth.iter_mut().zip(near) {
                        *total += down * across * value;
                    }
                }
            }
            for ((detail, value), smooth) in details.iter_mut().zip(at(column, row)).zip(smooth) {
                // A detail of exactly nothing is a flat place, not noise.
                let magnitude = (value - smooth).abs();
                if magnitude > 0.0 {
                    detail.push(f64::from(magnitude));
                }
            }
        }
    }
    // The least noise an 8-bit photo has: its quantisation, a step of
    // the square root at mid grey over the square root of twelve, the
    // deviation of a uniform error of one step.
    let roots = decoding.map(f32::sqrt);
    let quantisation = (roots[129] - roots[127]) / 2.0 / 12.0_f32.sqrt();
    details.map(|mut magnitudes| {
        // The median by the one definition, found by selection; no sample
        // left -- a photo all flat or clipped -- is the floor's.
        let median = Sample::quantile_of_unordered(&mut magnitudes, Level::MEDIAN).unwrap_or(0.0);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a median of `f32` details, which an `f32` holds to its precision"
        )]
        let median = median as f32;
        (median / GAUSSIAN_MEDIAN / NOISE_PER_SCALE[0]).max(quantisation)
    })
}

/// How far the shrinkage reaches from a pixel, in pixels of the canvas:
/// the B3 spline's two taps either side at holes 1, 2, 4 and 8, and the
/// signal's local variance at the last scale two taps of 8 further.
pub(super) fn reach(noise: Noise) -> u32 {
    if noise == Noise::default() {
        0
    } else {
        2 * (1 + 2 + 4 + 8) + 2 * 8
    }
}

/// `planes` with their noise reduced as `noise` asks, at a render's
/// `scale`, for a photo whose noise is `deviations`.
pub(super) fn apply(planes: &mut Planes, noise: Noise, deviations: Deviations, scale: f64) {
    if noise == Noise::default() {
        return;
    }
    #[expect(clippy::cast_possible_truncation, reason = "a scale from 0 to 1")]
    let scale = scale as f32;
    let (width, height) = (planes.width, planes.height);
    let mut split: [Vec<f32>; 3] = Default::default();
    for ((red, green), blue) in planes.red.iter().zip(&planes.green).zip(&planes.blue) {
        for (plane, value) in split.iter_mut().zip(channels(*red, *green, *blue)) {
            plane.push(value);
        }
    }
    let strengths = [noise.luminance, noise.colour, noise.colour];
    for ((plane, deviation), strength) in split.iter_mut().zip(deviations).zip(strengths) {
        shrunk(plane, width, height, deviation * scale, strength);
    }
    let [luminance, red_difference, blue_difference] = &split;
    for (place, ((luminance, red_difference), blue_difference)) in luminance
        .iter()
        .zip(red_difference)
        .zip(blue_difference)
        .enumerate()
    {
        let green = luminance - (red_difference + blue_difference) / 3.0;
        let red = green + red_difference;
        let blue = green + blue_difference;
        planes.red[place] = red.max(0.0).powi(2);
        planes.green[place] = green.max(0.0).powi(2);
        planes.blue[place] = blue.max(0.0).powi(2);
    }
}

/// `plane` with each scale's detail shrunk by `strength` times its
/// `BayesShrink` threshold, for noise of standard deviation `deviation`.
fn shrunk(plane: &mut [f32], width: usize, height: usize, deviation: f32, strength: f32) {
    if deviation <= 0.0 || strength <= 0.0 {
        return;
    }
    // Six planes for every scale, made once: a stripe of a 24-megapixel
    // export on each of many threads allocates no more than it must.
    let mut coarse = plane.to_vec();
    let mut result = vec![0.0_f32; plane.len()];
    let mut smoother = vec![0.0_f32; plane.len()];
    let mut energy = vec![0.0_f32; plane.len()];
    let mut local = vec![0.0_f32; plane.len()];
    let mut across = vec![0.0_f32; plane.len()];
    for (scale, noise) in NOISE_PER_SCALE.iter().enumerate() {
        let hole = 1 << scale;
        convolved(
            &coarse,
            &mut smoother,
            &mut across,
            (width, height),
            &TAPS,
            hole,
        );
        for ((energy, fine), smooth) in energy.iter_mut().zip(&coarse).zip(&smoother) {
            *energy = (fine - smooth).powi(2);
        }
        convolved(
            &energy,
            &mut local,
            &mut across,
            (width, height),
            &TAPS,
            hole,
        );
        let variance = (deviation * noise).powi(2);
        for (((total, fine), smooth), local) in
            result.iter_mut().zip(&coarse).zip(&smoother).zip(&local)
        {
            let detail = fine - smooth;
            let signal = (local - variance).max(0.0).sqrt().max(1e-12);
            let threshold = strength * variance / signal;
            *total += detail.signum() * (detail.abs() - threshold).max(0.0);
        }
        std::mem::swap(&mut coarse, &mut smoother);
    }
    for ((value, total), smooth) in plane.iter_mut().zip(&result).zip(&coarse) {
        *value = total + smooth;
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::random::Seeded;

    use super::{estimated, reach, shrunk};
    use crate::edit::Noise;
    use crate::picture::Picture;

    #[test]
    fn the_reach_is_nothing_without_noise_reduction() {
        assert_eq!(reach(Noise::default()), 0);
        assert_eq!(
            reach(Noise {
                luminance: 0.5,
                colour: 0.0
            }),
            46
        );
    }

    #[test]
    fn the_shrinkage_reaches_as_far_as_its_reach_and_no_further() {
        let far = usize::try_from(reach(Noise {
            luminance: 1.0,
            colour: 0.0,
        }))
        .expect("a reach");
        let (width, centre) = (2 * far + 21, far + 10);
        let mut stream = Seeded::new(11);
        let base: Vec<f32> = (0..width)
            .map(|_| {
                0.3 + f32::from(u16::try_from(stream.draw() >> 48).expect("16 bits")) / 65_536.0
                    * 0.4
            })
            .collect();
        // The centre's value with the pixel at `changed` raised, if any:
        // raised far out of any photo's range, so that its weight at the
        // reach's last tap, a sixteenth to the fifth, still shows in
        // single precision.
        let centred = |changed: Option<usize>| {
            let mut plane = base.clone();
            if let Some(place) = changed {
                plane[place] += 1000.0;
            }
            shrunk(&mut plane, width, 1, 0.02, 1.0);
            plane[centre].to_bits()
        };
        let unchanged = centred(None);
        assert_eq!(centred(Some(centre + far + 1)), unchanged);
        assert_eq!(centred(Some(centre - far - 1)), unchanged);
        assert_ne!(centred(Some(centre + far)), unchanged);
        assert_ne!(centred(Some(centre - far)), unchanged);
    }

    /// A grey picture of `width` by `height` with grain of up to `grain`
    /// steps either way, drawn from the workspace's seeded stream.
    fn grainy(width: u32, height: u32, grain: u32) -> Picture {
        let mut stream = Seeded::new(7);
        let mut pixels = Vec::new();
        for _ in 0..width * height {
            let offset =
                u32::try_from(stream.up_to(u64::from(2 * grain))).expect("at most twice the grain");
            let value = u8::try_from(128 + offset - grain).expect("a byte");
            pixels.extend_from_slice(&[value, value, value, 255]);
        }
        Picture::new(width, height, pixels).expect("a picture")
    }

    #[test]
    fn the_estimate_grows_with_the_grain_from_the_quantisation_floor() {
        let flat = estimated(&Picture::filled(40, 30, [90, 90, 90, 255]).expect("a picture"));
        // One 8-bit step at mid grey is about 0.0039 in the square-root
        // domain; its uniform error's deviation a twelfth's root of that.
        let floor = flat[0];
        assert!((floor - 0.0039 / 12.0_f32.sqrt()).abs() < 1e-4, "{floor}");
        assert_eq!(flat.map(f32::to_bits), [floor.to_bits(); 3]);
        let light = estimated(&grainy(64, 48, 4))[0];
        let heavy = estimated(&grainy(64, 48, 8))[0];
        assert!(light > 0.0);
        let ratio = heavy / light;
        assert!((1.6..2.4).contains(&ratio), "{ratio}");
        // A grey's colour differences are the quantisation's alone.
        assert_eq!(estimated(&grainy(64, 48, 8))[1].to_bits(), floor.to_bits());
        // A photo larger than the grid is read on a grid.
        let large = estimated(&grainy(1100, 1000, 8))[0];
        assert!((large / heavy - 1.0).abs() < 0.2, "{large} {heavy}");
    }

    #[test]
    fn a_photo_mostly_clipped_is_measured_by_the_rest() {
        // 55 per cent of the pixels white, the rest the grain of `grainy`.
        let grain = grainy(200, 100, 8);
        let mut pixels = grain.pixels().to_vec();
        for pixel in pixels.as_chunks_mut::<4>().0.iter_mut().take(200 * 55) {
            pixel.copy_from_slice(&[255, 255, 255, 255]);
        }
        let sky = estimated(&Picture::new(200, 100, pixels).expect("a picture"))[0];
        let whole = estimated(&grain)[0];
        assert!((sky / whole - 1.0).abs() < 0.25, "{sky} {whole}");
    }

    #[test]
    fn shrinkage_removes_the_noise_of_a_flat_place_and_keeps_a_fine_checker() {
        let width = 64;
        // The left half a checker of two-pixel squares, 0.3 against 0.7;
        // the right half flat at 0.5; both with a wiggle of 0.01.
        let clean = |place: usize| {
            let (column, row) = (place % width, place / width);
            if column < width / 2 {
                if (column / 2 + row / 2).is_multiple_of(2) {
                    0.3
                } else {
                    0.7
                }
            } else {
                0.5
            }
        };
        let wiggle = |place: usize| {
            if (place * 7 + place / width).is_multiple_of(3) {
                0.01
            } else {
                -0.005
            }
        };
        let mut plane: Vec<f32> = (0..width * 32)
            .map(|place| clean(place) + wiggle(place))
            .collect();
        let error = |plane: &[f32], columns: std::ops::Range<usize>| {
            let mut sum = 0.0_f32;
            let mut count = 0.0_f32;
            for row in 8..24 {
                for column in columns.clone() {
                    let position = row * width + column;
                    sum += (plane[position] - clean(position)).powi(2);
                    count += 1.0;
                }
            }
            (sum / count).sqrt()
        };
        let (flat_before, checker_before) = (error(&plane, 40..56), error(&plane, 8..24));
        shrunk(&mut plane, width, 32, 0.008, 1.0);
        let (flat_after, checker_after) = (error(&plane, 40..56), error(&plane, 8..24));
        assert!(flat_after < 0.5 * flat_before, "{flat_after} {flat_before}");
        // The checker's squares differ by 0.4: what error is left is the
        // wiggle, not the checker smoothed away.
        assert!(
            checker_after < 1.1 * checker_before,
            "{checker_after} {checker_before}"
        );
        let untouched = plane.clone();
        shrunk(&mut plane, width, 32, 0.0, 1.0);
        shrunk(&mut plane, width, 32, 0.008, 0.0);
        assert_eq!(plane, untouched);
    }
}
