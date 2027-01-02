// SPDX-License-Identifier: GPL-3.0-or-later

//! How far two frames of eight-bit sRGB lie apart, as a person sees it:
//! CIEDE2000 (CIE 142-2001; the formulas as Sharma, Wu and Dalal, "The
//! CIEDE2000 color-difference formula: implementation notes, supplementary
//! test data, and mathematical observations", Color Research & Application
//! 30, 2005, set them out), each pixel taken from sRGB (IEC 61966-2-1) into
//! CIELAB under D65. A difference under one is not seen side by side. And
//! the reference a reduced frame is measured against: the whole frame
//! averaged in linear light.

/// The mean and the largest CIEDE2000 difference of two frames of eight-bit
/// RGB pixels of the same size.
pub(crate) fn differences(first: &[u8], second: &[u8]) -> (f64, f64) {
    assert_eq!(first.len(), second.len(), "frames of one size");
    let mut sum = 0.0;
    let mut largest: f64 = 0.0;
    let pixels = first
        .as_chunks::<3>()
        .0
        .iter()
        .zip(second.as_chunks::<3>().0);
    let mut count = 0_u32;
    for (one, other) in pixels {
        let difference = ciede2000(lab(*one), lab(*other));
        sum += difference;
        largest = largest.max(difference);
        count += 1;
    }
    (sum / f64::from(count.max(1)), largest)
}

/// An eight-bit sRGB sample in linear light (IEC 61966-2-1).
fn linear(sample: u8) -> f64 {
    let encoded = f64::from(sample) / 255.0;
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// Linear light as an eight-bit sRGB sample, rounded.
fn encoded(light: f64) -> u8 {
    let encoded = if light <= 0.003_130_8 {
        light * 12.92
    } else {
        1.055 * light.powf(1.0 / 2.4) - 0.055
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0 to 255"
    )]
    let sample = (encoded * 255.0).round().clamp(0.0, 255.0) as u8;
    sample
}

/// A frame of eight-bit sRGB pixels of `width` by `height` reduced by
/// `by` a side as a reference reduces it: each `by` by `by` block -- cut
/// at the right and the bottom where the sides are no multiple -- averaged
/// in linear light, a pixel of the reduced frame of `width.div_ceil(by)` by
/// `height.div_ceil(by)`.
pub(crate) fn averaged_in_linear_light(pixels: &[u8], width: u32, height: u32, by: u32) -> Vec<u8> {
    let (wide, high, by) = (width as usize, height as usize, by.max(1) as usize);
    let mut reduced = Vec::with_capacity(wide.div_ceil(by) * high.div_ceil(by) * 3);
    for top in (0..high).step_by(by) {
        for left in (0..wide).step_by(by) {
            let mut sums = [0.0; 3];
            let mut count = 0.0;
            for y in top..(top + by).min(high) {
                for x in left..(left + by).min(wide) {
                    let at = (y * wide + x) * 3;
                    for (sum, &sample) in sums.iter_mut().zip(&pixels[at..at + 3]) {
                        *sum += linear(sample);
                    }
                    count += 1.0;
                }
            }
            reduced.extend(sums.map(|sum| encoded(sum / count)));
        }
    }
    reduced
}

/// An eight-bit sRGB colour in CIELAB, D65.
fn lab(rgb: [u8; 3]) -> [f64; 3] {
    let [red, green, blue] = rgb.map(linear);
    // sRGB's primaries and D65 into XYZ (IEC 61966-2-1), then over D65's
    // white.
    let x = (0.412_456_4 * red + 0.357_576_1 * green + 0.180_437_5 * blue) / 0.950_47;
    let y = 0.212_672_9 * red + 0.715_152_2 * green + 0.072_175 * blue;
    let z = (0.019_333_9 * red + 0.119_192 * green + 0.950_304_1 * blue) / 1.088_83;
    let f = |t: f64| {
        if t > 216.0 / 24_389.0 {
            t.cbrt()
        } else {
            (24_389.0 / 27.0 * t + 16.0) / 116.0
        }
    };
    let (fx, fy, fz) = (f(x), f(y), f(z));
    [116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)]
}

/// CIEDE2000 between two CIELAB colours, its weights one.
fn ciede2000(first: [f64; 3], second: [f64; 3]) -> f64 {
    let [l1, a1, b1] = first;
    let [l2, a2, b2] = second;
    let c_mean = f64::midpoint(a1.hypot(b1), a2.hypot(b2));
    let g_factor = 0.5 * (1.0 - (c_mean.powi(7) / (c_mean.powi(7) + 25.0_f64.powi(7))).sqrt());
    let (a1, a2) = ((1.0 + g_factor) * a1, (1.0 + g_factor) * a2);
    let (c1, c2) = (a1.hypot(b1), a2.hypot(b2));
    let hue = |a: f64, b: f64| {
        if a == 0.0 && b == 0.0 {
            0.0
        } else {
            b.atan2(a).to_degrees().rem_euclid(360.0)
        }
    };
    let (h1, h2) = (hue(a1, b1), hue(a2, b2));
    let delta_l = l2 - l1;
    let delta_c = c2 - c1;
    let delta_h = if c1 * c2 == 0.0 {
        0.0
    } else if (h2 - h1).abs() <= 180.0 {
        h2 - h1
    } else if h2 - h1 > 180.0 {
        h2 - h1 - 360.0
    } else {
        h2 - h1 + 360.0
    };
    let delta_hue = 2.0 * (c1 * c2).sqrt() * (delta_h / 2.0).to_radians().sin();
    let l_mean = f64::midpoint(l1, l2);
    let c_mean = f64::midpoint(c1, c2);
    let h_mean = if c1 * c2 == 0.0 {
        h1 + h2
    } else if (h1 - h2).abs() <= 180.0 {
        f64::midpoint(h1, h2)
    } else if h1 + h2 < 360.0 {
        (h1 + h2 + 360.0) / 2.0
    } else {
        (h1 + h2 - 360.0) / 2.0
    };
    let t_factor = 1.0 - 0.17 * (h_mean - 30.0).to_radians().cos()
        + 0.24 * (2.0 * h_mean).to_radians().cos()
        + 0.32 * (3.0 * h_mean + 6.0).to_radians().cos()
        - 0.20 * (4.0 * h_mean - 63.0).to_radians().cos();
    let s_l = 1.0 + 0.015 * (l_mean - 50.0).powi(2) / (20.0 + (l_mean - 50.0).powi(2)).sqrt();
    let s_c = 1.0 + 0.045 * c_mean;
    let s_h = 1.0 + 0.015 * c_mean * t_factor;
    let theta = 30.0 * (-((h_mean - 275.0) / 25.0).powi(2)).exp();
    let r_c = 2.0 * (c_mean.powi(7) / (c_mean.powi(7) + 25.0_f64.powi(7))).sqrt();
    let r_t = -r_c * (2.0 * theta).to_radians().sin();
    let (l, c, h) = (delta_l / s_l, delta_c / s_c, delta_hue / s_h);
    (l * l + c * c + h * h + r_t * c * h).sqrt()
}

/// Sharma, Wu and Dalal's test pairs (their table 1), the first, the
/// seventh and the seventeenth -- a blue, a grey and a hue across red --
/// with the differences they give to four places.
pub(crate) fn the_formula_holds_to_its_published_pairs() {
    for (first, second, expected) in [
        ([50.0, 2.6772, -79.7751], [50.0, 0.0, -82.7485], 2.0425),
        ([50.0, 0.0, 0.0], [50.0, -1.0, 2.0], 2.3669),
        ([50.0, 2.5, 0.0], [73.0, 25.0, -18.0], 27.1492),
    ] {
        let difference = ciede2000(first, second);
        assert!(
            (difference - expected).abs() < 5e-5,
            "{first:?} {second:?}: {difference}, published {expected}"
        );
    }
}
