// SPDX-License-Identifier: GPL-3.0-or-later

//! The point adjustments -- steps 3 and 4 -- and the vignette written a
//! second time, in double precision and straight from their definitions
//! in the model's documentation, with the C library's power, cube root,
//! arctangent, exponential, sine and cosine: what the render, in single
//! precision, with its tables, polynomials and 16-bit kept planes, is
//! held to. The curves are evaluated by `Curve::at`, which has tests of
//! its own: what is held to the reference is how the tone composes them.

use atomos_image_viewer_model::edit::{Adjustments, Band, Curves, Edit, Shift, Vignette};

/// sRGB decoding.
pub(crate) fn decoded(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// sRGB encoding.
pub(crate) fn encoded(linear: f64) -> f64 {
    if linear <= 0.003_130_8 {
        linear * 12.92
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// The 8-bit value of a linear one, clamped and rounded.
pub(crate) fn byte(linear: f64) -> f64 {
    (encoded(linear.clamp(0.0, 1.0)) * 255.0).round()
}

/// The gains of white balance and exposure.
pub(crate) fn gains(adjustments: &Adjustments) -> [f64; 3] {
    let temperature = f64::from(adjustments.white_balance.temperature);
    let tint = f64::from(adjustments.white_balance.tint);
    let (red, green, blue) = (
        (0.5 * temperature).exp2(),
        (-0.35 * tint).exp2(),
        (-0.5 * temperature).exp2(),
    );
    let grey = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    let exposure = f64::from(adjustments.light.exposure).exp2();
    [
        red / grey * exposure,
        green / grey * exposure,
        blue / grey * exposure,
    ]
}

/// One channel's light: the gain in linear light, then the white and
/// black points, shadows, highlights and contrast on the encoded value,
/// then each of `layers` -- a set of curves and its intensity -- its master
/// curve and the curve of `channel`, 0 to 2 for red to blue, blended with
/// the identity by the intensity.
pub(crate) fn toned(
    adjustments: &Adjustments,
    layers: &[(&Curves, f64)],
    channel: usize,
    gain: f64,
    linear: f64,
) -> f64 {
    let light = &adjustments.light;
    let white = 1.0 - 0.25 * f64::from(light.whites);
    let black = -0.1 * f64::from(light.blacks);
    let mut value = ((encoded(linear * gain) - black) / (white - black)).clamp(0.0, 1.0);
    let shadows = value * (1.0 - value) * (1.0 - value) * 6.75;
    let highlights = value * value * (1.0 - value) * 6.75;
    value += 0.12 * (f64::from(light.shadows) * shadows + f64::from(light.highlights) * highlights);
    let tau = std::f64::consts::TAU;
    value -= 0.75 * f64::from(light.contrast) * (tau * value).sin() / tau;
    value = value.clamp(0.0, 1.0);
    for (curves, intensity) in layers {
        let own = [&curves.red, &curves.green, &curves.blue][channel];
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a curve is defined in single precision"
        )]
        let through = f64::from(own.at(curves.master.at(value as f32)));
        value += intensity * (through - value);
    }
    decoded(value)
}

/// `OKLab` of a linear colour.
fn oklab([red, green, blue]: [f64; 3]) -> [f64; 3] {
    let long = (0.412_221_470_8 * red + 0.536_332_536_3 * green + 0.051_445_992_9 * blue).cbrt();
    let medium = (0.211_903_498_2 * red + 0.680_699_545_1 * green + 0.107_396_956_6 * blue).cbrt();
    let short = (0.088_302_461_9 * red + 0.281_718_837_6 * green + 0.629_978_700_5 * blue).cbrt();
    [
        0.210_454_255_3 * long + 0.793_617_785 * medium - 0.004_072_046_8 * short,
        1.977_998_495_1 * long - 2.428_592_205 * medium + 0.450_593_709_9 * short,
        0.025_904_037_1 * long + 0.782_771_766_2 * medium - 0.808_675_766 * short,
    ]
}

/// The linear colour of an `OKLab` one.
fn linear([l, a, b]: [f64; 3]) -> [f64; 3] {
    let long = (l + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
    let medium = (l - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
    let short = (l - 0.089_484_177_5 * a - 1.291_485_548 * b).powi(3);
    [
        4.076_741_662_1 * long - 3.307_711_591_3 * medium + 0.230_969_929_2 * short,
        -1.268_438_004_6 * long + 2.609_757_401_1 * medium - 0.341_319_396_5 * short,
        -0.004_196_086_3 * long - 0.703_418_614_7 * medium + 1.707_614_701 * short,
    ]
}

/// The weights of the eight bands at `hue`: two neighbours share it, by a
/// smooth step of where it lies between their centres.
fn weights(hue: f64) -> [f64; 8] {
    let mut weights = [0.0; 8];
    for place in 0..8 {
        let next = (place + 1) % 8;
        let start = f64::from(Band::ALL[place].hue());
        let mut end = f64::from(Band::ALL[next].hue());
        if end <= start {
            end += 360.0;
        }
        let position = if hue < start { hue + 360.0 } else { hue };
        if position < end {
            let fraction = (position - start) / (end - start);
            let step = fraction * fraction * (3.0 - 2.0 * fraction);
            weights[place] = 1.0 - step;
            weights[next] = step;
            break;
        }
    }
    weights
}

/// A linear colour with the colour step of `adjustments` applied.
pub(crate) fn coloured(adjustments: &Adjustments, colour: [f64; 3]) -> [f64; 3] {
    let [l, a, b] = oklab(colour);
    let chroma = a.hypot(b);
    if chroma < 1e-6 {
        return colour;
    }
    let hue = b.atan2(a).to_degrees().rem_euclid(360.0);
    let shift = weights(hue).iter().zip(&adjustments.mix).fold(
        [0.0; 3],
        |sum, (weight, shift): (&f64, &Shift)| {
            [
                sum[0] + weight * f64::from(shift.hue),
                sum[1] + weight * f64::from(shift.saturation),
                sum[2] + weight * f64::from(shift.luminance),
            ]
        },
    );
    let vibrance = f64::from(adjustments.colour.vibrance);
    let skin = 55.0_f64.to_radians();
    let cosine = (a * skin.cos() + b * skin.sin()) / chroma;
    let spared = if vibrance > 0.0 {
        1.0 - 0.5 * (2.0 * (180.0 / std::f64::consts::PI).powi(2) / 400.0 * (cosine - 1.0)).exp()
    } else {
        1.0
    };
    let dullness = 1.0 - (chroma / 0.25).min(1.0);
    let factor = ((1.0 + f64::from(adjustments.colour.saturation))
        * (1.0 + vibrance * spared * dullness)
        * (1.0 + shift[1]))
        .max(0.0);
    let lightness = (l + 0.2 * shift[2] * (chroma / 0.1).min(1.0)).max(0.0);
    let (sine, cosine) = (shift[0] * 30.0).to_radians().sin_cos();
    let (a, b) = (a * cosine - b * sine, a * sine + b * cosine);
    linear([lightness, a * factor, b * factor]).map(|value| value.max(0.0))
}

/// The light of each channel of a linear colour, then its colour, as
/// `edit` without its automatic correction asks: its own adjustments with
/// its style's laid over -- the numbers by `Adjustments::styled`, the
/// style's curves before the edit's own.
pub(crate) fn adjusted(edit: &Edit, colour: [f64; 3]) -> [f64; 3] {
    let mut layers = Vec::new();
    let adjustments = match &edit.style {
        Some(applied) => {
            layers.push((
                &applied.style.adjustments.curves,
                f64::from(applied.intensity),
            ));
            edit.adjustments
                .styled(&applied.style.adjustments, applied.intensity)
        }
        None => edit.adjustments.clone(),
    };
    layers.push((&edit.adjustments.curves, 1.0));
    let gains = gains(&adjustments);
    let toned = [0, 1, 2].map(|channel| {
        toned(
            &adjustments,
            &layers,
            channel,
            gains[channel],
            colour[channel],
        )
    });
    coloured(&adjustments, toned)
}

/// A linear colour at canvas pixel `(column, row)` of a canvas of
/// `width` by `height` with `vignette` applied: past the midpoint of the
/// distance from the centre -- in halves of the sides, stretched towards
/// halves of the shorter side by the roundness -- a smooth step over 0.8
/// towards black or white.
pub(crate) fn vignetted(
    vignette: &Vignette,
    (width, height): (u32, u32),
    (column, row): (u32, u32),
    colour: [f64; 3],
) -> [f64; 3] {
    let (width, height) = (f64::from(width), f64::from(height));
    let shorter = width.min(height);
    let roundness = f64::from(vignette.roundness);
    let x = (f64::from(column) + 0.5 - width / 2.0) / (width / 2.0)
        * (1.0 + roundness * (width / shorter - 1.0));
    let y = (f64::from(row) + 0.5 - height / 2.0) / (height / 2.0)
        * (1.0 + roundness * (height / shorter - 1.0));
    let fraction = ((x.hypot(y) - f64::from(vignette.midpoint)) / 0.8).clamp(0.0, 1.0);
    let strength = fraction * fraction * (3.0 - 2.0 * fraction) * f64::from(vignette.amount);
    colour.map(|value| {
        if strength < 0.0 {
            value * (1.0 + strength)
        } else {
            value + (1.0 - value).max(0.0) * strength
        }
    })
}
