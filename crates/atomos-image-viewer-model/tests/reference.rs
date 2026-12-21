// SPDX-License-Identifier: GPL-3.0-or-later

//! The pipeline's point adjustments held to a reference written
//! independently in double precision, straight from their definitions:
//! every 8-bit output within one step of it (the research's E3 precision
//! test). The render computes in single precision and looks its tone and
//! its encoding up in tables; this shows that neither costs a visible
//! step on a ramp through every value.

use atomos_image_viewer_model::edit::Edit;
use atomos_image_viewer_model::metadata::Record;
use atomos_image_viewer_model::picture::{Picture, Rectangle};
use atomos_image_viewer_model::pipeline::{Source, render};

/// The ramp: every 8-bit grey, and every value of red, green and blue
/// against a mid-tone of the other two.
fn ramp() -> Picture {
    let mut pixels = Vec::new();
    for row in 0..4_u8 {
        for value in 0..=255_u8 {
            let pixel = match row {
                0 => [value, value, value],
                1 => [value, 128, 96],
                2 => [96, value, 128],
                _ => [128, 96, value],
            };
            pixels.extend_from_slice(&pixel);
            pixels.push(255);
        }
    }
    Picture::new(256, 4, pixels).expect("a ramp")
}

/// sRGB decoding, in double precision.
fn decoded(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// sRGB encoding, in double precision.
fn encoded(linear: f64) -> f64 {
    if linear <= 0.003_130_8 {
        linear * 12.92
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// The reference of the light alone (no curves), one channel: the
/// definition the model's documentation states.
fn toned(edit: &Edit, gain: f64, linear: f64) -> f64 {
    let light = &edit.light;
    let white = 1.0 - 0.25 * f64::from(light.whites);
    let black = -0.1 * f64::from(light.blacks);
    let mut value = ((encoded(linear * gain) - black) / (white - black)).clamp(0.0, 1.0);
    let shadows = value * (1.0 - value) * (1.0 - value) * 6.75;
    let highlights = value * value * (1.0 - value) * 6.75;
    value += 0.12 * (f64::from(light.shadows) * shadows + f64::from(light.highlights) * highlights);
    let tau = std::f64::consts::TAU;
    value -= 0.75 * f64::from(light.contrast) * (tau * value).sin() / tau;
    decoded(value.clamp(0.0, 1.0))
}

/// The gains of white balance and exposure, in double precision.
fn gains(edit: &Edit) -> [f64; 3] {
    let temperature = f64::from(edit.white_balance.temperature);
    let tint = f64::from(edit.white_balance.tint);
    let (red, green, blue) = (
        (0.5 * temperature).exp2(),
        (-0.35 * tint).exp2(),
        (-0.5 * temperature).exp2(),
    );
    let grey = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    let exposure = f64::from(edit.light.exposure).exp2();
    [
        red / grey * exposure,
        green / grey * exposure,
        blue / grey * exposure,
    ]
}

/// The render of the ramp under `edit`, and the reference's, compared.
fn worst(edit: &Edit) -> u8 {
    let source = Source::new(ramp(), &Record::default());
    let rendered = render(&source, edit, Rectangle::whole(256, 4), 1.0).expect("a render");
    let gains = gains(edit);
    let mut worst = 0;
    for (input, output) in ramp()
        .pixels()
        .as_chunks::<4>()
        .0
        .iter()
        .zip(rendered.pixels().as_chunks::<4>().0)
    {
        for channel in 0..3 {
            let linear = decoded(f64::from(input[channel]) / 255.0);
            let expected = (encoded(toned(edit, gains[channel], linear)) * 255.0).round();
            let got = f64::from(output[channel]);
            let difference = (expected - got).abs();
            assert!(
                difference <= 1.0,
                "{input:?} gives {output:?}, not {expected} in channel {channel}"
            );
            if difference > 0.0 {
                worst = 1;
            }
        }
    }
    worst
}

#[test]
fn the_neutral_edit_reproduces_every_value_exactly() {
    assert_eq!(worst(&Edit::default()), 0);
}

#[test]
fn every_light_is_within_a_step_of_its_reference() {
    type Setting = (&'static str, fn(&mut Edit));
    let settings: [Setting; 9] = [
        ("exposure", |edit| edit.light.exposure = 1.7),
        ("underexposure", |edit| edit.light.exposure = -2.3),
        ("contrast", |edit| edit.light.contrast = 0.8),
        ("highlights", |edit| edit.light.highlights = -1.0),
        ("shadows", |edit| edit.light.shadows = 1.0),
        ("whites", |edit| edit.light.whites = -0.7),
        ("blacks", |edit| edit.light.blacks = 0.9),
        ("temperature", |edit| edit.white_balance.temperature = -0.8),
        ("everything", |edit| {
            edit.light.exposure = 0.4;
            edit.light.contrast = -0.5;
            edit.light.highlights = 0.6;
            edit.light.shadows = -0.6;
            edit.light.whites = 0.3;
            edit.light.blacks = -0.3;
            edit.white_balance.temperature = 0.5;
            edit.white_balance.tint = -0.5;
        }),
    ];
    for (name, setting) in settings {
        let mut edit = Edit::default();
        setting(&mut edit);
        assert!(worst(&edit) <= 1, "{name}");
    }
}

#[test]
fn one_stop_of_exposure_doubles_the_linear_light() {
    let mut edit = Edit::default();
    edit.light.exposure = 1.0;
    let source = Source::new(ramp(), &Record::default());
    let rendered = render(&source, &edit, Rectangle::whole(256, 4), 1.0).expect("a render");
    for value in [60_u8, 100, 140, 170] {
        let input = decoded(f64::from(value) / 255.0);
        let output = decoded(f64::from(rendered.pixels()[usize::from(value) * 4]) / 255.0);
        assert!(
            (output / input - 2.0).abs() < 0.03,
            "{value}: {output} against {input}"
        );
    }
}
