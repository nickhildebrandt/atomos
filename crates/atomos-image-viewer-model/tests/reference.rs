// SPDX-License-Identifier: GPL-3.0-or-later

//! The pipeline's point adjustments held to a reference written
//! independently in double precision, straight from their definitions:
//! every 8-bit output within one step of it (the research's E3 precision
//! test). The render computes in single precision and looks its tone and
//! its encoding up in tables; this shows that neither costs a visible
//! step on a ramp through every value.

mod common;

use atomos_image_viewer_model::edit::Edit;
use atomos_image_viewer_model::metadata::Record;
use atomos_image_viewer_model::picture::{Picture, Rectangle};
use atomos_image_viewer_model::pipeline::{Source, render};

use common::reference::{decoded, encoded, gains, toned};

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

/// The render of the ramp under `edit`, and the reference's, compared.
fn worst(edit: &Edit) -> u8 {
    let source = Source::new(ramp(), &Record::default());
    let rendered = render(&source, edit, Rectangle::whole(256, 4), 1.0).expect("a render");
    let gains = gains(&edit.adjustments);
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
            let expected = (encoded(toned(
                &edit.adjustments,
                &[],
                channel,
                gains[channel],
                linear,
            )) * 255.0)
                .round();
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
        ("exposure", |edit| edit.adjustments.light.exposure = 1.7),
        ("underexposure", |edit| {
            edit.adjustments.light.exposure = -2.3;
        }),
        ("contrast", |edit| edit.adjustments.light.contrast = 0.8),
        ("highlights", |edit| {
            edit.adjustments.light.highlights = -1.0;
        }),
        ("shadows", |edit| edit.adjustments.light.shadows = 1.0),
        ("whites", |edit| edit.adjustments.light.whites = -0.7),
        ("blacks", |edit| edit.adjustments.light.blacks = 0.9),
        ("temperature", |edit| {
            edit.adjustments.white_balance.temperature = -0.8;
        }),
        ("everything", |edit| {
            edit.adjustments.light.exposure = 0.4;
            edit.adjustments.light.contrast = -0.5;
            edit.adjustments.light.highlights = 0.6;
            edit.adjustments.light.shadows = -0.6;
            edit.adjustments.light.whites = 0.3;
            edit.adjustments.light.blacks = -0.3;
            edit.adjustments.white_balance.temperature = 0.5;
            edit.adjustments.white_balance.tint = -0.5;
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
    edit.adjustments.light.exposure = 1.0;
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
