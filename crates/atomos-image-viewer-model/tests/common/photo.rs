// SPDX-License-Identifier: GPL-3.0-or-later

//! A synthetic photograph, made the same on every machine, with what each
//! adjustment needs to show itself: a sky and a ground in gradients, a
//! face whose eyes are red, the eight hues of the colour mix, a grey ramp,
//! a fine checker for sharpening and resampling, and grain for noise
//! reduction. Nothing copyrighted is drawn (rulebook R22.56).

use atomos_image_viewer_model::edit::Edit;
use atomos_image_viewer_model::metadata::Record;
use atomos_image_viewer_model::picture::{Picture, Rectangle};
use atomos_image_viewer_model::pipeline::{Source, render};

/// Where the face's red pupils are, as fractions of the width and height,
/// and their radius as a fraction of the width.
pub(crate) const PUPILS: [(f32, f32, f32); 2] = [(0.22, 0.30, 0.025), (0.34, 0.30, 0.025)];

/// The eight hues, sRGB, left to right.
const HUES: [[u8; 3]; 8] = [
    [220, 40, 40],
    [235, 140, 30],
    [235, 220, 50],
    [60, 170, 60],
    [50, 190, 200],
    [40, 70, 210],
    [130, 60, 190],
    [210, 50, 160],
];

/// The photograph at `width` by `height`.
pub(crate) fn photo(width: u32, height: u32) -> Picture {
    let mut pixels = Vec::with_capacity(usize::try_from(width * height * 4).expect("a size"));
    let mut seed: u32 = 0x2545_f491;
    let (wide, high) = (f64::from(width), f64::from(height));
    for row in 0..height {
        for column in 0..width {
            let (x, y) = (
                (f64::from(column) + 0.5) / wide,
                (f64::from(row) + 0.5) / high,
            );
            let mut colour = if y < 0.55 {
                let t = y / 0.55;
                [90.0 + 120.0 * t, 140.0 + 90.0 * t, 230.0 - 10.0 * t]
            } else {
                let t = (y - 0.55) / 0.45;
                [110.0 - 60.0 * t, 120.0 - 50.0 * t, 60.0 - 30.0 * t]
            };
            let face = ((x - 0.28) / 0.16).hypot((y - 0.33) / 0.22);
            if face < 1.0 {
                colour = [224.0, 172.0, 140.0];
            }
            for (pupil_x, pupil_y, radius) in PUPILS {
                let pupil = (x - f64::from(pupil_x)).hypot((y - f64::from(pupil_y)) * high / wide);
                if pupil < f64::from(radius) {
                    colour = [200.0, 30.0, 35.0];
                }
            }
            if (0.62..0.74).contains(&y) {
                let band = HUES
                    .iter()
                    .zip(1..)
                    .find(|(_, edge)| x * 8.0 < f64::from(*edge))
                    .map_or(HUES[7], |(hue, _)| *hue);
                colour = band.map(f64::from);
            }
            if y >= 0.88 {
                colour = [x * 255.0; 3];
            }
            if (0.55..0.9).contains(&x) && (0.08..0.45).contains(&y) {
                let checker = (column / 2 + row / 2) % 2 == 0;
                colour = if checker { [235.0; 3] } else { [25.0; 3] };
            }
            for channel in &mut colour {
                // A linear congruential generator (Numerical Recipes):
                // the same grain on every machine.
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let grain = f64::from(seed >> 24) / 255.0 * 12.0 - 6.0;
                *channel = (*channel + grain).clamp(0.0, 255.0);
            }
            pixels.extend(colour.map(|channel| {
                // Clamped to 0 to 255 above.
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "a channel from 0 to 255"
                )]
                let byte = channel.round() as u8;
                byte
            }));
            pixels.push(255);
        }
    }
    Picture::new(width, height, pixels).expect("a photograph")
}

/// The photograph at `width` by `height` as an upright source.
pub(crate) fn source(width: u32, height: u32) -> Source {
    Source::new(photo(width, height), &Record::default())
}

/// The whole canvas of `edit` on `source` at `scale`.
pub(crate) fn whole(source: &Source, edit: &Edit, scale: f64) -> Picture {
    let (width, height) = source
        .layout(edit)
        .and_then(|layout| layout.size_at(scale))
        .expect("a canvas");
    render(source, edit, Rectangle::whole(width, height), scale).expect("a render")
}
