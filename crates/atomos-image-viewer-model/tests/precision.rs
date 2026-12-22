// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel precision test of the research's §7.3, which settles how
//! the render holds a pixel between its steps: "u16 ships if every output
//! stays within 1 LSB of the 8-bit result; otherwise f32".
//!
//! Three charts -- every 8-bit grey and every value of each channel
//! against mid-tones, the sRGB cube at seventeen levels a channel, and
//! the synthetic photograph -- are adjusted by steps 3 and 4 at the
//! corners of their ranges, and every 8-bit result is compared with the
//! double-precision reference's (`common::reference`). Four ways to hold
//! the pixels are measured:
//!
//! - **the render as built**: the kept planes 16 bits a channel, coded by
//!   the square root of the linear value, the steps in single precision;
//! - **the research's 16-bit kernel**: the fixed-point kernel the research
//!   timed (its `u16_chunk`): linear light in Q14, gains in Q12, the tone
//!   and the encoding looked up in 4,096-entry tables indexed linearly by
//!   the value shifted right by two. Its colour step is the reference's,
//!   in double precision, rounded back to Q14 -- kinder than any integer
//!   one, so its misses are the fewest such a kernel can have;
//! - **16 bits linear between the steps**: the reference's arithmetic,
//!   its values rounded to 16-bit linear light where a kernel keeps them,
//!   after the tone and after the colour;
//! - **16 bits square-root coded, kept alone**: the reference's
//!   arithmetic on the kept planes' coding, which shows what that coding
//!   costs by itself.
//!
//! The render as built must stay within one 8-bit step everywhere; the
//! research's kernel must not, which settles the choice for single
//! precision. The last two ways show where its misses come from: 16 bits
//! as such are enough to keep the values, its 14 and its linearly indexed
//! tables are not.
//!
//! An 8-bit chart has no value between its 256 levels, but the kept planes
//! do -- a proxy averages its source's pixels -- so a second test takes the
//! shadows as a dense ramp of linear values and measures, before the last
//! rounding, what keeping them in 16 bits costs: linear, or coded by the
//! square root as the render keeps them. Run with `--nocapture`, the tests
//! print each way's worst miss (measurement 0174).

mod common;

use atomos_image_viewer_model::edit::{Adjustments, Band, Edit};
use atomos_image_viewer_model::metadata::Record;
use atomos_image_viewer_model::picture::{Picture, Rectangle};
use atomos_image_viewer_model::pipeline::{Source, render};

use common::photo::photo;
use common::reference::{adjusted, byte, coloured, decoded, encoded, gains, toned};

/// The charts, by name.
fn charts() -> Vec<(&'static str, Picture)> {
    let mut ramp = Vec::new();
    for row in 0..4_u8 {
        for value in 0..=255_u8 {
            ramp.extend_from_slice(&match row {
                0 => [value, value, value, 255],
                1 => [value, 128, 96, 255],
                2 => [96, value, 128, 255],
                _ => [128, 96, value, 255],
            });
        }
    }
    let levels: Vec<u8> = (0..=16_u16)
        .map(|level| u8::try_from((level * 255).div_ceil(16)).expect("a level"))
        .collect();
    let mut cube = Vec::new();
    for red in &levels {
        for green in &levels {
            for blue in &levels {
                cube.extend_from_slice(&[*red, *green, *blue, 255]);
            }
        }
    }
    vec![
        ("ramps", Picture::new(256, 4, ramp).expect("the ramps")),
        ("cube", Picture::new(289, 17, cube).expect("the cube")),
        ("photograph", photo(96, 64)),
    ]
}

/// The edits at the corners of the ranges of steps 3 and 4, by name.
fn corners() -> Vec<(String, Adjustments)> {
    let mut corners = Vec::new();
    let mut add = |name: &str, change: &dyn Fn(&mut Adjustments)| {
        let mut adjustments = Adjustments::default();
        change(&mut adjustments);
        corners.push((name.to_owned(), adjustments));
    };
    add("neutral", &|_| {});
    for stops in [-5.0, -2.5, 2.5, 5.0] {
        add(&format!("exposure {stops}"), &|adjustments| {
            adjustments.light.exposure = stops;
        });
    }
    for end in [-1.0, 1.0] {
        add(&format!("contrast {end}"), &|adjustments| {
            adjustments.light.contrast = end;
        });
        add(&format!("highlights {end}"), &|adjustments| {
            adjustments.light.highlights = end;
        });
        add(&format!("shadows {end}"), &|adjustments| {
            adjustments.light.shadows = end;
        });
        add(&format!("whites {end}"), &|adjustments| {
            adjustments.light.whites = end;
        });
        add(&format!("blacks {end}"), &|adjustments| {
            adjustments.light.blacks = end;
        });
        add(&format!("temperature {end}"), &|adjustments| {
            adjustments.white_balance.temperature = end;
        });
        add(&format!("tint {end}"), &|adjustments| {
            adjustments.white_balance.tint = end;
        });
        add(&format!("saturation {end}"), &|adjustments| {
            adjustments.colour.saturation = end;
        });
        add(&format!("vibrance {end}"), &|adjustments| {
            adjustments.colour.vibrance = end;
        });
        for band in [Band::Red, Band::Green, Band::Blue] {
            add(&format!("{band:?} hue {end}"), &|adjustments| {
                adjustments.mix[band.place()].hue = end;
            });
            add(&format!("{band:?} saturation {end}"), &|adjustments| {
                adjustments.mix[band.place()].saturation = end;
            });
            add(&format!("{band:?} luminance {end}"), &|adjustments| {
                adjustments.mix[band.place()].luminance = end;
            });
        }
    }
    add("shadows lifted from deep under", &|adjustments| {
        adjustments.light.exposure = 5.0;
        adjustments.light.shadows = 1.0;
        adjustments.light.blacks = 1.0;
        adjustments.light.whites = -1.0;
    });
    add("everything", &|adjustments| {
        adjustments.light.exposure = 1.5;
        adjustments.light.contrast = 0.6;
        adjustments.light.shadows = 0.8;
        adjustments.light.highlights = -0.8;
        adjustments.white_balance.temperature = 0.5;
        adjustments.colour.saturation = 0.4;
        adjustments.colour.vibrance = 0.7;
        adjustments.mix[Band::Orange.place()].hue = 0.6;
        adjustments.mix[Band::Aqua.place()].luminance = -0.7;
    });
    corners
}

/// A value rounded to the nearest of 65,536 linear levels from 0 to 1.
fn linear_16(value: f64) -> f64 {
    (value.clamp(0.0, 1.0) * 65_535.0).round() / 65_535.0
}

/// A value rounded to the nearest of 65,536 levels of its square root.
fn rooted_16(value: f64) -> f64 {
    let root = (value.clamp(0.0, 1.0).sqrt() * 65_535.0).round() / 65_535.0;
    root * root
}

/// The reference's light, then its colour, each value of the kept
/// planes and after each step held by `held`.
fn held_between(adjustments: &Adjustments, colour: [f64; 3], held: fn(f64) -> f64) -> [f64; 3] {
    let gains = gains(adjustments);
    let kept = colour.map(held);
    let toned = [0, 1, 2].map(|channel| {
        held(toned(
            adjustments,
            &[],
            channel,
            gains[channel],
            kept[channel],
        ))
    });
    coloured(adjustments, toned).map(held)
}

/// The research's 16-bit fixed-point kernel on a linear colour, to 8-bit
/// values, with the reference's colour step in between.
fn research_kernel(adjustments: &Adjustments, colour: [f64; 3]) -> [f64; 3] {
    /// Entries of its tables.
    const ENTRIES: u32 = 4_096;
    /// One in Q14, the largest value it keeps.
    const ONE: u32 = 16_383;
    let index = |entry: u32| f64::from(entry) / f64::from(ENTRIES - 1);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "rounded and clamped to the range of u32 first"
    )]
    let fixed =
        |value: f64, scale: f64| (value * scale).round().clamp(0.0, f64::from(u32::MAX)) as u32;
    let gains = gains(adjustments);
    let toned: [u32; 3] = [0, 1, 2].map(|channel| {
        let gain = fixed(gains[channel], 4_096.0);
        let lit = ((fixed(colour[channel], 16_384.0) * gain) >> 12).min(ONE);
        fixed(
            toned(adjustments, &[], channel, 1.0, index(lit >> 2)),
            f64::from(ONE),
        )
    });
    let coloured = coloured(
        adjustments,
        toned.map(|value| f64::from(value) / f64::from(ONE)),
    );
    coloured.map(|value| {
        let kept = fixed(value, f64::from(ONE)).min(ONE);
        byte(index(kept >> 2))
    })
}

/// The worst miss of one way over every chart and corner, in 8-bit
/// steps, and the corner and chart where it is.
#[derive(Debug, Default)]
struct Worst {
    steps: f64,
    misses: usize,
    place: String,
}

impl Worst {
    /// One result against the reference's.
    fn compare(&mut self, got: f64, wanted: f64, place: &dyn Fn() -> String) {
        let steps = (got - wanted).abs();
        if steps > 1.0 {
            self.misses += 1;
        }
        if steps > self.steps {
            self.steps = steps;
            self.place = place();
        }
    }
}

#[test]
fn the_render_stays_within_a_step_where_the_sixteen_bit_kernel_does_not() {
    let mut built = Worst::default();
    let mut research = Worst::default();
    let mut linear = Worst::default();
    let mut rooted = Worst::default();
    let mut compared = 0_usize;
    for (chart, picture) in charts() {
        let source = Source::new(picture.clone(), &Record::default());
        let canvas = Rectangle::whole(picture.width(), picture.height());
        for (corner, adjustments) in corners() {
            let edit = Edit {
                adjustments: adjustments.clone(),
                ..Edit::default()
            };
            let rendered = render(&source, &edit, canvas, 1.0).expect("a render");
            for (input, output) in picture
                .pixels()
                .as_chunks::<4>()
                .0
                .iter()
                .zip(rendered.pixels().as_chunks::<4>().0)
            {
                let colour = [0, 1, 2].map(|channel| decoded(f64::from(input[channel]) / 255.0));
                let wanted = adjusted(&edit, colour).map(byte);
                let in_kernel = research_kernel(&adjustments, colour);
                let in_linear = held_between(&adjustments, colour, linear_16).map(byte);
                let in_roots = held_between(&adjustments, colour, rooted_16).map(byte);
                compared += 3;
                for channel in 0..3 {
                    let place =
                        || format!("{corner} on the {chart}, {input:?} in channel {channel}");
                    built.compare(f64::from(output[channel]), wanted[channel], &place);
                    research.compare(in_kernel[channel], wanted[channel], &place);
                    linear.compare(in_linear[channel], wanted[channel], &place);
                    rooted.compare(in_roots[channel], wanted[channel], &place);
                }
            }
        }
    }
    println!("{compared} 8-bit results compared");
    for (way, worst) in [
        ("the render as built", &built),
        ("the research's 16-bit kernel", &research),
        ("16 bits linear between the steps", &linear),
        ("16 bits square-root coded, kept alone", &rooted),
    ] {
        println!(
            "{way}: worst {} steps, {} results more than one step off, worst at {}",
            worst.steps, worst.misses, worst.place
        );
    }
    assert!(built.steps <= 1.0, "the render: {built:?}");
    assert!(
        research.steps > 1.0,
        "the 16-bit kernel stayed within a step: the reason to compute in single precision is gone ({research:?})"
    );
    assert!(linear.steps <= 1.0, "16 linear bits: {linear:?}");
    assert!(rooted.steps <= 1.0, "the square-root coding: {rooted:?}");
}

#[test]
fn the_kept_coding_costs_the_shadows_a_fiftieth_of_a_step() {
    let (mut in_linear, mut in_roots) = (0.0_f64, 0.0_f64);
    for (corner, adjustments) in corners() {
        let gains = gains(&adjustments);
        let mut worst = (0.0_f64, 0.0_f64);
        // The darkest 4 per cent of linear light, in steps of one in five
        // million: far finer than either coding.
        for step in 0..200_000_u32 {
            let value = f64::from(step) * 0.04 / 200_000.0;
            let eight_bit =
                |kept: f64| encoded(toned(&adjustments, &[], 0, gains[0], kept)) * 255.0;
            let wanted = eight_bit(value);
            worst.0 = worst.0.max((eight_bit(linear_16(value)) - wanted).abs());
            worst.1 = worst.1.max((eight_bit(rooted_16(value)) - wanted).abs());
        }
        if worst.0 > in_linear {
            println!(
                "{corner}: 16 bits linear {:.3} of a step, square-root coded {:.3}",
                worst.0, worst.1
            );
        }
        in_linear = in_linear.max(worst.0);
        in_roots = in_roots.max(worst.1);
    }
    println!(
        "the shadows kept in 16 bits: linear {in_linear:.3} of a step at worst, square-root coded {in_roots:.3}"
    );
    assert!(
        in_roots < 0.02,
        "the square-root coding costs {in_roots} of a step"
    );
    assert!(
        in_linear > 0.5,
        "16 linear bits cost only {in_linear} of a step: the reason for the square-root coding is gone"
    );
}
