// SPDX-License-Identifier: Apache-2.0

//! Every blend mode composites by the formulas of W3C Compositing and
//! Blending Level 1 (REQ-PAINT-16), which ISO 32000-2 §11.3.5 cites: a
//! group of each mode over an opaque backdrop, against the specification's
//! formulas written out here, in both of `vello_cpu`'s pipelines, as the
//! removed rasteriser drew them and their frozen pictures hold them. The same
//! formulas are the image editor's layers' (24-imagelayers), so that one
//! implementation is judged by one oracle.

mod common;

use atomos_geometry::{Affine, Rect};
use atomos_paint::list::{Blend, Kind};

use common::frozen::{Precision, Request, on_white, pixels_of};
use common::{filled, group, item, list, rgb};

/// B(cb, cs) of a separable mode for one channel (W3C §10.2).
fn separable(blend: Blend, backdrop: f64, source: f64) -> f64 {
    match blend {
        Blend::Multiply => backdrop * source,
        Blend::Screen => backdrop + source - backdrop * source,
        Blend::Overlay => separable(Blend::HardLight, source, backdrop),
        Blend::Darken => backdrop.min(source),
        Blend::Lighten => backdrop.max(source),
        Blend::ColourDodge => {
            if backdrop == 0.0 {
                0.0
            } else if source >= 1.0 {
                1.0
            } else {
                (backdrop / (1.0 - source)).min(1.0)
            }
        }
        Blend::ColourBurn => {
            if backdrop >= 1.0 {
                1.0
            } else if source <= 0.0 {
                0.0
            } else {
                1.0 - ((1.0 - backdrop) / source).min(1.0)
            }
        }
        Blend::HardLight => {
            if source <= 0.5 {
                separable(Blend::Multiply, backdrop, 2.0 * source)
            } else {
                separable(Blend::Screen, backdrop, 2.0 * source - 1.0)
            }
        }
        Blend::SoftLight => {
            if source <= 0.5 {
                backdrop - (1.0 - 2.0 * source) * backdrop * (1.0 - backdrop)
            } else {
                let d = if backdrop <= 0.25 {
                    ((16.0 * backdrop - 12.0) * backdrop + 4.0) * backdrop
                } else {
                    backdrop.sqrt()
                };
                backdrop + (2.0 * source - 1.0) * (d - backdrop)
            }
        }
        Blend::Difference => (backdrop - source).abs(),
        Blend::Exclusion => backdrop + source - 2.0 * backdrop * source,
        Blend::Normal | Blend::Hue | Blend::Saturation | Blend::Colour | Blend::Luminosity => {
            source
        }
    }
}

/// Lum (W3C §10.3).
fn lum([red, green, blue]: [f64; 3]) -> f64 {
    0.3 * red + 0.59 * green + 0.11 * blue
}

/// `ClipColor` (W3C §10.3).
fn clip_colour(colour: [f64; 3]) -> [f64; 3] {
    let l = lum(colour);
    let n = colour.iter().copied().fold(f64::INFINITY, f64::min);
    let x = colour.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let mut colour = colour;
    if n < 0.0 {
        colour = colour.map(|c| l + (c - l) * l / (l - n));
    }
    if x > 1.0 {
        colour = colour.map(|c| l + (c - l) * (1.0 - l) / (x - l));
    }
    colour
}

/// `SetLum` (W3C §10.3).
fn set_lum(colour: [f64; 3], l: f64) -> [f64; 3] {
    let d = l - lum(colour);
    clip_colour(colour.map(|c| c + d))
}

/// Sat (W3C §10.3).
fn sat(colour: [f64; 3]) -> f64 {
    colour.iter().copied().fold(f64::NEG_INFINITY, f64::max)
        - colour.iter().copied().fold(f64::INFINITY, f64::min)
}

/// `SetSat` (W3C §10.3).
fn set_sat(colour: [f64; 3], s: f64) -> [f64; 3] {
    let max = colour.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let min = colour.iter().copied().fold(f64::INFINITY, f64::min);
    if max > min {
        colour.map(|c| (c - min) * s / (max - min))
    } else {
        [0.0; 3]
    }
}

/// B(cb, cs) of `blend` for a whole colour (W3C §10.2, §10.3).
fn blended(blend: Blend, backdrop: [f64; 3], source: [f64; 3]) -> [f64; 3] {
    match blend {
        Blend::Hue => set_lum(set_sat(source, sat(backdrop)), lum(backdrop)),
        Blend::Saturation => set_lum(set_sat(backdrop, sat(source)), lum(backdrop)),
        Blend::Colour => set_lum(source, lum(backdrop)),
        Blend::Luminosity => set_lum(backdrop, lum(source)),
        _ => [0, 1, 2].map(|channel| separable(blend, backdrop[channel], source[channel])),
    }
}

/// The colour of a source of `alpha` blended by `blend` over an opaque
/// backdrop (W3C §5.1: `cs' = (1 - ab) * cs + ab * B(cb, cs)`, with `ab`
/// one, composited source-over).
fn composited(blend: Blend, backdrop: [f64; 3], source: [f64; 3], alpha: f64) -> [f64; 3] {
    let mixed = blended(blend, backdrop, source);
    [0, 1, 2].map(|channel| (1.0 - alpha) * backdrop[channel] + alpha * mixed[channel])
}

/// The pixel of a backdrop of `backdrop` under a group of `blend` holding
/// `source` of `alpha`, drawn by `precision`.
fn drawn_pixel(
    blend: Blend,
    backdrop: [f32; 3],
    source: [f32; 3],
    alpha: f32,
    precision: Precision,
) -> [u8; 4] {
    let whole = Rect::new(0.0, 0.0, 4.0, 4.0);
    let list = list(vec![
        filled(whole, rgb(backdrop[0], backdrop[1], backdrop[2])),
        item(
            Kind::Group(group(
                vec![filled(
                    whole,
                    rgb(source[0], source[1], source[2]).with_alpha(alpha),
                )],
                blend,
                true,
                false,
            )),
            1,
        ),
    ]);
    let pixels = pixels_of(
        &list,
        &Request {
            transform: Affine::IDENTITY,
            precision,
            ..on_white(0, 0, 4, 4)
        },
    );
    [pixels[0], pixels[1], pixels[2], pixels[3]]
}

/// Verifies: REQ-PAINT-16. Technique: equivalence partitioning over the sixteen modes, colours by each branch of the formulas (below and above a half, black and white). Oracle: specification (W3C Compositing and Blending Level 1, §5.1, §10.2, §10.3).
#[test]
fn every_blend_mode_composites_by_the_w3c_formulas_in_both_pipelines() {
    let backdrops = [
        [0.2, 0.5, 0.8],
        [0.9, 0.1, 0.4],
        [0.0, 1.0, 0.25],
        [0.5, 0.5, 0.5],
    ];
    let sources = [
        [0.7, 0.3, 0.1],
        [0.1, 0.9, 0.6],
        [1.0, 0.0, 0.5],
        [0.4, 0.4, 0.4],
    ];
    let mut worst = 0.0_f64;
    for blend in Blend::ALL {
        for backdrop in backdrops {
            for source in sources {
                for alpha in [1.0_f32, 0.6] {
                    for (precision, slack) in [(Precision::Float, 1.5), (Precision::Eight, 2.0)] {
                        // The eight-bit pipeline holds each colour in eight
                        // bits before it blends, premultiplied by its alpha
                        // and rounded in single precision as the colour is
                        // given: the formulas take the colours as it holds
                        // them.
                        let (held_alpha, held_source, held_backdrop) = match precision {
                            Precision::Float => (
                                f64::from(alpha),
                                source.map(f64::from),
                                backdrop.map(f64::from),
                            ),
                            Precision::Eight => {
                                let alpha_bits = (alpha * 255.0).round();
                                (
                                    f64::from(alpha_bits) / 255.0,
                                    source.map(|value| {
                                        f64::from((value * alpha * 255.0).round())
                                            / f64::from(alpha_bits)
                                    }),
                                    backdrop.map(|value: f32| {
                                        f64::from((value * 255.0).round()) / 255.0
                                    }),
                                )
                            }
                        };
                        let expected = composited(blend, held_backdrop, held_source, held_alpha);
                        let pixel = drawn_pixel(blend, backdrop, source, alpha, precision);
                        assert_eq!(pixel[3], 255, "{blend:?}: an opaque backdrop stays opaque");
                        for channel in 0..3 {
                            let off = (f64::from(pixel[channel]) - expected[channel] * 255.0).abs();
                            worst = worst.max(off);
                            assert!(
                                off <= slack,
                                "{blend:?} {precision:?} {backdrop:?} under {source:?} at \
                                 {alpha}: channel {channel} is {} against {:.2}",
                                pixel[channel],
                                expected[channel] * 255.0
                            );
                        }
                    }
                }
            }
        }
    }
    println!("the largest difference from the formulas: {worst:.2} of 255");
}
