// SPDX-License-Identifier: Apache-2.0

//! Images: drawn smaller than decoded through the one resampler, light
//! averaged (REQ-PAINT-8); decoded once a size and kept in the store;
//! magnified sharp unless smoothed; every layout of samples; a stencil
//! painted with a colour or any paint; and a source whose pixels are not
//! its size's left out and named.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use atomos_error::said;
use atomos_paint::kurbo::{Affine, Point, Rect};
use atomos_paint::list::colour::{Colour, ColourSpace, IccSpace, Mapping};
use atomos_paint::list::image::Image;
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint};
use atomos_paint::list::{Blend, Kind};
use atomos_paint::raster::Approximation;
use atomos_resample::{Layout, Raster};

use common::{Pixels, ample, drawn, group, item, list, onto, pixel, request, rgb, transforms};

/// An image item of `source` onto `rect`.
fn image(
    source: Arc<Pixels>,
    rect: Rect,
    interpolate: bool,
    stencil: Option<Paint>,
) -> atomos_paint::list::Item {
    item(
        Kind::Image(Image {
            source,
            space: ColourSpace::Rgb,
            transform: onto(rect),
            interpolate,
            stencil,
        }),
        21,
    )
}

/// Columns of black and white one pixel wide, `side` square, grey.
fn columns(side: u32) -> Raster {
    Raster {
        width: side,
        height: side,
        layout: Layout::G8,
        pixels: (0..side * side)
            .map(|at| if at % 2 == 0 { 0 } else { 255 })
            .collect(),
    }
}

/// Verifies: REQ-PAINT-8. Technique: worked example. Oracle: specification (IEC 61966-2-1: half of white's light is 188 of 255; an average of the samples would be 128).
#[test]
fn an_image_drawn_smaller_than_decoded_averages_its_light_and_is_decoded_once() {
    let source = Pixels::new(1, columns(64));
    let list = list(vec![image(
        Arc::clone(&source),
        Rect::new(0.0, 0.0, 32.0, 32.0),
        true,
        None,
    )]);
    let rasteriser = ample();
    let pixels = rasteriser
        .draw(&list, &request(0, 0, 32, 32))
        .expect("drawn")
        .pixels;
    let middle = pixel(&pixels, 32, 16, 16);
    assert!((186..=190).contains(&middle[0]), "{middle:?}");
    assert_eq!(middle[0], middle[1]);
    // Drawn again, and over two blocks: the store's pixels, no decode.
    rasteriser
        .draw(&list, &request(0, 0, 32, 32))
        .expect("drawn");
    assert_eq!(source.decodes.load(Ordering::SeqCst), 1);
}

/// Verifies: REQ-PAINT-8. Technique: decision table (magnified with and without `/Interpolate`). Oracle: specification (ISO 32000-2 §8.9.5.3: without it, the image's own samples, sharp).
#[test]
fn an_image_magnified_is_sharp_unless_it_asks_to_be_smoothed() {
    let raster = Raster {
        width: 2,
        height: 1,
        layout: Layout::R8g8b8,
        pixels: vec![255, 0, 0, 0, 0, 255],
    };
    let sharp = drawn(
        &list(vec![image(
            Pixels::new(2, raster.clone()),
            Rect::new(0.0, 0.0, 16.0, 8.0),
            false,
            None,
        )]),
        &request(0, 0, 16, 8),
    );
    assert_eq!(pixel(&sharp, 16, 7, 4), [255, 0, 0, 255]);
    assert_eq!(pixel(&sharp, 16, 8, 4), [0, 0, 255, 255]);
    let smooth = drawn(
        &list(vec![image(
            Pixels::new(3, raster),
            Rect::new(0.0, 0.0, 16.0, 8.0),
            true,
            None,
        )]),
        &request(0, 0, 16, 8),
    );
    let middle = pixel(&smooth, 16, 7, 4);
    assert!(middle[0] < 255 && middle[2] > 0, "{middle:?}");
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning over the layouts. Oracle: specification (grey spread to red, green and blue; a missing alpha opaque; sixteen bits to their nearest eight).
#[test]
fn every_layout_of_samples_is_drawn_as_its_colour() {
    let cases: [(Layout, Vec<u8>, [u8; 4]); 6] = [
        (Layout::G8a8, vec![200, 255], [200, 200, 200, 255]),
        (Layout::R8g8b8a8, vec![10, 20, 30, 255], [10, 20, 30, 255]),
        (
            Layout::G16,
            0x8080_u16.to_le_bytes().to_vec(),
            [128, 128, 128, 255],
        ),
        (
            Layout::G16a16,
            [0xffff_u16, 0xffff]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            [255, 255, 255, 255],
        ),
        (
            Layout::R16g16b16,
            [0xffff_u16, 0, 0x8080]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            [255, 0, 128, 255],
        ),
        (
            Layout::R16g16b16a16,
            [0, 0xffff_u16, 0, 0xffff]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            [0, 255, 0, 255],
        ),
    ];
    for (identity, (layout, pixels, expected)) in cases.into_iter().enumerate() {
        let raster = Raster {
            width: 1,
            height: 1,
            layout,
            pixels,
        };
        let tile = drawn(
            &list(vec![image(
                Pixels::new(10 + identity as u64, raster),
                Rect::new(0.0, 0.0, 4.0, 4.0),
                false,
                None,
            )]),
            &request(0, 0, 4, 4),
        );
        assert_eq!(pixel(&tile, 4, 2, 2), expected, "{layout:?}");
    }
}

/// Verifies: REQ-PAINT-13. Technique: decision table over a stencil's paint (a colour, a gradient) and its coverage (alpha, or grey where none). Oracle: specification (ISO 32000-2 §8.9.6.2: the paint where the stencil marks).
#[test]
fn a_stencil_is_painted_where_it_marks_with_a_colour_or_any_paint() {
    // Marked on the left, not on the right; once as grey, once as alpha.
    let grey = Raster {
        width: 2,
        height: 1,
        layout: Layout::G8,
        pixels: vec![255, 0],
    };
    let alpha = Raster {
        width: 2,
        height: 1,
        layout: Layout::G8a8,
        pixels: vec![0, 255, 0, 0],
    };
    for (identity, raster) in [(30, grey), (31, alpha)] {
        let red = drawn(
            &list(vec![image(
                Pixels::new(identity, raster.clone()),
                Rect::new(0.0, 0.0, 8.0, 4.0),
                false,
                Some(Paint::Solid(rgb(1.0, 0.0, 0.0))),
            )]),
            &request(0, 0, 8, 4),
        );
        assert_eq!(pixel(&red, 8, 1, 1), [255, 0, 0, 255]);
        assert_eq!(pixel(&red, 8, 6, 1), [255, 255, 255, 255]);
        let gradient = Paint::Gradient(Gradient {
            geometry: Geometry::Linear {
                start: Point::new(0.0, 0.0),
                end: Point::new(8.0, 0.0),
            },
            stops: vec![(0.0, rgb(0.0, 0.0, 1.0)), (1.0, rgb(0.0, 1.0, 0.0))],
            extend: Extend::Pad,
            transform: Affine::IDENTITY,
        });
        let painted = drawn(
            &list(vec![image(
                Pixels::new(identity + 10, raster),
                Rect::new(0.0, 0.0, 8.0, 4.0),
                false,
                Some(gradient),
            )]),
            &request(0, 0, 8, 4),
        );
        let marked = pixel(&painted, 8, 0, 1);
        assert!(marked[2] > 200 && marked[0] == 0, "{marked:?}");
        assert_eq!(pixel(&painted, 8, 6, 1), [255, 255, 255, 255]);
    }
}

/// A mapping of one component onto sRGB's red.
#[derive(Debug)]
struct OntoRed;

impl Mapping for OntoRed {
    fn components(&self) -> usize {
        1
    }

    fn mapped(&self, components: &[f32]) -> Colour {
        rgb(components.first().copied().unwrap_or(0.0), 0.0, 0.0)
    }
}

/// Verifies: REQ-PAINT-14. Technique: equivalence partitioning over an image's source space (CMYK; a mapped space, with an alpha; an ICC space; channels neither the space's components nor one more). Oracle: specification (ISO 32000-2 §10.4.2.4's CMYK formula; the mapping asked, the alpha kept; an ICC profile of sRGB keeps sRGB's colours; an image whose channels are not its space's left out and named).
#[test]
fn an_image_is_converted_from_its_source_space_at_the_item() {
    let store = transforms();
    let drawn_in = |space: ColourSpace, layout: Layout, pixels: Vec<u8>| {
        let source = Pixels::new(
            50,
            Raster {
                width: 1,
                height: 1,
                layout,
                pixels,
            },
        );
        let shown = item(
            Kind::Image(Image {
                source,
                space,
                transform: onto(Rect::new(0.0, 0.0, 8.0, 8.0)),
                interpolate: false,
                stencil: None,
            }),
            22,
        );
        let tile = ample()
            .draw(&list(vec![shown]), &request(0, 0, 8, 8))
            .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
        let departures: Vec<Approximation> = tile
            .departures
            .iter()
            .map(|departure| departure.approximation)
            .collect();
        (pixel(&tile.pixels, 8, 4, 4), departures)
    };
    let near = |found: [u8; 4], expected: [u8; 4]| {
        found
            .iter()
            .zip(expected)
            .all(|(&found, expected)| found.abs_diff(expected) <= 1)
    };
    // Half cyan, full yellow, half black: red a quarter, green a half.
    let (cmyk, none) = drawn_in(ColourSpace::Cmyk, Layout::R8g8b8a8, vec![128, 0, 255, 128]);
    assert!(near(cmyk, [63, 127, 0, 255]), "{cmyk:?}");
    assert_eq!(none, []);
    // The same at sixteen bits a sample.
    let wide: Vec<u8> = [0x8080_u16, 0, 0xffff, 0x8080]
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect();
    let (cmyk, _) = drawn_in(ColourSpace::Cmyk, Layout::R16g16b16a16, wide);
    assert!(near(cmyk, [63, 127, 0, 255]), "{cmyk:?}");
    // Red at half its alpha over white.
    let (red, _) = drawn_in(
        ColourSpace::Mapped(Arc::new(OntoRed)),
        Layout::G8a8,
        vec![255, 128],
    );
    assert!(near(red, [255, 127, 127, 255]), "{red:?}");
    let profile = moxcms::ColorProfile::new_srgb()
        .encode()
        .expect("sRGB's profile is written");
    let space = IccSpace::new(51, Arc::from(profile), &store)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let (kept, _) = drawn_in(
        ColourSpace::Icc(Arc::new(space)),
        Layout::R8g8b8,
        vec![51, 153, 229],
    );
    assert!(near(kept, [51, 153, 229, 255]), "{kept:?}");
    // Three channels of a space of four components: left out, named.
    let (left_out, named) = drawn_in(ColourSpace::Cmyk, Layout::R8g8b8, vec![0, 0, 0]);
    assert_eq!(left_out, [255; 4]);
    assert_eq!(named, [Approximation::UnusableImage]);
}

/// Verifies: REQ-PAINT-12. Technique: fault injection (a source whose pixels are short of its size, one of no pixel, a transform of no area). Oracle: specification (left out, and the short one named).
#[test]
fn an_image_that_cannot_be_drawn_is_left_out_and_a_broken_one_named() {
    let short = Arc::new(Pixels {
        identity: 40,
        raster: Raster {
            width: 4,
            height: 4,
            layout: Layout::R8g8b8,
            pixels: vec![0; 5],
        },
        size: (4, 4),
        decodes: std::sync::atomic::AtomicUsize::new(0),
    });
    let tile = ample()
        .draw(
            &list(vec![image(
                short,
                Rect::new(0.0, 0.0, 4.0, 4.0),
                false,
                None,
            )]),
            &request(0, 0, 4, 4),
        )
        .expect("drawn");
    assert!(
        tile.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    assert_eq!(
        tile.departures[0].approximation,
        Approximation::UnusableImage
    );
    assert_eq!(tile.departures[0].provenance.source, 21);
    // A source of no pixel, and an image squashed flat.
    let empty = Arc::new(Pixels {
        size: (0, 3),
        ..Arc::try_unwrap(Pixels::new(41, columns(2))).expect("one owner")
    });
    let flat = item(
        Kind::Image(Image {
            source: Pixels::new(42, columns(2)),
            space: ColourSpace::Rgb,
            transform: Affine::new([4.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            interpolate: false,
            stencil: None,
        }),
        22,
    );
    let tile = ample()
        .draw(
            &list(vec![
                image(empty, Rect::new(0.0, 0.0, 4.0, 4.0), false, None),
                flat,
            ]),
            &request(0, 0, 4, 4),
        )
        .expect("drawn");
    assert!(
        tile.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    assert_eq!(tile.departures, []);
}

/// Verifies: REQ-PAINT-13. Technique: worked example (an image within a knockout group: its shape is its square). Oracle: specification (§11.4.6.2).
#[test]
fn an_image_in_a_knockout_group_knocks_out_by_its_square() {
    let opaque_red = Raster {
        width: 1,
        height: 1,
        layout: Layout::R8g8b8a8,
        pixels: vec![255, 0, 0, 128],
    };
    let knockout = list(vec![item(
        Kind::Group(group(
            vec![
                common::filled(Rect::new(0.0, 0.0, 8.0, 8.0), rgb(0.0, 0.0, 1.0)),
                image(
                    Pixels::new(50, opaque_red),
                    Rect::new(0.0, 0.0, 4.0, 8.0),
                    false,
                    None,
                ),
            ],
            Blend::Normal,
            true,
            true,
        )),
        23,
    )]);
    let pixels = drawn(&knockout, &request(0, 0, 8, 8));
    // Under the image, no blue: red of half alpha over white.
    let under = pixel(&pixels, 8, 1, 4);
    assert!(
        under[2] > 120 && under[2] < 135 && under[0] == 255,
        "{under:?}"
    );
    assert_eq!(pixel(&pixels, 8, 6, 4), [0, 0, 255, 255]);
}
