// SPDX-License-Identifier: Apache-2.0

//! The imaging model's paints, pens and colours (ISO 32000-2 clause 8):
//! gradients with each way of continuing, shadings the producer
//! evaluates, tiling patterns, strokes with each join, cap and dash, the
//! thinnest line, and colours converted from their source space at the
//! item. Each case is held to the specification's arithmetic, and the
//! whole set to its golden pictures, blessed with `ATOMOS_BLESS=1`.

mod common;

use std::path::Path;
use std::sync::Arc;

use atomos_budget::{Budget, Limits, Resource, Stop, Store};
use atomos_colour::Unusable;
use atomos_error::said;
use atomos_paint::kurbo::{Affine, BezPath, Point, Rect, Shape as _};
use atomos_paint::list::colour::{Colour, ColourSpace, IccSpace, MAPPINGS, Mapping};
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint, Pattern, Shading};
use atomos_paint::list::stroke::{Cap, Join, Stroke};
use atomos_paint::list::{DisplayList, FillRule, Item, Kind};
use atomos_paint::raster::{Approximation, BLOCK, PATTERN_DEPTH, Precision, Request};
use atomos_testkit_machines::screen::{Picture, held_to};

use common::{
    ample, drawn, filled, item, list, pixel, rasteriser, request, rgb, stroked, transforms,
};

/// `rect` filled with `paint`, its path in the space `transform` takes to
/// the list's.
fn painted(rect: Rect, paint: Paint, transform: Affine) -> Item {
    item(
        Kind::Fill {
            path: rect.to_path(0.1),
            rule: FillRule::NonZero,
            paint,
            transform,
        },
        31,
    )
}

/// A gradient from red to blue along x from 10 to 30, continuing by
/// `extend`.
fn red_to_blue(extend: Extend) -> Paint {
    Paint::Gradient(Gradient {
        geometry: Geometry::Linear {
            start: Point::new(10.0, 0.0),
            end: Point::new(30.0, 0.0),
        },
        stops: vec![(0.0, rgb(1.0, 0.0, 0.0)), (1.0, rgb(0.0, 0.0, 1.0))],
        extend,
        transform: Affine::IDENTITY,
    })
}

/// Verifies: REQ-PAINT-13. Technique: decision table over a gradient's ways of continuing. Oracle: specification (ISO 32000-2 §8.7.4.5.3: the end colours continue; repeated and mirrored as SVG's spreadMethod has them).
#[test]
fn a_gradient_runs_between_its_stops_and_continues_as_it_says() {
    let whole = Rect::new(0.0, 0.0, 60.0, 4.0);
    let at = |extend, x| {
        let pixels = drawn(
            &list(vec![painted(whole, red_to_blue(extend), Affine::IDENTITY)]),
            &request(0, 0, 60, 4),
        );
        pixel(&pixels, 60, x, 1)
    };
    // Its middle: half way.
    let middle = at(Extend::Pad, 20);
    assert!(
        (120..=135).contains(&middle[0]) && (120..=135).contains(&middle[2]),
        "{middle:?}"
    );
    // Past its end: blue padded; red again repeated; red again, mirrored,
    // at twice the length.
    assert_eq!(at(Extend::Pad, 45), [0, 0, 255, 255]);
    let repeated = at(Extend::Repeat, 30);
    assert!(repeated[0] > 240, "{repeated:?}");
    let reflected = at(Extend::Reflect, 49);
    assert!(reflected[0] > 230, "{reflected:?}");
    // A radial one: red at its centre, blue at its rim and past it.
    let radial = Paint::Gradient(Gradient {
        geometry: Geometry::Radial {
            start: Point::new(20.0, 20.0),
            start_radius: 0.0,
            end: Point::new(20.0, 20.0),
            end_radius: 10.0,
        },
        stops: vec![(0.0, rgb(1.0, 0.0, 0.0)), (1.0, rgb(0.0, 0.0, 1.0))],
        extend: Extend::Pad,
        transform: Affine::IDENTITY,
    });
    let pixels = drawn(
        &list(vec![painted(
            Rect::new(0.0, 0.0, 40.0, 40.0),
            radial,
            Affine::IDENTITY,
        )]),
        &request(0, 0, 40, 40),
    );
    assert!(pixel(&pixels, 40, 20, 20)[0] > 230);
    assert_eq!(pixel(&pixels, 40, 35, 20), [0, 0, 255, 255]);
    // A gradient in a space of no area marks nothing.
    let flat = Paint::Gradient(Gradient {
        transform: Affine::scale_non_uniform(1.0, 0.0),
        ..match red_to_blue(Extend::Pad) {
            Paint::Gradient(gradient) => gradient,
            _ => unreachable!("a gradient was made"),
        }
    });
    let pixels = drawn(
        &list(vec![painted(whole, flat, Affine::IDENTITY)]),
        &request(0, 0, 60, 4),
    );
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}

/// A shading whose colour is its point's x over 100 in red, within its
/// bounds where it has them, nothing left of x = 10.
#[derive(Debug)]
struct Ramp {
    bounds: Option<Rect>,
}

impl Shading for Ramp {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a share of a hundred pixels, which an f32 holds"
    )]
    fn colour(&self, point: Point) -> Option<Colour> {
        (point.x >= 10.0).then(|| rgb((point.x / 100.0) as f32, 0.0, 0.0))
    }

    fn bounds(&self) -> Option<Rect> {
        self.bounds
    }
}

/// Verifies: REQ-PAINT-13. Technique: equivalence partitioning (a shading bounded, unbounded, outside the scene, where it gives no colour). Oracle: the shading's own function, sampled at each pixel's centre.
#[test]
fn a_shading_is_its_function_at_each_pixels_centre() {
    let whole = Rect::new(0.0, 0.0, 100.0, 4.0);
    for bounds in [None, Some(Rect::new(0.0, 0.0, 50.0, 4.0))] {
        let pixels = drawn(
            &list(vec![painted(
                whole,
                Paint::Shading(Arc::new(Ramp { bounds })),
                Affine::IDENTITY,
            )]),
            &request(0, 0, 100, 4),
        );
        // At x = 40.5, red is 0.405 of 255, 103.3, rounded; left of 10,
        // nothing.
        let expected = 103_u8;
        let found = pixel(&pixels, 100, 40, 1);
        assert!(
            found[0].abs_diff(expected) <= 1 && found[1] == 0,
            "{found:?}"
        );
        assert_eq!(pixel(&pixels, 100, 5, 1), [255, 255, 255, 255]);
        if bounds.is_some() {
            assert_eq!(pixel(&pixels, 100, 70, 1), [255, 255, 255, 255]);
        }
    }
    let outside = drawn(
        &list(vec![painted(
            whole,
            Paint::Shading(Arc::new(Ramp {
                bounds: Some(Rect::new(500.0, 0.0, 600.0, 4.0)),
            })),
            Affine::IDENTITY,
        )]),
        &request(0, 0, 100, 4),
    );
    assert!(
        outside
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
}

/// A pattern of a cell of `step` holding a black square in its top left
/// quarter.
fn chequer(step: f64, transform: Affine) -> Pattern {
    Pattern {
        cell: list(vec![filled(
            Rect::new(0.0, 0.0, step / 2.0, step / 2.0),
            rgb(0.0, 0.0, 0.0),
        )]),
        bounds: Rect::new(0.0, 0.0, step, step),
        step: (step, step),
        transform,
    }
}

/// Verifies: REQ-PAINT-13. Technique: worked example; boundary value analysis (patterns within patterns to the bound and past it; a step of nought). Oracle: specification (ISO 32000-2 §8.7.3: the cell repeated at its steps).
#[test]
fn a_tiling_pattern_repeats_its_cell_at_its_steps() {
    let whole = Rect::new(0.0, 0.0, 32.0, 32.0);
    let pixels = drawn(
        &list(vec![painted(
            whole,
            Paint::Pattern(Arc::new(chequer(8.0, Affine::IDENTITY))),
            Affine::IDENTITY,
        )]),
        &request(0, 0, 32, 32),
    );
    for (x, y, black) in [
        (1, 1, true),
        (5, 1, false),
        (9, 9, true),
        (13, 13, false),
        (25, 17, true),
    ] {
        let found = pixel(&pixels, 32, x, y);
        assert_eq!(found[0] < 64, black, "({x}, {y}): {found:?}");
    }
    // A pattern whose step is nought marks nothing.
    let nothing = Pattern {
        step: (0.0, 8.0),
        ..chequer(8.0, Affine::IDENTITY)
    };
    let pixels = drawn(
        &list(vec![painted(
            whole,
            Paint::Pattern(Arc::new(nothing)),
            Affine::IDENTITY,
        )]),
        &request(0, 0, 32, 32),
    );
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    // Patterns within patterns: drawn to the bound, named past it.
    let mut nested = chequer(8.0, Affine::IDENTITY);
    for depth in 1..=PATTERN_DEPTH + 1 {
        nested = Pattern {
            cell: list(vec![painted(
                Rect::new(0.0, 0.0, 8.0, 8.0),
                Paint::Pattern(Arc::new(nested)),
                Affine::IDENTITY,
            )]),
            ..chequer(8.0, Affine::IDENTITY)
        };
        let tile = ample()
            .draw(
                &list(vec![painted(
                    whole,
                    Paint::Pattern(Arc::new(nested.clone())),
                    Affine::IDENTITY,
                )]),
                &request(0, 0, 32, 32),
            )
            .expect("drawn");
        let named = tile
            .departures
            .iter()
            .any(|departure| departure.approximation == Approximation::TooDeep);
        assert_eq!(named, depth >= PATTERN_DEPTH, "{depth}");
    }
}

/// Verifies: REQ-PAINT-13. Technique: decision table over joins, caps and dashes; boundary value analysis (a width of nought; a dash of no length). Oracle: specification (ISO 32000-2 §8.4.3: a pen's geometry).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the decision table's every case, each said beside what it draws"
)]
fn a_stroke_draws_its_joins_caps_and_dash_and_nought_is_the_thinnest_line() {
    let corner = || {
        let mut path = BezPath::new();
        path.move_to((4.0, 20.0));
        path.line_to((20.0, 4.0));
        path.line_to((36.0, 20.0));
        path
    };
    let pen = |join, cap| Stroke {
        width: 6.0,
        join,
        cap,
        miter_limit: 10.0,
        dash: None,
    };
    let at = |stroke: Stroke, x, y| {
        let pixels = drawn(
            &list(vec![stroked(corner(), stroke, rgb(0.0, 0.0, 0.0))]),
            &request(0, 0, 40, 28),
        );
        pixel(&pixels, 40, x, y)
    };
    // At a right angle and a width of 6, the miter's tip lies 3 / sin 45°
    // above the corner at y = 4, at y = -0.24, and the pixel below y = 1
    // lies wholly within it; the bevel's edge runs at y = 4 - 3 sin 45°,
    // 1.88, and covers an eighth of that pixel; the round join's circle of
    // radius 3 almost all of it.
    assert_eq!(at(pen(Join::Miter, Cap::Butt), 20, 1), [0, 0, 0, 255]);
    assert!(at(pen(Join::Bevel, Cap::Butt), 20, 1)[0] > 200);
    assert!(at(pen(Join::Round, Cap::Butt), 20, 1)[0] < 64);
    // Behind the start at (4, 20), between 1.41 and 2.83 back along the
    // line: within a square cap's 3 and a round cap's radius, past a butt.
    assert_eq!(at(pen(Join::Miter, Cap::Square), 2, 21), [0, 0, 0, 255]);
    assert_eq!(at(pen(Join::Miter, Cap::Butt), 2, 21), [255, 255, 255, 255]);
    assert!(at(pen(Join::Miter, Cap::Round), 2, 21)[0] < 64);
    // A dash: on, then off.
    let line = || {
        let mut path = BezPath::new();
        path.move_to((0.0, 10.0));
        path.line_to((40.0, 10.0));
        path
    };
    let dashed = Stroke {
        width: 4.0,
        dash: Some((vec![10.0, 10.0], 0.0)),
        ..Stroke::default()
    };
    let pixels = drawn(
        &list(vec![stroked(line(), dashed, rgb(0.0, 0.0, 0.0))]),
        &request(0, 0, 40, 20),
    );
    assert_eq!(pixel(&pixels, 40, 5, 10), [0, 0, 0, 255]);
    assert_eq!(pixel(&pixels, 40, 15, 10), [255, 255, 255, 255]);
    // A dash of no length, or of a length not finite, is a solid line.
    for lengths in [vec![0.0, 0.0], vec![f64::NAN, 3.0]] {
        let solid = Stroke {
            width: 4.0,
            dash: Some((lengths, 0.0)),
            ..Stroke::default()
        };
        let pixels = drawn(
            &list(vec![stroked(line(), solid, rgb(0.0, 0.0, 0.0))]),
            &request(0, 0, 40, 20),
        );
        assert_eq!(pixel(&pixels, 40, 15, 10), [0, 0, 0, 255]);
    }
    // Width nought, magnified tenfold: still a pixel wide.
    let thinnest = item(
        Kind::Stroke {
            path: line(),
            stroke: Stroke {
                width: 0.0,
                ..Stroke::default()
            },
            paint: Paint::Solid(rgb(0.0, 0.0, 0.0)),
            transform: Affine::IDENTITY,
        },
        32,
    );
    let pixels = drawn(
        &list(vec![thinnest]),
        &Request {
            transform: Affine::scale(10.0),
            ..request(0, 95, 40, 10)
        },
    );
    let dark = (0..10)
        .filter(|&y| pixel(&pixels, 40, 20, y)[0] < 200)
        .count();
    assert!((1..=2).contains(&dark), "{dark} rows");
    // A path in a space of no area: nothing.
    let squashed = item(
        Kind::Stroke {
            path: line(),
            stroke: Stroke::default(),
            paint: Paint::Solid(rgb(0.0, 0.0, 0.0)),
            transform: Affine::scale_non_uniform(1.0, 0.0),
        },
        33,
    );
    let pixels = drawn(&list(vec![squashed]), &request(0, 0, 40, 20));
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [255, 255, 255, 255])
    );
    assert!(
        (Stroke {
            cap: Cap::Square,
            join: Join::Round,
            ..Stroke::default()
        }
        .reach()
            - 0.5 * std::f64::consts::SQRT_2)
            .abs()
            < 1e-12
    );
    assert!((Stroke::default().reach() - 5.0).abs() < 1e-12);
}

/// A mapping of one component into sRGB's red, or into itself.
#[derive(Debug)]
struct Tint {
    into_itself: bool,
}

impl Mapping for Tint {
    fn components(&self) -> usize {
        1
    }

    fn mapped(&self, components: &[f32]) -> Colour {
        if self.into_itself {
            Colour {
                space: ColourSpace::Mapped(Arc::new(Tint { into_itself: true })),
                components: Arc::from(components),
                alpha: 1.0,
            }
        } else {
            rgb(components[0], 0.0, 0.0)
        }
    }
}

/// The smallest ICC profile moxcms writes for `space`.
fn profile(space: &moxcms::ColorProfile) -> Vec<u8> {
    space.encode().expect("a profile is written")
}

/// Verifies: REQ-PAINT-14. Technique: equivalence partitioning over the source spaces. Oracle: specification (ISO 32000-2 §10.4.2.4's CMYK formula; grey as sRGB's grey; an ICC profile of sRGB keeps sRGB; a mapping is asked; a cycle of mappings ends black).
#[test]
fn a_colour_is_converted_from_its_source_space_at_the_item() {
    let store = transforms();
    let of = |space: ColourSpace, components: &[f32]| Colour {
        space,
        components: Arc::from(components),
        alpha: 0.5,
    };
    let srgb = |colour: &Colour| {
        colour
            .srgb(&store)
            .unwrap_or_else(|refused| panic!("{}", said(&refused)))
    };
    assert_eq!(
        srgb(&of(ColourSpace::Grey, &[0.25])),
        [0.25, 0.25, 0.25, 0.5]
    );
    assert_eq!(
        srgb(&of(ColourSpace::Rgb, &[0.1, 0.2])),
        [0.1, 0.2, 0.0, 0.5]
    );
    let cmyk = srgb(&of(ColourSpace::Cmyk, &[0.5, 0.0, 1.0, 0.5]));
    assert_eq!(cmyk, [0.25, 0.5, 0.0, 0.5]);
    let mapped = of(
        ColourSpace::Mapped(Arc::new(Tint { into_itself: false })),
        &[0.75],
    );
    assert_eq!(mapped.space.components(), 1);
    assert_eq!(srgb(&mapped), [0.75, 0.0, 0.0, 0.5]);
    let cycle = of(
        ColourSpace::Mapped(Arc::new(Tint { into_itself: true })),
        &[0.75],
    );
    assert_eq!(srgb(&cycle), [0.0, 0.0, 0.0, 0.5]);
    assert_eq!(MAPPINGS, 4);
    assert_eq!(
        ColourSpace::Grey.components()
            + ColourSpace::Rgb.components()
            + ColourSpace::Cmyk.components(),
        8
    );
    // An ICC profile of sRGB keeps sRGB's colours; one of grey spreads its
    // grey; neither reads from bytes of no profile.
    let icc = |identity: u64, profile: &[u8]| IccSpace::new(identity, Arc::from(profile), &store);
    let srgb_space = icc(1, &profile(&moxcms::ColorProfile::new_srgb())).expect("sRGB reads");
    let space = ColourSpace::Icc(Arc::new(srgb_space));
    assert_eq!(space.components(), 3);
    let kept = srgb(&of(space, &[0.2, 0.6, 0.9]));
    for (found, expected) in kept.iter().zip([0.2, 0.6, 0.9, 0.5]) {
        assert!((found - expected).abs() < 0.01, "{kept:?}");
    }
    let grey =
        icc(2, &profile(&moxcms::ColorProfile::new_gray_with_gamma(2.2))).expect("grey reads");
    assert_eq!(ColourSpace::Icc(Arc::new(grey)).components(), 1);
    assert!(matches!(icc(3, b"no profile"), Err(Unusable::Unread(_))));
    let lab = icc(4, &profile(&moxcms::ColorProfile::new_lab()));
    assert!(matches!(lab, Err(Unusable::Space)), "{lab:?}");
    // A profile that says CMYK but carries none of the tables a CMYK
    // transform is made of: read, and refused its transform.
    let mut hollow = moxcms::ColorProfile::new_srgb();
    hollow.color_space = moxcms::DataColorSpace::Cmyk;
    let hollow = icc(5, &profile(&hollow));
    assert!(matches!(hollow, Err(Unusable::Transform(_))), "{hollow:?}");
}

/// Verifies: REQ-PAINT-11, REQ-PAINT-14. Technique: state transition (a profile's transform stored when its space is made, evicted, made again when a colour of it is drawn; refused by a budget too small for it). Oracle: specification (the transform an entry of the document's store under the profile's identity, reserved as four times the profile's bytes and a page).
#[test]
fn an_icc_space_s_transform_is_an_entry_of_the_store() {
    let profile: Arc<[u8]> = Arc::from(profile(&moxcms::ColorProfile::new_srgb()));
    let reserved = profile.len() as u64 * 4 + 4096;
    let store = transforms();
    let space = Arc::new(
        IccSpace::new(7, Arc::clone(&profile), &store)
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    assert_eq!((store.len(), store.bytes()), (1, reserved));
    let colour = Colour {
        space: ColourSpace::Icc(Arc::clone(&space)),
        components: Arc::from([0.2, 0.6, 0.9]),
        alpha: 1.0,
    };
    let first = colour
        .srgb(&store)
        .unwrap_or_else(|refused| panic!("{}", said(&refused)));
    assert_eq!(store.evict(u64::MAX), reserved);
    assert!(store.is_empty());
    let again = colour
        .srgb(&store)
        .unwrap_or_else(|refused| panic!("{}", said(&refused)));
    assert_eq!(again, first);
    assert_eq!((store.len(), store.bytes()), (1, reserved));
    // A budget a byte short of the transform: the space is made, its
    // transform not kept, and a colour of it refused.
    let short = Store::new(&Budget::new(Limits {
        bytes: reserved - 1,
        work: 1 << 20,
    }));
    let space =
        IccSpace::new(8, profile, &short).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(short.is_empty());
    let refused = Colour {
        space: ColourSpace::Icc(Arc::new(space)),
        ..colour
    }
    .srgb(&short);
    assert!(refused.is_err(), "{refused:?}");
}

/// Verifies: REQ-PAINT-11, REQ-PAINT-14. Technique: boundary value analysis (a gradient whose stops are of an ICC space whose transform the document's budget cannot hold, and one that can). Oracle: specification (the transform reserved of the budget as the store's entry; the budget's refusal stops the tile, never an abort).
#[test]
fn a_gradient_whose_stops_need_a_transform_the_budget_refuses_stops_the_tile() {
    let profile: Arc<[u8]> = Arc::from(profile(&moxcms::ColorProfile::new_srgb()));
    // Made in another document's store: this one's has no transform yet.
    let space = Arc::new(
        IccSpace::new(10, profile, &transforms())
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    let stop = |red: f32| Colour {
        space: ColourSpace::Icc(Arc::clone(&space)),
        components: Arc::from([red, 0.0, 0.0]),
        alpha: 1.0,
    };
    let page = list(vec![painted(
        Rect::new(0.0, 0.0, 8.0, 8.0),
        Paint::Gradient(Gradient {
            geometry: Geometry::Linear {
                start: Point::new(0.0, 0.0),
                end: Point::new(8.0, 0.0),
            },
            stops: vec![(0.0, stop(0.0)), (1.0, stop(1.0))],
            extend: Extend::Pad,
            transform: Affine::IDENTITY,
        }),
        Affine::IDENTITY,
    )]);
    // A block's pixels and the tile's, and not a byte of the transform's.
    let block = u64::from(BLOCK) * u64::from(BLOCK) * 4;
    let refused = rasteriser(block + 8 * 8 * 4).draw(&page, &request(0, 0, 8, 8));
    assert!(matches!(refused, Err(Stop::Exhausted(_))), "{refused:?}");
    let tile = rasteriser(1 << 26)
        .draw(&page, &request(0, 0, 8, 8))
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    let right = pixel(&tile.pixels, 8, 7, 4);
    assert!(
        right[0] > 200 && right[1] < 40 && right[2] < 40,
        "{right:?}"
    );
}

/// The imaging model's cases, each a list.
fn cases() -> Vec<(&'static str, DisplayList)> {
    let whole = Rect::new(0.0, 0.0, 64.0, 64.0);
    vec![
        (
            "gradient-linear",
            list(vec![painted(
                whole,
                red_to_blue(Extend::Reflect),
                Affine::rotate(0.4),
            )]),
        ),
        (
            "shading",
            list(vec![painted(
                whole,
                Paint::Shading(Arc::new(Ramp { bounds: None })),
                Affine::IDENTITY,
            )]),
        ),
        (
            "pattern-turned",
            list(vec![painted(
                whole,
                Paint::Pattern(Arc::new(chequer(6.0, Affine::rotate(0.3)))),
                Affine::IDENTITY,
            )]),
        ),
        ("even-odd-star", {
            let mut star = BezPath::new();
            for index in 0..5 {
                let angle = f64::from(index) * 4.0 * std::f64::consts::PI / 5.0;
                let point = Point::new(32.0 + 28.0 * angle.sin(), 32.0 - 28.0 * angle.cos());
                if index == 0 {
                    star.move_to(point);
                } else {
                    star.line_to(point);
                }
            }
            star.close_path();
            list(vec![item(
                Kind::Fill {
                    path: star,
                    rule: FillRule::EvenOdd,
                    paint: Paint::Solid(rgb(0.1, 0.3, 0.7)),
                    transform: Affine::IDENTITY,
                },
                34,
            )])
        }),
    ]
}

/// Verifies: REQ-PAINT-1, REQ-PAINT-13. Technique: golden pictures of the imaging model's cases, in both pipelines. Oracle: the blessed references, each looked at by a person when it was written; no other renderer's pictures of these cases exist yet (Ghostscript's and `MuPDF`'s wait for the interpreter, M22.192), so a golden holds the rasteriser to what was looked at, not to another renderer.
#[test]
fn the_imaging_models_cases_are_their_golden_pictures() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/paints");
    for (name, list) in cases() {
        for precision in [Precision::Eight, Precision::Float] {
            let pixels = drawn(
                &list,
                &Request {
                    precision,
                    ..request(0, 0, 64, 64)
                },
            );
            let picture = Picture {
                width: 64,
                height: 64,
                pixels: pixels
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|pixel| [pixel[0], pixel[1], pixel[2]])
                    .collect(),
            };
            let file = directory.join(format!("{name}-{precision:?}.ppm.gz").to_lowercase());
            let held = held_to(&picture, &file, 0).expect("the reference reads");
            assert!(held.holds(), "{}: {held}", file.display());
        }
    }
}

/// Verifies: REQ-PAINT-13. Technique: decision table (a cell's bounds within its steps, and beyond them). Oracle: specification (`Approximation::OverlappingCells`: each cell drawn within its step, the overlap named).
#[test]
fn a_pattern_whose_cells_overlap_is_named() {
    let whole = Rect::new(0.0, 0.0, 32.0, 32.0);
    let departures = |pattern: Pattern| {
        ample()
            .draw(
                &list(vec![painted(
                    whole,
                    Paint::Pattern(Arc::new(pattern)),
                    Affine::IDENTITY,
                )]),
                &request(0, 0, 32, 32),
            )
            .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)))
            .departures
            .iter()
            .map(|departure| departure.approximation)
            .collect::<Vec<_>>()
    };
    assert_eq!(departures(chequer(8.0, Affine::IDENTITY)), []);
    let overlapping = Pattern {
        bounds: Rect::new(0.0, 0.0, 12.0, 8.0),
        ..chequer(8.0, Affine::IDENTITY)
    };
    assert_eq!(departures(overlapping), [Approximation::OverlappingCells]);
}

/// Verifies: REQ-PAINT-13. Technique: boundary value analysis (a line of nought and one under a transform that stretches one direction a hundredfold). Oracle: specification (ISO 32000-2 §8.4.3.2: a width of nought is the thinnest line the device draws; a line stretched wide is drawn as wide).
#[test]
fn the_thinnest_line_is_a_device_pixel_whatever_the_stretch() {
    let mut upright = BezPath::new();
    upright.move_to((0.105, 0.0));
    upright.line_to((0.105, 20.0));
    let line = |width: f64| {
        item(
            Kind::Stroke {
                path: upright.clone(),
                stroke: Stroke {
                    width,
                    ..Stroke::default()
                },
                paint: Paint::Solid(rgb(0.0, 0.0, 0.0)),
                transform: Affine::scale_non_uniform(100.0, 1.0),
            },
            32,
        )
    };
    // Nought: a pixel wide at x = 10.5, whatever the stretch.
    let thinnest = drawn(&list(vec![line(0.0)]), &request(0, 0, 20, 20));
    assert_eq!(pixel(&thinnest, 20, 10, 10), [0, 0, 0, 255]);
    assert_eq!(pixel(&thinnest, 20, 12, 10), [255, 255, 255, 255]);
    // A tenth of the item's unit, stretched a hundredfold across: ten
    // pixels wide, from 5.5 to 15.5.
    let stretched = drawn(&list(vec![line(0.1)]), &request(0, 0, 20, 20));
    assert_eq!(pixel(&stretched, 20, 6, 10), [0, 0, 0, 255]);
    assert_eq!(pixel(&stretched, 20, 14, 10), [0, 0, 0, 255]);
    assert_eq!(pixel(&stretched, 20, 17, 10), [255, 255, 255, 255]);
}

/// Verifies: REQ-PAINT-12, REQ-PAINT-13. Technique: worked example (`0 w [3 3] 0 d` at 300 dots an inch); boundary value analysis (a dash of a thousandth under a millionfold scale). Oracle: specification (ISO 32000-2 §8.4.3.6: a dash's lengths are in user space, so 3 units are 12.5 pixels at 300 dots; a unit of work for each thousand of a dash's segments, which are the item's).
#[test]
fn the_thinnest_line_is_dashed_in_the_item_s_space() {
    let along = |from: (f64, f64), to: (f64, f64)| {
        let mut path = BezPath::new();
        path.move_to(from);
        path.line_to(to);
        path
    };
    let dashed = |lengths: Vec<f64>| Stroke {
        width: 0.0,
        dash: Some((lengths, 0.0)),
        ..Stroke::default()
    };
    // At 300 dots an inch a unit is 25/6 pixels; the line's centre lies
    // on row 10's, so that the pixel-wide line covers the row whole.
    let at_300 = Request {
        transform: Affine::scale(300.0 / 72.0),
        ..request(0, 0, 64, 16)
    };
    let pixels = drawn(
        &list(vec![stroked(
            along((0.0, 2.52), (15.0, 2.52)),
            dashed(vec![3.0, 3.0]),
            rgb(0.0, 0.0, 0.0),
        )]),
        &at_300,
    );
    // On from 0 to 12.5, off to 25, on to 37.5, off to 50.
    for (x, on) in [(6, true), (19, false), (31, true), (44, false)] {
        let expected = if on { [0, 0, 0, 255] } else { [255; 4] };
        assert_eq!(pixel(&pixels, 64, x, 10), expected, "x = {x}");
    }
    // A hundred units of dashes a thousandth long, a million pixels a
    // unit: a hundred thousand of the item's segments, a hundred units of
    // work, drawn at once.
    let rasteriser = ample();
    let tiny = rasteriser
        .draw(
            &list(vec![stroked(
                along((0.0, 0.0), (100.0, 0.0)),
                dashed(vec![0.001, 0.001]),
                rgb(0.0, 0.0, 0.0),
            )]),
            &Request {
                transform: Affine::scale(1e6),
                ..request(0, 0, 16, 16)
            },
        )
        .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)));
    assert_eq!(tiny.departures, []);
    // The dash's segments, a hundred units -- or one more, as the
    // thousandths' sum rounds -- and the block's one item.
    let work = rasteriser.budget().drawn(Resource::Work);
    assert!((101..=102).contains(&work), "{work}");
}

/// Verifies: REQ-PAINT-12, REQ-PAINT-13. Technique: boundary value analysis (a pattern whose space lies a billion units off the page, a whole number of steps). Oracle: the same pattern at the page's origin (ISO 32000-2 §8.7.3: the cells repeat at their steps, so a shift of whole steps changes no pixel).
#[test]
fn a_pattern_whose_origin_lies_far_off_the_page_repeats_as_one_at_the_page() {
    let whole = Rect::new(0.0, 0.0, 32.0, 32.0);
    let at = |transform: Affine| {
        drawn(
            &list(vec![painted(
                whole,
                Paint::Pattern(Arc::new(chequer(8.0, transform))),
                Affine::IDENTITY,
            )]),
            &request(0, 0, 32, 32),
        )
    };
    let near = at(Affine::IDENTITY);
    assert_eq!(pixel(&near, 32, 1, 1)[0], 0);
    assert_eq!(at(Affine::translate((8.0e9, -8.0e9))), near);
}
