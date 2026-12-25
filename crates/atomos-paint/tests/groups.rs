// SPDX-License-Identifier: Apache-2.0

//! Transparency groups as ISO 32000-2 clause 11 has them (REQ-PAINT-13):
//! a knockout group's items each composited over the group's initial
//! backdrop; soft masks of alpha and of luminosity over their backdrop
//! with their transfer; a non-isolated group composited normally drawn as
//! its items; and each form `vello_cpu` has no exact way for drawn as the
//! nearest and named, never silently.

mod common;

use std::sync::Arc;

use atomos_error::said;
use atomos_paint::kurbo::Rect;
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::{Blend, DisplayList, Group, Kind, MaskKind, SoftMask, Transfer};
use atomos_paint::raster::{Approximation, PATTERN_DEPTH};

use common::{ample, drawn, filled, group, item, list, pixel, request, rgb};

/// The whole of a test's region of 12 by 8 pixels.
const WHOLE: Rect = Rect::new(0.0, 0.0, 12.0, 8.0);

/// Red and blue, each of half alpha, overlapping in the middle columns.
fn overlapping() -> Vec<atomos_paint::list::Item> {
    vec![
        filled(
            Rect::new(0.0, 0.0, 8.0, 8.0),
            rgb(1.0, 0.0, 0.0).with_alpha(0.5),
        ),
        filled(
            Rect::new(4.0, 0.0, 12.0, 8.0),
            rgb(0.0, 0.0, 1.0).with_alpha(0.5),
        ),
    ]
}

/// The pixels of `list` over white, 12 by 8.
fn over_white(list: &DisplayList) -> Vec<u8> {
    drawn(list, &request(0, 0, 12, 8))
}

/// Within one step of eight bits of `expected`, channel by channel.
fn near(found: [u8; 4], expected: [f64; 4]) -> bool {
    found
        .iter()
        .zip(expected)
        .all(|(&found, expected)| (f64::from(found) - expected * 255.0).abs() <= 1.5)
}

/// Verifies: REQ-PAINT-13. Technique: worked example against the specification's compositing (§11.4.6.2). Oracle: specification (where both items have shape, a knockout group holds the later alone).
#[test]
fn a_knockout_group_holds_where_its_items_overlap_the_later_alone() {
    let knockout = list(vec![item(
        Kind::Group(group(overlapping(), Blend::Normal, true, true)),
        1,
    )]);
    let pixels = over_white(&knockout);
    // The overlap: blue of half alpha over white.
    assert!(
        near(pixel(&pixels, 12, 6, 4), [0.5, 0.5, 1.0, 1.0]),
        "{:?}",
        pixel(&pixels, 12, 6, 4)
    );
    // Red alone, blue alone: each of half alpha over white.
    assert!(near(pixel(&pixels, 12, 1, 4), [1.0, 0.5, 0.5, 1.0]));
    assert!(near(pixel(&pixels, 12, 10, 4), [0.5, 0.5, 1.0, 1.0]));
    // Without knockout, blue over red over white.
    let plain = list(vec![item(
        Kind::Group(group(overlapping(), Blend::Normal, true, false)),
        1,
    )]);
    let pixels = over_white(&plain);
    assert!(
        near(pixel(&pixels, 12, 6, 4), [0.5, 0.25, 0.75, 1.0]),
        "{:?}",
        pixel(&pixels, 12, 6, 4)
    );
}

/// A group of `items` masked by `mask`.
fn masked(items: Vec<atomos_paint::list::Item>, mask: SoftMask) -> DisplayList {
    list(vec![item(
        Kind::Group(Group {
            mask: Some(mask),
            ..group(items, Blend::Normal, true, false)
        }),
        1,
    )])
}

/// Verifies: REQ-PAINT-13. Technique: decision table over the mask's kind, its backdrop and its transfer. Oracle: specification (§11.6.5.2: an alpha mask is its group's alpha; a luminosity mask the luminosity of its group over its backdrop, black where none; each through its transfer).
#[test]
fn a_soft_mask_takes_its_groups_alpha_or_luminosity_over_its_backdrop_through_its_transfer() {
    let black = || vec![filled(WHOLE, rgb(0.0, 0.0, 0.0))];
    let half = Arc::new(list(vec![filled(
        Rect::new(0.0, 0.0, 6.0, 8.0),
        rgb(1.0, 1.0, 1.0).with_alpha(0.5),
    )]));
    // Alpha: half where the mask's group is, nothing elsewhere.
    let alpha = over_white(&masked(
        black(),
        SoftMask {
            kind: MaskKind::Alpha,
            group: Arc::clone(&half),
            backdrop: None,
            transfer: Transfer::Identity,
        },
    ));
    assert!(
        near(pixel(&alpha, 12, 2, 2), [0.5, 0.5, 0.5, 1.0]),
        "{:?}",
        pixel(&alpha, 12, 2, 2)
    );
    assert_eq!(pixel(&alpha, 12, 9, 2), [255, 255, 255, 255]);
    // Luminosity over black: half white over black is a luminosity of a
    // half; black elsewhere hides.
    let luminosity = over_white(&masked(
        black(),
        SoftMask {
            kind: MaskKind::Luminosity,
            group: Arc::clone(&half),
            backdrop: None,
            transfer: Transfer::Identity,
        },
    ));
    assert!(near(pixel(&luminosity, 12, 2, 2), [0.5, 0.5, 0.5, 1.0]));
    assert_eq!(pixel(&luminosity, 12, 9, 2), [255, 255, 255, 255]);
    // Luminosity over a white backdrop: the black group shows where the
    // mask's group is not.
    let backdrop = over_white(&masked(
        black(),
        SoftMask {
            kind: MaskKind::Luminosity,
            group: Arc::clone(&half),
            backdrop: Some(rgb(1.0, 1.0, 1.0)),
            transfer: Transfer::Identity,
        },
    ));
    assert_eq!(pixel(&backdrop, 12, 9, 2), [0, 0, 0, 255]);
    // An inverting transfer turns the alpha mask round.
    let inverted = over_white(&masked(
        black(),
        SoftMask {
            kind: MaskKind::Alpha,
            group: half,
            backdrop: None,
            transfer: Transfer::Table(Arc::from([1.0_f32, 0.0])),
        },
    ));
    assert_eq!(pixel(&inverted, 12, 9, 2), [0, 0, 0, 255]);
    assert!(near(pixel(&inverted, 12, 2, 2), [0.5, 0.5, 0.5, 1.0]));
}

/// Verifies: REQ-PAINT-13. Technique: decision table over a non-isolated group's compositing. Oracle: specification (§11.4.8: a non-isolated group composited normally and opaquely, unmasked, is its items on its backdrop; one whose items blend otherwise and that is composited with transparency differs from an isolated one).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the decision table's every case, each said beside what it draws"
)]
fn a_non_isolated_group_is_its_items_where_exact_and_named_where_drawn_isolated() {
    let multiply = || {
        item(
            Kind::Group(group(
                vec![filled(WHOLE, rgb(0.5, 0.5, 0.5))],
                Blend::Multiply,
                true,
                false,
            )),
            2,
        )
    };
    let backdrop = || filled(WHOLE, rgb(1.0, 0.0, 0.0));
    // Neutral: drawn as its items, the multiply reaching the red below.
    let neutral = list(vec![
        backdrop(),
        item(
            Kind::Group(group(vec![multiply()], Blend::Normal, false, false)),
            1,
        ),
    ]);
    let tile = ample()
        .draw(&neutral, &request(0, 0, 12, 8))
        .expect("drawn");
    assert!(near(pixel(&tile.pixels, 12, 3, 3), [0.5, 0.0, 0.0, 1.0]));
    assert_eq!(tile.departures, []);
    // With a group opacity, drawn isolated, and named.
    let transparent = list(vec![
        backdrop(),
        item(
            Kind::Group(Group {
                opacity: 0.5,
                ..group(vec![multiply()], Blend::Normal, false, false)
            }),
            1,
        ),
    ]);
    let tile = ample()
        .draw(&transparent, &request(0, 0, 12, 8))
        .expect("drawn");
    assert_eq!(tile.departures.len(), 1);
    assert_eq!(
        tile.departures[0].approximation,
        Approximation::NonIsolatedGroup
    );
    assert_eq!(tile.departures[0].provenance.source, 1);
    // Its items all normal: isolated is exact, and nothing is named.
    let normal = list(vec![
        backdrop(),
        item(
            Kind::Group(Group {
                opacity: 0.5,
                ..group(
                    vec![filled(WHOLE, rgb(0.0, 0.0, 1.0))],
                    Blend::Normal,
                    false,
                    false,
                )
            }),
            1,
        ),
    ]);
    let tile = ample().draw(&normal, &request(0, 0, 12, 8)).expect("drawn");
    assert_eq!(tile.departures, []);
    // A non-isolated knockout group: drawn isolated, and named.
    let knockout = list(vec![item(
        Kind::Group(group(overlapping(), Blend::Normal, false, true)),
        3,
    )]);
    let tile = ample()
        .draw(&knockout, &request(0, 0, 12, 8))
        .expect("drawn");
    assert_eq!(
        tile.departures[0].approximation,
        Approximation::NonIsolatedKnockout
    );
    // A blend within a clip within the group counts as well.
    let clipped = list(vec![
        backdrop(),
        item(
            Kind::Group(Group {
                opacity: 0.5,
                ..group(
                    vec![item(
                        Kind::Clip {
                            path: atomos_paint::kurbo::Shape::to_path(&WHOLE, 0.1),
                            rule: atomos_paint::list::FillRule::NonZero,
                            transform: atomos_paint::kurbo::Affine::IDENTITY,
                            items: vec![multiply()],
                        },
                        4,
                    )],
                    Blend::Normal,
                    false,
                    false,
                )
            }),
            1,
        ),
    ]);
    let tile = ample()
        .draw(&clipped, &request(0, 0, 12, 8))
        .expect("drawn");
    assert_eq!(
        tile.departures[0].approximation,
        Approximation::NonIsolatedGroup
    );
}

/// Verifies: REQ-PAINT-13, REQ-PAINT-12. Technique: boundary value analysis (masks within masks to the depth and one past it). Oracle: specification (the depth bound, named).
#[test]
fn masks_within_masks_past_the_bound_are_left_out_and_named() {
    let mut inner = list(vec![filled(WHOLE, rgb(1.0, 1.0, 1.0))]);
    for depth in 0..=PATTERN_DEPTH {
        let tile = ample().draw(&inner, &request(0, 0, 12, 8)).expect("drawn");
        let named = tile
            .departures
            .iter()
            .any(|departure| departure.approximation == Approximation::TooDeep);
        assert!(!named, "{depth} masks within one another are drawn");
        inner = masked(
            vec![filled(WHOLE, rgb(0.0, 0.0, 0.0))],
            SoftMask {
                kind: MaskKind::Alpha,
                group: Arc::new(inner),
                backdrop: None,
                transfer: Transfer::Identity,
            },
        );
    }
    // One more than the bound.
    let tile = ample().draw(&inner, &request(0, 0, 12, 8)).expect("drawn");
    assert!(
        tile.departures
            .iter()
            .any(|departure| departure.approximation == Approximation::TooDeep)
    );
}

/// Verifies: REQ-PAINT-13. Technique: worked example. Oracle: specification (a transfer table read linearly between its entries, clamped).
#[test]
fn a_transfer_is_read_linearly_between_its_entries_and_clamped() {
    assert!((Transfer::Identity.applied(0.25) - 0.25).abs() < 1e-6);
    assert!((Transfer::Identity.applied(2.0) - 1.0).abs() < 1e-6);
    let table = Transfer::Table(Arc::from([0.0_f32, 1.0, 0.0]));
    assert!((table.applied(0.25) - 0.5).abs() < 1e-6);
    assert!((table.applied(0.5) - 1.0).abs() < 1e-6);
    assert!((table.applied(1.0)).abs() < 1e-6);
    assert!((Transfer::Table(Arc::from([0.7_f32])).applied(0.1) - 0.7).abs() < 1e-6);
    assert!((Transfer::Table(Arc::from([])).applied(0.3) - 0.3).abs() < 1e-6);
    assert!((Transfer::Table(Arc::from([2.0_f32, 2.0])).applied(0.3) - 1.0).abs() < 1e-6);
}

/// Verifies: REQ-PAINT-13. Technique: equivalence partitioning (a group's blending space none, sRGB's, and another). Oracle: specification (`Approximation::BlendingSpace`: a group blended in sRGB though its space is another, named).
#[test]
fn a_group_blended_in_a_space_other_than_srgb_is_named() {
    let departures = |space: Option<ColourSpace>| {
        let mut multiplied = group(
            vec![filled(Rect::new(0.0, 0.0, 8.0, 8.0), rgb(0.0, 1.0, 0.0))],
            Blend::Multiply,
            true,
            false,
        );
        multiplied.space = space;
        ample()
            .draw(
                &list(vec![item(Kind::Group(multiplied), 9)]),
                &request(0, 0, 8, 8),
            )
            .unwrap_or_else(|stop| panic!("stopped: {}", said(&stop)))
            .departures
            .iter()
            .map(|departure| departure.approximation)
            .collect::<Vec<_>>()
    };
    assert_eq!(departures(None), []);
    assert_eq!(departures(Some(ColourSpace::Rgb)), []);
    assert_eq!(
        departures(Some(ColourSpace::Cmyk)),
        [Approximation::BlendingSpace]
    );
}
