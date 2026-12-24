// SPDX-License-Identifier: Apache-2.0

//! Where each layer surface goes on its output, and what is left of the
//! output for windows: the arrangement wlroots makes (`arrange_layer` of
//! sway's `desktop/layer_shell.c`, and `wlr_scene_layer_surface_v1_configure`
//! with its exclusive edge), as a pure function of the output's size and
//! each surface's committed state.
//!
//! The rules, from wlr-layer-shell-unstable-v1.xml and wlroots:
//!
//! - **Order.** Surfaces with a positive exclusive zone are placed first,
//!   then the others; each pass goes from the overlay layer down to the
//!   background, and within a layer in the order given. A surface placed
//!   first narrows the area every later one is placed in.
//! - **Bounds.** A surface with a negative exclusive zone (the protocol's
//!   -1) is placed in the whole output: it does not move for others. Every
//!   other surface is placed in the area still usable.
//! - **Each axis.** A width of nought takes the bounds' whole width, which
//!   the protocol allows only with both side anchors. A surface anchored to
//!   both sides, or to neither, is centred; to one side, it touches it. Then
//!   its margins move it away from the edges it is anchored to, and a
//!   surface anchored to both sides is narrowed by both margins. The same
//!   holds vertically.
//! - **Exclusive zones.** A positive zone takes its edge's zone plus that
//!   edge's margin from the usable area. Its edge is the exclusive edge the
//!   client set, or else the one anchor it has, or the edge of an anchor
//!   "one edge and both perpendicular ones"; a surface anchored to a corner,
//!   to two parallel edges or to all four takes nothing without an edge set.
//!
//! What a client asks is any `i32` and `u32`: the arithmetic is done in
//! `i64` and held to `i32`, a zone takes at most what is left, and the
//! usable area never grows and never leaves the output. A surface whose
//! margins leave it no room gets no place -- wlroots closes it.
//!
//! One departure from wlroots: a surface given no place still takes its
//! zone, until it is closed and so leaves the arrangement. In sway a
//! surface of a higher layer that takes the room a lower one's bar needs
//! closes the bar and gives its zone back in the same arrangement, so that
//! one surface more leaves the windows taller; here one surface more never
//! leaves the work area wider or taller, whatever the surfaces' order.

use crate::geometry::{Logical, Point, Rectangle, Size};
use crate::layer_shell::{Anchor, Layer, Margins};

/// What [`arrange`] reads of one layer surface: its committed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arrangement {
    /// The layer it is on.
    pub layer: Layer,
    /// The edges it is anchored to.
    pub anchor: Anchor,
    /// The size it asked for; nought on an axis to be given the bounds'.
    pub size: Size<Logical>,
    /// Its distance from each edge it is anchored to.
    pub margins: Margins,
    /// Its exclusive zone: positive takes room, nought moves for others,
    /// negative is placed over the whole output.
    pub exclusive_zone: i32,
    /// The edge its exclusive zone applies to, where the client set one.
    pub exclusive_edge: Option<Anchor>,
}

/// Where each surface goes, and what is left for windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arranged {
    /// Each surface's place on the output, in the order given; `None` for a
    /// surface its margins leave no room, which is to be closed.
    pub placements: Vec<Option<Rectangle<Logical>>>,
    /// The part of the output no exclusive zone takes: where windows go.
    pub work_area: Rectangle<Logical>,
}

/// The edge a surface's exclusive zone applies to: the one it set, or the
/// one its anchor names alone or with both perpendicular edges.
#[must_use]
pub fn exclusive_edge(anchor: Anchor, edge: Option<Anchor>) -> Option<Anchor> {
    if let Some(edge) = edge {
        return Some(edge);
    }
    let sides = Anchor::LEFT | Anchor::RIGHT;
    let ends = Anchor::TOP | Anchor::BOTTOM;
    [Anchor::TOP, Anchor::BOTTOM, Anchor::LEFT, Anchor::RIGHT]
        .into_iter()
        .find(|single| {
            let perpendicular = if ends.contains(*single) { sides } else { ends };
            anchor == *single || anchor == *single | perpendicular
        })
}

/// Every surface of `surfaces` placed on an output of `output`'s size, and
/// the work area left.
#[must_use]
pub fn arrange(output: Size<Logical>, surfaces: &[Arrangement]) -> Arranged {
    let whole = Area {
        x: 0,
        y: 0,
        width: i64::from(output.width.max(0)),
        height: i64::from(output.height.max(0)),
    };
    let mut usable = whole;
    let mut placements = vec![None; surfaces.len()];
    // Exclusive surfaces first, then the others; each pass from the top
    // layer down, the order given kept within a layer.
    let mut order: Vec<usize> = (0..surfaces.len()).collect();
    order.sort_by_key(|&index| {
        let surface = &surfaces[index];
        (
            surface.exclusive_zone <= 0,
            std::cmp::Reverse(surface.layer),
        )
    });
    for index in order {
        let surface = &surfaces[index];
        let bounds = if surface.exclusive_zone < 0 {
            whole
        } else {
            usable
        };
        placements[index] = place(surface, bounds);
        // A surface given no room is closed, but its zone holds until it
        // leaves the arrangement: one surface more never gives the windows
        // room back, as it would where a surface a higher layer squeezed
        // out gave its zone up there and then (sway's `arrange_layer`).
        if surface.exclusive_zone > 0 {
            take_exclusive(&mut usable, surface);
        }
    }
    Arranged {
        placements,
        work_area: usable.rectangle(),
    }
}

/// A rectangle in `i64`, so that what a client adds cannot overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Area {
    x: i64,
    y: i64,
    width: i64,
    height: i64,
}

impl Area {
    /// The area as a rectangle; it lies inside the output, so it fits.
    fn rectangle(self) -> Rectangle<Logical> {
        Rectangle::new(
            Point::new(held(self.x), held(self.y)),
            Size::new(held(self.width), held(self.height)),
        )
    }
}

/// `value` held to the ends of `i32`.
fn held(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(if value < 0 { i32::MIN } else { i32::MAX })
}

/// One axis of a placement: where the surface starts and how long it is,
/// within `start` and `length`, anchored at the near end, the far end,
/// both or neither, with the margins of each.
fn axis(
    (start, length): (i64, i64),
    asked: i32,
    (near, far): (bool, bool),
    (near_margin, far_margin): (i32, i32),
) -> (i64, i64) {
    let asked = i64::from(asked.max(0));
    let mut size = if asked == 0 { length } else { asked };
    let mut at = match (near, far) {
        (true, false) => start,
        (false, true) => start + length - size,
        _ => start + length / 2 - size / 2,
    };
    let (near_margin, far_margin) = (i64::from(near_margin), i64::from(far_margin));
    match (near, far) {
        (true, true) => {
            at += near_margin;
            size -= near_margin + far_margin;
        }
        (true, false) => at += near_margin,
        (false, true) => at -= far_margin,
        (false, false) => {}
    }
    (at, size)
}

/// Where `surface` goes within `bounds`; `None` where its margins leave it
/// no room.
fn place(surface: &Arrangement, bounds: Area) -> Option<Rectangle<Logical>> {
    let anchor = surface.anchor;
    let margins = surface.margins;
    let (x, width) = axis(
        (bounds.x, bounds.width),
        surface.size.width,
        (
            anchor.contains(Anchor::LEFT),
            anchor.contains(Anchor::RIGHT),
        ),
        (margins.left, margins.right),
    );
    let (y, height) = axis(
        (bounds.y, bounds.height),
        surface.size.height,
        (
            anchor.contains(Anchor::TOP),
            anchor.contains(Anchor::BOTTOM),
        ),
        (margins.top, margins.bottom),
    );
    (width >= 0 && height >= 0).then(|| {
        Area {
            x,
            y,
            width,
            height,
        }
        .rectangle()
    })
}

/// The usable area less `surface`'s exclusive zone and its edge's margin:
/// at most what is left, so that the area never grows nor turns negative.
fn take_exclusive(usable: &mut Area, surface: &Arrangement) {
    let Some(edge) = exclusive_edge(surface.anchor, surface.exclusive_edge) else {
        return;
    };
    let margins = surface.margins;
    let (margin, extent) = if edge == Anchor::TOP {
        (margins.top, usable.height)
    } else if edge == Anchor::BOTTOM {
        (margins.bottom, usable.height)
    } else if edge == Anchor::LEFT {
        (margins.left, usable.width)
    } else if edge == Anchor::RIGHT {
        (margins.right, usable.width)
    } else {
        // An edge of more than one bit is refused by the protocol before
        // it is committed.
        return;
    };
    let taken = (i64::from(surface.exclusive_zone) + i64::from(margin)).clamp(0, extent);
    if edge == Anchor::TOP {
        usable.y += taken;
        usable.height -= taken;
    } else if edge == Anchor::BOTTOM {
        usable.height -= taken;
    } else if edge == Anchor::LEFT {
        usable.x += taken;
        usable.width -= taken;
    } else {
        usable.width -= taken;
    }
}

#[cfg(test)]
mod tests {
    use super::{Arrangement, arrange, exclusive_edge};
    use crate::geometry::{Point, Rectangle, Size};
    use crate::layer_shell::{Anchor, Layer, Margins};

    const OUTPUT: Size<crate::geometry::Logical> = Size::new(1280, 800);

    fn surface(anchor: Anchor, width: i32, height: i32, zone: i32) -> Arrangement {
        Arrangement {
            layer: Layer::Top,
            anchor,
            size: Size::new(width, height),
            margins: Margins::default(),
            exclusive_zone: zone,
            exclusive_edge: None,
        }
    }

    fn rectangle(x: i32, y: i32, width: i32, height: i32) -> Rectangle<crate::geometry::Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    #[test]
    fn a_panel_along_the_top_takes_its_zone_from_the_work_area() {
        let panel = surface(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT, 0, 32, 32);
        let arranged = arrange(OUTPUT, &[panel]);
        assert_eq!(arranged.placements, [Some(rectangle(0, 0, 1280, 32))]);
        assert_eq!(arranged.work_area, rectangle(0, 32, 1280, 768));
    }

    #[test]
    fn each_edge_takes_its_zone_and_margin() {
        let mut bottom = surface(Anchor::BOTTOM, 100, 40, 40);
        bottom.margins.bottom = 8;
        let left = surface(Anchor::LEFT | Anchor::TOP | Anchor::BOTTOM, 50, 0, 50);
        let right = surface(Anchor::RIGHT, 20, 20, 20);
        let arranged = arrange(OUTPUT, &[bottom, left, right]);
        assert_eq!(arranged.work_area, rectangle(50, 0, 1210, 752));
        // The bottom surface is centred along its edge and lifted by its
        // margin.
        assert_eq!(arranged.placements[0], Some(rectangle(590, 752, 100, 40)));
        // The left one, placed after the bottom one, spans what is left.
        assert_eq!(arranged.placements[1], Some(rectangle(0, 0, 50, 752)));
        // The right one is centred in what the two left, on its edge.
        assert_eq!(arranged.placements[2], Some(rectangle(1260, 366, 20, 20)));
    }

    #[test]
    fn a_wallpaper_covers_the_output_and_a_notification_moves_for_the_panel() {
        let panel = surface(Anchor::TOP | Anchor::LEFT | Anchor::RIGHT, 0, 30, 30);
        let all = Anchor::TOP | Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT;
        let mut wallpaper = surface(all, 0, 0, -1);
        wallpaper.layer = Layer::Background;
        let notification = surface(Anchor::TOP | Anchor::RIGHT, 300, 80, 0);
        // The panel is given last; exclusive surfaces are placed first all
        // the same.
        let arranged = arrange(OUTPUT, &[wallpaper, notification, panel]);
        assert_eq!(arranged.placements[0], Some(rectangle(0, 0, 1280, 800)));
        assert_eq!(arranged.placements[1], Some(rectangle(980, 30, 300, 80)));
        assert_eq!(arranged.work_area, rectangle(0, 30, 1280, 770));
    }

    #[test]
    fn higher_layers_take_their_zones_first() {
        let mut bottom_bar = surface(Anchor::TOP, 0, 10, 10);
        bottom_bar.anchor = Anchor::TOP | Anchor::LEFT | Anchor::RIGHT;
        bottom_bar.layer = Layer::Bottom;
        let mut overlay_bar = bottom_bar;
        overlay_bar.layer = Layer::Overlay;
        let arranged = arrange(OUTPUT, &[bottom_bar, overlay_bar]);
        assert_eq!(arranged.placements[1], Some(rectangle(0, 0, 1280, 10)));
        assert_eq!(arranged.placements[0], Some(rectangle(0, 10, 1280, 10)));
        assert_eq!(arranged.work_area, rectangle(0, 20, 1280, 780));
    }

    #[test]
    fn an_unanchored_surface_is_centred_and_takes_nothing() {
        let arranged = arrange(OUTPUT, &[surface(Anchor::empty(), 200, 100, 50)]);
        assert_eq!(arranged.placements, [Some(rectangle(540, 350, 200, 100))]);
        assert_eq!(arranged.work_area, rectangle(0, 0, 1280, 800));
    }

    #[test]
    fn margins_on_both_sides_narrow_and_margins_too_wide_leave_no_place() {
        let mut bar = surface(Anchor::LEFT | Anchor::RIGHT | Anchor::BOTTOM, 0, 20, 0);
        bar.margins = Margins {
            top: 0,
            right: 30,
            bottom: 5,
            left: 10,
        };
        let mut crushed = bar;
        crushed.margins.left = 1000;
        crushed.margins.right = 1000;
        let arranged = arrange(OUTPUT, &[bar, crushed]);
        assert_eq!(arranged.placements[0], Some(rectangle(10, 775, 1240, 20)));
        assert_eq!(arranged.placements[1], None);
        // Exclusive, the one left no room still takes its zone and its
        // edge's margin from the windows, until it is closed and gone.
        crushed.exclusive_zone = 20;
        let arranged = arrange(OUTPUT, &[crushed]);
        assert_eq!(arranged.placements, [None]);
        assert_eq!(arranged.work_area, rectangle(0, 0, 1280, 775));
    }

    #[test]
    fn the_exclusive_edge_is_set_or_found_from_the_anchor() {
        let corner = Anchor::TOP | Anchor::LEFT;
        assert_eq!(exclusive_edge(corner, None), None);
        assert_eq!(
            exclusive_edge(corner, Some(Anchor::LEFT)),
            Some(Anchor::LEFT)
        );
        assert_eq!(exclusive_edge(Anchor::BOTTOM, None), Some(Anchor::BOTTOM));
        assert_eq!(
            exclusive_edge(Anchor::LEFT | Anchor::TOP | Anchor::BOTTOM, None),
            Some(Anchor::LEFT)
        );
        assert_eq!(
            exclusive_edge(Anchor::RIGHT | Anchor::TOP | Anchor::BOTTOM, None),
            Some(Anchor::RIGHT)
        );
        assert_eq!(
            exclusive_edge(Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT, None),
            Some(Anchor::BOTTOM)
        );
        assert_eq!(exclusive_edge(Anchor::LEFT | Anchor::RIGHT, None), None);
        assert_eq!(exclusive_edge(Anchor::all(), None), None);
        // A corner with its edge set takes its zone from that edge.
        let mut dock = surface(corner, 64, 64, 64);
        dock.exclusive_edge = Some(Anchor::LEFT);
        assert_eq!(
            arrange(OUTPUT, &[dock]).work_area,
            rectangle(64, 0, 1216, 800)
        );
        // An edge of more than one bit takes nothing.
        dock.exclusive_edge = Some(corner);
        assert_eq!(
            arrange(OUTPUT, &[dock]).work_area,
            rectangle(0, 0, 1280, 800)
        );
    }

    #[test]
    fn a_zone_takes_at_most_what_is_left() {
        let huge = surface(Anchor::TOP, 10, 10, i32::MAX);
        let arranged = arrange(OUTPUT, &[huge, surface(Anchor::BOTTOM, 10, 10, 30)]);
        assert_eq!(arranged.work_area, rectangle(0, 800, 1280, 0));
        let mut shrinking = surface(Anchor::RIGHT, 10, 10, 5);
        shrinking.margins.right = -100;
        assert_eq!(
            arrange(OUTPUT, &[shrinking]).work_area,
            rectangle(0, 0, 1280, 800)
        );
    }

    mod properties {
        //! Whatever a client asks, every placement and the work area are
        //! computed without overflow, the work area lies inside the output
        //! and is no wider and no taller for one more surface, and a
        //! surface without margins is given the size it asked for -- inside
        //! the output where it covers it.

        use proptest::prelude::*;

        use super::super::{Arrangement, arrange};
        use crate::geometry::{Rectangle, Size};
        use crate::layer_shell::{Anchor, Layer, Margins};

        fn layer() -> impl Strategy<Value = Layer> {
            prop_oneof![
                Just(Layer::Background),
                Just(Layer::Bottom),
                Just(Layer::Top),
                Just(Layer::Overlay),
            ]
        }

        fn arrangement(extreme: bool) -> impl Strategy<Value = Arrangement> {
            let number = if extreme {
                any::<i32>().boxed()
            } else {
                (-50i32..500).boxed()
            };
            (
                layer(),
                0u32..16,
                (0i32..2000, 0i32..2000),
                (
                    number.clone(),
                    number.clone(),
                    number.clone(),
                    number.clone(),
                ),
                number,
                proptest::option::of(0u32..16),
            )
                .prop_map(
                    |(layer, anchor, (width, height), (t, r, b, l), zone, edge)| Arrangement {
                        layer,
                        anchor: Anchor::from_bits_truncate(anchor),
                        size: Size::new(width, height),
                        margins: Margins {
                            top: t,
                            right: r,
                            bottom: b,
                            left: l,
                        },
                        exclusive_zone: zone,
                        exclusive_edge: edge.map(Anchor::from_bits_truncate),
                    },
                )
        }

        fn inside(
            inner: Rectangle<crate::geometry::Logical>,
            outer: Rectangle<crate::geometry::Logical>,
        ) -> bool {
            let end = |at: i32, length: i32| i64::from(at) + i64::from(length);
            inner.size.width >= 0
                && inner.size.height >= 0
                && inner.location.x >= outer.location.x
                && inner.location.y >= outer.location.y
                && end(inner.location.x, inner.size.width)
                    <= end(outer.location.x, outer.size.width)
                && end(inner.location.y, inner.size.height)
                    <= end(outer.location.y, outer.size.height)
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn the_work_area_only_shrinks_and_stays_on_the_output(
                width in 0i32..5000,
                height in 0i32..5000,
                surfaces in proptest::collection::vec(arrangement(true), 0..8),
            ) {
                let output = Size::new(width, height);
                let whole = Rectangle::from_size(output);
                let arranged = arrange(output, &surfaces);
                prop_assert_eq!(arranged.placements.len(), surfaces.len());
                prop_assert!(inside(arranged.work_area, whole));
                // Each surface more leaves the work area no wider and no
                // taller; where it lies may move, as the zones' order does.
                for end in 0..surfaces.len() {
                    let earlier = arrange(output, &surfaces[..end]).work_area;
                    prop_assert!(arranged.work_area.size.width <= earlier.size.width);
                    prop_assert!(arranged.work_area.size.height <= earlier.size.height);
                }
            }

            #[test]
            fn a_surface_without_margins_is_given_its_size(
                surfaces in proptest::collection::vec(arrangement(false), 1..6),
            ) {
                let output = Size::new(1920, 1080);
                let whole = Rectangle::from_size(output);
                let mut surfaces = surfaces;
                for surface in &mut surfaces {
                    surface.margins = Margins::default();
                    surface.size.width = surface.size.width.min(1920);
                    surface.size.height = surface.size.height.min(1080);
                }
                let arranged = arrange(output, &surfaces);
                for (surface, placement) in surfaces.iter().zip(&arranged.placements) {
                    let placement = placement.expect("no margins, so a place");
                    if surface.size.width > 0 {
                        prop_assert_eq!(placement.size.width, surface.size.width);
                    }
                    if surface.size.height > 0 {
                        prop_assert_eq!(placement.size.height, surface.size.height);
                    }
                    if surface.exclusive_zone < 0 {
                        prop_assert!(inside(placement, whole));
                    }
                }
            }
        }
    }
}
