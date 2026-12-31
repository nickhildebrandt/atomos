// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview left, or opened again, after its search hid the windows
//! (roadmap M22.786; clarity round 36): the windows and the workspace's
//! card they lie on fade with the search, come back with the closing
//! passage, and show whole at an opening.

use atomos_compositor::desktop::Drawn;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_server::Resource as _;

use super::common;
use super::common::desktop::held;
use super::common::world::World;
use super::{drawn_of, each_frame};

/// Whether `colour`, premultiplied, is `wanted` at some alpha.
fn of_colour(colour: atomos_graphics::Colour, wanted: [u8; 3]) -> bool {
    [colour.red, colour.green, colour.blue]
        .into_iter()
        .zip(wanted)
        .all(|(drawn, channel)| (drawn - f32::from(channel) / 255.0 * colour.alpha).abs() < 1e-4)
}

/// The workspace's card as drawn in the frame shown, where and how opaque:
/// the first fill of the background's colour above the overview's own
/// colour across the output; none where the overview draws none.
fn card(world: &World) -> Option<(Rectangle<Logical>, f32)> {
    let mut over_the_overview = false;
    world
        .session
        .desktop()
        .visible(common::world::whole())
        .find_map(|drawn| match drawn {
            Drawn::Fill { rect, colour } => {
                if over_the_overview && of_colour(colour, atomos_palette::BACKGROUND) {
                    return Some((rect, colour.alpha));
                }
                over_the_overview |=
                    rect == common::world::whole() && of_colour(colour, atomos_palette::BACKDROP);
                None
            }
            Drawn::Texture { .. } => None,
        })
}

/// [`card`]'s alpha alone.
fn card_alpha(world: &World) -> Option<f32> {
    card(world).map(|(_, alpha)| alpha)
}

/// The overview wholly open over `window`, its windows laid out in `area`,
/// then its search showing results in their place until the window and
/// the workspace's card have faded out: the card's alpha the window's at
/// every frame of the fade.
fn searched_until_faded_out(
    world: &mut World,
    window: &atomos_wayland_server::ObjectId,
    area: Rectangle<Logical>,
) {
    let none = Rectangle::default();
    world.session.desktop_mut().set_overview(true);
    world
        .session
        .desktop_mut()
        .set_overview_areas(area, none, none);
    world.until_session(
        |session| session.desktop().overview_progress() >= 1.0 && !session.desktop().is_animating(),
        "the overview wholly open",
    );
    assert_eq!(card_alpha(world), Some(1.0));
    world
        .session
        .desktop_mut()
        .set_overview_areas(none, none, none);
    let mut alphas = Vec::new();
    each_frame(world, |world| {
        alphas.push((
            drawn_of(world, window).map_or(0.0, |(_, alpha, _)| alpha),
            card_alpha(world),
        ));
    });
    assert!(alphas.len() > 1, "the fade drew {alphas:?}");
    for (window_alpha, card) in &alphas {
        let card = card.unwrap_or_else(|| panic!("the card not drawn: {alphas:?}"));
        assert!(
            (window_alpha - card).abs() < 1e-4,
            "the card fades with the window: {alphas:?}"
        );
    }
    assert_eq!(drawn_of(world, window), None);
    assert_eq!(card_alpha(world), Some(0.0));
}

/// Verifies: R21.7, M22.786. Technique: state-transition (searching, then
/// the overview left). Oracle: specification (atomos-desktop-shell-v1.xml's
/// `set_overview_areas`; gnome-shell's `overviewControls.js`, which fades
/// its whole workspaces display while it searches and back as it is
/// left) and the frames' own order (monotonic).
///
/// The overview left while its search hides the windows: over the
/// passage's frames the window comes back -- drawn from the passage's
/// second frame on, its alpha never falling, whole at the end --, and the
/// workspace's card with it, as opaque as the window (clarity round 36: the
/// person's windows vanished while the overview closed after a search).
#[test]
fn the_windows_and_their_card_come_back_with_the_passage_where_the_overview_is_left_searching() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let id = held(&world, &window).toplevel.wl_surface().id();
    let area = Rectangle::new(Point::new(0, 40), Size::new(320, 160));
    searched_until_faded_out(&mut world, &id, area);
    world.session.desktop_mut().set_overview(false);
    let mut frames = Vec::new();
    each_frame(&mut world, |world| {
        frames.push((
            world.session.desktop().overview_progress(),
            drawn_of(world, &id).map(|(_, alpha, _)| alpha),
            card_alpha(world),
        ));
    });
    assert!(frames.len() > 3, "the passage drew {frames:?}");
    for (index, (progress, alpha, card)) in frames.iter().enumerate() {
        if index > 0 {
            assert!(
                alpha.is_some(),
                "the window not drawn in frame {index}: {frames:?}"
            );
        }
        if *progress > 0.0 {
            assert!(
                (alpha.unwrap_or(0.0) - card.unwrap_or(-1.0)).abs() < 1e-4,
                "the card comes back with the window: {frames:?}"
            );
        }
    }
    assert!(
        frames
            .windows(2)
            .all(|pair| pair[0].1.unwrap_or(0.0) <= pair[1].1.unwrap_or(0.0)),
        "the window fades in: {frames:?}"
    );
    let (_, alpha, _) = drawn_of(&world, &id).expect("the window drawn");
    assert!((alpha - 1.0).abs() < f32::EPSILON);
    assert!(world.session.desktop().overview_progress() <= 0.0);
}

/// Verifies: R21.7, M22.786. Technique: state-transition (opened,
/// searched, left, opened again while the window still came back). Oracle: specification
/// (the overview opens with its search cleared: the windows come shown).
///
/// The overview opened again while the window and its card fade back in
/// from a search shows them whole at once, as every opening does.
#[test]
fn an_overview_opened_again_while_the_windows_come_back_shows_them_whole() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let id = held(&world, &window).toplevel.wl_surface().id();
    let area = Rectangle::new(Point::new(0, 40), Size::new(320, 160));
    searched_until_faded_out(&mut world, &id, area);
    world.session.desktop_mut().set_overview(false);
    let since = common::world::frames(&world.session);
    world.until_session(
        |session| {
            common::world::frames(session) > since + 1
                && session.desktop().overview_progress() < 1.0
        },
        "the passage moving",
    );
    let (_, alpha, _) = drawn_of(&world, &id).expect("the window drawn as it comes back");
    assert!(alpha < 1.0, "the window whole at once: {alpha}");
    world.session.desktop_mut().set_overview(true);
    world.session.desktop_mut().set_overview_areas(
        area,
        Rectangle::default(),
        Rectangle::default(),
    );
    let since = common::world::frames(&world.session);
    world.until_session(
        |session| common::world::frames(session) > since,
        "the opening's first frame",
    );
    assert!(world.session.desktop().overview_progress() > 0.0);
    let (_, alpha, _) = drawn_of(&world, &id).expect("the window drawn");
    assert!((alpha - 1.0).abs() < f32::EPSILON, "{alpha}");
    assert_eq!(card_alpha(&world), Some(1.0));
}

/// One frame of a passage: where `window` is drawn and how opaque, and the
/// workspace's card ([`card`]).
type Frame = (
    Option<(Rectangle<Logical>, f32)>,
    Option<(Rectangle<Logical>, f32)>,
);

/// The overview left while its search hides a window, each frame of the
/// passage as drawn; `asked`, the areas the component asks after the
/// passage's second frame -- as it does while it still searches, its dock
/// moved by an app the leave opened.
fn left_searching(asked: Option<[Rectangle<Logical>; 3]>) -> Vec<Frame> {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let id = held(&world, &window).toplevel.wl_surface().id();
    let area = Rectangle::new(Point::new(0, 40), Size::new(320, 160));
    searched_until_faded_out(&mut world, &id, area);
    world.session.desktop_mut().set_overview(false);
    let drawn = |world: &World| -> Frame {
        (
            drawn_of(world, &id).map(|(place, alpha, _)| (place, alpha)),
            card(world),
        )
    };
    let mut frames = Vec::new();
    for _ in 0..2 {
        let since = common::world::frames(&world.session);
        world.until_session(
            |session| common::world::frames(session) > since,
            "a frame of the passage",
        );
        frames.push(drawn(&world));
    }
    if let Some([windows, strip, dock]) = asked {
        world
            .session
            .desktop_mut()
            .set_overview_areas(windows, strip, dock);
    }
    each_frame(&mut world, |world| frames.push(drawn(world)));
    frames
}

/// Verifies: R21.7, M22.786. Technique: state-transition (searching, the
/// overview left, the component asking its areas again as it closes).
/// Oracle: differential (the same passage, the component asking nothing)
/// and the frames' own order (monotonic).
///
/// The component keeps its search past a leave until it opens again, and
/// asks its areas whenever its dock's bounds move -- here a dock moved by
/// the app Return opened, with still no area for the windows. Asked so
/// within the closing passage, it hides nothing: the window and its card
/// come back frame for frame as where nothing is asked, drawn in every
/// frame after the first, never fading, whole at the end.
#[test]
fn areas_asked_while_the_overview_closes_from_a_search_hide_no_window() {
    let none = Rectangle::default();
    let dock = Rectangle::new(Point::new(40, 204), Size::new(240, 32));
    let asked = left_searching(Some([none, none, dock]));
    assert!(asked.len() > 3, "the passage drew {asked:?}");
    for (index, (window, _)) in asked.iter().enumerate().skip(1) {
        assert!(
            window.is_some(),
            "the window not drawn in frame {index}: {asked:?}"
        );
    }
    let alpha = |frame: &Frame| frame.0.map_or(0.0, |(_, alpha)| alpha);
    assert!(
        asked
            .windows(2)
            .all(|pair| alpha(&pair[0]) <= alpha(&pair[1])),
        "the window fades in: {asked:?}"
    );
    let last = asked.last().map_or(0.0, alpha);
    assert!((last - 1.0).abs() < f32::EPSILON, "{asked:?}");
    assert_eq!(asked, left_searching(None));
}
