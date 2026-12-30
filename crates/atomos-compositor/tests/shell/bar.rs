// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's colour (the owner, 2026-12-30 00:55: "on pressing Super it
//! is to fade from black to that grey, so that it is one colour, and back
//! on leaving"): the bar draws no background of its own, and the
//! compositor fills its place by the overview's progress -- black on the
//! desktop, the overview's own grey in it, and between at every frame of
//! the passage, both ways and where it turns -- at no frame more.

use std::path::PathBuf;

use atomos_compositor::desktop::{BACKDROP, bar_colour};
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::geometry::Rectangle;
use atomos_wayland_protocols::role::ShellRole;
use gtk::{gdk, glib, prelude::*};
use wayland_client::protocol::wl_compositor;

use super::common::world::{Guest, HEIGHT, WIDTH, Window, World, frames, passed};
use super::rect;

/// The refresh, in millihertz, at which the passage's first moving frame
/// falls where it is half open: a frame period of 41.26 ms, at which the
/// move's curve, ease-out cubic over 200 ms, has come to one half
/// (1 - (1 - t)^3 = 1/2 at t = 1 - 2^(-1/3) = 0.2063).
const HALF_WAY_MILLIHERTZ: u32 = 24_236;

/// The top bar's height in the tests' picture.
const BAR: i32 = 24;

/// Where the bar's text stands, in its window: a white square of 8 pixels.
const TEXT: (i32, i32) = (4, 8);

/// An application's window light and one dark, so that the pictures show
/// both beside the bar.
const LIGHT: u32 = 0xffee_eeee;
const DARK: u32 = 0xff20_2020;

/// The bytes a screen holds of an opaque `colour`.
fn bytes(colour: atomos_graphics::Colour) -> [u8; 4] {
    let [red, green, blue] = [colour.red, colour.green, colour.blue].map(|channel| {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a channel from 0 to 1, as a byte"
        )]
        let byte = (f64::from(channel) * 255.0).round() as u8;
        byte
    });
    [red, green, blue, u8::MAX]
}

/// Whether two pixels differ by at most one in every channel, as a
/// renderer's rounding may.
fn near(one: [u8; 4], other: [u8; 4]) -> bool {
    one.iter().zip(other).all(|(a, b)| a.abs_diff(b) <= 1)
}

/// The top bar's component, its window the output's width, transparent
/// but for its text -- as the shell's bar draws no background of its own
/// -- or, where `opaque`, black and saying so by its opaque region, as GTK
/// said the bar's own black before.
fn bar(world: &mut World, opaque: bool) -> (Guest, Window) {
    let mut guest = world.shell(ShellRole::Panel);
    let window = world.as_guest(&mut guest, |world| {
        let window = world.window();
        let (x, y) = TEXT;
        let buffer = world.painted(WIDTH_I32, BAR, |column, row| {
            if (x..x + 8).contains(&column) && (y..y + 8).contains(&row) {
                0xffff_ffff
            } else if opaque {
                0xff00_0000
            } else {
                0
            }
        });
        if opaque {
            let compositor: wl_compositor::WlCompositor =
                world.bind("wl_compositor", COMPOSITOR_VERSION);
            let region = compositor.create_region(&world.handle(), ());
            region.add(0, 0, WIDTH_I32, BAR);
            window.surface.set_opaque_region(Some(&region));
        }
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, WIDTH_I32, BAR);
        passed(world, &window.surface);
        window
    });
    (guest, window)
}

/// The tests' width, as the protocol counts it.
const WIDTH_I32: i32 = 320;

/// A world at `refresh` with a window light and one dark, the bar --
/// transparent, or `opaque` --, and the overview's areas as its component
/// says them: the windows below the search, and, with three `workspaces`,
/// the strip between -- the dark window carried to the second, the third
/// empty.
fn scene(refresh: u32, workspaces: u32, opaque: bool) -> (World, (Guest, Window), [Window; 2]) {
    let mut world = World::sized(WIDTH, HEIGHT, refresh);
    let light = world.shown(160, 120, LIGHT);
    let dark = world.shown(120, 90, DARK);
    let shown_bar = bar(&mut world, opaque);
    let desktop = world.session.desktop_mut();
    let (windows, strip) = if workspaces == 3 {
        let number = desktop
            .windows()
            .iter()
            .filter(|window| window.part.is_none())
            .map(|window| window.number)
            .max()
            .expect("the dark window, the last shown");
        desktop
            .move_window_to_workspace(number, 1)
            .expect("a workspace there is");
        assert_eq!(desktop.workspaces().count(), 3);
        (rect(0, 66, WIDTH_I32, 120), rect(0, 40, WIDTH_I32, 20))
    } else {
        (rect(0, 50, WIDTH_I32, 136), Rectangle::default())
    };
    // No dock: the bar's colour follows the overview's progress alone.
    desktop.set_overview_areas(windows, strip, Rectangle::default());
    (world, shown_bar, [light, dark])
}

/// The bar's colour as the screen shows it, beside its text.
fn bar_shown(world: &mut World) -> [u8; 4] {
    world.pixel(200, 4)
}

/// Holds the screen to the golden picture `name` of the bar's tests.
fn held_to_picture(world: &mut World, name: &str) {
    let pixels = world.session.screen().read().expect("the screen read back");
    let texture = gdk::MemoryTexture::new(
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from_owned(pixels),
        usize::try_from(WIDTH * 4).expect("a stride"),
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/bar")
        .join(format!("{name}.png"));
    atomos_desktop_testkit::picture::compare(texture.upcast_ref(), &path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Steps frame by frame until the passage rests, each frame's bar held to
/// the colour of that frame's progress -- or to black, where the bar is
/// `black` of its own --; the progress of each frame drawn, in order.
fn bar_through_passage(world: &mut World, black: bool) -> Vec<f64> {
    let mut seen = Vec::new();
    loop {
        let before = frames(&world.session);
        assert!(world.step(), "the passage named no frame");
        if frames(&world.session) == before {
            continue;
        }
        let desktop = world.session.desktop();
        let progress = desktop.overview_progress();
        let resting = !desktop.is_animating() && !desktop.is_damaged();
        let shown = bar_shown(world);
        let colour = if black {
            [0, 0, 0, u8::MAX]
        } else {
            bytes(bar_colour(progress))
        };
        assert!(
            near(shown, colour),
            "at {progress}: the bar shows {shown:?}, not {colour:?}"
        );
        // The breaker: a bar black of its own is told apart from the
        // overview's colour at every frame past the first tenth.
        if black && progress > 0.1 {
            assert!(
                !near(shown, bytes(bar_colour(progress))),
                "at {progress}: a black bar passes for {shown:?}"
            );
        }
        seen.push(progress);
        if resting {
            return seen;
        }
    }
}

/// Verifies: R21.7. Technique: state-transition (the desktop, the passage,
/// the overview, the passage back) and partition (one workspace and
/// three). Oracle: specification (the owner, 2026-12-30 00:55: black on
/// the desktop, the overview's grey in it, one colour with it, fading both
/// ways) and golden pictures at progress 0, one half and 1.
///
/// Its breaker: the same frames held to a bar left black -- the colour it
/// had before -- fail at every frame past the desktop's.
#[test]
fn the_bar_fades_from_black_to_the_overview_s_grey_and_back() {
    for workspaces in [1, 3] {
        let (mut world, _bar, _windows) = scene(HALF_WAY_MILLIHERTZ, workspaces, false);
        let world = &mut world;
        let suffix = if workspaces == 3 { "-three" } else { "" };
        world.until_session(
            |session| !session.desktop().is_damaged(),
            "the desktop drawn",
        );
        // The desktop: black, the text white over it.
        assert_eq!(bar_shown(world), [0, 0, 0, u8::MAX]);
        let (x, y) = TEXT;
        let text = world.pixel(
            u32::try_from(x + 2).expect("a place"),
            u32::try_from(y + 2).expect("a place"),
        );
        assert_eq!(text, [u8::MAX; 4]);
        held_to_picture(world, &format!("desktop{suffix}"));
        world.session.desktop_mut().set_overview(true);
        let opening = bar_through_passage(world, false);
        // The first moving frame is half way, the last wholly open.
        let half = opening
            .iter()
            .copied()
            .find(|progress| *progress > 0.0)
            .expect("a moving frame");
        assert!((half - 0.5).abs() < 0.01, "{opening:?}");
        assert!(
            opening.windows(2).all(|pair| pair[0] <= pair[1]),
            "{opening:?}"
        );
        assert_eq!(opening.last().copied(), Some(1.0));
        // Open: the bar is the overview's colour, the same as the
        // overview's beside the workspace, under the bar and left of it.
        let open = bar_shown(world);
        assert_eq!(open, bytes(BACKDROP));
        assert_eq!(world.pixel(160, 30), open);
        assert_eq!(world.pixel(2, 120), open);
        held_to_picture(world, &format!("open{suffix}"));
        // The breaker: a bar that stays black is told apart at every frame
        // that moved.
        let black = [0, 0, 0, u8::MAX];
        assert!(
            opening
                .iter()
                .filter(|progress| **progress > 0.0)
                .all(|progress| !near(black, bytes(bar_colour(*progress)))),
            "{opening:?}"
        );
        // Back to the desktop, the same way down.
        world.session.desktop_mut().set_overview(false);
        let leaving = bar_through_passage(world, false);
        assert!(
            leaving.windows(2).all(|pair| pair[0] >= pair[1]),
            "{leaving:?}"
        );
        assert_eq!(leaving.last().copied(), Some(0.0));
        assert_eq!(bar_shown(world), black);
    }
}

/// Verifies: R21.7. Technique: state-transition (opened, turned half way,
/// left, opened again half way). Oracle: specification (the bar follows the
/// overview's one value, so it turns where the passage turns; no clock of
/// its own) and a golden picture half way, with one workspace and three.
#[test]
fn the_bar_turns_where_the_overview_turns() {
    for workspaces in [1, 3] {
        let (mut world, _bar, _windows) = scene(HALF_WAY_MILLIHERTZ, workspaces, false);
        let world = &mut world;
        let suffix = if workspaces == 3 { "-three" } else { "" };
        world.until_session(
            |session| !session.desktop().is_damaged(),
            "the desktop drawn",
        );
        world.session.desktop_mut().set_overview(true);
        // Up to the first moving frame: half way.
        loop {
            assert!(world.step(), "the passage named no frame");
            if world.session.desktop().overview_progress() > 0.0 {
                break;
            }
        }
        let half = world.session.desktop().overview_progress();
        assert!((half - 0.5).abs() < 0.01, "{half}");
        assert!(near(bar_shown(world), bytes(bar_colour(half))));
        held_to_picture(world, &format!("half{suffix}"));
        // Super again, mid-way: the passage turns from where it is, the bar
        // with it, never past the half it reached.
        world.session.desktop_mut().set_overview(false);
        let leaving = bar_through_passage(world, false);
        assert!(
            leaving.iter().all(|progress| *progress <= half),
            "{leaving:?}"
        );
        assert_eq!(leaving.last().copied(), Some(0.0));
    }
}

/// Verifies: R21.7. Technique: state-transition (opened and left under
/// reduced motion). Oracle: specification (gnome-shell's durations are 0
/// with animations off; the bar follows the overview's one value, so it is
/// the overview's grey in the first frame of the overview and black in the
/// first of the desktop, never a step between).
#[test]
fn the_bar_changes_with_the_overview_at_once_under_reduced_motion() {
    let (mut world, _bar, _windows) = scene(60_000, 1, false);
    let world = &mut world;
    world.until_session(
        |session| !session.desktop().is_damaged(),
        "the desktop drawn",
    );
    world.session.desktop_mut().set_reduced_motion(true);
    world.session.desktop_mut().set_overview(true);
    // Every frame drawn, the first among them, at the passage's end.
    let opening = bar_through_passage(world, false);
    assert!(
        !opening.is_empty() && opening.iter().all(|progress| *progress >= 1.0),
        "{opening:?}"
    );
    assert_eq!(bar_shown(world), bytes(BACKDROP));
    world.session.desktop_mut().set_overview(false);
    let leaving = bar_through_passage(world, false);
    assert!(
        !leaving.is_empty() && leaving.iter().all(|progress| *progress <= 0.0),
        "{leaving:?}"
    );
    assert_eq!(bar_shown(world), [0, 0, 0, u8::MAX]);
}

/// Verifies: R21.7. Technique: comparison of the bar the shell draws now --
/// transparent, its colour the compositor's -- with the bar as it was
/// drawn before -- black of its own --, over the same passage. Oracle:
/// specification (the bar's colour costs no frame more than the overview's
/// passage draws, and draws at most its own place more in each).
///
/// Its breaker: the bar black of its own, as before, is told apart from
/// the overview's colour at every frame of its passage past the first
/// tenth.
#[test]
fn the_bar_s_colour_costs_no_frame_more() {
    let mut drawn = Vec::new();
    for opaque in [true, false] {
        let (mut world, _bar, _windows) = scene(60_000, 1, opaque);
        let world = &mut world;
        world.until_session(
            |session| !session.desktop().is_damaged(),
            "the desktop drawn",
        );
        let before = world.session.statistics().clone();
        world.session.desktop_mut().set_overview(true);
        let opening = bar_through_passage(world, opaque);
        world.session.desktop_mut().set_overview(false);
        let leaving = bar_through_passage(world, opaque);
        // At rest, no frame more.
        for _ in 0..4 {
            if !world.step() {
                break;
            }
        }
        let statistics = world.session.statistics();
        drawn.push((
            opening.len() + leaving.len(),
            statistics.drawn() - before.drawn(),
            statistics.drawn_pixels() - before.drawn_pixels(),
        ));
    }
    let [
        (frames_before, drawn_before, pixels_before),
        (frames_now, drawn_now, pixels_now),
    ] = drawn[..]
    else {
        panic!("two passages: {drawn:?}");
    };
    assert_eq!(frames_now, frames_before, "{drawn:?}");
    assert_eq!(drawn_now, drawn_before, "{drawn:?}");
    // Each frame drew at most the bar's place more: its fill beneath its
    // text, where the opaque bar hid what lay beneath.
    let bar = u64::try_from(WIDTH_I32 * BAR).expect("an area");
    assert!(
        pixels_now <= pixels_before + drawn_now * bar,
        "{drawn:?}: {pixels_now} drawn, {pixels_before} before"
    );
}
