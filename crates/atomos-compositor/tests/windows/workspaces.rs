// SPDX-License-Identifier: GPL-3.0-or-later

//! The workspaces side by side (roadmap M22.7; the port document's D-20):
//! the desktop sliding from one to the next by a key, turning where a key
//! asks it back mid-way, held under three fingers across and going on at
//! their speed when they let go, the overview opened and left under three
//! fingers along, and the shell told where the desktop is at each frame
//! -- read back as the desktop holds it, as the screen shows it, and as
//! the shell is told.

use atomos_compositor::desktop::{
    ANIMATION_US, Desktop, Drawn, Fingers, ShellChange, WORKSPACE_SPACING, dimming,
};
use atomos_compositor::input::Event;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::seat::{AxisFrame, AxisValue, Gesture, GestureUpdate};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{ObjectId, Resource as _};

use super::common::desktop::{held, middle, overview_with_a_strip, server_id, settled};
use super::common::world::{Window, World, background};
use super::{BTN_LEFT, chord, golden, overview_settled, with_seat};
use super::{
    GREEN, GREEN_READ, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_PAGEDOWN, KEY_PAGEUP, RED, RED_READ,
};

/// A frame the slide drew: where the desktop was, and when.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Slid {
    position: f64,
    at_us: i64,
}

/// Drives the session as its own loop does with nothing to wake it
/// ([`World::step`]) until the desktop rests between workspaces, or ten of
/// the one duration passed; answers each frame drawn, in order.
fn slide_alone(world: &mut World) -> Vec<Slid> {
    let until_us = world.now_us() + 10 * ANIMATION_US;
    let mut drawn = Vec::new();
    let mut last = world.session.desktop().frame_time_us();
    while world.now_us() < until_us && world.session.desktop().is_sliding() && world.step() {
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        drawn.push(Slid {
            position: desktop.workspace_position(),
            at_us: last,
        });
    }
    drawn
}

/// The positions of `drawn`.
fn positions(drawn: &[Slid]) -> Vec<f64> {
    drawn.iter().map(|frame| frame.position).collect()
}

/// A world with a red window on the first workspace and a green one on
/// the second, the first shown and at rest.
fn two_workspaces() -> World {
    two_windows_on_two_workspaces().0
}

/// [`two_workspaces`], with its client's red and green windows.
fn two_windows_on_two_workspaces() -> (World, Window, Window) {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_PAGEDOWN]);
    slide_alone(&mut world);
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEUP]);
    slide_alone(&mut world);
    settled(&mut world);
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    (world, first, second)
}

/// The fingers of a swipe of three: begun, moved by each of `steps` (the
/// fingers' own motion, the touchpad's content with them) at the times
/// `apart_us` from one another from `at_us`, and lifted at `lifted_us`.
fn swiped(world: &mut World, at_us: i64, apart_us: i64, steps: &[(f32, f32)], lifted_us: i64) {
    begun(world, at_us);
    fingers_moved(world, at_us, apart_us, steps);
    world.input(Event::GestureEnd {
        time_us: lifted_us,
        cancelled: false,
    });
}

/// A swipe of three fingers begun at `at_us`.
fn begun(world: &mut World, at_us: i64) {
    world.input(Event::GestureBegin {
        time_us: at_us,
        gesture: Gesture::Swipe,
        fingers: 3,
    });
}

/// The fingers moved by each of `steps`, `apart_us` from one another from
/// `at_us`.
fn fingers_moved(world: &mut World, at_us: i64, apart_us: i64, steps: &[(f32, f32)]) {
    let mut time_us = at_us;
    for (dx, dy) in steps {
        time_us += apart_us;
        world.input(Event::GestureUpdate {
            time_us,
            update: GestureUpdate::Swipe {
                dx: f64::from(*dx),
                dy: f64::from(*dy),
            },
            fingers: Some(Fingers {
                dx: *dx,
                dy: *dy,
                natural: true,
            }),
        });
    }
}

/// The overview's colour as the screen reads it.
fn backdrop_read() -> [u8; 4] {
    let [red, green, blue] = atomos_palette::BACKDROP;
    [red, green, blue, u8::MAX]
}

fn nearly(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

/// A key slides the desktop to the next workspace over the one duration,
/// the window carried staying where it is on the display; a key back
/// mid-way turns it from where it is, never jumping; the shell is told
/// where it is.
///
/// Verifies: M22.7 (D-20). Technique: state transition. Oracle:
/// gnome-shell 51.0's `WorkspaceAnimation` (the workspaces side by side,
/// `WORKSPACE_SPACING` apart, the moving window kept), on the desktop's
/// one motion (decision 0257).
#[test]
fn a_key_slides_the_desktop_to_the_next_workspace_and_a_key_back_turns_it_mid_way() {
    let (mut world, _seat) = with_seat();
    world.session.desktop_mut().record_shell_changes(true);
    let first = world.shown(100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    // Super+Shift+Page Down carries the green window to the second
    // workspace: the active one at once, the desktop sliding there.
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_PAGEDOWN]);
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    assert!(world.session.desktop().is_sliding());
    // Two frames in: the red window has moved left, the carried green one
    // stays where it was, over the overview's colour between workspaces.
    let mut drawn = Vec::new();
    while drawn.len() < 2 {
        let frames = slide_alone_steps(&mut world, 1);
        drawn.extend(frames);
    }
    let shown = drawn[1].position;
    assert!(shown > 0.0 && shown < 1.0, "{drawn:?}");
    let green_at = held(&world, &second).location.expect("placed");
    let green = world.pixel(
        u32::try_from(green_at.x + 50).expect("on the screen"),
        u32::try_from(green_at.y + 40).expect("on the screen"),
    );
    assert_eq!(green, GREEN_READ);
    // The changes the shell takes mid-way say where the desktop is.
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes
            .iter()
            .any(|change| matches!(change, ShellChange::Position(position) if *position > 0 && *position < 256)),
        "{changes:?}"
    );
    drawn.extend(slide_alone(&mut world));
    let slid = positions(&drawn);
    assert!(slid.windows(2).all(|pair| pair[1] >= pair[0]), "{slid:?}");
    assert!(nearly(*slid.last().expect("frames"), 1.0), "{slid:?}");
    // Its whole duration is seen: from its first frame to its last, the
    // one duration, a frame of 60 Hz either way.
    let span = drawn.last().expect("frames").at_us - drawn[0].at_us;
    assert!(
        (span - ANIMATION_US).abs() <= 17_000,
        "{span} us: {drawn:?}"
    );
    settled(&mut world);
    assert_eq!(world.pixel(120, 90), background());
    let changes = world.session.desktop_mut().take_shell_changes();
    assert_eq!(
        changes
            .iter()
            .rfind(|change| matches!(change, ShellChange::Position(_))),
        Some(&ShellChange::Position(256)),
        "{changes:?}"
    );
    // Super+Page Up, and two frames later Super+Page Down again: the
    // desktop turns from where it was shown, and goes back to the second.
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEUP]);
    let going = slide_alone_steps(&mut world, 2);
    let turned_at = going.last().expect("frames").position;
    assert!(turned_at < 1.0 && turned_at > 0.0, "{going:?}");
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEDOWN]);
    let back = slide_alone(&mut world);
    let back = positions(&back);
    assert!(
        back.first()
            .is_some_and(|first| (first - turned_at).abs() < 0.05),
        "it jumped from {turned_at}: {back:?}"
    );
    assert!(back.windows(2).all(|pair| pair[1] >= pair[0]), "{back:?}");
    assert!(nearly(*back.last().expect("frames"), 1.0));
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    assert_eq!(held(&world, &first).workspace, 0);
}

/// Drives the session as [`slide_alone`] does for `frames` frames drawn.
fn slide_alone_steps(world: &mut World, frames: usize) -> Vec<Slid> {
    let mut drawn = Vec::new();
    let mut last = world.session.desktop().frame_time_us();
    while drawn.len() < frames && world.step() {
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        drawn.push(Slid {
            position: desktop.workspace_position(),
            at_us: last,
        });
    }
    drawn
}

/// Three fingers across hold the desktop where they put it, one to one,
/// the workspace beside coming in; let go slowly before half way, it goes
/// back; let go fast, it goes on to the next at the speed it was let go
/// at, in less than the one duration. Fingers that went no further than
/// deciding their way move nothing.
///
/// Verifies: M22.7. Technique: state transition, boundary. Oracle:
/// gnome-shell 51.0's `SwipeTracker` (`TOUCHPAD_BASE_WIDTH` 400,
/// `DRAG_THRESHOLD_DISTANCE` 16, `VELOCITY_THRESHOLD_TOUCHPAD` 0.6, its
/// duration `3 * distance / velocity`).
#[test]
fn three_fingers_across_hold_the_desktop_under_them_and_let_go_it_goes_on_at_their_speed() {
    let mut world = two_workspaces();
    let start_us = world.now_us();
    // Eight units left, then eight more: the way is taken at sixteen, and
    // only the step that took it moves the desktop -- then four of 40.
    begun(&mut world, start_us);
    fingers_moved(
        &mut world,
        start_us,
        10_000,
        &[
            (-8.0, 0.0),
            (-8.0, 1.0),
            (-40.0, 0.0),
            (-40.0, 0.0),
            (-40.0, 0.0),
            (-40.0, 0.0),
        ],
    );
    let held_at = world.session.desktop().workspace_position();
    assert!(nearly(held_at, 168.0 / 400.0), "{held_at}");
    assert!(world.session.desktop().is_sliding());
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    settled(&mut world);
    // On the screen: the red window moved left by its share of the
    // display and the room between, the overview's colour after the
    // first workspace's edge.
    let step = 320 + WORKSPACE_SPACING;
    let moved_by = (held_at * f64::from(step)).round();
    #[expect(clippy::cast_possible_truncation, reason = "a few hundred pixels")]
    let moved_by = moved_by as i32;
    let red_x = u32::try_from(110 + 95 - moved_by).expect("on the screen");
    assert_eq!(world.pixel(red_x, 120), RED_READ);
    let gap_x = u32::try_from(320 - moved_by + WORKSPACE_SPACING / 2).expect("on the screen");
    assert_eq!(world.pixel(gap_x, 120), backdrop_read());
    golden(&mut world, "workspaces-under-the-fingers");
    // Lifted a second later, still: it goes back to the first.
    world.input(Event::GestureEnd {
        time_us: start_us + 1_000_000,
        cancelled: false,
    });
    let back = positions(&slide_alone(&mut world));
    assert!(nearly(*back.last().expect("frames"), 0.0), "{back:?}");
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    // Fast, 80 units every 5 ms: past the fling speed, and faster than the
    // one duration would start -- it goes on to the second in the span that
    // starts at the fingers' speed, the active one at once.
    let start_us = world.now_us();
    swiped(
        &mut world,
        start_us,
        5_000,
        &[(-16.0, 0.0), (-80.0, 0.0), (-80.0, 0.0)],
        start_us + 16_000,
    );
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    let on = slide_alone(&mut world);
    assert!(nearly(on.last().expect("frames").position, 1.0), "{on:?}");
    let span = on.last().expect("frames").at_us - on[0].at_us;
    assert!(span < ANIMATION_US / 2, "{span} us: {on:?}");
    // Fingers that never went far enough decide nothing, and move nothing.
    let start_us = world.now_us();
    swiped(
        &mut world,
        start_us,
        5_000,
        &[(5.0, 5.0)],
        start_us + 10_000,
    );
    assert!(!world.session.desktop().is_sliding());
    assert!(nearly(world.session.desktop().workspace_position(), 1.0));
}

/// Three fingers up open the overview under them, the shell told how far
/// at each frame; let go before half way, it is left again; past half, it
/// opens; three fingers down in it leave it. Up in the overview goes
/// nowhere: the dock holds every app, and there is no page above the
/// overview.
///
/// Verifies: M22.7. Technique: state transition. Oracle: gnome-shell
/// 51.0's overview swipe (`TOUCHPAD_BASE_HEIGHT` 300), without its app
/// grid (the owner's rule of 2026-12-20, `docs/desktop/rules.md`).
#[test]
fn three_fingers_up_open_the_overview_under_them_and_down_leave_it() {
    let (mut world, _seat) = with_seat();
    let _window = world.shown(100, 80, RED);
    settled(&mut world);
    world.session.desktop_mut().record_shell_changes(true);
    let start_us = world.now_us();
    // Up by 16 and 60: under half way.
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 10_000, &[(0.0, -16.0), (0.0, -60.0)]);
    assert!(world.session.desktop().is_overview_shown());
    let progress = world.session.desktop().overview_progress();
    assert!(nearly(progress, 76.0 / 300.0), "{progress}");
    // The shell is told how far, as the frame shows it: 76/300 of the
    // way, in 256ths.
    settled(&mut world);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert_eq!(
        changes
            .iter()
            .rfind(|change| matches!(change, ShellChange::Progress(_))),
        Some(&ShellChange::Progress(65)),
        "{changes:?}"
    );
    world.input(Event::GestureEnd {
        time_us: start_us + 1_000_000,
        cancelled: false,
    });
    assert!(!world.session.desktop().is_overview_shown());
    world.until_session(
        |session| session.desktop().overview_progress() <= 0.0,
        "the overview left",
    );
    // Up by 16 and 200: past half, let go slowly -- it opens.
    let start_us = world.now_us();
    swiped(
        &mut world,
        start_us,
        10_000,
        &[(0.0, -16.0), (0.0, -200.0)],
        start_us + 1_000_000,
    );
    assert!(world.session.desktop().is_overview_shown());
    world.until_session(
        |session| session.desktop().overview_progress() >= 1.0,
        "the overview open",
    );
    settled(&mut world);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert_eq!(
        changes
            .iter()
            .rfind(|change| matches!(change, ShellChange::Progress(_))),
        Some(&ShellChange::Progress(256)),
        "{changes:?}"
    );
    // Up again: there is nothing above; it stays open.
    let start_us = world.now_us();
    swiped(
        &mut world,
        start_us,
        10_000,
        &[(0.0, -16.0), (0.0, -100.0)],
        start_us + 1_000_000,
    );
    assert!(nearly(world.session.desktop().overview_progress(), 1.0));
    // Down, fast: it is left.
    let start_us = world.now_us();
    swiped(
        &mut world,
        start_us,
        5_000,
        &[(0.0, 16.0), (0.0, 60.0), (0.0, 60.0)],
        start_us + 16_000,
    );
    assert!(!world.session.desktop().is_overview_shown());
    world.until_session(
        |session| session.desktop().overview_progress() <= 0.0,
        "the overview left",
    );
}

/// Where the person asked for reduced motion, the workspace asked for is
/// shown at once: a key's switch, and three fingers let go past half way
/// -- which still hold the desktop under them while they move -- each
/// draw a single frame, at the goal, and the workspace is the active one
/// from then.
///
/// Verifies: M22.7, decision 0257. Technique: state transition.
#[test]
fn with_reduced_motion_the_workspace_asked_for_is_shown_at_once() {
    let mut world = two_workspaces();
    world.session.desktop_mut().set_reduced_motion(true);
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEDOWN]);
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    assert_eq!(positions(&slide_alone(&mut world)), [1.0]);
    assert!(!world.session.desktop().is_animating());
    // Three fingers right, past half way: held under them, then let go.
    let start_us = world.now_us();
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 10_000, &[(16.0, 0.0), (250.0, 0.0)]);
    let held = world.session.desktop().workspace_position();
    assert!(held > 0.0 && held < 0.5, "{held}");
    world.input(Event::GestureEnd {
        time_us: start_us + 1_000_000,
        cancelled: false,
    });
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    assert_eq!(positions(&slide_alone(&mut world)), [0.0]);
    assert!(!world.session.desktop().is_animating());
}

/// A swipe cancelled goes back where it began; the devices taken from
/// the session end one under way, cancelled; and the overview left while
/// the fingers hold its passage stays left as they go on and let go.
///
/// Verifies: M22.7. Technique: state transition.
#[test]
fn a_swipe_cancelled_goes_back_where_it_began() {
    let mut world = two_workspaces();
    let start_us = world.now_us();
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 5_000, &[(-16.0, 0.0), (-200.0, 0.0)]);
    world.input(Event::GestureEnd {
        time_us: start_us + 15_000,
        cancelled: true,
    });
    let back = positions(&slide_alone(&mut world));
    assert!(nearly(*back.last().expect("frames"), 0.0), "{back:?}");
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    // Past half way, and the session leaves the front: no end comes.
    let start_us = world.now_us();
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 5_000, &[(-16.0, 0.0), (-300.0, 0.0)]);
    assert!(world.session.desktop().workspace_position() > 0.5);
    world.session.desktop_mut().set_in_front(false, 0);
    world.session.desktop_mut().set_in_front(true, 0);
    let back = positions(&slide_alone(&mut world));
    assert!(nearly(*back.last().expect("frames"), 0.0), "{back:?}");
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    // Up, the overview opening under the fingers, left by a key's way
    // meanwhile: flung on up, it stays left.
    let start_us = world.now_us();
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 5_000, &[(0.0, -16.0), (0.0, -150.0)]);
    assert!(world.session.desktop().is_overview_shown());
    world.session.desktop_mut().set_overview(false);
    // The fingers going on up open it no more: they hold it no longer.
    fingers_moved(&mut world, start_us + 10_000, 5_000, &[(0.0, -60.0)]);
    assert!(!world.session.desktop().is_overview_shown());
    world.input(Event::GestureEnd {
        time_us: start_us + 20_000,
        cancelled: false,
    });
    overview_settled(&mut world, false);
    assert!(!world.session.desktop().is_overview_shown());
}

/// The window of `id` pressed in its slot of the overview, dragged to `to`
/// -- past the threshold on the way -- and let go there.
fn dragged_to(world: &mut World, id: &ObjectId, to: (f64, f64)) -> Vec<ShellChange> {
    let slot = world
        .session
        .desktop()
        .overview_slot(id)
        .expect("a slot in the overview");
    let (x, y) = middle(slot);
    world.point(x, y);
    world.session.desktop_mut().take_shell_changes();
    world.button(BTN_LEFT, true);
    // Within the threshold, a press is still a click to be.
    world.point(x + 4.0, y);
    assert!(!world.session.desktop().is_window_dragged());
    world.point(to.0, to.1);
    assert!(world.session.desktop().is_window_dragged());
    // The shell is told, and shows its strip.
    let begun = world.session.desktop_mut().take_shell_changes();
    assert!(begun.contains(&ShellChange::Dragging(true)), "{begun:?}");
    world.button(BTN_LEFT, false);
    assert!(!world.session.desktop().is_window_dragged());
    world.session.desktop_mut().take_shell_changes()
}

/// A window dragged in the overview onto a workspace of the strip goes
/// there, the workspace shown staying shown; at the first's left edge a
/// new workspace is put in for it, the others moving up by one; let go
/// elsewhere it goes back to its place.
///
/// Verifies: M22.7. Technique: state transition, boundary. Oracle:
/// gnome-shell 51.0 `ThumbnailsBox.handleDragOver`, `acceptDrop`,
/// `insertWorkspace`.
#[test]
fn a_window_dragged_onto_a_workspace_of_the_strip_goes_there_and_into_a_gap_a_new_one() {
    let mut world = two_workspaces();
    world.session.desktop_mut().record_shell_changes(true);
    let red = surface_on(world.session.desktop(), 0);
    let green = surface_on(world.session.desktop(), 1);
    let thumbnails = overview_with_a_strip(&mut world);
    assert_eq!(thumbnails.len(), 3);
    // Onto the second workspace: the window goes there, the first stays
    // shown, empty, and the shell is told the drag ended.
    let changes = dragged_to(&mut world, &red.id(), middle(thumbnails[1]));
    let dragging: Vec<&ShellChange> = changes
        .iter()
        .filter(|change| matches!(change, ShellChange::Dragging(_)))
        .collect();
    assert_eq!(dragging, [&ShellChange::Dragging(false)]);
    let desktop = world.session.desktop();
    assert_eq!(workspace_of(desktop, &red), Some(1));
    assert_eq!(
        (desktop.workspaces().count(), desktop.workspaces().active()),
        (3, 0)
    );
    assert!(desktop.is_overview_shown());
    // The second shown, the first, empty, goes: both windows on the first.
    world.session.desktop_mut().show_workspace(1);
    settled(&mut world);
    let desktop = world.session.desktop();
    assert_eq!(
        (desktop.workspaces().count(), desktop.workspaces().active()),
        (2, 0)
    );
    // At the first's left edge: a new workspace before it, the window
    // there, the other -- and the one shown -- moving up by one.
    let first = desktop.thumbnails()[0];
    let edge = (
        f64::from(first.location.x) + 4.0,
        f64::from(first.location.y) + 10.0,
    );
    dragged_to(&mut world, &red.id(), edge);
    let desktop = world.session.desktop();
    assert_eq!(workspace_of(desktop, &red), Some(0));
    assert_eq!(workspace_of(desktop, &green), Some(1));
    assert_eq!(
        (desktop.workspaces().count(), desktop.workspaces().active()),
        (3, 1)
    );
    assert!((desktop.workspace_position() - 1.0).abs() < f64::EPSILON);
    // Let go where no workspace is, the window goes back to its place.
    let slot = desktop.overview_slot(&green.id()).expect("a slot");
    dragged_to(&mut world, &green.id(), (300.0, 220.0));
    let desktop = world.session.desktop();
    assert_eq!(workspace_of(desktop, &green), Some(1));
    assert!(desktop.is_animating());
    settled(&mut world);
    assert_eq!(
        world.session.desktop().overview_slot(&green.id()),
        Some(slot)
    );
}

/// A window pressed in the overview is activated at the release, the
/// pointer moved less than the drag threshold meanwhile.
///
/// Verifies: M22.7. Technique: boundary. Oracle: gnome-shell 51.0
/// `windowPreview.js`'s click gesture.
#[test]
fn a_window_pressed_in_the_overview_and_let_go_where_it_was_is_activated() {
    let mut world = two_workspaces();
    let red = surface_on(world.session.desktop(), 0);
    overview_with_a_strip(&mut world);
    let slot = world
        .session
        .desktop()
        .overview_slot(&red.id())
        .expect("a slot");
    let (x, y) = middle(slot);
    world.point(x, y);
    world.button(BTN_LEFT, true);
    // Pressed, it is not chosen yet.
    assert!(world.session.desktop().is_overview_shown());
    world.point(x + 3.0, y + 3.0);
    world.button(BTN_LEFT, false);
    assert!(!world.session.desktop().is_overview_shown());
    assert!(!world.session.desktop().is_window_dragged());
}

/// A press in the overview while the desktop slides to another workspace
/// aims at the windows of the one asked for, where the slide draws them:
/// the view coming in takes the pointer from its first frame.
///
/// Verifies: M22.7, R20.9. Technique: state transition.
#[test]
fn a_window_of_the_workspace_sliding_in_takes_a_press_mid_way() {
    let mut world = two_workspaces();
    let green = surface_on(world.session.desktop(), 1);
    overview_with_a_strip(&mut world);
    world.session.desktop_mut().show_workspace(1);
    let slot = world
        .session
        .desktop()
        .overview_slot(&green.id())
        .expect("a slot");
    let (x, y) = middle(slot);
    // On until the window coming in is drawn well within the display.
    let step = f64::from(320 + WORKSPACE_SPACING);
    let mut dx = step;
    while x + dx > 280.0 {
        let drawn = slide_alone_steps(&mut world, 1);
        let position = drawn.last().expect("a frame").position;
        dx = ((1.0 - position) * step).round();
    }
    assert!(world.session.desktop().is_sliding());
    assert!(dx > 0.0);
    world.point(x + dx, y);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(!world.session.desktop().is_overview_shown());
    let active = world
        .session
        .desktop()
        .active_window()
        .map(|window| window.toplevel.wl_surface().clone());
    assert_eq!(active, Some(green));
}

/// A wheel's click over the overview shows the next or the previous
/// workspace, one each pause, a fine wheel's parts added up.
///
/// Verifies: M22.7. Technique: boundary. Oracle: gnome-shell 51.0
/// `handleWorkspaceScroll`, `SCROLL_TIMEOUT_TIME`.
#[test]
fn a_wheel_over_the_overview_shows_the_next_workspace_once_each_pause() {
    let mut world = two_workspaces();
    overview_with_a_strip(&mut world);
    world.point(300.0, 220.0);
    let at_us = world.now_us();
    let wheel = |world: &mut World, at_us: i64, value120: i32| {
        world.input(Event::Scroll {
            time_us: at_us,
            axes: AxisFrame {
                source: Some(AxisSource::Wheel),
                vertical: AxisValue {
                    value: f64::from(value120) / 12.0,
                    value120,
                    stop: false,
                    inverted: false,
                },
                horizontal: AxisValue::default(),
            },
        });
    };
    let active = |world: &World| world.session.desktop().workspaces().active();
    wheel(&mut world, at_us, 120);
    assert_eq!(active(&world), 1);
    // Another click at once is passed over; one after the pause is not.
    wheel(&mut world, at_us + 100_000, 120);
    assert_eq!(active(&world), 1);
    wheel(&mut world, at_us + 260_000, 120);
    assert_eq!(active(&world), 2);
    // Past the last, nothing; half a click of a fine wheel, nothing yet.
    wheel(&mut world, at_us + 420_000, 120);
    assert_eq!(active(&world), 2);
    wheel(&mut world, at_us + 580_000, -60);
    assert_eq!(active(&world), 2);
    wheel(&mut world, at_us + 600_000, -60);
    assert_eq!(active(&world), 1);
    assert!(world.session.desktop().is_overview_shown());
    // A wheel tilted sideways shows the next as one turned does; a frame of
    // no parts, or a scroll of another source, shows none.
    let scroll = |world: &mut World, at_us: i64, source: AxisSource, across: i32| {
        world.input(Event::Scroll {
            time_us: at_us,
            axes: AxisFrame {
                source: Some(source),
                vertical: AxisValue::default(),
                horizontal: AxisValue {
                    value: f64::from(across) / 12.0,
                    value120: across,
                    stop: false,
                    inverted: false,
                },
            },
        });
    };
    scroll(&mut world, at_us + 800_000, AxisSource::Wheel, 120);
    assert_eq!(active(&world), 2);
    scroll(&mut world, at_us + 1_000_000, AxisSource::Wheel, 0);
    scroll(&mut world, at_us + 1_200_000, AxisSource::Continuous, -120);
    assert_eq!(active(&world), 2);
}

/// Two fingers' smooth scrolling over the overview hold the workspaces
/// under them, as three fingers across do -- a workspace for every 400 of
/// libinput's units across, nothing for a scroll up or down -- and, let
/// go as the scroll stops past half way, the next workspace is shown;
/// leaving the overview mid-scroll takes them back where they began.
///
/// Verifies: M22.7. Technique: state transition. Oracle: gnome-shell
/// 51.0's `ScrollGesture` feeding the overview's `SwipeTracker`
/// (`allowScroll`, `SCROLL_MULTIPLIER` 10 over Clutter's tenth,
/// `TOUCHPAD_BASE_WIDTH` 400).
#[test]
fn two_fingers_scrolling_over_the_overview_hold_the_workspaces_under_them() {
    let mut world = two_workspaces();
    overview_with_a_strip(&mut world);
    world.point(300.0, 220.0);
    let glide = |world: &mut World, at_us: i64, across: f64, along: f64| {
        let axis = |value: f64| AxisValue {
            value,
            value120: 0,
            stop: value == 0.0,
            inverted: true,
        };
        world.input(Event::Scroll {
            time_us: at_us,
            axes: AxisFrame {
                source: Some(AxisSource::Finger),
                vertical: axis(along),
                horizontal: axis(across),
            },
        });
    };
    let at_us = world.now_us();
    // A stop alone, with nothing held, ends nothing and moves nothing.
    glide(&mut world, at_us, 0.0, 0.0);
    assert!(!world.session.desktop().is_sliding());
    // Up and down: nothing moves.
    glide(&mut world, at_us, 0.0, 60.0);
    glide(&mut world, at_us + 10_000, 0.0, 0.0);
    assert!(!world.session.desktop().is_sliding());
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    // Across by 20, 100 and 100: held 220/400 of the way.
    let at_us = at_us + 20_000;
    for (step, across) in [20.0, 100.0, 100.0].into_iter().enumerate() {
        let step = i64::try_from(step).expect("a step");
        glide(&mut world, at_us + step * 10_000, across, 0.0);
    }
    assert!(world.session.desktop().is_sliding());
    let held = world.session.desktop().workspace_position();
    assert!(nearly(held, 220.0 / 400.0), "{held}");
    // Stopped a second later: past half way, the next.
    glide(&mut world, at_us + 1_000_000, 0.0, 0.0);
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    let slid = positions(&slide_alone(&mut world));
    assert!(nearly(*slid.last().expect("frames"), 1.0), "{slid:?}");
    // Held again, and the overview left meanwhile: back where it began.
    let at_us = at_us + 2_000_000;
    glide(&mut world, at_us, -100.0, 0.0);
    glide(&mut world, at_us + 10_000, -150.0, 0.0);
    assert!(world.session.desktop().workspace_position() < 0.5);
    world.session.desktop_mut().set_overview(false);
    let back = positions(&slide_alone(&mut world));
    assert!(nearly(*back.last().expect("frames"), 1.0), "{back:?}");
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    assert!(!world.session.desktop().is_sliding());
}

/// The surface of the application's window on the workspace numbered
/// `workspace` in `desktop`.
fn surface_on(desktop: &Desktop, workspace: usize) -> WlSurface {
    desktop
        .windows()
        .iter()
        .find(|window| window.workspace == workspace && window.part.is_none())
        .map(|window| window.toplevel.wl_surface().clone())
        .expect("a window there")
}

/// The workspace of the window of `surface` as `desktop` holds it.
fn workspace_of(desktop: &Desktop, surface: &WlSurface) -> Option<usize> {
    desktop
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface() == surface)
        .map(|window| window.workspace)
}

/// Three fingers down on the desktop open nothing, and let go there is
/// nothing to leave; a swipe begun while another is under way, whose end
/// never came, ends that one first, cancelled: the desktop goes back
/// where it was.
///
/// Verifies: M22.7. Technique: state transition, boundary.
#[test]
fn fingers_down_on_the_desktop_open_nothing_and_a_new_swipe_cancels_one_under_way() {
    let mut world = two_workspaces();
    let start_us = world.now_us();
    swiped(
        &mut world,
        start_us,
        10_000,
        &[(0.0, 16.0), (0.0, 120.0)],
        start_us + 40_000,
    );
    settled(&mut world);
    assert!(!world.session.desktop().is_overview_shown());
    assert!(nearly(world.session.desktop().overview_progress(), 0.0));
    // Across past half way; three fingers begin again, no end between.
    let start_us = world.now_us();
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 5_000, &[(-16.0, 0.0), (-300.0, 0.0)]);
    assert!(world.session.desktop().workspace_position() > 0.5);
    begun(&mut world, start_us + 20_000);
    let back = positions(&slide_alone(&mut world));
    assert!(nearly(*back.last().expect("frames"), 0.0), "{back:?}");
    assert_eq!(world.session.desktop().workspaces().active(), 0);
}

/// Three fingers holding the desktop at the first workspace's edge, where
/// it goes no further, and let go there: it rests at once, and the
/// workspaces held while it moved are settled -- the second, emptied
/// meanwhile, goes.
///
/// Verifies: M22.7. Technique: boundary.
#[test]
fn let_go_at_the_edge_the_desktop_rests_at_once_and_settles_the_workspaces() {
    let (mut world, _red, green) = two_windows_on_two_workspaces();
    let start_us = world.now_us();
    // Right, towards a workspace before the first: there is none.
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 10_000, &[(16.0, 0.0), (120.0, 0.0)]);
    assert!(world.session.desktop().is_sliding());
    assert!(nearly(world.session.desktop().workspace_position(), 0.0));
    green.toplevel.destroy();
    green.xdg_surface.destroy();
    green.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() == 1,
        "the window gone",
    );
    // Held: the emptied workspace waits for the desktop to rest.
    assert_eq!(world.session.desktop().workspaces().count(), 3);
    world.input(Event::GestureEnd {
        time_us: start_us + 1_000_000,
        cancelled: false,
    });
    assert!(!world.session.desktop().is_sliding());
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (2, 0));
}

/// The darkened windows whose clients do not answer, `desktop` drawn in
/// `area`.
fn shades(desktop: &Desktop, area: Rectangle<Logical>) -> Vec<Rectangle<Logical>> {
    desktop
        .visible(area)
        .filter_map(|drawn| match drawn {
            Drawn::Fill { rect, colour } if colour == dimming() => Some(rect),
            Drawn::Fill { .. } | Drawn::Texture { .. } => None,
        })
        .collect()
}

/// The close buttons `desktop` draws in `area`: its own textures.
fn close_buttons(desktop: &Desktop, area: Rectangle<Logical>) -> Vec<Rectangle<Logical>> {
    desktop
        .visible(area)
        .filter_map(|drawn| match drawn {
            Drawn::Texture {
                surface: None,
                place,
                ..
            } => Some(place),
            Drawn::Texture { .. } | Drawn::Fill { .. } => None,
        })
        .collect()
}

/// Whether `moved` is `rest` drawn `by` pixels to the left, give or take
/// one.
fn moved_left(rest: Rectangle<Logical>, moved: Rectangle<Logical>, by: f64) -> bool {
    let shift = f64::from(rest.location.x - moved.location.x);
    (shift - by).abs() <= 1.0 && rest.location.y == moved.location.y && rest.size == moved.size
}

/// A window darkened as its client does not answer slides with its
/// workspace, its darkening with it.
///
/// Verifies: M22.7, R22.5. Technique: state transition.
#[test]
fn a_window_that_does_not_answer_slides_with_its_workspace_darkened() {
    const KEY_A: u32 = 30;
    let mut world = two_workspaces();
    let area = world.session.desktop().areas()[0];
    world.told.silent = true;
    let pings = world.told.pings.len();
    world.tap(KEY_A);
    world.until(|told| told.pings.len() > pings, "the ping");
    let due = world
        .session
        .desktop()
        .answer_deadline()
        .expect("a ping out");
    world.reach(due);
    world.session.advance(due).expect("the session's frame");
    settled(&mut world);
    let rest = shades(world.session.desktop(), area);
    assert_eq!(rest.len(), 1, "{rest:?}");
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEDOWN]);
    let drawn = slide_alone_steps(&mut world, 2);
    let position = drawn.last().expect("frames").position;
    assert!(position > 0.0 && position < 1.0, "{drawn:?}");
    // Its darkening moved with it, as far as its workspace.
    let moved = shades(world.session.desktop(), area);
    let by = position * f64::from(320 + WORKSPACE_SPACING);
    assert!(
        moved.len() == 1 && moved_left(rest[0], moved[0], by),
        "{rest:?} then {moved:?} at {position}"
    );
}

/// In the overview, the window under the pointer keeps its close button
/// as three fingers move its workspace: drawn where its window is.
///
/// Verifies: M22.7. Technique: state transition.
#[test]
fn the_close_button_of_the_window_under_the_pointer_moves_with_its_workspace() {
    let mut world = two_workspaces();
    let area = world.session.desktop().areas()[0];
    let red = surface_on(world.session.desktop(), 0);
    overview_with_a_strip(&mut world);
    let slot = world
        .session
        .desktop()
        .overview_slot(&red.id())
        .expect("a slot");
    let (x, y) = middle(slot);
    world.point(x, y);
    settled(&mut world);
    let rest = close_buttons(world.session.desktop(), area);
    assert_eq!(rest.len(), 1, "{rest:?}");
    let start_us = world.now_us();
    begun(&mut world, start_us);
    fingers_moved(&mut world, start_us, 10_000, &[(-16.0, 0.0), (-40.0, 0.0)]);
    settled(&mut world);
    let position = world.session.desktop().workspace_position();
    assert!(nearly(position, 56.0 / 400.0), "{position}");
    let moved = close_buttons(world.session.desktop(), area);
    let by = position * f64::from(320 + WORKSPACE_SPACING);
    assert!(
        moved.len() == 1 && moved_left(rest[0], moved[0], by),
        "{rest:?} then {moved:?} at {position}"
    );
    // A press on a window while the fingers hold the workspaces between
    // two aims at none: nothing is gripped, and the overview stays.
    world.button(BTN_LEFT, true);
    world.point(x - 40.0, y);
    world.button(BTN_LEFT, false);
    assert!(world.session.desktop().is_overview_shown());
    assert!(!world.session.desktop().is_window_dragged());
}

/// A press in the overview as the desktop sets out for a workspace not
/// drawn yet -- two away, the slide drawing the one between -- aims at no
/// window, and leaves the overview.
///
/// Verifies: M22.7, R20.9. Technique: state transition.
#[test]
fn a_press_while_the_workspace_asked_for_is_not_drawn_yet_leaves_the_overview() {
    let mut world = two_workspaces();
    let red = surface_on(world.session.desktop(), 0);
    overview_with_a_strip(&mut world);
    let slot = world
        .session
        .desktop()
        .overview_slot(&red.id())
        .expect("a slot");
    let (x, y) = middle(slot);
    world.point(x, y);
    world.session.desktop_mut().show_workspace(2);
    assert!(world.session.desktop().is_sliding());
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(!world.session.desktop().is_overview_shown());
    assert_eq!(world.session.desktop().workspaces().active(), 2);
}

/// A window dragged in the overview whose client closes it meanwhile is
/// let go of as it goes: the shell is told the drag ended, and the release
/// after it drops nothing and leaves nothing.
///
/// Verifies: M22.7. Technique: state transition.
#[test]
fn a_window_closed_while_dragged_ends_the_drag() {
    let (mut world, red, _green) = two_windows_on_two_workspaces();
    world.session.desktop_mut().record_shell_changes(true);
    let id = server_id(&world, &red);
    overview_with_a_strip(&mut world);
    let slot = world.session.desktop().overview_slot(&id).expect("a slot");
    let (x, y) = middle(slot);
    world.point(x, y);
    world.button(BTN_LEFT, true);
    world.point(x + 40.0, y + 20.0);
    assert!(world.session.desktop().is_window_dragged());
    world.session.desktop_mut().take_shell_changes();
    red.toplevel.destroy();
    red.xdg_surface.destroy();
    red.surface.destroy();
    world.until_session(
        |session| !session.desktop().is_window_dragged(),
        "the drag ended",
    );
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::Dragging(false)),
        "{changes:?}"
    );
    world.button(BTN_LEFT, false);
    assert!(world.session.desktop().is_overview_shown());
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        !changes
            .iter()
            .any(|change| matches!(change, ShellChange::Dragging(_))),
        "{changes:?}"
    );
}

/// A window larger than a drag's most, dragged in the overview, shrinks
/// to it over the one duration, under the pointer where it was gripped,
/// drawn translucent.
///
/// Verifies: M22.7. Technique: boundary. Oracle: gnome-shell 51.0
/// `windowPreview.js` (`WINDOW_DND_SIZE` 256, `DRAGGING_WINDOW_OPACITY`
/// 100).
#[test]
fn a_large_window_dragged_shrinks_to_the_drag_s_size_under_the_pointer() {
    let mut world = World::sized(1280, 960, 60_000);
    let _seat = world.seat();
    let window = world.shown(1000, 700, RED);
    let id = server_id(&world, &window);
    world.session.desktop_mut().set_overview(true);
    overview_settled(&mut world, true);
    world.session.desktop_mut().set_overview_areas(
        Rectangle::new(Point::new(0, 120), Size::new(1280, 840)),
        Rectangle::new(Point::new(0, 0), Size::new(1280, 110)),
        Rectangle::default(),
    );
    settled(&mut world);
    let slot = world.session.desktop().overview_slot(&id).expect("a slot");
    let longest = slot.size.width.max(slot.size.height);
    assert!(longest > 256, "{slot:?}");
    let (x, y) = middle(slot);
    world.point(x, y);
    world.button(BTN_LEFT, true);
    let to = (x + 60.0, y + 40.0);
    world.point(to.0, to.1);
    assert!(world.session.desktop().is_window_dragged());
    assert!(world.session.desktop().is_animating(), "it shrinks");
    settled(&mut world);
    let area = world.session.desktop().areas()[0];
    let dragged = |world: &World| -> Vec<Rectangle<Logical>> {
        world
            .session
            .desktop()
            .visible(area)
            .filter_map(|drawn| match drawn {
                Drawn::Texture {
                    surface: Some(surface),
                    place,
                    alpha,
                    ..
                } if surface == id && alpha < 0.5 => Some(place),
                Drawn::Texture { .. } | Drawn::Fill { .. } => None,
            })
            .collect()
    };
    let drawn = dragged(&world);
    assert_eq!(drawn.len(), 1, "{drawn:?}");
    assert!(
        (drawn[0].size.width.max(drawn[0].size.height) - 256).abs() <= 1,
        "{drawn:?}"
    );
    // Gripped at its middle: its middle under the pointer, wherever the
    // pointer goes on.
    for to in [to, (to.0 + 90.0, to.1 - 50.0)] {
        world.point(to.0, to.1);
        settled(&mut world);
        let drawn = dragged(&world);
        assert_eq!(drawn.len(), 1, "{drawn:?}");
        let (mid_x, mid_y) = middle(drawn[0]);
        assert!(
            (mid_x - to.0).abs() <= 1.0 && (mid_y - to.1).abs() <= 1.0,
            "{drawn:?} for {to:?}"
        );
    }
    world.button(BTN_LEFT, false);
}
