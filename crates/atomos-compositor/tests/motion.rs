// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop's motions an app's layers run in the compositor while the
//! app sleeps (`atomos_motion_v1`, the user interface library's design,
//! decision 0393; roadmap M22.489), and the two protocols a layer is made
//! with: a buffer of one colour and the factor a surface is drawn at.
//!
//! The oracle of every frame's value is `atomos-motion`'s own function of
//! the time since the motion's start, which the drawing study's design
//! names (drawing §3.1) and decision 0257 makes the desktop's one motion;
//! the oracle of what the compositor may wake for is the motion's spans --
//! a frame only where its value changes, a wake only where it changes after
//! staying (M22.6's rule; the library design's target, R46).

mod common;

use atomos_compositor::session::Session;
use atomos_motion::{Motion, Span};
use atomos_wayland_protocols::alpha_modifier::client::{
    wp_alpha_modifier_surface_v1, wp_alpha_modifier_v1,
};
// The motions by their protocol numbers.
use atomos_wayland_protocols::atomos_motion::client::atomos_motion_manager_v1::{
    self, Motion as Numbered,
};
use atomos_wayland_protocols::single_pixel_buffer::client::wp_single_pixel_buffer_manager_v1;
use wayland_client::Proxy as _;
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_surface::WlSurface;

use common::motion::{BLACK, WHITE};
use common::returns::{DARK_AFTER_A_SECOND, darkening_session, shown_full};
use common::world::{Guest, Window, World, near};

/// A refresh of the tests' 60 Hz screen, in microseconds, a little over.
const REFRESH_US: i64 = 16_667;

/// The virtual minute a session at rest is counted over (the library
/// design's targets: at rest, 0 frames and no timer beyond those
/// declared).
const MINUTE_US: i64 = 60_000_000;

/// What one frame drawn showed of a layer: its time and opacity.
#[derive(Debug, Clone, Copy)]
struct LayerFrame {
    at_us: i64,
    alpha: f32,
}

/// What a frame showed of a layer: its time, its opacity and its place.
fn shown_of(world: &World, surface: &WlSurface) -> Option<(LayerFrame, (i32, i32))> {
    let (alpha, at) = world.drawn_layer(surface)?;
    Some((
        LayerFrame {
            at_us: world.session.desktop().frame_time_us(),
            alpha,
        },
        at,
    ))
}

/// Does `act` and pumps, then steps the session from deadline to
/// deadline for `for_us` of its clock, or until it names none: each frame
/// drawn from `act` on -- the pump's among them --, what it showed of
/// `surface` and where, none where it did not draw it.
fn every_frame_after(
    world: &mut World,
    surface: &WlSurface,
    for_us: i64,
    act: impl FnOnce(&mut World),
) -> Vec<Option<(LayerFrame, (i32, i32))>> {
    let mut shown = Vec::new();
    let mut drawn = world.session.statistics().drawn();
    act(world);
    world.pump();
    let until_us = world.now_us() + for_us;
    loop {
        let now = world.session.statistics().drawn();
        if now != drawn {
            drawn = now;
            shown.push(shown_of(world, surface));
        }
        if world.now_us() >= until_us || !world.step() {
            return shown;
        }
    }
}

/// [`every_frame_after`]'s frames that drew `surface`: what each showed
/// of it and where.
fn frames_after(
    world: &mut World,
    surface: &WlSurface,
    for_us: i64,
    act: impl FnOnce(&mut World),
) -> Vec<(LayerFrame, (i32, i32))> {
    every_frame_after(world, surface, for_us, act)
        .into_iter()
        .flatten()
        .collect()
}

/// [`frames_after`] of a commit of `surface`: what it showed of it.
fn frames_of_commit(world: &mut World, surface: &WlSurface, for_us: i64) -> Vec<LayerFrame> {
    frames_after(world, surface, for_us, |_| surface.commit())
        .into_iter()
        .map(|(shown, _)| shown)
        .collect()
}

/// [`frames_after`] of nothing: what the next `for_us` show of `surface`.
fn waited(world: &mut World, surface: &WlSurface, for_us: i64) -> Vec<LayerFrame> {
    frames_after(world, surface, for_us, |_| {})
        .into_iter()
        .map(|(shown, _)| shown)
        .collect()
}

/// How long `motion` changes within its first `until_us`, and in how
/// many spans, as `atomos-motion` says them, to the millisecond.
fn changing(motion: Motion, reduced: bool, until_us: i64) -> (i64, i64) {
    let mut changing_us = 0;
    let mut spans = 0;
    let mut was = false;
    for at in (0..until_us).step_by(1000) {
        let now = motion.span(at, reduced) == Span::Changing;
        if now {
            changing_us += 1000;
        }
        if now && !was {
            spans += 1;
        }
        was = now;
    }
    (changing_us, spans)
}

/// The spans a motion's run passes through from its start to `until_us`
/// after it, as `atomos-motion` says them: how often it stays and then
/// changes, which is each wake it may cost.
fn changes_after_staying(motion: Motion, reduced: bool, until_us: i64) -> usize {
    // From before its start, which it may stay in.
    let mut at = -1;
    let mut changes = 0;
    while at < until_us {
        match motion.span(at, reduced) {
            Span::Still {
                until_us: Some(next),
            } => {
                changes += 1;
                at = next;
            }
            Span::Still { until_us: None } => break,
            Span::Changing => at += 1000,
        }
    }
    changes
}

/// `motion` run on `surface` from `start_us` of the presentation clock, as
/// its next commit applies it: a start known to the test whether or not a
/// frame shows it -- a caret or a pulse starts at the opacity the layer is
/// drawn at already, which no frame draws anew.
fn run_at(
    world: &World,
    surface: &WlSurface,
    motion: Numbered,
    start_us: i64,
) -> atomos_wayland_protocols::atomos_motion::client::atomos_motion_v1::AtomosMotionV1 {
    let (high, low, nanoseconds) = atomos_wayland::motion::split(start_us);
    world.motions().run(
        surface,
        motion,
        high,
        low,
        nanoseconds,
        0,
        0,
        &world.handle(),
        (),
    )
}

/// Whether `alpha`, drawn, is `expected`, as a frame's opacity carries it.
fn is(alpha: f32, expected: f64) -> bool {
    (f64::from(alpha) - expected).abs() < 1e-6
}

#[test]
fn a_caret_committed_once_blinks_in_the_compositor_and_its_app_is_told_only_its_end() {
    // Requirement (the user interface library's design §4, the caret's
    // row; drawing §3.1; R46): a caret drawn once blinks without its app,
    // each frame at the caret's opacity at the frame's presentation, a
    // frame drawn only while it fades. Technique: a scenario on the
    // stepped clock -- one commit of a caret from a presentation time a
    // tenth of a second ahead, then ten seconds and more of the session's
    // own deadlines. Oracle: atomos-motion's function and spans.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let caret = world.layer(&window.surface, (10, 10), (2, 18), BLACK);
    let start = world.now_us() + 100_000;
    let _blink = run_at(&world, &caret.surface, Numbered::Caret, start);
    let heard = world.told.heard.len();
    let callbacks = world.told.done.len();
    let start_frames = world.session.statistics().motion_frames();
    let start_wakeups = world.session.statistics().motion_wakeups();
    let start_drawn = world.session.statistics().drawn();
    let start_damaged = world.session.statistics().damaged_pixels();
    let shown = frames_of_commit(&mut world, &caret.surface, 11_000_000);
    assert!(shown.len() > 100, "{} frames", shown.len());
    for frame in &shown {
        let expected = Motion::Caret.value(frame.at_us - start, false);
        assert!(
            is(frame.alpha, expected),
            "at {}: {} drawn, {expected} asked",
            frame.at_us - start,
            frame.alpha
        );
    }
    // No frame is drawn while the caret stays: a frame after one whose
    // time lies in a span it stays in comes at the span's end or later.
    for pair in shown.windows(2) {
        if let Span::Still {
            until_us: Some(until),
        } = Motion::Caret.span(pair[0].at_us - start, false)
        {
            assert!(
                pair[1].at_us - start >= until,
                "a frame at {} in a span still until {until}",
                pair[1].at_us - start
            );
        }
    }
    // About 30 small frames a second while it fades (drawing §3.1): a
    // frame a refresh while it changes, and the one that shows each
    // change's end.
    let (changing_us, spans) = changing(Motion::Caret, false, 10_000_000);
    let frames =
        i64::try_from(world.session.statistics().motion_frames() - start_frames).expect("a count");
    let fewest = changing_us / REFRESH_US - spans;
    let most = changing_us / REFRESH_US + 2 * spans + 2;
    assert!(
        (fewest..=most).contains(&frames),
        "{frames} frames for the caret, from {fewest} to {most}"
    );
    // Each frame repaints the caret's damage alone: its 2 x 18 pixels.
    let drawn = world.session.statistics().drawn() - start_drawn;
    let damaged = world.session.statistics().damaged_pixels() - start_damaged;
    assert!(
        damaged <= drawn * 2 * 18,
        "{damaged} pixels repainted by {drawn} frames"
    );
    // A wake for each change after a span it stayed in, and one for its
    // end.
    let wakeups = world.session.statistics().motion_wakeups() - start_wakeups;
    let changes = changes_after_staying(Motion::Caret, false, 10_000_000);
    assert_eq!(
        wakeups,
        u64::try_from(changes + 1).expect("a count"),
        "{changes} changes after staying"
    );
    // The app was told its end, once, at its time -- and nothing else.
    world.pump();
    assert_eq!(world.told.heard.len(), heard);
    assert_eq!(world.told.done.len(), callbacks);
    let end = u64::try_from(start + 10_000_000).expect("a time");
    assert_eq!(
        world
            .told
            .motions_ended
            .iter()
            .map(|(_, at)| *at)
            .collect::<Vec<_>>(),
        [end]
    );
}

#[test]
fn a_fade_in_draws_each_frame_at_its_value_and_wakes_nothing_after_its_end() {
    // Requirement (the brief's count test): a motion after its end wakes
    // nothing. Technique: a fade in run to its end, then a virtual minute
    // of the session's deadlines, as the rest gate counts it (the library
    // design's targets, at rest). Oracle: the session's counters and
    // atomos-motion's function.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let layer = world.layer(&window.surface, (20, 20), (40, 20), BLACK);
    world.pump();
    let fade = world.run(&layer.surface, Numbered::FadeIn, (0, 0));
    let shown = frames_of_commit(&mut world, &layer.surface, 1_000_000);
    let start = shown.first().expect("a first frame").at_us;
    assert!(is(shown[0].alpha, 0.0), "its first frame shows its start");
    for frame in &shown {
        let expected = Motion::FadeIn.value(frame.at_us - start, false);
        assert!(is(frame.alpha, expected), "{frame:?}: {expected}");
    }
    // A frame a refresh over its 200 ms, and the one that shows its end.
    let over: Vec<i64> = shown.iter().map(|frame| frame.at_us - start).collect();
    assert!(
        over.windows(2)
            .all(|pair| pair[1] - pair[0] <= REFRESH_US + 1),
        "{over:?}"
    );
    assert!(
        *over.last().expect("frames") >= 200_000 && over.len() <= 14,
        "{over:?}"
    );
    world.pump();
    assert_eq!(
        world.told.motions_ended,
        [(
            fade.id().protocol_id(),
            u64::try_from(start + 200_000).expect("a time")
        )]
    );
    // After its end: no frame, no wake, and the layer at its own opacity.
    let frames = world.session.statistics().motion_frames();
    let wakeups = world.session.statistics().motion_wakeups();
    let drawn = world.session.statistics().drawn();
    let after_its_end = waited(&mut world, &layer.surface, MINUTE_US);
    assert!(after_its_end.is_empty(), "{after_its_end:?}");
    assert_eq!(world.session.statistics().motion_frames(), frames);
    assert_eq!(world.session.statistics().motion_wakeups(), wakeups);
    assert_eq!(world.session.statistics().drawn(), drawn);
    assert_eq!(
        world.drawn_layer(&layer.surface).map(|(alpha, _)| alpha),
        Some(1.0)
    );
    world.pump();
    assert_eq!(world.told.motions_ended.len(), 1, "told once");
}

#[test]
fn a_move_draws_its_layer_on_its_way_to_its_place_and_a_second_motion_of_it_is_refused() {
    // Requirement (the brief: a layer's offset within stated bounds).
    // Oracle: atomos-motion's function, as the share of the offset left.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let marker = world.layer(&window.surface, (30, 10), (8, 8), BLACK);
    world.pump();
    let (_, place) = world
        .drawn_layer(&marker.surface)
        .expect("the marker drawn");
    let moving = world.run(&marker.surface, Numbered::Move, (-40, 12));
    let moved = frames_after(&mut world, &marker.surface, 400_000, |_| {
        marker.surface.commit();
    });
    let start = moved[0].0.at_us;
    assert_eq!(
        moved[0].1,
        (place.0 - 40, place.1 + 12),
        "it starts at its offset"
    );
    for (shown, at) in &moved {
        let left = Motion::Move.value(shown.at_us - start, false);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an offset of 40 pixels times a share"
        )]
        let expected = (
            place.0 + (-40.0 * left).round() as i32,
            place.1 + (12.0 * left).round() as i32,
        );
        assert_eq!(*at, expected, "at {}", shown.at_us - start);
    }
    assert_eq!(
        moved.last().expect("frames").1,
        place,
        "it ends at its place"
    );
    // A layer runs one motion at a time: its object made a second time is
    // refused while the first is held.
    let _again = world.run(&marker.surface, Numbered::Pulse, (0, 0));
    world.pump();
    world.pump();
    assert_eq!(
        world.connection.protocol_error().map(|error| error.code),
        Some(u32::from(atomos_motion_manager_v1::Error::MotionExists))
    );
    drop(moving);
}

#[test]
fn a_pulse_asks_for_frames_while_seen_and_for_none_while_its_window_is_minimised() {
    // Requirement (the library design's review, A10): a repeating motion
    // runs only while its surface is seen. Technique: state transition --
    // seen, minimised, stopped; another window beside runs nothing.
    // Oracle: the session's counters.
    let mut world = World::new(60_000);
    let _other = world.shown(40, 40, 0xff00_0000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let label = world.layer(&window.surface, (10, 10), (30, 10), BLACK);
    let start = world.now_us() + 50_000;
    let pulse = run_at(&world, &label.surface, Numbered::Pulse, start);
    let before = world.session.statistics().motion_frames();
    let shown = frames_of_commit(&mut world, &label.surface, 500_000);
    assert!(shown.len() >= 25, "{} frames in half a second", shown.len());
    for frame in &shown {
        let expected = Motion::Pulse.value(frame.at_us - start, false);
        assert!(is(frame.alpha, expected), "{frame:?}: {expected}");
    }
    assert!(world.session.statistics().motion_frames() > before);
    // Reduced motion asked for while it runs: drawn whole from the next
    // frame, and no frame after it (decision 0257: a pulse is not played);
    // given up, it runs on where its time has it.
    world.session.desktop_mut().set_reduced_motion(true);
    let reduced = waited(&mut world, &label.surface, 500_000);
    assert!(
        reduced.len() <= 1 && reduced.iter().all(|frame| is(frame.alpha, 1.0)),
        "{reduced:?}"
    );
    assert_eq!(
        world.drawn_layer(&label.surface).map(|(alpha, _)| alpha),
        Some(1.0)
    );
    world.session.desktop_mut().set_reduced_motion(false);
    let again = waited(&mut world, &label.surface, 100_000);
    assert!(again.len() >= 5, "{again:?}");
    for frame in &again {
        let expected = Motion::Pulse.value(frame.at_us - start, false);
        assert!(is(frame.alpha, expected), "{frame:?}: {expected}");
    }
    window.toplevel.set_minimized();
    let _ = waited(&mut world, &label.surface, 100_000);
    let frames = world.session.statistics().motion_frames();
    let wakeups = world.session.statistics().motion_wakeups();
    let drawn = world.session.statistics().drawn();
    let hidden = waited(&mut world, &label.surface, MINUTE_US);
    assert!(hidden.is_empty(), "{hidden:?}");
    assert_eq!(world.session.statistics().motion_frames(), frames, "hidden");
    assert_eq!(
        world.session.statistics().motion_wakeups(),
        wakeups,
        "hidden"
    );
    assert_eq!(world.session.statistics().drawn(), drawn, "hidden");
    // Stopped at once as its object goes: nothing asks for a frame.
    pulse.destroy();
    world.pump();
    assert!(!world.session.desktop().is_animating());
}

#[test]
fn a_pulse_on_dark_monitors_draws_nothing_and_wakes_nothing_for_a_minute() {
    // Requirement (the library design's review, A10: repeating motions
    // stop while the output is idle; counted at rest). Technique: a kiosk
    // that darkens its monitor after a second without input, a pulse run
    // until the dark, then a virtual minute. Oracle: the session's
    // counters.
    let (session, clock) = darkening_session();
    let mut world = World::kiosk_stepped(session, DARK_AFTER_A_SECOND, clock);
    let (window, _) = shown_full(&mut world, 0xffff_ffff);
    let label = world.layer(&window.surface, (10, 10), (30, 10), BLACK);
    world.pump();
    let _pulse = world.run(&label.surface, Numbered::Pulse, (0, 0));
    let before = world.session.statistics().motion_frames();
    let _ = frames_of_commit(&mut world, &label.surface, 100_000);
    assert!(world.session.statistics().motion_frames() > before, "seen");
    world.until_session(Session::is_blanked, "the screen dark");
    let _ = waited(&mut world, &label.surface, 100_000);
    let frames = world.session.statistics().motion_frames();
    let wakeups = world.session.statistics().motion_wakeups();
    let drawn = world.session.statistics().drawn();
    let dark = waited(&mut world, &label.surface, MINUTE_US);
    assert!(dark.is_empty(), "{dark:?}");
    assert!(world.session.is_blanked());
    assert_eq!(world.session.statistics().motion_frames(), frames);
    assert_eq!(world.session.statistics().motion_wakeups(), wakeups);
    assert_eq!(world.session.statistics().drawn(), drawn);
    assert!(!world.session.desktop().is_animating());
}

#[test]
fn a_motion_waiting_on_a_layer_with_nothing_to_draw_draws_and_wakes_nothing_for_a_minute() {
    // Requirement (the library design's review, A10: no frame for nothing
    // seen; the review of this block, finding 1). Technique: a fade from
    // its first frame on a layer without a buffer, its window lit and
    // seen, then a virtual minute; then the layer given a buffer. Oracle:
    // the session's counters, and atomos-motion's fade.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let (layer, _role) = world.subsurface(&window.surface, 10, 10);
    layer.commit();
    // Its place and its place in the stack apply with its parent's commit.
    window.surface.commit();
    world.until_session(
        |session| !session.desktop().is_animating(),
        "the desktop at rest",
    );
    let _fade = world.run(&layer, Numbered::FadeIn, (0, 0));
    layer.commit();
    world.pump();
    let statistics = world.session.statistics();
    let (drawn, frames, wakeups) = (
        statistics.drawn(),
        statistics.motion_frames(),
        statistics.motion_wakeups(),
    );
    let waiting = waited(&mut world, &layer, MINUTE_US);
    assert_eq!(waiting.len(), 0, "{waiting:?}");
    let statistics = world.session.statistics();
    assert_eq!(statistics.drawn(), drawn, "frames drawn");
    assert_eq!(statistics.motion_frames(), frames);
    assert_eq!(statistics.motion_wakeups(), wakeups);
    assert!(!world.session.desktop().is_animating());
    // Something to draw: the fade starts at the frame that draws it.
    world.single_pixel(&layer, (20, 6), BLACK);
    let shown = frames_of_commit(&mut world, &layer, 1_000_000);
    let start = shown.first().expect("a first frame").at_us;
    assert!(shown.len() > 2, "{shown:?}");
    for frame in &shown {
        let expected = Motion::FadeIn.value(frame.at_us - start, false);
        assert!(is(frame.alpha, expected), "{frame:?}: {expected}");
    }
    assert!(world.session.statistics().motion_frames() > frames);
}

/// `surface` given `buffer`, of 3840x2160 pixels -- a holder's whole share
/// of a frame's reads -- shown at a sixteenth of its size, damaged whole
/// and committed.
fn committed_whole(surface: &WlSurface, buffer: &WlBuffer) {
    surface.set_buffer_scale(16);
    surface.attach(Some(buffer), 0, 0);
    surface.damage_buffer(0, 0, 3840, 2160);
    surface.commit();
}

/// A fade in run on a layer of a window of the world's client, the
/// layer's first buffer a whole share committed with it beside `floods`
/// sandboxed instances' windows, each committing a whole share at once:
/// each frame drawn from the commit on, what it showed of the layer. The
/// layer's window is shown below the floods' and drawn again after them,
/// so that its holder both comes first of them in the stack and was read
/// last -- the turn's last either way; and a window of another instance
/// is shown after all of them, which the keyboard's focus and the pointer
/// are on and which commits no more.
fn fade_beside_floods(floods: usize) -> Vec<Option<LayerFrame>> {
    let mut world = World::sized(1280, 1024, 60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let (layer, _role) = world.subsurface(&window.surface, 10, 10);
    layer.commit();
    window.surface.commit();
    let mut flooding: Vec<(Guest, Window)> = (0..floods)
        .map(|instance| {
            let mut guest = world.sandboxed(&instance.to_string());
            let window = world.as_guest(&mut guest, |world| world.shown(40, 40, 0xff00_00ff));
            (guest, window)
        })
        .collect();
    world.show(&window.surface, 100, 60, 0xffff_ffff);
    let mut focused = world.sandboxed("focused");
    let _focused = world.as_guest(&mut focused, |world| world.shown(40, 40, 0xff00_ff00));
    world.until_session(
        |session| !session.desktop().is_animating(),
        "the desktop at rest",
    );
    // The pointer over the focused window too: both of the person's foci
    // on a holder that waits for nothing.
    let place = world
        .session
        .desktop()
        .windows()
        .last()
        .and_then(|window| window.location)
        .expect("the focused window placed");
    world.point(f64::from(place.x) + 20.0, f64::from(place.y) + 20.0);
    world.pump();
    let buffer = world.buffer(3840, 2160, 0xff11_2233);
    let _fade = world.run(&layer, Numbered::FadeIn, (0, 0));
    every_frame_after(&mut world, &layer, 1_000_000, |world| {
        for (guest, window) in &mut flooding {
            world.as_guest(guest, |world| {
                committed_whole(&window.surface, &world.buffer(3840, 2160, 0xff00_00ff));
                world.connection.flush().expect("the flood's commit sent");
            });
        }
        committed_whole(&layer, &buffer);
    })
    .into_iter()
    .map(|frame| frame.map(|(shown, _)| shown))
    .collect()
}

/// Asserts that `frames`, each frame drawn from a fade's commit, draw its
/// layer from the frame after the first `waiting` on, which do not: the
/// first at the fade's start, and each after it a refresh at most after
/// the one before, at the fade's value, to its end.
fn assert_fade_from_its_first_frame(frames: &[Option<LayerFrame>], waiting: usize) {
    assert!(
        frames.iter().take(waiting).all(Option::is_none),
        "{frames:?}"
    );
    let shown: Vec<LayerFrame> = frames
        .iter()
        .skip(waiting)
        .copied()
        .collect::<Option<_>>()
        .unwrap_or_else(|| panic!("a frame without the layer: {frames:?}"));
    let start = shown.first().expect("a first frame").at_us;
    assert!(
        is(shown[0].alpha, 0.0),
        "its first frame shows its start: {frames:?}"
    );
    for frame in &shown {
        let expected = Motion::FadeIn.value(frame.at_us - start, false);
        assert!(is(frame.alpha, expected), "{frame:?}: {expected}");
    }
    assert!(
        shown
            .windows(2)
            .all(|pair| pair[1].at_us - pair[0].at_us <= REFRESH_US + 1),
        "{frames:?}"
    );
    assert!(
        shown.last().expect("a last frame").at_us - start >= 200_000,
        "{frames:?}"
    );
}

#[test]
fn a_layer_whose_first_buffer_waits_for_the_reads_starts_its_motion_at_the_frame_that_shows_it() {
    // Requirement (roadmap M22.434 beside decision 0393's motions; the
    // coordinator's ruling of 2026-12-30): a motion's clock starts with
    // the first frame that can show it. Technique: scenario -- a layer's
    // first buffer, a whole share, committed with a fade beside four other
    // holders' as large, none of them focused: half a refresh's reads take
    // two whole shares a frame, so the layer's holder, the turn's last,
    // waits two frames. Oracle: atomos-motion's fade, from the first frame
    // that draws the layer: that frame at its start, none skipped after
    // it.
    let frames = fade_beside_floods(4);
    assert_fade_from_its_first_frame(&frames, 2);
}

#[test]
fn a_layer_whose_first_buffer_has_room_in_the_reads_starts_its_motion_at_the_first_frame() {
    // Requirement (the coordinator's ruling of 2026-12-30: a motion with
    // room in the allowance starts on the same frame as before motions
    // waited for the reads). Technique: the scenario above without the
    // floods. Oracle: atomos-motion's fade: the first frame drawn after
    // the commit draws the layer at the fade's start.
    let frames = fade_beside_floods(0);
    assert_fade_from_its_first_frame(&frames, 0);
}

#[test]
fn under_reduced_motion_a_fade_is_at_its_end_at_once_and_the_caret_blinks_hard() {
    // Requirement (decision 0257, R20.10; the brief's item 4). Oracle:
    // atomos-motion's reduced forms.
    let mut world = World::new(60_000);
    world.session.desktop_mut().set_reduced_motion(true);
    let window = world.shown(100, 60, 0xffff_ffff);
    let layer = world.layer(&window.surface, (20, 20), (40, 20), BLACK);
    let _fade = world.run(&layer.surface, Numbered::FadeOut, (0, 0));
    let shown = frames_of_commit(&mut world, &layer.surface, 1_000_000);
    // One frame, which shows it gone.
    assert!(
        shown.len() == 1 && is(shown[0].alpha, 0.0),
        "a fade at once: {shown:?}"
    );
    let caret = world.layer(&window.surface, (5, 5), (2, 18), BLACK);
    let start = world.now_us() + 50_000;
    let _blink = run_at(&world, &caret.surface, Numbered::Caret, start);
    let shown = frames_of_commit(&mut world, &caret.surface, 3_000_000);
    assert!(!shown.is_empty(), "it blinks");
    for frame in &shown {
        assert!(
            is(frame.alpha, 0.0) || is(frame.alpha, 1.0),
            "a hard blink: {frame:?}"
        );
        let expected = Motion::Caret.value(frame.at_us - start, true);
        assert!(is(frame.alpha, expected), "{frame:?}: {expected}");
    }
    // A frame for each step, and none between.
    let steps = changes_after_staying(Motion::Caret, true, 3_000_000);
    assert!(
        shown.len() <= steps,
        "{} frames, {steps} steps",
        shown.len()
    );
}

#[test]
fn a_layer_of_one_colour_shows_its_colour_at_its_size_and_at_its_factor() {
    // Requirement (M22.5, the drawing study §3.1): a single-pixel buffer
    // scaled by a viewport, drawn at the alpha modifier's factor.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xff00_0000);
    let at = world.session.desktop().windows()[0]
        .location
        .expect("a placed window");
    let layer = world.layer(&window.surface, (10, 10), (20, 6), WHITE);
    // Half white, premultiplied: half its alpha over black, a mid grey.
    let half = u32::MAX / 2 + 1;
    let _veil = world.layer(&window.surface, (40, 30), (10, 6), (half, half, half, half));
    let x = u32::try_from(at.x + 15).expect("on the screen");
    let y = u32::try_from(at.y + 12).expect("on the screen");
    assert_eq!(world.pixel(x, y), [255, 255, 255, 255]);
    let veiled = world.pixel(
        u32::try_from(at.x + 45).expect("on the screen"),
        u32::try_from(at.y + 33).expect("on the screen"),
    );
    assert!(near(veiled, [128, 128, 128, 255]), "{veiled:?}");
    let outside = u32::try_from(at.x + 31).expect("on the screen");
    assert_eq!(world.pixel(outside, y), [0, 0, 0, 255]);
    // Half its factor: drawn at half, white over black a mid grey.
    let modifier = world.modified(&layer.surface, u32::MAX / 2);
    layer.surface.commit();
    common::world::drawn(&mut world, &window.surface);
    let (alpha, _) = world.drawn_layer(&layer.surface).expect("drawn");
    assert!(is(alpha, 0.5), "{alpha}");
    assert!(
        near(world.pixel(x, y), [128, 128, 128, 255]),
        "{:?}",
        world.pixel(x, y)
    );
    // Its object gone, whole again at the next commit.
    modifier.destroy();
    layer.surface.commit();
    common::world::drawn(&mut world, &window.surface);
    assert_eq!(
        world.drawn_layer(&layer.surface).map(|(alpha, _)| alpha),
        Some(1.0)
    );
}

/// The error a run of `motion` from `offset` on the layer of a fresh
/// window ends its client with, where it does.
fn refusal_of_run(motion: Numbered, offset: (i32, i32)) -> Option<u32> {
    let mut world = World::new(60_000);
    let window = world.shown(40, 40, 0xffff_ffff);
    let layer = world.layer(&window.surface, (0, 0), (4, 4), BLACK);
    let _motion = world.run(&layer.surface, motion, offset);
    world.pump();
    world.pump();
    world.connection.protocol_error().map(|error| error.code)
}

#[test]
fn every_number_outside_its_table_or_bound_ends_the_client_with_the_protocol_s_error() {
    // Requirement (the brief: numbers only, each checked against its
    // table and bounds and refused otherwise). Technique: boundary values
    // of each. Oracle: the protocol's errors. A motion's number outside
    // the table cannot be sent through the typed client; the wire's seeds
    // of `drive_motion` and the reader's own tests send it.
    let invalid_offset = u32::from(atomos_motion_manager_v1::Error::InvalidOffset);
    assert_eq!(
        refusal_of_run(Numbered::FadeIn, (1, 0)),
        Some(invalid_offset)
    );
    assert_eq!(
        refusal_of_run(Numbered::Caret, (0, -1)),
        Some(invalid_offset)
    );
    assert_eq!(refusal_of_run(Numbered::Move, (0, 0)), Some(invalid_offset));
    assert_eq!(
        refusal_of_run(Numbered::Move, (8193, 0)),
        Some(invalid_offset)
    );
    assert_eq!(refusal_of_run(Numbered::Move, (-8192, 8192)), None);
    assert_eq!(refusal_of_run(Numbered::Pulse, (0, 0)), None);
    // A time of nanoseconds past a second, and one past the clock's range.
    for (high, low, nanoseconds) in [(0, 1, 1_000_000_000), (u32::MAX, 0, 0)] {
        let mut world = World::new(60_000);
        let window = world.shown(40, 40, 0xffff_ffff);
        let layer = world.layer(&window.surface, (0, 0), (4, 4), BLACK);
        let _motion = world.motions().run(
            &layer.surface,
            Numbered::FadeIn,
            high,
            low,
            nanoseconds,
            0,
            0,
            &world.handle(),
            (),
        );
        world.pump();
        world.pump();
        assert_eq!(
            world.connection.protocol_error().map(|error| error.code),
            Some(u32::from(atomos_motion_manager_v1::Error::InvalidTime))
        );
    }
    // A window's own surface is no layer.
    let mut world = World::new(60_000);
    let window = world.shown(40, 40, 0xffff_ffff);
    let _motion = world.run(&window.surface, Numbered::FadeIn, (0, 0));
    world.pump();
    world.pump();
    assert_eq!(
        world.connection.protocol_error().map(|error| error.code),
        Some(u32::from(atomos_motion_manager_v1::Error::NotSubsurface))
    );
}

#[test]
fn a_client_holds_at_most_eight_repeating_motions_and_their_count_falls_as_one_goes() {
    // Requirement (the library design's review, A10): a small fixed
    // number of repeating motions a client. Technique: boundary -- the
    // eighth and the ninth, the eighth again once one goes.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let layers: Vec<_> = (0..10)
        .map(|index| world.layer(&window.surface, (index * 5, 0), (4, 4), BLACK))
        .collect();
    let mut pulses: Vec<_> = layers[..8]
        .iter()
        .map(|layer| world.run(&layer.surface, Numbered::Pulse, (0, 0)))
        .collect();
    world.pump();
    assert!(world.connection.protocol_error().is_none());
    // A caret is no repeating motion: it ends 10 s after its start.
    let _caret = world.run(&layers[8].surface, Numbered::Caret, (0, 0));
    world.pump();
    assert!(world.connection.protocol_error().is_none());
    // One gone, the eighth may be run again.
    pulses.remove(0).destroy();
    let _again = world.run(&layers[0].surface, Numbered::Pulse, (0, 0));
    world.pump();
    assert!(world.connection.protocol_error().is_none());
    // The ninth is refused.
    let _ninth = world.run(&layers[9].surface, Numbered::Pulse, (0, 0));
    world.pump();
    world.pump();
    assert_eq!(
        world.connection.protocol_error().map(|error| error.code),
        Some(u32::from(atomos_motion_manager_v1::Error::TooManyRepeating))
    );
}

#[test]
fn a_client_holds_at_most_sixty_four_motions_and_their_count_falls_as_one_goes() {
    // Requirement (the coordinator's review of the fold, 2026-12-27: what a
    // client's motions may cost a frame, `quota::MOTIONS`). Technique:
    // boundary -- the 64th and the 65th, the 64th again once one goes, of
    // motions that end (a caret's), which the bound on repeating ones does
    // not count.
    let mut world = World::new(60_000);
    let window = world.shown(400, 60, 0xffff_ffff);
    let layers: Vec<_> = (0..65)
        .map(|index| world.layer(&window.surface, (index * 5, 0), (4, 4), BLACK))
        .collect();
    let mut carets: Vec<_> = layers[..64]
        .iter()
        .map(|layer| world.run(&layer.surface, Numbered::Caret, (0, 0)))
        .collect();
    world.pump();
    assert!(world.connection.protocol_error().is_none());
    // One gone, the 64th may be run again.
    carets.remove(0).destroy();
    let _again = world.run(&layers[0].surface, Numbered::Caret, (0, 0));
    world.pump();
    assert!(world.connection.protocol_error().is_none());
    // The 65th is refused.
    let _past = world.run(&layers[64].surface, Numbered::Caret, (0, 0));
    world.pump();
    world.pump();
    assert_eq!(
        world.connection.protocol_error().map(|error| error.code),
        Some(u32::from(atomos_motion_manager_v1::Error::TooManyMotions))
    );
}

#[test]
fn a_motion_stopped_before_its_commit_or_left_by_its_layer_runs_nothing() {
    // Requirement (the protocol: a run is applied with its commit, and its
    // object destroyed stops it; a surface destroyed takes its motion).
    // Technique: each order of the objects' ends. Oracle: what is drawn,
    // the counters and the client's connection.
    let mut world = World::new(60_000);
    let window = world.shown(100, 60, 0xffff_ffff);
    let layer = world.layer(&window.surface, (10, 10), (20, 6), BLACK);
    // Destroyed before the commit that would apply it: never run.
    let fade = world.run(&layer.surface, Numbered::FadeOut, (0, 0));
    fade.destroy();
    let frames = world.session.statistics().motion_frames();
    let shown = frames_of_commit(&mut world, &layer.surface, 500_000);
    assert!(shown.iter().all(|frame| is(frame.alpha, 1.0)), "{shown:?}");
    assert_eq!(world.session.statistics().motion_frames(), frames);
    assert_eq!(world.told.motions_ended, Vec::new());
    // A pulse stopped as its object goes while seen: the next frame draws
    // its layer as committed, the motion's last frame, and none follows.
    let stopped = world.run(&layer.surface, Numbered::Pulse, (0, 0));
    let _ = frames_of_commit(&mut world, &layer.surface, 100_000);
    let frames = world.session.statistics().motion_frames();
    let after = frames_after(&mut world, &layer.surface, 1_000_000, |_| stopped.destroy())
        .into_iter()
        .map(|(shown, _)| shown)
        .collect::<Vec<_>>();
    assert!(after.len() == 1 && is(after[0].alpha, 1.0), "{after:?}");
    assert_eq!(world.session.statistics().motion_frames(), frames + 1);
    // A pulse whose layer goes before it: the motion goes with the layer,
    // and its object destroyed after is no error.
    let pulse = world.run(&layer.surface, Numbered::Pulse, (0, 0));
    let _ = frames_of_commit(&mut world, &layer.surface, 100_000);
    layer.subsurface.destroy();
    layer.surface.destroy();
    world.pump();
    assert!(!world.session.desktop().is_animating());
    pulse.destroy();
    // The managers destroyed: what they made lives on.
    world.motions().destroy();
    let pixels: wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1 =
        world.bind("wp_single_pixel_buffer_manager_v1", 1);
    pixels.destroy();
    let factors: wp_alpha_modifier_v1::WpAlphaModifierV1 = world.bind("wp_alpha_modifier_v1", 1);
    factors.destroy();
    world.pump();
    world.pump();
    assert!(world.connection.protocol_error().is_none());
}

#[test]
fn an_alpha_modifier_is_one_a_surface_and_none_for_a_surface_gone() {
    // Requirement (wp_alpha_modifier_v1: already_constructed, no_surface).
    // Technique: each error's case. Oracle: the protocol's errors.
    let mut world = World::new(60_000);
    let window = world.shown(40, 40, 0xffff_ffff);
    let layer = world.layer(&window.surface, (0, 0), (4, 4), BLACK);
    let _first = world.modified(&layer.surface, 1);
    let _second = world.modified(&layer.surface, 2);
    world.pump();
    world.pump();
    assert_eq!(
        world.connection.protocol_error().map(|error| error.code),
        Some(u32::from(wp_alpha_modifier_v1::Error::AlreadyConstructed))
    );
    let mut world = World::new(60_000);
    let window = world.shown(40, 40, 0xffff_ffff);
    let layer = world.layer(&window.surface, (0, 0), (4, 4), BLACK);
    let modifier = world.modified(&layer.surface, 1);
    layer.subsurface.destroy();
    layer.surface.destroy();
    modifier.set_multiplier(2);
    world.pump();
    world.pump();
    assert_eq!(
        world.connection.protocol_error().map(|error| error.code),
        Some(u32::from(wp_alpha_modifier_surface_v1::Error::NoSurface))
    );
}
