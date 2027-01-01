// SPDX-License-Identifier: GPL-3.0-or-later

//! The pacing of the clients' content updates on the session's frames
//! (rules R22.62): a client presenting in FIFO mode over fifo-v1, as
//! Mesa's Vulkan WSI drives one, shown one update a refresh and never held
//! while nobody sees it; an update of commit-timing-v1 shown by the first frame
//! at or after its time, and one of a window nobody sees -- covered, or on
//! another workspace -- applied by then unseen, the session waking for a
//! time to come and for no other.

mod common;

use atomos_compositor::desktop::Suspension;
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland_protocols::commit_timing::client::{
    wp_commit_timer_v1, wp_commit_timing_manager_v1,
};
use atomos_wayland_protocols::fifo::client::{wp_fifo_manager_v1, wp_fifo_v1};
use atomos_wayland_server::Resource as _;
use wayland_client::protocol::{wl_compositor, wl_surface::WlSurface};

use common::desktop::{held, server_id};
use common::world::{Feedback, HEIGHT, WIDTH, Window, World};

/// The colours, ARGB.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;

/// The steps of the session's clock an update timed five and a half
/// refreshes ahead may take to apply: a step a frame or a time, and more,
/// so that a session that names times but never applies it is red, not
/// stuck.
const UPDATE_STEPS: usize = 64;

/// `surface`'s fifo object, as Mesa's WSI makes one for its swapchain.
fn fifo(world: &World, surface: &WlSurface) -> wp_fifo_v1::WpFifoV1 {
    let manager: wp_fifo_manager_v1::WpFifoManagerV1 = world.bind("wp_fifo_manager_v1", 1);
    manager.get_fifo(surface, &world.handle(), ())
}

/// One present of a swapchain in FIFO mode as Mesa's WSI makes it with
/// fifo-v1: a barrier set and waited for, a buffer of `width` x `height`
/// in `pixel` attached and damaged, presentation feedback asked for, and
/// the commit -- no frame callback, nothing waited for.
fn present(
    world: &World,
    fifo: &wp_fifo_v1::WpFifoV1,
    surface: &WlSurface,
    size: (i32, i32),
    pixel: u32,
) {
    fifo.set_barrier();
    fifo.wait_barrier();
    let buffer = world.buffer(size.0, size.1, pixel);
    surface.attach(Some(&buffer), 0, 0);
    surface.damage_buffer(0, 0, size.0, size.1);
    let _feedback = world.feedback(surface);
    surface.commit();
}

/// `surface`'s commit timer, as Mesa's WSI makes one for its swapchain.
fn commit_timer(world: &World, surface: &WlSurface) -> wp_commit_timer_v1::WpCommitTimerV1 {
    let manager: wp_commit_timing_manager_v1::WpCommitTimingManagerV1 =
        world.bind("wp_commit_timing_manager_v1", 1);
    manager.get_timer(surface, &world.handle(), ())
}

/// The next commit of `timer`'s surface timed for `target_us`, in
/// microseconds of the presentation clock, as `set_timestamp` names it.
fn time_for(timer: &wp_commit_timer_v1::WpCommitTimerV1, target_us: i64) {
    let target = u64::try_from(target_us).expect("a time after the clock's start");
    let seconds = target / 1_000_000;
    timer.set_timestamp(
        u32::try_from(seconds >> 32).expect("the high half"),
        u32::try_from(seconds & u64::from(u32::MAX)).expect("the low half"),
        u32::try_from(target % 1_000_000 * 1000).expect("nanoseconds"),
    );
}

/// A window of 50 x 50 in blue beneath one that covers the screen whole and
/// is opaque, once the session found it unseen.
fn covered(world: &mut World) -> Window {
    let handle = world.handle();
    let beneath = world.shown(50, 50, BLUE);
    let cover = world.window();
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let region = compositor.create_region(&handle, ());
    let (width, height) = (
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
    );
    region.add(0, 0, width, height);
    cover.surface.set_opaque_region(Some(&region));
    world.launch(&cover.surface);
    world.show(&cover.surface, width, height, GREEN);
    let id = server_id(world, &beneath);
    world.until_session(
        |session| !session.desktop().is_exposed(&id),
        "the window beneath unseen",
    );
    beneath
}

/// A window of 50 x 50 in blue on a workspace not shown, once the session
/// hid it: one beside it stays on the first, which is shown.
fn elsewhere(world: &mut World) -> Window {
    let _staying = world.shown(60, 40, GREEN);
    let window = world.shown(50, 50, BLUE);
    let id = server_id(world, &window);
    world.session.desktop_mut().carry_to_workspace(&id, 1);
    world.session.desktop_mut().show_workspace(0);
    world.until_session(
        |session| {
            session.desktop().windows().iter().any(|held| {
                held.workspace == 1 && matches!(held.suspension, Suspension::Hidden { .. })
            })
        },
        "the window on the other workspace hidden",
    );
    window
}

/// How a window is seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exposure {
    /// Shown, and seen.
    Shown,
    /// Shown, beneath a window that covers it whole ([`covered`]).
    Covered,
    /// On a workspace not shown ([`elsewhere`]).
    Elsewhere,
}

/// A window of 50 x 50 in blue, seen as `seen` says.
fn window(world: &mut World, seen: Exposure) -> Window {
    match seen {
        Exposure::Shown => world.shown(50, 50, BLUE),
        Exposure::Covered => covered(world),
        Exposure::Elsewhere => elsewhere(world),
    }
}

/// The times the feedback told presented, in microseconds.
fn presented_times(feedback: &[Feedback]) -> Vec<u64> {
    feedback
        .iter()
        .map(|told| match told {
            Feedback::Presented { time_us, .. } => *time_us,
            Feedback::Discarded => panic!("an update discarded: {feedback:?}"),
        })
        .collect()
}

/// Verifies: R22.62. Technique: scenario. Oracle: specification -- fifo-v1:
/// an update that waits for the barrier is applied "after the barrier has
/// been cleared", which happens "immediately after the following latching
/// deadline": four presents sent at once are each shown, by four frames
/// one refresh apart, none replaced unseen.
#[test]
fn a_client_paced_by_fifo_is_shown_one_update_a_refresh() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let fifo = fifo(&world, &window.surface);
    for pixel in [GREEN, BLUE, RED, GREEN] {
        present(&world, &fifo, &window.surface, (100, 80), pixel);
    }
    world.until(|told| told.feedback.len() == 4, "every present answered");
    let times = presented_times(&world.told.feedback);
    let interval_us = u64::try_from(world.session.clock().refresh_interval_us()).expect("a time");
    for pair in times.windows(2) {
        assert_eq!(pair[1] - pair[0], interval_us, "{times:?}");
    }
    let surface = held(&world, &window).toplevel.wl_surface().clone();
    let waiting = atomos_wayland::compositor::waiting(&surface);
    assert_eq!((waiting.updates, waiting.barrier), (0, false));
    // The frame that showed the last cleared its barrier: nothing is paced.
    assert_eq!(world.session.desktop().paced_surfaces(), 0);
}

/// Verifies: R22.62. Technique: scenario. Oracle: specification -- a client
/// in FIFO mode whose presents change no pixel asks for the frames that
/// latch its barriers itself: each such frame draws nothing new, latches
/// one barrier, and asks for the next; none is held.
#[test]
fn a_client_paced_by_fifo_whose_presents_change_nothing_is_shown_one_a_refresh() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let fifo = fifo(&world, &window.surface);
    for _ in 0..3 {
        fifo.set_barrier();
        fifo.wait_barrier();
        let _feedback = world.feedback(&window.surface);
        window.surface.commit();
    }
    world.until(|told| told.feedback.len() == 3, "every present answered");
    let times = presented_times(&world.told.feedback);
    let interval_us = u64::try_from(world.session.clock().refresh_interval_us()).expect("a time");
    for pair in times.windows(2) {
        assert_eq!(pair[1] - pair[0], interval_us, "{times:?}");
    }
}

/// Verifies: R22.62. Technique: scenario. Oracle: specification -- a
/// client that times each present for a vertical blank, as Mesa's WSI
/// times it a refresh after the last: the frame for that blank applies it
/// before it draws, and shows it at that blank.
#[test]
fn an_update_timed_for_a_blank_is_shown_at_that_blank() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let timer = commit_timer(&world, &window.surface);
    // A present untimed tells a blank to count from.
    let buffer = world.buffer(100, 80, GREEN);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    let _feedback = world.feedback(&window.surface);
    window.surface.commit();
    world.until(|told| told.feedback.len() == 1, "the first present shown");
    let [blank] = presented_times(&world.told.feedback)[..] else {
        panic!("{:?}", world.told.feedback);
    };
    let interval = u64::try_from(world.session.clock().refresh_interval_us()).expect("a time");
    let target = blank + 3 * interval;
    time_for(&timer, i64::try_from(target).expect("a time"));
    let buffer = world.buffer(100, 80, BLUE);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    let _feedback = world.feedback(&window.surface);
    window.surface.commit();
    world.until(|told| told.feedback.len() == 2, "the timed present shown");
    let [_, time_us] = presented_times(&world.told.feedback)[..] else {
        panic!("{:?}", world.told.feedback);
    };
    assert!(
        time_us >= target && time_us < target + interval,
        "{time_us} not the blank of {target}"
    );
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification --
/// fifo-v1: "the compositor may ignore the barrier" of a surface it does
/// not update, as Mutter ignores it for an obscured one: a client in FIFO
/// beneath a window that covers it whole is never held, and its barrier asks
/// for no frame to latch it. Its presentation feedback asks for none either
/// (R22.29, the review of unseenreads, decision 1 (a)): each present's is
/// told `discarded` as the next replaces it, and the last at the next frame
/// asked for anything else.
#[test]
fn a_client_paced_by_fifo_and_covered_whole_is_never_held() {
    let mut world = World::new(60_000);
    let beneath = covered(&mut world);
    let fifo = fifo(&world, &beneath.surface);
    for pixel in [RED, GREEN, BLUE, RED, GREEN, BLUE] {
        present(&world, &fifo, &beneath.surface, (50, 50), pixel);
    }
    world.pump();
    let surface = held(&world, &beneath).toplevel.wl_surface().clone();
    assert!(surface.is_alive());
    let waiting = atomos_wayland::compositor::waiting(&surface);
    assert_eq!(waiting.updates, 0, "every update applied at its commit");
    assert!(waiting.barrier, "the last update's barrier stands");
    assert!(!world.session.desktop().wants_latch());
    world.until(
        |told| told.feedback.len() == 5,
        "every present but the last answered unseen",
    );
    assert!(!world.session.desktop().wants_frame(), "no frame asked");
    world.session.desktop_mut().redraw();
    world.until(
        |told| told.feedback.len() == 6,
        "the last present answered at the next frame",
    );
    assert!(
        world
            .told
            .feedback
            .iter()
            .all(|answer| *answer == Feedback::Discarded),
        "{:?}",
        world.told.feedback
    );
}

/// Verifies: R22.62. Technique: boundary. Oracle: specification --
/// commit-timing-v1: the content update "should not be presented before"
/// its time, and is presented by the first frame at or after it, the
/// session waking for it with nothing else to draw.
#[test]
fn a_timed_update_is_shown_by_the_first_frame_at_or_after_its_time() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let timer = commit_timer(&world, &window.surface);
    let interval_us = world.session.clock().refresh_interval_us();
    let target_us = world.now_us() + 3 * interval_us + interval_us / 2;
    let target = u64::try_from(target_us).expect("a time");
    time_for(&timer, target_us);
    let buffer = world.buffer(100, 80, BLUE);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 80);
    let _feedback = world.feedback(&window.surface);
    window.surface.commit();
    world.until(|told| !told.feedback.is_empty(), "the timed update shown");
    let [time_us] = presented_times(&world.told.feedback)[..] else {
        panic!("{:?}", world.told.feedback);
    };
    let interval = u64::try_from(interval_us).expect("an interval");
    assert!(time_us >= target, "{time_us} before {target}");
    assert!(
        time_us < target + interval,
        "{time_us} a refresh after {target}"
    );
}

/// Verifies: R22.62. Technique: decision-table. Oracle: specification --
/// commit-timing-v1: an update is "not presented before" its time, and
/// nothing else holds one that waits for no barrier and no fence: shown,
/// covered or on another workspace, an untimed update and one timed for a
/// time already come apply at their commit and leave the session nothing
/// to wake for; one timed for a time to come waits, and the session names
/// that time to wake at, whether a frame will show it or not.
#[test]
fn the_session_wakes_for_a_time_to_come_shown_or_unseen_and_for_no_other() {
    for seen in [Exposure::Shown, Exposure::Covered, Exposure::Elsewhere] {
        for timing in [None, Some(-1), Some(5)] {
            let mut world = World::new(60_000);
            let window = window(&mut world, seen);
            let timer = commit_timer(&world, &window.surface);
            let interval_us = world.session.clock().refresh_interval_us();
            let target_us = timing.map(|refreshes| world.now_us() + refreshes * interval_us);
            if let Some(target_us) = target_us {
                time_for(&timer, target_us);
            }
            let buffer = world.buffer(50, 50, RED);
            window.surface.attach(Some(&buffer), 0, 0);
            window.surface.damage_buffer(0, 0, 50, 50);
            window.surface.commit();
            world.pump();
            let surface = held(&world, &window).toplevel.wl_surface().clone();
            let waiting = atomos_wayland::compositor::waiting(&surface).updates;
            let deadline = world.session.desktop().pacing_deadline();
            let case = format!("{seen:?}, timed {timing:?} refreshes from now");
            if timing == Some(5) {
                assert_eq!((waiting, deadline), (1, target_us), "{case}");
            } else {
                assert_eq!((waiting, deadline), (0, None), "{case}");
            }
        }
    }
}

/// Verifies: R22.62. Technique: boundary. Oracle: specification --
/// commit-timing-v1's time is the presentation the update is meant for:
/// the update of a window nobody sees, covered or on another workspace,
/// timed a few refreshes ahead, is applied by the frame dispatched for the
/// first blank at or after its time -- no earlier than that frame's
/// longest estimate of an update, three refreshes, before the time, and no
/// later than the time --, the session's own times alone moving the clock
/// there; presentation-time's `discarded`, "never displayed", is what the
/// feedback of a window no frame places is told.
#[test]
fn an_unseen_window_s_timed_update_is_applied_by_its_time() {
    for seen in [Exposure::Covered, Exposure::Elsewhere] {
        let mut world = World::new(60_000);
        let window = window(&mut world, seen);
        let timer = commit_timer(&world, &window.surface);
        let interval_us = world.session.clock().refresh_interval_us();
        let target_us = world.now_us() + 5 * interval_us + interval_us / 2;
        time_for(&timer, target_us);
        let buffer = world.buffer(50, 50, RED);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 50, 50);
        let _feedback = world.feedback(&window.surface);
        window.surface.commit();
        world.pump();
        let surface = held(&world, &window).toplevel.wl_surface().clone();
        assert_eq!(
            atomos_wayland::compositor::waiting(&surface).updates,
            1,
            "{seen:?}"
        );
        for _ in 0..UPDATE_STEPS {
            if atomos_wayland::compositor::waiting(&surface).updates == 0 {
                break;
            }
            assert!(
                world.step(),
                "{seen:?}: the session names a time to wake at while the update waits"
            );
        }
        assert_eq!(
            atomos_wayland::compositor::waiting(&surface).updates,
            0,
            "{seen:?}"
        );
        let applied_us = world.now_us();
        assert!(
            applied_us <= target_us && applied_us >= target_us - 3 * interval_us,
            "{seen:?}: applied at {applied_us}, its time {target_us}"
        );
        if seen == Exposure::Elsewhere {
            world.until(
                |told| !told.feedback.is_empty(),
                "the update's feedback told",
            );
            assert_eq!(world.told.feedback, [Feedback::Discarded]);
        }
    }
}
