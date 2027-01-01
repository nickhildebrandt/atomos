// SPDX-License-Identifier: GPL-3.0-or-later

//! What nobody sees costs nothing (roadmap M22.827; findings speed-r12-2 and
//! speed-r23-1): a client drawing by its own clock -- a clock, a player, a
//! game that waits for no frame callback -- beneath a window that covers
//! it, minimised or on a workspace not shown, has its buffers read and its
//! commits composed only once what they change can be seen; a window seen
//! in part, only where its damage reaches what is seen. Each buffer it
//! replaces is released at once, the newest waits, and the first frame
//! that shows it shows the newest pixels. Presentation feedback says
//! `discarded` of what nobody saw, and `presented` of a window seen in
//! part, whose seen pixels are on the screen. A client paced by its frame
//! callbacks, seen in part and drawing where nobody sees, is answered at
//! most once a refresh, even by a screen that shows each frame at once.

mod common;

use std::os::unix::fs::FileExt as _;
use std::rc::Rc;

use atomos_compositor::desktop::{Desktop, Ground};
use atomos_compositor::headless::Headless;
use atomos_compositor::paint::View;
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_monotonic::Now;
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::protocol::{wl_buffer, wl_compositor, wl_surface};

use common::desktop::server_id;
use common::world::{Feedback, HEIGHT, WIDTH, Window, World, frames, near};

/// The colours, ARGB.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const WHITE: u32 = 0xffff_ffff;

/// The side of the window beneath, in pixels: shown in the middle of the
/// screen, from (135, 95) to (185, 145).
const SIDE: i32 = 50;

/// The screen's width and height, as the protocol counts them.
fn screen_size() -> (i32, i32) {
    (
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
    )
}

/// A window over the whole screen, of a format with alpha and opaque by
/// the region its client says -- as GTK's windows say their body --,
/// focused as the person launched it, white; where there is a `hole`,
/// `(x, y, width, height)` of the screen, its pixels there are transparent
/// and its region leaves it out. The hole is drawn once the window stands
/// where it was placed, in the window's own coordinates, and a frame passed
/// after it.
fn cover<S: Screen>(world: &mut World<S>, hole: Option<(i32, i32, i32, i32)>) -> Window {
    let cover = world.window();
    world.launch(&cover.surface);
    let (width, height) = screen_size();
    world.show(&cover.surface, width, height, WHITE);
    let (left, top) = origin(world, &cover);
    let stride = width * 4;
    let file = common::world::filled(stride * height, WHITE);
    let handle = world.handle();
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let region = compositor.create_region(&handle, ());
    region.add(0, 0, width, height);
    if let Some((x, y, across, down)) = hole {
        let (x, y) = (x - left, y - top);
        region.subtract(x, y, across, down);
        let clear = vec![0; usize::try_from(across * 4).expect("a row")];
        for row in y..y + down {
            let at = u64::try_from(row * stride + x * 4).expect("an offset");
            file.write_all_at(&clear, at).expect("the hole drawn");
        }
    }
    let buffer = world.buffer_in(&file, width, height, stride);
    cover.surface.attach(Some(&buffer), 0, 0);
    cover.surface.damage_buffer(0, 0, width, height);
    cover.surface.set_opaque_region(Some(&region));
    let answered = world.told.done.len();
    let _frame = cover.surface.frame(&handle, ());
    cover.surface.commit();
    world.until(|told| told.done.len() > answered, "the cover's hole");
    cover
}

/// Where the desktop placed `window`, on the screen.
fn origin<S: Screen>(world: &World<S>, window: &Window) -> (i32, i32) {
    let id = window.surface.id().protocol_id();
    let at = world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| held.part.is_none() && held.toplevel.wl_surface().id().protocol_id() == id)
        .and_then(|held| held.location)
        .expect("the window placed");
    (at.x, at.y)
}

/// The window beneath, shown where the tests read its pixels.
fn beneath<S: Screen>(world: &mut World<S>) -> Window {
    let window = world.shown(SIDE, SIDE, BLUE);
    assert_eq!(origin(world, &window), (135, 95), "the window beneath");
    window
}

/// A buffer of the window beneath, every pixel `pixel`, attached to
/// `surface` and damaged in its rows from `top` for `rows`, committed with
/// no frame callback -- as a client drawing by its own clock commits -- and
/// the commit dispatched. The buffer is kept by the caller: a buffer
/// dropped is destroyed.
fn drawn_by_clock(
    world: &mut World,
    surface: &wl_surface::WlSurface,
    pixel: u32,
    (top, rows): (i32, i32),
) -> wl_buffer::WlBuffer {
    let buffer = world.buffer(SIDE, SIDE, pixel);
    surface.attach(Some(&buffer), 0, 0);
    surface.damage_buffer(0, top, SIDE, rows);
    surface.commit();
    world.pump();
    buffer
}

/// A pixel of the cover changed and the frame that shows it passed: every
/// frame asked for before it has been drawn, and read what it reads. The
/// cover's buffer, read, is released.
fn cover_changed(world: &mut World, cover: &Window) -> wl_buffer::WlBuffer {
    let (width, height) = screen_size();
    let buffer = world.buffer(width, height, WHITE);
    cover.surface.attach(Some(&buffer), 0, 0);
    cover.surface.damage_buffer(0, 0, 1, 1);
    let answered = world.told.done.len();
    let _frame = cover.surface.frame(&world.handle(), ());
    cover.surface.commit();
    world.until(
        |told| told.done.len() > answered,
        "the frame of the cover's change",
    );
    buffer
}

/// Whether `session`'s desktop is at rest: nothing moves, and no frame is
/// wanted -- no change to draw, no callback or feedback to answer.
fn resting<S: Screen>(session: &Session<S>) -> bool {
    !session.desktop().wants_frame() && !session.desktop().is_animating()
}

/// The session's desktop at rest ([`resting`]).
fn at_rest(world: &mut World) {
    world.until_session(resting, "the session at rest");
}

/// Verifies: R22.29, M22.827 (speed-r12-2, rules 1, 2 and 4). Technique:
/// state-transition -- covered, drawing twice, then uncovered. Oracle:
/// specification -- nothing of what nobody sees is read or composed: the
/// first buffer is released as the second replaces it, unread, the second
/// waits while a frame of the cover's change reads the cover alone, and no
/// frame is drawn or found unchanged for the two commits; the frame that
/// uncovers the window shows the second's pixels and reads it then.
/// Breaker: develop 1e482aeb1c7, where each of the two commits asked
/// for a frame, and whose frames read every placed surface's buffer.
#[test]
fn a_window_covered_whole_reads_nothing_draws_nothing_and_shows_its_newest_buffer_once_seen() {
    let mut world = World::new(60_000);
    let beneath = beneath(&mut world);
    let cover = cover(&mut world, None);
    at_rest(&mut world);
    let released = world.told.released;
    let before = frames(&world.session);
    let _first = drawn_by_clock(&mut world, &beneath.surface, RED, (0, SIDE));
    let _second = drawn_by_clock(&mut world, &beneath.surface, GREEN, (0, SIDE));
    assert!(
        resting(&world.session),
        "no frame asked for what nobody sees"
    );
    assert_eq!(frames(&world.session), before, "no frame for the commits");
    assert_eq!(world.told.released, released + 1, "the first, replaced");
    let _changed = cover_changed(&mut world, &cover);
    assert_eq!(
        world.told.released,
        released + 2,
        "the first and the cover's change: the second waits, unread"
    );
    assert_eq!(
        frames(&world.session),
        before + 1,
        "the cover's frame alone"
    );
    let id = server_id(&world, &cover);
    world.session.desktop_mut().minimise(&id);
    world.until(
        |told| told.released == released + 3,
        "the second read once seen",
    );
    assert!(
        near(world.pixel(160, 120), [0, 0xff, 0, 0xff]),
        "the newest pixels shown: {:?}",
        world.pixel(160, 120)
    );
}

/// Verifies: R22.29, M22.827 (speed-r12-2, rules 1 and 2). Technique:
/// partition of the ways a window is not placed -- minimised, on a
/// workspace not shown. Oracle: specification -- a commit of a window not
/// placed asks for no frame, and the window shown again shows its newest
/// pixels. Breaker: develop 1e482aeb1c7, where every new buffer asked every
/// head for a frame, placed or not.
#[test]
fn a_window_minimised_or_on_a_workspace_not_shown_asks_for_no_frame_and_returns_as_it_drew() {
    for minimised in [true, false] {
        let mut world = World::new(60_000);
        let window = beneath(&mut world);
        // Another window keeps the first workspace from being emptied.
        let _elsewhere = world.shown(SIDE, SIDE, RED);
        let id = server_id(&world, &window);
        if minimised {
            world.session.desktop_mut().minimise(&id);
        } else {
            let number = world
                .session
                .desktop()
                .windows()
                .iter()
                .find(|held| held.toplevel.wl_surface().id() == id)
                .map(|held| held.number)
                .expect("the window");
            world
                .session
                .desktop_mut()
                .move_window_to_workspace(number, 1)
                .expect("a second workspace");
        }
        at_rest(&mut world);
        let before = frames(&world.session);
        let _drawn = drawn_by_clock(&mut world, &window.surface, GREEN, (0, SIDE));
        assert!(resting(&world.session), "minimised {minimised}");
        assert_eq!(frames(&world.session), before, "minimised {minimised}");
        if minimised {
            world.session.desktop_mut().focus(&id, Ground::Input);
        } else {
            world.session.desktop_mut().show_workspace(1);
        }
        world.until_session(resting, "the window shown again");
        assert!(
            near(world.pixel(160, 120), [0, 0xff, 0, 0xff]),
            "minimised {minimised}: {:?}",
            world.pixel(160, 120)
        );
    }
}

/// Verifies: R22.29, M22.827 (speed-r23-1, rule 5). Technique:
/// state-transition -- damage wholly under the cover twice, then touching
/// the strip seen, then the cover gone. Oracle: specification -- damage
/// nobody can see asks for no frame and is read later: the buffer waits
/// and the one it replaces is released; damage that touches what is seen
/// is read with all the damage kept, so that the rows under the cover show
/// the newest pixels once it goes. Breaker: develop 1e482aeb1c7, whose
/// frames read the hidden damage as it came.
#[test]
fn damage_nobody_can_see_composes_nothing_and_is_read_with_the_next_that_is_seen() {
    let mut world = World::new(60_000);
    let beneath = beneath(&mut world);
    // The cover leaves the window's last ten rows seen.
    let cover = cover(&mut world, Some((135, 135, SIDE, 10)));
    at_rest(&mut world);
    let released = world.told.released;
    let before = frames(&world.session);
    let _hidden = drawn_by_clock(&mut world, &beneath.surface, RED, (0, 20));
    let _again = drawn_by_clock(&mut world, &beneath.surface, RED, (20, 20));
    assert!(resting(&world.session), "no frame for damage nobody sees");
    assert_eq!(frames(&world.session), before);
    assert_eq!(world.told.released, released + 1, "the first, replaced");
    // Damage that reaches the rows seen: the second buffer replaced, and
    // the third read, and drawn.
    let _seen = drawn_by_clock(&mut world, &beneath.surface, GREEN, (45, 5));
    world.until(|told| told.released == released + 3, "the buffer read");
    assert!(
        near(world.pixel(160, 142), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(160, 142)
    );
    // The cover gone: the rows it hid show the newest pixels, read with
    // the damage kept from the commits before.
    let id = server_id(&world, &cover);
    world.session.desktop_mut().minimise(&id);
    world.until_session(resting, "the window uncovered");
    assert!(
        near(world.pixel(160, 100), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(160, 100)
    );
}

/// Verifies: R22.29, M22.827 (speed-r23-1, rule 5: a buffer reused).
/// Technique: scenario -- one `wl_buffer` committed again and again with
/// damage nobody sees. Oracle: specification -- a client that draws into
/// one buffer waits for its release: a window seen in part whose client
/// commits again the buffer it was read from is read, and the buffer
/// released after each read, so that it draws on.
#[test]
fn a_client_of_one_buffer_seen_in_part_has_it_released_after_each_read() {
    let mut world = World::new(60_000);
    let beneath = beneath(&mut world);
    let _cover = cover(&mut world, Some((135, 135, SIDE, 10)));
    let one = world.buffer(SIDE, SIDE, RED);
    for round in 0..3 {
        let released = world.told.released;
        beneath.surface.attach(Some(&one), 0, 0);
        // The first round's damage is seen; every later one hidden.
        let top = if round == 0 { 40 } else { 5 };
        beneath.surface.damage_buffer(0, top, SIDE, 10);
        beneath.surface.commit();
        world.until(
            |told| told.released == released + 1,
            "the one buffer released after its read",
        );
    }
}

/// Verifies: R22.29, M22.827 (speed-r23-1, rule 5: two buffers).
/// Technique: state-transition -- a client of two buffers, seen in part,
/// committing them in turn with damage nobody sees, after one was read.
/// Oracle: specification -- a client of one buffer alone needs it back to
/// draw on: a buffer committed over another one, which it replaced, waits
/// unread though it is the one last read, each buffer it replaces is
/// released, and no commit asks for a frame.
#[test]
fn a_client_of_two_buffers_drawing_where_nobody_sees_has_nothing_read() {
    let mut world = World::new(60_000);
    let beneath = beneath(&mut world);
    let _cover = cover(&mut world, Some((135, 135, SIDE, 10)));
    let (first, second) = (
        world.buffer(SIDE, SIDE, RED),
        world.buffer(SIDE, SIDE, GREEN),
    );
    // The first read, its damage seen.
    let released = world.told.released;
    beneath.surface.attach(Some(&first), 0, 0);
    beneath.surface.damage_buffer(0, 40, SIDE, 10);
    beneath.surface.commit();
    world.until(|told| told.released == released + 1, "the first read");
    at_rest(&mut world);
    let before = frames(&world.session);
    for (round, buffer) in [&second, &first, &second, &first].into_iter().enumerate() {
        beneath.surface.attach(Some(buffer), 0, 0);
        beneath.surface.damage_buffer(0, 5, SIDE, 10);
        beneath.surface.commit();
        world.pump();
        assert!(resting(&world.session), "round {round}");
        assert_eq!(
            world.told.released,
            released + 1 + round,
            "round {round}: each replaced the one before it, unread"
        );
    }
    assert_eq!(frames(&world.session), before, "no frame asked");
}

/// Verifies: R22.29, M22.827 (speed-r12-2 rule 3; the review of
/// unseenreads, decision 1 (a)). Technique: state-transition -- a covered
/// window committing with presentation feedback each time, then the cover
/// changed. Oracle: specification -- presentation-time.xml: `discarded`
/// for content never shown; a commit nobody sees asks for no frame, its
/// feedback included: each commit's feedback is told `discarded` at the
/// next commit, which replaces its content, and the last at the next frame
/// asked for anything else. No frame is drawn or found unchanged for the
/// commits. Breaker: develop 1e482aeb1c7, which drew a frame for each
/// commit and told its feedback `presented`.
#[test]
fn a_covered_window_s_feedback_asks_for_no_frame_and_is_told_discarded() {
    let mut world = World::new(60_000);
    let beneath = beneath(&mut world);
    let cover = cover(&mut world, None);
    at_rest(&mut world);
    let told = world.told.feedback.len();
    let before = frames(&world.session);
    let buffers = [
        world.buffer(SIDE, SIDE, GREEN),
        world.buffer(SIDE, SIDE, RED),
        world.buffer(SIDE, SIDE, GREEN),
    ];
    for (round, buffer) in buffers.iter().enumerate() {
        beneath.surface.attach(Some(buffer), 0, 0);
        beneath.surface.damage_buffer(0, 0, SIDE, SIDE);
        let _feedback = world.feedback(&beneath.surface);
        beneath.surface.commit();
        world.pump();
        assert!(resting(&world.session), "round {round}: no frame asked");
        assert_eq!(
            world.told.feedback.len(),
            told + round,
            "round {round}: the commit before's told"
        );
    }
    assert_eq!(frames(&world.session), before, "no frame for the commits");
    // A frame for something else tells the last.
    let _changed = cover_changed(&mut world, &cover);
    world.until(
        |told_now| told_now.feedback.len() == told + 3,
        "the last feedback told",
    );
    assert!(
        world.told.feedback[told..]
            .iter()
            .all(|answer| *answer == Feedback::Discarded),
        "{:?}",
        &world.told.feedback[told..]
    );
}

/// Verifies: R22.29, M22.827 (speed-r23-1 rule 6). Technique: example --
/// a window seen in part, its damage hidden. Oracle: specification -- a
/// window seen in part has its seen pixels on the screen, unchanged, and
/// is told `presented` by the frame that composes nothing.
#[test]
fn presentation_feedback_of_a_window_seen_in_part_is_presented() {
    let mut world = World::new(60_000);
    let beneath = beneath(&mut world);
    let _cover = cover(&mut world, Some((135, 135, SIDE, 10)));
    at_rest(&mut world);
    let told = world.told.feedback.len();
    let buffer = world.buffer(SIDE, SIDE, GREEN);
    beneath.surface.attach(Some(&buffer), 0, 0);
    beneath.surface.damage_buffer(0, 0, SIDE, 20);
    let _feedback = world.feedback(&beneath.surface);
    beneath.surface.commit();
    world.until(
        |told_now| told_now.feedback.len() > told,
        "the feedback told",
    );
    let answer = &world.told.feedback[told];
    assert!(matches!(answer, Feedback::Presented { .. }), "{answer:?}");
}

/// A headless screen that shows each frame the moment it is drawn, as a
/// card with no vertical blank flips at once (QEMU's `-vga std`,
/// bochs-drm): no blank holds a frame back.
#[derive(Debug)]
struct AtOnce {
    inner: Headless,
}

impl Screen for AtOnce {
    fn clock(&self) -> Rc<dyn Now> {
        self.inner.clock()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, Error> {
        let rendered = self
            .inner
            .render(head, desktop, view, interval_us, presentation_us)?;
        Ok(match rendered {
            Rendered::Shown(_) => Rendered::Shown(self.now_us()?),
            Rendered::Flipping | Rendered::Unchanged => rendered,
        })
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// Verifies: R22.29, M22.827 (speed-r23-1, rule 6). Technique: property
/// over twenty frames -- a client paced by its frame callbacks, seen in
/// part, drawing at each callback where nobody sees. Oracle:
/// specification -- its callback is answered by the frame that composes
/// nothing, at the blank it aims at, at most once a refresh, on a screen
/// that shows every frame at once: no frame is drawn for it, so the
/// screen's flips never pace its answers, which the frame clock alone
/// does. Held as it holds on develop 1e482aeb1c7, not a breaker: the
/// answers of frames that drew were what outran the refresh there
/// (speed-r23-1), which 05-framepacing mends.
#[test]
fn a_client_paced_by_its_callbacks_drawing_where_nobody_sees_is_answered_once_a_refresh() {
    let (inner, clock) = common::world::stepped_headless(WIDTH, HEIGHT, 60_000);
    let session = Session::new(AtOnce { inner }, common::keyboard::us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let beneath = beneath(&mut world);
    let _cover = cover(&mut world, Some((135, 135, SIDE, 10)));
    let interval_us = world.session.clock().refresh_interval_us();
    let drawn = world.session.statistics().drawn();
    let buffers = [
        world.buffer(SIDE, SIDE, RED),
        world.buffer(SIDE, SIDE, GREEN),
    ];
    let start = world.told.done.len();
    for round in 0..20 {
        beneath.surface.attach(Some(&buffers[round % 2]), 0, 0);
        beneath.surface.damage_buffer(0, 0, SIDE, 20);
        let _frame = beneath.surface.frame(&world.handle(), ());
        beneath.surface.commit();
        world.until(
            |told| told.done.len() > start + round,
            "the callback answered",
        );
    }
    assert_eq!(world.session.statistics().drawn(), drawn, "nothing drawn");
    // The callbacks' times, in milliseconds: a refresh apart at least, to
    // the millisecond they are told in.
    let refresh_ms = u32::try_from(interval_us / 1000).expect("a refresh");
    let answered = &world.told.done[start..];
    for pair in answered.windows(2) {
        assert!(
            pair[1] - pair[0] >= refresh_ms,
            "two answers within a refresh: {answered:?}"
        );
    }
}
