// SPDX-License-Identifier: GPL-3.0-or-later

//! Screen casts in a headless session (roadmap M22.81, decision 0219):
//! what a cast shows is seen -- a covered window cast, and one with the
//! screen dark, keeps its frame callbacks and is not suspended until its
//! cast ends, and draws in the dark --, a cast draws only while a
//! consumer streams it, an output's and an area's casts show the windows
//! seen in them, a window cast draws its window alone and only as it
//! changes, the mark of a cast shows while one runs, a cast wider than a
//! stream carries is refused, and none shows anything new while the
//! session is locked.

mod common;

use std::rc::Rc;
use std::sync::Arc;

use atomos_compositor::capture::{self, Mailbox, Wake};
use atomos_compositor::desktop::cast;
use atomos_compositor::desktop::{Desktop, SUSPEND_AFTER_US, Suspension};
use atomos_compositor::headless::Headless;
use atomos_compositor::paint::View;
use atomos_compositor::scene::Painted;
use atomos_compositor::session::{Head, Rendered, Screen, Session};
use atomos_monotonic::Now;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::geometry::{Point, Rectangle, Size};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::ContentPurpose;
use atomos_wayland_server::ObjectId;
use wayland_client::protocol::wl_compositor;

use common::captures::{all_near, cast_started, next_picture, none_near, pictures_until, pixel_of};
use common::desktop::{held, other_window, repainted, server_id, settled, states_of_last};
use common::keyboard::us;
use common::returns::{DARK_AFTER_A_SECOND, darkening_session, shown_full, told_suspended};
use common::world::{
    HEIGHT, WIDTH, Window, World, covers, cursor_drawn, near, pixel, states_of, stepped_headless,
};

/// `xdg_toplevel.state`'s value of a suspended window.
const SUSPENDED: u32 = 9;

/// The middle of the screen: the middle of every window the tests show
/// smaller than it, each centred in the work area as it first shows.
const MIDDLE: (u32, u32) = (160, 120);

/// The windows' colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// A window under one that covers the whole output with an opaque region,
/// as GTK's windows say their body: nobody sees it. The window beneath and
/// the cover.
fn beneath_a_cover(world: &mut World) -> (Window, Window) {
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
        "the window covered",
    );
    (beneath, cover)
}

/// `window` asks for a frame and commits a buffer of `pixel`.
fn framed_commit<S: Screen>(world: &mut World<S>, window: &Window, pixel: u32) {
    let buffer = world.buffer(50, 50, pixel);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 50, 50);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
}

/// Whether `window`'s surface is shown by a cast, as the desktop holds it.
fn is_cast(world: &World, window: &Window) -> bool {
    let record = held(world, window);
    world
        .session
        .desktop()
        .is_cast(record.toplevel.wl_surface())
}

/// Verifies: REQ-COMPOSITOR-9, R22.29. Technique: state-transition, both ways. Oracle:
/// specification -- Mutter's `meta_window_actor_is_streaming`: a window
/// cast is seen, covered or not; its cast ended, it is seen only as the
/// screen sees it, and suspended after Mutter's delay.
#[test]
fn a_covered_window_cast_keeps_its_frames_and_is_suspended_once_its_cast_ends() {
    let mut world = World::new(60_000);
    let (beneath, _cover) = beneath_a_cover(&mut world);
    let id = server_id(&world, &beneath);
    let now = world.now_us();
    let (cast, size) = world
        .session
        .start_cast(cast::Cast::Window(id.clone()), false, None, now)
        .expect("a cast");
    assert_eq!((size.width, size.height), (50, 50));
    assert!(is_cast(&world, &beneath));
    // Covered, it is told its frames as it draws.
    for pixel in [RED, GREEN, BLUE] {
        let done = world.told.done.len();
        framed_commit(&mut world, &beneath, pixel);
        world.until(
            |told| told.done.len() > done,
            "the cast window's frame answered while covered",
        );
        assert_eq!(world.session.desktop().unexposed_callbacks(), 0);
    }
    assert!(!world.session.desktop().is_exposed(&id));
    // Never suspended while cast, however long it is covered.
    let told = world.told.toplevel.len();
    let until_us = world.now_us() + 2 * SUSPEND_AFTER_US;
    world.reach(until_us);
    world.pump();
    assert_eq!(held(&world, &beneath).suspension, Suspension::Active);
    assert!(
        world.told.toplevel[told..]
            .iter()
            .all(|(_, _, states)| !states_of(states).contains(&SUSPENDED)),
        "a cast window was told it is suspended"
    );
    // Its cast ended: hidden, its next frame held, and suspended after the
    // delay.
    let now = world.now_us();
    assert!(world.session.end_cast(cast, now));
    assert!(!is_cast(&world, &beneath));
    assert!(!world.session.end_cast(cast, now), "ended twice");
    framed_commit(&mut world, &beneath, RED);
    world.until_session(
        |session| session.desktop().unexposed_callbacks() == 1,
        "the frame held once the cast ended",
    );
    world.until(
        |told| states_of_last(told).contains(&SUSPENDED),
        "the window suspended once its cast ended",
    );
    assert_eq!(held(&world, &beneath).suspension, Suspension::Suspended);
}

/// Verifies: REQ-COMPOSITOR-9, R22.29. Technique: partition -- a window cast, an output's
/// cast and an area's, each of a window seen and of one covered. Oracle:
/// specification: an output's or an area's cast shows what the screen
/// shows there.
#[test]
fn an_output_or_an_area_cast_shows_only_the_windows_seen_in_it() {
    let mut world = World::new(60_000);
    let (beneath, cover) = beneath_a_cover(&mut world);
    let output = world.session.desktop().output_names()[0].clone();
    let now = world.now_us();
    let (whole, _) = world
        .session
        .start_cast(cast::Cast::Output(output), false, None, now)
        .expect("a cast of the output");
    assert!(is_cast(&world, &cover));
    assert!(!is_cast(&world, &beneath), "a covered window is not shown");
    let corner = Rectangle::new(Point::new(0, 0), Size::new(10, 10));
    let (area, _) = world
        .session
        .start_cast(cast::Cast::Area(corner), false, None, now)
        .expect("a cast of an area");
    world.session.end_cast(whole, now);
    assert!(is_cast(&world, &cover));
    assert!(!is_cast(&world, &beneath));
    // Off the area, the cover is shown by no cast.
    world.session.end_cast(area, now);
    let elsewhere = Rectangle::new(Point::new(-20, -20), Size::new(10, 10));
    let refused = world
        .session
        .start_cast(cast::Cast::Area(elsewhere), false, None, now);
    assert!(
        matches!(refused, Err(capture::Error::Outside { .. })),
        "{refused:?}"
    );
    assert!(!is_cast(&world, &cover));
    // A window gone is cast by nobody: its cast ends, though no consumer
    // streams it.
    let gone = world
        .session
        .start_cast(
            cast::Cast::Window(server_id(&world, &cover)),
            false,
            None,
            now,
        )
        .map(|(cast, _)| cast)
        .expect("a cast of the cover");
    cover.surface.attach(None, 0, 0);
    cover.surface.commit();
    world.until_session(
        |session| session.cast_pictures(gone).is_none(),
        "the cast of a window unmapped ended",
    );
    assert_eq!(
        world.session.take_casts_ended(),
        vec![(gone, cast::Ended::Gone)]
    );
    assert_eq!(world.session.take_casts_ended(), Vec::new());
}

/// Verifies: REQ-COMPOSITOR-9, R22.29. Technique: state-transition. Oracle: specification
/// -- a cast draws only as what it shows changes (roadmap M22.81: "damage
/// only"), a window cast its window alone.
#[test]
fn a_window_cast_draws_its_window_alone_and_only_as_it_changes() {
    let mut world = World::new(60_000);
    let (beneath, cover) = beneath_a_cover(&mut world);
    let id = server_id(&world, &beneath);
    let mailbox = Arc::new(Mailbox::new(Wake::new().expect("an eventfd")));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(
            cast::Cast::Window(id),
            false,
            Some(Arc::clone(&mailbox)),
            now,
        )
        .expect("a cast");
    world.session.stream_cast(cast, true);
    let first = next_picture(&mut world, &mailbox, cast);
    assert_eq!((first.width, first.height), (50, 50));
    assert!(all_near(&first, BLUE_READ), "not the window alone");
    assert_eq!(world.session.cast_pictures(cast), Some(1));
    // Nothing changed: nothing drawn, whatever the frames.
    settled(&mut world);
    for _ in 0..8 {
        world.pump();
        world.session.read_back();
    }
    assert_eq!(world.session.cast_pictures(cast), Some(1));
    assert!(mailbox.take().is_none());
    // The window drew: drawn again.
    framed_commit(&mut world, &beneath, RED);
    let second = next_picture(&mut world, &mailbox, cast);
    assert!(all_near(&second, RED_READ));
    assert_eq!(world.session.cast_pictures(cast), Some(2));
    // The cover drew: nothing of the window changed.
    let buffer = world.buffer(
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        RED,
    );
    cover.surface.attach(Some(&buffer), 0, 0);
    cover.surface.damage_buffer(0, 0, 8, 8);
    cover.surface.commit();
    settled(&mut world);
    for _ in 0..8 {
        world.pump();
        world.session.read_back();
    }
    assert_eq!(world.session.cast_pictures(cast), Some(2));
}

/// `world`'s session draws no picture of its cast `cast` once what changed
/// settled: none is due, and none was drawn past `drawn`, nor put in
/// `mailbox`, however often the session turns.
fn draws_nothing(world: &mut World, (mailbox, cast): (&Mailbox, cast::CastId), drawn: u64) {
    settled(world);
    assert_eq!(world.session.cast_deadline(), None, "a picture due");
    for _ in 0..8 {
        world.pump();
        world.session.read_back();
    }
    assert_eq!(world.session.cast_pictures(cast), Some(drawn));
    assert!(mailbox.take().is_none(), "a picture handed on");
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a cast before
/// a consumer streams it, while one does, paused, streamed again after the
/// window drew and again with nothing changed, and told it streams once
/// ended. Oracle: specification (decision 0219, amended 2026-12-27: a cast
/// draws only while a consumer streams its node, as Mutter records only
/// while its stream is `STREAMING`, its next picture drawn whole as one
/// starts to) -- nothing is due or drawn before it streams or while it is
/// paused, whatever the window draws; as it starts to stream, a picture of
/// what it shows now is drawn, also where nothing changed since its last.
#[test]
fn a_cast_draws_nothing_until_it_streams_nor_while_paused_and_a_whole_picture_as_it_starts() {
    let mut world = World::new(60_000);
    let window = world.shown(50, 50, BLUE);
    let id = server_id(&world, &window);
    let mailbox = Arc::new(Mailbox::new(Wake::new().expect("an eventfd")));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(
            cast::Cast::Window(id),
            false,
            Some(Arc::clone(&mailbox)),
            now,
        )
        .expect("a cast");
    // Linked to nobody: the window draws, the cast does not.
    framed_commit(&mut world, &window, RED);
    draws_nothing(&mut world, (&mailbox, cast), 0);
    world.session.stream_cast(cast, true);
    let first = next_picture(&mut world, &mailbox, cast);
    assert!(all_near(&first, RED_READ));
    assert_eq!(world.session.cast_pictures(cast), Some(1));
    // Paused: nothing drawn, whatever the window draws; streamed again,
    // what it shows now.
    world.session.stream_cast(cast, false);
    framed_commit(&mut world, &window, GREEN);
    draws_nothing(&mut world, (&mailbox, cast), 1);
    world.session.stream_cast(cast, true);
    let resumed = next_picture(&mut world, &mailbox, cast);
    assert!(all_near(&resumed, GREEN_READ));
    // Paused and streamed again with nothing changed: drawn whole all the
    // same, for a consumer that links anew has no picture yet.
    world.session.stream_cast(cast, false);
    draws_nothing(&mut world, (&mailbox, cast), 2);
    world.session.stream_cast(cast, true);
    let again = next_picture(&mut world, &mailbox, cast);
    assert!(all_near(&again, GREEN_READ));
    assert_eq!(world.session.cast_pictures(cast), Some(3));
    // Told again that it streams, it draws nothing anew.
    world.session.stream_cast(cast, true);
    draws_nothing(&mut world, (&mailbox, cast), 3);
    // Ended, it is drawn no more, whatever it is told.
    let now = world.now_us();
    assert!(world.session.end_cast(cast, now));
    world.session.stream_cast(cast, true);
    assert_eq!(world.session.cast_pictures(cast), None);
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9, R22.29. Technique:
/// state-transition, both ways. Oracle: specification -- in the dark no
/// frame of the screen answers a cast window's callbacks and its cast's
/// clock does, at most once a refresh; each picture it draws in the dark
/// is drawn and handed on, as the screen's are while lit; it is not
/// suspended while cast, and is once its cast ended.
#[test]
fn a_window_cast_in_the_dark_keeps_its_frames_and_is_suspended_once_its_cast_ends() {
    let (session, clock) = darkening_session();
    let mut world = World::kiosk_stepped(session, DARK_AFTER_A_SECOND, clock);
    let (window, (width, height)) = shown_full(&mut world, RED);
    let id = server_id(&world, &window);
    let (cast, mailbox) = cast_started(&mut world, cast::Cast::Window(id));
    world.until_session(Session::is_blanked, "the screen dark");
    world.until_session(|session| session.desktop().is_dark(), "nothing seen");
    // Two colours the window never showed before the dark.
    for (pixel, read) in [(GREEN, GREEN_READ), (BLUE, BLUE_READ)] {
        let done = world.told.done.len();
        let drawn = world.session.cast_pictures(cast).expect("it runs");
        let buffer = world.buffer(width, height, pixel);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, width, height);
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(
            |told| told.done.len() > done,
            "the cast window's frame answered in the dark",
        );
        // Its next frame asked for at once is answered a refresh later, not
        // before: the time stands, and nothing answers it.
        let answered = world.told.done.len();
        window.surface.attach(Some(&buffer), 0, 0);
        let _next = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.pump();
        assert_eq!(world.told.done.len(), answered, "answered within a refresh");
        let pictures = pictures_until(&mut world, (&mailbox, cast), (0, 0), read);
        assert!(
            pictures
                .last()
                .is_some_and(|picture| all_near(picture, read))
        );
        assert!(world.session.is_blanked(), "lit again");
        assert!(
            world
                .session
                .cast_pictures(cast)
                .is_some_and(|now| now > drawn),
            "no picture drawn in the dark"
        );
    }
    let until_us = world.now_us() + 2 * SUSPEND_AFTER_US;
    world.reach(until_us);
    world.pump();
    assert!(world.session.is_blanked());
    assert!(!told_suspended(&world.told), "suspended while cast");
    assert_eq!(held(&world, &window).suspension, Suspension::Active);
    let now = world.now_us();
    world.session.end_cast(cast, now);
    world.until(told_suspended, "the window suspended once its cast ended");
    assert!(world.session.is_blanked());
}

/// Verifies: REQ-COMPOSITOR-8, R22.37. Technique: state-transition, both ways. Oracle:
/// specification -- every capture shows its indicator: the mark of a cast
/// on the output while it runs, gone once it ends.
#[test]
fn the_output_shows_the_mark_of_a_cast_while_it_runs() {
    let mut world = World::new(60_000);
    let window = world.shown(50, 50, BLUE);
    settled(&mut world);
    // The mark's middle: a square of 8 from the top right corner.
    let at = (WIDTH - 12, 12);
    let before = world.pixel(at.0, at.1);
    let mark = [0xe6, 0x2d, 0x42, 0xff];
    assert!(!near(before, mark));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(
            cast::Cast::Window(server_id(&world, &window)),
            false,
            None,
            now,
        )
        .expect("a cast");
    settled(&mut world);
    assert!(
        near(world.pixel(at.0, at.1), mark),
        "{:?}",
        world.pixel(at.0, at.1)
    );
    // Not over the corner itself, nor below the square.
    assert_eq!(world.pixel(WIDTH - 1, 0), before);
    assert_eq!(world.pixel(at.0, 20), before);
    let now = world.now_us();
    world.session.end_cast(cast, now);
    settled(&mut world);
    assert_eq!(world.pixel(at.0, at.1), before);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: boundary -- a window made wider
/// than a stream carries by its geometry and a subsurface far off it. Oracle: specification
/// (`atomos_pipewire::stream::MOST_SIDE`): its cast is refused, and none
/// runs.
#[test]
fn a_window_wider_than_a_stream_carries_is_refused_its_cast() {
    let mut world = World::new(60_000);
    let window = world.shown(50, 50, BLUE);
    let far = i32::try_from(atomos_pipewire::stream::MOST_SIDE).expect("a side");
    let (child, _subsurface) = world.subsurface(&window.surface, far, 0);
    world.committed(&child, 1, 1, RED);
    // Its geometry set past its surfaces, held to them -- the subsurface
    // far off among them.
    window.xdg_surface.set_window_geometry(0, 0, i32::MAX, 50);
    framed_commit(&mut world, &window, BLUE);
    world.pump();
    let id = server_id(&world, &window);
    let now = world.now_us();
    let refused = world
        .session
        .start_cast(cast::Cast::Window(id), false, None, now);
    assert!(
        matches!(
            refused,
            Err(capture::Error::Oversized { width, height: 50, most })
                if width > far && most == atomos_pipewire::stream::MOST_SIDE
        ),
        "{refused:?}"
    );
    assert_eq!(world.session.desktop().casts().count(), 0);
    assert!(!is_cast(&world, &window));
}

/// A window of `width` x `height` by its geometry, set past its surfaces
/// and held to them: a small one, and a pixel of a subsurface at its far
/// corner. Its server's id.
fn spanning(world: &mut World, width: i32, height: i32) -> (Window, ObjectId) {
    let window = world.shown(50, 50, BLUE);
    let (child, _subsurface) = world.subsurface(&window.surface, width - 1, height - 1);
    world.committed(&child, 1, 1, RED);
    window.xdg_surface.set_window_geometry(0, 0, width, height);
    framed_commit(world, &window, BLUE);
    world.pump();
    let id = server_id(world, &window);
    (window, id)
}

/// Verifies: REQ-COMPOSITOR-8. Technique: boundary -- a window of exactly
/// a 4K UHD screen's pixels on a smaller screen, and one of a pixel more,
/// each side within what a stream carries. Oracle: specification
/// (decision 0219: a cast's pictures hold at most the largest output's
/// pixels, a 4K UHD screen's at the least) -- the first is cast, the second
/// refused as beyond the limits and none runs.
#[test]
fn a_window_of_more_pixels_than_a_4k_uhd_screen_is_refused_its_cast_and_one_of_as_many_is_not() {
    assert!(u64::from(WIDTH) * u64::from(HEIGHT) < capture::LEAST_PIXEL_BUDGET);
    let mut world = World::new(60_000);
    let (at_the_bound, id) = spanning(&mut world, 3_840, 2_160);
    let now = world.now_us();
    let (cast, size) = world
        .session
        .start_cast(cast::Cast::Window(id), false, None, now)
        .expect("a cast of as many pixels as the budget");
    assert_eq!(
        u64::from(size.width) * u64::from(size.height),
        capture::LEAST_PIXEL_BUDGET
    );
    world.session.end_cast(cast, now);
    drop(at_the_bound);
    // 601 x 13801 is 3840 x 2160 and one.
    let (above, id) = spanning(&mut world, 601, 13_801);
    let now = world.now_us();
    let refused = world
        .session
        .start_cast(cast::Cast::Window(id), false, None, now);
    assert!(
        matches!(
            refused,
            Err(capture::Error::TooManyPixels { width: 601, height: 13_801, most })
                if most == capture::LEAST_PIXEL_BUDGET
        ),
        "{refused:?}"
    );
    assert_eq!(world.session.desktop().casts().count(), 0);
    assert!(!is_cast(&world, &above));
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-7. Technique:
/// state-transition. Oracle: specification (decision 0219, amended
/// 2026-12-27: what the screen hides from the person's seat it hides from a
/// stream; the security list's L13) -- a window cast ends as the session
/// locks, and a window that draws while it is locked is drawn into no
/// picture.
#[test]
fn a_window_cast_ends_as_the_session_locks_and_nothing_drawn_after_is_handed_on() {
    let mut world = World::new(60_000);
    let window = world.shown(50, 50, BLUE);
    let id = server_id(&world, &window);
    let mailbox = Arc::new(Mailbox::new(Wake::new().expect("an eventfd")));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(
            cast::Cast::Window(id),
            false,
            Some(Arc::clone(&mailbox)),
            now,
        )
        .expect("a cast");
    world.session.stream_cast(cast, true);
    let first = next_picture(&mut world, &mailbox, cast);
    assert!(all_near(&first, BLUE_READ));
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    framed_commit(&mut world, &window, RED);
    for _ in 0..8 {
        world.pump();
        world.rest(std::time::Instant::now());
        world.session.read_back();
    }
    assert!(mailbox.take().is_none(), "a picture drawn while locked");
    assert_eq!(world.session.cast_pictures(cast), None, "ended");
    assert_eq!(
        world.session.take_casts_ended(),
        vec![(cast, cast::Ended::Locked)]
    );
}

/// Verifies: REQ-COMPOSITOR-8. Technique: partition -- two casts of the
/// output side by side, the pointer drawn into one and left out of the
/// other, and a cast of an output that is not. Oracle: specification
/// (decision 0219: the pointer is in a cast's pictures where its caller
/// asks) -- the two pictures differ only where the pointer is drawn, and
/// an output not shown casts nothing.
#[test]
fn an_output_cast_draws_the_pointer_where_asked_and_an_output_not_shown_casts_nothing() {
    let mut world = World::new(60_000);
    let _window = world.shown(50, 50, BLUE);
    world.point(30.0, 20.0);
    settled(&mut world);
    let cursor = cursor_drawn(world.session.desktop()).expect("the pointer drawn");
    let output = world.session.desktop().output_names()[0].clone();
    let now = world.now_us();
    let mailboxes: [Arc<Mailbox>; 2] =
        std::array::from_fn(|_| Arc::new(Mailbox::new(Wake::new().expect("an eventfd"))));
    let [with, without] = [true, false].map(|pointer| {
        let mailbox = Arc::clone(&mailboxes[usize::from(!pointer)]);
        let (cast, size) = world
            .session
            .start_cast(
                cast::Cast::Output(output.clone()),
                pointer,
                Some(mailbox),
                now,
            )
            .expect("a cast of the output");
        assert_eq!((size.width, size.height), (WIDTH, HEIGHT));
        world.session.stream_cast(cast, true);
        cast
    });
    let pointed = next_picture(&mut world, &mailboxes[0], with);
    let unpointed = next_picture(&mut world, &mailboxes[1], without);
    let mut differs = false;
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let (column, row) = (i32::try_from(x).expect("x"), i32::try_from(y).expect("y"));
            let same = pixel(&pointed.pixels, WIDTH, x, y) == pixel(&unpointed.pixels, WIDTH, x, y);
            if covers(cursor, column, row) {
                differs |= !same;
            } else {
                assert!(same, "({x}, {y}) is no pointer's");
            }
        }
    }
    assert!(
        differs,
        "the pointer is left out of the cast that asked for it"
    );
    let refused =
        world
            .session
            .start_cast(cast::Cast::Output("NOWHERE-1".to_owned()), false, None, now);
    assert!(
        matches!(refused, Err(capture::Error::Unshown)),
        "{refused:?}"
    );
    assert_eq!(world.session.desktop().casts().count(), 2);
}

/// A headless screen on a stepped clock that holds its frames while
/// `holding` says: busy, as a GPU still drawing the last frame is, it
/// draws none, and what changed stays to be drawn.
#[derive(Debug)]
struct FrameHolding {
    inner: Headless,
    holding: bool,
}

impl Screen for FrameHolding {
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
    ) -> Result<Rendered, atomos_compositor::session::Error> {
        self.inner
            .render(head, desktop, view, interval_us, presentation_us)
    }

    fn painted(&self, head: usize) -> Painted {
        self.inner.painted(head)
    }

    fn is_busy(&self, head: usize) -> bool {
        self.holding || self.inner.is_busy(head)
    }

    fn blank(&mut self) -> Result<(), atomos_compositor::session::Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// Verifies: REQ-COMPOSITOR-9, R22.45. Technique: state-transition --
/// another window draws while a window cast runs and the screen holds its
/// frame, then again while the session is locked. Oracle: specification
/// (rulebook R22.45: the compositor's thread waits whenever nothing is
/// due) -- compared and found unchanged, the cast is due again a refresh
/// later, not at once; locked, it is not due at all.
#[test]
fn a_cast_found_unchanged_waits_a_refresh_and_none_is_due_while_the_session_is_locked() {
    let (inner, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let screen = FrameHolding {
        inner,
        holding: false,
    };
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let window = world.shown(50, 50, BLUE);
    let other = world.shown(40, 40, GREEN);
    let id = server_id(&world, &window);
    let mailbox = Arc::new(Mailbox::new(Wake::new().expect("an eventfd")));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(
            cast::Cast::Window(id),
            false,
            Some(Arc::clone(&mailbox)),
            now,
        )
        .expect("a cast");
    world.session.stream_cast(cast, true);
    let _first = next_picture(&mut world, &mailbox, cast);
    settled(&mut world);
    // Two refreshes on, the cast may be compared again; the screen holds
    // its frame, so what the other window draws stays to be drawn.
    let interval_us = world.session.refresh_interval_us();
    let later_us = world.now_us() + 2 * interval_us;
    world.reach(later_us);
    world.session.screen().holding = true;
    framed_commit(&mut world, &other, RED);
    world.pump();
    assert!(world.session.desktop().is_damaged(), "the frame drawn");
    assert_eq!(world.session.cast_pictures(cast), Some(1));
    let now = world.now_us();
    assert_eq!(world.session.cast_deadline(), Some(now + interval_us));
    // Locked, no cast is due, whatever waits to be drawn.
    world.session.screen().holding = false;
    let mut locker = world.shell(ShellRole::Lock);
    world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    settled(&mut world);
    world.session.screen().holding = true;
    framed_commit(&mut world, &other, BLUE);
    world.pump();
    assert!(world.session.desktop().wants_frame(), "the frame drawn");
    assert_eq!(world.session.cast_deadline(), None);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a cast ended
/// while its picture is on its way back from the GPU. Oracle:
/// specification ([`Session::end_cast`]: a picture on its way is dropped)
/// -- the read back comes all the same, and nothing is put in the mailbox.
#[test]
fn a_picture_read_back_after_its_cast_ended_is_dropped() {
    let mut world = World::new(60_000);
    let window = world.shown(50, 50, BLUE);
    let id = server_id(&world, &window);
    let mailbox = Arc::new(Mailbox::new(Wake::new().expect("an eventfd")));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(
            cast::Cast::Window(id),
            false,
            Some(Arc::clone(&mailbox)),
            now,
        )
        .expect("a cast");
    world.session.stream_cast(cast, true);
    world.until_session(
        |session| session.cast_pictures(cast) == Some(1),
        "the cast's picture drawn",
    );
    let now = world.now_us();
    assert!(world.session.end_cast(cast, now));
    let readbacks = world.session.readbacks();
    assert!(
        atomos_testkit::peers::readable(&readbacks, Timeout::Answer),
        "the read back did not come"
    );
    world.session.read_back();
    assert!(mailbox.take().is_none(), "a picture of a cast ended");
}

/// Verifies: REQ-COMPOSITOR-5, REQ-COMPOSITOR-8. Technique:
/// state-transition -- before a window of a trusted role shows, while it
/// shows and after it went. Oracle: specification (roadmap M22.83: every
/// surface of a trusted role is left out of every picture and stream, its
/// area drawn as what lies beneath) -- no picture of the output's cast
/// holds a pixel of it, what lies beneath it showing in its place, and a
/// cast of that window itself holds none of it either, while the person
/// sees it all along.
#[test]
fn a_cast_holds_no_pixel_of_a_trusted_window_before_while_or_after_it_shows() {
    let mut world = World::new(60_000);
    let app = world.shown(
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        GREEN,
    );
    let app_id = server_id(&world, &app);
    let output = world.session.desktop().output_names()[0].clone();
    let (screen, screened) = cast_started(&mut world, cast::Cast::Output(output));
    let before = next_picture(&mut world, &screened, screen);
    assert_eq!(pixel_of(&before, MIDDLE.0, MIDDLE.1), GREEN_READ);
    assert!(none_near(&before, RED_READ));
    // Shown above the application's window: the person sees it, no cast
    // does.
    let mut trusted = world.shell(ShellRole::Lock);
    let window = world.as_guest(&mut trusted, |world| world.shown(100, 80, RED));
    settled(&mut world);
    assert_eq!(world.pixel(MIDDLE.0, MIDDLE.1), RED_READ, "seen");
    repainted(&mut world, &app, BLUE);
    // What lies beneath it shows in its place, in every picture.
    let during = pictures_until(&mut world, (&screened, screen), MIDDLE, BLUE_READ);
    assert!(
        during.iter().all(|picture| none_near(picture, RED_READ)),
        "a trusted window cast"
    );
    let trusted_id = other_window(&world, &app_id);
    let (alone, mailbox) = cast_started(&mut world, cast::Cast::Window(trusted_id));
    let itself = next_picture(&mut world, &mailbox, alone);
    assert_eq!((itself.width, itself.height), (100, 80));
    assert!(none_near(&itself, RED_READ), "a trusted window cast alone");
    // Gone: nothing of it is left in the next picture.
    world.as_guest(&mut trusted, |world| {
        window.surface.attach(None, 0, 0);
        window.surface.commit();
        world.pump();
    });
    repainted(&mut world, &app, GREEN);
    let after = pictures_until(&mut world, (&screened, screen), MIDDLE, GREEN_READ);
    assert!(after.iter().all(|picture| none_near(picture, RED_READ)));
}

/// Verifies: REQ-COMPOSITOR-5, REQ-COMPOSITOR-8, REQ-COMPOSITOR-25.
/// Technique: scenario, each cast path. Oracle: specification (the
/// capture's one form, the coordinator's rulings of 2027-01-01 about 03:11
/// and of 2027-01-02 about 01:00: `leaves_out` keeps `is_protected`, and
/// every cast draws by it) -- a window a public client marked protected,
/// its password field enabled, is seen by the person, and no picture of an
/// output's, an area's or its own window's cast holds a pixel of it.
#[test]
fn a_cast_of_an_output_an_area_or_the_window_holds_no_pixel_of_a_surface_marked_protected() {
    let mut world = World::new(60_000);
    let app = world.shown(
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        GREEN,
    );
    let app_id = server_id(&world, &app);
    let mut public = world.guest();
    let _window = world.as_guest(&mut public, |world| {
        let window = world.shown(100, 80, RED);
        let (seat, keyboard, pointer) = world.seat();
        world.launch(&window.surface);
        let field = world.enabled_field(&seat, &window.surface, ContentPurpose::Password);
        let protection = world.protection(&window.surface);
        world.marked(&window.surface, &protection);
        std::mem::forget((seat, keyboard, pointer, field, protection));
        window
    });
    settled(&mut world);
    assert_eq!(world.pixel(MIDDLE.0, MIDDLE.1), RED_READ, "seen");
    let protected = other_window(&world, &app_id);
    let output = world.session.desktop().output_names()[0].clone();
    let whole = Rectangle::new(
        Point::new(0, 0),
        Size::new(
            i32::try_from(WIDTH).expect("a width"),
            i32::try_from(HEIGHT).expect("a height"),
        ),
    );
    for cast in [
        cast::Cast::Output(output),
        cast::Cast::Area(whole),
        cast::Cast::Window(protected),
    ] {
        let (id, mailbox) = cast_started(&mut world, cast.clone());
        let picture = next_picture(&mut world, &mailbox, id);
        assert!(
            none_near(&picture, RED_READ),
            "{cast:?}: a protected surface"
        );
        let now = world.now_us();
        assert!(world.session.end_cast(id, now), "{cast:?} ended");
    }
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-5, REQ-COMPOSITOR-6,
/// REQ-COMPOSITOR-7. Technique: state-transition -- before the session
/// locks, as it locks with a picture on its way back from the GPU, while
/// it is locked and after it unlocked. Oracle: specification (roadmap
/// M22.83: the lock is left out of every stream; decision 0297 and the
/// security list's L13: a capture or a stream taken before a lock hands on
/// nothing of the session once it has, whether or not it was unlocked
/// since) -- the cast ends as the session locks, its taker told, the
/// picture on its way dropped; a cast asked while locked is refused as a
/// capture is; and one started after the unlock holds no pixel of the lock
/// screen.
#[test]
fn a_cast_holds_no_pixel_of_the_lock_screen_before_while_or_after_it_shows() {
    let mut world = World::new(60_000);
    let app = world.shown(
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        GREEN,
    );
    let output = world.session.desktop().output_names()[0].clone();
    let (screen, screened) = cast_started(&mut world, cast::Cast::Output(output.clone()));
    let before = next_picture(&mut world, &screened, screen);
    assert_eq!(pixel_of(&before, MIDDLE.0, MIDDLE.1), GREEN_READ);
    // The next picture drawn, and the session locked while it is on its
    // way back.
    repainted(&mut world, &app, BLUE);
    world.until_session(
        |session| session.cast_pictures(screen) == Some(2),
        "the cast's next picture drawn",
    );
    let mut locker = world.shell(ShellRole::Lock);
    let lock = world.as_guest(&mut locker, |world| {
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        let surface = world.lock_surface(&lock, RED);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        std::mem::forget(surface);
        lock
    });
    settled(&mut world);
    assert_eq!(world.pixel(MIDDLE.0, MIDDLE.1), RED_READ, "seen");
    let readbacks = world.session.readbacks();
    let _read_back = atomos_testkit::peers::readable(&readbacks, Timeout::Answer);
    world.session.read_back();
    world.pump();
    assert_eq!(world.session.cast_pictures(screen), None, "ended");
    assert_eq!(
        world.session.take_casts_ended(),
        vec![(screen, cast::Ended::Locked)]
    );
    assert!(
        screened.take().is_none(),
        "a picture handed on after the lock"
    );
    // Asked while locked, a cast is refused, as a capture is.
    let now = world.now_us();
    let refused = world
        .session
        .start_cast(cast::Cast::Output(output.clone()), false, None, now);
    assert!(
        matches!(refused, Err(capture::Error::Locked)),
        "{refused:?}"
    );
    world.as_guest(&mut locker, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
    // Unlocked, a cast started anew shows the window, never the lock
    // screen.
    let (again, mailbox) = cast_started(&mut world, cast::Cast::Output(output));
    let after = pictures_until(&mut world, (&mailbox, again), MIDDLE, BLUE_READ);
    assert!(after.iter().all(|picture| none_near(picture, RED_READ)));
}
