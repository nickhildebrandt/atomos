// SPDX-License-Identifier: GPL-3.0-or-later

//! A headless session showing a client's window: configured, placed,
//! drawn on the GPU, read back, its frames paced by the display.

mod common;

use std::rc::Rc;

use atomos_compositor::desktop::{HELD_CALLBACKS, Suspension};
use atomos_compositor::headless::Headless;
use atomos_compositor::scene::Painted;
use atomos_compositor::session::{Screen as _, Session};
use atomos_compositor::time::microseconds;
use atomos_display_scale::Scale;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{
    BOUND, CLIENT_PID, COMPOSITOR_BUFFER_REFUSED, COMPOSITOR_CLIENT_DISCONNECTED,
    COMPOSITOR_WINDOW_FIRST_PRESENTED,
};
use atomos_journal::{Journal as _, Priority};
use atomos_monotonic::Monotonic;
use atomos_statistics::{Level, Sample};
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::quota;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1;
use atomos_wayland_server::bounds::INCOMING_BYTES;
use wayland_client::protocol::{wl_buffer, wl_compositor, wl_surface};

use common::desktop::{held, server_id};
use common::keyboard::us;
use common::world::{
    Feedback, Guest, HEIGHT, WIDTH, Window, World, background, drawn, frames, hidden, location,
    near, passed, pixel, shown_again, stepped_headless,
};

/// The windows' colours, ARGB.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;

#[test]
fn a_window_is_configured_with_the_output_as_its_bounds() {
    let mut world = World::new(60_000);
    assert_eq!(
        world.told.mode,
        Some((
            i32::try_from(WIDTH).unwrap(),
            i32::try_from(HEIGHT).unwrap(),
            60_000
        ))
    );
    let _window = world.window();
    assert_eq!(world.told.bounds, Some((320, 240)));
    let (width, height, states) = world.told.toplevel.last().cloned().expect("a configure");
    assert_eq!((width, height), (0, 0), "the client chooses its size");
    // Not activated before it is shown.
    assert_eq!(states, Vec::<u8>::new());
}

#[test]
fn a_committed_window_is_drawn_in_the_middle_of_the_screen() {
    let mut world = World::new(60_000);
    world.until(|_| true, "the first frame");
    let window = world.window();
    let handle = world.handle();
    let buffer = world.buffer(100, 60, 0xff33_66cc);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 60);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| !told.done.is_empty(), "the window's first frame");
    world.until(|told| told.released > 0, "the buffer's release");
    // 100x60 centred on 320x240: from (110, 90) to (210, 150).
    assert!(
        near(world.pixel(160, 120), [0x33, 0x66, 0xcc, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    assert!(near(world.pixel(110, 90), [0x33, 0x66, 0xcc, 0xff]));
    assert!(near(world.pixel(209, 149), [0x33, 0x66, 0xcc, 0xff]));
    assert!(
        near(world.pixel(109, 90), background()),
        "{:?}",
        world.pixel(109, 90)
    );
    assert!(near(world.pixel(210, 120), background()));
    assert!(near(world.pixel(0, 0), background()));
    assert_eq!(world.session.desktop().windows().len(), 1);
}

#[test]
fn damage_updates_only_what_changed_and_keeps_the_rest() {
    let mut world = World::new(60_000);
    let window = world.window();
    let handle = world.handle();
    let first = world.buffer(100, 60, 0xff00_ff00);
    window.surface.attach(Some(&first), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 60);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    // A second buffer of another colour, damaged in a band of rows and
    // columns: the texture is updated there, and the old pixels stay
    // around it.
    let second = world.buffer(100, 60, 0xffff_0000);
    window.surface.attach(Some(&second), 0, 0);
    window.surface.damage_buffer(20, 30, 50, 10);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the second frame");
    // The window's corner is at (110, 90).
    let red = [0xff, 0, 0, 0xff];
    let green = [0, 0xff, 0, 0xff];
    assert!(
        near(world.pixel(150, 125), red),
        "{:?}",
        world.pixel(150, 125)
    );
    assert!(near(world.pixel(130, 120), red));
    assert!(near(world.pixel(179, 129), red));
    assert!(
        near(world.pixel(150, 119), green),
        "{:?}",
        world.pixel(150, 119)
    );
    assert!(
        near(world.pixel(150, 130), green),
        "{:?}",
        world.pixel(150, 130)
    );
    assert!(near(world.pixel(129, 125), green));
    assert!(near(world.pixel(180, 125), green));
}

#[test]
fn a_frame_without_damage_is_paced_by_the_display_and_draws_nothing() {
    // The pace counted is the session's, not the machine's: on the real
    // clock a loaded machine answered one frame 50 ms after the last
    // (coverage, 2026-12-24), so the screen's blanks are on a clock the
    // test moves to the session's deadlines.
    let mut world = World::new(60_000);
    let window = world.window();
    let handle = world.handle();
    let buffer = world.buffer(10, 10, 0xffff_ffff);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 10, 10);
    window.surface.commit();
    world.until(|told| told.released > 0, "the frame drawn");
    let drawn = world.session.render_us();
    assert!(drawn.is_some());
    // Ten frame callbacks without a change: each answered a refresh
    // apart, none drawn.
    let mut times = Vec::new();
    for round in 0..10 {
        let _frame = window.surface.frame(&handle, ());
        window.surface.commit();
        world.until(|told| told.done.len() > round, "an idle frame");
        times.push(*world.told.done.last().expect("a time"));
    }
    let gaps: Vec<u32> = times
        .windows(2)
        .map(|pair| pair[1].wrapping_sub(pair[0]))
        .collect();
    // A refresh of 16,667 us, in the protocol's whole milliseconds.
    assert!(gaps.iter().all(|gap| (16..=17).contains(gap)), "{gaps:?}");
    assert_eq!(world.session.render_us(), drawn, "nothing was drawn");
}

#[test]
fn a_destroyed_window_leaves_the_background() {
    let mut world = World::new(144_000);
    let window = world.window();
    let handle = world.handle();
    let buffer = world.buffer(320, 240, 0xff12_3456);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 320, 240);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the window drawn");
    assert!(near(world.pixel(5, 5), [0x12, 0x34, 0x56, 0xff]));
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until(|_| true, "the destruction read");
    world.until(|told| told.done.len() == 1, "the session's frame");
    // The next frame shows the background again.
    world.until_session(
        |session| !session.desktop().is_damaged(),
        "the frame without the window",
    );
    assert!(world.session.desktop().windows().is_empty());
    assert!(
        near(world.pixel(5, 5), background()),
        "{:?}",
        world.pixel(5, 5)
    );
}

#[test]
fn a_frame_reads_only_the_surfaces_that_committed_a_buffer() {
    let mut world = World::new(60_000);
    let renderer = world.session.screen().renderer_name().to_owned();
    assert!(
        renderer.contains("llvmpipe") || renderer.contains("radeonsi") || renderer.len() > 3,
        "{renderer}"
    );
    assert_eq!(world.session.clock().refresh_interval_us(), 16_667);
    let handle = world.handle();
    let left = world.window();
    let right = world.window();
    let first = world.buffer(40, 40, 0xff11_2233);
    let second = world.buffer(40, 40, 0xff44_5566);
    left.surface.attach(Some(&first), 0, 0);
    left.surface.damage_buffer(0, 0, 40, 40);
    right.surface.attach(Some(&second), 0, 0);
    right.surface.damage_buffer(0, 0, 40, 40);
    let _frame = right.surface.frame(&handle, ());
    left.surface.commit();
    right.surface.commit();
    world.until(|told| told.done.len() == 1, "both drawn");
    assert_eq!(world.told.released, 2);
    // Only the right window commits again; the left keeps its texture.
    let third = world.buffer(40, 40, 0xff77_8899);
    right.surface.attach(Some(&third), 0, 0);
    right.surface.damage_buffer(0, 0, 40, 40);
    let _frame = right.surface.frame(&handle, ());
    right.surface.commit();
    world.until(|told| told.done.len() == 2, "the right redrawn");
    // The first is centred at (140, 100); the second, cascaded past it, at
    // (190, 150), shows its new pixels, and the first its old ones.
    assert!(
        near(world.pixel(200, 160), [0x77, 0x88, 0x99, 0xff]),
        "{:?}",
        world.pixel(200, 160)
    );
    assert!(
        near(world.pixel(150, 110), [0x11, 0x22, 0x33, 0xff]),
        "{:?}",
        world.pixel(150, 110)
    );
    assert_eq!(world.told.released, 3);
    // A report of flips from a screen that has none changes nothing.
    world.session.flipped(world.now_us()).expect("no flips");
    assert_eq!(world.session.desktop().windows().len(), 2);
}

#[test]
fn a_new_buffer_without_damage_keeps_the_pixels_shown() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let first = world.buffer(50, 50, 0xff00_00ff);
    window.surface.attach(Some(&first), 0, 0);
    window.surface.damage_buffer(0, 0, 50, 50);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    let second = world.buffer(50, 50, 0xffff_ffff);
    window.surface.attach(Some(&second), 0, 0);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the second frame");
    assert!(
        near(world.pixel(160, 120), [0, 0, 0xff, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    assert_eq!(world.told.released, 2);
}

#[test]
fn a_commit_that_changes_nothing_shown_is_answered_and_not_drawn() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let first = world.buffer(50, 50, 0xff00_00ff);
    window.surface.attach(Some(&first), 0, 0);
    window.surface.damage_buffer(0, 0, 50, 50);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    let drawn = world.session.statistics().drawn();
    // A buffer of the same size and no damage: nothing on the output
    // changed, so nothing is drawn or presented, and the frame callback is
    // answered all the same.
    let second = world.buffer(50, 50, 0xffff_ffff);
    window.surface.attach(Some(&second), 0, 0);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the second frame");
    assert_eq!(world.session.statistics().drawn(), drawn);
    assert!(world.session.statistics().unchanged() >= 1);
    assert_eq!(world.session.screen().painted(0), Painted::default());
}

#[test]
fn one_pixel_changed_on_a_full_hd_screen_repaints_that_pixel_alone() {
    // The damage bench of roadmap M22.6: a 1-pixel change repaints at most
    // 1 % of 1080p -- here exactly the pixel, from the client's damage
    // through the upload and the scene to the frame.
    let mut world = World::sized(1920, 1080, 60_000);
    let handle = world.handle();
    let window = world.window();
    let first = world.buffer(800, 600, 0xff00_00ff);
    window.surface.attach(Some(&first), 0, 0);
    window.surface.damage_buffer(0, 0, 800, 600);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    let before = world.session.statistics().clone();
    let second = world.buffer(800, 600, 0xffff_0000);
    window.surface.attach(Some(&second), 0, 0);
    window.surface.damage_buffer(100, 100, 1, 1);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the second frame");
    let painted = world.session.screen().painted(0);
    assert_eq!(painted.damaged, 1, "{painted:?}");
    assert!(painted.damaged * 100 <= 1920 * 1080);
    // The window, translucent by its format, over the background; the
    // pointer, in the middle of the screen, is elsewhere.
    assert_eq!(painted.drawn, 2, "{painted:?}");
    assert_eq!(painted.elements, 1, "{painted:?}");
    // The window's corner is at (560, 240): the pixel changed, its
    // neighbour kept.
    let pixels = world.session.screen().read().expect("the screen read back");
    let at = |x: usize, y: usize| -> [u8; 4] {
        pixels[(y * 1920 + x) * 4..][..4]
            .try_into()
            .expect("four bytes")
    };
    assert!(near(at(660, 340), [0xff, 0, 0, 0xff]), "{:?}", at(660, 340));
    assert!(near(at(661, 340), [0, 0, 0xff, 0xff]), "{:?}", at(661, 340));
    assert!(near(at(660, 341), [0, 0, 0xff, 0xff]), "{:?}", at(660, 341));
    let statistics = world.session.statistics();
    assert_eq!(statistics.drawn(), before.drawn() + 1);
    assert_eq!(statistics.damaged_pixels(), before.damaged_pixels() + 1);
    assert_eq!(statistics.drawn_pixels(), before.drawn_pixels() + 2);
}

#[test]
fn a_window_covered_whole_draws_no_frame_and_its_callback_waits_until_it_is_seen() {
    // The damage bench of a covered window (rules R22.29): beneath a
    // window of a format with alpha that says all of it is opaque, as
    // GTK's windows say their body, a window that draws changes no pixel,
    // so no frame is drawn, and its frame callback waits -- it would draw
    // again for nobody -- until a frame shows it.
    let mut world = World::new(60_000);
    let handle = world.handle();
    let beneath = world.shown(50, 50, 0xff00_00ff);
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
    world.show(&cover.surface, width, height, 0xff00_ff00);
    assert_eq!(location(&world, &cover), Some((0, 0)));
    let drawn = world.session.statistics().drawn();
    let answered = world.told.done.len();
    let second = world.buffer(50, 50, 0xffff_0000);
    beneath.surface.attach(Some(&second), 0, 0);
    beneath.surface.damage_buffer(0, 0, 1, 1);
    let _frame = beneath.surface.frame(&handle, ());
    beneath.surface.commit();
    let unchanged = world.session.statistics().unchanged();
    world.until_session(
        |session| session.desktop().unexposed_callbacks() == 1,
        "the covered window's callback held",
    );
    // The frame its commit asked for found nothing changed: not drawn, and
    // not answering it.
    assert!(world.session.statistics().unchanged() > unchanged);
    assert_eq!(world.session.statistics().drawn(), drawn);
    assert_eq!(world.told.done.len(), answered);
    assert_eq!(world.session.desktop().unexposed_callbacks(), 1);
    assert!(matches!(
        held(&world, &beneath).suspension,
        Suspension::Hidden { .. }
    ));
    assert!(
        !world
            .session
            .desktop()
            .is_exposed(&server_id(&world, &beneath))
    );
    // The cover minimised: the frame that shows the window beneath, its
    // new pixel among it, answers the callback.
    let cover_id = server_id(&world, &cover);
    world.session.desktop_mut().minimise(&cover_id);
    world.until(
        |told| told.done.len() > answered,
        "the callback answered once seen",
    );
    assert_eq!(world.session.desktop().unexposed_callbacks(), 0);
    assert!(
        world
            .session
            .desktop()
            .is_exposed(&server_id(&world, &beneath))
    );
    assert_eq!(held(&world, &beneath).suspension, Suspension::Active);
    assert!(world.session.statistics().drawn() > drawn);
    assert!(
        near(world.pixel(135, 95), [0xff, 0, 0, 0xff]),
        "{:?}",
        world.pixel(135, 95)
    );
}

#[test]
fn a_surface_s_opaque_region_is_held_to_it_and_built_in_its_order() {
    // Added, then a hole taken out, then a part of the hole added back:
    // the window beneath shows through what is left of the hole alone, and
    // a callback of it is answered while it does.
    let mut world = World::new(60_000);
    let handle = world.handle();
    let beneath = world.shown(50, 50, 0xff00_00ff);
    let cover = world.window();
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let region = compositor.create_region(&handle, ());
    let (width, height) = (
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
    );
    // Beyond the surface too: held to it.
    region.add(-10, -10, width + 20, height + 20);
    region.subtract(130, 90, 20, 20);
    region.add(130, 90, 20, 19);
    cover.surface.set_opaque_region(Some(&region));
    world.launch(&cover.surface);
    world.show(&cover.surface, width, height, 0xff00_ff00);
    let answered = world.told.done.len();
    drawn(&mut world, &beneath.surface);
    assert!(world.told.done.len() > answered);
    assert!(
        world
            .session
            .desktop()
            .is_exposed(&server_id(&world, &beneath))
    );
    // The row left closed too: hidden whole.
    region.add(130, 109, 20, 1);
    cover.surface.set_opaque_region(Some(&region));
    cover.surface.commit();
    let _frame = beneath.surface.frame(&handle, ());
    beneath.surface.commit();
    world.until_session(
        |session| session.desktop().unexposed_callbacks() == 1,
        "the callback held once the hole is closed",
    );
    // Taken away, the region hides nothing: the cover's alpha is its own.
    cover.surface.set_opaque_region(None);
    cover.surface.commit();
    world.until_session(
        |session| session.desktop().unexposed_callbacks() == 0,
        "the callback answered once the region is gone",
    );
}

#[test]
fn a_headless_screen_told_to_draw_whole_repaints_every_pixel() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let first = world.buffer(50, 50, 0xff00_00ff);
    window.surface.attach(Some(&first), 0, 0);
    window.surface.damage_buffer(0, 0, 50, 50);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    let second = world.buffer(50, 50, 0xff00_ff00);
    window.surface.attach(Some(&second), 0, 0);
    window.surface.damage_buffer(0, 0, 1, 1);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.session.screen().invalidate();
    world.until(|told| told.done.len() == 2, "the second frame");
    assert_eq!(
        world.session.screen().painted(0).damaged,
        u64::from(WIDTH * HEIGHT)
    );
    // Drawn whole, it shows what it showed, and the pixel changed.
    assert!(
        near(world.pixel(135, 95), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(135, 95)
    );
    assert!(
        near(world.pixel(136, 95), [0, 0, 0xff, 0xff]),
        "{:?}",
        world.pixel(136, 95)
    );
    assert!(near(world.pixel(0, 0), background()));
}

#[test]
fn checked_frame_by_frame_a_headless_session_draws_what_it_draws_whole() {
    // The check the desktop's QEMU tests switch on, on the headless
    // screen: windows shown, changed in a pixel, overlapping, moved under
    // one another and gone -- every frame drawn by its damage is held to
    // it drawn whole, and none differs.
    let mut world = World::new(60_000);
    world.session.set_checking(true);
    let handle = world.handle();
    let below = world.shown(50, 40, 0xff00_00ff);
    let above = world.shown(30, 30, 0x8000_ff00);
    let frames = world.told.done.len();
    let changed = world.buffer(50, 40, 0xffff_0000);
    below.surface.attach(Some(&changed), 0, 0);
    below.surface.damage_buffer(10, 10, 1, 1);
    let _frame = below.surface.frame(&handle, ());
    below.surface.commit();
    world.until(|told| told.done.len() > frames, "the changed frame");
    let frames = world.told.done.len();
    above.surface.attach(None, 0, 0);
    let _frame = below.surface.frame(&handle, ());
    above.surface.commit();
    below.surface.commit();
    world.until(|told| told.done.len() > frames, "the frame without it");
    let statistics = world.session.statistics();
    assert!(statistics.checked() >= 4, "{}", statistics.said());
    assert_eq!(statistics.differing(), 0, "{}", statistics.said());
    assert_eq!(
        world.session.screen().check(0),
        atomos_compositor::compose::Check::Same
    );
}

#[test]
fn commits_between_frames_merge_their_damage_and_release_unread_buffers() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let base = world.buffer(60, 60, 0xff00_0000);
    window.surface.attach(Some(&base), 0, 0);
    window.surface.damage_buffer(0, 0, 60, 60);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    // Two commits before the next frame: the first buffer is never read,
    // and released; the damage of both is drawn from the second.
    let unread = world.buffer(60, 60, 0xffff_0000);
    let shown = world.buffer(60, 60, 0xff00_ff00);
    window.surface.attach(Some(&unread), 0, 0);
    window.surface.damage_buffer(0, 0, 10, 10);
    window.surface.commit();
    window.surface.attach(Some(&shown), 0, 0);
    window.surface.damage_buffer(50, 50, 10, 10);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the merged frame");
    assert_eq!(world.told.released, 3);
    // The window is at (130, 90); both corners are the second buffer's.
    assert!(
        near(world.pixel(132, 92), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(132, 92)
    );
    assert!(
        near(world.pixel(187, 147), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(187, 147)
    );
}

#[test]
fn a_buffer_removed_before_it_is_read_is_released_unread() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let shown = world.buffer(60, 60, 0xff00_0000);
    window.surface.attach(Some(&shown), 0, 0);
    window.surface.damage_buffer(0, 0, 60, 60);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    assert_eq!(world.told.released, 1, "the shown buffer, once read");
    // A buffer committed and taken away again before the next frame: the
    // frame never reads it, and it goes back to its client at once.
    let unread = world.buffer(60, 60, 0xffff_0000);
    window.surface.attach(Some(&unread), 0, 0);
    window.surface.damage_buffer(0, 0, 60, 60);
    window.surface.commit();
    window.surface.attach(None, 0, 0);
    passed(&mut world, &window.surface);
    // Unmapped, nobody sees it: its callback waits.
    assert_eq!(world.session.desktop().unexposed_callbacks(), 1);
    assert_eq!(world.told.released, 2);
    assert!(world.session.desktop().windows()[0].location.is_none());
    assert!(
        near(world.pixel(160, 120), background()),
        "{:?}",
        world.pixel(160, 120)
    );
}

#[test]
fn the_same_buffer_committed_twice_before_a_frame_is_released_once() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let buffer = world.buffer(40, 40, 0xff00_00ff);
    for _ in 0..2 {
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 40, 40);
        window.surface.commit();
    }
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the frame");
    world.until(|_| true, "anything more");
    assert_eq!(world.told.released, 1, "released once, after it was read");
}

#[test]
fn a_buffer_of_another_size_is_drawn_whole_whatever_was_damaged() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let small = world.buffer(30, 30, 0xff00_0000);
    window.surface.attach(Some(&small), 0, 0);
    window.surface.damage_buffer(0, 0, 30, 30);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    // A larger buffer damaged in its corner, never read; then one of the
    // first size again, damaged in a corner of its own.
    let large = world.buffer(60, 60, 0xffff_0000);
    window.surface.attach(Some(&large), 0, 0);
    window.surface.damage_buffer(50, 50, 10, 10);
    window.surface.commit();
    let again = world.buffer(30, 30, 0xff00_ff00);
    window.surface.attach(Some(&again), 0, 0);
    window.surface.damage_buffer(0, 0, 1, 1);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the second frame");
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
    // The window is centred: (145, 105) to (175, 135); all of it is new.
    for (x, y) in [(145, 105), (160, 120), (174, 134)] {
        assert!(
            near(world.pixel(x, y), [0, 0xff, 0, 0xff]),
            "{x},{y}: {:?}",
            world.pixel(x, y)
        );
    }
}

#[test]
fn a_release_callback_is_answered_once_a_frame_has_read_its_buffer() {
    let mut world = World::new(60_000);
    world.until(|_| true, "the first frame");
    let window = world.window();
    let handle = world.handle();
    let buffer = world.buffer(100, 60, 0xff33_66cc);
    window.surface.attach(Some(&buffer), 0, 0);
    let _release = window.surface.get_release(&handle, ());
    window.surface.commit();
    world.until(
        |told| told.released > 0 && !told.done.is_empty(),
        "the buffer's release and its callback",
    );
    assert_eq!(world.told.released, 1);
    assert_eq!(world.told.done, [0], "a release callback's data is nought");
    assert!(!world.told.ended);
}

#[test]
fn a_destroyed_surface_releases_the_buffer_it_never_read() {
    let mut world = World::new(60_000);
    let window = world.window();
    let buffer = world.buffer(40, 40, 0xff00_00ff);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.commit();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until(|told| told.released == 1, "the buffer's release");
    assert!(!world.told.ended);
}

#[test]
fn asking_to_be_maximised_before_the_first_commit_is_answered_by_the_first_configure() {
    let mut world = World::new(60_000);
    let compositor: wayland_client::protocol::wl_compositor::WlCompositor =
        world.bind("wl_compositor", 6);
    let wm_base: atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase =
        world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_maximized();
    world.until(|_| true, "the request read");
    world.until(|_| true, "anything more");
    assert!(world.told.toplevel.is_empty(), "{:?}", world.told.toplevel);
    surface.commit();
    world.until(|told| told.configure.is_some(), "the first configure");
    assert_eq!(world.told.toplevel.len(), 1);
    assert_eq!(world.told.bounds, Some((320, 240)));
    let (width, height, states) = world.told.toplevel[0].clone();
    // Maximised, to the work area, and not activated before it is shown.
    assert_eq!((width, height), (320, 240));
    assert_eq!(states, 1_u32.to_ne_bytes());
}

#[test]
fn an_initial_commit_with_no_buffer_attached_is_configured() {
    let mut world = World::new(60_000);
    let compositor: wayland_client::protocol::wl_compositor::WlCompositor =
        world.bind("wl_compositor", 6);
    let wm_base: atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase =
        world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let _toplevel = xdg_surface.get_toplevel(&handle, ());
    // A null attach on a surface never mapped is no unmapping.
    surface.attach(None, 0, 0);
    surface.commit();
    world.until(|told| told.configure.is_some(), "the first configure");
    assert!(!world.told.ended);
}

#[test]
fn a_surface_without_pixels_destroyed_takes_its_subsurfaces_pixels_with_it() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    // A second window, unmapped, whose commits change nothing on the
    // screen: they only ask for frames.
    let other = world.window();
    let base = world.buffer(100, 100, 0xff00_0000);
    window.surface.attach(Some(&base), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 100);
    window.surface.commit();
    // A middle surface with no buffer, and a blue leaf under it.
    let (middle, middle_subsurface) = world.subsurface(&window.surface, 0, 0);
    let (leaf, _leaf_subsurface) = world.subsurface(&middle, 10, 10);
    let blue = world.buffer(20, 20, 0xff00_00ff);
    leaf.attach(Some(&blue), 0, 0);
    leaf.damage_buffer(0, 0, 20, 20);
    leaf.commit();
    middle.commit();
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    // The window at (110, 70); the leaf at (120, 80).
    assert!(near(world.pixel(125, 85), [0, 0, 0xff, 0xff]));
    // The middle surface destroyed, its subsurface object left: the tree
    // loses it and the leaf, and nothing else says so.
    middle.destroy();
    world.until(|_| true, "the destruction read");
    passed(&mut world, &other.surface);
    drop(middle_subsurface);
    assert!(
        near(world.pixel(125, 85), [0, 0, 0, 0xff]),
        "{:?}",
        world.pixel(125, 85)
    );
}

#[test]
fn asking_to_be_maximised_or_full_screen_is_answered_with_a_configure() {
    let mut world = World::new(60_000);
    let window = world.window();
    let before = world.told.toplevel.len();
    window.toplevel.set_maximized();
    world.until(|told| told.toplevel.len() == before + 1, "the configure");
    window.toplevel.unset_maximized();
    window.toplevel.set_fullscreen(None);
    window.toplevel.unset_fullscreen();
    world.until(|told| told.toplevel.len() == before + 4, "three configures");
    // Minimising is not answered.
    window.toplevel.set_minimized();
    world.until(|_| true, "the request read");
    world.until(|_| true, "anything more");
    assert_eq!(world.told.toplevel.len(), before + 4);
    let (width, height, states) = world.told.toplevel.last().cloned().expect("a configure");
    assert_eq!((width, height), (0, 0), "the window's state as it is");
    assert_eq!(states, Vec::<u8>::new(), "never shown, so not activated");
}

#[test]
fn a_subsurface_moved_or_destroyed_is_drawn_where_it_is() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let base = world.buffer(100, 100, 0xff00_0000);
    window.surface.attach(Some(&base), 0, 0);
    window.surface.damage_buffer(0, 0, 100, 100);
    window.surface.commit();
    let (child, subsurface) = world.subsurface(&window.surface, 0, 0);
    // A second child that never commits: in the tree, with nothing to show.
    let (_silent, silent_subsurface) = world.subsurface(&window.surface, 40, 40);
    let blue = world.buffer(20, 20, 0xff00_00ff);
    child.attach(Some(&blue), 0, 0);
    child.damage_buffer(0, 0, 20, 20);
    child.commit();
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    // The window is at (110, 70); its child in its corner.
    assert!(near(world.pixel(115, 75), [0, 0, 0xff, 0xff]));
    // Moved: a commit of the parent alone, no buffer.
    subsurface.set_position(50, 50);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the moved frame");
    assert!(
        near(world.pixel(115, 75), [0, 0, 0, 0xff]),
        "{:?}",
        world.pixel(115, 75)
    );
    assert!(near(world.pixel(165, 125), [0, 0, 0xff, 0xff]));
    // Destroyed: gone at the next frame.
    subsurface.destroy();
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 3, "the frame without it");
    assert!(
        near(world.pixel(165, 125), [0, 0, 0, 0xff]),
        "{:?}",
        world.pixel(165, 125)
    );
    // The child that never committed destroyed: nothing of it was drawn,
    // and the window is drawn as it was.
    silent_subsurface.destroy();
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 4, "the frame after it");
    assert!(
        near(world.pixel(115, 75), [0, 0, 0, 0xff]),
        "{:?}",
        world.pixel(115, 75)
    );
}

#[test]
fn a_window_destroyed_before_it_was_shown_leaves_nothing_behind() {
    // Requirement: a window a client gives up before its first buffer --
    // a program that ends at its start -- is gone, nothing of it drawn.
    // Technique: state transition, configured but never mapped. Oracle:
    // the desktop's windows, and the next window shown as if it were the
    // first.
    let mut world = World::new(60_000);
    let window = world.window();
    assert_eq!(world.session.desktop().windows().len(), 1);
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until(|_| true, "the requests read");
    assert!(world.session.desktop().windows().is_empty());
    let shown = world.shown(100, 80, 0xff00_ff00);
    assert_eq!(world.session.desktop().windows().len(), 1);
    assert!(
        world.session.desktop().windows()[0].location.is_some(),
        "{:?}",
        shown.surface
    );
}

#[test]
fn a_buffer_of_a_surface_no_frame_shows_is_neither_read_nor_released() {
    let mut world = World::new(60_000);
    let bare = world.bare();
    let buffer = world.buffer(64, 64, 0xff00_ff00);
    bare.attach(Some(&buffer), 0, 0);
    bare.damage_buffer(0, 0, 64, 64);
    passed(&mut world, &bare);
    world.until(|_| true, "anything more");
    // Shown nowhere, nobody sees it: its callback waits.
    assert_eq!(world.session.desktop().unexposed_callbacks(), 1);
    assert_eq!(world.told.released, 0, "kept, never read");
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
    // Destroyed, it goes back to its client.
    bare.destroy();
    world.until(|told| told.released == 1, "the buffer's release");
}

#[test]
fn rows_padded_past_a_page_or_textures_past_the_budget_are_refused_unread() {
    let mut world = World::new(60_000);
    let window = world.window();
    let padded = world.strided(4, 4, 4 * 4 + 4096 + 4, 0xffff_ffff);
    window.surface.attach(Some(&padded), 0, 0);
    window.surface.damage_buffer(0, 0, 4, 4);
    passed(&mut world, &window.surface);
    let said = common::named(world.session.take_said());
    assert_eq!(
        said,
        [(
            atomos_journal::Priority::Warning,
            COMPOSITOR_BUFFER_REFUSED.name,
            String::from(
                "a surface's buffer was not shown: its stride, 4116 bytes, is longer than its row of 16 bytes and a page"
            )
        )]
    );
    // A texture of 16384 x 16384 would hold 1 GiB, past a client's budget;
    // the pool is sparse, and never read.
    let (huge, _file) = world.shrinkable(16_384, 16_384);
    window.surface.attach(Some(&huge), 0, 0);
    window.surface.damage_buffer(0, 0, 16_384, 16_384);
    passed(&mut world, &window.surface);
    // Its pixels never shown, nobody sees it: both callbacks wait.
    assert_eq!(world.session.desktop().unexposed_callbacks(), 2);
    let said = common::named(world.session.take_said());
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_BUFFER_REFUSED.name);
    assert!(
        said[0]
            .2
            .ends_with("and a new one would pass the most a client may"),
        "{said:?}"
    );
    assert!(!world.told.ended);
}

#[test]
fn after_a_refused_buffer_the_next_is_read_whole_whatever_its_damage() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let red = world.buffer(20, 20, 0xffff_0000);
    window.surface.attach(Some(&red), 0, 0);
    window.surface.damage_buffer(0, 0, 20, 20);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the red frame");
    // Green with a stride of no whole pixel: refused.
    let uneven = world.strided(20, 20, 81, 0xff00_ff00);
    window.surface.attach(Some(&uneven), 0, 0);
    window.surface.damage_buffer(0, 0, 20, 20);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the refused frame");
    let said = common::named(world.session.take_said());
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_BUFFER_REFUSED.name);
    // Green again, readable, damaged in one pixel: drawn whole.
    let green = world.buffer(20, 20, 0xff00_ff00);
    window.surface.attach(Some(&green), 0, 0);
    window.surface.damage_buffer(0, 0, 1, 1);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 3, "the green frame");
    assert!(
        near(world.pixel(160, 120), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
}

#[test]
fn a_window_without_a_buffer_is_unmapped_and_shown_again_when_it_maps() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    world.launch(&window.surface);
    let buffer = world.buffer(320, 240, 0xffab_cdef);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 320, 240);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the window drawn");
    // Shown, launched with a token, it is focused, and told so.
    world.until(|told| told.configure.is_some(), "the activated configure");
    assert_eq!(world.told.activated.last().map(|(_, on)| *on), Some(true));
    let serial = world.told.configure.take().expect("a serial");
    window.xdg_surface.ack_configure(serial);
    window.surface.attach(None, 0, 0);
    passed(&mut world, &window.surface);
    assert_eq!(world.session.desktop().unexposed_callbacks(), 1);
    assert!(
        near(world.pixel(5, 5), background()),
        "{:?}",
        world.pixel(5, 5)
    );
    assert!(world.session.desktop().windows()[0].location.is_none());
    // The commit that took the buffer away is not configured; the initial
    // commit after it is, as Mutter answers it.
    assert_eq!(world.told.configure, None);
    window.surface.commit();
    world.until(
        |told| told.configure.is_some(),
        "the configure of the initial commit",
    );
    // It acknowledges the new configure and maps again.
    // Unmapped, it lost the focus: its initial configure again says it
    // is not activated.
    assert_eq!(world.told.activated.last().map(|(_, on)| *on), Some(false));
    let serial = world.told.configure.take().expect("a serial");
    window.xdg_surface.ack_configure(serial);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 320, 240);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    // The frame that shows it answers the callback that waited too.
    world.until(|told| told.done.len() == 3, "the window mapped again");
    assert_eq!(world.session.desktop().unexposed_callbacks(), 0);
    assert!(world.session.desktop().windows()[0].location.is_some());
    assert!(
        near(world.pixel(5, 5), [0xab, 0xcd, 0xef, 0xff]),
        "{:?}",
        world.pixel(5, 5)
    );
}

#[test]
fn frame_callbacks_past_the_bound_are_answered_at_the_next_frame() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    // 65 commits of 64 callbacks each before a frame: 4,160, of which the
    // 64 past the bound are answered at the next frame, whatever it shows
    // -- never at once, which would let a client paced by its callbacks
    // draw as fast as it can.
    for _ in 0..65 {
        for _ in 0..64 {
            let _frame = window.surface.frame(&handle, ());
        }
        window.surface.commit();
    }
    // Every request read, and every answer sent, without a frame: client
    // and session share this thread, so what one flushes the other reads
    // at once.
    for _ in 0..50 {
        let _flushed = world.connection.flush();
        world
            .session
            .dispatch_clients(world.now_us())
            .expect("the clients read");
        if let Some(guard) = world.connection.prepare_read() {
            let _read = guard.read();
        }
        world
            .queue
            .dispatch_pending(&mut world.told)
            .expect("the events");
    }
    assert!(world.told.done.is_empty(), "{}", world.told.done.len());
    let before = frames(&world.session);
    world.until(|told| told.done.len() == 64, "the callbacks past the bound");
    assert!(frames(&world.session) > before);
    // The window not shown, its callbacks wait for a frame that shows it,
    // and count against the bound while they do: one more is answered at
    // the next frame.
    world.until_session(
        |session| session.desktop().unexposed_callbacks() == HELD_CALLBACKS,
        "the callbacks held",
    );
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 65, "the callback past the bound");
    // Shown, every one is answered: the callback of the commit that shows
    // it, still past the bound, and those that waited, at the frame that
    // shows it.
    world.show(&window.surface, 20, 20, 0xff00_00ff);
    world.until(
        |told| told.done.len() == 65 * 64 + 2,
        "the callbacks that waited",
    );
    assert_eq!(world.session.desktop().unexposed_callbacks(), 0);
}

#[test]
fn a_popup_is_configured_at_its_first_commit() {
    let mut world = World::new(60_000);
    let parent = world.window();
    let compositor: wayland_client::protocol::wl_compositor::WlCompositor =
        world.bind("wl_compositor", 6);
    let wm_base: atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase =
        world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(10, 10);
    positioner.set_anchor_rect(0, 0, 1, 1);
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let _popup = xdg_surface.get_popup(Some(&parent.xdg_surface), &positioner, &handle, ());
    surface.commit();
    world.until(|told| told.placed.is_some(), "the popup configured");
    // Below its parent's corner, which its anchor names.
    assert_eq!(world.told.placed, Some((-5, -5, 10, 10)));
    assert_eq!(world.told.popups_done, 0);
    // A surface destroyed before it ever committed leaves nothing to draw.
    let bare = compositor.create_surface(&handle, ());
    bare.destroy();
    world.until(|_| true, "the destruction");
    assert!(!world.told.ended);
}

#[test]
fn a_buffer_that_cannot_be_read_or_drawn_is_said_and_keeps_the_old_pixels() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let window = world.window();
    let first = world.buffer(20, 20, 0xff10_2030);
    window.surface.attach(Some(&first), 0, 0);
    window.surface.damage_buffer(0, 0, 20, 20);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 1, "the first frame");
    // Wider than any texture GL makes.
    let wide = world.buffer(65_536, 1, 0xffff_ffff);
    window.surface.attach(Some(&wide), 0, 0);
    window.surface.damage_buffer(0, 0, 65_536, 1);
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until(|told| told.done.len() == 2, "the refused frame");
    let said = common::named(world.session.take_said());
    let larger = "a surface's buffer was not shown: its size, 65536x1, is larger than the \
                  largest texture, ";
    assert!(
        said.iter().any(
            |(_, message, line)| *message == COMPOSITOR_BUFFER_REFUSED.name
                && line.starts_with(larger)
        ),
        "{said:?}"
    );
    assert!(near(world.pixel(160, 120), [0x10, 0x20, 0x30, 0xff]));
    // The same refusal again, frame after frame, is said once.
    for frame in 3..6 {
        window.surface.attach(Some(&wide), 0, 0);
        window.surface.damage_buffer(0, 0, 65_536, 1);
        let _frame = window.surface.frame(&handle, ());
        window.surface.commit();
        world.until(|told| told.done.len() == frame, "a refused frame");
    }
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
    // A pool shrunk under its buffer: the read comes short, the client is
    // ended with wl_shm.invalid_fd.
    let (shrunk, file) = world.shrinkable(20, 20);
    world.until(|_| true, "the buffer made");
    file.set_len(0).expect("the pool shrunk");
    window.surface.attach(Some(&shrunk), 0, 0);
    window.surface.damage_buffer(0, 0, 20, 20);
    window.surface.commit();
    world.until(|told| told.ended, "the client ended");
    let said = common::named(world.session.take_said());
    assert!(
        said.iter().any(
            |(_, message, line)| *message == COMPOSITOR_BUFFER_REFUSED.name
                && line.contains("its client shrank it")
        ),
        "{said:?}"
    );
}

/// The frame times of the headless renderer, for measurement 0106: three
/// opaque 800x600 windows on a 1920x1080 output, every window's whole
/// buffer committed again each frame, so that each frame reads, uploads
/// and draws all of them -- the most a frame of this compositor does today.
/// Prints the distribution; asserts only that every frame was measured.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0106 is taken again, alone, in a release build"]
fn frame_times_on_the_headless_renderer() {
    const WARM_UP: usize = 60;
    const FRAMES: usize = 600;
    let mut world = World::sized(1920, 1080, 60_000);
    let handle = world.handle();
    let windows: Vec<_> = (0..3).map(|_| world.window()).collect();
    let buffers: Vec<_> = (0..3_u32)
        .map(|index| world.buffer(800, 600, 0xff00_0000 | (0x40 * (index + 1))))
        .collect();
    let mut times = Vec::with_capacity(FRAMES);
    for frame in 0..WARM_UP + FRAMES {
        for (window, buffer) in windows.iter().zip(&buffers) {
            window.surface.attach(Some(buffer), 0, 0);
            window.surface.damage_buffer(0, 0, 800, 600);
            window.surface.commit();
        }
        let _frame = windows[0].surface.frame(&handle, ());
        windows[0].surface.commit();
        world.until(|told| told.done.len() > frame, "a frame");
        if frame >= WARM_UP {
            times.push(world.session.render_us().expect("a frame drawn"));
        }
    }
    let [p50, p90, p99, most] = frame_times_said(&times);
    let headless = world.session.screen();
    println!(
        "renderer {:?}: {} frames, render+upload+finish in microseconds: \
         p50 {p50}, p90 {p90}, p99 {p99}, max {most}",
        headless.renderer_name(),
        times.len(),
    );
    assert_eq!(times.len(), FRAMES);
}

/// Verifies: FL-15, M22.401. Technique: scenario -- the same frames with
/// each frame's record off and on, in alternating blocks, so that a drift
/// of the machine falls on both alike. Oracle: the thread's processor time.
///
/// What each frame's record costs (decision 0256 amended): one small
/// window on 1920x1080, its buffer committed again each frame, drawn by
/// the headless renderer; the processor time of the test's one thread --
/// the session's turns and the client's requests alike -- from each
/// commit to its frame's answer. Prints each mode's distribution and the
/// difference of their medians; asserts only that every frame was
/// measured.
#[test]
#[ignore = "a measurement: run it with --ignored when what each frame's record costs is in question, alone, in a release build"]
fn the_processor_time_each_frame_s_record_costs() {
    const WARM_UP: usize = 60;
    const BLOCK: usize = 50;
    const BLOCKS: usize = 24;
    let mut world = World::sized(1920, 1080, 60_000);
    let handle = world.handle();
    let window = world.window();
    let buffers = [
        world.buffer(64, 64, 0xff20_4060),
        world.buffer(64, 64, 0xff60_4020),
    ];
    let mut done = 0;
    let mut frame = |world: &mut World<_>| -> i64 {
        let before = atomos_compositor::frame_record::thread_time_us().expect("the thread's time");
        window.surface.attach(Some(&buffers[done % 2]), 0, 0);
        window.surface.damage_buffer(0, 0, 64, 64);
        let _frame = window.surface.frame(&handle, ());
        window.surface.commit();
        done += 1;
        world.until(|told| told.done.len() >= done, "a frame");
        atomos_compositor::frame_record::thread_time_us().expect("the thread's time") - before
    };
    for _ in 0..WARM_UP {
        frame(&mut world);
    }
    let (mut off, mut on) = (Vec::new(), Vec::new());
    for block in 0..BLOCKS {
        let recording = block % 2 == 1;
        world.session.set_debug_detail(recording);
        let _ = world.session.take_said();
        let times = if recording { &mut on } else { &mut off };
        for _ in 0..BLOCK {
            times.push(frame(&mut world));
        }
    }
    world.session.set_debug_detail(false);
    let said: usize = world
        .session
        .take_said()
        .iter()
        .map(|(_, _, line)| line.lines().count())
        .sum();
    let described = |times: &[i64]| {
        let [p50, p90, p99, _] = frame_times_said(times);
        let mean = times.iter().sum::<i64>() / i64::try_from(times.len()).expect("a count");
        (
            p50,
            format!("p50 {p50} us, p90 {p90} us, p99 {p99} us, mean {mean} us"),
        )
    };
    let (off_median, off_said) = described(&off);
    let (on_median, on_said) = described(&on);
    println!(
        "renderer {:?}: {} frames a mode, the processor time from a commit to its frame's \
         answer: records off {off_said}; records on {on_said}; the medians differ by {} us",
        world.session.screen().renderer_name(),
        off.len(),
        on_median - off_median
    );
    println!("the records said at the last switch: {said} line(s)");
    assert_eq!(
        (off.len(), on.len()),
        (BLOCK * BLOCKS / 2, BLOCK * BLOCKS / 2)
    );
}

/// Measurement 0155, its headless half: one 800x600 window on 1920x1080,
/// each frame changing what a typed line changes -- a band of 200x20
/// pixels -- drawn as damage tracking draws it and, for comparison, drawn
/// whole; and the whole window changed; the pointer still.
/// Prints each case's drawing times and the share of the output drawn;
/// asserts only that every frame was measured and that the band's frames
/// drew no more than the band and its background.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0155 is taken again, alone, in a release build"]
fn frame_times_of_small_changes_on_the_headless_renderer() {
    const WARM_UP: usize = 60;
    const FRAMES: usize = 600;
    let mut world = World::sized(1920, 1080, 60_000);
    let handle = world.handle();
    let window = world.window();
    let buffers = [
        world.buffer(800, 600, 0xff20_4060),
        world.buffer(800, 600, 0xff60_4020),
    ];
    let mut done = 0;
    // Each case: what the client damages, at (x, y) of its buffer, of a
    // width and height, and whether the screen is told to draw whole.
    let cases = [
        ("a band of 200x20", (100, 100, 200, 20), false),
        ("a band of 200x20, drawn whole", (100, 100, 200, 20), true),
        ("the whole window", (0, 0, 800, 600), false),
    ];
    for (case, band, whole) in cases {
        let mut times = Vec::with_capacity(FRAMES);
        let mut drawn = 0;
        for frame in 0..WARM_UP + FRAMES {
            window.surface.attach(Some(&buffers[frame % 2]), 0, 0);
            window.surface.damage_buffer(band.0, band.1, band.2, band.3);
            let _frame = window.surface.frame(&handle, ());
            window.surface.commit();
            if whole {
                world.session.screen().invalidate();
            }
            done += 1;
            world.until(|told| told.done.len() >= done, "a frame");
            if frame >= WARM_UP {
                times.push(world.session.render_us().expect("a frame drawn"));
                drawn += world.session.screen().painted(0).drawn;
            }
        }
        let [p50, p90, p99, most] = frame_times_said(&times);
        let share = u64::try_from(FRAMES).expect("a count") * 1920 * 1080;
        println!(
            "renderer {:?}, {case}: {} frames, drawing in microseconds: \
             p50 {p50}, p90 {p90}, p99 {p99}, max {most}; drawn {:.3} % of the output a frame",
            world.session.screen().renderer_name(),
            times.len(),
            f64::from(u32::try_from(drawn * 100_000 / share).expect("a share")) / 1000.0
        );
        assert_eq!(times.len(), FRAMES);
        if band.2 == 200 && !whole {
            let most = u64::try_from(FRAMES).expect("a count") * 200 * 20 * 2;
            assert!(drawn <= most, "{drawn} pixels drawn");
        }
    }
}

/// The median, the 90th and the 99th percentiles and the most of a
/// measurement's frame times, in whole microseconds, by the one definition
/// of a quantile (`atomos_statistics::Sample`, Hyndman and Fan's eighth;
/// decision 0343), as measurements 0106 and 0155 say them.
fn frame_times_said(times: &[i64]) -> [i64; 4] {
    let sample = Sample::of_integers(times).expect("frames measured");
    [
        sample.median_rounded(),
        sample.quantile_rounded(Level::percent::<90>()),
        sample.quantile_rounded(Level::percent::<99>()),
        sample.most_rounded(),
    ]
}

// Requirement: a frame-time measurement says its percentiles by the one
// definition of a quantile (decision 0343 point 2). Technique: boundary --
// two hundred frames, where the former reading of a share of the count
// less one (the 100th, 180th and 198th) and the one definition differ,
// and one frame alone. Oracle: specification, worked by hand: of n values
// in order, the p quantile lies at (n + 1/3) p + 1/3, between the values
// either side. Of 1 to 200 the median lies at 100.5, said 101 (a half
// away from nought); the 90th percentile at 180.63, said 181; the 99th at
// 198.66, said 199; the most is 200.
#[test]
fn frame_times_are_said_by_hyndman_and_fan_s_eighth() {
    let times: Vec<i64> = (1..=200).rev().collect();
    assert_eq!(frame_times_said(&times), [101, 181, 199, 200]);
    assert_eq!(frame_times_said(&[7]), [7, 7, 7, 7]);
}

/// The count of `feedback` told shown.
fn presented(feedback: &[Feedback]) -> usize {
    feedback
        .iter()
        .filter(|told| matches!(told, Feedback::Presented { .. }))
        .count()
}

/// The times of the presentations `feedback` tells of, in order.
fn presentation_times(feedback: &[Feedback]) -> Vec<u64> {
    feedback
        .iter()
        .filter_map(|told| match told {
            Feedback::Presented { time_us, .. } => Some(*time_us),
            Feedback::Discarded => None,
        })
        .collect()
}

/// A sandboxed instance `instance`'s connection, a holder of its own, with
/// `count` windows of 40x40 shown, each a frame of its own.
fn sandboxed_windows(
    world: &mut World<Headless>,
    instance: &str,
    count: usize,
) -> (Guest, Vec<Window>) {
    let mut guest = world.sandboxed(instance);
    let windows = world.as_guest(&mut guest, |world| {
        (0..count)
            .map(|_| {
                let window = world.window();
                world.show(&window.surface, 40, 40, BLUE);
                window
            })
            .collect()
    });
    (guest, windows)
}

/// A launcher of the shell's, a holder of its own, with a window of 40x40
/// shown: the keyboard's focus goes to it.
fn shell_window(world: &mut World<Headless>) -> (Guest, Window) {
    let mut guest = world.shell(ShellRole::Launcher);
    let window = world.as_guest(&mut guest, |world| {
        let window = world.window();
        world.show(&window.surface, 40, 40, GREEN);
        window
    });
    (guest, window)
}

/// `surface` given `buffer`, of 3840x2160 pixels, shown at a sixteenth of
/// its size, damaged whole and committed.
fn commit_whole(surface: &wl_surface::WlSurface, buffer: &wl_buffer::WlBuffer) {
    commit_sized(surface, buffer, (3840, 2160));
}

/// `surface` given `buffer`, of `size` pixels, shown at a sixteenth of its
/// size, damaged whole and committed.
fn commit_sized(surface: &wl_surface::WlSurface, buffer: &wl_buffer::WlBuffer, size: (i32, i32)) {
    commit_scaled(surface, buffer, size, 16);
}

/// `surface` given `buffer`, of `size` pixels, shown at a `scale`th of its
/// size, damaged whole and committed.
fn commit_scaled(
    surface: &wl_surface::WlSurface,
    buffer: &wl_buffer::WlBuffer,
    size: (i32, i32),
    scale: i32,
) {
    surface.set_buffer_scale(scale);
    surface.attach(Some(buffer), 0, 0);
    surface.damage_buffer(0, 0, size.0, size.1);
    surface.commit();
}

/// `surface` given a buffer of 3840x2160 pixels -- the whole of a frame's
/// reads of one holder -- shown at a sixteenth of its size so that every
/// one is seen, with its presentation feedback asked for, and committed.
fn commit_heavy(world: &World<Headless>, surface: &wl_surface::WlSurface) {
    let _feedback = world.feedback(surface);
    commit_whole(surface, &world.buffer(3840, 2160, 0xff11_2233));
}

/// `count` windows of the world's client, each committed heavy
/// ([`commit_heavy`]) once all are made, so that the commits come in one
/// flush.
fn heavy_windows(world: &mut World<Headless>, count: usize) -> Vec<Window> {
    let windows: Vec<Window> = (0..count).map(|_| world.window()).collect();
    for window in &windows {
        commit_heavy(world, &window.surface);
    }
    windows
}

/// Verifies: desktop-quality ST-7. Technique: boundary, load -- sixteen
/// buffers each a frame's reads, beside a client of another holder.
/// Oracle: specification (`desktop::READ_BYTES`, a holder's share) and
/// ST-7's presentation spacing: the other client's commits are each shown
/// at the refresh after the one before, one refresh interval apart.
#[test]
fn a_client_that_commits_more_than_a_frame_reads_waits_alone_and_another_keeps_its_pace() {
    const HEAVY: usize = 16;
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    // Another holder: the tests' clients are all of this one process, and
    // a process's connections share one holder's reads; a role of the
    // shell's is a holder of its own.
    let mut innocent = world.shell(ShellRole::Launcher);
    let small = world.as_guest(&mut innocent, World::window);
    let before = frames(&world.session);
    let _heavy = heavy_windows(&mut world, HEAVY);
    world.pump();
    // Every frame the innocent client commits anew, and every frame it is
    // read, answered and shown; the heavy client's reads stop at its own
    // share, one window a frame, the rest waiting with their damage.
    for frame in 1..=HEAVY {
        world.as_guest(&mut innocent, |world| {
            let pixel = 0xff00_0000 | (u32::try_from(frame).expect("a frame") * 0x10);
            let buffer = world.buffer(40, 40, pixel);
            let _feedback = world.feedback(&small.surface);
            small.surface.attach(Some(&buffer), 0, 0);
            small.surface.damage_buffer(0, 0, 40, 40);
            let _frame = small.surface.frame(&world.handle(), ());
            small.surface.commit();
            world.until(
                |told| told.done.len() == frame && presented(&told.feedback) == frame,
                "the innocent client's frame shown",
            );
        });
        world.pump();
        let drawn = usize::try_from(frames(&world.session) - before).expect("a count");
        assert!(
            drawn >= frame,
            "{drawn} frames for {frame} of the innocent client's"
        );
        assert_eq!(
            world.told.released,
            drawn.min(HEAVY),
            "the heavy client's windows read, one a frame, in {drawn} frames"
        );
        // A window whose buffer waits is not told it was shown, and none
        // is told it was discarded: its feedback waits with its buffer.
        let shown = presented(&world.told.feedback);
        assert!(
            shown <= world.told.released,
            "{shown} told shown of {} read",
            world.told.released
        );
        assert!(
            !world.told.feedback.contains(&Feedback::Discarded),
            "{:?}",
            world.told.feedback
        );
    }
    // The innocent client's commits were shown a refresh apart, each at
    // the refresh after the one before: none waited for the heavy reads.
    let interval_us =
        u64::try_from(world.session.clock().refresh_interval_us()).expect("an interval");
    let times: Vec<u64> = world
        .as_guest(&mut innocent, |world| world.told.feedback.clone())
        .iter()
        .filter_map(|told| match told {
            Feedback::Presented { time_us, .. } => Some(*time_us),
            Feedback::Discarded => None,
        })
        .collect();
    assert_eq!(times.len(), HEAVY);
    for pair in times.windows(2) {
        assert_eq!(pair[1] - pair[0], interval_us, "shown at {times:?}");
    }
    // Once all are read, every heavy window is told it was shown.
    world.until(
        |told| presented(&told.feedback) == HEAVY,
        "every heavy window told shown",
    );
}

/// Verifies: desktop-quality ST-7, a buffer left waiting is read. The
/// review's first finding: a frame that read a holder's share set nothing
/// changed, and with nothing else committed the waiting buffers were never
/// read. Technique: state transition -- read, waiting, read. Oracle:
/// specification (`Desktop::is_damaged`: a buffer waiting is a change for
/// the next frame) and the presentation protocol (each commit's feedback
/// told once, shown).
#[test]
fn a_client_alone_whose_reads_wait_has_every_buffer_read_and_shown() {
    const HEAVY: usize = 3;
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let _heavy = heavy_windows(&mut world, HEAVY);
    // Nothing else is committed: the frames the waiting reads ask for
    // read them, one a frame.
    world.until(
        |told| told.released == HEAVY && presented(&told.feedback) == HEAVY,
        "every buffer read and shown",
    );
    assert!(
        !world.told.feedback.contains(&Feedback::Discarded),
        "{:?}",
        world.told.feedback
    );
    world.until_session(
        |session| !session.desktop().wants_frame(),
        "the session at rest once all are read",
    );
}

/// Verifies: desktop-quality ST-7, a holder's share over all its
/// connections. Technique: partition -- two connections of one process,
/// one heavy buffer each. Oracle: specification (`desktop::READ_BYTES`, a
/// holder a process, `clients::connections::Holder`): a frame reads one of
/// the two, the next the other, as it would of one connection's two.
#[test]
fn two_connections_of_one_process_share_one_frame_s_reads() {
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let mut second = world.guest();
    let first = world.window();
    let other = world.as_guest(&mut second, World::window);
    commit_heavy(&world, &first.surface);
    // Both commits are with the compositor before its next frame.
    world.as_guest(&mut second, |world| {
        commit_heavy(world, &other.surface);
        world
            .connection
            .flush()
            .expect("the second connection flushed");
    });
    let released = |world: &mut World<Headless>, second: &mut Guest| {
        world.pump();
        let first = world.told.released;
        let other = world.as_guest(second, |world| {
            world.pump();
            world.told.released
        });
        first + other
    };
    let before = frames(&world.session);
    world.until_session(|session| frames(session) > before, "a frame");
    assert_eq!(
        frames(&world.session),
        before + 1,
        "one frame passed, which read"
    );
    assert_eq!(released(&mut world, &mut second), 1, "one read a frame");
    world.until_session(|session| frames(session) > before + 1, "a second frame");
    assert_eq!(released(&mut world, &mut second), 2, "the other read next");
}

/// Verifies: desktop-quality ST-7, a buffer left waiting is read when the
/// frame that left it changed nothing seen. Technique: state transition --
/// a covered window's buffer read first and taking the holder's share, the
/// window above it left waiting, the frame finding nothing new to draw.
/// Oracle: specification (`Desktop::is_damaged`: a buffer waiting is a
/// change; `Session::advance` asks at each turn for the frames a change
/// wants, and the frame that drew nothing is presented at a turn of its
/// own) and the screen read back: the window above shows its new pixels.
#[test]
fn a_buffer_left_waiting_by_a_frame_that_drew_nothing_is_read_at_the_next() {
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let handle = world.handle();
    // Beneath: a window whose every buffer is a whole share.
    let beneath = world.window();
    commit_heavy(&world, &beneath.surface);
    world.until(|told| presented(&told.feedback) == 1, "beneath shown");
    // Above: an opaque window over the whole screen.
    let cover = world.window();
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let region = compositor.create_region(&handle, ());
    region.add(0, 0, 1280, 1024);
    cover.surface.set_opaque_region(Some(&region));
    world.show(&cover.surface, 1280, 1024, 0xff00_ff00);
    assert_eq!(location(&world, &cover), Some((0, 0)));
    // In one flush: the covered window's buffer, read first, takes the
    // share; the cover's new pixels wait. That frame shows nothing new.
    commit_heavy(&world, &beneath.surface);
    let blue = world.buffer(1280, 1024, 0xff00_00ff);
    cover.surface.attach(Some(&blue), 0, 0);
    cover.surface.damage_buffer(0, 0, 1280, 1024);
    cover.surface.commit();
    // The commits taken in. From here on only the clock moves the session,
    // as on a machine where no client says anything more: every taking-in
    // of a client's requests asks for the frames anything wants, which
    // would hide a frame that asks for none.
    world.pump();
    let unchanged = world.session.statistics().unchanged();
    for _ in 0..8 {
        if !world.session.desktop().wants_frame() {
            break;
        }
        world.rest();
        let now_us = world.now_us();
        world.session.advance(now_us).expect("the session's frame");
    }
    assert!(
        world.session.statistics().unchanged() > unchanged,
        "a frame read the covered window alone and drew nothing"
    );
    assert!(!world.session.desktop().wants_frame(), "every buffer read");
    let shown = world.session.screen().read().expect("the screen read back");
    assert_eq!(pixel(&shown, 1280, 640, 512), [0, 0, 0xff, 0xff]);
}

/// Verifies: desktop-quality ST-7 with the subsurface protocol's atomic
/// commit. Technique: boundary -- a window and its synchronised subsurface,
/// each buffer a whole share, committed as one. Oracle: specification
/// (`Desktop::upload_surfaces`: a tree is read whole or waits whole) and
/// `wl_subsurface`'s text: a synchronised child's state applies with its
/// parent's, so both are shown by the same frame.
#[test]
fn a_window_and_its_synchronised_subsurface_committed_as_one_are_read_by_one_frame() {
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let window = world.window();
    let (child, subsurface) = world.subsurface(&window.surface, 0, 0);
    subsurface.set_sync();
    commit_heavy(&world, &child);
    commit_heavy(&world, &window.surface);
    let before = frames(&world.session);
    world.until_session(|session| frames(session) > before, "a frame");
    world.pump();
    assert_eq!(world.told.released, 2, "the tree read by one frame");
    world.until(|told| presented(&told.feedback) == 2, "both told shown");
}

/// Verifies: M22.434 (desktop-quality ST-7). Technique: load, scenario --
/// four sandboxed instances, each a holder of its own, with two windows of
/// a whole share waiting each, beside a light holder and the focused
/// window, each committing anew every frame, the focused a whole share.
/// Oracle: specification (`desktop::reads`: the person's input first, a
/// holder within its fair share whole, the rest in turn, the holder read
/// longest ago first, all of it within a refresh's allowance, half the
/// time since at `desktop::READ_RATE` and one window more) and ST-7's
/// presentation spacing: the focused and the light window's commits are
/// each shown a refresh after the one before.
#[test]
fn holders_past_the_allowance_are_read_in_turn_beside_the_focused_window_at_its_pace() {
    const HOLDERS: usize = 4;
    const FRAMES: usize = 8;
    // A whole share, and what a refresh of 60 Hz allows: half of 16,667
    // us at 8,730 bytes a microsecond.
    const SHARE: u64 = 3840 * 2160 * 4;
    const ALLOWED: u64 = 72_751_455;
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    // The pointer where no window is: the keyboard's focus alone is the
    // person's.
    world.point(1279.0, 1023.0);
    // Every window shown, each a frame of its own, the person's last,
    // launched as the person starts an app: the keyboard's focus is on it.
    let mut floods: Vec<(Guest, Vec<Window>)> = (0..HOLDERS)
        .map(|instance| sandboxed_windows(&mut world, &instance.to_string(), 2))
        .collect();
    let (mut light, small) = shell_window(&mut world);
    let focused = world.window();
    world.launch(&focused.surface);
    world.show(&focused.surface, 40, 40, RED);
    let before = frames(&world.session);
    let started_us = world.now_us();
    let done_before = world.told.done.len();
    // Each flood's buffers released so far: those shown.
    let shown: Vec<usize> = floods
        .iter()
        .map(|(guest, _)| guest.told.released)
        .collect();
    for (guest, windows) in &mut floods {
        world.as_guest(guest, |world| {
            for window in windows.iter() {
                commit_heavy(world, &window.surface);
            }
            world.connection.flush().expect("the flood's commits sent");
        });
    }
    let mut read = [0; HOLDERS];
    for frame in 1..=FRAMES {
        world.as_guest(&mut light, |world| {
            let pixel = 0xff00_0000 | (u32::try_from(frame).expect("a frame") * 0x10);
            let buffer = world.buffer(40, 40, pixel);
            let _feedback = world.feedback(&small.surface);
            small.surface.attach(Some(&buffer), 0, 0);
            small.surface.damage_buffer(0, 0, 40, 40);
            small.surface.commit();
            world.connection.flush().expect("the light commit sent");
        });
        let _frame = focused.surface.frame(&world.handle(), ());
        commit_heavy(&world, &focused.surface);
        world.until(
            |told| told.done.len() == done_before + frame && presented(&told.feedback) == frame,
            "the focused window's frame shown",
        );
        // The others read what they were sent, the session left alone: a
        // frame drawn now would come before the next commits.
        let light_shown = world.as_guest(&mut light, |world| {
            world.read_sent();
            presented(&world.told.feedback)
        });
        assert_eq!(light_shown, frame, "the light window's frame shown");
        for (((guest, _), read), shown) in floods.iter_mut().zip(&mut read).zip(&shown) {
            *read = world.as_guest(guest, |world| {
                world.read_sent();
                world.told.released - shown
            });
        }
        let drawn = frames(&world.session) - before;
        let floods_read: u64 = read
            .iter()
            .map(|count| u64::try_from(*count).expect("a count"))
            .sum();
        // In turn: no holder's second window before every holder's first.
        let (least, most) = (read.iter().min(), read.iter().max());
        assert!(
            most.zip(least)
                .is_some_and(|(most, least)| most - least <= 1),
            "read {read:?} in {drawn} frames"
        );
        // Some flood's window every frame that read, until all are.
        assert!(
            floods_read >= drawn.min(2 * 4),
            "read {read:?} in {drawn} frames"
        );
        // Within the allowance and one window more: what a refresh grants
        // whole, half the time since at 8,730 bytes a microsecond, and a
        // share past it -- the focused window's `frame` and the floods'
        // windows, beside which the light's are nought.
        let elapsed = u64::try_from(world.now_us() - started_us).expect("a time");
        assert!(
            (u64::try_from(frame).expect("a frame") + floods_read) * SHARE
                <= ALLOWED + elapsed * 8_730 / 2 + SHARE,
            "read {read:?} and {frame} in {elapsed} us"
        );
    }
    assert_eq!(read, [2; HOLDERS], "every flood's windows read");
    // The focused and the light window's commits were shown a refresh
    // apart: none waited for the floods.
    let interval_us =
        u64::try_from(world.session.clock().refresh_interval_us()).expect("an interval");
    let spaced = |feedback: &[Feedback]| {
        let times = presentation_times(feedback);
        times.len() == FRAMES
            && times
                .windows(2)
                .all(|pair| pair[1] - pair[0] == interval_us)
    };
    assert!(spaced(&world.told.feedback), "{:?}", world.told.feedback);
    let told = world.as_guest(&mut light, |world| world.told.feedback.clone());
    assert!(spaced(&told), "{told:?}");
}

/// Verifies: M22.434 (the review's first finding; the coordinator's
/// ruling that the turn is work-conserving). Technique: scenario -- one
/// window, not the person's, committing a buffer of 7680x4320 at each of
/// its frames, more than half a refresh allows at the measured rate, and
/// nothing else waiting. Oracle: specification (`desktop::reads`: a holder
/// waiting alone is held back by no debt) and ST-7's presentation spacing:
/// each of its frames is shown a refresh after the one before.
#[test]
fn a_window_waiting_alone_is_read_at_its_pace_whatever_it_read_before() {
    const FRAMES: usize = 6;
    const STRIDE: i32 = 7680 * 4;
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world.point(1279.0, 1023.0);
    let memory = common::world::filled(STRIDE * 4320, 0xff11_2233);
    let large = world.buffer_in(&memory, 7680, 4320, STRIDE);
    let alone = world.window();
    world.show(&alone.surface, 40, 40, RED);
    // The keyboard's focus on a window of the shell's that commits no more.
    let _shell = shell_window(&mut world);
    let done_before = world.told.done.len();
    for frame in 1..=FRAMES {
        let _feedback = world.feedback(&alone.surface);
        let _frame = alone.surface.frame(&world.handle(), ());
        alone.surface.set_buffer_scale(16);
        alone.surface.attach(Some(&large), 0, 0);
        alone.surface.damage_buffer(0, 0, 7680, 4320);
        alone.surface.commit();
        world.until(
            |told| told.done.len() == done_before + frame && presented(&told.feedback) == frame,
            "the window's frame shown",
        );
    }
    let interval_us =
        u64::try_from(world.session.clock().refresh_interval_us()).expect("an interval");
    let times = presentation_times(&world.told.feedback);
    assert_eq!(times.len(), FRAMES, "{times:?}");
    assert!(
        times
            .windows(2)
            .all(|pair| pair[1] - pair[0] == interval_us),
        "{times:?} a refresh of {interval_us} us apart"
    );
}

/// Verifies: M22.434 (the review's fifth finding). Technique: state
/// transition -- a headless screen on a stepped clock, read, stepped, read
/// again. Oracle: specification (`Screen::now_us`, `Screen::clock`): the
/// screen's time is its one clock's, shared with every caller, so that the
/// session's frames and the desktop's timed reads count in one time.
#[test]
fn a_screen_s_time_is_its_one_clock_s_shared() {
    let (screen, clock) = stepped_headless(64, 64, 60_000);
    assert_eq!(screen.now_us().expect("the time"), clock.now());
    let shared = screen.clock();
    clock.advance(1_234);
    assert_eq!(screen.now_us().expect("the time"), clock.now());
    assert_eq!(
        shared.monotonic().map(microseconds).expect("the time"),
        clock.now()
    );
    assert!(Rc::ptr_eq(&shared, &screen.clock()));
}

/// Verifies: M22.434 (desktop-quality ST-7). Technique: load -- none, 1,
/// 16 and 64 connections, each a window of 3840x2160 committed whole at
/// every frame of a player committing one whole at each of its frames, the
/// player with the keyboard's focus and, again, with a small window of
/// another holder's shown after it taking the focus: 600 frames on the
/// real clock and the headless renderer, the pointer away from every
/// window. The connections are sandboxed
/// instances' -- one holder for 1 and 16, four for 64 --, all of one
/// memory, as the tests' one process may hold no more than 16. Oracle:
/// observation: the player's presentation times, each a refresh after
/// the one before or frames lost, and the session's own drawing times,
/// the reads among them. Prints, for each count and focus, the player's
/// buffers read, its frames shown and the refreshes without one, the
/// drawing times and the floods' windows read a frame, and by holder;
/// asserts only that every frame was measured.
#[test]
#[ignore = "a measurement: run it with --ignored when what clients may make a frame read is in question, alone, in a release build"]
fn frames_of_a_4k_player_beside_floods_of_0_1_16_and_64_connections() {
    const WARM_UP: usize = 60;
    const FRAMES: usize = 600;
    const STRIDE: i32 = 3840 * 4;
    let memory = common::world::filled(STRIDE * 2160, 0xff11_2233);
    for (connections, focused) in [0_usize, 1, 16, 64]
        .into_iter()
        .flat_map(|connections| [(connections, true), (connections, false)])
    {
        let screen = Headless::new(
            atomos_graphics::Size {
                width: 1920,
                height: 1080,
            },
            Scale::ONE,
            60_000,
            Monotonic,
        )
        .expect("a headless screen");
        let session = Session::new(screen, us(), None).expect("a session");
        let mut world = World::serving(session);
        world.point(1919.0, 1079.0);
        let holders = connections.div_ceil(quota::CONNECTIONS_PER_PROCESS).max(1);
        let mut floods: Vec<_> = (0..connections)
            .map(|index| {
                let (mut guest, windows) =
                    sandboxed_windows(&mut world, &(index % holders).to_string(), 1);
                let buffer = world.as_guest(&mut guest, |world| {
                    world.buffer_in(&memory, 3840, 2160, STRIDE)
                });
                (guest, windows, buffer)
            })
            .collect();
        // The player shown last, or before a small window of the shell's
        // shown after it: the keyboard's focus is on the window shown last.
        let player = world.window();
        world.show(&player.surface, 40, 40, RED);
        let _other = (!focused).then(|| shell_window(&mut world));
        let done_before = world.told.done.len();
        let shown = world.buffer_in(&memory, 3840, 2160, STRIDE);
        let mut times = Vec::with_capacity(FRAMES);
        let (mut read_before, mut player_before) = (vec![0; connections], 0);
        for frame in 0..WARM_UP + FRAMES {
            for (guest, windows, buffer) in &mut floods {
                world.as_guest(guest, |world| {
                    for window in windows.iter() {
                        commit_whole(&window.surface, buffer);
                    }
                    world.connection.flush().expect("the flood's commit sent");
                    // Read what it was sent, the session left alone: the
                    // session takes the commits in at its next turn, as
                    // its loop would.
                    world.read_sent();
                });
            }
            let _feedback = world.feedback(&player.surface);
            let _frame = player.surface.frame(&world.handle(), ());
            commit_whole(&player.surface, &shown);
            world.until(
                |told| told.done.len() > done_before + frame,
                "the player's frame",
            );
            if frame == WARM_UP {
                read_before = floods
                    .iter()
                    .map(|(guest, ..)| guest.told.released)
                    .collect();
                player_before = world.told.released;
            }
            if frame >= WARM_UP {
                times.push(world.session.render_us().expect("a frame drawn"));
            }
        }
        // The floods' windows read since the warm-up, by holder: the
        // connections are the instances' in turn.
        let mut by_holder = vec![0_usize; holders];
        for (index, ((guest, ..), before)) in floods.iter().zip(&read_before).enumerate() {
            by_holder[index % holders] += guest.told.released - before;
        }
        let read: usize = by_holder.iter().sum();
        let interval_us =
            u64::try_from(world.session.clock().refresh_interval_us()).expect("an interval");
        let presented: Vec<u64> = presentation_times(&world.told.feedback)
            .into_iter()
            .skip(WARM_UP)
            .collect();
        let lost: u64 = presented
            .windows(2)
            .map(|pair| ((pair[1] - pair[0]) + interval_us / 2) / interval_us - 1)
            .sum();
        let [p50, p90, p99, most] = frame_times_said(&times);
        println!(
            "renderer {:?}, {connections} connection(s) of {holders} holder(s), the player \
             focused: {focused}; the player's \
             buffers read {}, {} frames shown, {lost} refresh(es) without its frame; drawing \
             with the reads in \
             microseconds: p50 {p50}, p90 {p90}, p99 {p99}, max {most}; the floods' windows \
             read: {:.2} a frame, {by_holder:?} by holder",
            world.session.screen().renderer_name(),
            world.told.released - player_before,
            presented.len(),
            f64::from(u32::try_from(read * 100 / FRAMES).expect("a count")) / 100.0,
        );
        assert_eq!(times.len(), FRAMES);
    }
}

/// What each holder showed of `frames` frames from `from` on, by its
/// presentation feedback ([`subsurfaces_beside_apps`]), and the session's
/// drawing times over them.
struct WindowsShown {
    /// The trees of the window of two subsurfaces of 3840x2160.
    large: usize,
    /// The windows of the two apps of 1920x1080.
    apps: [usize; 2],
    /// The person's window.
    person: usize,
    /// The session's drawing times, the reads among them, in microseconds.
    times: Vec<i64>,
}

/// A window of a sandboxed instance with two subsurfaces of 3840x2160 --
/// 66 MB a tree, within a refresh's allowance --, and the windows of two
/// sandboxed apps of 1920x1080, each committed whole at each of `frames`
/// frames of the world's own window, the person's, which commits a small
/// buffer at each of its frame callbacks and has the keyboard's focus; the
/// pointer away from every window. What each showed from frame `from` on.
fn subsurfaces_beside_apps(
    world: &mut World<Headless>,
    frames: usize,
    from: usize,
) -> WindowsShown {
    world.point(1279.0, 1023.0);
    let (mut large, windows) = sandboxed_windows(world, "large", 1);
    let layers: Vec<(wl_surface::WlSurface, wl_buffer::WlBuffer)> =
        world.as_guest(&mut large, |world| {
            let layers = (0..2)
                .map(|at| {
                    let (surface, _role) = world.subsurface(&windows[0].surface, at * 20, 0);
                    surface.commit();
                    (surface, world.buffer(3840, 2160, 0xff11_2233))
                })
                .collect();
            windows[0].surface.commit();
            layers
        });
    let mut apps: Vec<(Guest, Window, wl_buffer::WlBuffer)> = ["a", "b"]
        .into_iter()
        .map(|instance| {
            let (mut guest, mut windows) = sandboxed_windows(world, instance, 1);
            let buffer = world.as_guest(&mut guest, |world| world.buffer(1920, 1080, 0xff22_3344));
            (guest, windows.remove(0), buffer)
        })
        .collect();
    let person = world.window();
    world.show(&person.surface, 40, 40, RED);
    // One buffer, read anew at each commit: a pool a frame would hold a
    // descriptor a frame.
    let small = world.buffer(40, 40, GREEN);
    let done_before = world.told.done.len();
    let mut before = (0, [0, 0], 0);
    let mut times = Vec::new();
    for frame in 1..=frames {
        world.as_guest(&mut large, |world| {
            for (surface, buffer) in &layers {
                let _feedback = world.feedback(surface);
                commit_whole(surface, buffer);
            }
            world.connection.flush().expect("the window's commits sent");
            world.read_sent();
        });
        for (guest, window, buffer) in &mut apps {
            world.as_guest(guest, |world| {
                let _feedback = world.feedback(&window.surface);
                commit_sized(&window.surface, buffer, (1920, 1080));
                world.connection.flush().expect("the app's commit sent");
                world.read_sent();
            });
        }
        let _feedback = world.feedback(&person.surface);
        let _frame = person.surface.frame(&world.handle(), ());
        person.surface.attach(Some(&small), 0, 0);
        person.surface.damage_buffer(0, 0, 40, 40);
        person.surface.commit();
        world.until(
            |told| told.done.len() >= done_before + frame,
            "the person's frame",
        );
        if frame == from {
            before = (
                presented(&large.told.feedback),
                [0, 1].map(|app| presented(&apps[app].0.told.feedback)),
                presented(&world.told.feedback),
            );
        }
        if frame > from {
            times.extend(world.session.render_us());
        }
    }
    // What the last frames told.
    world.pump();
    world.as_guest(&mut large, World::read_sent);
    for (guest, ..) in &mut apps {
        world.as_guest(guest, World::read_sent);
    }
    WindowsShown {
        large: (presented(&large.told.feedback) - before.0) / 2,
        apps: [0, 1].map(|app| presented(&apps[app].0.told.feedback) - before.1[app]),
        person: presented(&world.told.feedback) - before.2,
        times,
    }
}

/// Verifies: M22.434 (the coordinator's ruling of 2026-12-30: deficit
/// round robin). Technique: scenario -- a window of two subsurfaces of
/// 3840x2160, 66 MB a tree, beside two apps of 1920x1080, 8 MB each, all
/// committing every frame, none the person's, on a stepped clock: an
/// allowance of 72.75 MB a frame, an equal share of 24.25 MB. Oracle:
/// specification (`desktop::reads`): the window is read once its credit
/// covers its 66 MB, every third frame, the apps in every frame but those,
/// and the person's window in every frame. The turn before read the apps
/// every frame and never the window.
#[test]
fn a_window_of_two_4k_subsurfaces_beside_two_1080p_apps_is_read_in_its_turn() {
    const FRAMES: usize = 12;
    let (screen, clock) = stepped_headless(1280, 1024, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let shown = subsurfaces_beside_apps(&mut world, FRAMES, 0);
    assert_eq!(shown.person, FRAMES);
    assert!(
        shown.large >= FRAMES / 3 - 1,
        "{:?} {:?}",
        shown.large,
        shown.apps
    );
    for app in shown.apps {
        assert!(
            app >= FRAMES - FRAMES / 3 - 1,
            "{:?} {:?}",
            shown.large,
            shown.apps
        );
    }
}

/// Verifies: M22.434 (the coordinator's ruling of 2026-12-30). Technique:
/// load -- the scenario above, 600 frames after 60 of warm-up, on the real
/// clock and the headless renderer. Oracle: observation: each holder's
/// windows shown, and the drawing times with the reads in them. Prints
/// them; asserts only that every frame was measured.
#[test]
#[ignore = "a measurement: run it with --ignored when what clients may make a frame read is in question, alone, in a release build"]
fn frames_of_a_window_of_two_4k_subsurfaces_beside_two_1080p_apps() {
    const WARM_UP: usize = 60;
    const FRAMES: usize = 600;
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 1280,
            height: 1024,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving(session);
    let shown = subsurfaces_beside_apps(&mut world, WARM_UP + FRAMES, WARM_UP);
    let [p50, p90, p99, most] = frame_times_said(&shown.times);
    println!(
        "renderer {:?}, a window of two 3840x2160 subsurfaces beside two 1920x1080 apps, \
         {FRAMES} frames: its trees shown {}, the apps' {:?}, the person's {}; drawing with \
         the reads in microseconds: p50 {p50}, p90 {p90}, p99 {p99}, max {most}",
        world.session.screen().renderer_name(),
        shown.large,
        shown.apps,
        shown.person,
    );
    assert_eq!(shown.times.len(), FRAMES);
}

/// What the person's focused window and the windows beside it showed.
struct Beside {
    /// The frames the focused window's tree was shown in.
    focus: usize,
    /// The most frames from one showing of a window beside it to its next,
    /// or from the first frame counted.
    longest: usize,
    /// The session's drawing times, the reads among them, in microseconds.
    times: Vec<i64>,
}

/// The person's window, focused, committing every frame a video's buffer
/// of 7680x4320 -- 133 MB, past a refresh's allowance at 60 Hz -- or, not
/// `video`, two subsurfaces of 3840x2160 -- 66 MB, past what the allowance
/// leaves a window of 3840x2160 beside it --, beside the windows of
/// `others` sandboxed instances, each committing a buffer of 3840x2160
/// every frame; every side of every buffer `side` times smaller -- 4 for a
/// sixteenth of the bytes, as on a clock of 960 Hz the allowance is a
/// sixteenth --, each shown at the same size; `frames` frames, those after
/// `from` counted.
fn focus_beside(
    world: &mut World<Headless>,
    (video, side): (bool, i32),
    others: usize,
    frames: usize,
    from: usize,
) -> Beside {
    let (large, scale) = ((3840 / side, 2160 / side), 16 / side);
    world.point(1279.0, 1023.0);
    let mut beside: Vec<(Guest, Window, wl_buffer::WlBuffer)> =
        ["a", "b", "c", "d", "e", "f", "g", "h"]
            .into_iter()
            .take(others)
            .map(|instance| {
                let (mut guest, mut windows) = sandboxed_windows(world, instance, 1);
                let buffer = world.as_guest(&mut guest, |world| {
                    world.buffer(large.0, large.1, 0xff22_3344)
                });
                (guest, windows.remove(0), buffer)
            })
            .collect();
    let person = world.window();
    // Started by the person, through the launcher: the focus goes to it.
    world.launch(&person.surface);
    world.show(&person.surface, 40, 40, RED);
    let layers: Vec<(wl_surface::WlSurface, wl_buffer::WlBuffer, (i32, i32))> = if video {
        vec![(
            person.surface.clone(),
            world.buffer(2 * large.0, 2 * large.1, 0xff11_2233),
            (2 * large.0, 2 * large.1),
        )]
    } else {
        (0..2)
            .map(|at| {
                let (surface, _role) = world.subsurface(&person.surface, at * 20, 0);
                surface.commit();
                (surface, world.buffer(large.0, large.1, 0xff11_2233), large)
            })
            .collect()
    };
    person.surface.commit();
    // Frames are waited for by a surface of no role, which no frame reads.
    let pacer = world.bare();
    let mut seen = vec![0; others];
    let mut last = vec![from; others];
    let (mut focus_before, mut longest, mut times) = (0, 0, Vec::new());
    for frame in 1..=frames {
        for (guest, window, buffer) in &mut beside {
            world.as_guest(guest, |world| {
                let _feedback = world.feedback(&window.surface);
                commit_scaled(&window.surface, buffer, large, scale);
                world.connection.flush().expect("the window's commit sent");
                world.read_sent();
            });
        }
        for (surface, buffer, size) in &layers {
            let _feedback = world.feedback(surface);
            commit_scaled(surface, buffer, *size, scale);
        }
        passed(world, &pacer);
        for ((guest, ..), (seen, last)) in beside.iter_mut().zip(seen.iter_mut().zip(&mut last)) {
            world.as_guest(guest, World::read_sent);
            let now = presented(&guest.told.feedback);
            if now > *seen {
                if frame > from {
                    longest = longest.max(frame - *last);
                    *last = frame;
                }
                *seen = now;
            }
        }
        if frame == from {
            focus_before = presented(&world.told.feedback);
        }
        if frame > from {
            times.extend(world.session.render_us());
        }
    }
    world.pump();
    longest = last
        .iter()
        .map(|last| frames + 1 - last)
        .fold(longest, usize::max);
    Beside {
        focus: (presented(&world.told.feedback) - focus_before) / layers.len(),
        longest,
        times,
    }
}

/// [`focus_beside`] on a stepped clock at 960 Hz, `frames` frames: an
/// allowance of 4.54 MB a refresh, a sixteenth of 60 Hz's, and every
/// buffer a sixteenth -- the same arithmetic, a sixteenth of the copying.
fn focus_beside_stepped(video: bool, others: usize, frames: usize) -> Beside {
    let (screen, clock) = stepped_headless(1280, 1024, 960_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    focus_beside(&mut world, (video, 4), others, frames, 0)
}

/// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on the
/// person's focus: no window freezes for as long as another plays).
/// Technique: scenario -- the person's focused video of 7680x4320, 133 MB
/// a frame, past the allowance of 72.75 MB, beside one, two and eight
/// windows of 3840x2160, 33 MB each, all committing every frame -- on a
/// stepped clock at 960 Hz, every buffer and the allowance a sixteenth
/// ([`focus_beside_stepped`]). Oracle: specification (`desktop::reads`): the
/// focus yields the rounds one frame in thirty -- it is shown in all but
/// two of 61 frames, all but four of 121 --, and one or two windows beside
/// it are shown within 30 frames, eight, two a frame it yields, within
/// 120. The turn before showed the video every frame and the windows
/// beside it never.
#[test]
fn a_focused_video_yields_the_windows_beside_it_one_frame_in_thirty() {
    for (others, frames, within) in [(1, 61, 30), (2, 61, 30), (8, 121, 120)] {
        let shown = focus_beside_stepped(true, others, frames);
        assert!(
            (frames - frames / 30 - 1..=frames - frames / 30 + 1).contains(&shown.focus)
                && shown.longest <= within + 1,
            "beside {others}: the video shown in {} of {frames}, the longest wait {}",
            shown.focus,
            shown.longest,
        );
    }
}

/// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on the
/// person's focus). Technique: scenario -- the person's focused window of
/// two subsurfaces of 3840x2160, 66 MB a frame, which leaves 6.4 MB of the
/// allowance, beside one, two and eight windows of 3840x2160, all
/// committing every frame -- on a stepped clock at 960 Hz, every buffer and
/// the allowance a sixteenth. Oracle:
/// specification (`desktop::reads`): as beside a video -- the focus yields
/// one frame in thirty, the windows beside it are shown within 30 frames,
/// eight within 120. The turn before showed them never.
#[test]
fn a_focused_window_of_two_4k_subsurfaces_yields_the_windows_beside_it_one_frame_in_thirty() {
    for (others, frames, within) in [(1, 61, 30), (2, 61, 30), (8, 121, 120)] {
        let shown = focus_beside_stepped(false, others, frames);
        assert!(
            (frames - frames / 30 - 1..=frames - frames / 30 + 1).contains(&shown.focus)
                && shown.longest <= within + 1,
            "beside {others}: the window shown in {} of {frames}, the longest wait {}",
            shown.focus,
            shown.longest,
        );
    }
}

/// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on a change of
/// the focus). Technique: state transition -- a window of 3840x2160
/// waiting beside the person's focused video of 7680x4320, both committing
/// every frame, the window read only in the frames the video yields; then
/// a click on the window moves the focus to it -- on a stepped clock at 960
/// Hz, every buffer and the allowance a sixteenth
/// ([`focus_beside_stepped`]). Oracle: specification (`desktop::reads`):
/// the window that takes the focus is read first from the next frame on,
/// whatever its credit or what it owed: shown in every frame after the
/// click but the first.
#[test]
fn a_click_moves_the_focus_from_a_video_to_a_waiting_window_read_from_the_next_frame() {
    const BTN_LEFT: u32 = 0x110;
    const CLICK: usize = 34;
    const FRAMES: usize = 40;
    let (screen, clock) = stepped_headless(1280, 1024, 960_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world.point(1279.0, 1023.0);
    // The waiting window: 960x540, a sixteenth of 3840x2160, shown whole.
    let window = world.window();
    world.show(&window.surface, 960, 540, GREEN);
    let picture = world.buffer(960, 540, GREEN);
    let (x, y) = location(&world, &window).expect("the window placed");
    // The video: 1920x1080, a sixteenth of 7680x4320, shown at 480x270
    // and focused, as the window shown last.
    let (mut player, videos) = sandboxed_windows(&mut world, "video", 1);
    let video = world.as_guest(&mut player, |world| world.buffer(1920, 1080, RED));
    // Started by the person, through the launcher, whose token the player
    // hands on: a window gains the focus by the person's act alone.
    let token = world.launch_token().expect("the launcher's token");
    world.as_guest(&mut player, |world| {
        let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
        activation.activate(common::wire(&token), &videos[0].surface);
        world.connection.flush().expect("the activation sent");
        world.read_sent();
    });
    let pacer = world.bare();
    let mut shown = Vec::new();
    let mut seen = 0;
    for frame in 1..=FRAMES {
        if frame == CLICK {
            world.point(f64::from(x + 10), f64::from(y + 10));
            world.button(BTN_LEFT, true);
            world.button(BTN_LEFT, false);
        }
        world.as_guest(&mut player, |world| {
            commit_scaled(&videos[0].surface, &video, (1920, 1080), 4);
            world.connection.flush().expect("the video's frame sent");
            world.read_sent();
        });
        let _feedback = world.feedback(&window.surface);
        commit_scaled(&window.surface, &picture, (960, 540), 1);
        passed(&mut world, &pacer);
        let now = presented(&world.told.feedback);
        if now > seen {
            shown.push(frame);
            seen = now;
        }
    }
    world.pump();
    let before: Vec<usize> = shown
        .iter()
        .copied()
        .filter(|frame| *frame < CLICK)
        .collect();
    assert!(
        before.len() <= 2,
        "the window waited beside the video: {shown:?}"
    );
    for frame in CLICK + 1..=FRAMES {
        assert!(shown.contains(&frame), "{frame} of {shown:?}");
    }
}

/// Measures, on the real clock, what the person's focused video of
/// 7680x4320 and focused window of two subsurfaces of 3840x2160 drop
/// beside one, two and eight windows of 3840x2160, and how long those
/// wait; printed for the record of M22.434.
#[test]
#[ignore = "a measurement: run it with --ignored when what clients may make a frame read is in question, alone, in a release build"]
fn frames_of_a_focused_video_and_window_beside_one_two_and_eight_windows() {
    const WARM_UP: usize = 60;
    const FRAMES: usize = 600;
    for video in [true, false] {
        for others in [1, 2, 8] {
            let screen = Headless::new(
                atomos_graphics::Size {
                    width: 1280,
                    height: 1024,
                },
                Scale::ONE,
                60_000,
                Monotonic,
            )
            .expect("a headless screen");
            let session = Session::new(screen, us(), None).expect("a session");
            let mut world = World::serving(session);
            let shown = focus_beside(&mut world, (video, 1), others, WARM_UP + FRAMES, WARM_UP);
            let [p50, p90, p99, most] = frame_times_said(&shown.times);
            println!(
                "renderer {:?}, the focus {} beside {others} window(s) of 3840x2160, {FRAMES} \
                 frames: the focus shown {}, missed {}; the longest wait beside it {} frames; \
                 drawing with the reads in microseconds: p50 {p50}, p90 {p90}, p99 {p99}, max \
                 {most}",
                world.session.screen().renderer_name(),
                if video {
                    "a video of 7680x4320"
                } else {
                    "a window of two 3840x2160 subsurfaces"
                },
                shown.focus,
                FRAMES.saturating_sub(shown.focus),
                shown.longest,
            );
            assert_eq!(shown.times.len(), FRAMES);
        }
    }
}

/// What the session said of windows' first presentations since it was last
/// asked, each line whole.
fn first_presented(world: &mut World) -> Vec<String> {
    world.session.take_presented()
}

/// Verifies: M22.32 (desktop-quality SP-5: an app's start ends at the
/// first `wl_callback.done` of its first buffer, read from the compositor's
/// own record). Technique: state transition -- a window shown the first
/// time, drawn again, hidden and shown again, and a second window without
/// an ID; partition -- a part of the shell's, never an application's.
/// Oracle: specification -- one line an application's window, said at the
/// presentation that answers its first frame callback, at that answer's
/// time, naming the process its client is and the ID it gave
/// (`session::first_presentation`).
#[test]
fn an_application_s_window_is_said_once_at_its_first_presentation() {
    let mut world = World::new(60_000);
    let first = world.window();
    first
        .toplevel
        .set_app_id(common::wire("org.example.Started"));
    world.show(&first.surface, 100, 80, RED);
    let answered = *world
        .told
        .done
        .last()
        .expect("its first frame callback answered");
    // Said to the journal as its message, at its information priority, as
    // the program says the session's entries; no debug detail is on, so
    // nothing goes to the detail's journal.
    let mut journal = Vec::new();
    world.session.say_said(
        &mut |entry: &Entry<'_>| journal.push(common::entry_named(entry)),
        &mut std::io::sink(),
    );
    let said: Vec<String> = journal
        .into_iter()
        .filter(|(_, message, _)| *message == COMPOSITOR_WINDOW_FIRST_PRESENTED.name)
        .map(|(priority, _, line)| {
            assert_eq!(priority, Priority::Info, "{line}");
            line
        })
        .collect();
    let prefix = format!(
        "a window was first presented: process {}, application org.example.Started, at ",
        std::process::id()
    );
    assert_eq!(said.len(), 1, "{said:?}");
    let (at, spent) = said[0]
        .strip_prefix(&prefix)
        .and_then(|rest| rest.strip_suffix(" us of its processor time"))
        .and_then(|rest| rest.split_once(" us, after "))
        .unwrap_or_else(|| panic!("{said:?}"));
    let at: i64 = at.parse().unwrap_or_else(|_| panic!("{said:?}"));
    let spent: i64 = spent.parse().unwrap_or_else(|_| panic!("{said:?}"));
    // The time of the presentation that answered the callback: the
    // callback's, in wrapping milliseconds, is the same moment.
    assert_eq!(
        u32::try_from((at / 1000) & 0xffff_ffff).ok(),
        Some(answered),
        "{said:?}"
    );
    assert!(spent > 0, "{said:?}");
    // Drawn again, and hidden and shown again, it is said no more.
    world.show(&first.surface, 100, 80, GREEN);
    hidden(&mut world, &first);
    shown_again(&mut world, &first, 100, 80, RED);
    assert_eq!(first_presented(&mut world), Vec::<String>::new());
    // A part of the shell -- the top bar -- shown the first time is no
    // application's window: it is never said of.
    let mut panel = world.shell(ShellRole::Panel);
    world.as_guest(&mut panel, |world| {
        let bar = world.window();
        world.show(&bar.surface, 320, 24, BLUE);
    });
    assert!(
        world
            .session
            .desktop()
            .windows()
            .iter()
            .any(|window| window.part.is_some() && window.location.is_some()),
        "the bar shown"
    );
    assert_eq!(first_presented(&mut world), Vec::<String>::new());
    // Another window is said of in its turn, without an ID it gave.
    let _second = world.shown(100, 80, BLUE);
    let said = first_presented(&mut world);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains(", application unnamed, at "), "{said:?}");
}

/// The requests a client can make the compositor work longest for in one
/// read, as measured on a build VM (the porting record's F-14): an opaque
/// region of [`quota::REGION_RECTANGLES`] set and committed, and another
/// set and committed, so that each commit cuts the whole region anew -- 40
/// bytes a pair.
const COSTLIEST_PAIR: usize = 40;

/// Rounds of two reads of the costliest requests: more than a holder
/// takes to pass its window where the compositor has a processor's time --
/// five reads in a build for release, fewer in one for tests.
const COSTLIEST_ROUNDS: usize = 8;

/// Verifies: R22.33 (F-14: what bounds one dispatch). Technique: boundary
/// -- a client that fills every read with the costliest requests it can
/// send, two reads at a time. Oracle: specification -- one dispatch reads
/// it once (`atomos_wayland_server::bounds::READS`), so that two reads
/// take two dispatches, the client ready after the first, each of a
/// read's requests at most. Counted by dispatches, never by time: the
/// window it passes is counted on the clock, so that where it is ended --
/// as it is, in a build for tests, in the first rounds -- its line names
/// the commits, no more of them handled than the dispatches read.
#[test]
fn a_client_filling_its_reads_with_the_costliest_requests_is_read_once_a_dispatch() {
    let mut world = World::new(60_000);
    let window = world.shown(64, 48, BLUE);
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let handle = world.handle();
    let regions: Vec<_> = (0..2)
        .map(|shift| {
            let region = compositor.create_region(&handle, ());
            for index in 0..i32::try_from(quota::REGION_RECTANGLES).expect("a count") {
                region.add((index % 32) * 2 + shift, (index / 32) * 2 + shift, 1, 1);
            }
            region
        })
        .collect();
    world.pump();
    let commits = INCOMING_BYTES / COSTLIEST_PAIR * 2;
    let mut dispatches = 0;
    for _ in 0..COSTLIEST_ROUNDS {
        for _ in 0..commits {
            for region in &regions {
                window.surface.set_opaque_region(Some(region));
                window.surface.commit();
            }
        }
        world.connection.flush().expect("two reads written");
        // The first read leaves the second's requests in the socket, the
        // client ready; the second takes the rest.
        for ready in [true, false] {
            let now_us = world.now_us();
            world.session.dispatch_clients(now_us).expect("dispatched");
            dispatches += 1;
            let ended = world.session.take_dropped();
            if !ended.is_empty() {
                return ended_for_its_commits(&ended, dispatches * commits);
            }
            assert_eq!(world.session.clients_ready().expect("polled"), ready);
        }
    }
}

/// `ended` is one client ended by its holder's window, its line naming
/// its commits, no more than `read` of them handled.
fn ended_for_its_commits(ended: &[atomos_wayland::clients::Dropped], read: usize) {
    let [ended] = ended else {
        panic!("one client ended: {ended:?}");
    };
    let line = ended.to_string();
    assert_eq!(ended.word(), "window", "{line}");
    let handled: usize = line
        .split_once(", wl_surface.commit took ")
        .and_then(|(_, rest)| {
            rest.split_once(" in ")?
                .1
                .split_once(" handled")?
                .0
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("the commits named the costliest: {line}"));
    assert!(handled <= read, "{handled} of {read}: {line}");
}

/// Verifies: decision 0256 §2 (what a reader acts on is a field of the
/// entry, never its words). Technique: the client makes regions past the
/// objects one may hold. Oracle: the entry's fields, this process and the
/// word of the bound it passed.
#[test]
fn a_client_past_its_objects_is_said_disconnected_with_its_process_and_its_bound_as_fields() {
    let mut world = World::new(60_000);
    let handle = world.handle();
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let mut regions = Vec::new();
    while !world.told.ended && regions.len() <= quota::OBJECTS {
        regions.extend((0..1024).map(|_| compositor.create_region(&handle, ())));
        world.pump();
    }
    world.until(|told| told.ended, "the client disconnected");
    let mut recording = atomos_journal::Recording::default();
    world.session.say_said(
        &mut |entry: &Entry<'_>| recording.record(entry),
        &mut std::io::sink(),
    );
    let [disconnected] = recording.of(&COMPOSITOR_CLIENT_DISCONNECTED)[..] else {
        panic!("one disconnection: {:?}", recording.entries);
    };
    assert_eq!(
        disconnected.fields,
        [
            (BOUND.word().to_owned(), "objects".to_owned()),
            (CLIENT_PID.word().to_owned(), std::process::id().to_string())
        ]
    );
}
