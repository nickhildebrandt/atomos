// SPDX-License-Identifier: GPL-3.0-or-later

//! Captures and the trusted surfaces (roadmap M22.83; rulebook R22.36 and
//! R22.37; decision 0297), held against the session's own capture: every
//! surface of a trusted role -- its windows, its cursor surface -- left out
//! of every picture, what lies beneath showing in its place, while the
//! person sees it as ever; no capture asked while the session is locked;
//! and nothing of the session delivered once it has locked, though the
//! capture was taken before (the security list's L13). The protected
//! dialog's own cases, which need the login daemon played, are in
//! `prompt.rs`.

mod common;

use std::sync::mpsc;

use atomos_compositor::capture::{self, Asked, Delivery, Shown, Taken};
use atomos_compositor::desktop::{ANIMATION_US, Drawn};
use atomos_compositor::headless::Headless;
use atomos_compositor::paint;
use atomos_compositor::scene::Content;
use atomos_compositor::session::Session;
use atomos_display_scale::Scale;
use atomos_graphics::Ticket;
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_v1::ExtSessionLockV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::{xdg_positioner, xdg_wm_base};
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource as _;
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};

use common::captures::{SCREEN, capture_refused, delivered, drawn_by, pixel_of, taken_picture};
use common::desktop::settled;
use common::world::{Guest, Window, World, drawn};

const BTN_LEFT: u32 = 0x110;
const KEY_LEFTMETA: u32 = 125;

/// The colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// The whole screen, without the pointer.
const WHOLE: Asked = Asked {
    area: None,
    cursor: false,
};

/// The middle of the screen: the middle of every window the tests show
/// smaller than it, each centred in the work area as it first shows.
const MIDDLE: (u32, u32) = (160, 120);

/// A client served in `role`, or a public one for none.
fn served_as(world: &mut World, role: Option<ShellRole>) -> Guest {
    match role {
        Some(role) => world.shell(role),
        None => world.guest(),
    }
}

/// Verifies: REQ-COMPOSITOR-5. Technique: partition. Oracle: specification.
///
/// Roadmap M22.83: every surface of a trusted role is left out of every
/// picture, its area drawn as what lies beneath; decision 0219 point 7:
/// left out of the capture's paint alone, never out of what the person
/// sees.
/// Partition of the clients whose windows are placed as any program's: a
/// public client, and the shell's roles of no part of their own -- the
/// launcher, the input method (kept), the lock screen and the login screen
/// (trusted: left out). Each window lies over another client's, so what
/// lies beneath it is known.
#[test]
fn a_window_of_a_trusted_role_is_left_out_of_a_picture_and_what_lies_beneath_it_shows() {
    for (role, beneath) in [
        (None, false),
        (Some(ShellRole::Launcher), false),
        (Some(ShellRole::InputMethod), false),
        (Some(ShellRole::Lock), true),
        (Some(ShellRole::Greeter), true),
    ] {
        let mut world = World::new(60_000);
        let _beneath = world.shown(320, 240, GREEN);
        let mut above = served_as(&mut world, role);
        let _window = world.as_guest(&mut above, |world| world.shown(100, 80, RED));
        assert_eq!(world.pixel(MIDDLE.0, MIDDLE.1), RED_READ, "{role:?}: seen");
        let now = world.now_us();
        let picture = taken_picture(&mut world, WHOLE, now);
        let expected = if beneath { GREEN_READ } else { RED_READ };
        assert_eq!(
            pixel_of(&picture, MIDDLE.0, MIDDLE.1),
            expected,
            "{role:?}: pictured"
        );
        // Beside it, what lies beneath it either way.
        assert_eq!(pixel_of(&picture, 2, 230), GREEN_READ, "{role:?}");
    }
}

/// Verifies: REQ-COMPOSITOR-5. Technique: partition. Oracle: specification.
///
/// Roadmap M22.83: a surface of a trusted role is left out of every
/// picture, a cursor surface its client set among them; a picture asked
/// with the pointer holds a public client's.
/// Partition of the cursor surface's client: a public client (in the
/// picture) and the lock screen's (left out, and its window with it, what
/// lies beneath at the pointer).
#[test]
fn a_cursor_surface_of_a_trusted_role_is_left_out_of_a_picture_with_the_pointer() {
    for (role, pictured) in [(None, BLUE_READ), (Some(ShellRole::Lock), GREEN_READ)] {
        let mut world = World::new(60_000);
        let _beneath = world.shown(320, 240, GREEN);
        let mut above = served_as(&mut world, role);
        world.as_guest(&mut above, |world| {
            let (_seat, _keyboard, pointer) = world.seat();
            let _window = world.shown(100, 80, RED);
            world.point(f64::from(MIDDLE.0), f64::from(MIDDLE.1));
            world.until(|told| told.entered.is_some(), "the pointer entered");
            let serial = world.told.entered.expect("a serial");
            let cursor = world.bare();
            let image = world.buffer(4, 6, BLUE);
            cursor.attach(Some(&image), 0, 0);
            cursor.damage_buffer(0, 0, 4, 6);
            cursor.commit();
            pointer.set_cursor(serial, Some(&cursor), 0, 0);
            world.pump();
            std::mem::forget((pointer, cursor));
        });
        world.until_session(
            |session| session.desktop().cursor(Scale::ONE).is_some(),
            "the cursor surface shown",
        );
        assert_eq!(world.pixel(MIDDLE.0, MIDDLE.1), BLUE_READ, "{role:?}: seen");
        let now = world.now_us();
        let picture = taken_picture(
            &mut world,
            Asked {
                area: None,
                cursor: true,
            },
            now,
        );
        assert_eq!(
            pixel_of(&picture, MIDDLE.0, MIDDLE.1),
            pictured,
            "{role:?}: pictured"
        );
    }
}

/// A kind of surface a client shows beside its window.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A subsurface of the window.
    Subsurface,
    /// A popup of the window.
    Popup,
    /// The icon of a drag started from the window.
    DragIcon,
}

/// Shows a surface of `kind` beside `window`, of `world`'s client, in
/// `pixel`, and says a point of the screen inside it: a subsurface 20 x 20
/// at the window's 10, 10; a popup 30 x 20 at its 150, 100; a drag's icon
/// 8 x 8 at the pointer, pressed on the window at 100, 120. The window, 200
/// x 160, is centred at 60, 40.
fn shown_beside(world: &mut World, window: &Window, kind: Kind, pixel: u32) -> (u32, u32) {
    let handle = world.handle();
    match kind {
        Kind::Subsurface => {
            let (surface, subsurface) = world.subsurface(&window.surface, 10, 10);
            // Its place in the parent's tree is the parent's state, which
            // the parent's commit applies and draws.
            world.committed(&surface, 20, 20, pixel);
            drawn(world, &window.surface);
            std::mem::forget((surface, subsurface));
            (80, 60)
        }
        Kind::Popup => {
            let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
            let positioner = wm_base.create_positioner(&handle, ());
            positioner.set_size(30, 20);
            positioner.set_anchor_rect(150, 100, 1, 1);
            positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
            positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
            let surface = world.bare();
            let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
            let popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
            world.told.configure = None;
            surface.commit();
            world.until(|told| told.configure.is_some(), "the popup's configure");
            let serial = world.told.configure.take().expect("a serial");
            xdg_surface.ack_configure(serial);
            world.show(&surface, 30, 20, pixel);
            std::mem::forget((surface, xdg_surface, popup, positioner));
            (225, 150)
        }
        Kind::DragIcon => {
            let (seat, keyboard, pointer) = world.seat();
            let manager: WlDataDeviceManager = world.bind("wl_data_device_manager", 3);
            let device = manager.get_data_device(&seat, &handle, ());
            world.point(100.0, 120.0);
            world.button(BTN_LEFT, true);
            let serial = world.told.pressed.expect("the press's serial");
            let source = manager.create_data_source(&handle, ());
            source.offer("text/plain;charset=utf-8".to_owned());
            source.set_actions(DndAction::Copy);
            let icon = world.bare();
            device.start_drag(Some(&source), &window.surface, Some(&icon), serial);
            world.show(&icon, 8, 8, pixel);
            std::mem::forget((seat, keyboard, pointer, device, source, icon));
            (104, 124)
        }
    }
}

/// Verifies: REQ-COMPOSITOR-5. Technique: combinatorial. Oracle: specification.
///
/// Roadmap M22.83: every surface of a trusted role is left out of every
/// picture, its area drawn as what lies beneath.
/// Each kind of surface a client shows beside its window -- a subsurface,
/// a popup, a drag's icon -- by each of a public client (in the picture)
/// and the lock screen's role (left out with its window: what lies beneath
/// both, the other client's window, in its place).
#[test]
fn every_kind_of_surface_of_a_trusted_role_is_left_out_of_a_picture() {
    for kind in [Kind::Subsurface, Kind::Popup, Kind::DragIcon] {
        for (role, trusted) in [(None, false), (Some(ShellRole::Lock), true)] {
            let mut world = World::new(60_000);
            let _beneath = world.shown(320, 240, GREEN);
            let mut above = served_as(&mut world, role);
            let at = world.as_guest(&mut above, |world| {
                let window = world.shown(200, 160, RED);
                shown_beside(world, &window, kind, BLUE)
            });
            let now = world.now_us();
            let picture = taken_picture(&mut world, WHOLE, now);
            let (expected, window) = if trusted {
                (GREEN_READ, GREEN_READ)
            } else {
                (BLUE_READ, RED_READ)
            };
            assert_eq!(
                pixel_of(&picture, at.0, at.1),
                expected,
                "{kind:?} of {role:?}"
            );
            assert_eq!(pixel_of(&picture, 200, 180), window, "{kind:?} of {role:?}");
        }
    }
}

/// Verifies: REQ-COMPOSITOR-5. Technique: metamorphic. Oracle: invariant.
///
/// Noninterference with what the compositor draws for a window: a window
/// of the lock screen's role in the overview, highlighted under the
/// pointer, shows the person its close button; what a capture draws is the
/// same as before it was highlighted -- neither the window nor its close
/// button.
#[test]
fn a_trusted_window_s_close_button_in_the_overview_is_left_out_with_it() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let mut above = world.shell(ShellRole::Lock);
    let _window = world.as_guest(&mut above, |world| world.shown(100, 80, RED));
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    let settled = |session: &Session<Headless>| {
        let desktop = session.desktop();
        desktop.overview_progress() >= 1.0 && !desktop.is_damaged() && !desktop.is_animating()
    };
    world.until_session(settled, "the overview open");
    let seen = paint::windows(world.session.desktop(), &SCREEN).len();
    let before = drawn_by(&capture::elements(
        world.session.desktop(),
        &Shown::Screen,
        &SCREEN,
        false,
    ));
    let id = world.session.desktop().windows()[0]
        .toplevel
        .wl_surface()
        .id();
    let slot = world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("the window's slot");
    world.point(
        f64::from(slot.location.x) + f64::from(slot.size.width) / 2.0,
        f64::from(slot.location.y) + f64::from(slot.size.height) / 2.0,
    );
    world.until_session(settled, "the window lifted");
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&id));
    assert_eq!(
        paint::windows(world.session.desktop(), &SCREEN).len(),
        seen + 1,
        "the person sees its close button"
    );
    let after = drawn_by(&capture::elements(
        world.session.desktop(),
        &Shown::Screen,
        &SCREEN,
        false,
    ));
    assert_eq!(after, before);
}

/// How wide the shadow is that the lock screen's window of the test below
/// draws around its window geometry, in its buffer, as a client draws its
/// shadow and the outside of its rounded corners.
const SHADOW: i32 = 12;

/// The shadow's colour: black, a quarter opaque (ARGB8888, premultiplied).
const SHADOW_COLOUR: u32 = 0x4000_0000;

/// What the frame `world` showed last draws of the window whose root
/// surface is `id` -- every pixel of it the person sees, its shadow and
/// corners with it, is its buffer's, drawn by its texture -- held against
/// what a capture of that frame draws, the pointer asked for too: no
/// texture of the window is among it. How many of the window's textures
/// the person sees in that frame.
fn seen_and_left_out(world: &World, id: &ObjectId) -> usize {
    let desktop = world.session.desktop();
    let seen: Vec<_> = desktop
        .visible(SCREEN.area())
        .filter_map(|drawn| match drawn {
            Drawn::Texture {
                surface: Some(of),
                texture,
                ..
            } if of == *id => Some(std::ptr::from_ref(texture)),
            Drawn::Texture { .. } | Drawn::Fill { .. } => None,
        })
        .collect();
    for element in capture::elements(desktop, &Shown::Screen, &SCREEN, true).as_slice() {
        if let Content::Texture { texture, .. } = element.content {
            assert!(
                !seen.contains(&std::ptr::from_ref(texture)),
                "the window drawn by a capture of the frame at {} us",
                desktop.frame_time_us()
            );
        }
    }
    seen.len()
}

/// `world` stepped on frame by frame while anything moves or waits, for at
/// most ten passages' time, each frame held by [`seen_and_left_out`]: each
/// frame by how much of the window of `id` the person sees and how opaque
/// the overview draws it (1 where it does not).
fn frames_left_out(world: &mut World, id: &ObjectId) -> Vec<(usize, f64)> {
    let until_us = world.now_us() + 10 * ANIMATION_US;
    let mut last = world.session.desktop().frame_time_us();
    let mut frames = Vec::new();
    while world.now_us() < until_us
        && (world.session.desktop().is_animating() || world.session.desktop().deadline().is_some())
        && world.step()
    {
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        let opacity = desktop
            .overview_drawn(id)
            .map_or(1.0, |(_, opacity)| opacity);
        frames.push((seen_and_left_out(world, id), opacity));
    }
    frames
}

/// Verifies: REQ-COMPOSITOR-5. Technique: state-transition. Oracle: specification.
///
/// An animation frame is a frame (the coordinator, 2026-12-27): a window of
/// the lock screen's role whose buffer holds a shadow round its window
/// geometry -- as a client draws its shadow and the outside of its rounded
/// corners -- leaves no pixel of itself, its shadow or its corners in a
/// capture of any frame the person sees it in. States: as it first shows
/// (the shadow and the corner pictured as what lies beneath them); dragged
/// with Super, a frame a step; the overview's passage in; closed from the
/// overview, fading out, and, its client keeping it, fading back in to its
/// slot; the overview's passage out.
#[test]
fn no_frame_of_a_trusted_window_shown_moved_faded_or_closed_leaves_a_pixel_of_it_in_a_capture() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let _beneath = world.shown(320, 240, GREEN);
    let others: Vec<ObjectId> = world
        .session
        .desktop()
        .windows()
        .iter()
        .map(|window| window.toplevel.wl_surface().id())
        .collect();
    let mut above = world.shell(ShellRole::Lock);
    let (width, height) = (120, 100);
    let _window = world.as_guest(&mut above, |world| {
        let window = world.window();
        window
            .xdg_surface
            .set_window_geometry(SHADOW, SHADOW, width, height);
        let size = (width + 2 * SHADOW, height + 2 * SHADOW);
        let buffer = world.framed(size, SHADOW, SHADOW_COLOUR, RED);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, size.0, size.1);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the window drawn");
        window
    });
    let desktop = world.session.desktop();
    let held = desktop
        .windows()
        .iter()
        .find(|window| !others.contains(&window.toplevel.wl_surface().id()))
        .expect("the lock screen's window");
    let (id, number) = (held.toplevel.wl_surface().id(), held.number);
    let at = held.location.expect("placed");
    // As it first shows: the person sees it, its shadow and its corner over
    // the window beneath; the picture holds that window there.
    assert!(seen_and_left_out(&world, &id) > 0);
    let point = |dx: i32, dy: i32| {
        (
            u32::try_from(at.x + dx).expect("on the screen"),
            u32::try_from(at.y + dy).expect("on the screen"),
        )
    };
    let shadowed = [0, 0xbf, 0, 0xff];
    let now = world.now_us();
    let picture = taken_picture(&mut world, WHOLE, now);
    for (what, (x, y), seen) in [
        ("the window", point(width / 2, height / 2), RED_READ),
        ("its shadow", point(-SHADOW / 2, height / 2), shadowed),
        ("its corner", point(1 - SHADOW, 1 - SHADOW), shadowed),
    ] {
        let shown = world.pixel(x, y);
        assert!(
            shown.iter().zip(seen).all(|(a, b)| a.abs_diff(b) <= 1),
            "{what} seen: {shown:?}"
        );
        assert_eq!(pixel_of(&picture, x, y), GREEN_READ, "{what} pictured");
    }
    settled(&mut world);
    // Dragged with Super, a frame a step.
    let (x, y) = point(width / 2, height / 2);
    world.point(f64::from(x), f64::from(y));
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    for step in 1..=6_u32 {
        world.point(f64::from(x + 5 * step), f64::from(y + 3 * step));
        settled(&mut world);
        assert!(seen_and_left_out(&world, &id) > 0, "dragged, step {step}");
    }
    let moved = world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface().id() == id);
    assert_ne!(moved.and_then(|window| window.location), Some(at), "moved");
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    settled(&mut world);
    assert!(!world.session.desktop().is_overview_shown());
    // The overview's passage in, a frame at a time.
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    let passage = frames_left_out(&mut world, &id);
    assert!(passage.len() >= 3, "{passage:?}");
    assert!(passage.iter().all(|(seen, _)| *seen > 0), "{passage:?}");
    assert!(world.session.desktop().overview_progress() >= 1.0);
    // Closed from the overview, the pointer on no window: it fades out,
    // and, its client never taking it away, fades back in.
    world.point(1.0, 1.0);
    settled(&mut world);
    world.session.desktop_mut().close_window(number);
    let closing = frames_left_out(&mut world, &id);
    let fading = closing
        .iter()
        .filter(|(seen, opacity)| *seen > 0 && *opacity > 0.0 && *opacity < 1.0)
        .count();
    assert!(fading >= 3, "{closing:?}");
    assert!(world.session.desktop().overview_slot(&id).is_some(), "back");
    // The overview's passage out.
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    let passage = frames_left_out(&mut world, &id);
    assert!(passage.len() >= 3, "{passage:?}");
    assert!(world.session.desktop().overview_progress() <= 0.0);
}

/// A capture of `world`'s whole screen started at its clock's now, and
/// where its picture goes.
fn capture_started(world: &mut World) -> (Ticket, mpsc::Receiver<Taken>) {
    let (to, pictures) = mpsc::channel();
    let now = world.now_us();
    let ticket = world
        .session
        .capture(WHOLE, now, Delivery { to, wake: None })
        .expect("a capture started");
    (ticket, pictures)
}

/// What the capture of `ticket` delivered to `pictures`: no picture, and
/// why, or the size of the picture it should not have delivered.
fn refusal_of(
    world: &mut World,
    (ticket, pictures): &(Ticket, mpsc::Receiver<Taken>),
) -> Result<(u32, u32), String> {
    let (taken, picture) = delivered(world, pictures);
    assert_eq!(taken, *ticket);
    picture
        .map(|picture| (picture.width, picture.height))
        .map_err(|refused| atomos_error::said(&refused))
}

/// `locker`'s lock, asked anew: the session locks, and its lock surface
/// shows in blue once the lock is told `locked`.
fn locked(world: &mut World, locker: &mut Guest) -> ExtSessionLockV1 {
    world.as_guest(locker, |world| {
        world.told.lock.clear();
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
        let surface = world.lock_surface(&lock, BLUE);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        std::mem::forget(surface);
        lock
    })
}

/// `lock`, of `locker`, let go: the session unlocks.
fn unlocked(world: &mut World, locker: &mut Guest, lock: &ExtSessionLockV1) {
    world.as_guest(locker, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
}

/// Waits until the last capture's flash is drawn out: the next may be
/// taken.
fn flash_drawn_out(world: &mut World) {
    world.until_session(
        |session| session.desktop().flash().is_none() && !session.desktop().is_damaged(),
        "the last capture's flash drawn out",
    );
}

/// Verifies: REQ-COMPOSITOR-6, REQ-COMPOSITOR-7. Technique: state-transition. Oracle: specification.
///
/// Roadmap M22.83 ("no capture while the session is locked ..., refused
/// as such"), the security list's L13 (captures started before the lock
/// deliver no frame after it, and new ones are refused), M22.11 ("while
/// locked ... capture stops").
/// Every pair of transitions a capture under way meets: taken unlocked and
/// read back locked (no picture); taken unlocked, the session locked and
/// unlocked again, read back unlocked (no picture); asked locked
/// (refused); taken unlocked and read back unlocked (the picture, the
/// window in it). While locked, what a capture would draw holds nothing of
/// the lock screen.
#[test]
fn a_capture_under_way_as_the_session_locks_delivers_nothing_and_none_is_taken_while_locked() {
    let mut world = World::new(60_000);
    let _window = world.shown(100, 80, RED);
    let mut locker = world.shell(ShellRole::Lock);
    // Taken unlocked, read back locked.
    let under_way = capture_started(&mut world);
    let locks = world.session.desktop().locks();
    let lock = locked(&mut world, &mut locker);
    assert_eq!(world.session.desktop().locks(), locks + 1);
    assert_eq!(
        refusal_of(&mut world, &under_way),
        Err("the session locked since the capture was taken".to_owned())
    );
    // Asked locked: refused, and said why.
    assert_eq!(
        capture_refused(&mut world, WHOLE),
        Err("the session is locked".to_owned())
    );
    // The lock screen shown, the capture's flash over: what a capture
    // would draw is the background alone, its surface left out.
    flash_drawn_out(&mut world);
    assert_eq!(
        world.pixel(MIDDLE.0, MIDDLE.1),
        BLUE_READ,
        "the lock screen seen"
    );
    let elements = capture::elements(world.session.desktop(), &Shown::Screen, &SCREEN, true);
    assert_eq!(elements.as_slice().len(), 0, "{elements:?}");
    unlocked(&mut world, &mut locker, &lock);
    // Taken unlocked, the session locked and unlocked again before it is
    // read back.
    let under_way = capture_started(&mut world);
    let lock = locked(&mut world, &mut locker);
    unlocked(&mut world, &mut locker, &lock);
    assert!(!world.session.desktop().is_locked());
    assert_eq!(
        refusal_of(&mut world, &under_way),
        Err("the session locked since the capture was taken".to_owned())
    );
    // Taken and read back unlocked: the picture, the window in it.
    flash_drawn_out(&mut world);
    let now = world.now_us();
    let picture = taken_picture(&mut world, WHOLE, now);
    assert_eq!(pixel_of(&picture, MIDDLE.0, MIDDLE.1), RED_READ);
}
