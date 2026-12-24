// SPDX-License-Identifier: GPL-3.0-or-later

//! The session lock (`ext_session_lock_v1`) as the compositor keeps it:
//! once a lock is accepted nothing but its lock surfaces is drawn or takes
//! input -- no window, no pointer grab, no binding but the virtual
//! terminals' -- until it unlocks; a lock whose client dies leaves the
//! session locked; and a second lock is refused while one holds it.

mod common;

use atomos_compositor::desktop::Mode;
use atomos_journal::Priority;
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_v1::ExtSessionLockV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::protocol::{wl_keyboard, wl_pointer, wl_seat};

use common::desktop::{active, held};
use common::world::{
    Guest, World, background, drawn, heard_by, id, near, passed, surface_location,
};

const KEY_ESC: u32 = 1;
const KEY_TAB: u32 = 15;
const KEY_LEFTCTRL: u32 = 29;
const KEY_A: u32 = 30;
const KEY_GRAVE: u32 = 41;
const KEY_LEFTALT: u32 = 56;
const KEY_F2: u32 = 60;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;

/// The colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// The lock client: its connection, its seat's objects, and its lock.
struct Locker {
    guest: Guest,
    _seat: (
        wl_seat::WlSeat,
        wl_keyboard::WlKeyboard,
        wl_pointer::WlPointer,
    ),
    lock: ExtSessionLockV1,
}

/// A lock client, its seat bound, that asked to lock the session; waits
/// until the session is locked.
fn lock_client(world: &mut World) -> Locker {
    let mut guest = world.shell(ShellRole::Lock);
    let (seat, lock) = world.as_guest(&mut guest, |world| {
        let seat = world.seat();
        world.told.take_heard();
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock accepted");
        (seat, lock)
    });
    Locker {
        guest,
        _seat: seat,
        lock,
    }
}

/// A lock surface of `locker`'s lock shown in blue, once the lock was told
/// `locked`.
fn lock_screen(world: &mut World, locker: &mut Locker) -> WlSurface {
    let lock = locker.lock.clone();
    world.as_guest(&mut locker.guest, |world| {
        let surface = world.lock_surface(&lock, BLUE);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        surface
    })
}

#[test]
fn a_lock_hides_every_window_and_only_its_surface_shows_and_takes_input() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    world.point(160.0, 120.0);
    world.told.take_heard();
    let mut locker = lock_client(&mut world);
    // Locked before a lock surface shows: the background alone, the
    // window neither drawn nor told of the pointer or the keyboard, nor
    // answered its frame callback: nobody sees it.
    // Away from the pointer, whose image is drawn over everything.
    passed(&mut world, &window.surface);
    assert_eq!(world.session.desktop().unexposed_callbacks(), 1);
    assert!(near(world.pixel(120, 90), background()));
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard leave {}", id(&window.surface))),
        "{heard:?}"
    );
    assert!(
        heard.contains(&format!("pointer leave {}", id(&window.surface))),
        "{heard:?}"
    );
    // The lock surface shows over the whole output, and has the keyboard
    // and the pointer.
    let surface = lock_screen(&mut world, &mut locker);
    assert!(!world.session.desktop().awaits_lock_frame());
    assert_eq!(world.pixel(120, 90), BLUE_READ);
    assert_eq!(world.pixel(0, 0), BLUE_READ);
    world.point(161.0, 121.0);
    world.tap(KEY_A);
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&surface))),
        "{heard:?}"
    );
    assert!(heard.contains(&"key 30 pressed".to_owned()), "{heard:?}");
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with(&format!("pointer enter {} ", id(&surface)))),
        "{heard:?}"
    );
    // The window hears nothing of either.
    world.pump();
    assert_eq!(world.told.take_heard(), Vec::<String>::new());
}

#[test]
fn an_unlock_shows_the_windows_again_and_gives_them_the_keyboard() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    world.told.take_heard();
    let lock = locker.lock.clone();
    world.as_guest(&mut locker.guest, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&window.surface))),
        "{heard:?}"
    );
}

#[test]
fn a_lock_whose_client_dies_leaves_the_session_locked_until_another_lock_unlocks_it() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    drop(locker);
    // Gone: the session stays locked, nothing shown but the background.
    let started = std::time::Instant::now();
    loop {
        passed(&mut world, &window.surface);
        if near(world.pixel(160, 120), background()) {
            break;
        }
        assert!(
            started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
            "the lock surface never went"
        );
    }
    assert!(world.session.desktop().is_locked());
    assert!(!world.session.desktop().awaits_lock_frame());
    // A lock client started again takes over, and may unlock.
    let mut again = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut again);
    assert_eq!(world.pixel(160, 120), BLUE_READ);
    let lock = again.lock.clone();
    world.as_guest(&mut again.guest, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
}

#[test]
fn a_second_lock_is_refused_while_one_holds_the_session() {
    let mut world = World::new(60_000);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    let mut second = world.shell(ShellRole::Lock);
    world.as_guest(&mut second, |world| {
        let _lock = world.lock();
        world.until(|told| told.lock == ["finished"], "the second lock refused");
    });
    assert!(world.session.desktop().is_locked());
    assert_eq!(world.pixel(160, 120), BLUE_READ);
}

#[test]
fn while_locked_no_binding_but_the_virtual_terminals_is_taken() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _first = world.shown(200, 160, RED);
    let second = world.shown(100, 80, GREEN);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    heard_by(&mut world, &mut locker.guest);
    // Alt+Tab, Alt+the key above Tab and Alt+Escape reach the lock
    // surface as keys: no switcher, no window focused.
    world.key(KEY_LEFTALT, true);
    for key in [KEY_TAB, KEY_GRAVE, KEY_ESC] {
        world.tap(key);
        assert!(!world.session.input_state().is_switching(), "{key}");
    }
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&second.surface)));
    let heard = heard_by(&mut world, &mut locker.guest);
    for key in [KEY_TAB, KEY_GRAVE, KEY_ESC] {
        assert!(heard.contains(&format!("key {key} pressed")), "{heard:?}");
    }
    assert!(!heard.iter().any(|line| line.starts_with("keyboard leave")));
    // Control+Alt+F2 still switches the virtual terminal.
    world.session.take_said();
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F2);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    assert!(world.session.take_said().contains(&(
        Priority::Info,
        "no switch to virtual terminal 2: the session has no console".to_owned()
    )));
}

#[test]
fn a_switch_under_way_when_the_session_locks_is_cancelled_by_the_next_key() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _first = world.shown(200, 160, RED);
    let second = world.shown(100, 80, GREEN);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    assert!(world.session.input_state().is_switching());
    let mut locker = lock_client(&mut world);
    let surface = lock_screen(&mut world, &mut locker);
    // The switcher holds the keyboard: the lock surface has it not yet.
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(
        !heard.iter().any(|line| line.starts_with("keyboard enter")),
        "{heard:?}"
    );
    // The next key cancels the choice: the keyboard goes to the lock
    // surface, which hears the key, and no window is focused when Alt is
    // let go.
    world.tap(KEY_TAB);
    assert!(!world.session.input_state().is_switching());
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&second.surface)));
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with(&format!("keyboard enter {} ", id(&surface)))),
        "{heard:?}"
    );
    assert!(heard.contains(&"key 15 pressed".to_owned()), "{heard:?}");
    assert!(heard.contains(&"key 56 released".to_owned()), "{heard:?}");
    // Nothing previewed is drawn: the lock surface covers the output.
    assert_eq!(world.pixel(160, 120), BLUE_READ);
}

#[test]
fn a_lock_ends_a_window_s_implicit_grab_and_buttons_held_across_it_reach_no_one() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    world.point(160.0, 120.0);
    world.button(BTN_LEFT, true);
    world.told.take_heard();
    let mut locker = lock_client(&mut world);
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("pointer leave {}", id(&window.surface))),
        "{heard:?}"
    );
    let surface = lock_screen(&mut world, &mut locker);
    let mut lock_heard = heard_by(&mut world, &mut locker.guest);
    // The button held across the lock, another pressed and both let go:
    // neither the window behind the lock nor the lock surface hears of
    // them.
    world.point(170.0, 125.0);
    world.button(BTN_RIGHT, true);
    world.button(BTN_RIGHT, false);
    world.button(BTN_LEFT, false);
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        !heard
            .iter()
            .any(|line| line.starts_with("motion") || line.starts_with("button")),
        "{heard:?}"
    );
    lock_heard.extend(heard_by(&mut world, &mut locker.guest));
    assert!(
        !lock_heard.iter().any(|line| line.starts_with("button")),
        "{lock_heard:?}"
    );
    // The pointer is the lock surface's once it shows, and once the last
    // button is let go its clicks reach it.
    assert!(
        lock_heard
            .iter()
            .any(|line| line.starts_with(&format!("pointer enter {} ", id(&surface)))),
        "{lock_heard:?}"
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(
        heard.contains(&"button 272 pressed".to_owned())
            && heard.contains(&"button 272 released".to_owned()),
        "{heard:?}"
    );
    world.pump();
    assert_eq!(world.told.take_heard(), Vec::<String>::new());
}

#[test]
fn a_lock_ends_a_move_with_super_under_way() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    assert_eq!(surface_location(&world, &window.surface), Some((110, 80)));
    world.point(120.0, 90.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(130.0, 100.0);
    assert_eq!(surface_location(&world, &window.surface), Some((120, 90)));
    let _locker = lock_client(&mut world);
    world.point(150.0, 120.0);
    assert_eq!(
        surface_location(&world, &window.surface),
        Some((120, 90)),
        "the move ended with the lock"
    );
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(surface_location(&world, &window.surface), Some((120, 90)));
}

#[test]
fn a_press_from_before_the_lock_grants_no_move_after_it() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, RED);
    world.point(160.0, 120.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    let _locker = lock_client(&mut world);
    // The button is still held, the press its client's last: refused.
    window.toplevel.move_(&seat, serial);
    world.pump();
    world.point(180.0, 140.0);
    assert_eq!(surface_location(&world, &window.surface), Some((110, 80)));
    world.button(BTN_LEFT, false);
}

#[test]
fn a_lock_ends_a_drag_to_an_edge_and_the_window_is_not_tiled() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    world.point(150.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(2.0, 100.0);
    assert!(world.session.desktop().snap().is_some());
    let before = world.told.toplevel.len();
    let _locker = lock_client(&mut world);
    assert_eq!(world.session.desktop().snap(), None);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    world.pump();
    // Let go after the lock, nothing is tiled: no configure of a half.
    assert!(
        world
            .told
            .toplevel
            .iter()
            .skip(before)
            .all(|(width, height, _)| (*width, *height) != (160, 240)),
        "{:?}",
        world.told.toplevel
    );
    assert_eq!(held(&world, &window).mode, Mode::Floating);
}

#[test]
fn a_lock_ends_a_resize_and_its_window_is_told_it_no_longer_resizes() {
    /// `xdg_toplevel.state.resizing`.
    const RESIZING: u32 = 3;
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, RED);
    world.point(111.0, 100.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window
        .toplevel
        .resize(&seat, serial, xdg_toplevel::ResizeEdge::TopLeft);
    world.pump();
    let before = world.told.toplevel.len();
    world.point(91.0, 90.0);
    world.until(
        |told| told.toplevel.len() > before,
        "the resize's configure",
    );
    let states = |world: &World| {
        let (_, _, states) = world.told.toplevel.last().expect("a configure");
        states
            .as_chunks::<4>()
            .0
            .iter()
            .map(|state| u32::from_ne_bytes(*state))
            .collect::<Vec<u32>>()
    };
    assert!(states(&world).contains(&RESIZING));
    let before = world.told.toplevel.len();
    let _locker = lock_client(&mut world);
    world.until(|told| told.toplevel.len() > before, "the resize ended");
    assert!(!states(&world).contains(&RESIZING), "{:?}", states(&world));
    // The button let go after the lock resizes nothing more.
    world.point(51.0, 50.0);
    world.button(BTN_LEFT, false);
    world.pump();
    assert!(
        world
            .told
            .toplevel
            .iter()
            .skip(before)
            .all(|(width, height, _)| (*width, *height) != (160, 130)),
        "{:?}",
        world.told.toplevel
    );
}

#[test]
fn while_locked_the_overview_is_left_and_not_opened_again() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _window = world.shown(100, 80, RED);
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    let mut locker = lock_client(&mut world);
    assert!(!world.session.desktop().is_overview_shown());
    let _surface = lock_screen(&mut world, &mut locker);
    // Neither the Super key nor the shell opens it while locked.
    world.tap(KEY_LEFTMETA);
    assert!(!world.session.desktop().is_overview_shown());
    world.session.desktop_mut().set_overview(true);
    assert!(!world.session.desktop().is_overview_shown());
    assert!(near(world.pixel(5, 5), BLUE_READ));
}
