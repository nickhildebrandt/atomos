// SPDX-License-Identifier: GPL-3.0-or-later

//! The session lock (`ext_session_lock_v1`) as the compositor keeps it:
//! once a lock is accepted nothing but its lock surfaces is drawn or takes
//! input -- no window, no pointer grab, no binding but the virtual
//! terminals' -- until it unlocks; a lock whose client dies leaves the
//! session locked; a second lock is refused while one holds it; and every
//! change is recorded in systemd's store, so that a compositor that comes
//! back to a session not known to be unlocked starts locked
//! (`atomos_compositor::lock_record`, the security review's S3). A window
//! of the lock's role, suspended in the dark, is shown again only as it
//! draws after its return, as the greeter's is.

mod common;

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixDatagram;

use atomos_compositor::desktop::Mode;
use atomos_compositor::input::Event;
use atomos_compositor::lock_record::{Handed, LOCKED, NAME, Record, UNLOCKED};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_INPUT_HELD_BACK, COMPOSITOR_LOCK_NOT_KEPT, COMPOSITOR_LOCK_RECORD_NOT_WRITTEN,
    COMPOSITOR_SWITCH_NOT_MADE,
};
use atomos_syscall::fs::SealFlags;
use atomos_syscall::net::RecvFlags;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel;

use common::desktop::{active, held};
use common::lock::{lock_client, lock_screen, unlock};
use common::record::holds;
use common::returns::{
    dark_until_suspended_and_lit, darkening_session, shown_full, withheld_until_it_draws,
};
use common::world::{World, background, drawn, heard_by, id, near, passed, surface_location};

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
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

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
    unlock(&mut world, &mut locker);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&window.surface))),
        "{heard:?}"
    );
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// R22.36 as amended 2026-12-29, at the desktop's lock: the session's own
/// unlock never ends a lock client's lock -- the session stays locked
/// until that lock unlocks (fail closed), and then unlocks. Breaker: the
/// session's unlock that releases whatever holds shows the window at the
/// first look.
#[test]
fn the_session_s_own_unlock_leaves_a_lock_client_s_lock_holding() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _window = world.shown(100, 80, RED);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    world.session.desktop_mut().lock_now();
    world.session.desktop_mut().unlock_now();
    world.pump();
    assert!(world.session.desktop().is_locked());
    assert!(world.session.desktop().lock_client_holds());
    assert_eq!(world.pixel(160, 120), BLUE_READ);
    unlock(&mut world, &mut locker);
    assert!(!world.session.desktop().is_locked());
}

#[test]
fn a_key_typed_for_a_window_before_the_lock_never_reaches_the_lock_screen() {
    // The seat's thread read A as it was typed for the window; the loop
    // takes it only after the session locked (atomos_compositor::input::
    // gate). Breaker: the same key typed after the lock reaches the lock
    // screen.
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let typed_us = world.now_us() - 1;
    let mut locker = lock_client(&mut world);
    let surface = lock_screen(&mut world, &mut locker);
    world.told.take_heard();
    let _said = world.session.take_said();
    for (time_us, pressed) in [(typed_us, true), (typed_us, false)] {
        world.input(Event::Key {
            time_us,
            code: KEY_A,
            pressed,
        });
    }
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&surface))),
        "{heard:?}"
    );
    assert!(
        !heard.iter().any(|line| line.starts_with("key ")),
        "{heard:?}"
    );
    assert!(world.session.take_said().contains(&(
        Priority::Info,
        &COMPOSITOR_INPUT_HELD_BACK,
        String::from("2 input event(s) made before the session locked were not handed on")
    )));
    world.tap(KEY_A);
    let heard = heard_by(&mut world, &mut locker.guest);
    assert!(heard.contains(&"key 30 pressed".to_owned()), "{heard:?}");
    world.pump();
    assert!(
        !world
            .told
            .take_heard()
            .iter()
            .any(|line| line.starts_with("key ")),
        "the window {} heard a key",
        id(&window.surface)
    );
}

#[test]
fn a_key_typed_into_the_lock_screen_before_the_unlock_never_reaches_the_window() {
    // The thread read A as it was typed into the lock screen; the loop
    // takes it only after the session unlocked. Breaker: the same key
    // typed after the unlock reaches the window.
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = world.shown(100, 80, RED);
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    let typed_us = world.now_us() - 1;
    unlock(&mut world, &mut locker);
    drawn(&mut world, &window.surface);
    world.told.take_heard();
    let _said = world.session.take_said();
    for (time_us, pressed) in [(typed_us, true), (typed_us, false)] {
        world.input(Event::Key {
            time_us,
            code: KEY_A,
            pressed,
        });
    }
    world.pump();
    assert!(
        !world
            .told
            .take_heard()
            .iter()
            .any(|line| line.starts_with("key ")),
        "the window heard a key typed into the lock screen"
    );
    assert!(world.session.take_said().contains(&(
        Priority::Info,
        &COMPOSITOR_INPUT_HELD_BACK,
        String::from("2 input event(s) made before the session unlocked were not handed on")
    )));
    world.tap(KEY_A);
    assert!(
        world
            .told
            .take_heard()
            .contains(&"key 30 pressed".to_owned())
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
    unlock(&mut world, &mut again);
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
    assert!(common::named(world.session.take_said()).contains(&(
        Priority::Info,
        COMPOSITOR_SWITCH_NOT_MADE.name,
        "no switch to virtual terminal 2: the session has no seat".to_owned()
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

// --- the lock kept across a restart ------------------------------------------

/// A socket of the test's own that systemd's notification socket is, in a
/// directory of the test's own -- the kit's (§5d rule 31), whose path is
/// short wherever it lies.
struct Systemd {
    socket: UnixDatagram,
    _directory: atomos_testkit::shallow::Directory,
    path: String,
}

impl Systemd {
    fn new() -> Self {
        let directory = atomos_testkit::shallow::directory("lock").expect("a directory");
        let path = directory.path().join("notify");
        let socket = UnixDatagram::bind(&path).expect("a socket to tell");
        Self {
            socket,
            path: path.to_str().expect("a path").to_owned(),
            _directory: directory,
        }
    }

    /// The record of a compositor handed `handed` back, kept in this store.
    fn record(&self, handed: Handed) -> Record {
        Record::kept(Some(&self.path), Some("1"), handed).expect("the record kept")
    }

    /// Every message told since the last call, each with the descriptor
    /// that came with it, if one did.
    fn told(&self) -> Vec<(String, Option<File>)> {
        let mut told = Vec::new();
        let mut buffer = [0; 256];
        while let Ok(mut received) =
            atomos_syscall::net::recvmsg(&self.socket, &mut buffer, RecvFlags::DONTWAIT)
        {
            assert!(
                received.descriptors.len() <= 1,
                "{:?}",
                received.descriptors
            );
            told.push((
                String::from_utf8_lossy(&buffer[..received.length]).into_owned(),
                received.descriptors.pop().map(File::from),
            ));
        }
        told
    }

    /// The one record stored since the last call: its file, as systemd
    /// holds it -- one byte, sealed against growing, shrinking and further
    /// seals.
    fn stored(&self) -> File {
        let mut told = self.told();
        assert_eq!(told.len(), 1, "{told:?}");
        let (message, file) = told.remove(0);
        assert_eq!(message, format!("FDSTORE=1\nFDNAME={NAME}"));
        let file = file.expect("a descriptor stored");
        assert_eq!(
            atomos_syscall::fs::fcntl_get_seals(&file).expect("its seals"),
            SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL
        );
        assert_eq!(file.metadata().expect("its size").len(), 1);
        file
    }
}

/// The record `file`, as systemd hands it back to the compositor it starts
/// next: the same file.
fn handed_back(file: &File) -> Handed {
    Handed::read(file.try_clone().expect("a copy"))
}

#[test]
fn a_first_start_stores_the_record_unlocked_and_each_change_is_written_before_it_shows() {
    // State transitions (S3): the first start of a unit's run stores the
    // record, unlocked, once; a lock writes it locked before it engages, an
    // unlock unlocked once released -- each a write to the file systemd
    // holds, no message more.
    let systemd = Systemd::new();
    let mut world = World::kept(systemd.record(Handed::default()));
    assert!(!world.session.desktop().is_locked());
    let record = systemd.stored();
    assert_eq!(holds(&record), [UNLOCKED]);
    let window = world.shown(100, 80, RED);
    let mut locker = lock_client(&mut world);
    assert_eq!(holds(&record), [LOCKED]);
    let _surface = lock_screen(&mut world, &mut locker);
    unlock(&mut world, &mut locker);
    assert_eq!(holds(&record), [UNLOCKED]);
    assert!(systemd.told().is_empty());
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
}

#[test]
fn a_compositor_that_comes_back_to_a_locked_session_draws_and_tells_no_client_until_it_unlocks() {
    // The breaker of S3: the compositor before this one locked the session
    // and ended. Its successor, handed the same record, is locked before
    // its first client connects: a window shown is neither drawn nor given
    // the keyboard; only a lock client's lock, accepted as after a lock
    // client's death, unlocks it -- and the record with it.
    let systemd = Systemd::new();
    let mut before = World::kept(systemd.record(Handed::default()));
    let record = systemd.stored();
    let _locker = lock_client(&mut before);
    assert_eq!(holds(&record), [LOCKED]);
    drop(before);
    let mut world = World::kept(systemd.record(handed_back(&record)));
    assert!(world.session.desktop().is_locked());
    assert!(!world.session.desktop().awaits_lock_frame());
    // The record is kept on, not stored again.
    assert!(systemd.told().is_empty());
    let _seat = world.seat();
    world.told.take_heard();
    let window = world.shown(100, 80, RED);
    // Not seen while locked: its frame passes unanswered.
    passed(&mut world, &window.surface);
    assert!(near(world.pixel(160, 120), background()));
    world.tap(KEY_A);
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("keyboard enter")),
        "{heard:?}"
    );
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    assert_eq!(world.pixel(160, 120), BLUE_READ);
    unlock(&mut world, &mut locker);
    assert_eq!(holds(&record), [UNLOCKED]);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
}

#[test]
fn a_compositor_killed_while_its_lock_engages_comes_back_locked() {
    // State transition, the kill while locking: the lock accepted and
    // engaged, its client not yet told `locked`, nothing of the lock yet
    // drawn. The record was written locked before the lock engaged, so the
    // successor -- a compositor that ends here without a word, as one
    // killed does -- starts locked. Oracle: S3, "written locked before a
    // lock engages".
    let systemd = Systemd::new();
    let mut before = World::kept(systemd.record(Handed::default()));
    let record = systemd.stored();
    let locker = lock_client(&mut before);
    assert!(before.session.desktop().is_locked());
    assert!(
        locker.guest.told.lock.is_empty(),
        "{:?}",
        locker.guest.told.lock
    );
    assert_eq!(holds(&record), [LOCKED]);
    drop(before);
    let world = World::kept(systemd.record(handed_back(&record)));
    assert!(world.session.desktop().is_locked());
    assert_eq!(holds(&record), [LOCKED]);
}

#[test]
fn a_compositor_killed_while_an_unlock_is_on_its_way_comes_back_locked() {
    // State transition, the kill while unlocking: the lock client was told
    // `locked`, asked to unlock, and its request is on the connection,
    // unread, when the compositor ends. The record is written unlocked only
    // once the unlock is released, so the successor starts locked, and the
    // unlock must be asked again -- by a lock client, after the login
    // daemon's proof. Oracle: S3, "unlocked, written once an unlock is
    // released".
    let systemd = Systemd::new();
    let mut before = World::kept(systemd.record(Handed::default()));
    let record = systemd.stored();
    let mut locker = lock_client(&mut before);
    let _surface = lock_screen(&mut before, &mut locker);
    let lock = locker.lock.clone();
    before.as_guest(&mut locker.guest, |world| {
        lock.unlock_and_destroy();
        world.connection.flush().expect("the unlock sent");
    });
    assert!(before.session.desktop().is_locked());
    assert_eq!(holds(&record), [LOCKED]);
    drop(before);
    let world = World::kept(systemd.record(handed_back(&record)));
    assert!(world.session.desktop().is_locked());
    assert_eq!(holds(&record), [LOCKED]);
}

#[test]
fn a_record_that_says_nothing_known_starts_the_session_locked() {
    // Boundary values of what a record handed back may hold: nothing,
    // another byte, the unlocked byte twice -- none of them known
    // unlocked: locked, and written locked.
    for content in [&b""[..], b"x", b"uu"] {
        let file = tempfile::tempfile().expect("a file");
        file.write_all_at(content, 0).expect("written");
        let world = World::kept(
            Record::kept(None, None, Handed::read(file.try_clone().expect("a copy")))
                .expect("kept"),
        );
        assert!(world.session.desktop().is_locked(), "{content:?}");
        assert_eq!(holds(&file)[0], LOCKED, "{content:?}");
    }
}

#[test]
fn a_compositor_that_comes_back_to_an_unlocked_session_starts_unlocked() {
    let systemd = Systemd::new();
    let before = World::kept(systemd.record(Handed::default()));
    let record = systemd.stored();
    drop(before);
    let mut world = World::kept(systemd.record(handed_back(&record)));
    assert!(!world.session.desktop().is_locked());
    assert!(systemd.told().is_empty());
    assert_eq!(holds(&record), [UNLOCKED]);
    let window = world.shown(100, 80, RED);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
}

#[test]
fn where_nothing_is_kept_that_is_said_and_the_session_starts_unlocked() {
    // Partition of the stores that keep nothing: no socket, an empty one,
    // a unit that keeps no descriptor.
    for (socket, store, why) in [
        (
            None,
            Some("1"),
            "no service manager is told (NOTIFY_SOCKET)",
        ),
        (
            Some(""),
            Some("1"),
            "no service manager is told (NOTIFY_SOCKET)",
        ),
        (
            Some("/run/systemd/notify"),
            None,
            "the unit keeps no descriptor across a restart (FDSTORE)",
        ),
        (
            Some("/run/systemd/notify"),
            Some("0"),
            "the unit keeps no descriptor across a restart (FDSTORE)",
        ),
    ] {
        let mut record = Record::kept(socket, store, Handed::default()).expect("kept");
        assert_eq!(
            common::named(record.take_said()),
            [(
                Priority::Notice,
                COMPOSITOR_LOCK_NOT_KEPT.name,
                format!("the lock is not kept across a restart: {why}")
            )],
            "{socket:?} {store:?}"
        );
        // Nothing to write: the session locks and unlocks all the same.
        record.record(true);
        record.record(false);
        assert_eq!(record.take_said(), []);
        let world = World::kept(record);
        assert!(!world.session.desktop().is_locked());
    }
}

#[test]
fn a_record_is_stored_on_a_socket_in_the_abstract_namespace_too() {
    // systemd names its socket either way: a path, or after an `@` a name
    // in the abstract namespace -- the record is stored on either.
    use std::os::linux::net::SocketAddrExt as _;
    let name = format!("atomos-compositor-lock-{}", std::process::id());
    let systemd = UnixDatagram::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("a socket to tell");
    let mut record =
        Record::kept(Some(&format!("@{name}")), Some("1"), Handed::default()).expect("kept");
    assert_eq!(record.take_said(), []);
    let mut buffer = [0; 256];
    let received = atomos_syscall::net::recvmsg(&systemd, &mut buffer, RecvFlags::DONTWAIT)
        .expect("the record told");
    assert_eq!(
        &buffer[..received.length],
        format!("FDSTORE=1\nFDNAME={NAME}").as_bytes()
    );
    assert_eq!(received.descriptors.len(), 1);
}

#[test]
fn a_record_that_cannot_be_stored_is_no_session_served() {
    // The breaker of a record kept: where the unit keeps one and it cannot
    // be stored -- a socket that is no path, nobody listening -- the
    // compositor does not run, rather than run with a lock a crash forgets.
    let long = format!("/{}", "x".repeat(200));
    let directory = atomos_testkit::shallow::directory("lock").expect("a directory");
    let gone = directory.path().join("notify");
    // A socket's file no socket was ever bound to: one bound and closed
    // stays bound while a spawn of the process holds a copy of its
    // descriptor (`program.rs`, the same breaker's).
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &gone,
        atomos_syscall::fs::FileType::Socket,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a socket's file");
    let gone = gone.to_str().expect("a path").to_owned();
    for (socket, cause) in [
        (long.as_str(), "File name too long (os error 36)"),
        (gone.as_str(), "Connection refused (os error 111)"),
    ] {
        let unkept =
            Record::kept(Some(socket), Some("1"), Handed::default()).expect_err("not kept");
        assert_eq!(
            atomos_error::said(&unkept),
            format!(
                "the lock's record could not be kept at {socket}; the session is not served \
                 without it: {cause}"
            )
        );
    }
}

#[test]
fn a_record_that_cannot_be_written_is_said() {
    // A record handed back that refuses writes -- opened for reading only:
    // each change is said, at the error's priority.
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("record");
    std::fs::write(&path, [UNLOCKED]).expect("written");
    let mut record =
        Record::kept(None, None, Handed::read(File::open(&path).expect("opened"))).expect("kept");
    assert_eq!(record.take_said(), []);
    for (locked, said) in [(true, "locked"), (false, "unlocked")] {
        record.record(locked);
        let lines = common::named(record.take_said());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(
            (lines[0].0, lines[0].1),
            (Priority::Error, COMPOSITOR_LOCK_RECORD_NOT_WRITTEN.name)
        );
        assert!(
            lines[0].2.starts_with(&format!(
                "the lock's record could not be written ({said}): "
            )),
            "{lines:?}"
        );
    }
}

/// Verifies: R22.29. Technique: state-transition. Oracle: specification --
/// the lock's role is the greeter's here (`desktop::occlusion`, "Drawn
/// anew"): its old picture is never shown on a return.
#[test]
fn a_lock_s_window_suspended_in_the_dark_is_shown_again_only_as_it_draws_after_its_return() {
    let (session, clock) = darkening_session();
    let mut world = World::shell_stepped(session, ShellRole::Lock, clock);
    let (window, size) = shown_full(&mut world, RED);
    assert_eq!(world.pixel(160, 120), RED_READ);
    dark_until_suspended_and_lit(&mut world);
    withheld_until_it_draws(&mut world, &window, size, RED_READ);
}
