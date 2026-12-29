// SPDX-License-Identifier: GPL-3.0-or-later

//! A menu's grab named by a serial between two keys' releases (block
//! keysarrive; decision 0116, amendment of 2026-12-29): the compositor
//! hands what the devices brought before it reads the menu's request, so
//! GTK names the newest serial it was told by then; the serials from a
//! key's press to its last release grant the client the press was told
//! to, and no other.

use atomos_wayland::serial::Serial;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base;

use super::{GREEN, KEY_F10, KEY_LEFTSHIFT, RED, popup, said_lines, seated};

/// Verifies: R23.2. Technique: state-transition. Oracle: specification. Escape: ESC-4.
///
/// A menu opened by Shift and F10, both let go before it asked for its
/// grab, as the compositor hands what the devices brought before it reads
/// the menu's request (block keysarrive): GTK names the newest serial it
/// was told by then -- the modifiers' between the two releases -- and the
/// grab is granted for it; a serial past the last release, the pointer's
/// entry since, names no press, and the grab is refused and said.
#[test]
fn a_menu_s_grab_named_by_a_serial_between_its_keys_releases_is_granted() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    world.key(KEY_LEFTSHIFT, true);
    world.key(KEY_F10, true);
    world.key(KEY_LEFTSHIFT, false);
    let between = world.told.modifiers.expect("the modifiers told");
    world.key(KEY_F10, false);
    let pressed = world.told.pressed.expect("the key's press told");
    let released = world.told.key_released.expect("the key's release told");
    // The pointer out of the window and back: its entry, after the release.
    world.point(5.0, 5.0);
    world.point(150.0, 110.0);
    let entered = world.told.entered.expect("the pointer's entry told");
    let serials = [pressed, between, released, entered].map(Serial::from);
    assert_eq!(
        serials
            .windows(2)
            .map(|pair| pair[0] < pair[1])
            .collect::<Vec<_>>(),
        [true, true, true],
        "the press, the modifiers, the last release and the entry, in order"
    );
    world.session.take_said();
    let past = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(entered),
    );
    assert_eq!(world.told.popups_done, 1);
    assert_eq!(
        said_lines(&mut world),
        [format!(
            "a popup's grab was refused: it named the serial {entered}; the last press was \
             {pressed}, a key's release since {released}, of its client, which has the \
             keyboard's focus"
        )]
    );
    past.popup.destroy();
    past.xdg_surface.destroy();
    world.pump();
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(between),
    );
    assert_eq!(world.told.popups_done, 1);
    assert_eq!(
        world.session.desktop().popups()[0].grab,
        Some(Serial::from(between))
    );
}

/// Verifies: R23.2. Technique: partition. Oracle: specification. Escape: ESC-4.
///
/// The serials from a key's press to its last release grant the client
/// the press was told to, and no other: another client's menu named by
/// the modifiers' serial between Shift's and F10's releases is refused,
/// and said so (decision 0116, amendment of 2026-12-29).
#[test]
fn a_menu_s_grab_named_by_a_serial_between_another_client_s_releases_is_refused() {
    let (mut world, _seated) = seated();
    let mut guest = world.guest();
    let theirs = world.as_guest(&mut guest, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        (seat, world.shown(60, 60, GREEN))
    });
    // The window shown since has the keyboard's focus, and hears the keys.
    let _window = world.shown(200, 160, RED);
    world.key(KEY_LEFTSHIFT, true);
    world.key(KEY_F10, true);
    world.key(KEY_LEFTSHIFT, false);
    let between = world.told.modifiers.expect("the modifiers told");
    world.key(KEY_F10, false);
    let pressed = world.told.pressed.expect("the key's press told");
    let released = world.told.key_released.expect("the key's release told");
    assert!(
        Serial::from(pressed) < Serial::from(between)
            && Serial::from(between) < Serial::from(released),
        "the modifiers' serial {between} between the press {pressed} and the release {released}"
    );
    world.session.take_said();
    world.as_guest(&mut guest, |world| {
        world.pump();
        let done = world.told.popups_done;
        let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        let handle = world.handle();
        let positioner = wm_base.create_positioner(&handle, ());
        positioner.set_size(20, 20);
        positioner.set_anchor_rect(0, 0, 1, 1);
        let surface = world.bare();
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let menu = xdg_surface.get_popup(Some(&theirs.1.xdg_surface), &positioner, &handle, ());
        menu.grab(&theirs.0, between);
        surface.commit();
        world.until(|told| told.popups_done > done, "the guest's menu dismissed");
    });
    assert_eq!(
        said_lines(&mut world),
        [format!(
            "a popup's grab was refused: it named the serial {between}; the last press was \
             {pressed}, a key's release since {released}, of another client, which has the \
             keyboard's focus"
        )]
    );
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .all(|popup| popup.grab.is_none())
    );
}
