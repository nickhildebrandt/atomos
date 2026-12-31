// SPDX-License-Identifier: Apache-2.0

//! A desktop app's menu, opened by its key and by a click (ESC-4, roadmap
//! M22.5): the Calculator's primary menu opened by F10 with the key let go
//! before the menu shows, closed by Escape, the window then dragged by its
//! header bar and its menu opened by a click where the drag took it -- and
//! no popup's grab refused in the compositor's journal meanwhile.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_journal::message::compositor::COMPOSITOR_GRAB_REFUSED;
use atomos_palette::BACKGROUND;
use atomos_testkit_machines::qemu::Machine;
use atomos_testkit_machines::screen::Picture;

use super::compositor;
use super::desktop::{PARKED, SCREEN, SLACK, as_ada, first_screen_that, settled};
use super::desktop_apps::{focused_by_the_person, opened};

/// Where the Calculator, alone on the screen as its reference shows it,
/// has its primary menu's button.
const CALCULATOR_MENU: (u32, u32) = (757, 236);

/// Where the Calculator, as [`CALCULATOR_MENU`] has it, shows nothing but
/// its header bar: between its back button and its mode's switcher.
const CALCULATOR_HEADER: (u32, u32) = (540, 236);

/// How far the menu test drags the Calculator by its header bar: left and
/// down, the window staying on the screen.
const CALCULATOR_DRAGGED: (i32, i32) = (-120, 80);

/// How many pixels a menu shown changes at the least: GTK's popover of
/// the Calculator's primary menu covers some 200 by 200 pixels, and a
/// caret's blink changes 50.
const A_MENU: usize = 4_000;

/// Whether `picture` differs from `since` as much as a menu shown does.
fn changed(since: &Picture, picture: &Picture) -> bool {
    picture
        .differing(since, SLACK)
        .is_some_and(|differing| differing > A_MENU)
}

/// The Calculator, shown as `before` has it, dragged by its header bar --
/// held, moved and let go -- follows the drag, and a click on its menu's
/// button where the drag took it opens the menu ([`changed`]).
fn the_menu_after_a_drag(machine: &Machine, before: &Picture) {
    // Dragged by its header bar after the menus: held, moved and let go.
    let shifted = |(x, y): (u32, u32)| {
        (
            x.saturating_add_signed(CALCULATOR_DRAGGED.0),
            y.saturating_add_signed(CALCULATOR_DRAGGED.1),
        )
    };
    atomos_testkit_machines::screen::drag(
        &mut machine.monitor().expect("QMP"),
        CALCULATOR_HEADER,
        shifted(CALCULATOR_HEADER),
        SCREEN,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let moved = settled(machine, "the Calculator dragged");
    println!(
        "READ the Calculator dragged by its header bar: {} pixels differ from before the drag",
        moved.differing(before, SLACK).unwrap_or_default()
    );
    assert!(
        changed(before, &moved),
        "the Calculator did not follow the drag of its header bar"
    );
    // Its menu's button, where the drag took it, clicked.
    atomos_testkit_machines::screen::click(
        &mut machine.monitor().expect("QMP"),
        shifted(CALCULATOR_MENU),
        SCREEN,
        atomos_testkit_machines::screen::Button::Left,
        1,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let clicked = first_screen_that(
        machine,
        "the menu opened by a click after the drag",
        |now| changed(&moved, now),
    );
    println!(
        "READ the Calculator's menu opened by a click on its button after the drag: {} pixels differ",
        clicked.differing(&moved, SLACK).unwrap_or_default()
    );
    // The menu closed, and the window taken back where a first start puts
    // it, the pointer let rest off it: every app comes back where it was
    // closed (decision 0361), and the steps after this one start it where a
    // first start does.
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _closed = first_screen_that(machine, "the menu closed after the drag", |now| {
        changed(&clicked, now)
    });
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit_machines::screen::drag(
        &mut qmp,
        shifted(CALCULATOR_HEADER),
        CALCULATOR_HEADER,
        SCREEN,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit_machines::screen::point(&mut qmp, PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    let _ = settled(machine, "the Calculator taken back");
}

/// Verifies: R23.2. Technique: scenario. Oracle: observation. Escape: ESC-4.
///
/// The Calculator, opened by its name on the session bus and given the
/// focus by the person ([`focused_by_the_person`]): its primary menu
/// opened by F10, the key let go at once --
/// before GTK shows the menu, as a quick hand or a test harness does --
/// and closed by Escape, three times: it shows each time; then the window
/// dragged by its header bar follows the drag, a click on its menu's
/// button where the button went opens the menu too, and the compositor's
/// journal, read as root (`root` its key), says no popup's grab refused
/// meanwhile.
pub(crate) fn a_menu_opened_by_its_key_leaves_its_window_taking_clicks(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let identifier = atomos_programs::CALCULATOR
        .identifier
        .expect("the Calculator's application id")
        .word();
    let unit = atomos_peer::unit::app_unit(identifier);
    let refused_before = refused_grabs(port, root);
    // Opened by its name on the session bus, its window shown without the
    // focus, which the person gives it: F10 is pressed to it.
    opened(port, key, &[identifier]);
    focused_by_the_person(machine, port, key, identifier);
    let _drawn = first_screen_that(machine, "the Calculator drawn", |now| {
        now.share_of(BACKGROUND, 2) < 0.95
    });
    let before = settled(machine, "the Calculator still");
    let shown_since = |picture: &Picture| changed(&before, picture);
    for time in 1..=3 {
        {
            let mut qmp = machine.monitor().expect("QMP");
            for down in [true, false] {
                atomos_testkit_machines::screen::hold(&mut qmp, "f10", down)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
        }
        let menu = first_screen_that(
            machine,
            &format!("the menu opened by F10, {time}"),
            shown_since,
        );
        println!(
            "READ the Calculator's menu opened by F10, {time}: {} pixels differ from the app alone",
            menu.differing(&before, SLACK).unwrap_or_default()
        );
        machine
            .press(&["esc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _closed = first_screen_that(machine, &format!("the menu closed, {time}"), |now| {
            !shown_since(now)
        });
    }
    the_menu_after_a_drag(machine, &before);
    let refused = refused_grabs(port, root);
    println!(
        "READ the compositor's entries of a refused popup grab: {} before the menus, {} after",
        refused_before.len(),
        refused.len()
    );
    assert_eq!(
        refused.get(refused_before.len()..),
        Some(&[][..]),
        "the compositor refused a menu's grab"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {unit}"),
        "the Calculator could not be stopped",
    );
    let _ = settled(machine, "the app gone");
}

/// The texts of the compositor's entries of this boot that say a popup's
/// grab refused ([`COMPOSITOR_GRAB_REFUSED`]), read from the journal as
/// root (`root` its key), by its program: its process leaves the unit for
/// logind's scope of the session.
fn refused_grabs(port: u16, root: &Path) -> Vec<String> {
    compositor::read_by_root(port, root, &[&COMPOSITOR_GRAB_REFUSED])
        .unwrap_or_else(|| panic!("the compositor's journal could not be read"))
        .into_iter()
        .map(|entry| entry.text)
        .collect()
}
