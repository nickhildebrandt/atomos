// SPDX-License-Identifier: GPL-3.0-or-later

//! What the shell's components keep of what a person does with them: the
//! component as it ships, `atomos-shell <role>`, started as its unit
//! starts it (`common::component`) under Valgrind's memcheck
//! (`atomos_testkit::retained`), on the test kit's world
//! (`atomos_desktop_testkit::world`), a compositor of the server library
//! that listens under a name in the test's directory and serves the
//! component in its role. The person's hand is the world's seat: the top
//! bar's menus are opened by a click, used by their keys and closed by
//! Escape, over and over. Nothing the component allocated for a menu
//! that is closed, no descriptor and no thread may stay: whatever grows
//! in at least half of the rounds is named by the stack that allocated
//! it.
//!
//! Each test runs the harness's process for a minute or more -- memcheck
//! runs a GTK program some twenty to fifty times slower --, so they are a
//! target of their own beside the window tests, under the same harness,
//! its bus and fixtures around them (decision 0104); the harness's own
//! display goes unused, the world is the component's.

use std::os::fd::AsFd as _;
use std::os::unix::fs::FileExt as _;
use std::process::ExitCode;

use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::world::{Input, Missed, Shown, WIDTH, World};
use atomos_syscall::process::ChildStatus;
use atomos_testkit::retained::Memcheck;
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::role::ShellRole;

mod common;

/// The left button, as the kernel numbers it (`BTN_LEFT`).
const LEFT_BUTTON: u32 = 0x110;

/// Escape, as the kernel numbers it (`KEY_ESC`), which closes a menu.
const ESCAPE: u32 = 1;

/// The repetitions of the warm-up: past what the bar fills once -- its
/// menus' first drawing, their glyphs and style --, by the most measured.
/// What the bar holds that rises now and then after it -- GTK's history of
/// its frames, as long as the most frames it began in any one second so
/// far (`GdkFrameTimings`, 104 bytes, `_gdk_frame_clock_begin_frame` in
/// GTK 4.18's `gdkframeclock.c`), and the glyphs cairo and pixman cache
/// for the date menu, about once a minute of the run -- grows in a few
/// rounds, never in half of them, and is said, not judged
/// (`atomos_testkit::retained`; roadmap M0.308).
const WARM_UP: u32 = 128;

fn main() -> ExitCode {
    Harness::new(vec![
        Test::new(
            "retained::the_panel_keeps_nothing_of_its_date_menu_opened_used_and_closed",
            the_panel_keeps_nothing_of_its_date_menu_opened_used_and_closed,
        ),
        Test::new(
            "retained::the_panel_keeps_nothing_of_its_quick_settings_opened_used_and_closed",
            the_panel_keeps_nothing_of_its_quick_settings_opened_used_and_closed,
        ),
    ])
    .data(common::fixture("data"))
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A menu of the top bar, as a person's hand reaches it.
#[derive(Debug, Clone, Copy)]
struct Menu {
    /// Where its button is on the screen, the bar's middle row: the
    /// clock's in the bar's middle, the system area's at its right end.
    button: (f64, f64),
    /// The keys it is used by while it is open, each pressed and let go,
    /// as the kernel numbers them: one way and back, so that every
    /// repetition leaves it as it found it.
    keys: [u32; 2],
}

/// The date menu: the clock's, its focus moved to the next of its
/// buttons and back (`KEY_RIGHT`, `KEY_LEFT`) -- the calendar's days take
/// no focus.
fn date_menu() -> Menu {
    Menu {
        button: (f64::from(WIDTH) / 2.0, 12.0),
        keys: [106, 105],
    }
}

/// The quick settings: the system area's, its focus moved down a row and
/// up again (`KEY_DOWN`, `KEY_UP`).
fn quick_settings() -> Menu {
    Menu {
        button: (f64::from(WIDTH) - 30.0, 12.0),
        keys: [108, 103],
    }
}

/// Verifies: M0.308. Technique: scenario. Oracle: observation.
///
/// The top bar keeps nothing of its date menu opened, used and closed
/// (D-20261224-0557-3): memcheck's searches and lists, after a warm-up and
/// rounds after it (`atomos_testkit::retained`), find nothing grown in at
/// least half of the rounds.
fn the_panel_keeps_nothing_of_its_date_menu_opened_used_and_closed() {
    retained(date_menu());
}

/// Verifies: M0.308. Technique: scenario. Oracle: observation.
///
/// As the date menu's, of the quick settings.
fn the_panel_keeps_nothing_of_its_quick_settings_opened_used_and_closed() {
    retained(quick_settings());
}

/// What the panel under memcheck keeps of `menu` opened, used and closed,
/// judged; and that it then ended as a component whose compositor went
/// does, failed, for its unit to start it again (D-20261222-2030).
fn retained(menu: Menu) {
    let memcheck = Memcheck::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let world = World::listening(ShellRole::Panel)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said =
        tempfile::tempfile().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut command = memcheck.command(common::component::PROGRAM);
    command.arg("panel").env("WAYLAND_DISPLAY", world.display());
    let child = common::component::started_by(&command, said.as_fd());
    let failed = |missed: &Missed| -> String {
        format!(
            "{}\nthe panel said: {}\nmemcheck said: {}",
            atomos_error::said(missed),
            text_of(&said),
            memcheck.said()
        )
    };
    world
        .until("the panel shown", Timeout::Start, panel_shown)
        .unwrap_or_else(|missed| panic!("{}", failed(&missed)));
    let retention = memcheck
        .retention(common::component::pid_of(&child), WARM_UP, || {
            opened_used_and_closed(&world, menu)
                .unwrap_or_else(|missed| panic!("{}", failed(&missed)));
        })
        .unwrap_or_else(|error| {
            panic!(
                "{}: {}\nthe panel said: {}\nthe world said: {}",
                atomos_error::said(&error),
                memcheck.said(),
                text_of(&said),
                world.said()
            )
        });
    // What the world said is taken before it ends: a client it could not
    // serve is said there.
    let said_by_world = world.said();
    drop(world);
    let status = common::component::ended_within(&child, Timeout::Start);
    let ended = format!(
        "the panel said: {}\nmemcheck said: {}\nthe world said: {said_by_world}",
        text_of(&said),
        memcheck.said()
    );
    assert_eq!(status, ChildStatus::Exited(1), "{retention}{ended}");
    assert_eq!(retention.kept, [], "{retention}{ended}");
    assert_eq!(retention.filled, [], "{retention}{ended}");
    assert_eq!(retention.spread, [], "{retention}{ended}");
}

/// One repetition: `menu`'s button clicked, the menu shown with the
/// seat's grab, its keys pressed, Escape pressed, and the menu gone.
fn opened_used_and_closed(world: &World, menu: Menu) -> Result<(), Missed> {
    let (x, y) = menu.button;
    world.input([
        Input::Position { x, y },
        left_button(true),
        left_button(false),
    ]);
    world.until("the menu shown", Timeout::Start, menu_shown)?;
    world.input(
        menu.keys
            .into_iter()
            .chain([ESCAPE])
            .flat_map(|code| [key(code, true), key(code, false)]),
    );
    world.until("the menu closed", Timeout::Start, |shown| {
        shown.menus.iter().all(|menu| !menu.mapped)
    })
}

/// Whether the top bar is shown across the output: its window showing a
/// buffer, as wide as the output -- its first frame is drawn before the
/// world sized it, narrower, and a click on where its clock will be
/// reaches nothing until it is.
fn panel_shown(shown: &Shown) -> bool {
    shown
        .windows
        .iter()
        .any(|window| window.mapped && window.size.is_some_and(|(width, _)| width == WIDTH))
}

/// Whether a menu is shown: a popup showing a buffer and holding the
/// seat's grab.
fn menu_shown(shown: &Shown) -> bool {
    shown.menus.iter().any(|menu| menu.mapped && menu.grabbing)
}

/// The left button pressed or let go.
const fn left_button(pressed: bool) -> Input {
    Input::Button {
        button: LEFT_BUTTON,
        pressed,
    }
}

/// The key `code` pressed or let go.
const fn key(code: u32, pressed: bool) -> Input {
    Input::Key { code, pressed }
}

/// What the component wrote to `file`, its standard error, so far: read
/// at its offsets, never by the descriptor's own, which the component
/// writes at.
fn text_of(file: &std::fs::File) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let offset = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        match file.read_at(&mut chunk, offset) {
            Ok(0) | Err(_) => break,
            Ok(read) => bytes.extend_from_slice(chunk.get(..read).unwrap_or_default()),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
