// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's own windows in a headless session: each component's client
//! told apart by the function the session is given, its window placed by
//! the part it plays -- the top bar along the top, its height taken from
//! the work area; the overview's component over the whole output, shown
//! and given the keyboard only while the overview is; the switcher's popup
//! and a notification's banner, never focused -- and none of them in the
//! focus, the switcher, moving or the overview's windows.
//!
//! The components are guests of the test's world, each told apart by the
//! order they make their first window in: one test alone, so that the
//! function's record is the test's own.

mod common;

use std::sync::Mutex;

use atomos_compositor::desktop::{Mode, ShellChange, ShellSurface};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use wayland_client::Proxy as _;
use wayland_server::Client;
use wayland_server::backend::ClientId;

use common::desktop::{active, held};
use common::world::{Guest, Window, World};

/// The part the next client to make a window plays, and those told apart.
static PARTS: Mutex<Parts> = Mutex::new((None, Vec::new()));

/// The part the next client to make a window takes, and each client's.
type Parts = (Option<ShellSurface>, Vec<(ClientId, ShellSurface)>);

/// The session's way of telling the components apart: the client armed
/// for a part takes it with its first window, and keeps it.
fn classify(client: &Client) -> Option<ShellSurface> {
    let mut parts = PARTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = client.id();
    if let Some((_, part)) = parts.1.iter().find(|(held, _)| *held == id) {
        return Some(*part);
    }
    let part = parts.0.take()?;
    parts.1.push((id, part));
    Some(part)
}

/// The kernel's key numbers the test presses.
const KEY_ESC: u32 = 1;
const KEY_TAB: u32 = 15;
const KEY_LEFTALT: u32 = 56;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// A guest playing `part`, with a window of `width` x `height` shown.
fn component(
    world: &mut World,
    part: ShellSurface,
    width: i32,
    height: i32,
    pixel: u32,
) -> (Guest, Window) {
    let mut guest = world.guest();
    PARTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .0 = Some(part);
    let window = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.shown(width, height, pixel)
    });
    (guest, window)
}

/// The desktop's window of the component playing `part`.
fn part(world: &World, part: ShellSurface) -> &atomos_compositor::desktop::Window {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| held.part == Some(part))
        .expect("the component's window held")
}

/// A rectangle.
fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
    Rectangle::new(Point::new(x, y), Size::new(width, height))
}

#[test]
fn the_shell_s_windows_are_placed_by_their_part_and_never_managed_as_applications() {
    let mut world = World::new(60_000);
    world.session.desktop_mut().classify_with(classify);
    world.session.desktop_mut().record_shell_changes(true);
    let (_seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(100, 80, 0xffff_0000);
    let application_id = application.surface.id().protocol_id();

    let (mut panel_guest, panel) = the_top_bar(&mut world, &application);
    a_banner_and_the_overview(&mut world, application_id);
    the_switcher(&mut world, &application);
    full_screen_and_the_bar_gone(&mut world, &application, &mut panel_guest, &panel);
    a_workspace_left_empty(&mut world);
}

/// The applications' windows moved off the first workspace: once another
/// is shown, the first is dropped, and the shell's windows stand on none.
fn a_workspace_left_empty(world: &mut World) {
    // A bar again, drawn taller: kept at the top, the work area shrinks; a
    // banner drawn narrower is centred anew.
    let (mut bar_guest, bar) = component(world, ShellSurface::Panel, 320, 24, 0xff00_0000);
    assert_eq!(world.session.desktop().work_area(), rect(0, 24, 320, 216));
    world.as_guest(&mut bar_guest, |world| {
        world.show(&bar.surface, 320, 30, 0xff00_0000);
    });
    assert_eq!(world.session.desktop().work_area(), rect(0, 30, 320, 210));
    // The maximised application is laid out to the smaller work area.
    world.until(
        |told| {
            told.toplevel
                .last()
                .is_some_and(|(width, height, _)| (*width, *height) == (320, 210))
        },
        "the maximised window laid out beneath the taller bar",
    );
    assert_eq!(
        part(world, ShellSurface::Panel).location,
        Some(Point::new(0, 0))
    );
    let (mut banner_guest, banner) =
        component(world, ShellSurface::Notifications, 200, 40, 0xff00_00ff);
    assert_eq!(
        part(world, ShellSurface::Notifications).location,
        Some(Point::new(60, 30))
    );
    world.as_guest(&mut banner_guest, |world| {
        world.show(&banner.surface, 100, 40, 0xff00_00ff);
    });
    assert_eq!(
        part(world, ShellSurface::Notifications).location,
        Some(Point::new(110, 30))
    );
    assert_eq!(world.session.desktop().work_area(), rect(0, 30, 320, 210));
    let desktop = world.session.desktop_mut();
    let numbers: Vec<_> = desktop
        .windows()
        .iter()
        .filter(|window| window.part.is_none())
        .map(|window| window.number)
        .collect();
    assert_eq!(numbers.len(), 2);
    for number in numbers {
        desktop
            .move_window_to_workspace(number, 1)
            .expect("a workspace there is");
    }
    assert_eq!(desktop.workspaces().count(), 3);
    desktop.switch_workspace(1).expect("a workspace there is");
    let workspaces = desktop.workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (2, 0));
    assert!(
        desktop
            .windows()
            .iter()
            .filter(|window| window.part.is_none())
            .all(|window| window.workspace == 0)
    );
}

/// The top bar shown, and the application maximised beneath it.
fn the_top_bar(world: &mut World, application: &Window) -> (Guest, Window) {
    let application_id = application.surface.id().protocol_id();
    // The top bar: told the output's width, shown along its top, its
    // height taken from the work area.
    let (mut panel_guest, panel) = component(world, ShellSurface::Panel, 320, 32, 0xff00_0000);
    let told = world.as_guest(&mut panel_guest, |world| {
        world.told.toplevel.first().cloned()
    });
    let (width, height, _) = told.expect("the panel's first configure");
    assert_eq!((width, height), (320, 0));
    assert_eq!(
        part(world, ShellSurface::Panel).location,
        Some(Point::new(0, 0))
    );
    assert_eq!(
        part(world, ShellSurface::Panel).part,
        Some(ShellSurface::Panel)
    );
    assert_eq!(world.session.desktop().work_area(), rect(0, 32, 320, 208));
    // Never focused: the application keeps the focus, and a click on the
    // bar reaches the bar alone.
    assert_eq!(active(world), Some(application_id));
    world.point(10.0, 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(active(world), Some(application_id));
    let heard = world.as_guest(&mut panel_guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.iter().any(|line| line.starts_with("button ")),
        "{heard:?}"
    );
    // Maximised, the application fills the work area beneath the bar.
    let before = world.told.toplevel.len();
    application.toplevel.set_maximized();
    world.until(
        |told| told.toplevel.len() > before,
        "the maximising configure",
    );
    let (width, height, _) = world.told.toplevel.last().cloned().expect("a configure");
    assert_eq!((width, height), (320, 208));
    let serial = world.told.configure.take().expect("a serial");
    application.xdg_surface.ack_configure(serial);
    world.show(&application.surface, 320, 208, 0xffff_0000);
    assert_eq!(held(world, application).location, Some(Point::new(0, 32)));
    assert_eq!(held(world, application).mode, Mode::Maximised);

    (panel_guest, panel)
}

/// A notification's banner and the overview's component shown.
fn a_banner_and_the_overview(world: &mut World, application_id: u32) {
    // A notification's banner: centred below the bar, never focused.
    let (_notifications_guest, _banner) =
        component(world, ShellSurface::Notifications, 200, 40, 0xff00_00ff);
    assert_eq!(
        part(world, ShellSurface::Notifications).location,
        Some(Point::new(60, 32))
    );
    assert_eq!(active(world), Some(application_id));

    // The overview's component: the whole output, shown with the
    // overview alone, and given the keyboard while it is.
    let (mut overview_guest, overview) =
        component(world, ShellSurface::Overview, 320, 240, 0x0000_0000);
    let told = world.as_guest(&mut overview_guest, |world| {
        world.told.toplevel.first().cloned()
    });
    let (width, height, _) = told.expect("the overview's first configure");
    assert_eq!((width, height), (320, 240));
    assert_eq!(
        part(world, ShellSurface::Overview).location,
        Some(Point::new(0, 0))
    );
    assert!(world.session.desktop().has_overview_component());
    world.as_guest(&mut overview_guest, |world| {
        world.told.take_heard();
    });
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    assert!(world.session.desktop().is_overview_shown());
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut overview_guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.contains(&format!("keyboard enter {overview_id} []")),
        "{heard:?}"
    );
    // A press on the component is its own, held by it while the pointer
    // moves on. A surface takes the pointer once a frame has drawn it.
    world.until_session(
        |session| !session.desktop().is_damaged(),
        "the overview drawn",
    );
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    world.point(170.0, 130.0);
    world.as_guest(&mut overview_guest, |world| {
        world.until(
            |told| told.heard.contains(&"motion 170 130".to_owned()),
            "the motion heard by the component",
        );
    });
    world.button(BTN_LEFT, false);
    assert!(world.session.desktop().is_overview_shown());
    // Escape is the component's to answer: it leaves the overview when the
    // component asks.
    world.key(KEY_ESC, true);
    world.key(KEY_ESC, false);
    assert!(world.session.desktop().is_overview_shown());
    world.session.desktop_mut().set_overview(false);
    assert!(!world.session.desktop().is_overview_shown());
}

/// The switcher's component shown and told the switch.
fn the_switcher(world: &mut World, application: &Window) {
    let application_id = application.surface.id().protocol_id();
    // The switcher's popup: its own size, centred, never focused; while it
    // is shown it is told the entries, and the compositor draws none of
    // its own.
    let (_switcher_guest, _popup) = component(world, ShellSurface::Switcher, 160, 60, 0xff80_8080);
    assert_eq!(
        part(world, ShellSurface::Switcher).location,
        Some(Point::new(80, 90))
    );
    let second = world.shown(100, 80, 0xff00_ff00);
    world.session.desktop_mut().take_shell_changes();
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    // Nothing is told until the popup shows, 150 ms on.
    let early = world.session.desktop_mut().take_shell_changes();
    assert!(
        !early
            .iter()
            .any(|change| matches!(change, ShellChange::Switcher { .. })),
        "{early:?}"
    );
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's popup",
    );
    let changes = world.session.desktop_mut().take_shell_changes();
    let entries = changes.iter().find_map(|change| match change {
        ShellChange::Switcher { windows, chosen } => Some((windows.clone(), *chosen)),
        _ => None,
    });
    let numbers = (held(world, &second).number, held(world, application).number);
    assert_eq!(entries, Some((vec![numbers.0, numbers.1], 1)));
    world.key(KEY_LEFTALT, false);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::Switcher {
            windows: Vec::new(),
            chosen: 0
        }),
        "{changes:?}"
    );
    assert_eq!(active(world), Some(application_id));
    // The shell's windows are in no list of the shell's own, nor laid out.
    let state = world.session.desktop().shell_state();
    let windows = state
        .iter()
        .filter(|change| matches!(change, ShellChange::Window { .. }))
        .count();
    assert_eq!(windows, 2, "{state:?}");
}

/// The application made full screen, and the bar gone.
fn full_screen_and_the_bar_gone(
    world: &mut World,
    application: &Window,
    panel_guest: &mut Guest,
    panel: &Window,
) {
    // A full-screen application hides the bar while it has the focus: the
    // bar's black is drawn above it until then, and nothing after.
    let drawn = |world: &mut World| {
        world.until_session(|session| !session.desktop().is_damaged(), "the frame drawn");
    };
    drawn(world);
    assert_eq!(world.pixel(10, 10), [0, 0, 0, 0xff]);
    application.toplevel.set_fullscreen(None);
    world.until(
        |told| {
            told.toplevel
                .last()
                .is_some_and(|(width, height, _)| (*width, *height) == (320, 240))
        },
        "the full-screen configure",
    );
    assert!(held(world, application).fullscreen);
    drawn(world);
    assert_eq!(world.pixel(10, 10), [0x24, 0x1f, 0x31, 0xff]);

    // The bar gone, the work area is the whole output again, and the
    // maximised application is laid out to it.
    application.toplevel.unset_fullscreen();
    world.as_guest(panel_guest, |world| {
        panel.toplevel.destroy();
        panel.xdg_surface.destroy();
        panel.surface.destroy();
        world.pump();
    });
    world.until_session(
        |session| session.desktop().work_area() == rect(0, 0, 320, 240),
        "the work area grown",
    );
    world.until(
        |told| {
            told.toplevel
                .last()
                .is_some_and(|(width, height, _)| (*width, *height) == (320, 240))
        },
        "the maximised window laid out anew",
    );
}
