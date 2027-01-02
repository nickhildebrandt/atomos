// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's own windows in a headless session: each component's window
//! placed by the part it plays -- the top bar along the top, its height
//! taken from the work area; the overview's component over the whole
//! output, shown and given the keyboard only while the overview is; the
//! switcher's list, drawn only while a switch shows it and faded out with
//! it, and a notification's banner, never focused -- and none of them in
//! the focus, the switcher, moving or the overview's windows; the top
//! bar's colour, the compositor's beneath it, following the overview.
//!
//! The components are guests of the test's world, each served in its role
//! as the compositor serves a component: its part is its role's, read from
//! how its connection was inserted.

#[path = "shell/bar.rs"]
mod bar;
mod common;
#[path = "shell/dock.rs"]
mod dock;
#[path = "shell/locked.rs"]
mod locked;
#[path = "shell/ready.rs"]
mod ready;
#[path = "shell/searched.rs"]
mod searched;

use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_compositor::desktop::{BAR_AWAITED_US, Drawn, Mode, ShellChange, ShellSurface};
use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Session, serve_clients, turn};
use atomos_event_loop::EventLoop;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::protocol::wl_compositor;

use common::desktop::{active, active_title, held, titled};
use common::globals;
use common::world::{Guest, Window, World, background, told_shell};

/// The kernel's key numbers the test presses.
const KEY_ESC: u32 = 1;
const KEY_TAB: u32 = 15;
const KEY_LEFTALT: u32 = 56;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// A component in `role`, with a window of `width` x `height` shown.
fn component(
    world: &mut World,
    role: ShellRole,
    width: i32,
    height: i32,
    pixel: u32,
) -> (Guest, Window) {
    let mut guest = world.shell(role);
    let window = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        let window = world.window();
        // A part not shown yet -- the overview's, the switcher's list --
        // is seen by nobody, and its frame callback waits until it is.
        world.committed(&window.surface, width, height, pixel);
        window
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
    let (mut bar_guest, bar) = component(world, ShellRole::Panel, 320, 24, 0xff00_0000);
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
        component(world, ShellRole::Notifications, 200, 40, 0xff00_00ff);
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
    // The first, left empty, goes once the slide there rests.
    common::desktop::settled(world);
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (2, 0));
    assert!(
        world
            .session
            .desktop()
            .windows()
            .iter()
            .filter(|window| window.part.is_none())
            .all(|window| window.workspace == 0)
    );
}

/// An application's window of `width` x `height` committed with its
/// buffer -- not waited for to be drawn, as a window held for the bar is
/// not -- once the compositor took the commit.
fn committed(world: &mut World, width: i32, height: i32) -> Window {
    let window = world.window();
    let buffer = world.buffer(width, height, 0xffff_0000);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, width, height);
    window.surface.commit();
    let id = window.surface.id().protocol_id();
    world.until_session(
        |session| {
            session.desktop().windows().iter().any(|held| {
                held.toplevel.wl_surface().id().protocol_id() == id && held.toplevel.is_mapped()
            })
        },
        "the window's buffer taken",
    );
    window
}

/// Requirement: an application's window shown before the top bar the
/// session awaits is placed once the bar is shown, in the work area
/// beneath it, where it stays: it never moves under a click aimed at it as
/// the bar comes (the coordinator's ruling of 2026-12-24, review finding 2
/// of block shellinimage). Technique: state transition, the window before
/// the bar. Oracle: the work area's middle beneath a bar 32 high, as a
/// first window is placed.
#[test]
fn an_application_shown_before_the_awaited_bar_is_placed_beneath_it() {
    let mut world = World::new(60_000);
    let now = world.now_us();
    world.session.desktop_mut().await_the_bar(now);
    assert_eq!(
        world.session.desktop().bar_deadline(),
        Some(now + BAR_AWAITED_US)
    );
    let application = committed(&mut world, 100, 80);
    assert_eq!(held(&world, &application).location, None, "held unplaced");
    // Committed again while it waits: held still, once.
    application.surface.commit();
    world.pump();
    assert_eq!(held(&world, &application).location, None, "held unplaced");
    let (_bar_guest, _bar) = component(&mut world, ShellRole::Panel, 320, 32, 0xff00_0000);
    assert_eq!(
        held(&world, &application).location,
        Some(Point::new(110, 96))
    );
    assert_eq!(world.session.desktop().bar_deadline(), None);
    assert_eq!(world.session.desktop().work_area(), rect(0, 32, 320, 208));
}

/// Requirement: a session whose bar does not come shows its windows all
/// the same, at the wait's end, and says so; and a window shown after is
/// placed at once. Technique: boundary value, the turn just before the
/// wait's end and the one at it. Oracle: [`BAR_AWAITED_US`], and the
/// whole output's middle.
#[test]
fn without_a_bar_a_held_window_is_placed_at_the_wait_s_end() {
    let mut world = World::new(60_000);
    let now = world.now_us();
    world.session.desktop_mut().await_the_bar(now);
    let application = committed(&mut world, 100, 80);
    assert_eq!(world.session.desktop().held_for_bar(), 1);
    // A window held and closed before the wait's end is placed never.
    let closed = committed(&mut world, 50, 50);
    let closed_id = closed.surface.id().protocol_id();
    closed.toplevel.destroy();
    closed.xdg_surface.destroy();
    closed.surface.destroy();
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .all(|held| held.toplevel.wl_surface().id().protocol_id() != closed_id)
        },
        "the closed window gone",
    );
    // Held no more: windows made and closed while the bar is awaited leave
    // nothing held behind them (codequality-r17-7).
    assert_eq!(world.session.desktop().held_for_bar(), 1);
    world.session.take_said();
    world
        .session
        .advance(now + BAR_AWAITED_US - 1)
        .expect("a turn of the loop");
    assert_eq!(held(&world, &application).location, None, "still held");
    world
        .session
        .advance(now + BAR_AWAITED_US)
        .expect("a turn of the loop");
    assert_eq!(
        held(&world, &application).location,
        Some(Point::new(110, 80))
    );
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            atomos_journal::Priority::Warning,
            atomos_journal::message::compositor::COMPOSITOR_BAR_LATE.id,
            "no top bar was shown within 3000 ms: the windows are placed without its room"
                .to_owned()
        )),
        "{said:?}"
    );
    assert!(
        !world
            .session
            .desktop_mut()
            .place_held_past_deadline(now + BAR_AWAITED_US * 2),
        "placed once"
    );
    let later = committed(&mut world, 60, 40);
    assert!(held(&world, &later).location.is_some(), "placed at once");
}

/// Requirement: the top bar spans its output's whole width, also where
/// its client first draws at its own natural width -- as GTK does, which
/// takes no configured size with a side of 0 (block 00-shellinimage, found on
/// the booted desktop). Technique: state transition, a bar first drawn
/// narrower than the output. Oracle: the configure that follows, the
/// output's width at the bar's own height.
#[test]
fn a_top_bar_drawn_narrower_is_configured_across_the_output() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (mut panel_guest, panel) = component(world, ShellRole::Panel, 120, 32, 0xff00_0000);
    let (width, height, _) = world.as_guest(&mut panel_guest, |world| {
        world.until(|told| told.toplevel.len() > 1, "the configure across");
        world.told.toplevel.last().cloned().expect("a configure")
    });
    assert_eq!((width, height), (320, 32));
    world.as_guest(&mut panel_guest, |world| {
        let serial = world.told.configure.take().expect("a serial");
        panel.xdg_surface.ack_configure(serial);
        world.show(&panel.surface, 320, 32, 0xff00_0000);
    });
    assert_eq!(world.session.desktop().work_area(), rect(0, 32, 320, 208));
}

/// Requirement: Escape leaves the overview where its component draws it:
/// a component that shows its window only after the overview opened --
/// started again, or pressed for before it first drew -- is given the
/// keyboard as its window shows (block 00-shellinimage; the booted
/// desktop's Escape). Technique: state transition, the overview opened
/// before the component's window is shown. Oracle: the component hears
/// the keyboard enter its window.
#[test]
fn an_overview_component_shown_after_the_overview_opened_is_given_the_keyboard() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    let mut guest = world.shell(ShellRole::Overview);
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    assert!(world.session.desktop().is_overview_shown());
    let overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.shown(320, 240, 0x0000_0000)
    });
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.contains(&format!("keyboard enter {overview_id} []")),
        "{heard:?}"
    );
}

/// The top bar shown, and the application maximised beneath it.
fn the_top_bar(world: &mut World, application: &Window) -> (Guest, Window) {
    let application_id = application.surface.id().protocol_id();
    // The top bar: told the output's width, shown along its top, its
    // height taken from the work area.
    let (mut panel_guest, panel) = component(world, ShellRole::Panel, 320, 32, 0xff00_0000);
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
        component(world, ShellRole::Notifications, 200, 40, 0xff00_00ff);
    assert_eq!(
        part(world, ShellSurface::Notifications).location,
        Some(Point::new(60, 32))
    );
    assert_eq!(active(world), Some(application_id));

    // The overview's component: the whole output, shown with the
    // overview alone, and given the keyboard while it is.
    let (mut overview_guest, overview) =
        component(world, ShellRole::Overview, 320, 240, 0x0000_0000);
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
    // Escape is the component's to answer, after a press on it as before
    // one -- the keyboard stays the component's, wherever in it the press
    // fell --: it leaves the overview when the component asks.
    world.as_guest(&mut overview_guest, |world| {
        world.told.take_heard();
    });
    world.told.take_heard();
    world.key(KEY_ESC, true);
    world.key(KEY_ESC, false);
    assert!(world.session.desktop().is_overview_shown());
    world.as_guest(&mut overview_guest, |world| {
        world.until(
            |told| told.heard.contains(&format!("key {KEY_ESC} released")),
            "Escape heard by the component",
        );
    });
    world.session.desktop_mut().set_overview(false);
    assert!(!world.session.desktop().is_overview_shown());
    // Left, the keyboard is back with the window that had the focus before
    // the overview opened (the brief 00-overviewescape, item 4).
    assert_eq!(active(world), Some(application_id));
    world.until(
        |told| {
            told.heard
                .contains(&format!("keyboard enter {application_id} []"))
        },
        "the keyboard back with the application",
    );
}

/// The overview's component is drawn as far as the overview is open,
/// its search, strip and dock coming with the passage: held a quarter of
/// the way under three fingers, its surface shows a quarter over what is
/// beneath it; wholly open, wholly.
///
/// Verifies: M22.7. Technique: state transition.
#[test]
fn the_overview_s_component_is_drawn_as_far_as_the_overview_is_open() {
    use atomos_compositor::desktop::Fingers;
    use atomos_compositor::input::Event;
    use atomos_wayland::seat::{Gesture, GestureUpdate};

    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let (_guest, _overview) = component(&mut world, ShellRole::Overview, 320, 240, 0xff00_ff00);
    let start_us = world.now_us();
    world.input(Event::GestureBegin {
        time_us: start_us,
        gesture: Gesture::Swipe,
        fingers: 3,
    });
    let mut time_us = start_us;
    for dy in [-16.0_f32, -60.0] {
        time_us += 10_000;
        world.input(Event::GestureUpdate {
            time_us,
            update: GestureUpdate::Swipe {
                dx: 0.0,
                dy: f64::from(dy),
            },
            fingers: Some(Fingers {
                dx: 0.0,
                dy,
                natural: true,
            }),
        });
    }
    assert!(world.session.desktop().is_overview_shown());
    world.until_session(
        |session| !session.desktop().is_damaged(),
        "the passage drawn where the fingers hold it",
    );
    // A quarter of the component's green over what is beneath: never
    // more than a quarter of it and what is beneath together.
    let [_, green, _, _] = world.pixel(10, 120);
    assert!((60..200).contains(&green), "{green}");
    // Flung on up: wholly open, wholly drawn.
    world.input(Event::GestureEnd {
        time_us: time_us + 5_000,
        cancelled: false,
    });
    world.until_session(
        |session| session.desktop().overview_progress() >= 1.0 && !session.desktop().is_damaged(),
        "the overview wholly open",
    );
    assert_eq!(world.pixel(10, 120), [0, 255, 0, 255]);
}

/// The switcher's component shown and told the switch.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_switcher(world: &mut World, application: &Window) {
    let application_id = application.surface.id().protocol_id();
    // The switcher's list: its own size, centred, never focused; while it
    // is shown it is told the entries, and the compositor draws none of
    // its own.
    let (_switcher_guest, _popup) = component(world, ShellRole::Switcher, 160, 60, 0xff80_8080);
    assert_eq!(
        part(world, ShellSurface::Switcher).location,
        Some(Point::new(80, 90))
    );
    let second = world.shown(100, 80, 0xff00_ff00);
    world.session.desktop_mut().take_shell_changes();
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    // Nothing is told until the list shows, 150 ms on.
    let early = world.session.desktop_mut().take_shell_changes();
    assert!(
        !early
            .iter()
            .any(|change| matches!(change, ShellChange::Switcher { .. })),
        "{early:?}"
    );
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    let changes = world.session.desktop_mut().take_shell_changes();
    let entries = changes.iter().find_map(|change| match change {
        ShellChange::Switcher { windows, chosen } => Some((windows.clone(), *chosen)),
        _ => None,
    });
    let numbers = (held(world, &second).number, held(world, application).number);
    assert_eq!(entries, Some((vec![numbers.0, numbers.1], 1)));
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(world), Some(application_id));
    // The list fades out on the component's surface, as gnome-shell's
    // `fadeAndDestroy` fades the popup's actor, the component told nothing
    // meanwhile, so that what fades is its list as it was; then it is told
    // the switch is over.
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        !changes
            .iter()
            .any(|change| matches!(change, ShellChange::Switcher { .. })),
        "{changes:?}"
    );
    assert!(world.session.desktop().is_animating());
    let fade = switcher_fade(world, Point::new(80, 90));
    println!("the switcher's component fading, each frame's opacity: {fade:?}");
    // Partway in some frame, never brighter than the frame before, and
    // drawn at nothing once the switch is over -- not whole again while
    // the component has still to hear it.
    let opacities: Vec<f32> = fade.iter().map(|alpha| alpha.unwrap_or(0.0)).collect();
    assert!(
        opacities.iter().any(|alpha| *alpha > 0.0 && *alpha < 1.0),
        "{fade:?}"
    );
    assert!(
        opacities.windows(2).all(|pair| pair[1] <= pair[0]),
        "{fade:?}"
    );
    assert_eq!(opacities.last(), Some(&0.0), "{fade:?}");
    world.until_session(
        |session| !session.desktop().is_switcher_shown(),
        "the list faded out",
    );
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::Switcher {
            windows: Vec::new(),
            chosen: 0
        }),
        "{changes:?}"
    );
    // The shell's windows are in no list of the shell's own, nor laid out.
    let state = world.session.desktop().whole_shell_state();
    let windows = state
        .iter()
        .filter(|change| matches!(change, ShellChange::Window { .. }))
        .count();
    assert_eq!(windows, 2, "{state:?}");
}

/// Drives the session at the deadlines it names while the switcher's list
/// shows or fades ([`World::step`]), for at most 60 frames; answers, for each frame drawn,
/// how opaque the switcher's component -- its surface placed at `at` -- is
/// drawn, none where it is not.
fn switcher_fade(world: &mut World, at: Point<Logical>) -> Vec<Option<f32>> {
    let mut frames = Vec::new();
    let mut last = world.session.desktop().frame_time_us();
    while frames.len() < 60 && world.session.desktop().is_switcher_shown() {
        if !world.step() {
            break;
        }
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        frames.push(
            desktop
                .visible(desktop.areas()[0])
                .find_map(|drawn| match drawn {
                    Drawn::Texture { place, alpha, .. } if place.location == at => Some(alpha),
                    Drawn::Texture { .. } | Drawn::Fill { .. } => None,
                }),
        );
    }
    frames
}

/// A session with a seat, two applications' windows, and the switcher's
/// component shown: the first window, the component's guest and window.
fn with_a_switcher(world: &mut World) -> (Window, Guest, Window) {
    world.session.desktop_mut().record_shell_changes(true);
    let first = world.shown(100, 80, 0xffff_0000);
    let _second = world.shown(100, 80, 0xff00_ff00);
    let (guest, popup) = component(world, ShellRole::Switcher, 160, 60, 0xff80_8080);
    (first, guest, popup)
}

/// Alt+Tab held until the switcher's list shows, and Alt let go: the
/// switch made, its list fading.
fn switched_and_fading(world: &mut World) {
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    world.key(KEY_LEFTALT, false);
    assert!(world.session.desktop().is_animating());
    world.session.desktop_mut().take_shell_changes();
}

/// Whether the switch's end was told the shell in `changes`.
fn told_over(changes: &[ShellChange]) -> bool {
    changes.contains(&ShellChange::Switcher {
        windows: Vec::new(),
        chosen: 0,
    })
}

/// How opaque the switcher's component, placed at `at`, is drawn in the
/// next frame; none where it is not drawn.
fn component_drawn(world: &mut World, at: Point<Logical>) -> Option<f32> {
    world.until_session(|session| !session.desktop().is_damaged(), "a frame drawn");
    let desktop = world.session.desktop();
    desktop
        .visible(desktop.areas()[0])
        .find_map(|drawn| match drawn {
            Drawn::Texture { place, alpha, .. } if place.location == at => Some(alpha),
            Drawn::Texture { .. } | Drawn::Fill { .. } => None,
        })
}

#[test]
fn a_switch_started_while_the_last_fades_tells_the_component_the_last_is_over() {
    // Requirement: the switcher's component shows the list of the switch
    // that runs, and none of one over (the coordinator's switcher decision
    // of 2026-12-22, points 2 and 4). Technique: state transition -- a
    // quick Alt+Tab, let go before its own list is due, while the last
    // one's list still fades; oracle: the shell told the last is over, and
    // the component drawn at nothing.
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let (_first, _guest, _popup) = with_a_switcher(&mut world);
    let at = part(&world, ShellSurface::Switcher)
        .location
        .expect("the component shown");
    switched_and_fading(&mut world);
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    world.key(KEY_LEFTALT, false);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(told_over(&changes), "{changes:?}");
    assert!(!world.session.desktop().is_switcher_shown());
    assert_eq!(component_drawn(&mut world, at).unwrap_or(0.0), 0.0);
}

#[test]
fn a_switch_is_over_at_once_where_the_session_is_not_in_front() {
    // Requirement: the component is told a switch is over without waiting
    // for a frame that does not come while the session is away from the
    // front (another session on the seat). Technique: state transition --
    // the session leaving the front while a list fades, and a switch ended
    // while away; oracle: the shell told the switch is over at once, and
    // nothing left fading.
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let (_first, _guest, _popup) = with_a_switcher(&mut world);
    switched_and_fading(&mut world);
    world.session.desktop_mut().set_in_front(false, 0);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(told_over(&changes), "{changes:?}");
    assert!(!world.session.desktop().is_switcher_shown());
    assert!(!world.session.desktop().is_animating());
    // Back in front, a switch whose list showed, ended while away.
    world.session.desktop_mut().set_in_front(true, 0);
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    world.session.desktop_mut().take_shell_changes();
    world.session.desktop_mut().set_in_front(false, 0);
    let chosen = world.session.desktop_mut().end_switcher();
    assert!(chosen.is_some());
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(told_over(&changes), "{changes:?}");
    assert!(!world.session.desktop().is_animating());
    world.key(KEY_LEFTALT, false);
}

#[test]
fn the_switcher_s_component_ended_while_it_chooses_leaves_alt_tab_switching_with_no_list() {
    // Requirement: without its component -- ended, not installed, or still
    // starting -- Alt+Tab switches all the same, with no list (the
    // coordinator's switcher decision of 2026-12-22, point 5). Technique:
    // fault injection, the component's connection ended in the middle of a
    // switch; oracle: the window chosen focused once Alt is let go, nothing
    // drawn where the component was, and no fade waited for.
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let (first, guest, popup) = with_a_switcher(&mut world);
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    let at = part(&world, ShellSurface::Switcher)
        .location
        .expect("the component shown");
    drop(popup);
    drop(guest);
    world.until_session(
        |session| {
            !session
                .desktop()
                .windows()
                .iter()
                .any(|window| window.part == Some(ShellSurface::Switcher))
        },
        "the component's window gone",
    );
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(first.surface.id().protocol_id()));
    assert!(!world.session.desktop().is_switcher_shown());
    assert!(!world.session.desktop().is_animating());
    let desktop = world.session.desktop();
    assert!(
        !desktop
            .visible(desktop.areas()[0])
            .any(|drawn| matches!(drawn, Drawn::Texture { place, .. } if place.location == at)),
        "something drawn where the component was"
    );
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
    assert_eq!(world.pixel(10, 10), background());

    // The bar gone -- ended, as a part does that its unit starts again --:
    // its room is kept, so nothing moves under the pointer while it is
    // away, and the maximised application, full screen no longer, is laid
    // out beneath where the bar comes back.
    application.toplevel.unset_fullscreen();
    world.as_guest(panel_guest, |world| {
        panel.toplevel.destroy();
        panel.xdg_surface.destroy();
        panel.surface.destroy();
        world.pump();
    });
    world.until(
        |told| {
            told.toplevel
                .last()
                .is_some_and(|(width, height, _)| (*width, *height) == (320, 208))
        },
        "the maximised window laid out beneath the bar's room",
    );
    assert!(
        world
            .session
            .desktop()
            .windows()
            .iter()
            .all(|window| window.part != Some(ShellSurface::Panel)),
        "the bar is gone"
    );
    assert_eq!(world.session.desktop().work_area(), rect(0, 32, 320, 208));
}

#[test]
fn each_connection_is_offered_exactly_the_globals_the_porting_record_lists() {
    // Security invariant, class S (the rulebook's R22.34, desktop-quality
    // SE-16 and SE-17): a privileged global -- the shell's protocol, which
    // tells every window's application and title, the lock, the sandboxes'
    // sockets -- is offered only to a connection the compositor inserted in
    // a role the access table gives it, and every connection is offered the
    // public ones. Technique: partition of every access a connection can
    // have; oracle: the porting record's table of the globals offered,
    // global for global and version for version, independently of the
    // access table.
    let mut world = World::new(60_000);
    assert_eq!(
        globals::offered(&world.told),
        globals::offered_to(None),
        "a public connection"
    );
    for role in ShellRole::ALL {
        if role == ShellRole::Prompt {
            // No component: its connection comes with a live question from
            // the login daemon alone; what it sees is held in `prompt.rs`.
            continue;
        }
        let component = world.shell(role);
        assert_eq!(
            globals::offered(&component.told),
            globals::offered_to(Some(role)),
            "{role:?}"
        );
    }
}

#[test]
fn a_public_client_that_binds_atomos_desktop_shell_v1_by_a_guessed_name_is_ended() {
    // Security invariant, class S (R22.34, SE-16): a global a connection
    // is not offered cannot be bound by its name, guessed -- the bind is
    // refused as one of no global.
    let mut world = World::new(60_000);
    let panel = world.shell(ShellRole::Panel);
    // A public client that binds it by its name, guessed, is ended as for
    // a global that does not exist.
    let (name, _, _) = panel
        .told
        .globals
        .iter()
        .find(|(_, interface, _)| interface == "atomos_desktop_shell_v1")
        .cloned()
        .expect("the panel shown the global");
    let _guessed: atomos_desktop_shell_v1::AtomosDesktopShellV1 = world.bind_name(name, 1);
    world.until(|told| told.ended, "the public client ended");
    let error = world
        .connection
        .protocol_error()
        .expect("ended by a protocol error");
    // On the registry, as libwayland's `registry_bind` posts it.
    assert_eq!(error.object_interface, "wl_registry");
    assert_eq!(error.code, 0, "wl_display.error.invalid_object");
}

/// A component in `role` that bound `atomos_desktop_shell_v1`, and what it was
/// told on binding.
fn bound_component(
    world: &mut World,
    role: ShellRole,
) -> (
    Guest,
    atomos_desktop_shell_v1::AtomosDesktopShellV1,
    Vec<String>,
) {
    let mut guest = world.shell(role);
    let shell = world.as_guest(&mut guest, |world| {
        world.bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1)
    });
    let told = told_shell(world, &mut guest);
    (guest, shell, told)
}

/// What a component knows of the desktop: the lines it was told, applied
/// in order -- the protocol's own meaning of each event.
#[derive(Debug, PartialEq, Eq, Default)]
struct View {
    /// Each window told and not told closed: its application -- the app of
    /// its client's unit --, title and workspace.
    windows: std::collections::BTreeMap<u32, String>,
    /// How many workspaces, and the active one.
    workspaces: Option<(u32, u32)>,
    /// The window with the focus, 0 for none.
    focus: Option<u32>,
    /// Whether the overview is shown.
    overview: Option<bool>,
}

/// The view `lines` leave a component that started knowing nothing.
fn fold(lines: &[String]) -> View {
    let mut view = View::default();
    for line in lines {
        let words: Vec<&str> = line.splitn(3, ' ').collect();
        let number = |at: usize| words.get(at).and_then(|word| word.parse::<u32>().ok());
        match words[0] {
            "window" => {
                let window = number(1).expect("a window's number");
                view.windows.insert(window, words[2].to_owned());
            }
            "closed" => {
                let window = number(1).expect("a window's number");
                view.windows.remove(&window);
            }
            "workspaces" => {
                // The count and the active one; the position after them
                // is the desktop's motion's.
                let rest: Vec<u32> = words[1..]
                    .join(" ")
                    .split(' ')
                    .take(2)
                    .map(|word| word.parse().expect("a number"))
                    .collect();
                view.workspaces = Some((rest[0], rest[1]));
            }
            "focus" => view.focus = number(1),
            "overview" => view.overview = Some(number(1) == Some(1)),
            _ => {}
        }
    }
    view
}

/// The desktop as it is, read through its own interface, as a component
/// should know it: the oracle a component's lines are held to.
fn view(world: &World) -> View {
    let desktop = world.session.desktop();
    let workspaces = desktop.workspaces();
    let shown = |window: &&atomos_compositor::desktop::Window| {
        window.location.is_some() && window.part.is_none()
    };
    View {
        windows: desktop
            .windows()
            .iter()
            .filter(shown)
            .map(|window| {
                (
                    window.number.0,
                    format!(
                        "{:?} {:?} {}{}{}",
                        window.app.as_ref().map_or_default(ToString::to_string),
                        window.toplevel.title().unwrap_or_default(),
                        window.workspace,
                        if window.attention { " attention" } else { "" },
                        if window.program == 0 {
                            String::new()
                        } else {
                            format!(" program {}", window.program)
                        }
                    ),
                )
            })
            .collect(),
        workspaces: Some((
            u32::try_from(workspaces.count()).expect("a count"),
            u32::try_from(workspaces.active()).expect("an index"),
        )),
        focus: Some(desktop.active_window().map_or(0, |window| window.number.0)),
        overview: Some(desktop.is_overview_shown()),
    }
}

/// The slot the overview lays the window numbered `window` out in, where
/// it has one: its rectangle.
fn slot_of(world: &World, window: u32) -> Option<(i32, i32, i32, i32)> {
    let desktop = world.session.desktop();
    let held = desktop
        .windows()
        .iter()
        .find(|held| held.number.0 == window && held.location.is_some())?;
    let slot = desktop.overview_slot(&held.toplevel.wl_surface().id())?;
    Some((
        slot.location.x,
        slot.location.y,
        slot.size.width,
        slot.size.height,
    ))
}

#[test]
fn a_component_bound_is_told_the_desktop_and_its_changes_and_is_obeyed() {
    // State transitions of the protocol (atomos-desktop-shell-v1.xml): bound, a
    // component is told the whole state closed by one `done`; each change
    // after is told and closed by `done`; each request is the window
    // manager's own act; a value out of range is `invalid_value`.
    // The application's client runs in its app's own unit, which names
    // the app each of its windows is told as.
    let (mut world, _first) = World::of_app(60_000, "org.example.First");
    let (_seat, _keyboard, _pointer) = world.seat();
    let application = world.window();
    application.toplevel.set_title(common::wire("One"));
    world.show(&application.surface, 100, 80, 0xffff_0000);
    let (mut panel, shell, told) = bound_component(&mut world, ShellRole::Panel);
    assert_eq!(fold(&told), view(&world));
    assert_eq!(told.last().map(String::as_str), Some("done"));
    assert_eq!(told.iter().filter(|line| *line == "done").count(), 1);
    // Shown by no act of the person's, it wants the person's attention.
    assert!(
        told.contains(&"window 1 \"org.example.First\" \"One\" 0 attention".to_owned()),
        "{told:?}"
    );

    // A change: told, and closed.
    application.toplevel.set_title(common::wire("Two"));
    application.surface.commit();
    world.pump();
    assert_eq!(
        told_shell(&mut world, &mut panel),
        ["window 1 \"org.example.First\" \"Two\" 0 attention", "done"]
    );
    // A second window of the application shown, then gone: told, then
    // told closed.
    let second = world.shown(60, 40, 0xff00_ff00);
    assert!(
        told_shell(&mut world, &mut panel)
            .contains(&"window 2 \"org.example.First\" \"\" 0".to_owned())
    );
    second.toplevel.destroy();
    second.surface.destroy();
    world.pump();
    assert!(told_shell(&mut world, &mut panel).contains(&"closed 2".to_owned()));

    // The overview, asked: the desktop's, told back, the window laid out
    // in the area the component asks for.
    world.as_guest(&mut panel, |_| shell.set_overview(1));
    let mut told = told_shell(&mut world, &mut panel);
    assert!(
        told.iter().any(|line| line.starts_with("overview 1 ")),
        "{told:?}"
    );
    assert!(world.session.desktop().is_overview_shown());
    world.as_guest(&mut panel, |_| {
        shell.set_overview_areas(0, 40, 320, 160, 0, 0, 0, 0, 0, 0, 0, 0);
    });
    told.extend(told_shell(&mut world, &mut panel));
    let (x, y, width, height) = slot_of(&world, 1).expect("a slot");
    assert!(
        x >= 0 && y >= 40 && x + width <= 320 && y + height <= 200,
        "{told:?}"
    );
    // The window carried to the last workspace leaves the one shown, and
    // its slot.
    let last = world.session.desktop().workspaces().count() - 1;
    let last = u32::try_from(last).expect("a workspace's index");
    world.as_guest(&mut panel, |_| shell.move_window_to_workspace(1, last));
    let _ = told_shell(&mut world, &mut panel);
    assert_eq!(slot_of(&world, 1), None);
    world.as_guest(&mut panel, |_| shell.switch_workspace(last));
    world.as_guest(&mut panel, |_| {
        shell.activate_application(common::wire("org.example.First"));
    });
    let _ = told_shell(&mut world, &mut panel);
    assert!(
        !world.session.desktop().is_overview_shown(),
        "an application raised leaves the overview"
    );

    // Raising by number, and closing, which asks the window's client.
    world.as_guest(&mut panel, |_| shell.set_overview(1));
    world.as_guest(&mut panel, |_| shell.activate_window(1));
    let _ = told_shell(&mut world, &mut panel);
    assert!(
        !world.session.desktop().is_overview_shown(),
        "a window raised leaves the overview"
    );
    let closed = world.told.closed;
    world.as_guest(&mut panel, |_| shell.close_window(1));
    let _ = told_shell(&mut world, &mut panel);
    world.until(
        |told| told.closed > closed,
        "the application asked to close",
    );

    // A workspace past the last -- one gone since it was told, as far as
    // the component knows -- is ignored, and the component kept.
    let count = world.session.desktop().workspaces().count();
    let active = world.session.desktop().workspaces().active();
    world.as_guest(&mut panel, |_| {
        shell.switch_workspace(u32::try_from(count).expect("a count"));
        shell.move_window_to_workspace(1, u32::try_from(count + 3).expect("an index"));
    });
    let _ = told_shell(&mut world, &mut panel);
    assert_eq!(world.session.desktop().workspaces().active(), active);
    assert!(!world.as_guest(&mut panel, |world| world.told.ended));

    // A value outside a request's range ends the component.
    world.as_guest(&mut panel, |_| shell.set_overview(2));
    world.as_guest(&mut panel, |world| {
        world.until(|told| told.ended, "the component ended");
    });
    let error = world.as_guest(&mut panel, |world| {
        world
            .connection
            .protocol_error()
            .expect("ended by a protocol error")
    });
    assert_eq!(error.object_interface, "atomos_desktop_shell_v1");
    assert_eq!(
        error.code,
        atomos_desktop_shell_v1::Error::InvalidValue as u32
    );
}

#[test]
fn every_component_is_told_the_desktop_as_it_is_whenever_it_binds() {
    // State transitions over the bindings: one bound; a second bound in the
    // turn a change is made, the change recorded and not yet told; the
    // first lost with its connection, no `destroy` sent; the last lost;
    // changes while none is bound, which nothing records; a third bound
    // while the overview is shown. Oracle: the desktop as its own interface
    // reads it, against what each component's lines leave it knowing.
    let mut world = World::new(60_000);
    let application = world.window();
    application.toplevel.set_title(common::wire("Before"));
    world.show(&application.surface, 100, 80, 0xffff_0000);
    let (mut first, _first_shell, mut first_told) =
        bound_component(&mut world, ShellRole::Overview);
    let mut second = world.shell(ShellRole::Switcher);
    // The change and the second binding sent, and read in one turn.
    application.toplevel.set_title(common::wire("Queued"));
    application.surface.commit();
    world.connection.flush().expect("the change sent");
    let _second_shell = world.as_guest(&mut second, |world| {
        let shell = world
            .bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1);
        world.connection.flush().expect("the binding sent");
        shell
    });
    world.pump();
    first_told.extend(told_shell(&mut world, &mut first));
    let mut second_told = told_shell(&mut world, &mut second);
    assert_eq!(fold(&first_told), view(&world));
    assert_eq!(fold(&second_told), view(&world));
    assert_eq!(
        first_told
            .iter()
            .filter(|line| line.contains("\"Queued\""))
            .count(),
        1,
        "the change told the first once: {first_told:?}"
    );

    // The first lost with its connection: the second is told on.
    drop(first);
    world.pump();
    application.toplevel.set_title(common::wire("Second only"));
    application.surface.commit();
    world.pump();
    second_told.extend(told_shell(&mut world, &mut second));
    assert_eq!(fold(&second_told), view(&world));

    // The last lost; then a title changed, a window shown and the first
    // closed, and the overview opened, while none is bound.
    drop(second);
    world.pump();
    application.toplevel.set_title(common::wire("Unseen"));
    application.surface.commit();
    let other = world.window();
    other.toplevel.set_title(common::wire("Other"));
    world.show(&other.surface, 60, 40, 0xff00_ff00);
    application.toplevel.destroy();
    application.surface.destroy();
    world.pump();
    world.session.desktop_mut().set_overview(true);
    world.pump();
    let (_third, _third_shell, third_told) = bound_component(&mut world, ShellRole::Panel);
    let known = fold(&third_told);
    assert_eq!(known, view(&world));
    assert!(
        !third_told.iter().any(|line| line.contains("\"Unseen\"")),
        "{third_told:?}"
    );
}

/// What `guest` heard until its lines leave it knowing the desktop and
/// end in `done`, appended to `lines`: the components are told a piece a
/// turn while their connections have room, and read 4 KiB at a time.
fn told_until_known(world: &mut World, guest: &mut Guest, lines: &mut Vec<String>) {
    for _ in 0..4096 {
        lines.extend(told_shell(world, guest));
        if lines.last().map(String::as_str) == Some("done") && fold(lines) == view(world) {
            return;
        }
    }
    panic!(
        "the component never came to know the desktop: {:?}",
        fold(lines)
    );
}

/// The longest app's ID there is: every name of its unit a unit's name.
fn longest_app_id() -> String {
    (2..=atomos_wayland::shell::APP_ID_BYTES)
        .rev()
        .map(|bytes| format!("a.{}", "a".repeat(bytes - 2)))
        .find(|id| id.parse::<atomos_app_id::AppId>().is_ok())
        .expect("an app's ID")
}

#[test]
fn a_flood_of_one_application_s_windows_ends_no_component_and_hides_no_other_s_window() {
    // Boundary of what is told against what a connection holds: an
    // application's two hundred windows, each told as of the longest app's
    // ID a unit names, given the longest title in dispatches of a hundred
    // while the top bar
    // reads nothing -- some 260 KB of the shell's events, where a
    // component's socket holds some 200 KB and the backend 4 KB more,
    // which, told as they came, ended the component. The top bar is told
    // them in pieces as it reads and stays; another application's window
    // shown before the flood and one shown after it are told to it. The
    // overview bound after is told the whole desktop in one group. Oracle:
    // the desktop as its own interface reads it. (One client's bound, 512
    // windows, is `atomos-wayland`'s `tests/desktop_shell.rs`' and this
    // crate's `desktop::shell` tests': a client that maps some 400 windows
    // in quick succession is ended before, in a test build, for the
    // processor time its dispatches keep the compositor --
    // `quota::DISPATCH_WINDOW`; with three hundred the flooding client
    // was ended in two runs of some eighty.)
    const FLOOD: usize = 200;
    const CHUNK: usize = 100;
    let (mut world, _other) = World::of_app(60_000, "org.example.Other");
    let (_seat, _keyboard, _pointer) = world.seat();
    let other = world.window();
    world.show(&other.surface, 60, 40, 0xff00_ff00);
    let (mut panel, _panel_shell, mut panel_told) = bound_component(&mut world, ShellRole::Panel);
    let longest = longest_app_id();
    let (mut flooding, _flooding_process) = world.app_guest(&longest);
    let windows: Vec<Window> = world.as_guest(&mut flooding, |world| {
        let windows: Vec<Window> = (0..FLOOD)
            .map(|_| {
                let window = world.window();
                let buffer = world.buffer(16, 16, 0xff00_00ff);
                window.surface.attach(Some(&buffer), 0, 0);
                window.surface.commit();
                window
            })
            .collect();
        world.until_session(
            |session| {
                session
                    .desktop()
                    .windows()
                    .iter()
                    .filter(|window| window.location.is_some() && window.part.is_none())
                    .count()
                    == FLOOD + 1
            },
            "every window shown",
        );
        let said = world.session.take_said();
        let ended = world.session.take_dropped();
        assert!(!world.told.ended, "{ended:?} {said:?}");
        windows
    });
    told_until_known(&mut world, &mut panel, &mut panel_told);
    // The titles in dispatches of a hundred, as many as the application's
    // socket takes at once, while the top bar reads nothing.
    world.as_guest(&mut flooding, |world| {
        for (chunk, windows) in windows.chunks(CHUNK).enumerate() {
            for (index, window) in windows.iter().enumerate() {
                window.toplevel.set_title(common::wire(&format!(
                    "{:04}{}",
                    chunk * CHUNK + index,
                    "t".repeat(atomos_wayland::shell::TITLE_BYTES - 4)
                )));
                window.surface.commit();
            }
            let flushed = world.connection.flush();
            assert!(
                flushed.is_ok(),
                "chunk {chunk}: {flushed:?} {:?} {:?}",
                world.session.take_dropped(),
                world.session.take_said()
            );
            world.pump();
        }
    });
    let later = world.window();
    world.show(&later.surface, 60, 40, 0xff00_ff00);
    told_until_known(&mut world, &mut panel, &mut panel_told);
    assert!(!world.as_guest(&mut panel, |world| world.told.ended));
    let known = fold(&panel_told);
    assert_eq!(
        known
            .windows
            .values()
            .filter(|told| told.starts_with("\"org.example.Other\""))
            .count(),
        2,
        "{known:?}"
    );
    assert_eq!(
        known
            .windows
            .values()
            .filter(|told| told.starts_with(&format!("{longest:?}")))
            .count(),
        FLOOD
    );
    assert_eq!(known.windows.len(), FLOOD + 2);
    assert_eq!(
        known
            .windows
            .values()
            .filter(|told| told.contains("tttt"))
            .count(),
        FLOOD
    );
    // Bound after the flood: the whole desktop, closed by one done.
    let mut overview = world.shell(ShellRole::Overview);
    let _overview_shell = world.as_guest(&mut overview, |world| {
        world.bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1)
    });
    let mut overview_told = Vec::new();
    told_until_known(&mut world, &mut overview, &mut overview_told);
    assert_eq!(
        overview_told.iter().filter(|line| *line == "done").count(),
        1
    );
    assert!(!world.as_guest(&mut overview, |world| world.told.ended));
}

#[test]
fn a_component_ended_for_a_connection_that_takes_nothing_is_forgotten_by_the_loop_which_then_rests()
{
    // State transition through the compositor's own loop -- `session::turn`
    // on the sources `session::serve_clients` adds -- and not the harness's
    // pump, which dispatches every client at every step: the top bar shuts
    // its reading, so that its socket polls writable while nothing sent it
    // can be written. The flush that fails ends it; the display forgets an
    // ended client only at a dispatch's clean-up, while the connection,
    // still awaited for room, keeps the loop's room source ready. The loop forgets
    // the component without any other client speaking, and then rests.
    // Oracle: the components the shell waits on, and the turns the loop
    // takes in a fifth of a second against the ten-millisecond turns it is
    // given.
    const LONGEST: Duration = Duration::from_millis(10);
    let mut world = World::new(60_000);
    let window = world.shown(60, 40, 0xff00_ff00);
    let (mut panel, _panel_shell, _panel_told) = bound_component(&mut world, ShellRole::Panel);
    let socket = world.as_guest(&mut panel, |world| {
        world
            .connection
            .backend()
            .poll_fd()
            .try_clone_to_owned()
            .expect("the top bar's socket duplicated")
    });
    UnixStream::from(socket)
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading shut");
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    serve_clients(&event_loop.handle(), &mut world.session).expect("the clients' sources");
    // Titles changed, a turn each, until one cannot be told: the top bar's
    // flush failed, and it was ended.
    let since = Instant::now();
    let mut count = 0;
    while world.session.desktop().shell_waiting().is_empty() {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the top bar was told every title"
        );
        window
            .toplevel
            .set_title(common::wire(&format!("title {count}")));
        window.surface.commit();
        world
            .connection
            .flush()
            .expect("the application's requests sent");
        turn(&mut event_loop, &mut world.session, LONGEST).expect("a turn");
        count += 1;
    }
    // Nothing more is sent by any client: the loop alone forgets it.
    let since = Instant::now();
    while !world.session.desktop().shell_waiting().is_empty() {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the ended top bar was never forgotten"
        );
        turn(&mut event_loop, &mut world.session, LONGEST).expect("a turn");
    }
    let since = Instant::now();
    let mut turns = 0;
    while since.elapsed() < Duration::from_millis(200) {
        turn(&mut event_loop, &mut world.session, LONGEST).expect("a turn");
        turns += 1;
    }
    assert!(turns < 100, "{turns} turns in 200 ms: the loop never rests");
}

/// A window a request of the decision table names.
#[derive(Debug, Clone, Copy)]
enum Named {
    /// The second application's window, shown on a workspace not the
    /// active one.
    Shown,
    /// A window shown once and gone since: its number given and freed.
    Gone,
    /// 0, the number of no window.
    Zero,
}

/// A workspace a request of the decision table names.
#[derive(Debug, Clone, Copy)]
enum Index {
    /// The active one, the first window's.
    Active,
    /// The second window's.
    Other,
    /// The last, always empty.
    Last,
    /// One past the last.
    Past,
    /// The largest number of the wire.
    Most,
}

/// A request of the decision table, as `atomos_desktop_shell_v1` makes it.
#[derive(Debug, Clone, Copy)]
enum Asked {
    SetOverview(u32),
    ActivateApplication(&'static str),
    ActivateWindow(Named),
    CloseWindow(Named),
    SwitchWorkspace(Index),
    MoveWindowToWorkspace(Named, Index),
    SetOverviewAreas([i32; 12]),
    ClickSwitcherApplication(Named),
    ClickSwitcherWindow(Named),
}

/// What the decision table reads of the desktop around a request: whether
/// the component was ended for it, and what the specification says each
/// request may change.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    ended: bool,
    overview: bool,
    active: usize,
    focus: Option<u32>,
    second_workspace: usize,
    closes: usize,
}

/// The decision table's application windows: the first's number and the
/// second's, and the number of the one gone.
struct Table {
    first: u32,
    second: u32,
    gone: u32,
}

impl Table {
    /// The number `named` stands for.
    const fn number(&self, named: Named) -> u32 {
        match named {
            Named::Shown => self.second,
            Named::Gone => self.gone,
            Named::Zero => 0,
        }
    }
}

/// The workspace index `index` stands for, `seen` the desktop and `count`
/// workspaces.
fn workspace_index(index: Index, seen: &Seen, count: usize) -> u32 {
    let told = |value: usize| u32::try_from(value).expect("an index");
    match index {
        Index::Active => told(seen.active),
        Index::Other => told(seen.second_workspace),
        Index::Last => told(count - 1),
        Index::Past => told(count),
        Index::Most => u32::MAX,
    }
}

/// The number of the desktop's window of the application `app_id`, as its
/// client's unit names it.
fn number_of(world: &World, app_id: &str) -> u32 {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| {
            window
                .app
                .as_ref()
                .is_some_and(|app| app.as_str() == app_id)
        })
        .map(|window| window.number.0)
        .expect("the application's window")
}

/// A window of `guest`'s client, `width` x `height`, every pixel `pixel`,
/// shown, which sets the app ID `app_id`.
fn shown_by(
    world: &mut World,
    guest: &mut Guest,
    app_id: &str,
    (width, height, pixel): (i32, i32, u32),
) -> Window {
    world.as_guest(guest, |world| {
        let window = world.window();
        window.toplevel.set_app_id(common::wire(app_id));
        world.show(&window.surface, width, height, pixel);
        window
    })
}

/// What the table reads of `world`, `second` the second window's number
/// and `ended` whether the component was ended.
fn seen(world: &World, second: u32, ended: bool) -> Seen {
    let desktop = world.session.desktop();
    Seen {
        ended,
        overview: desktop.is_overview_shown(),
        active: desktop.workspaces().active(),
        focus: desktop.active_window().map(|window| window.number.0),
        second_workspace: desktop
            .windows()
            .iter()
            .find(|window| window.number.0 == second)
            .map(|window| window.workspace)
            .expect("the second window"),
        closes: world.told.closed,
    }
}

/// What the protocol's specification (atomos-desktop-shell-v1.xml) has `asked`
/// do to `before`, `count` workspaces: `None` for a fact it leaves to the
/// window manager -- the focus once a workspace is switched or a window
/// moved -- which is not compared.
fn specified(asked: Asked, before: &Seen, table: &Table, count: usize) -> (Seen, bool) {
    let mut after = before.clone();
    let mut focus_specified = true;
    let raised = |after: &mut Seen| {
        after.focus = Some(table.second);
        after.active = before.second_workspace;
        after.overview = false;
    };
    match asked {
        // 0 leaves the overview, 1 opens it, what is already so stays so;
        // any other value is the error invalid_value.
        Asked::SetOverview(shown) => match shown {
            0 | 1 => after.overview = shown == 1,
            _ => after.ended = true,
        },
        // The most recently used window of the application raised and
        // focused, on its workspace, the overview left; nothing where the
        // application has none, and an empty identifier names none.
        Asked::ActivateApplication(app_id) => {
            if app_id == "org.example.Second" {
                raised(&mut after);
            }
        }
        // As the application's, by number; a number of no window shown is
        // ignored.
        Asked::ActivateWindow(named) => {
            if matches!(named, Named::Shown) {
                raised(&mut after);
            }
        }
        // Its client asked to close it; a number of no window shown is
        // ignored.
        Asked::CloseWindow(named) => {
            if matches!(named, Named::Shown) {
                after.closes += 1;
            }
        }
        // The workspace made the active one; past the last, ignored.
        Asked::SwitchWorkspace(index) => {
            let index = workspace_index(index, before, count);
            if let Some(index) = usize::try_from(index).ok().filter(|index| *index < count) {
                after.active = index;
                focus_specified = false;
            }
        }
        // The window moved to the active workspace, which the first window
        // keeps; a number of no window, or an index past the last, ignored.
        Asked::MoveWindowToWorkspace(named, index) => {
            let index = workspace_index(index, before, count);
            if matches!(named, Named::Shown) && usize::try_from(index).is_ok_and(|i| i < count) {
                after.second_workspace = usize::try_from(index).expect("an index");
                focus_specified = false;
            }
        }
        // A click while the switcher shows no list -- none chooses in the
        // table's states -- is ignored, whatever window it names.
        Asked::ClickSwitcherApplication(_) | Asked::ClickSwitcherWindow(_) => {}
        // Handed on as they are, of no size none; a negative width or
        // height is the error invalid_value.
        Asked::SetOverviewAreas(area) => {
            if [area[2], area[3], area[6], area[7], area[10], area[11]]
                .iter()
                .any(|size| *size < 0)
            {
                after.ended = true;
            }
        }
    }
    (after, focus_specified)
}

/// The desktop of the decision table put back as each row starts: the
/// first window focused on the active, first workspace, the second alone
/// on the next, the overview `overview`.
fn set_up(world: &mut World, table: &Table, overview: bool) {
    let desktop = world.session.desktop_mut();
    desktop.activate_window(atomos_compositor::desktop::WindowNumber(table.first));
    let second = atomos_compositor::desktop::WindowNumber(table.second);
    let last = desktop.workspaces().count() - 1;
    let on_first = desktop
        .windows()
        .iter()
        .any(|window| window.number == second && window.workspace == 0);
    if on_first {
        desktop
            .move_window_to_workspace(second, u32::try_from(last).expect("an index"))
            .expect("the last workspace");
    }
    desktop.switch_workspace(0).expect("the first workspace");
    desktop.activate_window(atomos_compositor::desktop::WindowNumber(table.first));
    desktop.set_overview(overview);
    world.pump();
}

#[test]
fn every_request_in_every_state_is_obeyed_ignored_or_refused_as_its_specification_says() {
    // Decision table of atomos_desktop_shell_v1's requests by the states their
    // outcome depends on (the shellrefuse block, 2026-12-23): each request
    // with the values of each class its specification names -- in range,
    // its edges, out of range; a window shown, gone, or 0; a workspace
    // active, another, the last, past the last -- in each state of the
    // overview, sent by a component through the real dispatch. Oracle: the
    // protocol's XML, written out in `specified`: refused requests end the
    // component with invalid_value and change nothing, obeyed ones do what
    // their description says, ignored ones change nothing at all.
    // Each application's client runs in its app's own unit, which names
    // the app its windows are of; the world's own client is the second's,
    // whose windows the rows ask to close.
    let (mut world, _second_app) = World::of_app(60_000, "org.example.Second");
    let (_seat, _keyboard, _pointer) = world.seat();
    let (mut first_app, _first_process) = world.app_guest("org.example.First");
    let _first = shown_by(
        &mut world,
        &mut first_app,
        "org.example.First",
        (100, 80, 0xffff_0000),
    );
    let second = world.window();
    second
        .toplevel
        .set_app_id(common::wire("org.example.Second"));
    world.show(&second.surface, 90, 70, 0xff00_ff00);
    // A window of no application's unit, whose identifier is empty, set
    // so: an empty identifier asked for names no application, this
    // window's neither.
    let mut plain_program = world.guest();
    let _plain = shown_by(&mut world, &mut plain_program, "", (80, 60, 0xff00_00ff));
    let (mut gone_app, _gone_process) = world.app_guest("org.example.Gone");
    let gone = shown_by(
        &mut world,
        &mut gone_app,
        "org.example.Gone",
        (70, 50, 0xff80_8080),
    );
    let table = Table {
        first: number_of(&world, "org.example.First"),
        second: number_of(&world, "org.example.Second"),
        gone: number_of(&world, "org.example.Gone"),
    };
    world.as_guest(&mut gone_app, |world| {
        gone.toplevel.destroy();
        gone.surface.destroy();
        world.pump();
    });
    world.pump();
    let last = world.session.desktop().workspaces().count() - 1;
    world
        .session
        .desktop_mut()
        .move_window_to_workspace(
            atomos_compositor::desktop::WindowNumber(table.second),
            u32::try_from(last).expect("an index"),
        )
        .expect("the last workspace");
    world.pump();

    let rows = [
        Asked::SetOverview(0),
        Asked::SetOverview(1),
        Asked::SetOverview(2),
        Asked::SetOverview(u32::MAX),
        Asked::ActivateApplication("org.example.Second"),
        Asked::ActivateApplication("org.example.None"),
        Asked::ActivateApplication("org.example.Gone"),
        Asked::ActivateApplication(""),
        Asked::ActivateWindow(Named::Shown),
        Asked::ActivateWindow(Named::Gone),
        Asked::ActivateWindow(Named::Zero),
        Asked::CloseWindow(Named::Shown),
        Asked::CloseWindow(Named::Gone),
        Asked::CloseWindow(Named::Zero),
        Asked::SwitchWorkspace(Index::Active),
        Asked::SwitchWorkspace(Index::Other),
        Asked::SwitchWorkspace(Index::Last),
        Asked::SwitchWorkspace(Index::Past),
        Asked::SwitchWorkspace(Index::Most),
        Asked::MoveWindowToWorkspace(Named::Shown, Index::Active),
        Asked::MoveWindowToWorkspace(Named::Shown, Index::Past),
        Asked::MoveWindowToWorkspace(Named::Shown, Index::Most),
        Asked::MoveWindowToWorkspace(Named::Gone, Index::Active),
        Asked::MoveWindowToWorkspace(Named::Zero, Index::Active),
        Asked::SetOverviewAreas([0, 40, 320, 160, 0, 0, 320, 40, 100, 200, 120, 40]),
        Asked::SetOverviewAreas([0; 12]),
        Asked::SetOverviewAreas([i32::MIN, i32::MAX, i32::MAX, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
        Asked::SetOverviewAreas([0, 0, -1, 10, 0, 0, 0, 0, 0, 0, 0, 0]),
        Asked::SetOverviewAreas([0, 0, 10, 10, 0, 0, 10, i32::MIN, 0, 0, 0, 0]),
        Asked::SetOverviewAreas([0, 40, 320, 160, 0, 0, 0, 0, i32::MIN, i32::MAX, i32::MAX, 1]),
        Asked::SetOverviewAreas([0, 40, 320, 160, 0, 0, 0, 0, 0, 200, -4, 40]),
        Asked::ClickSwitcherApplication(Named::Shown),
        Asked::ClickSwitcherApplication(Named::Gone),
        Asked::ClickSwitcherApplication(Named::Zero),
        Asked::ClickSwitcherWindow(Named::Shown),
        Asked::ClickSwitcherWindow(Named::Gone),
        Asked::ClickSwitcherWindow(Named::Zero),
    ];
    let (mut guest, mut shell, _told) = bound_component(&mut world, ShellRole::Overview);
    for overview in [false, true] {
        for asked in rows {
            if row(&mut world, &table, (&mut guest, &shell), asked, overview) {
                (guest, shell, _) = bound_component(&mut world, ShellRole::Overview);
            }
        }
    }
}

/// `asked` sent by the component of `shell`, its window and workspace
/// named by `table` and `before`, the workspaces `count`.
fn ask(
    shell: &atomos_desktop_shell_v1::AtomosDesktopShellV1,
    table: &Table,
    asked: Asked,
    before: &Seen,
    count: usize,
) {
    match asked {
        Asked::SetOverview(shown) => shell.set_overview(shown),
        Asked::ActivateApplication(app_id) => shell.activate_application(common::wire(app_id)),
        Asked::ActivateWindow(named) => shell.activate_window(table.number(named)),
        Asked::CloseWindow(named) => shell.close_window(table.number(named)),
        Asked::ClickSwitcherApplication(named) => {
            shell.click_switcher_application(table.number(named));
        }
        Asked::ClickSwitcherWindow(named) => shell.click_switcher_window(table.number(named)),
        Asked::SwitchWorkspace(index) => {
            shell.switch_workspace(workspace_index(index, before, count));
        }
        Asked::MoveWindowToWorkspace(named, index) => {
            shell.move_window_to_workspace(
                table.number(named),
                workspace_index(index, before, count),
            );
        }
        Asked::SetOverviewAreas(
            [
                x,
                y,
                width,
                height,
                strip_x,
                strip_y,
                strip_width,
                strip_height,
                dock_x,
                dock_y,
                dock_width,
                dock_height,
            ],
        ) => {
            shell.set_overview_areas(
                x,
                y,
                width,
                height,
                strip_x,
                strip_y,
                strip_width,
                strip_height,
                dock_x,
                dock_y,
                dock_width,
                dock_height,
            );
        }
    }
}

/// One row of the decision table: the desktop set up with the overview
/// `overview`, `asked` sent by the component, and what came of it held to
/// what the specification says. Whether the component was ended.
fn row(
    world: &mut World,
    table: &Table,
    (guest, shell): (&mut Guest, &atomos_desktop_shell_v1::AtomosDesktopShellV1),
    asked: Asked,
    overview: bool,
) -> bool {
    set_up(world, table, overview);
    let count = world.session.desktop().workspaces().count();
    let before = seen(world, table.second, false);
    assert_eq!(before.second_workspace, 1, "{asked:?}: the row's start");
    let (expected, focus_specified) = specified(asked, &before, table, count);
    world.as_guest(guest, |_| ask(shell, table, asked, &before, count));
    let told = told_shell(world, guest);
    world.pump();
    if expected.closes > before.closes {
        world.until(
            |told| told.closed > before.closes,
            "the window asked to close",
        );
    }
    let ended = world.as_guest(guest, |world| {
        world.pump();
        world.told.ended
    });
    let mut after = seen(world, table.second, ended);
    if !focus_specified {
        after.focus = expected.focus;
    }
    assert_eq!(
        after, expected,
        "{asked:?} with the overview shown: {overview}"
    );
    // Areas handed on are where the overview lays its windows out: the
    // first window's slot inside the windows' area asked for.
    if let Asked::SetOverviewAreas([x, y, width, height, ..]) = asked
        && overview
        && !ended
        && width > 0
        && height > 0
        && x >= 0
    {
        let (slot_x, slot_y, slot_width, slot_height) =
            slot_of(world, table.first).expect("the first window's slot");
        assert!(
            slot_x >= x
                && slot_y >= y
                && slot_x + slot_width <= x + width
                && slot_y + slot_height <= y + height,
            "{asked:?}: {told:?}"
        );
    }
    if ended {
        let error = world.as_guest(guest, |world| {
            world
                .connection
                .protocol_error()
                .expect("ended by a protocol error")
        });
        assert_eq!(
            (error.object_interface.as_str(), error.code),
            (
                "atomos_desktop_shell_v1",
                atomos_desktop_shell_v1::Error::InvalidValue as u32
            ),
            "{asked:?}"
        );
    }
    ended
}

/// Verifies: R21.7. Technique: state-transition, partition. Oracle:
/// specification -- "a click on an app with several windows opens its list
/// and raises nothing", one of one window raises it, and "a click on a
/// window there raises it" (the owner, 2026-12-23 07:42), each click sent
/// by the switcher's component through `atomos_desktop_shell_v1` and decided by
/// the compositor's one model.
#[test]
fn a_click_on_the_switcher_s_list_lists_an_application_of_several_windows_or_raises_one() {
    // Each application's client runs in its app's own unit, which names
    // the app its windows are of: the world's own client is Text's.
    let (mut world, _text) = World::of_app(60_000, "org.example.Text");
    let (_seat, _keyboard, _pointer) = world.seat();
    for (title, (width, height, pixel)) in [
        ("first", (100, 80, 0xffff_0000)),
        ("second", (90, 70, 0xff00_00ff)),
    ] {
        let window = world.window();
        window.toplevel.set_title(common::wire(title));
        world.launch(&window.surface);
        world.show(&window.surface, width, height, pixel);
    }
    let (mut other_app, _other_process) = world.app_guest("org.example.Other");
    world.as_guest(&mut other_app, |world| {
        let window = world.window();
        window.toplevel.set_title(common::wire("other"));
        world.launch(&window.surface);
        world.show(&window.surface, 80, 60, 0xff00_ff00);
    });
    let number = |world: &World, title: &str| titled(world, title).number.0;
    let (first_number, second_number, other_number) = (
        number(&world, "first"),
        number(&world, "second"),
        number(&world, "other"),
    );
    let (mut guest, shell, _told) = bound_component(&mut world, ShellRole::Switcher);
    let mut click =
        |world: &mut World, ask: &dyn Fn(&atomos_desktop_shell_v1::AtomosDesktopShellV1)| {
            world.as_guest(&mut guest, |world| {
                ask(&shell);
                world.pump();
            });
            world.pump();
        };
    let start = |world: &mut World| {
        world.key(KEY_LEFTALT, true);
        world.key(KEY_TAB, true);
        world.key(KEY_TAB, false);
        world.until_session(
            |session| session.desktop().is_switcher_shown(),
            "the switcher's list",
        );
    };

    // Alt+Tab onto the Text application, of two windows. A click on its
    // entry -- told by its most recently used window -- shows its windows
    // at once, that one marked, and raises nothing: the switch goes on.
    start(&mut world);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!((view.application, view.marked), (1, None));
    // While no application's windows show, a click on a window is none of
    // a list's: the switch goes on as it was.
    click(&mut world, &|shell| {
        shell.click_switcher_window(first_number);
    });
    let view = world
        .session
        .desktop()
        .switcher()
        .expect("the switch goes on");
    assert_eq!(
        (view.application, view.window, view.marked),
        (1, None, None)
    );
    assert_eq!(active_title(&world).as_deref(), Some("other"));
    click(&mut world, &|shell| {
        shell.click_switcher_application(second_number);
    });
    let view = world
        .session
        .desktop()
        .switcher()
        .expect("the switch goes on");
    assert_eq!(
        (view.application, view.window, view.marked),
        (1, Some(0), Some(0))
    );
    assert_eq!(active_title(&world).as_deref(), Some("other"));
    // A window of another application is none of the list's: ignored.
    click(&mut world, &|shell| {
        shell.click_switcher_window(other_number);
    });
    assert!(world.session.desktop().switcher().is_some());
    assert_eq!(active_title(&world).as_deref(), Some("other"));
    // A click on its other window raises that one, and ends the switch;
    // letting Alt go after it raises nothing else.
    click(&mut world, &|shell| {
        shell.click_switcher_window(first_number);
    });
    assert_eq!(active_title(&world).as_deref(), Some("first"));
    assert_eq!(world.session.desktop().switcher(), None);
    world.key(KEY_LEFTALT, false);
    assert!(!world.session.input_state().is_switching());
    assert_eq!(active_title(&world).as_deref(), Some("first"));

    // The Other application, of one window: a click on its entry raises
    // it at once.
    start(&mut world);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!(view.applications[view.application].len(), 1);
    click(&mut world, &|shell| {
        shell.click_switcher_application(other_number);
    });
    assert_eq!(active_title(&world).as_deref(), Some("other"));
    assert_eq!(world.session.desktop().switcher(), None);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active_title(&world).as_deref(), Some("other"));
}

/// Steps `world`'s clock until nothing moves -- at most ten of the
/// desktop's durations --, `each` handed the world at every frame drawn.
fn each_frame(world: &mut World, mut each: impl FnMut(&World)) -> usize {
    let until_us = world.now_us() + 10 * atomos_compositor::desktop::ANIMATION_US;
    let mut last = world.session.desktop().frame_time_us();
    let mut frames = 0;
    while world.now_us() < until_us
        && (world.session.desktop().is_animating() || world.session.deadline().is_some())
        && world.step()
    {
        let at = world.session.desktop().frame_time_us();
        if at != last {
            last = at;
            frames += 1;
            each(world);
        }
        if !world.session.desktop().is_animating() {
            break;
        }
    }
    frames
}

/// Where `surface`'s texture is drawn on the tests' output in the frame
/// shown, its alpha, and its place among everything drawn, bottom first.
fn drawn_of(
    world: &World,
    surface: &atomos_wayland_server::ObjectId,
) -> Option<(Rectangle<Logical>, f32, usize)> {
    world
        .session
        .desktop()
        .visible(common::world::whole())
        .enumerate()
        .find_map(|(index, drawn)| match drawn {
            Drawn::Texture {
                surface: Some(id),
                place,
                alpha,
                ..
            } if id == *surface => Some((place, alpha, index)),
            _ => None,
        })
}

/// Asserts that the icon of a caption, `side` pixels square, is drawn
/// where windowPreview.js puts it under the window drawn at `window`, the
/// overview `grown` of the way open: centred under it, 0.7 of the icon's
/// height above its bottom edge, grown about its centre -- within the
/// pixel the edges are rounded to.
fn assert_under(icon: Rectangle<Logical>, window: Rectangle<Logical>, side: f64, grown: f64) {
    let centre = |rect: Rectangle<Logical>| {
        (
            f64::from(rect.location.x) + f64::from(rect.size.width) / 2.0,
            f64::from(rect.location.y) + f64::from(rect.size.height) / 2.0,
        )
    };
    let (icon_x, icon_y) = centre(icon);
    let (window_x, _) = centre(window);
    let bottom = f64::from(window.location.y + window.size.height);
    let wanted_y = bottom - side * 0.7 + side / 2.0;
    assert!(
        (icon_x - window_x).abs() <= 1.0
            && (icon_y - wanted_y).abs() <= 1.0
            && (f64::from(icon.size.width) - side * grown).abs() <= 1.0
            && (f64::from(icon.size.height) - side * grown).abs() <= 1.0,
        "the icon at {icon:?} under the window at {window:?}, grown {grown}"
    );
}

/// Verifies: R21.7. Technique: state-transition, boundary. Oracle: specification.
///
/// D-20261224-1450 (Nick, 2026-12-24 14:50): "the icons move with their
/// windows", "no text under the windows by default", the title on the
/// highlight "always whole on the screen" -- frame by frame over the
/// passage, a close from the overview and the passage back, a title wider
/// than the output. The specification is atomos-desktop-shell-v1.xml's
/// `set_caption`, as windowPreview.js places a preview's icon and title
/// (`ICON_OVERLAP` 0.7, `ICON_TITLE_SPACING` 6, `_updateIconScale`,
/// `showOverlay`).
#[test]
fn a_caption_is_drawn_with_its_window_at_every_frame_and_its_title_on_the_highlight_whole() {
    const SIDE: i32 = 64;
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let first = world.shown(100, 80, 0xffff_0000);
    let second = world.shown(120, 90, 0xff00_ff00);
    let numbers = [
        held(&world, &first).number.0,
        held(&world, &second).number.0,
    ];
    let (mut overview, shell) = ready::overview_bound_and_drawn(&mut world);
    // The top bar, a surface of the shell's above the overview.
    let (_bar_guest, _bar) = component(&mut world, ShellRole::Panel, 320, 24, 0xff00_0000);
    world.as_guest(&mut overview, |world| {
        for number in numbers {
            let icon = world.bare();
            world.committed(&icon, SIDE, SIDE, 0xff00_00ff);
            // Wider than the output: moved onto it, its left edge on the
            // output's.
            let title = world.bare();
            world.committed(&title, 400, 20, 0xffff_ffff);
            shell.set_caption(number, &icon, &title);
        }
        // A caption of no window shown is ignored.
        let (icon, title) = (world.bare(), world.bare());
        shell.set_caption(99, &icon, &title);
        world.pump();
        assert!(!world.told.ended, "the component was ended");
    });
    let captions: Vec<(
        atomos_wayland_server::ObjectId,
        atomos_compositor::desktop::Caption,
    )> = [&first, &second]
        .into_iter()
        .map(|window| {
            let held = held(&world, window);
            (
                held.toplevel.wl_surface().id(),
                held.caption.clone().expect("the caption set"),
            )
        })
        .collect();
    // Frame by frame, the icon is where the window drawn in that frame puts
    // it, grown as far as the overview is open; no title is drawn.
    let check = |world: &World, grown: f64| {
        for (window, caption) in &captions {
            let (drawn, _, below) = drawn_of(world, window).expect("the window drawn");
            if grown > 0.0 {
                let (icon, _, above) = drawn_of(world, &caption.icon.id()).expect("its icon drawn");
                assert_under(icon, drawn, f64::from(SIDE), grown);
                assert!(above > below, "the icon beneath its window");
            }
            assert_eq!(drawn_of(world, &caption.title.id()), None, "a title shown");
        }
    };
    world.session.desktop_mut().set_overview(true);
    let frames = each_frame(&mut world, |world| {
        check(world, world.session.desktop().overview_progress());
    });
    assert!(frames > 3, "the passage drew {frames} frames");
    assert!((world.session.desktop().overview_progress() - 1.0).abs() < f64::EPSILON);
    // The pointer on the second window's icon, below its window: the
    // window is highlighted, and its title fades in, under the icon, moved
    // onto the output and drawn above the windows and their icons.
    let (window, caption) = &captions[1];
    let (icon, _, _) = drawn_of(&world, &caption.icon.id()).expect("its icon drawn");
    let below_window = icon.location.y + icon.size.height - 2;
    world.point(
        f64::from(icon.location.x + icon.size.width / 2),
        f64::from(below_window),
    );
    world.pump();
    assert_eq!(world.session.desktop().overview_highlighted(), Some(window));
    title_faded_in_whole(&mut world, window, caption, SIDE);
    // The other window's title is not shown.
    assert_eq!(drawn_of(&world, &captions[0].1.title.id()), None);
    title_kept_and_bar_left(&mut world, window, caption);
    // The first window closed from the overview: the second moves to its
    // new slot, its icon with it at every frame.
    each_frame(&mut world, |_| {});
    world
        .session
        .desktop_mut()
        .close_window(atomos_compositor::desktop::WindowNumber(numbers[0]));
    let mut moved = 0;
    let mut last = drawn_of(&world, window).map(|(place, _, _)| place);
    each_frame(&mut world, |world| {
        let (drawn, _, _) = drawn_of(world, window).expect("the window drawn");
        let (icon, _, _) = drawn_of(world, &caption.icon.id()).expect("its icon drawn");
        assert_under(icon, drawn, f64::from(SIDE), 1.0);
        if last != Some(drawn) {
            moved += 1;
            last = Some(drawn);
        }
    });
    assert!(moved > 1, "the window moved in {moved} frames");
    // Leaving: the icon shrinks with the passage, to nothing.
    world.session.desktop_mut().set_overview(false);
    each_frame(&mut world, |world| {
        let progress = world.session.desktop().overview_progress();
        if progress > 0.0 {
            let (drawn, _, _) = drawn_of(world, window).expect("the window drawn");
            let (icon, _, _) = drawn_of(world, &caption.icon.id()).expect("its icon drawn");
            assert_under(icon, drawn, f64::from(SIDE), progress);
        }
    });
    assert_eq!(drawn_of(&world, &caption.icon.id()), None);
}

/// Verifies: R20.3, FL-3. Technique: state-transition. Oracle:
/// observation -- the shell's `wl_buffer.release` events, each sent once
/// the compositor read the buffer. Escape: ESC-5.
///
/// The icons the shell handed over are read while the overview is shown
/// before its passage moves -- in the frame its opening asks for, which
/// draws the passage's start and nothing new -- so the passage's first
/// moving frame draws them and reads none (roadmap M22.459: read there,
/// ten windows' icons made that frame miss its blank on the test laptop).
/// An icon of a window on another workspace, which the overview lays out
/// no slot for, is not read; nor is a title, read where a frame shows it,
/// as any surface: never in a passage that highlights no window.
#[test]
fn the_icons_are_read_before_the_overview_s_passage_moves_and_drawn_from_its_first_moving_frame() {
    const SIDE: i32 = 64;
    let mut world = World::new(60_000);
    let first = world.shown(100, 80, 0xffff_0000);
    let second = world.shown(120, 90, 0xff00_ff00);
    let elsewhere = world.shown(110, 70, 0xff00_00ff);
    let numbers = [&first, &second, &elsewhere].map(|window| held(&world, window).number);
    world
        .session
        .desktop_mut()
        .move_window_to_workspace(numbers[2], 1)
        .expect("a workspace there is");
    each_frame(&mut world, |_| {});
    let (mut overview, shell) = ready::overview_bound_and_drawn(&mut world);
    let before = world.as_guest(&mut overview, |world| {
        for number in numbers {
            let icon = world.bare();
            world.committed(&icon, SIDE, SIDE, 0xff00_00ff);
            let title = world.bare();
            world.committed(&title, 400, 20, 0xffff_ffff);
            shell.set_caption(number.0, &icon, &title);
        }
        world.pump();
        world.told.released
    });
    let icons: Vec<atomos_wayland_server::ObjectId> = [&first, &second]
        .into_iter()
        .map(|window| {
            held(&world, window)
                .caption
                .clone()
                .expect("the caption set")
                .icon
                .id()
        })
        .collect();
    world.session.desktop_mut().set_overview(true);
    let since = common::world::frames(&world.session);
    world.until_session(
        |session| common::world::frames(session) > since,
        "the frame the overview's opening asks for",
    );
    let opened = world.as_guest(&mut overview, |world| {
        world.pump();
        world.told.released
    });
    assert!(
        world.session.desktop().overview_progress() <= 0.0,
        "the passage moved in the frame its opening asked for"
    );
    assert_eq!(
        opened - before,
        icons.len(),
        "the laid-out windows' icons read before the passage moved; the \
         titles and the icon of the window elsewhere not"
    );
    let mut moving = 0;
    each_frame(&mut world, |world| {
        if world.session.desktop().overview_progress() > 0.0 {
            moving += 1;
            for icon in &icons {
                assert!(drawn_of(world, icon).is_some(), "an icon not drawn");
            }
        }
    });
    assert!(moving > 3, "the passage moved in {moving} frames");
}

/// The pointer moved from the highlighted `window`'s icon onto its title,
/// of `caption`, shown: the window stays highlighted, as gnome-shell's
/// title is a child of its preview. Then onto the top bar, away from the
/// title: it left the preview, and the highlight goes with it.
fn title_kept_and_bar_left(
    world: &mut World,
    window: &atomos_wayland_server::ObjectId,
    caption: &atomos_compositor::desktop::Caption,
) {
    let (title, _, _) = drawn_of(world, &caption.title.id()).expect("the title drawn");
    world.point(
        f64::from(title.location.x + 2),
        f64::from(title.location.y + title.size.height / 2),
    );
    world.pump();
    assert_eq!(world.session.desktop().overview_highlighted(), Some(window));
    world.point(160.0, 10.0);
    world.pump();
    assert_eq!(world.session.desktop().overview_highlighted(), None);
}

/// The highlighted `window`'s title, of `caption`, faded in frame by frame
/// to whole, drawn above the windows and their icons, moved onto the output
/// and `ICON_TITLE_SPACING` under the icon of `side` pixels.
fn title_faded_in_whole(
    world: &mut World,
    window: &atomos_wayland_server::ObjectId,
    caption: &atomos_compositor::desktop::Caption,
    side: i32,
) {
    let mut alphas = Vec::new();
    each_frame(world, |world| {
        if let Some((_, alpha, _)) = drawn_of(world, &caption.title.id()) {
            alphas.push(alpha);
        }
    });
    assert!(
        alphas.windows(2).all(|pair| pair[0] <= pair[1]),
        "the title fades in: {alphas:?}"
    );
    let (title, alpha, over) = drawn_of(world, &caption.title.id()).expect("the title drawn");
    assert!((alpha - 1.0).abs() < f32::EPSILON);
    let (drawn, _, _) = drawn_of(world, window).expect("the window drawn");
    let (icon, _, under) = drawn_of(world, &caption.icon.id()).expect("its icon drawn");
    assert!(over > under, "the title above the icons");
    assert_eq!(title.location.x, 0, "{title:?}");
    assert_eq!(title.size, Size::new(400, 20));
    let wanted_top = f64::from(drawn.location.y + drawn.size.height) + f64::from(side) * 0.3 + 6.0;
    assert!(
        (f64::from(title.location.y)
            - wanted_top.min(f64::from(common::world::whole().size.height - 20)))
        .abs()
            <= 1.0,
        "the title at {title:?} under the icon at {icon:?}"
    );
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// The overview's search as gnome-shell main's (`overviewControls.js`
/// `_onSearchChanged`, 119761e5): its results take the windows' place --
/// shown, searching, cleared, frame by frame. The specification is
/// atomos-desktop-shell-v1.xml's `set_overview_areas`: an area of no size once
/// there was one hides the windows, which fade out and in again.
#[test]
fn the_windows_fade_out_while_the_search_shows_its_results_and_in_again() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let id = held(&world, &window).toplevel.wl_surface().id();
    let area = Rectangle::new(Point::new(0, 40), Size::new(320, 160));
    let none = Rectangle::default();
    world.session.desktop_mut().set_overview(true);
    world
        .session
        .desktop_mut()
        .set_overview_areas(area, none, none);
    world.until_session(
        |session| session.desktop().overview_progress() >= 1.0 && !session.desktop().is_animating(),
        "the overview wholly open",
    );
    let slot = world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("the window's slot");
    world.point(
        f64::from(slot.location.x + slot.size.width / 2),
        f64::from(slot.location.y + slot.size.height / 2),
    );
    world.pump();
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&id));
    // Searching: no area for the windows. The highlight goes, and the
    // window fades out where it is laid out.
    world
        .session
        .desktop_mut()
        .set_overview_areas(none, none, none);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    let mut alphas = Vec::new();
    each_frame(&mut world, |world| {
        alphas.push(drawn_of(world, &id).map_or(0.0, |(_, alpha, _)| alpha));
    });
    assert!(
        alphas.len() > 1 && alphas.windows(2).all(|pair| pair[0] >= pair[1]),
        "the window fades out: {alphas:?}"
    );
    assert_eq!(drawn_of(&world, &id), None);
    assert_eq!(world.session.desktop().overview_slot(&id), Some(slot));
    // Hidden, it takes neither the pointer nor the keyboard.
    world.point(
        f64::from(slot.location.x + slot.size.width / 2 + 1),
        f64::from(slot.location.y + slot.size.height / 2),
    );
    world.pump();
    world
        .session
        .desktop_mut()
        .overview_navigate(atomos_compositor::desktop::Direction::Next);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    // The search cleared: its area back, the window fades in again.
    world
        .session
        .desktop_mut()
        .set_overview_areas(area, none, none);
    let mut alphas = Vec::new();
    each_frame(&mut world, |world| {
        alphas.push(drawn_of(world, &id).map_or(0.0, |(_, alpha, _)| alpha));
    });
    assert!(
        alphas.windows(2).all(|pair| pair[0] <= pair[1]),
        "the window fades in: {alphas:?}"
    );
    let (_, alpha, _) = drawn_of(&world, &id).expect("the window drawn");
    assert!((alpha - 1.0).abs() < f32::EPSILON);
}

/// Verifies: R21.7. Technique: decision-table. Oracle: specification.
///
/// A press in the overview on a window's icon below its window, and beside
/// every window: windowPreview.js's icon is a child of the preview it
/// activates.
#[test]
fn a_press_on_a_window_s_icon_chooses_the_window() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let number = held(&world, &window).number.0;
    let (mut overview, shell) = ready::overview_bound_and_drawn(&mut world);
    world.as_guest(&mut overview, |world| {
        let icon = world.bare();
        world.committed(&icon, 64, 64, 0xff00_00ff);
        let title = world.bare();
        world.committed(&title, 80, 20, 0xffff_ffff);
        shell.set_caption(number, &icon, &title);
        world.pump();
    });
    let id = held(&world, &window).toplevel.wl_surface().id();
    let icon_id = held(&world, &window)
        .caption
        .as_ref()
        .map(|caption| caption.icon.id())
        .expect("the caption set");
    world.session.desktop_mut().set_overview(true);
    each_frame(&mut world, |_| {});
    let (icon, _, _) = drawn_of(&world, &icon_id).expect("the icon drawn");
    let slot = world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("the window's slot");
    let below = icon.location.y + icon.size.height - 2;
    assert!(
        below >= slot.location.y + slot.size.height,
        "{icon:?} {slot:?}"
    );
    world.point(
        f64::from(icon.location.x + icon.size.width / 2),
        f64::from(below),
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    assert!(!world.session.desktop().is_overview_shown());
    assert_eq!(active(&world), Some(id.protocol_id()));
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// The title of the window the keys chose -- not the pointer -- is shown,
/// above the overview's surface (its search and dock) and the top bar's,
/// and beneath a banner and the switcher, as atomos-desktop-shell-v1.xml's
/// `set_caption` says; drawn order is the oracle, last drawn on top.
#[test]
fn the_title_the_keys_chose_lies_above_the_overview_and_the_bar_and_beneath_banners_and_switcher() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let _other = world.shown(120, 90, 0xff00_ff00);
    let number = held(&world, &window).number.0;
    let (mut overview_guest, _overview) =
        component(&mut world, ShellRole::Overview, 320, 240, 0xff20_2020);
    let (_bar_guest, _bar) = component(&mut world, ShellRole::Panel, 320, 24, 0xff00_0000);
    let (_banner_guest, _banner) =
        component(&mut world, ShellRole::Notifications, 200, 40, 0xff00_00ff);
    let (_switcher_guest, _list) = component(&mut world, ShellRole::Switcher, 160, 60, 0xff80_8080);
    world.as_guest(&mut overview_guest, |world| {
        let shell = world
            .bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1);
        let icon = world.bare();
        world.committed(&icon, 64, 64, 0xff00_00ff);
        let title = world.bare();
        world.committed(&title, 80, 20, 0xffff_ffff);
        shell.set_caption(number, &icon, &title);
        world.pump();
    });
    let id = held(&world, &window).toplevel.wl_surface().id();
    let title = held(&world, &window)
        .caption
        .as_ref()
        .map(|caption| caption.title.id())
        .expect("the caption set");
    world.session.desktop_mut().set_overview(true);
    each_frame(&mut world, |_| {});
    // Chosen by the keys: highlighted, its title faded in.
    while world.session.desktop().overview_highlighted() != Some(&id) {
        world
            .session
            .desktop_mut()
            .overview_navigate(atomos_compositor::desktop::Direction::Next);
    }
    each_frame(&mut world, |_| {});
    let (_, alpha, over) = drawn_of(&world, &title).expect("the title drawn");
    assert!((alpha - 1.0).abs() < f32::EPSILON, "{alpha}");
    let order = |world: &World, part_of: ShellSurface| {
        let surface = part(world, part_of).toplevel.wl_surface().id();
        drawn_of(world, &surface).map(|(_, _, index)| index)
    };
    for beneath in [ShellSurface::Overview, ShellSurface::Panel] {
        let index = order(&world, beneath).expect("the part drawn");
        assert!(
            over > index,
            "{beneath:?} at {index} over the title at {over}"
        );
    }
    let banner = order(&world, ShellSurface::Notifications).expect("the banner drawn");
    assert!(
        banner > over,
        "the title at {over} over the banner at {banner}"
    );
    // The switcher's list, shown over the overview: above the title too.
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    each_frame(&mut world, |_| {});
    let (_, _, over) = drawn_of(&world, &title).expect("the title drawn");
    let list = order(&world, ShellSurface::Switcher).expect("the switcher drawn");
    assert!(
        list > over,
        "the title at {over} over the switcher at {list}"
    );
    world.key(KEY_LEFTALT, false);
}

/// Verifies: R21.7. Technique: decision-table. Oracle: specification.
///
/// A press on the title shown chooses its window, as gnome-shell's title
/// is a reactive child of its preview: beside the shell's surfaces, and
/// over one -- the dock's strip of the overview's surface -- which hears
/// neither the pointer nor the press there.
#[test]
fn a_press_on_the_title_shown_chooses_its_window_over_the_shell_s_surfaces_too() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let windows = [
        world.shown(100, 80, 0xffff_0000),
        world.shown(120, 90, 0xff00_ff00),
    ];
    let numbers = windows
        .each_ref()
        .map(|window| held(&world, window).number.0);
    let (mut guest, overview) = component(&mut world, ShellRole::Overview, 320, 240, 0xff20_2020);
    let region = world.as_guest(&mut guest, |world| {
        let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
        let region = compositor.create_region(&world.handle(), ());
        // Only the search's strip at the top takes input at first.
        region.add(0, 0, 320, 24);
        overview.surface.set_input_region(Some(&region));
        overview.surface.commit();
        let shell = world
            .bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1);
        for number in numbers {
            let icon = world.bare();
            world.committed(&icon, 64, 64, 0xff00_00ff);
            let title = world.bare();
            world.committed(&title, 80, 20, 0xffff_ffff);
            shell.set_caption(number, &icon, &title);
        }
        world.pump();
        region
    });
    for (round, window) in windows.iter().enumerate() {
        let id = held(&world, window).toplevel.wl_surface().id();
        world.session.desktop_mut().set_overview(true);
        each_frame(&mut world, |_| {});
        while world.session.desktop().overview_highlighted() != Some(&id) {
            world
                .session
                .desktop_mut()
                .overview_navigate(atomos_compositor::desktop::Direction::Next);
        }
        each_frame(&mut world, |_| {});
        let title = held(&world, window)
            .caption
            .as_ref()
            .map(|caption| caption.title.id())
            .expect("the caption set");
        let (place, _, _) = drawn_of(&world, &title).expect("the title drawn");
        if round == 1 {
            // The dock's strip, under the title, takes input from now on.
            world.as_guest(&mut guest, |world| {
                region.add(0, place.location.y - 4, 320, place.size.height + 8);
                overview.surface.set_input_region(Some(&region));
                overview.surface.commit();
                world.pump();
                world.told.take_heard();
            });
            world.pump();
        }
        world.point(
            f64::from(place.location.x + place.size.width / 2),
            f64::from(place.location.y + place.size.height / 2),
        );
        world.button(BTN_LEFT, true);
        world.button(BTN_LEFT, false);
        world.pump();
        assert!(
            !world.session.desktop().is_overview_shown(),
            "round {round}"
        );
        assert_eq!(active(&world), Some(id.protocol_id()), "round {round}");
        let heard = world.as_guest(&mut guest, |world| {
            world.pump();
            world.told.take_heard()
        });
        assert!(
            !heard.iter().any(|line| line.starts_with("button")),
            "round {round}: {heard:?}"
        );
        each_frame(&mut world, |_| {});
    }
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// The captions wanted, as atomos-desktop-shell-v1.xml's `captions` says: none
/// while the overview is closed; as it opens, the windows of the
/// workspace shown, each with its slot's full width; again as its layout
/// changes; and none once its leaving has ended -- not as it begins,
/// while the windows still go back with their captions.
#[test]
fn the_captions_wanted_are_the_shown_workspace_s_windows_until_the_leaving_ends() {
    let mut world = World::new(60_000);
    world.session.desktop_mut().record_shell_changes(true);
    let windows = [
        world.shown(100, 80, 0xffff_0000),
        world.shown(120, 90, 0xff00_ff00),
        world.shown(90, 70, 0xff00_00ff),
    ];
    let numbers = windows.each_ref().map(|window| held(&world, window).number);
    let ids = windows
        .each_ref()
        .map(|window| held(&world, window).toplevel.wl_surface().id());
    let desktop = world.session.desktop_mut();
    desktop
        .move_window_to_workspace(numbers[2], 1)
        .expect("a second workspace");
    let captions = |changes: &[ShellChange]| {
        changes.iter().find_map(|change| match change {
            ShellChange::Captions(captions) => Some(captions.clone()),
            _ => None,
        })
    };
    let wanted =
        |world: &World, of: &[usize]| -> Vec<(atomos_compositor::desktop::WindowNumber, u32)> {
            of.iter()
                .map(|index| {
                    let slot = world
                        .session
                        .desktop()
                        .overview_slot(&ids[*index])
                        .expect("a slot");
                    (
                        numbers[*index],
                        u32::try_from(slot.size.width).expect("a width"),
                    )
                })
                .collect()
        };
    assert_eq!(
        captions(&world.session.desktop_mut().take_shell_changes()),
        None
    );
    world.session.desktop_mut().set_overview(true);
    let opened = captions(&world.session.desktop_mut().take_shell_changes());
    let first = opened.expect("captions told as the overview opens");
    let expected = wanted(&world, &[0, 1]);
    assert!(
        first.len() == 2 && expected.iter().all(|pair| first.contains(pair)),
        "{first:?} {expected:?}"
    );
    each_frame(&mut world, |_| {});
    // A window closed: the other's slot widens, and is told.
    world.session.desktop_mut().close_window(numbers[0]);
    windows[0].toplevel.destroy();
    windows[0].surface.destroy();
    world.pump();
    let relaid = captions(&world.session.desktop_mut().take_shell_changes());
    assert_eq!(relaid, Some(wanted(&world, &[1])));
    each_frame(&mut world, |_| {});
    // Leaving: still wanted while the windows go back, none once at rest.
    world.session.desktop_mut().set_overview(false);
    assert_eq!(
        captions(&world.session.desktop_mut().take_shell_changes()),
        None
    );
    let frames = each_frame(&mut world, |world| {
        let progress = world.session.desktop().overview_progress();
        let held = captions(&world.session.desktop().whole_shell_state()).expect("captions");
        assert_eq!(held.is_empty(), progress <= 0.0, "{held:?} at {progress}");
    });
    assert!(frames > 2, "the leaving drew {frames} frames");
    assert_eq!(
        captions(&world.session.desktop_mut().take_shell_changes()),
        Some(Vec::new())
    );
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// A caption set while its window is hidden -- the shell may hear of the
/// window's hiding late, or never, as a window shown again keeps its
/// number -- is its caption when it is shown again; a caption for 0, the
/// number of a window never shown, is nobody's.
#[test]
fn a_caption_set_while_its_window_is_hidden_is_drawn_when_it_is_shown_again() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let number = held(&world, &window).number.0;
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    world.pump();
    assert_eq!(held(&world, &window).location, None);
    let never_shown = world.window();
    assert_eq!(held(&world, &never_shown).number.0, 0);
    let (mut overview, shell) = ready::overview_bound_and_drawn(&mut world);
    world.as_guest(&mut overview, |world| {
        for number in [number, 0] {
            let icon = world.bare();
            world.committed(&icon, 64, 64, 0xff00_00ff);
            let title = world.bare();
            world.committed(&title, 80, 20, 0xffff_ffff);
            shell.set_caption(number, &icon, &title);
        }
        world.pump();
        assert!(!world.told.ended, "the component was ended");
    });
    assert!(held(&world, &never_shown).caption.is_none());
    never_shown.toplevel.destroy();
    never_shown.xdg_surface.destroy();
    never_shown.surface.destroy();
    world.pump();
    let icon_id = held(&world, &window)
        .caption
        .as_ref()
        .map(|caption| caption.icon.id())
        .expect("the caption set while hidden");
    // Shown again, under its number: its icon is drawn in the overview.
    window.surface.commit();
    world.until(|told| told.configure.is_some(), "the configure");
    let serial = world.told.configure.take().expect("a serial");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, 100, 80, 0xffff_0000);
    assert_eq!(held(&world, &window).number.0, number);
    assert!(
        held(&world, &window).caption.is_some(),
        "the caption kept as it is shown again"
    );
    world.session.desktop_mut().set_overview(true);
    world.pump();
    each_frame(&mut world, |_| {});
    assert!(drawn_of(&world, &icon_id).is_some(), "the icon not drawn");
}

/// Verifies: R21.7. Technique: decision-table. Oracle: specification.
///
/// The title shown takes the pointer only where it is the topmost thing
/// drawn, as atomos-desktop-shell-v1.xml's `set_caption` stacks it: a banner lying
/// over the title the keys chose hears the press there, and the overview
/// stays, its window not chosen.
#[test]
fn a_banner_over_the_title_shown_takes_the_press_and_the_window_is_not_chosen() {
    let mut world = World::new(60_000);
    let (_seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, 0xffff_0000);
    let other = world.shown(120, 90, 0xff00_ff00);
    let number = held(&world, &window).number.0;
    let (mut overview, shell) = ready::overview_bound_and_drawn(&mut world);
    world.as_guest(&mut overview, |world| {
        let icon = world.bare();
        world.committed(&icon, 64, 64, 0xff00_00ff);
        let title = world.bare();
        world.committed(&title, 80, 20, 0xffff_ffff);
        shell.set_caption(number, &icon, &title);
        world.pump();
    });
    let whole = common::world::whole().size;
    let (mut banner_guest, _banner) = component(
        &mut world,
        ShellRole::Notifications,
        whole.width,
        whole.height,
        0x8000_00ff,
    );
    let id = held(&world, &window).toplevel.wl_surface().id();
    let other_id = held(&world, &other).toplevel.wl_surface().id();
    assert_eq!(active(&world), Some(other_id.protocol_id()));
    world.session.desktop_mut().set_overview(true);
    each_frame(&mut world, |_| {});
    while world.session.desktop().overview_highlighted() != Some(&id) {
        world
            .session
            .desktop_mut()
            .overview_navigate(atomos_compositor::desktop::Direction::Next);
    }
    each_frame(&mut world, |_| {});
    let title = held(&world, &window)
        .caption
        .as_ref()
        .map(|caption| caption.title.id())
        .expect("the caption set");
    let (place, _, over) = drawn_of(&world, &title).expect("the title drawn");
    let banner = part(&world, ShellSurface::Notifications)
        .toplevel
        .wl_surface()
        .id();
    let (banner_place, _, banner_index) = drawn_of(&world, &banner).expect("the banner drawn");
    let point = Point::new(
        place.location.x + place.size.width / 2,
        place.location.y + place.size.height / 2,
    );
    assert!(
        banner_index > over && banner_place.contains(point),
        "the banner {banner_place:?} at {banner_index} over the title {place:?} at {over}"
    );
    world.as_guest(&mut banner_guest, |world| {
        world.pump();
        world.told.take_heard();
    });
    world.point(f64::from(point.x), f64::from(point.y));
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    assert!(world.session.desktop().is_overview_shown());
    assert_eq!(active(&world), Some(other_id.protocol_id()));
    let heard = world.as_guest(&mut banner_guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.iter().any(|line| line.starts_with("button")),
        "the banner heard no press: {heard:?}"
    );
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// A window asked to close from the overview is drawn fading out with its
/// caption, as atomos-desktop-shell-v1.xml's `captions` says ("closing a window
/// from it"): its caption stays wanted, with the width it had, while it
/// departs; its client not taking it away, it comes back with it, and once
/// its client does, it is wanted no more.
#[test]
fn a_window_closed_from_the_overview_keeps_its_caption_while_it_fades_and_comes_back() {
    let mut world = World::new(60_000);
    world.session.desktop_mut().record_shell_changes(true);
    let windows = [
        world.shown(100, 80, 0xffff_0000),
        world.shown(120, 90, 0xff00_ff00),
    ];
    let numbers = windows.each_ref().map(|window| held(&world, window).number);
    let ids = windows
        .each_ref()
        .map(|window| held(&world, window).toplevel.wl_surface().id());
    let captions = |changes: &[ShellChange]| {
        changes.iter().find_map(|change| match change {
            ShellChange::Captions(captions) => Some(captions.clone()),
            _ => None,
        })
    };
    let width_of = |world: &World, index: usize| {
        let slot = world
            .session
            .desktop()
            .overview_slot(&ids[index])
            .expect("a slot");
        u32::try_from(slot.size.width).expect("a width")
    };
    world.session.desktop_mut().set_overview(true);
    each_frame(&mut world, |_| {});
    let had = width_of(&world, 0);
    let _told = world.session.desktop_mut().take_shell_changes();
    world.session.desktop_mut().close_window(numbers[0]);
    let told = captions(&world.session.desktop_mut().take_shell_changes())
        .expect("the captions told anew, the other's slot changed");
    assert!(
        told.contains(&(numbers[0], had)) && told.contains(&(numbers[1], width_of(&world, 1))),
        "{told:?}"
    );
    // Wanted at every step of its fade, until it is back in its slot.
    world.until_session(
        |session| {
            let held = captions(&session.desktop().whole_shell_state()).expect("captions");
            assert!(
                held.iter().any(|(number, _)| *number == numbers[0]),
                "{held:?}"
            );
            session.desktop().overview_slot(&ids[0]).is_some()
        },
        "the window back, its client not having taken it away",
    );
    let held = captions(&world.session.desktop().whole_shell_state()).expect("captions");
    assert!(
        held.contains(&(numbers[0], width_of(&world, 0))),
        "{held:?}"
    );
    // Its client takes it away: its caption is wanted no more.
    world.session.desktop_mut().close_window(numbers[0]);
    windows[0].toplevel.destroy();
    windows[0].surface.destroy();
    world.pump();
    let held = captions(&world.session.desktop().whole_shell_state()).expect("captions");
    assert_eq!(held, vec![(numbers[1], width_of(&world, 1))]);
}
