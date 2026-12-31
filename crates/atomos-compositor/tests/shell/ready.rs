// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview's component held ready (`atomos_compositor::desktop`'s
//! `ready`; roadmap M22.738): drawn unseen while the overview is left, its
//! menus taken as it is left, and an opening that awaits its first
//! picture -- with it, at the wait's end without it, or with none
//! connected at once.

use atomos_compositor::desktop::{
    Drawn, Found, Handed, OVERVIEW_AWAITED_US, OVERVIEW_COMPONENT, OVERVIEW_HANDED_ON,
    OVERVIEW_HELD_READY, OVERVIEW_OPENED, OverviewSaid, ShellSurface,
};
use atomos_compositor::input::Event;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_GRAB_REFUSED, COMPOSITOR_OVERVIEW_HELD, COMPOSITOR_OVERVIEW_LATE,
};
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::{
    xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::protocol::{wl_compositor, wl_surface};

use super::common::{
    self,
    world::{Guest, Window, World, key_lines},
};
use super::{BTN_LEFT, KEY_LEFTMETA, component, each_frame, part};

/// What the session keeps to say at debug of the overview's component
/// since it was last asked (`OverviewSaid`, decision 0352).
fn overview_said(world: &mut World) -> Vec<OverviewSaid> {
    world.session.desktop_mut().take_overview_said()
}

/// Pumps until the session keeps `wanted` to say at debug of the
/// overview's component, as `World::said_until` waits for an entry.
fn overview_said_until(world: &mut World, wanted: OverviewSaid) {
    let mut said = Vec::new();
    let started = std::time::Instant::now();
    while !said.contains(&wanted) {
        world.pump();
        said.extend(overview_said(world));
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never said {wanted:?}: {said:?}"
        );
        world.rest(started + Timeout::Answer.duration());
    }
}

/// Linux's code of the left Shift key.
const SHIFT: u32 = 42;

/// Linux's code of the key F.
const LETTER_F: u32 = 33;

/// Linux's code of the key I.
const LETTER_I: u32 = 23;

/// Whether the overview's component's window is among what the desktop
/// draws now.
fn overview_component_drawn(world: &World) -> bool {
    let id = part(world, ShellSurface::Overview)
        .toplevel
        .wl_surface()
        .id();
    let desktop = world.session.desktop();
    desktop.visible(desktop.areas()[0]).any(
        |drawn| matches!(drawn, Drawn::Texture { surface: Some(surface), .. } if surface == id),
    )
}

/// Verifies: R21.7, R22.29, M22.738. Technique: state-transition (left,
/// opened, left). Oracle: specification (the frame callbacks and input the
/// component hears, the desktop's drawn elements and the entry said).
///
/// The overview and its elements come in one frame, the first opening as
/// every later one (the owner, 2026-12-29 11:10; `desktop::ready`): the
/// component, shown as it starts while the overview
/// is left, is hidden -- no input, no keyboard -- yet each frame it asks
/// for is answered, so that it draws what changes unseen; Super opens the
/// overview with it drawn from the passage's first frame, and says it was
/// ready; left, it is hidden again and still drawn.
#[test]
fn the_overview_s_component_held_ready_draws_unseen_and_opens_with_the_overview() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, overview) = component(world, ShellRole::Overview, 320, 240, 0x0000_0000);
    let overview_id = overview.surface.id().protocol_id();
    assert!(!world.session.desktop().is_overview_shown());
    assert!(!overview_component_drawn(world));
    let said = overview_said(world);
    assert!(said.contains(&OverviewSaid::HeldReady), "{said:?}");
    // Said at debug as a line of no catalogue's message: its text a
    // constant, its facts in its fields (decision 0352).
    assert_eq!(OverviewSaid::HeldReady.text(), OVERVIEW_HELD_READY);
    assert_eq!(OverviewSaid::HeldReady.fields(), Vec::new());
    // Hidden, it draws: each frame it asks for is answered.
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_00ff);
        world.show(&overview.surface, 320, 240, 0x0000_00fe);
    });
    assert!(!overview_component_drawn(world));
    // A press where it would be reaches the application beneath.
    world.told.take_heard();
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().any(|line| line.starts_with("button ")),
        "{beneath:?}"
    );
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.iter().all(|line| !line.starts_with("button ")
            && !line.starts_with(&format!("keyboard enter {overview_id}"))),
        "{heard:?}"
    );
    world.session.take_said();
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    assert!(world.session.desktop().is_overview_shown());
    // The first frame of the opening draws it: its picture, never seen
    // before, read as that frame draws it.
    world.until_session(|session| !session.desktop().is_damaged(), "a frame drawn");
    assert!(overview_component_drawn(world));
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    assert!(overview_component_drawn(world));
    let said = overview_said(world);
    let ready = OverviewSaid::Opened(Found::Ready);
    assert!(said.contains(&ready), "{said:?}");
    assert_eq!(ready.text(), OVERVIEW_OPENED);
    let fields: Vec<(String, String)> = ready
        .fields()
        .iter()
        .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
        .collect();
    assert_eq!(
        fields,
        [(OVERVIEW_COMPONENT.word().to_owned(), "ready".to_owned())]
    );
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.contains(&format!("keyboard enter {overview_id} []")),
        "{heard:?}"
    );
    // Left, hidden again, and drawn unseen still.
    world.session.desktop_mut().set_overview(false);
    world.until_session(
        |session| session.desktop().overview_progress() <= 0.0,
        "the passage back",
    );
    assert!(!overview_component_drawn(world));
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
}

/// Verifies: R21.7, M22.738. Technique: state-transition (a menu opened
/// in the overview, the overview left by Super). Oracle: specification
/// (`xdg_popup.popup_done`, and the keyboard's enter heard).
///
/// The overview's component's own menu -- the search's context menu, say
/// -- takes the keys while the overview shows; the overview left takes it
/// with it, since the component's window stays shown, hidden
/// (`desktop::ready`): no menu nobody sees keeps the keyboard, which goes
/// back to the application.
#[test]
fn the_overview_left_takes_its_component_s_menus_and_gives_the_keyboard_back() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    let application_id = application.surface.id().protocol_id();
    let mut guest = world.shell(ShellRole::Overview);
    let (seat, overview) = world.as_guest(&mut guest, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        let overview = world.window();
        world.committed(&overview.surface, 320, 240, 0x0000_0000);
        (seat, overview)
    });
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    overview_settled_open(world);
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let menu = world.as_guest(&mut guest, |world| {
        world.until(|told| told.pressed.is_some(), "the press told");
        let serial = world.told.pressed.expect("the press told");
        common::menu::menu_grabbing(
            world,
            &overview.xdg_surface,
            &seat,
            serial,
            (40, 30),
            0xff00_ff00,
        )
    });
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .any(|popup| popup.grab.is_some())
    );
    // While the overview shows, its own menu takes the keys.
    common::world::heard_by(world, &mut guest);
    world.tap(LETTER_D);
    let heard = common::world::heard_by(world, &mut guest);
    assert_eq!(
        key_lines(&heard),
        ["key 32 pressed", "key 32 released"],
        "{heard:?}"
    );
    assert_eq!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .filter(|popup| popup.grab.is_some())
            .count(),
        1
    );
    world.told.take_heard();
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    assert!(!world.session.desktop().is_overview_shown());
    world.as_guest(&mut guest, |world| {
        world.until(|told| told.popups_done > 0, "the menu dismissed");
    });
    world.pump();
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard enter {application_id} []")),
        "{heard:?}"
    );
    drop(menu);
}

/// How an application's menu was granted the grab it holds as the
/// overview opens.
#[derive(Debug, Clone, Copy)]
enum Granted {
    /// With the serial of Super's press, which reaches the focused client
    /// as a modifier, before its release opens the overview.
    OnSuper,
    /// With a key's press before Super, the grab kept since.
    Earlier,
    /// With a click on the application's window.
    Clicked,
}

/// How the overview opens.
#[derive(Debug, Clone, Copy)]
enum OpenedBy {
    /// By Super, pressed and let go.
    BySuper,
    /// By the shell's request (`set_overview`).
    ByTheShell,
}

/// What the application does with its menu before the overview opens.
#[derive(Debug, Clone, Copy)]
enum MenuAsked {
    /// Shows it: it takes the keyboard.
    Shown,
    /// Gives it no buffer yet: granted, it holds the grab unshown, and the
    /// window keeps the keyboard.
    Unshown,
}

/// p, a, s, s, w, o, r, d by the kernel's key numbers: what the person
/// types into the overview's search.
const PASSWORD: [u32; 8] = [25, 30, 31, 31, 17, 24, 19, 32];

/// Linux's code of the key D.
const LETTER_D: u32 = 32;

/// The lines a client hears of `PASSWORD` typed, each key down and up.
fn password_heard() -> Vec<String> {
    PASSWORD
        .iter()
        .flat_map(|code| {
            [
                format!("key {code} pressed"),
                format!("key {code} released"),
            ]
        })
        .collect()
}

/// An application, focused, holds a menu granted as `granted` says --
/// shown or not as `menu` says -- while the overview opens as `opened`
/// says, its component `drawn` or still awaited; then the person types
/// [`PASSWORD`]. Judged: the menu is told it was dismissed, the
/// application that it left the keyboard, no grab is left, the
/// application hears none of what was typed, and the component all of
/// it, in order.
fn typed_after_the_opening_over_a_menu(
    granted: Granted,
    menu: MenuAsked,
    opened: OpenedBy,
    drawn: bool,
) {
    let case = format!("{granted:?}, {menu:?}, {opened:?}, drawn {drawn}");
    let mut world = World::new(60_000);
    let world = &mut world;
    let (seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    let mut guest = world.shell(ShellRole::Overview);
    let overview = world.as_guest(&mut guest, |world| {
        let (_seat, _keyboard, _pointer) = world.seat();
        let overview = world.window();
        if drawn {
            world.committed(&overview.surface, 320, 240, 0x0000_0000);
        }
        overview
    });
    world.pump();
    world.told.pressed = None;
    match granted {
        Granted::OnSuper => world.key(KEY_LEFTMETA, true),
        Granted::Earlier => world.tap(LETTER_D),
        Granted::Clicked => {
            let (x, y) = common::world::location(world, &application).expect("shown");
            world.point(f64::from(x) + 30.0, f64::from(y) + 20.0);
            world.button(BTN_LEFT, true);
            world.button(BTN_LEFT, false);
        }
    }
    world.until(|told| told.pressed.is_some(), "the press told");
    let serial = world.told.pressed.expect("the press told");
    let (asked, keyboard_s) = match menu {
        MenuAsked::Shown => {
            let asked = common::menu::menu_grabbing(
                world,
                &application.xdg_surface,
                &seat,
                serial,
                (20, 10),
                0,
            );
            let id = common::world::id(&asked.surface);
            (asked, id)
        }
        MenuAsked::Unshown => (
            common::menu::menu_asked(world, &application.xdg_surface, &seat, serial, (20, 10)),
            common::world::id(&application.surface),
        ),
    };
    let granted_as_asked = |world: &World| {
        world.session.desktop().popups().iter().any(|popup| {
            popup.grab.is_some() && popup.location.is_some() == matches!(menu, MenuAsked::Shown)
        })
    };
    assert!(
        granted_as_asked(world),
        "{case}: the menu's grab was refused"
    );
    world.told.popups_done = 0;
    world.told.take_heard();
    match opened {
        OpenedBy::BySuper => {
            if !matches!(granted, Granted::OnSuper) {
                world.key(KEY_LEFTMETA, true);
            }
            world.key(KEY_LEFTMETA, false);
        }
        OpenedBy::ByTheShell => world.session.desktop_mut().set_overview(true),
    }
    assert!(world.session.desktop().is_overview_shown(), "{case}");
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .all(|popup| popup.grab.is_none()),
        "{case}: a grab outlived the opening"
    );
    world.pump();
    assert_eq!(world.told.popups_done, 1, "{case}");
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard leave {keyboard_s}")),
        "{case}: {heard:?}"
    );
    common::world::heard_by(world, &mut guest);
    for code in PASSWORD {
        world.tap(code);
    }
    if !drawn {
        world.as_guest(&mut guest, |world| {
            world.show(&overview.surface, 320, 240, 0x0000_0000);
        });
    }
    overview_settled_open(world);
    world.pump();
    let heard = world.told.take_heard();
    assert!(key_lines(&heard).is_empty(), "{case}: {heard:?}");
    let heard = common::world::heard_by(world, &mut guest);
    assert_eq!(key_lines(&heard), password_heard(), "{case}: {heard:?}");
    drop(asked);
}

/// Verifies: R21.7, M22.738. Technique: state-transition (an
/// application's menu granted on Super's press, at an earlier press and
/// kept, or on a click, shown or not yet; the overview opened by Super or
/// by the shell; its component drawn or awaited). Oracle: specification
/// (the rulebook: every letter typed after Super is the search's alone;
/// attack-r33-1).
///
/// However the application's menu came by its grab, and however the
/// overview opens, the opening dismisses it -- `popup_done`, and the
/// keyboard's `leave` --, and what the person types then is the
/// component's, all of it in order, and none of it the application's: no
/// invisible menu keeps the keyboard from the overview's search.
#[test]
fn every_letter_typed_after_the_opening_is_the_search_s_whatever_menu_held_a_grab() {
    let cases = [
        (Granted::OnSuper, MenuAsked::Shown, OpenedBy::BySuper, true),
        (Granted::OnSuper, MenuAsked::Shown, OpenedBy::BySuper, false),
        (Granted::Earlier, MenuAsked::Shown, OpenedBy::BySuper, true),
        (
            Granted::Earlier,
            MenuAsked::Shown,
            OpenedBy::ByTheShell,
            false,
        ),
        (
            Granted::Clicked,
            MenuAsked::Shown,
            OpenedBy::ByTheShell,
            true,
        ),
        (Granted::Clicked, MenuAsked::Shown, OpenedBy::BySuper, false),
        (
            Granted::Earlier,
            MenuAsked::Unshown,
            OpenedBy::BySuper,
            true,
        ),
        (
            Granted::Clicked,
            MenuAsked::Unshown,
            OpenedBy::ByTheShell,
            false,
        ),
    ];
    for (granted, menu, opened, drawn) in cases {
        typed_after_the_opening_over_a_menu(granted, menu, opened, drawn);
    }
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the overview
/// opened over an application's menu with a popup of its own, and a
/// tooltip beside it). Oracle: specification (the brief overviewkeys, item
/// 2: popups without a grab stay, as under the lock; a popup above one
/// dismissed goes with it).
///
/// The opening dismisses the menu holding the grab and the popup above it,
/// each told `popup_done` and no longer placed; the tooltip over the
/// window, which holds no grab, stays placed and is told nothing.
#[test]
fn the_opening_takes_a_menu_with_its_child_and_leaves_a_tooltip() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    let mut guest = world.shell(ShellRole::Overview);
    let _overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        let overview = world.window();
        world.committed(&overview.surface, 320, 240, 0x0000_0000);
        overview
    });
    world.pump();
    let tooltip = common::menu::tooltip(world, &application.xdg_surface, (30, 10), 0);
    world.told.pressed = None;
    world.tap(LETTER_D);
    world.until(|told| told.pressed.is_some(), "the press told");
    let serial = world.told.pressed.expect("the press told");
    let menu =
        common::menu::menu_grabbing(world, &application.xdg_surface, &seat, serial, (20, 10), 0);
    let child = common::menu::tooltip(world, &menu.xdg_surface, (10, 10), 0);
    let placed = |world: &World, size: (i32, i32)| {
        world
            .session
            .desktop()
            .popups()
            .iter()
            .find(|popup| (popup.size.width, popup.size.height) == size)
            .is_some_and(|popup| popup.location.is_some())
    };
    assert!(
        [(30, 10), (20, 10), (10, 10)]
            .iter()
            .all(|size| placed(world, *size))
    );
    world.told.popups_done = 0;
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    world.pump();
    assert_eq!(world.told.popups_done, 2);
    assert!(placed(world, (30, 10)), "the tooltip was taken");
    assert!(!placed(world, (20, 10)), "the menu stayed");
    assert!(!placed(world, (10, 10)), "the menu's popup stayed");
    drop((tooltip, menu, child));
}

/// Verifies: R21.7, M22.738. Technique: state-transition (a grab asked
/// after the opening with a serial of before it). Oracle: specification
/// (`xdg_popup.popup_done`, the grab's refusal said with the serials that
/// decided it, and what the component hears).
///
/// Super's press and release reach the focused application before its
/// release opens the overview; neither serial grants it a grab after the
/// opening, which spent the last press: each menu asked with one is
/// refused and dismissed, the refusal said, and what is typed after is
/// the component's.
#[test]
fn no_serial_of_before_the_opening_grants_a_grab_after_it() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    let mut guest = world.shell(ShellRole::Overview);
    let _overview = world.as_guest(&mut guest, |world| {
        let (_seat, _keyboard, _pointer) = world.seat();
        let overview = world.window();
        world.committed(&overview.surface, 320, 240, 0x0000_0000);
        overview
    });
    world.pump();
    world.told.pressed = None;
    world.told.key_released = None;
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    world.until(
        |told| told.pressed.is_some() && told.key_released.is_some(),
        "Super told to the application",
    );
    assert!(world.session.desktop().is_overview_shown());
    overview_settled_open(world);
    world.session.take_said();
    let serials = [
        world.told.key_released.expect("the release told"),
        world.told.pressed.expect("the press told"),
    ];
    let mut menus = Vec::new();
    for (asked, serial) in serials.into_iter().enumerate() {
        world.told.popups_done = 0;
        menus.push(common::menu::menu_grabbing(
            world,
            &application.xdg_surface,
            &seat,
            serial,
            (20, 10),
            0,
        ));
        assert_eq!(world.told.popups_done, 1, "menu {asked}");
        let said = world.said_until(&COMPOSITOR_GRAB_REFUSED, "a popup's grab was refused");
        assert!(
            said.iter().any(|(_, message, line)| {
                *message == COMPOSITOR_GRAB_REFUSED.id
                    && *line
                        == format!(
                            "a popup's grab was refused: it named the serial {serial}, and no \
                             press grants one"
                        )
            }),
            "menu {asked}: {said:?}"
        );
        assert!(
            world
                .session
                .desktop()
                .popups()
                .iter()
                .all(|popup| popup.grab.is_none()),
            "menu {asked}"
        );
    }
    common::world::heard_by(world, &mut guest);
    world.told.take_heard();
    for code in PASSWORD {
        world.tap(code);
    }
    world.pump();
    let heard = world.told.take_heard();
    assert!(key_lines(&heard).is_empty(), "{heard:?}");
    let heard = common::world::heard_by(world, &mut guest);
    assert_eq!(key_lines(&heard), password_heard(), "{heard:?}");
    drop(menus);
}

/// A part of the shell playing `role`, its window `size` large, opens a
/// menu by a click on it while the overview shows; then the person types
/// D. What the part and the overview's component heard of it.
fn typed_over_a_part_s_menu(role: ShellRole, size: (i32, i32)) -> (Vec<String>, Vec<String>) {
    let mut world = World::new(60_000);
    let world = &mut world;
    let _seat = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    let mut part_guest = world.shell(role);
    let (part_seat, part_window) = world.as_guest(&mut part_guest, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        let window = world.window();
        world.committed(&window.surface, size.0, size.1, 0xff00_0000);
        (seat, window)
    });
    let mut guest = world.shell(ShellRole::Overview);
    let _overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        let overview = world.window();
        world.committed(&overview.surface, 320, 240, 0x0000_0000);
        overview
    });
    world.tap(KEY_LEFTMETA);
    overview_settled_open(world);
    let at = world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| {
            window
                .part
                .is_some_and(|part| part != ShellSurface::Overview)
        })
        .and_then(|window| window.location)
        .expect("the part shown");
    world.as_guest(&mut part_guest, |world| world.told.pressed = None);
    world.point(f64::from(at.x) + 10.0, f64::from(at.y) + 10.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let menu = world.as_guest(&mut part_guest, |world| {
        world.until(|told| told.pressed.is_some(), "the click told to the part");
        let serial = world.told.pressed.expect("the click told");
        common::menu::menu_grabbing(
            world,
            &part_window.xdg_surface,
            &part_seat,
            serial,
            (20, 10),
            0xff00_ff00,
        )
    });
    assert!(world.session.desktop().is_overview_shown());
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .any(|popup| popup.grab.is_some() && popup.location.is_some()),
        "{role:?}: the menu's grab was refused"
    );
    common::world::heard_by(world, &mut guest);
    common::world::heard_by(world, &mut part_guest);
    world.tap(LETTER_D);
    let part_heard = common::world::heard_by(world, &mut part_guest);
    let component_heard = common::world::heard_by(world, &mut guest);
    drop(menu);
    (part_heard, component_heard)
}

/// Verifies: R21.7, M22.738. Technique: partition (the parts whose menu
/// opens over the overview: the top bar, which takes the keys, and the
/// banners' component, a part whose menu does not). Oracle: specification
/// (the rulebook: while the overview shows, the keyboard is its
/// component's or a menu of its own or the top bar's, never another's).
///
/// A menu of the top bar's -- its clock's, say -- opened over the overview
/// takes the keys, and the search hears none of them meanwhile; a menu of
/// a banner's opened there takes none, and the search hears them all.
#[test]
fn over_the_overview_the_top_bar_s_menu_takes_the_keys_and_no_other_part_s() {
    let pressed_and_released = ["key 32 pressed", "key 32 released"];
    let (bar, component) = typed_over_a_part_s_menu(ShellRole::Panel, (320, 32));
    assert_eq!(key_lines(&bar), pressed_and_released, "{bar:?}");
    assert!(key_lines(&component).is_empty(), "{component:?}");
    let (banner, component) = typed_over_a_part_s_menu(ShellRole::Notifications, (200, 40));
    assert!(key_lines(&banner).is_empty(), "{banner:?}");
    assert_eq!(key_lines(&component), pressed_and_released, "{component:?}");
}

/// Waits until the overview is wholly open.
fn overview_settled_open(world: &mut World) {
    world.until_session(
        |session| session.desktop().overview_progress() >= 1.0,
        "the overview open",
    );
}

/// The names of the fields `said` carries, in their order.
fn field_names(said: OverviewSaid) -> Vec<String> {
    said.fields()
        .iter()
        .map(|field| field.name().word().to_owned())
        .collect()
}

/// The fields `said` carries, each its name and its value, in their order.
fn field_pairs(said: OverviewSaid) -> Vec<(String, String)> {
    said.fields()
        .iter()
        .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
        .collect()
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the component's
/// window shown after Super). Oracle: specification (the passage's
/// progress, the drawn elements, the input heard and the entry said).
///
/// An opening whose component is connected but has shown no picture yet
/// waits for it -- no frame shows the overview without it, and the
/// application beneath hears nothing of what is given meanwhile -- and
/// opens with the frame that shows it, saying how long it waited; what was
/// given meanwhile, its first frame slowed, is handed to the component
/// once it has the keyboard, a press and keys and modifiers in the order
/// given, in the frame that reads its picture (`desktop::ready`; the
/// coordinator, 2026-12-29: of "filesgrid" typed at once only "d"
/// arrived), and says what went where.
#[test]
fn an_opening_awaits_its_component_s_first_picture_and_opens_with_it() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    // Connected, its window made and configured, not yet drawn: as GTK's
    // is between its start and its first frame.
    let mut guest = world.shell(ShellRole::Overview);
    let overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.window()
    });
    world.session.take_said();
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    assert!(world.session.desktop().is_overview_shown());
    // A click, and what is typed -- Shift+F, then I -- are the
    // component's, once it shows: the overview, not yet seen, stays asked
    // for, and the application beneath hears nothing.
    world.told.take_heard();
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    for (code, pressed) in TYPED_AWAITING {
        world.key(code, pressed);
    }
    world.pump();
    assert!(world.session.desktop().is_overview_shown());
    let beneath = world.told.take_heard();
    assert!(
        beneath
            .iter()
            .all(|line| !line.starts_with("button ") && !line.starts_with("key ")),
        "{beneath:?}"
    );
    // Half the wait gone, the opening still awaits; its end, where what
    // is held is dropped, is the test below's.
    let now = world.now_us();
    world
        .session
        .advance(now + OVERVIEW_AWAITED_US / 2)
        .expect("a turn of the loop");
    assert!(world.session.desktop().overview_progress() <= 0.0);
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
    world.until_session(|session| !session.desktop().is_damaged(), "a frame drawn");
    assert!(overview_component_drawn(world));
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let said = overview_said(world);
    let awaited = said.iter().find_map(|said| match said {
        OverviewSaid::Opened(Found::Awaited { typed: true, .. }) => Some(*said),
        _ => None,
    });
    let awaited = awaited.unwrap_or_else(|| panic!("no awaited opening said: {said:?}"));
    assert_eq!(
        field_names(awaited),
        [
            "ATOMOS_OVERVIEW_COMPONENT",
            "ATOMOS_OVERVIEW_AWAITED_USEC",
            "ATOMOS_OVERVIEW_TYPED_HELD"
        ]
    );
    // What was held handed on, said at debug as a line of no catalogue's
    // message: where it went in its fields, never what nor how much
    // (decision 0352).
    let handed = OverviewSaid::HandedOn(Handed {
        to_component: true,
        presses: true,
        ..Handed::default()
    });
    assert!(said.contains(&handed), "{said:?}");
    assert_eq!(handed.text(), OVERVIEW_HANDED_ON);
    assert_eq!(
        field_pairs(handed),
        [
            ("ATOMOS_OVERVIEW_KEYS_TO_COMPONENT", "true"),
            ("ATOMOS_OVERVIEW_PRESSES_TO_SURFACE", "true"),
            ("ATOMOS_OVERVIEW_PRESSES_UNREACHED", "false"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "key 23 released"),
            "what was typed handed on",
        );
        world.told.take_heard()
    });
    typed_in_order(&heard, overview_id);
    clicked_before_the_keys(&heard, overview_id);
    world.pump();
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().all(|line| !line.starts_with("button ")),
        "{beneath:?}"
    );
}

/// Asserts that `heard`, what the component of the surface numbered
/// `overview_id` heard, holds the click made at 150, 110 while the opening
/// awaited it, at its point, once, before the keys typed after it.
fn clicked_before_the_keys(heard: &[String], overview_id: u32) {
    let clicked: Vec<&str> = heard
        .iter()
        .filter(|line| line.starts_with("pointer enter ") || line.starts_with("button "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        clicked,
        [
            format!("pointer enter {overview_id} 150 110").as_str(),
            "button 272 pressed",
            "button 272 released"
        ],
        "{heard:?}"
    );
    let at = |wanted: &str| heard.iter().position(|line| line == wanted);
    assert!(
        at("button 272 released") < at("key 42 pressed"),
        "{heard:?}"
    );
}

/// What [`an_opening_awaits_its_component_s_first_picture_and_opens_with_it`]
/// types while the component's first picture is awaited: Shift+F, then
/// I.
const TYPED_AWAITING: [(u32, bool); 6] = [
    (SHIFT, true),
    (LETTER_F, true),
    (LETTER_F, false),
    (SHIFT, false),
    (LETTER_I, true),
    (LETTER_I, false),
];

/// Shift, as the keyboard's modifiers say it held: XKB's first modifier.
const SHIFT_DEPRESSED: &str = "modifiers 1 ";

/// Asserts that `heard`, what the component of the surface numbered
/// `overview_id` heard, is [`TYPED_AWAITING`] after its keyboard's enter,
/// in order, each key under the modifiers it was typed with.
fn typed_in_order(heard: &[String], overview_id: u32) {
    let entered = heard
        .iter()
        .position(|line| *line == format!("keyboard enter {overview_id} []"))
        .unwrap_or_else(|| panic!("no keyboard enter: {heard:?}"));
    let after = &heard[entered..];
    let keys: Vec<&str> = after
        .iter()
        .filter(|line| line.starts_with("key "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "key 42 pressed",
            "key 33 pressed",
            "key 33 released",
            "key 42 released",
            "key 23 pressed",
            "key 23 released"
        ],
        "{heard:?}"
    );
    // The modifiers last told before each letter: Shift with F, none
    // with I.
    let modifiers_before = |key: &str| {
        let at = after
            .iter()
            .position(|line| line == key)
            .unwrap_or_else(|| panic!("{key} not heard: {heard:?}"));
        after[..at]
            .iter()
            .rev()
            .find(|line| line.starts_with("modifiers "))
            .cloned()
            .unwrap_or_default()
    };
    assert!(
        modifiers_before("key 33 pressed").starts_with(SHIFT_DEPRESSED),
        "{heard:?}"
    );
    assert!(
        modifiers_before("key 23 pressed").starts_with("modifiers 0 "),
        "{heard:?}"
    );
}

/// A toplevel window of the client's, its initial commit made, its first
/// configure not awaited: as GTK's is between its start and its first
/// configure.
fn unconfigured(
    world: &World,
) -> (
    wl_surface::WlSurface,
    xdg_surface::XdgSurface,
    xdg_toplevel::XdgToplevel,
) {
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    surface.commit();
    (surface, xdg_surface, toplevel)
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the screen
/// taken, then its content revealed by the top bar's first frame; or
/// Super before that), partition (asked or not). Oracle: specification
/// (the component's first configure, the passage and the entry said).
///
/// The overview's component draws after the session's first picture: its
/// first configure is held while the handover frame covers the content,
/// and sent once the content is revealed, so that what it draws as it
/// starts takes nothing from the top bar's first frame (the coordinator's
/// ruling of 2026-12-29 on finding 2 of the block's review); an opening
/// asked before that sends it at once and awaits its picture
/// (`desktop::ready`).
#[test]
fn the_overview_s_component_is_configured_once_the_content_is_revealed_or_as_it_is_asked_for() {
    for asked in [false, true] {
        let mut world = World::new(60_000);
        let world = &mut world;
        let (_seat, _keyboard, _pointer) = world.seat();
        world.session.set_attributing(true);
        let now = world.now_us();
        world.session.take_screen(None, true, now);
        let mut guest = world.shell(ShellRole::Overview);
        let (surface, xdg_surface, _toplevel) = world.as_guest(&mut guest, |world| {
            let _seat = world.seat();
            let made = unconfigured(world);
            for _ in 0..4 {
                world.pump();
                world.rest(std::time::Instant::now());
            }
            made
        });
        assert!(guest.told.configure.is_none(), "asked: {asked}");
        assert!(world.session.desktop().handover_frame().is_some());
        if asked {
            world.session.take_said();
            world.key(KEY_LEFTMETA, true);
            world.key(KEY_LEFTMETA, false);
        } else {
            // The top bar draws: the content is revealed.
            let _bar = component(world, ShellRole::Panel, 320, 32, 0xff20_2020);
            world.until_session(
                |session| session.desktop().handover_frame().is_none(),
                "the content revealed",
            );
        }
        world.as_guest(&mut guest, |world| {
            world.until(
                |told| told.configure.is_some(),
                "the component's first configure",
            );
            let serial = world.told.configure.take().expect("a serial");
            xdg_surface.ack_configure(serial);
            world.show(&surface, 320, 240, 0x0000_0000);
        });
        if asked {
            world.until_session(
                |session| session.desktop().overview_progress() > 0.0,
                "the passage under way",
            );
            let said = overview_said(world);
            assert!(
                said.iter()
                    .any(|said| matches!(said, OverviewSaid::Opened(Found::Awaited { .. }))),
                "{said:?}"
            );
        } else {
            assert!(!world.session.desktop().is_overview_shown());
            overview_said_until(world, OverviewSaid::HeldReady);
        }
    }
}

/// Verifies: R21.7, M22.738. Technique: boundary-value (the turn just
/// before the wait's end and the one at it), partition (a component
/// connected, one gone, or none to come). Oracle: specification ([`OVERVIEW_AWAITED_US`], the
/// passage's progress and the entries said).
///
/// A component that shows no picture holds the overview no longer than
/// [`OVERVIEW_AWAITED_US`]: at its end the overview opens without it, said
/// as a warning, and so it does where the component is gone and none comes
/// after it; and with no component to come at all nothing is awaited
/// (`desktop::ready`).
#[test]
fn an_opening_opens_without_its_component_at_the_wait_s_end_and_awaits_none_unconnected() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let mut guest = world.shell(ShellRole::Overview);
    let overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.window()
    });
    world.session.take_said();
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    // The wait's end is the desktop's next deadline: the press's time and
    // the bound past it.
    let now = world.now_us();
    let due = world
        .session
        .desktop()
        .deadline()
        .expect("the wait's end due");
    assert!(
        due > now && due <= now + OVERVIEW_AWAITED_US,
        "{due} from {now}"
    );
    world.session.advance(due - 1).expect("a turn of the loop");
    assert!(world.session.desktop().overview_progress() <= 0.0);
    world.session.advance(due).expect("a turn of the loop");
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_OVERVIEW_LATE.id,
            "the overview's component showed no picture within 3000 ms: the overview opens \
             without its search and dock"
                .to_owned()
        )),
        "{said:?}"
    );
    // Left, and the component gone: another is awaited, no longer.
    world.session.desktop_mut().set_overview(false);
    drop(overview);
    drop(guest);
    world.until_session(
        |session| session.desktop().overview_progress() <= 0.0 && !overview_held(session.desktop()),
        "the passage back, and the component gone",
    );
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    let due = world
        .session
        .desktop()
        .deadline()
        .expect("the wait's end due");
    world.session.advance(due - 1).expect("a turn of the loop");
    assert!(world.session.desktop().overview_progress() <= 0.0);
    world.session.advance(due).expect("a turn of the loop");
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let said = common::named(world.session.take_said());
    assert!(
        said.iter()
            .any(|(_, name, _)| *name == COMPOSITOR_OVERVIEW_LATE.id),
        "{said:?}"
    );
    // No component to come at all: opened at once.
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let said = overview_said(world);
    assert!(
        said.contains(&OverviewSaid::Opened(Found::Unconnected)),
        "{said:?}"
    );
}

/// The overview's component bound as [`super::bound_component`] binds one, its
/// first picture drawn unseen and read, as the desktop's own is before a
/// person presses Super: an opening awaits none. Its window is clear and
/// takes no press, as the product's beside its search and its dock.
pub(crate) fn overview_bound_and_drawn(world: &mut World) -> (Guest, AtomosDesktopShellV1) {
    let (mut guest, shell, _) = super::bound_component(world, ShellRole::Overview);
    world.as_guest(&mut guest, |world| {
        let window = world.window();
        let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
        let nowhere = compositor.create_region(&world.handle(), ());
        window.surface.set_input_region(Some(&nowhere));
        world.committed(&window.surface, 320, 240, 0x0000_0000);
    });
    each_frame(world, |_| {});
    world.as_guest(&mut guest, World::pump);
    (guest, shell)
}

/// Whether `desktop` holds a window of the overview's component.
fn overview_held(desktop: &atomos_compositor::desktop::Desktop) -> bool {
    desktop
        .windows()
        .iter()
        .any(|window| window.part == Some(ShellSurface::Overview))
}

/// How far the overview's component has come as Super is pressed.
#[derive(Debug, Clone, Copy)]
enum Come {
    /// The session's first was not started yet.
    NotStarted,
    /// The one before is gone, the next not started or not connected: the
    /// compositor is told of neither.
    Gone,
    /// Connected, and silent.
    Connected,
    /// Told the globals, its windows' interface not bound.
    Introduced,
    /// Its windows' interface bound, no window made.
    Bound,
    /// Its window made and configured, not drawn.
    Made,
}

/// Linux's code of the Return key.
const RETURN: u32 = 28;

/// A word and Return typed after Super, the component come as far as `come`
/// says, which goes on from there and draws: both reach it whole.
fn typed_as_the_component_came(come: Come) {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    // As a desktop's session says at its start.
    world.session.desktop_mut().await_overview_component();
    if matches!(come, Come::Gone) {
        drop(component(world, ShellRole::Overview, 320, 240, 0x0000_0000));
        world.until_session(
            |session| !overview_held(session.desktop()),
            "the component gone",
        );
    }
    let mut early = match come {
        Come::NotStarted | Come::Gone => None,
        Come::Connected => Some(world.shell_silent(ShellRole::Overview)),
        Come::Introduced | Come::Bound | Come::Made => Some(world.shell(ShellRole::Overview)),
    };
    let mut made = None;
    if let Some(guest) = &mut early {
        world.as_guest(guest, |world| match come {
            Come::Bound => {
                let _wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
                world.pump();
            }
            Come::Made => {
                let _seat = world.seat();
                made = Some(world.window());
            }
            Come::NotStarted | Come::Gone | Come::Connected | Come::Introduced => {}
        });
    }
    let _ = overview_said(world);
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    // Super itself is told to the window beneath, what follows is not.
    world.pump();
    world.told.take_heard();
    for (code, pressed) in TYPED_AWAITING
        .into_iter()
        .chain([(RETURN, true), (RETURN, false)])
    {
        world.key(code, pressed);
    }
    world.pump();
    // Return, as every key, is the component's: it chose no window and
    // left no overview, and nothing opened yet.
    assert!(world.session.desktop().is_overview_shown(), "{come:?}");
    assert!(
        world.session.desktop().overview_progress() <= 0.0,
        "{come:?}"
    );
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().all(|line| !line.starts_with("key ")),
        "{come:?}: {beneath:?}"
    );
    // The component goes on to its first picture.
    let mut guest = early.unwrap_or_else(|| world.shell_silent(ShellRole::Overview));
    if matches!(come, Come::NotStarted | Come::Gone | Come::Connected) {
        world.introduce_guest(&mut guest);
    }
    let overview = world.as_guest(&mut guest, |world| {
        let window = made.unwrap_or_else(|| {
            let _seat = world.seat();
            world.window()
        });
        world.show(&window.surface, 320, 240, 0x0000_0000);
        window
    });
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let said = overview_said(world);
    assert!(
        said.iter().any(|said| matches!(
            said,
            OverviewSaid::Opened(Found::Awaited { typed: true, .. })
        )),
        "{come:?}: {said:?}"
    );
    word_and_return_heard_once(world, &mut guest, &overview, &format!("{come:?}"));
}

/// Asserts that `guest`, whose window `overview` is, hears
/// [`TYPED_AWAITING`] and Return, in order and once, and the window
/// beneath no key.
fn word_and_return_heard_once(world: &mut World, guest: &mut Guest, overview: &Window, case: &str) {
    let heard = world.as_guest(guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "key 28 released"),
            "what was typed handed on",
        );
        // Whatever were handed on again comes with the frames after.
        each_frame(world, |_| {});
        world.pump();
        world.told.take_heard()
    });
    let entered = heard
        .iter()
        .position(|line| line.starts_with("key 28 "))
        .expect("Return heard");
    typed_in_order(&heard[..entered], overview.surface.id().protocol_id());
    let from_return: Vec<&String> = heard[entered..]
        .iter()
        .filter(|line| line.starts_with("key "))
        .collect();
    assert_eq!(from_return, ["key 28 pressed", "key 28 released"], "{case}");
    world.pump();
    let beneath = world.told.take_heard();
    assert!(!heard_input(&beneath), "{case}: {beneath:?}");
}

/// Verifies: R21.7, M22.738. Technique: partition (how far the component
/// has come). Oracle: specification (the input the component hears, and
/// the opening said).
///
/// A word and Return typed right after Super reach the overview's
/// component whole, however far its start has come: none started yet, the
/// one before gone, one connected and silent, told the globals, its
/// windows' interface bound, its window made and not drawn. A component
/// connected a moment ago was taken for none: the word was held for no
/// one (the owner, 2026-12-29: a lost key "darf auf gar keinen Fall
/// sein"). Escape: ESC-107.
#[test]
fn a_word_and_return_after_super_reach_the_component_however_far_it_has_come() {
    for come in [
        Come::NotStarted,
        Come::Gone,
        Come::Connected,
        Come::Introduced,
        Come::Bound,
        Come::Made,
    ] {
        typed_as_the_component_came(come);
    }
}

/// Verifies: R21.7, M22.738. Technique: state-transition (a key at every
/// stage of the component's start). Oracle: specification (the input each
/// client hears). Escape: ESC-107.
///
/// Typed on while the component comes -- a key before it connects, one
/// once it is connected, told the globals, its windows' interface bound,
/// its window made --, the word and Return reach it in order, each key
/// once, and the window beneath none.
#[test]
fn a_word_typed_while_the_component_comes_reaches_it_in_order_and_once() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.desktop_mut().await_overview_component();
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    world.pump();
    world.told.take_heard();
    let mut typed = TYPED_AWAITING
        .into_iter()
        .chain([(RETURN, true), (RETURN, false)]);
    let mut keys = |world: &mut World, how_many: usize| {
        for (code, pressed) in typed.by_ref().take(how_many) {
            world.key(code, pressed);
        }
    };
    keys(world, 2);
    let mut guest = world.shell_silent(ShellRole::Overview);
    keys(world, 1);
    world.introduce_guest(&mut guest);
    keys(world, 1);
    world.as_guest(&mut guest, |world| {
        let _wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        world.pump();
    });
    keys(world, 2);
    let overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.window()
    });
    keys(world, 2);
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
    word_and_return_heard_once(world, &mut guest, &overview, "a key at every stage");
}

/// Super pressed where the overview is closed: whether its opening awaits a
/// component, to the end of the bound and not a turn less, or opens at
/// once, as the session says of it. It is closed again.
fn press_waits(world: &mut World) -> bool {
    let _ = overview_said(world);
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    world.pump();
    let at_once = overview_said(world).contains(&OverviewSaid::Opened(Found::Unconnected));
    if !at_once {
        let due = world
            .session
            .desktop()
            .deadline()
            .expect("the wait's end due");
        let late = |world: &mut World| {
            common::named(world.session.take_said())
                .iter()
                .any(|(_, name, _)| *name == COMPOSITOR_OVERVIEW_LATE.id)
        };
        world.session.advance(due - 1).expect("a turn of the loop");
        assert!(!late(world), "late before the bound");
        world.session.advance(due).expect("a turn of the loop");
        assert!(late(world), "neither at once nor late");
    }
    world.session.desktop_mut().set_overview(false);
    each_frame(world, |_| {});
    !at_once
}

/// Verifies: R21.7, M22.738. Technique: state-transition (no component
/// comes, a wait ran out, one connects, one drew and is gone). Oracle:
/// specification (when the passage starts). Escape: ESC-107.
///
/// A component gone for good costs one wait, not one a press: once an
/// opening awaited one for the whole bound and none bound its windows'
/// interface, the next opens at once without it. One that connects is
/// awaited again, one that bound the interface at every press, and so is
/// the next after one that drew.
#[test]
fn a_component_gone_for_good_costs_one_wait_and_one_that_comes_back_is_awaited_again() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    world.session.desktop_mut().await_overview_component();
    assert!(press_waits(world), "none came yet");
    assert!(!press_waits(world), "a whole wait ran out");
    assert!(!press_waits(world), "and the press after");
    // One that connects and hangs there: awaited once.
    let silent = world.shell_silent(ShellRole::Overview);
    assert!(press_waits(world), "one connected");
    assert!(!press_waits(world), "and bound nothing in a whole wait");
    drop(silent);
    // One that binds, and hangs: on its way at every press.
    let mut guest = world.shell(ShellRole::Overview);
    world.as_guest(&mut guest, |world| {
        let _wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        world.pump();
    });
    assert!(press_waits(world), "one bound");
    assert!(press_waits(world), "and the press after");
    drop(guest);
    // One that draws, and is gone: the next is awaited.
    let drew = component(world, ShellRole::Overview, 320, 240, 0x0000_0000);
    world.until_session(|session| overview_held(session.desktop()), "its window");
    drop(drew);
    world.until_session(
        |session| !overview_held(session.desktop()),
        "the component gone",
    );
    assert!(press_waits(world), "started again");
    assert!(!press_waits(world), "and never came");
}

/// Verifies: R21.7, M22.738. Technique: partition (how far a component that
/// never draws has come). Oracle: specification (the input each client
/// hears, and the entries said). Escape: ESC-107.
///
/// Where no component ever shows a picture -- none comes, or one hangs
/// once connected, told the globals, or its windows' interface bound --,
/// the overview opens at the wait's end, and what was typed until then and
/// after goes to no one: not to the window beneath, nor to the component.
#[test]
fn what_is_typed_where_no_component_ever_draws_goes_to_no_one() {
    for come in [
        Come::NotStarted,
        Come::Connected,
        Come::Introduced,
        Come::Bound,
    ] {
        let mut world = World::new(60_000);
        let world = &mut world;
        let (_seat, _keyboard, _pointer) = world.seat();
        let _application = world.shown(320, 240, 0xffff_0000);
        world.session.desktop_mut().await_overview_component();
        let mut guest = match come {
            Come::NotStarted | Come::Gone => None,
            Come::Connected => Some(world.shell_silent(ShellRole::Overview)),
            Come::Introduced | Come::Bound | Come::Made => Some(world.shell(ShellRole::Overview)),
        };
        if let (Come::Bound, Some(guest)) = (come, &mut guest) {
            world.as_guest(guest, |world| {
                let _wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
                let _seat = world.seat();
            });
        }
        world.key(KEY_LEFTMETA, true);
        world.key(KEY_LEFTMETA, false);
        world.pump();
        world.told.take_heard();
        world.session.take_said();
        world.tap(LETTER_F);
        world.tap(RETURN);
        let now = world.now_us();
        world
            .session
            .advance(now + OVERVIEW_AWAITED_US)
            .expect("a turn of the loop");
        let said = common::named(world.session.take_said());
        for wanted in [&COMPOSITOR_OVERVIEW_LATE, &COMPOSITOR_OVERVIEW_HELD] {
            assert!(
                said.iter().any(|(_, name, _)| *name == wanted.id),
                "{come:?}: {said:?}"
            );
        }
        world.tap(LETTER_I);
        each_frame(world, |_| {});
        assert!(world.session.desktop().is_overview_shown(), "{come:?}");
        if let Some(guest) = &mut guest {
            let heard = world.as_guest(guest, |world| {
                world.pump();
                world.told.take_heard()
            });
            assert!(!heard_input(&heard), "{come:?}: {heard:?}");
        }
        world.pump();
        let beneath = world.told.take_heard();
        assert!(!heard_input(&beneath), "{come:?}: {beneath:?}");
    }
}

/// The overview's component's dock in [`a_press_while_an_opening_awaits_goes_to_the_component_s_surface_under_it_or_to_no_one`]
/// and [`a_press_right_after_super_goes_to_the_overview_opened_under_a_resting_pointer`]:
/// the bottom band of its window, which alone takes input there, as the
/// shell's takes it on its widgets alone.
const DOCK_BAND: (i32, i32, i32, i32) = (0, 200, 320, 40);

/// The overview's component's window, connected and made, its input region
/// its [`DOCK_BAND`] alone, drawn -- held ready -- where `drawn`, else not
/// yet, as GTK's is between its start and its first frame.
fn component_with_a_dock(world: &mut World, drawn: bool) -> (Guest, Window) {
    let mut guest = world.shell(ShellRole::Overview);
    let overview = world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        let overview = world.window();
        let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
        let region = compositor.create_region(&world.handle(), ());
        let (x, y, width, height) = DOCK_BAND;
        region.add(x, y, width, height);
        overview.surface.set_input_region(Some(&region));
        if drawn {
            world.committed(&overview.surface, 320, 240, 0x0000_0000);
        } else {
            overview.surface.commit();
            world.pump();
        }
        overview
    });
    (guest, overview)
}

/// Verifies: R21.7, M22.738. Technique: decision-table (a press's point on
/// the component's surface or not; its release before the component shows
/// or after). Oracle: specification (the input each client heard, and the
/// entry said).
///
/// A press made while an opening awaits its component goes to what the
/// person meant, the overview, once it shows (the brief firstoverviewclick,
/// 2026-12-29: a click on the dock right after Super is never lost, never
/// opened twice, never handed to the window behind): to the component's
/// surface under the press's point, its release with it -- or, still held
/// as the component shows, when it comes --; a press where the component
/// takes no input, over the application's window, reaches no one, and
/// leaves the overview open, as the overview's own press on empty space
/// would not. The opening says how many presses went where.
#[test]
fn a_press_while_an_opening_awaits_goes_to_the_component_s_surface_under_it_or_to_no_one() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, overview) = component_with_a_dock(world, false);
    world.key(KEY_LEFTMETA, true);
    world.key(KEY_LEFTMETA, false);
    assert!(world.session.desktop().is_overview_shown());
    world.session.take_said();
    world.told.take_heard();
    // On the dock, clicked; over the application, clicked; on the dock
    // again, pressed and held.
    for (x, y, released) in [
        (100.0, 220.0, true),
        (100.0, 100.0, true),
        (200.0, 230.0, false),
    ] {
        world.point(x, y);
        world.button(BTN_LEFT, true);
        if released {
            world.button(BTN_LEFT, false);
        }
    }
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| {
                told.heard
                    .iter()
                    .filter(|line| line.starts_with("button "))
                    .count()
                    == 3
            },
            "the presses handed on",
        );
        world.told.take_heard()
    });
    let pointed: Vec<&str> = heard
        .iter()
        .filter(|line| {
            line.starts_with("pointer ")
                || line.starts_with("motion ")
                || line.starts_with("button ")
        })
        .map(String::as_str)
        .collect();
    assert_eq!(
        pointed,
        [
            format!("pointer enter {overview_id} 100 220").as_str(),
            "button 272 pressed",
            "button 272 released",
            "motion 200 230",
            "button 272 pressed",
        ],
        "{heard:?}"
    );
    // Let go now, the held press's release is its too; the overview is
    // still open.
    world.button(BTN_LEFT, false);
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "button 272 released"),
            "the release",
        );
        world.told.take_heard()
    });
    assert_eq!(
        heard
            .iter()
            .filter(|line| line.starts_with("button "))
            .collect::<Vec<_>>(),
        ["button 272 released"],
        "{heard:?}"
    );
    assert!(world.session.desktop().is_overview_shown());
    world.pump();
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().all(|line| !line.starts_with("button ")),
        "{beneath:?}"
    );
    let said = overview_said(world);
    assert!(
        said.contains(&OverviewSaid::HandedOn(Handed {
            presses: true,
            unreached: true,
            ..Handed::default()
        })),
        "{said:?}"
    );
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the overview
/// opened under a pointer at rest, pressed before any frame or client's
/// turn). Oracle: specification (the input each client heard).
///
/// A press right after Super, the pointer resting where the overview's
/// dock comes, goes to the dock, never to the window that was under the
/// pointer before (the brief firstoverviewclick, 2026-12-29): what is under
/// the pointer is looked for again as the press comes, though no motion
/// and no turn of the loop came between.
#[test]
fn a_press_right_after_super_goes_to_the_overview_opened_under_a_resting_pointer() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    let application_id = application.surface.id().protocol_id();
    let (mut guest, overview) = component_with_a_dock(world, true);
    world.point(100.0, 220.0);
    world.pump();
    // The application has the pointer there, the overview left.
    let heard = world.told.take_heard();
    assert!(
        heard.iter().any(|line| *line == "motion 100 220"
            || *line == format!("pointer enter {application_id} 100 220")),
        "{heard:?}"
    );
    // Super and the click, handed to the session one after another.
    let now = world.now_us();
    for event in [
        Event::Key {
            time_us: now,
            code: KEY_LEFTMETA,
            pressed: true,
        },
        Event::Key {
            time_us: now,
            code: KEY_LEFTMETA,
            pressed: false,
        },
        Event::Button {
            time_us: now,
            button: BTN_LEFT,
            pressed: true,
        },
        Event::Button {
            time_us: now,
            button: BTN_LEFT,
            pressed: false,
        },
    ] {
        world.session.input(event, now);
    }
    world.pump();
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "button 272 released"),
            "the click on the dock",
        );
        world.told.take_heard()
    });
    let pointed: Vec<&str> = heard
        .iter()
        .filter(|line| line.starts_with("pointer ") || line.starts_with("button "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        pointed,
        [
            format!("pointer enter {overview_id} 100 220").as_str(),
            "button 272 pressed",
            "button 272 released",
        ],
        "{heard:?}"
    );
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().all(|line| !line.starts_with("button ")),
        "{beneath:?}"
    );
}

/// The component's areas told the compositor as the shell tells them
/// (`atomos_desktop_shell_v1.set_overview_areas`): its dock's rectangle,
/// [`DOCK_BAND`], and the windows' area above it. The compositor moves the
/// band from the dock's top edge down with the overview's passage (the
/// dockmotion block): at the passage's start it is wholly out below,
/// drawn nowhere and taking no pointer. A component that tells no dock is
/// drawn whole, and nothing of it moves.
fn told_its_dock(world: &mut World, guest: &mut Guest) {
    world.as_guest(guest, |world| {
        let shell: AtomosDesktopShellV1 = world.bind("atomos_desktop_shell_v1", 1);
        let (x, y, width, height) = DOCK_BAND;
        shell.set_overview_areas(0, 0, width, y, 0, 0, 0, 0, x, y, width, height);
        world.pump();
    });
    world.pump();
}

/// What the desktop draws beneath the overview's component as Super is
/// pressed, under the dock's place at 100, 220; at 150, 115, where the
/// component takes no input, the application's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beneath {
    /// The application's window, the output's size.
    Window,
    /// A popup of the application's window that takes no grab, as a
    /// tooltip is.
    Popup,
}

/// A popup of `application`'s window that takes no grab, 60 x 30 at 80,
/// 205, over the dock's place, shown: made by the world's own client, the
/// application's. Its surface.
fn tooltip_over_the_dock(world: &mut World, application: &Window) -> wl_surface::WlSurface {
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(60, 30);
    positioner.set_anchor_rect(80, 205, 1, 1);
    positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
    positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
    let surface = world.bare();
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let _popup = xdg_surface.get_popup(Some(&application.xdg_surface), &positioner, &handle, ());
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the popup's configure");
    let configure = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(configure);
    world.show(&surface, 60, 30, 0xff00_ff00);
    surface
}

/// Super, a click on the dock's place at 100, 220, and one at 150, 115,
/// handed to the session of `world` one after another: no frame comes
/// between.
fn super_and_two_clicks(world: &mut World) {
    let now = world.now_us();
    let click = |pressed| Event::Button {
        time_us: now,
        button: BTN_LEFT,
        pressed,
    };
    for event in [
        Event::Key {
            time_us: now,
            code: KEY_LEFTMETA,
            pressed: true,
        },
        Event::Key {
            time_us: now,
            code: KEY_LEFTMETA,
            pressed: false,
        },
        click(true),
        click(false),
        Event::Position {
            time_us: now,
            x: 150.0,
            y: 115.0,
        },
        click(true),
        click(false),
    ] {
        world.session.input(event, now);
    }
}

/// Verifies: R21.7, M22.751, M22.830. Technique: decision-table (what lies
/// beneath the dock's place: the application's window, or a popup of it).
/// Oracle: specification (the input each client heard, and the entries
/// said). Escape: ESC-116.
///
/// A click on the dock's place right after Super, before the passage's
/// first frame, goes to the dock where it comes to rest, never to the
/// window or the popup the desktop still draws there (the brief
/// dockclickearly, the clarity round 69's SP69-11: on cut 4 a click on the
/// dock 120 and 300 ms after Super opened nothing, and the window beneath
/// came to the top); and a click where the component takes no input then
/// reaches no one -- neither the window beneath nor the overview's own
/// press, which would leave an overview not yet seen --, as a click held
/// for the component there does. The component's picture
/// was read unseen as it came, so that the opening holds nothing and the
/// presses are live; the component tells its dock, which is wholly out
/// below at the passage's start.
#[test]
fn a_live_press_on_the_dock_s_place_before_the_passage_goes_to_the_dock_never_beneath() {
    for beneath in [Beneath::Window, Beneath::Popup] {
        pressed_live_before_the_passage(beneath);
    }
}

/// The case of
/// [`a_live_press_on_the_dock_s_place_before_the_passage_goes_to_the_dock_never_beneath`]
/// with `beneath` under the pointer.
fn pressed_live_before_the_passage(beneath: Beneath) {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    let tooltip = (beneath == Beneath::Popup).then(|| tooltip_over_the_dock(world, &application));
    world.session.set_attributing(true);
    let (mut guest, overview) = component_with_a_dock(world, true);
    told_its_dock(world, &mut guest);
    // Its picture read unseen as it came.
    world.as_guest(&mut guest, World::pump);
    world.pump();
    world.point(100.0, 220.0);
    world.pump();
    // What lies under the dock's place has the pointer.
    let heard = world.told.take_heard();
    let under = match &tooltip {
        Some(popup) => format!("pointer enter {} 20 15", popup.id().protocol_id()),
        None => format!(
            "pointer enter {} 100 220",
            application.surface.id().protocol_id()
        ),
    };
    assert!(
        heard
            .iter()
            .any(|line| *line == under || (tooltip.is_none() && line == "motion 100 220")),
        "{beneath:?}: {heard:?}"
    );
    world.session.take_said();
    overview_said(world);
    super_and_two_clicks(world);
    assert!(world.session.desktop().is_overview_shown());
    assert!(
        world.session.desktop().overview_progress() <= 0.0,
        "{beneath:?}: pressed before the passage's first frame"
    );
    let said = overview_said(world);
    assert!(
        said.contains(&OverviewSaid::Opened(Found::Ready)),
        "{beneath:?}: {said:?}"
    );
    assert!(
        !said
            .iter()
            .any(|said| matches!(said, OverviewSaid::HandedOn(_))),
        "{beneath:?}: {said:?}"
    );
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "button 272 released"),
            "the click on the dock",
        );
        world.pump();
        world.told.take_heard()
    });
    let pointed: Vec<&str> = heard
        .iter()
        .filter(|line| line.starts_with("pointer enter ") || line.starts_with("button "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        pointed,
        [
            format!("pointer enter {overview_id} 100 220").as_str(),
            "button 272 pressed",
            "button 272 released",
        ],
        "{beneath:?}: {heard:?}"
    );
    assert!(world.session.desktop().is_overview_shown());
    world.pump();
    // Super was the application's, whose window had the keyboard as it was
    // pressed; of the pointer it heard only that it left.
    let heard_beneath = world.told.take_heard();
    assert!(
        heard_beneath
            .iter()
            .all(|line| !line.starts_with("button ") && !line.starts_with("pointer enter ")),
        "{beneath:?}: {heard_beneath:?}"
    );
    let said = common::named(world.session.take_said());
    assert!(
        said.iter()
            .all(|(_, name, _)| *name != COMPOSITOR_OVERVIEW_HELD.id),
        "{beneath:?}: {said:?}"
    );
    let said = overview_said(world);
    assert!(
        !said
            .iter()
            .any(|said| matches!(said, OverviewSaid::HandedOn(_))),
        "{beneath:?}: {said:?}"
    );
}

/// Verifies: R21.7, M22.751, M22.830. Technique: state-transition (pressed
/// while the opening awaits its component, handed on in the frame that
/// reads its picture). Oracle: specification (the input each client heard,
/// and the entries said). Escape: ESC-116.
///
/// A click on the dock's place while the opening awaits its component is
/// held, and handed on, in the frame that reads the component's picture,
/// to the dock where it comes to rest -- though the dock's band is below
/// its place in that frame, at the passage's start wholly out -- and
/// never to the window beneath (the brief dockclickearly: a held press was
/// handed on to what that frame drew under it, which since the dock moves
/// is no dock; the firstoverviewclick block's rule, "a press is judged
/// where the thing comes to rest").
#[test]
fn a_held_press_on_the_dock_s_place_is_handed_on_to_where_the_dock_comes_to_rest() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, overview) = component_with_a_dock(world, false);
    told_its_dock(world, &mut guest);
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    world.told.take_heard();
    world.session.take_said();
    overview_said(world);
    world.point(100.0, 220.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    let said = overview_said(world);
    assert!(
        said.contains(&OverviewSaid::HandedOn(Handed {
            presses: true,
            ..Handed::default()
        })),
        "{said:?}"
    );
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "button 272 released"),
            "the click handed on",
        );
        world.told.take_heard()
    });
    let pointed: Vec<&str> = heard
        .iter()
        .filter(|line| line.starts_with("pointer enter ") || line.starts_with("button "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        pointed,
        [
            format!("pointer enter {overview_id} 100 220").as_str(),
            "button 272 pressed",
            "button 272 released",
        ],
        "{heard:?}"
    );
    assert!(world.session.desktop().is_overview_shown());
    world.pump();
    let beneath = world.told.take_heard();
    assert!(!heard_input(&beneath), "{beneath:?}");
}

/// The component connected, its window made and configured but not drawn
/// -- as GTK's is between its start and its first frame --, its input
/// region its [`DOCK_BAND`], an application shown beneath, the debug
/// detail on, and the overview opened by Super, which awaits it.
fn awaited_with_a_dock(world: &mut World) -> (Guest, Window, Window) {
    let _seat = world.seat();
    let application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (guest, overview) = component_with_a_dock(world, false);
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    world.pump();
    world.session.take_said();
    world.told.take_heard();
    (guest, overview, application)
}

/// Whether `heard` holds a key or a button: what nobody but the client
/// it was given for may hear.
fn heard_input(heard: &[String]) -> bool {
    heard
        .iter()
        .any(|line| line.starts_with("key ") || line.starts_with("button "))
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the wait's bound
/// passed with keys and a press held). Oracle: specification (the input
/// each client heard, and the entries said).
///
/// What is held for an opening whose component shows no picture within
/// the bound is dropped as the overview opens without it, never handed on
/// -- to the component when it shows at last, or to whoever has the
/// keyboard then -- and said, how many key events and presses and why,
/// naming no key (the coordinator, 2026-12-29: "dropped, never handed
/// on"); a release still to come of a press dropped reaches no one.
#[test]
fn what_is_held_past_the_wait_s_bound_is_dropped_never_handed_on() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (mut guest, overview, _application) = awaited_with_a_dock(world);
    world.tap(LETTER_F);
    world.point(100.0, 220.0);
    world.button(BTN_LEFT, true);
    let now = world.now_us();
    world
        .session
        .advance(now + OVERVIEW_AWAITED_US)
        .expect("a turn of the loop");
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_OVERVIEW_HELD.id,
            "what was given as the overview opened was dropped, never handed on: no frame read its component's picture in time"
                .to_owned()
        )),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|(_, name, _)| *name == COMPOSITOR_OVERVIEW_LATE.id)
    );
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
    world.button(BTN_LEFT, false);
    world.pump();
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(!heard_input(&heard), "{heard:?}");
    let beneath = world.told.take_heard();
    assert!(!heard_input(&beneath), "{beneath:?}");
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the overview
/// left while a press is held). Oracle: specification (the input each
/// client heard, and the entry said).
///
/// A press held for an opening's component, the overview left before it
/// shows -- by Super, whose own press and release are held as any key and
/// dropped with it --, is the component's alone: dropped, said as a
/// notice, and neither
/// it nor its release, let go over the application once the overview is
/// left, reaches the application -- the window behind, which the person
/// did not mean (the coordinator's addendum, 2026-12-29: a press is handed
/// only to the target it was made on).
#[test]
fn a_press_held_as_the_overview_is_left_reaches_no_one_nor_its_release() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_guest, _overview, _application) = awaited_with_a_dock(world);
    world.point(100.0, 100.0);
    world.button(BTN_LEFT, true);
    world.tap(KEY_LEFTMETA);
    assert!(!world.session.desktop().is_overview_shown());
    world.button(BTN_LEFT, false);
    world.pump();
    let said = common::named(world.session.take_said());
    assert!(
        said.iter()
            .any(|(priority, name, text)| *priority == Priority::Notice
                && *name == COMPOSITOR_OVERVIEW_HELD.id
                && text.starts_with(
                    "what was given as the overview opened was dropped, never handed on: the keyboard went to another first"
                )),
        "{said:?}"
    );
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().all(|line| !line.starts_with("button ")),
        "{beneath:?}"
    );
}

/// Verifies: R21.7, M22.751. Technique: state-transition (the component's
/// window gone while a press and keys are held for it). Oracle:
/// specification (the input each client heard, and the entry said).
///
/// A press and keys held for an opening whose component's picture came
/// but no frame has read yet are dropped as the component's window goes --
/// never handed on to whoever has the keyboard or the pointer then -- and
/// said as a warning; the press's release, let go after, reaches no one.
#[test]
fn a_press_held_as_the_component_s_window_goes_reaches_no_one() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, overview) = component_with_a_dock(world, false);
    // Its picture committed, no frame let come to read it: the session's
    // stepped clock is not moved.
    world.as_guest(&mut guest, |world| {
        let buffer = world.buffer(320, 240, 0x0000_0000);
        overview.surface.attach(Some(&buffer), 0, 0);
        overview.surface.damage_buffer(0, 0, 320, 240);
        overview.surface.commit();
        world.pump();
    });
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    world.point(100.0, 220.0);
    world.button(BTN_LEFT, true);
    world.tap(LETTER_F);
    world.session.take_said();
    world.told.take_heard();
    world.as_guest(&mut guest, |world| {
        overview.toplevel.destroy();
        overview.xdg_surface.destroy();
        overview.surface.destroy();
        world.pump();
    });
    world.button(BTN_LEFT, false);
    world.pump();
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_OVERVIEW_HELD.id,
            "what was given as the overview opened was dropped, never handed on: its component's window went"
                .to_owned()
        )),
        "{said:?}"
    );
    let beneath = world.told.take_heard();
    assert!(!heard_input(&beneath), "{beneath:?}");
}

/// Verifies: R21.7, M22.751. Technique: boundary-value (a press the event
/// that fills the 512 held, and a press after it). Oracle: specification
/// (the input each client heard, the overview's state, and the entry
/// said).
///
/// A press that fills the room held for an opening whose component's
/// picture came but no frame read yet -- a client of the keyboard's own
/// typing on no one's behalf before it -- is dropped with all that was
/// held, and said; neither it nor a press made after it, while the picture
/// is still unread and nothing more is held, reaches the window behind or
/// the overview's own press, which would leave it: the overview stays,
/// and the component, read at last, hears none of it.
#[test]
fn a_press_past_what_is_held_reaches_neither_the_window_behind_nor_leaves_the_overview() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, overview) = component_with_a_dock(world, false);
    // Its picture committed, no frame let come to read it: the session's
    // stepped clock is not moved.
    world.as_guest(&mut guest, |world| {
        let buffer = world.buffer(320, 240, 0x0000_0000);
        overview.surface.attach(Some(&buffer), 0, 0);
        overview.surface.damage_buffer(0, 0, 320, 240);
        overview.surface.commit();
        world.pump();
    });
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    world.told.take_heard();
    world.session.take_said();
    // 255 taps and a key held down, 511 events: the press after them, on
    // the dock, is the 512th, which fills the room held.
    for _ in 0..255 {
        world.tap(LETTER_F);
    }
    world.key(LETTER_I, true);
    world.point(100.0, 220.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let said = common::named(world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_OVERVIEW_HELD.id,
            "what was given as the overview opened was dropped, never handed on: more was given \
             than is held"
                .to_owned()
        )),
        "{said:?}"
    );
    // Over the window behind, where the component takes no input, while
    // its picture is still unread.
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.key(LETTER_I, false);
    world.pump();
    assert!(world.session.desktop().is_overview_shown());
    let beneath = world.told.take_heard();
    assert!(!heard_input(&beneath), "{beneath:?}");
    world.until_session(|session| !session.desktop().is_damaged(), "a frame drawn");
    assert!(overview_component_drawn(world));
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(!heard_input(&heard), "{heard:?}");
}

/// Verifies: R21.7, M22.751. Technique: state-transition (a button held
/// across Super). Oracle: specification (the input each client heard).
///
/// A button pressed over a window before Super is let go there: its
/// release, given while the opening awaits its component, is that
/// window's -- the press's grab holds --, and none of it is held for the
/// component or handed to it once it shows.
#[test]
fn a_button_pressed_before_super_is_let_go_where_it_was_pressed() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, overview) = component_with_a_dock(world, false);
    world.point(150.0, 110.0);
    world.button(BTN_LEFT, true);
    world.pump();
    world.told.take_heard();
    world.tap(KEY_LEFTMETA);
    assert!(world.session.desktop().is_overview_shown());
    world.button(BTN_LEFT, false);
    world.pump();
    let beneath = world.told.take_heard();
    assert!(
        beneath.contains(&format!("button {BTN_LEFT} released")),
        "{beneath:?}"
    );
    world.as_guest(&mut guest, |world| {
        world.show(&overview.surface, 320, 240, 0x0000_0000);
    });
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.iter().all(|line| !line.starts_with("button ")),
        "{heard:?}"
    );
}

/// Verifies: R21.7, R20.6, M22.738. Technique: state-transition (a press
/// on the dock while the passage moves). Oracle: specification (the input
/// each client heard).
///
/// A press on the dock while the overview comes in goes to the dock where
/// it comes to rest -- the component's surface at its place at rest, the
/// point taken there -- never to a place the moving picture only passes,
/// nor to the window behind, and the overview stays (the coordinator,
/// 2026-12-29: a held click "is judged against where the thing comes to
/// rest"; with dockmotion's band, which takes no pointer's motion while it
/// moves, the press alone is so judged).
#[test]
fn a_press_on_the_dock_on_its_way_in_goes_to_where_it_comes_to_rest() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    let (mut guest, overview) = component_with_a_dock(world, true);
    world.tap(KEY_LEFTMETA);
    world.until_session(
        |session| session.desktop().overview_progress() > 0.0,
        "the passage under way",
    );
    assert!(world.session.desktop().overview_progress() < 1.0);
    world.told.take_heard();
    world.point(100.0, 220.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let overview_id = overview.surface.id().protocol_id();
    let heard = world.as_guest(&mut guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "button 272 released"),
            "the click on the dock",
        );
        world.told.take_heard()
    });
    let pointed: Vec<&str> = heard
        .iter()
        .filter(|line| line.starts_with("pointer enter ") || line.starts_with("button "))
        .map(String::as_str)
        .collect();
    assert_eq!(
        pointed,
        [
            format!("pointer enter {overview_id} 100 220").as_str(),
            "button 272 pressed",
            "button 272 released",
        ],
        "{heard:?}"
    );
    assert!(world.session.desktop().is_overview_shown());
    world.pump();
    let beneath = world.told.take_heard();
    assert!(
        beneath.iter().all(|line| !line.starts_with("button ")),
        "{beneath:?}"
    );
}

/// Verifies: R21.7, R22.29, M22.738. Technique: state-transition (drawn
/// unseen, at rest, opened). Oracle: specification (the buffers released,
/// the frames asked for, the entries said).
///
/// The component's picture drawn unseen is read as it comes, in the frame
/// its commit asked for -- its buffer released, as a picture shown is --,
/// and nothing more at rest: no frame is asked for while it draws nothing.
/// The opening finds it read, and holds nothing for it: nothing is said of
/// what was held.
#[test]
fn the_component_s_picture_drawn_unseen_is_read_as_it_comes() {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (_seat, _keyboard, _pointer) = world.seat();
    let _application = world.shown(320, 240, 0xffff_0000);
    world.session.set_attributing(true);
    let (mut guest, _overview) = component_with_a_dock(world, true);
    assert!(!world.session.desktop().is_overview_shown());
    let released = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.released
    });
    assert!(released >= 1, "its buffer read and released: {released}");
    world.pump();
    assert!(!world.session.desktop().is_damaged());
    world.session.take_said();
    let _ = overview_said(world);
    world.tap(KEY_LEFTMETA);
    world.pump();
    let said = common::named(world.session.take_said());
    let overview = overview_said(world);
    assert!(
        overview.contains(&OverviewSaid::Opened(Found::Ready)),
        "{overview:?}"
    );
    assert!(
        overview
            .iter()
            .all(|said| !matches!(said, OverviewSaid::HandedOn(_))),
        "{overview:?}"
    );
    assert!(
        said.iter()
            .all(|(_, name, _)| *name != COMPOSITOR_OVERVIEW_HELD.id),
        "{said:?}"
    );
}

/// Linux's codes of the keys A, S and D, which the property types.
const LETTERS: [u32; 3] = [30, 31, 32];

/// A turn of [`within_the_bound_what_is_given_is_handed_on_once_in_order_and_to_no_stranger`].
#[derive(Debug, Clone, Copy)]
enum Given {
    /// The letter of this code pressed where it is up, let go where it is
    /// down.
    Key(u32),
    /// The left button pressed -- on the dock, or over the application
    /// where the component takes no input -- where it is up, let go where
    /// it is down.
    Button(bool),
    /// The session's frames run.
    Frame,
    /// The component draws its first picture.
    Reveal,
    /// The overview left by Super: the keyboard goes back to the windows.
    Leave,
    /// The wait's bound passes.
    Bound,
}

/// The turns drawn: keys and buttons more often than anything else.
fn given() -> impl proptest::strategy::Strategy<Value = Given> {
    use proptest::prelude::{Just, Strategy as _, prop_oneof};
    prop_oneof![
        4 => prop_oneof![Just(LETTERS[0]), Just(LETTERS[1]), Just(LETTERS[2])].prop_map(Given::Key),
        3 => proptest::bool::ANY.prop_map(Given::Button),
        2 => Just(Given::Frame),
        1 => Just(Given::Reveal),
        1 => Just(Given::Leave),
        1 => Just(Given::Bound),
    ]
}

/// What became of what was held for the opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Still held.
    Holding,
    /// Handed on to the component, its picture read.
    Handed,
    /// Dropped: the overview left, or the bound passed.
    Dropped,
}

/// Plays `turns` from Super pressed while the component is awaited, until
/// what was held is handed on or dropped -- the bound passed at the end
/// where neither came --; then lets go of all still down; and judges what
/// the component and the application heard.
fn play_given(turns: &[Given]) {
    let mut world = World::new(60_000);
    let world = &mut world;
    let (mut guest, overview, _application) = awaited_with_a_dock(world);
    let mut outcome = Outcome::Holding;
    let mut down: Vec<u32> = Vec::new();
    // The button held down, and whether on the dock.
    let mut button: Option<bool> = None;
    // What the component is to hear of what was held, in order.
    let mut expected: Vec<String> = Vec::new();
    for turn in turns {
        if outcome != Outcome::Holding {
            break;
        }
        match *turn {
            Given::Key(code) => {
                let pressed = !down.contains(&code);
                if pressed {
                    down.push(code);
                } else {
                    down.retain(|held| *held != code);
                }
                world.key(code, pressed);
                expected.push(format!(
                    "key {code} {}",
                    if pressed { "pressed" } else { "released" }
                ));
            }
            Given::Button(on_dock) => {
                if let Some(on) = button.take() {
                    world.button(BTN_LEFT, false);
                    if on {
                        expected.push("button 272 released".to_owned());
                    }
                } else {
                    let (x, y) = if on_dock {
                        (100.0, 220.0)
                    } else {
                        (100.0, 100.0)
                    };
                    world.point(x, y);
                    world.button(BTN_LEFT, true);
                    button = Some(on_dock);
                    if on_dock {
                        expected.push("button 272 pressed".to_owned());
                    }
                }
            }
            Given::Frame => world.pump(),
            Given::Reveal => {
                world.as_guest(&mut guest, |world| {
                    world.show(&overview.surface, 320, 240, 0x0000_0000);
                });
                world.pump();
                outcome = Outcome::Handed;
            }
            Given::Leave => {
                world.tap(KEY_LEFTMETA);
                outcome = Outcome::Dropped;
            }
            Given::Bound => {
                let now = world.now_us();
                world
                    .session
                    .advance(now + OVERVIEW_AWAITED_US)
                    .expect("a turn of the loop");
                outcome = Outcome::Dropped;
            }
        }
    }
    if outcome == Outcome::Holding {
        let now = world.now_us();
        world
            .session
            .advance(now + OVERVIEW_AWAITED_US)
            .expect("a turn of the loop");
        outcome = Outcome::Dropped;
    }
    // All let go: a key or a press handed on hears its release where its
    // client has the keyboard or the grab; one dropped, nobody.
    for code in down {
        world.key(code, false);
        if outcome == Outcome::Handed {
            expected.push(format!("key {code} released"));
        }
    }
    if let Some(on) = button {
        world.button(BTN_LEFT, false);
        if on && outcome == Outcome::Handed {
            expected.push("button 272 released".to_owned());
        }
    }
    judge_given(world, &mut guest, outcome, &expected, turns);
}

/// Judges what the component of `guest` heard -- `expected`, where what
/// was held was handed on, else no key and no button -- and that the
/// application beneath heard no key and no button, after `turns`.
fn judge_given(
    world: &mut World,
    guest: &mut Guest,
    outcome: Outcome,
    expected: &[String],
    turns: &[Given],
) {
    world.pump();
    let heard = world.as_guest(guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    let input: Vec<String> = heard
        .into_iter()
        .filter(|line| line.starts_with("key ") || line.starts_with("button "))
        .collect();
    if outcome == Outcome::Handed {
        assert_eq!(input, expected, "{turns:?}");
    } else {
        assert!(input.is_empty(), "{turns:?}: {input:?}");
    }
    let beneath = world.told.take_heard();
    assert!(!heard_input(&beneath), "{turns:?}: {beneath:?}");
}

/// Verifies: R21.7, M22.751. Technique: state-transition -- the case the
/// property below found on 2026-12-30. Oracle: specification (what the
/// component heard).
///
/// A press on the dock and its release, then a press where the component
/// takes none, held as the overview opens and handed on as its picture is
/// read: the component hears the first press and its release, and the
/// second press's release, let go after, reaches no one -- the first
/// press's hand-on does not let the second's be heard.
#[test]
fn a_release_whose_press_reached_no_one_reaches_no_one_after_a_press_handed_on() {
    play_given(&[
        Given::Button(true),
        Given::Button(true),
        Given::Button(false),
        Given::Key(LETTERS[2]),
        Given::Reveal,
        Given::Key(LETTERS[1]),
        Given::Frame,
    ]);
}

proptest::proptest! {
    // Each case builds a whole session with the overview's component and
    // an application, drawn and pumped: 12 keep it among the window tests'
    // durations, as the held keys' own property does.
    #![proptest_config(atomos_testkit::properties::with_cases(12))]

    /// Verifies: R21.7, M22.738. Technique: property. Oracle: invariant.
    ///
    /// Over random orders of keys and presses -- on the dock and where the
    /// component takes none --, frames, the component's first picture, the
    /// overview left and the wait's bound passed, from Super pressed while
    /// the component is awaited: within the bound, its picture read, the
    /// component hears every key and every press on its dock given
    /// meanwhile once, in the order given, and the releases still to come;
    /// the keyboard another's first or the bound passed, it hears none of
    /// them; and the application beneath -- a stranger to what was given
    /// for the overview -- hears no key and no button of it, ever (the
    /// coordinator, 2026-12-29: "nothing lost within the bound, nothing
    /// twice, nothing to a stranger").
    #[test]
    fn within_the_bound_what_is_given_is_handed_on_once_in_order_and_to_no_stranger(
        turns in proptest::collection::vec(given(), 1..12),
    ) {
        play_given(&turns);
    }
}
