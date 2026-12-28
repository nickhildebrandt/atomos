// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview's component held ready (`atomos_compositor::desktop`'s
//! `ready`; roadmap M22.738): drawn unseen while the overview is left, its
//! menus taken as it is left, and an opening that awaits its first
//! picture -- with it, at the wait's end without it, or with none
//! connected at once.

use atomos_compositor::desktop::{
    Drawn, Found, OVERVIEW_AWAITED_US, OVERVIEW_COMPONENT, OVERVIEW_HELD_READY, OVERVIEW_OPENED,
    OverviewSaid, ShellSurface,
};
use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_OVERVIEW_LATE;
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::{
    xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::protocol::{wl_compositor, wl_surface};

use super::common::{self, world::World};
use super::{BTN_LEFT, KEY_LEFTMETA, component, part};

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
        world.rest();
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
    assert!(OverviewSaid::HeldReady.fields().is_empty());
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
/// The overview left takes its component's menus with it -- the search's
/// context menu, say -- since the component's window stays shown, hidden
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
        let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        let handle = world.handle();
        let positioner = wm_base.create_positioner(&handle, ());
        positioner.set_size(40, 30);
        positioner.set_anchor_rect(150, 110, 1, 1);
        positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
        positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
        let surface = world.bare();
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let popup = xdg_surface.get_popup(Some(&overview.xdg_surface), &positioner, &handle, ());
        popup.grab(&seat, serial);
        world.told.configure = None;
        surface.commit();
        world.until(|told| told.configure.is_some(), "the menu's configure");
        let configure = world.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(configure);
        world.show(&surface, 40, 30, 0xff00_ff00);
        (surface, xdg_surface, popup, positioner)
    });
    assert!(
        world
            .session
            .desktop()
            .popups()
            .iter()
            .any(|popup| popup.grab.is_some())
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

/// Waits until the overview is wholly open.
fn overview_settled_open(world: &mut World) {
    world.until_session(
        |session| session.desktop().overview_progress() >= 1.0,
        "the overview open",
    );
}

/// Verifies: R21.7, M22.738. Technique: state-transition (the component's
/// window shown after Super). Oracle: specification (the passage's
/// progress, the drawn elements, the input heard and the entry said).
///
/// An opening whose component is connected but has shown no picture yet
/// waits for it -- no frame shows the overview without it, and a press
/// meanwhile is no one's -- and opens with the frame that shows it, saying
/// how long it waited; what was typed meanwhile, its first frame slowed,
/// is handed to the component once it has the keyboard, keys and
/// modifiers in the order typed (`desktop::ready`; the coordinator,
/// 2026-12-29: of "filesgrid" typed at once only "d" arrived).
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
    // Meanwhile a press is no one's, and what is typed -- Shift+F, then
    // I -- the component's, once it shows: the overview, not yet seen,
    // stays asked for, and the application beneath hears nothing.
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
    let now = world.now_us();
    world
        .session
        .advance(now + OVERVIEW_AWAITED_US - 1)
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
    let fields: Vec<String> = awaited
        .fields()
        .iter()
        .map(|field| field.name().word().to_owned())
        .collect();
    assert_eq!(
        fields,
        [
            "ATOMOS_OVERVIEW_COMPONENT",
            "ATOMOS_OVERVIEW_AWAITED_USEC",
            "ATOMOS_OVERVIEW_TYPED_HELD"
        ]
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
                world.rest();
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
                said.iter().any(|said| matches!(
                    said,
                    OverviewSaid::Opened(Found::Awaited { .. })
                )),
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
/// connected or none). Oracle: specification ([`OVERVIEW_AWAITED_US`], the
/// passage's progress and the entries said).
///
/// A component that shows no picture holds the overview no longer than
/// [`OVERVIEW_AWAITED_US`]: at its end the overview opens without it, said
/// as a warning; and with no component connected at all nothing is awaited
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
            COMPOSITOR_OVERVIEW_LATE.name,
            "the overview's component showed no picture within 3000 ms: the overview opens \
             without its search and dock"
                .to_owned()
        )),
        "{said:?}"
    );
    // Left, and no component connected any more: opened at once.
    world.session.desktop_mut().set_overview(false);
    drop(overview);
    drop(guest);
    world.until_session(
        |session| session.desktop().overview_progress() <= 0.0,
        "the passage back",
    );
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
