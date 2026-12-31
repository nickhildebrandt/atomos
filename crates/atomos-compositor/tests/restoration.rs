// SPDX-License-Identifier: GPL-3.0-or-later

//! Every window given back its layout (decision 0361), in a headless
//! session driven by test clients as an application and a person drive it:
//! a window moved, resized, maximised or put on another workspace opens
//! there again -- after its program closed it, and after the compositor
//! started again from the record it kept -- told its size and states in
//! its first configure, every app of the desktop's at the size and in the
//! maximised state it closed in (R23.13); several windows of one
//! application each in their own place; a window's tag and its client's
//! session naming it apart; a dialog placed over its parent as ever; and a
//! display smaller than the one a window was on holding it wholly.

mod common;

use atomos_compositor::desktop::{Ground, Mode, Side};
use atomos_compositor::headless;
use atomos_compositor::input::Event;
use atomos_compositor::restoration::{
    self, Arrangement, Display, Identity, Layout, Record, keeper,
};
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::geometry::Point;
use atomos_wayland::seat::Gesture;
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_manager_v1::{
    Reason, XdgSessionManagerV1,
};
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_v1::XdgSessionV1;
use atomos_wayland_protocols::xdg_shell::client::{xdg_toplevel, xdg_wm_base};
use atomos_wayland_protocols::xdg_toplevel_tag::client::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1;
use atomos_wayland_server::Resource as _;
use wayland_client::protocol::wl_compositor;

use common::desktop::{held, middle, overview_with_a_strip};
use common::world::{Window, World};

/// The kernel's key and button numbers the tests press.
const KEY_A: u32 = 30;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// `xdg_toplevel.state.maximized`.
const MAXIMIZED: u32 = 1;

/// `xdg_toplevel.state.fullscreen`.
const FULLSCREEN: u32 = 2;

/// The windows' colour, ARGB.
const RED: u32 = 0xffff_0000;

/// A world with its seat bound, so that the pointer drags windows.
fn world_with_a_seat() -> World {
    let mut world = World::new(60_000);
    let _ = world.seat();
    world.told.take_heard();
    world
}

/// A window of `app_id`, tagged `tag` and named in `session` as `name`
/// where they are given -- each before its first commit, as a client does
/// -- committed, and its first configure waited for.
fn window_opened(
    world: &mut World,
    app_id: &str,
    tag: Option<&str>,
    named: Option<(&XdgSessionV1, &str, bool)>,
) -> Window {
    window_opened_asking(world, app_id, tag, named, |_| {})
}

/// [`window_opened`], its client asking `ask` of its toplevel before the first
/// commit.
fn window_opened_asking(
    world: &mut World,
    app_id: &str,
    tag: Option<&str>,
    named: Option<(&XdgSessionV1, &str, bool)>,
    ask: impl FnOnce(&xdg_toplevel::XdgToplevel),
) -> Window {
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_app_id(common::wire(app_id));
    if let Some(tag) = tag {
        let tags: XdgToplevelTagManagerV1 = world.bind("xdg_toplevel_tag_manager_v1", 1);
        tags.set_toplevel_tag(&toplevel, common::wire(tag));
    }
    if let Some((session, name, restore)) = named {
        let _named = if restore {
            session.restore_toplevel(&toplevel, common::wire(name), &handle, ())
        } else {
            session.add_toplevel(&toplevel, common::wire(name), &handle, ())
        };
    }
    ask(&toplevel);
    let before = world.told.toplevel.len();
    world.told.configure = None;
    surface.commit();
    world.until(
        |told| told.toplevel.len() > before && told.configure.is_some(),
        "the first configure",
    );
    Window {
        surface,
        xdg_surface,
        toplevel,
    }
}

/// The size and states of the last toplevel configure, activated left out.
fn size_and_states_told(world: &World) -> ((i32, i32), Vec<u32>) {
    let (width, height, states) = world.told.toplevel.last().expect("a configure");
    let states = states
        .as_chunks::<4>()
        .0
        .iter()
        .map(|state| u32::from_ne_bytes(*state))
        .filter(|state| *state != 4)
        .collect();
    ((*width, *height), states)
}

/// The client answers the last configure of `window` with a buffer of the
/// size asked, or of `own` where it was asked none.
fn drawn_as_asked(world: &mut World, window: &Window, own: (i32, i32)) {
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    let ((width, height), _) = size_and_states_told(world);
    let (width, height) = if width == 0 || height == 0 {
        own
    } else {
        (width, height)
    };
    world.show(&window.surface, width, height, RED);
}

/// Where the desktop has `window`.
fn place(world: &World, window: &Window) -> Option<Point<atomos_wayland::geometry::Logical>> {
    held(world, window).location
}

/// The person drags `window` by `by` with Super held, from its middle --
/// every window dragged here is 100 by 80 -- and lets go further than the
/// shake threshold from each edge, where it is tiled or maximised.
fn dragged(world: &mut World, window: &Window, by: (f64, f64)) {
    let at = place(world, window).expect("shown");
    let (x, y) = (f64::from(at.x) + 50.0, f64::from(at.y) + 40.0);
    world.point(x, y);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(x + by.0, y + by.1);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
}

/// The client closes `window`, and the desktop lets it go.
fn closed_by_its_client(world: &mut World, window: Window) {
    let count = world.session.desktop().windows().len();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() < count,
        "the window gone",
    );
    drop(window);
}

/// The record the world's desktop kept, written and read back as the next
/// start reads it.
fn kept(world: &mut World) -> Record {
    let written = world.session.desktop_mut().kept_layouts().write();
    Record::read(&written).expect("a record read back")
}

/// The layout kept of the first window of `app_id`: its place and size.
fn kept_of(world: &mut World, app_id: &str) -> Option<(i32, i32, i32, i32)> {
    let identity = Identity::application(app_id, None).expect("an identity");
    world
        .session
        .desktop_mut()
        .kept_layouts()
        .claim(&identity, &[])
        .and_then(|claimed| claimed.layout)
        .map(|layout| (layout.x, layout.y, layout.width, layout.height))
}

#[test]
fn a_window_moved_and_resized_opens_again_where_and_as_large_as_it_was() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    assert_eq!(
        size_and_states_told(&world),
        ((0, 0), vec![]),
        "nothing kept yet"
    );
    drawn_as_asked(&mut world, &window, (100, 80));
    assert_eq!(place(&world, &window), Some(Point::new(110, 80)));
    dragged(&mut world, &window, (40.0, 30.0));
    assert_eq!(place(&world, &window), Some(Point::new(150, 110)));
    // The application makes itself larger.
    world.show(&window.surface, 120, 90, RED);
    closed_by_its_client(&mut world, window);
    let again = window_opened(&mut world, "org.example.Notes", None, None);
    // Its first configure says its size, so that it is drawn at it.
    assert_eq!(size_and_states_told(&world), ((120, 90), vec![]));
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(150, 110)));
}

#[test]
fn a_window_dragged_is_kept_where_the_drag_ends_never_on_its_way() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    assert_eq!(
        kept_of(&mut world, "org.example.Notes"),
        Some((110, 80, 100, 80))
    );
    let at = place(&world, &window).expect("shown");
    let (x, y) = (f64::from(at.x) + 10.0, f64::from(at.y) + 10.0);
    world.point(x, y);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    for step in 1..=5 {
        world.point(x + f64::from(step) * 8.0, y);
        assert_eq!(
            place(&world, &window),
            Some(Point::new(110 + step * 8, 80)),
            "it moves"
        );
        assert_eq!(
            kept_of(&mut world, "org.example.Notes"),
            Some((110, 80, 100, 80)),
            "nothing kept while the window is dragged"
        );
    }
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(
        kept_of(&mut world, "org.example.Notes"),
        Some((150, 80, 100, 80))
    );
}

#[test]
fn a_window_resized_by_the_pointer_is_kept_once_the_resize_ends() {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    world.told.take_heard();
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    // Its client asks for a resize from its bottom right corner, the
    // pointer pressed on it.
    world.point(150.0, 120.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window
        .toplevel
        .resize(&seat, serial, xdg_toplevel::ResizeEdge::BottomRight);
    world.pump();
    world.point(170.0, 140.0);
    world.until(
        |told| {
            told.toplevel
                .last()
                .is_some_and(|(width, height, _)| (*width, *height) == (120, 100))
        },
        "the configure of the size dragged to",
    );
    drawn_as_asked(&mut world, &window, (100, 80));
    assert_eq!(
        kept_of(&mut world, "org.example.Notes"),
        Some((110, 80, 100, 80)),
        "nothing kept while the window is resized"
    );
    world.button(BTN_LEFT, false);
    world.until(|told| told.configure.is_some(), "the configure");
    drawn_as_asked(&mut world, &window, (100, 80));
    assert_eq!(
        kept_of(&mut world, "org.example.Notes"),
        Some((110, 80, 120, 100))
    );
}

#[test]
fn a_maximised_window_opens_maximised_and_floats_again_where_it_floated() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    let id = held(&world, &window).toplevel.wl_surface().id();
    assert!(world.session.desktop_mut().set_mode(&id, Mode::Maximised));
    world.until(|told| told.configure.is_some(), "the configure");
    drawn_as_asked(&mut world, &window, (100, 80));
    closed_by_its_client(&mut world, window);
    let again = window_opened(&mut world, "org.example.Mail", None, None);
    assert_eq!(size_and_states_told(&world), ((320, 240), vec![MAXIMIZED]));
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(0, 0)));
    assert_eq!(held(&world, &again).mode, Mode::Maximised);
    let id = held(&world, &again).toplevel.wl_surface().id();
    assert!(world.session.desktop_mut().set_mode(&id, Mode::Floating));
    world.until(|told| told.configure.is_some(), "the configure");
    assert_eq!(size_and_states_told(&world), ((100, 80), vec![]));
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(110, 80)));
}

/// Every app of the desktop -- each of atomos's one table of programs the
/// desktop chooses among (`atomos_programs::applications`), by the
/// application id GTK gives its windows from the app's identifier -- has
/// its window's size and maximised state kept by the compositor, not by
/// the app (R23.13; the owner, D-20261224-1439-2): closed at a size of its
/// own, it opens again told that size in its first configure; closed
/// maximised, it opens again maximised.
#[test]
fn every_app_of_the_desktop_opens_again_at_its_size_and_maximised_as_it_closed() {
    let apps: Vec<&str> = atomos_programs::applications()
        .into_iter()
        .filter_map(|program| program.identifier)
        .map(atomos_namespace::ReverseDomainName::word)
        .collect();
    assert!(!apps.is_empty(), "the desktop chooses among no app");
    let mut world = world_with_a_seat();
    for app_id in apps {
        let window = window_opened(&mut world, app_id, None, None);
        assert_eq!(
            size_and_states_told(&world),
            ((0, 0), vec![]),
            "{app_id}: nothing kept yet"
        );
        drawn_as_asked(&mut world, &window, (100, 80));
        // The app's window made larger, and closed at that size.
        world.show(&window.surface, 120, 90, RED);
        closed_by_its_client(&mut world, window);
        let again = window_opened(&mut world, app_id, None, None);
        assert_eq!(
            size_and_states_told(&world),
            ((120, 90), vec![]),
            "{app_id}: its size"
        );
        drawn_as_asked(&mut world, &again, (100, 80));
        // Maximised, and closed so.
        let id = held(&world, &again).toplevel.wl_surface().id();
        assert!(
            world.session.desktop_mut().set_mode(&id, Mode::Maximised),
            "{app_id}"
        );
        world.until(|told| told.configure.is_some(), "the configure");
        drawn_as_asked(&mut world, &again, (100, 80));
        closed_by_its_client(&mut world, again);
        let maximised = window_opened(&mut world, app_id, None, None);
        assert_eq!(
            size_and_states_told(&world),
            ((320, 240), vec![MAXIMIZED]),
            "{app_id}: maximised"
        );
        drawn_as_asked(&mut world, &maximised, (100, 80));
        assert_eq!(held(&world, &maximised).mode, Mode::Maximised, "{app_id}");
        closed_by_its_client(&mut world, maximised);
    }
}

#[test]
fn a_tiled_window_opens_tiled_and_a_full_screen_one_full_screen() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    let id = held(&world, &window).toplevel.wl_surface().id();
    assert!(
        world
            .session
            .desktop_mut()
            .set_mode(&id, Mode::Tiled(Side::Right))
    );
    world.until(|told| told.configure.is_some(), "the configure");
    drawn_as_asked(&mut world, &window, (100, 80));
    closed_by_its_client(&mut world, window);
    let again = window_opened(&mut world, "org.example.Mail", None, None);
    assert_eq!(size_and_states_told(&world).0, (160, 240));
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(held(&world, &again).mode, Mode::Tiled(Side::Right));
    assert_eq!(place(&world, &again), Some(Point::new(160, 0)));
    let id = held(&world, &again).toplevel.wl_surface().id();
    assert!(world.session.desktop_mut().set_fullscreen(&id, true));
    world.until(|told| told.configure.is_some(), "the configure");
    drawn_as_asked(&mut world, &again, (100, 80));
    closed_by_its_client(&mut world, again);
    let full = window_opened(&mut world, "org.example.Mail", None, None);
    assert_eq!(size_and_states_told(&world).0, (320, 240));
    drawn_as_asked(&mut world, &full, (100, 80));
    assert!(held(&world, &full).fullscreen);
    assert_eq!(place(&world, &full), Some(Point::new(0, 0)));
}

#[test]
fn a_layout_the_window_cannot_take_now_floats_and_its_client_s_own_word_comes_first() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    let id = held(&world, &window).toplevel.wl_surface().id();
    assert!(
        world
            .session
            .desktop_mut()
            .set_mode(&id, Mode::Tiled(Side::Left))
    );
    world.until(|told| told.configure.is_some(), "the configure");
    drawn_as_asked(&mut world, &window, (100, 80));
    closed_by_its_client(&mut world, window);
    // Its client now gives it a largest size short of the work area: it
    // can be neither maximised nor tiled, and opens floating where it
    // floated before.
    let fixed = window_opened_asking(&mut world, "org.example.Mail", None, None, |toplevel| {
        toplevel.set_max_size(100, 80);
    });
    assert_eq!(size_and_states_told(&world), ((100, 80), vec![]));
    drawn_as_asked(&mut world, &fixed, (100, 80));
    assert_eq!(held(&world, &fixed).mode, Mode::Floating);
    assert_eq!(place(&world, &fixed), Some(Point::new(110, 80)));
    closed_by_its_client(&mut world, fixed);
    // Asked by its client to be full screen before it first shows, it is,
    // whatever was kept.
    let full = window_opened_asking(&mut world, "org.example.Mail", None, None, |toplevel| {
        toplevel.set_fullscreen(None);
    });
    assert_eq!(size_and_states_told(&world), ((320, 240), vec![FULLSCREEN]));
    drawn_as_asked(&mut world, &full, (100, 80));
    assert!(held(&world, &full).fullscreen);
}

#[test]
fn windows_of_one_application_each_open_where_their_own_was() {
    let mut world = world_with_a_seat();
    let first = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &first, (100, 80));
    let second = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &second, (100, 80));
    // Cascaded past the first, as a new window is.
    assert_eq!(place(&world, &second), Some(Point::new(160, 130)));
    dragged(&mut world, &first, (-90.0, -60.0));
    assert_eq!(place(&world, &first), Some(Point::new(20, 20)));
    closed_by_its_client(&mut world, second);
    closed_by_its_client(&mut world, first);
    let first = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &first, (100, 80));
    let second = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &second, (100, 80));
    assert_eq!(place(&world, &first), Some(Point::new(20, 20)));
    assert_eq!(place(&world, &second), Some(Point::new(160, 130)));
    // With the first closed, a window opened beside the second takes the
    // first's place, never the second's.
    closed_by_its_client(&mut world, first);
    let third = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &third, (100, 80));
    assert_eq!(place(&world, &third), Some(Point::new(20, 20)));
}

#[test]
fn a_window_opened_while_every_slot_of_its_application_is_held_is_kept_nowhere() {
    let mut world = world_with_a_seat();
    let mut shown = Vec::new();
    for _ in 0..restoration::MOST_SLOTS {
        let window = window_opened(&mut world, "org.example.Files", None, None);
        drawn_as_asked(&mut world, &window, (100, 80));
        shown.push(window);
    }
    let files = Identity::application("org.example.Files", None).expect("an identity");
    assert_eq!(
        held(&world, &shown[restoration::MOST_SLOTS - 1]).slot,
        Some((files, restoration::MOST_SLOTS - 1))
    );
    let beyond = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &beyond, (100, 80));
    let _kept = world.session.desktop_mut().kept_layouts();
    assert_eq!(held(&world, &beyond).slot, None);
    drop(shown);
}

#[test]
fn a_window_s_tag_names_it_apart_from_its_application_s_others() {
    let mut world = world_with_a_seat();
    let main = window_opened(&mut world, "org.example.Mail", Some("main window"), None);
    drawn_as_asked(&mut world, &main, (100, 80));
    dragged(&mut world, &main, (-100.0, -70.0));
    closed_by_its_client(&mut world, main);
    let composer = window_opened(&mut world, "org.example.Mail", Some("composer"), None);
    drawn_as_asked(&mut world, &composer, (100, 80));
    assert_eq!(
        place(&world, &composer),
        Some(Point::new(110, 80)),
        "a new window"
    );
    closed_by_its_client(&mut world, composer);
    let main = window_opened(&mut world, "org.example.Mail", Some("main window"), None);
    drawn_as_asked(&mut world, &main, (100, 80));
    assert_eq!(place(&world, &main), Some(Point::new(10, 10)));
}

#[test]
fn a_dialog_is_placed_over_its_parent_and_never_kept() {
    let mut world = world_with_a_seat();
    let parent = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &parent, (200, 160));
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let surface = compositor.create_surface(&handle, ());
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let toplevel = xdg_surface.get_toplevel(&handle, ());
    toplevel.set_app_id(common::wire("org.example.Notes"));
    toplevel.set_parent(Some(&parent.toplevel));
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the first configure");
    let dialog = Window {
        surface,
        xdg_surface,
        toplevel,
    };
    drawn_as_asked(&mut world, &dialog, (100, 60));
    assert_eq!(held(&world, &dialog).slot, None);
    // Over its parent, a third of the spare height down.
    assert_eq!(place(&world, &dialog), Some(Point::new(110, 73)));
    // A window given a parent once it is shown is a dialog from then on,
    // and kept no more.
    let late = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &late, (100, 80));
    assert!(held(&world, &late).slot.is_some());
    late.toplevel.set_parent(Some(&parent.toplevel));
    world.pump();
    let _kept = world.session.desktop_mut().kept_layouts();
    assert_eq!(held(&world, &late).slot, None);
}

#[test]
fn after_a_restart_a_smaller_display_holds_the_window_wholly() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    dragged(&mut world, &window, (90.0, 70.0));
    assert_eq!(place(&world, &window), Some(Point::new(200, 150)));
    let record = kept(&mut world);
    // The compositor started again, on the same display shown smaller.
    let mut world = World::sized(200, 160, 60_000);
    world.session.desktop_mut().restore_from(record);
    let again = window_opened(&mut world, "org.example.Notes", None, None);
    assert_eq!(size_and_states_told(&world), ((100, 80), vec![]));
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(100, 80)));
}

#[test]
fn a_window_on_another_workspace_opens_there_and_shows_it() {
    // Another window holds the first workspace, which would go otherwise
    // once the second is shown.
    let mut world = world_with_a_seat();
    let other = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &other, (100, 80));
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    let id = held(&world, &window).toplevel.wl_surface().id();
    world.session.desktop_mut().carry_to_workspace(&id, 1);
    assert_eq!(held(&world, &window).workspace, 1);
    let record = kept(&mut world);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let other = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &other, (100, 80));
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    let again = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(held(&world, &again).workspace, 1);
    assert_eq!(world.session.desktop().workspaces().active(), 1);
}

/// The workspace kept of the first window of `app_id`.
fn kept_workspace(world: &mut World, app_id: &str) -> Option<u32> {
    let identity = Identity::application(app_id, None).expect("an identity");
    world
        .session
        .desktop_mut()
        .kept_layouts()
        .claim(&identity, &[])
        .and_then(|claimed| claimed.layout)
        .map(|layout| layout.workspace)
}

#[test]
fn windows_coming_back_in_another_order_keep_their_workspaces() {
    let mut world = world_with_a_seat();
    let mut ids = Vec::new();
    for (app_id, workspace) in [
        ("org.example.Mail", 0),
        ("org.example.Notes", 1),
        ("org.example.Files", 2),
    ] {
        let window = window_opened(&mut world, app_id, None, None);
        drawn_as_asked(&mut world, &window, (100, 80));
        let id = held(&world, &window).toplevel.wl_surface().id();
        world
            .session
            .desktop_mut()
            .carry_to_workspace(&id, workspace);
        assert_eq!(held(&world, &window).workspace, workspace);
        ids.push(window);
    }
    let record = kept(&mut world);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let mail = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &mail, (100, 80));
    assert_eq!(held(&world, &mail).workspace, 0);
    // The third workspace's window before the second's: no third workspace
    // is there yet, and it is shown on the last there is, beside the
    // second's.
    let files = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &files, (100, 80));
    assert_eq!(held(&world, &files).workspace, 1);
    let notes = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &notes, (100, 80));
    assert_eq!(held(&world, &notes).workspace, 1);
    // Each keeps the workspace it was put on, the next start's to give back.
    assert_eq!(kept_workspace(&mut world, "org.example.Files"), Some(2));
    assert_eq!(kept_workspace(&mut world, "org.example.Notes"), Some(1));
    // The first workspace emptied while the second is shown: both move
    // down with theirs; the one that stood where it was put is kept
    // there, the other keeps the third.
    closed_by_its_client(&mut world, mail);
    // Once the desktop rests on the workspace shown (`desktop::slide`).
    common::desktop::settled(&mut world);
    assert_eq!(held(&world, &files).workspace, 0);
    assert_eq!(held(&world, &notes).workspace, 0);
    assert_eq!(kept_workspace(&mut world, "org.example.Notes"), Some(0));
    assert_eq!(kept_workspace(&mut world, "org.example.Files"), Some(2));
    // Moved by the person, it keeps the one it is moved to.
    let id = held(&world, &files).toplevel.wl_surface().id();
    world.session.desktop_mut().carry_to_workspace(&id, 1);
    assert_eq!(held(&world, &files).workspace, 1);
    assert_eq!(kept_workspace(&mut world, "org.example.Files"), Some(1));
    drop((ids, notes, files));
}

/// The window of `window` dragged in the overview from its slot to `x`,
/// `y`, and let go there.
fn dragged_in_the_overview(world: &mut World, window: &Window, (x, y): (f64, f64)) {
    let id = held(world, window).toplevel.wl_surface().id();
    let slot = world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("a slot in the overview");
    let (from_x, from_y) = middle(slot);
    world.point(from_x, from_y);
    world.button(BTN_LEFT, true);
    world.point(x, y);
    assert!(world.session.desktop().is_window_dragged());
    world.button(BTN_LEFT, false);
}

/// A workspace put in by a drag before the one a window given back shows
/// on -- put on one not there yet -- moves it up with its workspace and
/// keeps the one it was put on; a window shown where it was put is put on
/// the one it moves up to; one below stays where it is.
///
/// Verifies: M22.7. Technique: state transition.
#[test]
fn a_workspace_put_in_keeps_the_workspace_a_window_given_back_was_put_on() {
    let mut world = world_with_a_seat();
    let mut ids = Vec::new();
    for (app_id, workspace) in [
        ("org.example.Mail", 0),
        ("org.example.Notes", 1),
        ("org.example.Files", 2),
    ] {
        let window = window_opened(&mut world, app_id, None, None);
        drawn_as_asked(&mut world, &window, (100, 80));
        let id = held(&world, &window).toplevel.wl_surface().id();
        world
            .session
            .desktop_mut()
            .carry_to_workspace(&id, workspace);
        ids.push(window);
    }
    let record = kept(&mut world);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let mut opened = Vec::new();
    // The third workspace's window before the second's: both on the
    // second, the third not there.
    for app_id in ["org.example.Mail", "org.example.Files", "org.example.Notes"] {
        let window = window_opened(&mut world, app_id, None, None);
        drawn_as_asked(&mut world, &window, (100, 80));
        opened.push(window);
    }
    let [mail, files, notes] = [&opened[0], &opened[1], &opened[2]];
    assert_eq!(held(&world, files).workspace, 1);
    world.session.desktop_mut().show_workspace(1);
    common::desktop::settled(&mut world);
    // The notes' window dragged into the gap before the second workspace.
    let thumbnails = overview_with_a_strip(&mut world);
    let gap = (f64::from(thumbnails[1].location.x), 18.0);
    dragged_in_the_overview(&mut world, notes, gap);
    assert_eq!(held(&world, mail).workspace, 0);
    assert_eq!(held(&world, notes).workspace, 1);
    assert_eq!(held(&world, files).workspace, 2);
    assert_eq!(kept_workspace(&mut world, "org.example.Notes"), Some(1));
    assert_eq!(kept_workspace(&mut world, "org.example.Files"), Some(2));
    drop((ids, opened));
}

#[test]
fn a_session_s_window_is_given_back_its_layout_where_its_client_asks() {
    let mut world = world_with_a_seat();
    let manager: XdgSessionManagerV1 = world.bind("xdg_session_manager_v1", 1);
    let handle = world.handle();
    let session = manager.get_session(Reason::Launch, None, &handle, ());
    world.until(|told| !told.sessions.is_empty(), "the session created");
    let id = world.told.sessions[0]
        .strip_prefix("created ")
        .expect("created")
        .to_owned();
    assert_eq!(id.len(), 32, "{id}");
    let window = window_opened(
        &mut world,
        "org.example.Editor",
        None,
        Some((&session, "main", false)),
    );
    drawn_as_asked(&mut world, &window, (100, 80));
    dragged(&mut world, &window, (-80.0, 40.0));
    let record = kept(&mut world);
    assert!(record.has_session(&id));
    // The compositor and the client start again: the client asks for its
    // session by its id, and for its window by its name.
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let manager: XdgSessionManagerV1 = world.bind("xdg_session_manager_v1", 1);
    let handle = world.handle();
    let session = manager.get_session(Reason::Recover, Some(common::wire(&id)), &handle, ());
    world.until(|told| !told.sessions.is_empty(), "the session restored");
    assert_eq!(world.told.sessions, ["restored"]);
    world.told.sessions.clear();
    let again = window_opened(
        &mut world,
        "org.example.Editor",
        None,
        Some((&session, "main", true)),
    );
    // Told it is restored before the configure that restores it.
    assert_eq!(world.told.sessions.len(), 2, "{:?}", world.told.sessions);
    assert!(world.told.sessions[0].starts_with("window restored"));
    assert_eq!(world.told.sessions[1], "configure");
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(30, 120)));
    // Removed, the session is forgotten.
    session.remove();
    world.pump();
    let record = kept(&mut world);
    assert!(!record.has_session(&id));
}

#[test]
fn a_window_only_added_to_a_session_opens_anew_and_is_kept_from_then() {
    let mut world = world_with_a_seat();
    let manager: XdgSessionManagerV1 = world.bind("xdg_session_manager_v1", 1);
    let handle = world.handle();
    let session = manager.get_session(Reason::Launch, None, &handle, ());
    let window = window_opened(
        &mut world,
        "org.example.Editor",
        None,
        Some((&session, "main", false)),
    );
    drawn_as_asked(&mut world, &window, (100, 80));
    dragged(&mut world, &window, (-80.0, 40.0));
    closed_by_its_client(&mut world, window);
    // Added again under the name its layout is kept under: added, not
    // restored, it opens as a new window, and is told nothing.
    world.told.sessions.clear();
    let again = window_opened(
        &mut world,
        "org.example.Editor",
        None,
        Some((&session, "main", false)),
    );
    assert_eq!(world.told.sessions, ["configure"]);
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(110, 80)));
    // Its session's object destroyed, it is kept as its application's
    // window from then on.
    session.destroy();
    world.pump();
    let _kept = world.session.desktop_mut().kept_layouts();
    let editor = Identity::application("org.example.Editor", None).expect("an identity");
    assert_eq!(held(&world, &again).slot, Some((editor, 0)));
}

#[test]
fn a_window_tagged_or_named_after_it_showed_is_kept_as_that_from_then() {
    let mut world = world_with_a_seat();
    let window = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    let untagged = Identity::application("org.example.Mail", None).expect("an identity");
    assert_eq!(held(&world, &window).slot, Some((untagged, 0)));
    // Tagged once it is shown, as a toolkit may tag it.
    let tags: XdgToplevelTagManagerV1 = world.bind("xdg_toplevel_tag_manager_v1", 1);
    tags.set_toplevel_tag(&window.toplevel, common::wire("composer"));
    world.pump();
    let _kept = world.session.desktop_mut().kept_layouts();
    let tagged = Identity::application("org.example.Mail", Some("composer")).expect("an identity");
    assert_eq!(held(&world, &window).slot, Some((tagged.clone(), 0)));
    assert_eq!(
        kept(&mut world)
            .claim(&tagged, &[])
            .and_then(|claimed| claimed.layout)
            .map(|layout| (layout.x, layout.y)),
        Some((110, 80))
    );
    // Named in a session once it is shown: kept under its name from then.
    let manager: XdgSessionManagerV1 = world.bind("xdg_session_manager_v1", 1);
    let handle = world.handle();
    world.told.sessions.clear();
    let session = manager.get_session(Reason::Launch, None, &handle, ());
    world.until(|told| !told.sessions.is_empty(), "the session created");
    let id = world.told.sessions[0]
        .strip_prefix("created ")
        .unwrap_or_else(|| panic!("created: {:?}", world.told.sessions))
        .to_owned();
    let named = session.add_toplevel(&window.toplevel, common::wire("main"), &handle, ());
    world.pump();
    let _kept = world.session.desktop_mut().kept_layouts();
    let main = Identity::session(&id, "main").expect("an identity");
    assert_eq!(held(&world, &window).slot, Some((main, 0)));
    // Renamed, it is kept under its new name, its layout with it.
    named.rename(common::wire("composer"));
    world.pump();
    let renamed = Identity::session(&id, "composer").expect("an identity");
    let record = kept(&mut world);
    assert_eq!(held(&world, &window).slot, Some((renamed.clone(), 0)));
    assert!(
        record
            .claim(&renamed, &[])
            .and_then(|claimed| claimed.layout)
            .is_some()
    );
    // Removed from the session, its name is forgotten, and it is kept as
    // its application's tagged window again.
    session.remove_toplevel(common::wire("composer"));
    world.pump();
    let record = kept(&mut world);
    assert_eq!(held(&world, &window).slot, Some((tagged, 0)));
    assert!(!record.has_session(&id));
}

#[test]
fn the_layouts_are_written_to_the_state_directory_and_read_at_the_next_start() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut world = world_with_a_seat();
    world.session.keep_layouts_in(directory.path());
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    dragged(&mut world, &window, (40.0, 30.0));
    world.pump();
    // The compositor ends: the last record is written before it does.
    drop(world);
    let written = std::fs::read(directory.path().join(keeper::FILE)).expect("written");
    assert!(Record::read(&written).is_ok());
    let mut world = world_with_a_seat();
    world.session.keep_layouts_in(directory.path());
    assert_eq!(world.session.take_said(), Vec::new(), "read without a word");
    let again = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(150, 110)));
}

#[test]
fn the_window_closed_last_comes_back_first() {
    // The second window moved and worked in last: closed after the first,
    // it is where one window of the application opens again.
    let mut world = world_with_a_seat();
    let first = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &first, (100, 80));
    let second = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &second, (100, 80));
    dragged(&mut world, &second, (40.0, 20.0));
    assert_eq!(place(&world, &second), Some(Point::new(200, 150)));
    closed_by_its_client(&mut world, first);
    closed_by_its_client(&mut world, second);
    let again = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &again, (100, 80));
    assert_eq!(place(&world, &again), Some(Point::new(200, 150)));
    // The first comes next.
    let next = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &next, (100, 80));
    assert_eq!(place(&world, &next), Some(Point::new(110, 80)));
    // The first closed while the second is still open, as a crash then
    // leaves them: the second, still open, comes first at the next start.
    closed_by_its_client(&mut world, again);
    let record = kept(&mut world);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let one = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &one, (100, 80));
    assert_eq!(place(&world, &one), Some(Point::new(110, 80)));
    drop(next);
}

/// Windows of `apps` opened, each carried to its workspace, then the one
/// at `focused` focused: answers them.
fn laid_on_workspaces(world: &mut World, apps: &[(&str, usize)], focused: usize) -> Vec<Window> {
    let mut windows = Vec::new();
    for (app_id, workspace) in apps {
        let window = window_opened(world, app_id, None, None);
        drawn_as_asked(world, &window, (100, 80));
        let id = held(world, &window).toplevel.wl_surface().id();
        world
            .session
            .desktop_mut()
            .carry_to_workspace(&id, *workspace);
        windows.push(window);
    }
    let id = held(world, &windows[focused]).toplevel.wl_surface().id();
    world.session.desktop_mut().focus(&id, Ground::Input);
    world.pump();
    windows
}

/// The application id of the window with the focus.
fn focused_app(world: &World) -> Option<String> {
    world
        .session
        .desktop()
        .active_window()
        .and_then(|window| window.toplevel.app_id())
        .map(String::from)
}

#[test]
fn what_the_person_saw_is_given_back_once_every_window_is_back_and_none_switches_before() {
    let mut world = world_with_a_seat();
    let apps = [
        ("org.example.Mail", 0),
        ("org.example.Notes", 1),
        ("org.example.Files", 1),
    ];
    let windows = laid_on_workspaces(&mut world, &apps, 1);
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    let record = kept(&mut world);
    drop(windows);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let mut back = Vec::new();
    for (app_id, _) in apps {
        let window = window_opened(&mut world, app_id, None, None);
        drawn_as_asked(&mut world, &window, (100, 80));
        back.push(window);
        if back.len() < apps.len() {
            // No window coming back switches the workspace, and none takes
            // the focus by its showing, not even one on the workspace shown:
            // a window that only names an awaited application looks like
            // the one the person left (decision 0361, item 7, as amended
            // 2026-12-29). Awaited, none wants the person's attention.
            assert_eq!(world.session.desktop().workspaces().active(), 0);
            assert_eq!(focused_app(&world), None);
            assert_eq!(world.session.desktop().focus_ground(), None);
            assert!(back.iter().all(|window| !held(&world, window).attention));
        }
    }
    // The last back: the window focused at the end is again, on its
    // workspace, given back.
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    assert_eq!(focused_app(&world).as_deref(), Some("org.example.Notes"));
    assert_eq!(
        world.session.desktop().focus_ground(),
        Some(Ground::Restored)
    );
    assert_eq!(held(&world, &back[1]).workspace, 1);
    assert_eq!(held(&world, &back[2]).workspace, 1);
}

#[test]
fn where_no_window_had_the_focus_the_workspace_shown_is_shown_again() {
    let mut world = world_with_a_seat();
    let mail = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &mail, (100, 80));
    world.session.desktop_mut().show_workspace(1);
    assert_eq!(focused_app(&world), None);
    let record = kept(&mut world);
    drop(mail);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let mail = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &mail, (100, 80));
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    assert_eq!(focused_app(&world), None);
}

#[test]
fn a_window_that_never_comes_back_ends_the_wait_at_the_person_s_first_press() {
    let mut world = world_with_a_seat();
    let apps = [
        ("org.example.Mail", 0),
        ("org.example.Notes", 1),
        ("org.example.Notes", 1),
        ("org.example.Gone", 0),
        ("org.example.Files", 1),
    ];
    let windows = laid_on_workspaces(&mut world, &apps, 1);
    let record = kept(&mut world);
    drop(windows);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let mail = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &mail, (100, 80));
    let notes = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &notes, (100, 80));
    let other = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &other, (100, 80));
    // One closes while the others are awaited: they are awaited still, and
    // none of those back has the focus.
    closed_by_its_client(&mut world, notes);
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    assert_eq!(focused_app(&world), None);
    // The person begins: a window coming back from then on is focused on a
    // ground alone, as any window shown (R22.88). With none, it shows on
    // its workspace without the focus, which no window has, and wants the
    // person's attention.
    world.tap(KEY_A);
    let files = window_opened(&mut world, "org.example.Files", None, None);
    drawn_as_asked(&mut world, &files, (100, 80));
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    assert_eq!(focused_app(&world), None);
    assert!(held(&world, &files).attention);
    // Handed a token, it is focused, its workspace shown.
    world.launch(&files.surface);
    world.until_session(
        |session| session.desktop().workspaces().active() == 1,
        "the workspace of the window the token raised",
    );
    assert_eq!(focused_app(&world).as_deref(), Some("org.example.Files"));
    assert!(!held(&world, &files).attention);
}

#[test]
fn a_gesture_begun_is_the_person_s_act_as_a_press_is_and_ends_the_wait() {
    // One mark of the person's act for every way it begins
    // (`Desktop::person_acted`): a touchpad's gesture begun ends the wait
    // for the windows of the last start as a key's press does, so that a
    // window coming back after it is one shown like any other -- on no
    // ground of the focus, wanting the person's attention -- and nothing is
    // given back.
    let mut world = world_with_a_seat();
    let apps = [("org.example.Mail", 0), ("org.example.Notes", 0)];
    let windows = laid_on_workspaces(&mut world, &apps, 1);
    let record = kept(&mut world);
    drop(windows);
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let mail = window_opened(&mut world, "org.example.Mail", None, None);
    drawn_as_asked(&mut world, &mail, (100, 80));
    // Awaited, it wants no attention.
    assert!(!held(&world, &mail).attention);
    world.input(Event::GestureBegin {
        time_us: world.now_us(),
        gesture: Gesture::Swipe,
        fingers: 3,
    });
    let notes = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &notes, (100, 80));
    assert!(held(&world, &notes).attention);
    assert_eq!(focused_app(&world), None);
}

#[test]
fn windows_closed_without_the_person_leave_what_the_person_saw() {
    let mut world = world_with_a_seat();
    let apps = [("org.example.Mail", 0), ("org.example.Notes", 1)];
    let mut windows = laid_on_workspaces(&mut world, &apps, 1);
    let seen = kept(&mut world).scene().clone();
    assert_eq!(seen.workspace, 1);
    assert_eq!(seen.open.len(), 2);
    // The session ends: its programs close their windows one by one.
    let notes = windows.pop().expect("Notes");
    closed_by_its_client(&mut world, notes);
    let mail = windows.pop().expect("Mail");
    closed_by_its_client(&mut world, mail);
    assert_eq!(kept(&mut world).scene(), &seen);
    // The person's next press: what the person sees is kept again.
    world.tap(KEY_A);
    world.pump();
    assert_eq!(kept(&mut world).scene().open, Vec::new());
}

#[test]
fn a_window_given_back_on_the_home_display_keeps_its_own_until_the_person_moves_it() {
    let docked = Layout {
        display: Display {
            connector: "DP-2".to_owned(),
            make: "DEL".to_owned(),
            model: "U2723QE".to_owned(),
        },
        x: 30,
        y: 20,
        width: 100,
        height: 80,
        arrangement: Arrangement::Floating,
        fullscreen: false,
        workspace: 0,
    };
    let notes = Identity::application("org.example.Notes", None).expect("an identity");
    let mut record = Record::default();
    assert!(record.keep(&notes, 0, docked.clone()));
    let mut world = world_with_a_seat();
    world.session.desktop_mut().restore_from(record);
    let window = window_opened(&mut world, "org.example.Notes", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    assert_eq!(place(&world, &window), Some(Point::new(30, 20)));
    world.pump();
    let laid = |record: &Record| record.claim(&notes, &[]).and_then(|claimed| claimed.layout);
    assert_eq!(laid(&kept(&mut world)), Some(docked));
    // Moved by the person, it is kept where it is now.
    dragged(&mut world, &window, (40.0, 30.0));
    let moved = laid(&kept(&mut world)).expect("kept");
    assert_eq!(
        (moved.display.connector.as_str(), moved.x, moved.y),
        (headless::NAME, 70, 50)
    );
}

#[test]
fn a_window_that_changes_at_every_frame_is_written_at_most_once_an_interval() {
    // Measured: how many records a client that tags its window anew at
    // every exchange costs, against the bound of one an interval.
    let directory = tempfile::tempdir().expect("a directory");
    let mut world = world_with_a_seat();
    // Every record is written after this: the bound counts from here.
    let started = std::time::Instant::now();
    world.session.keep_layouts_in(directory.path());
    let window = window_opened(&mut world, "org.example.Restless", None, None);
    drawn_as_asked(&mut world, &window, (100, 80));
    let tags: XdgToplevelTagManagerV1 = world.bind("xdg_toplevel_tag_manager_v1", 1);
    let exchanges = 200;
    for exchange in 0..exchanges {
        tags.set_toplevel_tag(
            &window.toplevel,
            common::wire(&format!("t{}", exchange % 2)),
        );
        world.pump();
    }
    let written = world.session.layouts_written();
    let elapsed = started.elapsed();
    let bound = elapsed.as_secs() / keeper::WRITE_INTERVAL.as_secs() + 1;
    report_writes(exchanges, written, elapsed);
    assert!(written <= bound, "{written} records in {elapsed:?}");
    // And the window kept all the same: a record of it in place. The count
    // above is of the writes the keeper's thread finished, each a file
    // made, written and synced, named and its directory synced, which the
    // exchanges do not wait for: two syncs take as long as the disk and
    // the file system's other writers make them, and in a release run's
    // flakes round, processors to spare, the first was still under way
    // when the exchanges had ended (2026-12-29). So the first is waited
    // for as the kernel says it was named in the directory. That it is
    // written at once, not after the interval, is the keeper's own test's
    // (`records_handed_within_the_interval_after_a_write_are_written_as_one_at_the_end`).
    let path = directory.path().join(keeper::FILE);
    assert!(
        atomos_testkit::watched::made(&path, atomos_testkit::timeout::Timeout::Answer.duration()),
        "the first never written"
    );
    let record =
        Record::read(&std::fs::read(&path).expect("the record read")).expect("the record whole");
    assert_ne!(record, Record::default(), "the window kept");
}

/// Says how many records were written for how many changes, and in what
/// time: the measurement's line.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn report_writes(changes: u32, written: u64, elapsed: std::time::Duration) {
    println!("{changes} changes, {written} records written in {elapsed:?}");
}
