// SPDX-License-Identifier: Apache-2.0

//! `xdg_toplevel` over the wire: configures and what each bound version is
//! told of them, the title, application id and parent, the size limits,
//! what a window asks the compositor for, and a window's end.

mod common;

use std::sync::Arc;

use atomos_wayland::compositor;
use atomos_wayland::geometry::Size;
use atomos_wayland::quota;
use atomos_wayland::serial::Serial;
use atomos_wayland::xdg::{ToplevelConfigure, WindowRequest, XdgShellHandler};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel::{self, XdgToplevel};
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::{
    ResizeEdge, State, WmCapabilities,
};
use atomos_wayland_server::DisconnectReason;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy;
use wayland_client::backend::protocol::Argument;

use common::World;
use common::client::Event;
use common::served::Quiet;

/// `xdg_toplevel.error`'s codes, as xdg-shell.xml numbers them.
const INVALID_RESIZE_EDGE: u32 = 0;
const INVALID_PARENT: u32 = 1;
const INVALID_SIZE: u32 = 2;

/// `xdg_surface.error.invalid_serial`.
const INVALID_SERIAL: u32 = 4;

/// `xdg_toplevel.resize`'s opcode.
const RESIZE: u16 = 6;

/// What `toplevel` heard, each event by its name and what it said.
fn window_heard(events: &[Event], toplevel: &XdgToplevel) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Toplevel(id, event) if *id == toplevel.id() => Some(match event {
                xdg_toplevel::Event::Configure {
                    width,
                    height,
                    states,
                } => format!("configure {width}x{height} {:?}", numbers(states)),
                xdg_toplevel::Event::ConfigureBounds { width, height } => {
                    format!("bounds {width}x{height}")
                }
                xdg_toplevel::Event::WmCapabilities { capabilities } => {
                    format!("capabilities {:?}", numbers(capabilities))
                }
                xdg_toplevel::Event::Close => "Close".to_owned(),
            }),
            _ => None,
        })
        .collect()
}

#[test]
fn a_new_window_is_announced_and_tracked() {
    let mut world = World::new();
    let window = world.window();
    let held: WlSurface = world.on_server(&window.surface);
    assert_eq!(world.server.toplevels.len(), 1);
    let toplevel = world.server.toplevels[0].clone();
    assert_eq!(toplevel.wl_surface(), &held);
    assert_eq!(compositor::role(&held), Some(compositor::Role::XdgToplevel));
    assert!(toplevel.is_alive());
    assert!(!toplevel.is_mapped());
    assert_eq!(toplevel.acknowledged(), None);
    assert_eq!(toplevel.acknowledged_serial(), None);
    assert!(!toplevel.awaits_acknowledgement());
    assert_eq!(
        (toplevel.title(), toplevel.app_id(), toplevel.parent()),
        (None, None, None)
    );
    assert_ne!(
        world.server.xdg_shell_state().global(),
        world.server.compositor.compositor_global()
    );
}

#[test]
fn a_configure_says_its_size_and_states_and_is_acknowledged() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    let asked = ToplevelConfigure {
        size: Some(Size::new(100, 50)),
        states: vec![State::Activated, State::Maximized],
        bounds: None,
    };
    toplevel.with_pending(|pending| *pending = asked.clone());
    let serial = toplevel.send_configure().expect("a configure sent");
    let heard = world.heard();
    assert_eq!(
        window_heard(&heard, &window.toplevel),
        [
            "capabilities [1, 2, 3, 4]".to_owned(),
            format!("configure 100x50 {:?}", [4, 1])
        ]
    );
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::Configure(id, said) if *id == window.xdg_surface.id() && Serial::from(*said) == serial)),
        "{heard:?}"
    );
    // Sent and not yet acknowledged, it is awaited (the session road's
    // idle, D-20261227-1526-4); acknowledged, it is said by its serial.
    assert!(toplevel.awaits_acknowledgement());
    world.acknowledge(&window.xdg_surface, serial.into());
    assert_eq!(toplevel.acknowledged(), Some(asked));
    assert_eq!(toplevel.acknowledged_serial(), Some(serial));
    assert!(!toplevel.awaits_acknowledgement());
    world.show(&window.surface);
    assert!(toplevel.is_mapped());
    world.assert_served();
}

/// Verifies: M22.7. Technique: state transition. Oracle: xdg-shell's
/// `wm_capabilities` ("When the capabilities change, compositors must send
/// this event again and then send an `xdg_surface.configure` event"): what
/// is withheld from one window before its first configure is not told it,
/// and told no other window; given back, it is told again with the next
/// configure; withheld as it was, nothing is told again.
#[test]
fn capabilities_withheld_from_one_window_are_told_it_as_they_change() {
    let mut world = World::new();
    let window = world.window();
    let other = world.window();
    let toplevel = world.server.toplevels[0].clone();
    let withheld = [
        WmCapabilities::Maximize,
        WmCapabilities::Fullscreen,
        WmCapabilities::Minimize,
    ];
    assert!(toplevel.withhold_capabilities(&withheld));
    let _serial = toplevel.send_configure().expect("a configure sent");
    let _serial = world.server.toplevels[1]
        .send_configure()
        .expect("a configure sent");
    let heard = world.heard();
    assert_eq!(
        window_heard(&heard, &window.toplevel),
        ["capabilities [1]", "configure 0x0 []"]
    );
    assert_eq!(
        window_heard(&heard, &other.toplevel),
        ["capabilities [1, 2, 3, 4]", "configure 0x0 []"]
    );
    // Withheld as it was: nothing told again.
    assert!(!toplevel.withhold_capabilities(&withheld));
    let _serial = toplevel.send_configure();
    assert_eq!(
        window_heard(&world.heard(), &window.toplevel),
        ["configure 0x0 []"]
    );
    // Given back: told again, before its next configure.
    assert!(toplevel.withhold_capabilities(&[]));
    let _serial = toplevel.send_configure();
    assert_eq!(
        window_heard(&world.heard(), &window.toplevel),
        ["capabilities [1, 2, 3, 4]", "configure 0x0 []"]
    );
    world.assert_served();
}

/// An array of 32-bit numbers in native byte order, as the protocol carries
/// states and capabilities, read.
fn numbers(array: &[u8]) -> Vec<u32> {
    array
        .as_chunks::<4>()
        .0
        .iter()
        .map(|number| u32::from_ne_bytes(*number))
        .collect()
}

/// A window is told it may ask for a capability where the compositor acts
/// on each of its requests, and for no other: maximising is not offered
/// where unmaximising is not acted on.
#[test]
fn a_window_is_told_it_may_ask_what_the_compositor_acts_on() {
    let mut world = World::new();
    world.server.acting = |request| {
        !matches!(
            request,
            WindowRequest::Unmaximise | WindowRequest::WindowMenu(..)
        )
    };
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    let _ = toplevel.send_configure();
    assert_eq!(
        window_heard(&world.heard(), &window.toplevel),
        ["capabilities [3, 4]", "configure 0x0 []"]
    );
    world.assert_served();
}

#[test]
fn each_version_is_told_only_what_it_knows_of_a_configure() {
    let states = vec![
        State::Activated,
        State::TiledLeft,
        State::Suspended,
        State::ConstrainedLeft,
    ];
    for (version, first, second) in [
        (1, vec!["configure 0x0 [4]"], vec!["configure 0x0 [4]"]),
        (
            2,
            vec!["configure 0x0 [4, 5]"],
            vec!["configure 0x0 [4, 5]"],
        ),
        (
            3,
            vec!["configure 0x0 [4, 5]"],
            vec!["configure 0x0 [4, 5]"],
        ),
        (
            4,
            vec!["bounds 800x600", "configure 0x0 [4, 5]"],
            vec!["bounds 800x600", "configure 0x0 [4, 5]"],
        ),
        (
            5,
            vec![
                "bounds 800x600",
                "capabilities [1, 2, 3, 4]",
                "configure 0x0 [4, 5]",
            ],
            vec!["bounds 800x600", "configure 0x0 [4, 5]"],
        ),
        (
            6,
            vec![
                "bounds 800x600",
                "capabilities [1, 2, 3, 4]",
                "configure 0x0 [4, 5, 9]",
            ],
            vec!["bounds 800x600", "configure 0x0 [4, 5, 9]"],
        ),
        (
            7,
            vec![
                "bounds 800x600",
                "capabilities [1, 2, 3, 4]",
                "configure 0x0 [4, 5, 9, 10]",
            ],
            vec!["bounds 800x600", "configure 0x0 [4, 5, 9, 10]"],
        ),
    ] {
        let mut world = World::new();
        let wm_base: XdgWmBase = world.bind(version);
        let window = world.window_of(&wm_base);
        let toplevel = world.server.toplevels[0].clone();
        toplevel.with_pending(|pending| {
            pending.states.clone_from(&states);
            pending.bounds = Some(Size::new(800, 600));
        });
        let _ = toplevel.send_configure();
        assert_eq!(
            window_heard(&world.heard(), &window.toplevel),
            first,
            "version {version}"
        );
        let _ = toplevel.send_configure();
        assert_eq!(
            window_heard(&world.heard(), &window.toplevel),
            second,
            "version {version}"
        );
        world.assert_served();
    }
}

#[test]
fn a_title_past_its_bound_is_cut_at_a_character_boundary() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    window.toplevel.set_title(common::wire("Calculator"));
    world.pump();
    assert_eq!(toplevel.title(), Some(common::wire("Calculator")));
    // As long as the bound, it is kept whole.
    let longest = "a".repeat(quota::TITLE_BYTES);
    window.toplevel.set_title(common::wire(&longest));
    world.pump();
    assert_eq!(toplevel.title(), Some(common::wire(&longest)));
    // One byte past it, in a character of two bytes that begins inside the
    // bound: the character goes whole, and what is before it stays.
    let past = format!("{}\u{e9}", "a".repeat(quota::TITLE_BYTES - 1));
    assert_eq!(past.len(), quota::TITLE_BYTES + 1);
    window.toplevel.set_title(common::wire(&past));
    world.pump();
    assert_eq!(
        toplevel.title(),
        Some(common::wire(&"a".repeat(quota::TITLE_BYTES - 1)))
    );
    // Far past it, and still well under the wire's longest message.
    window
        .toplevel
        .set_title(common::wire(&"b".repeat(3 * quota::TITLE_BYTES)));
    world.pump();
    assert_eq!(
        toplevel.title(),
        Some(common::wire(&"b".repeat(quota::TITLE_BYTES)))
    );
    world.assert_served();
}

#[test]
fn a_window_s_client_pinged_through_its_handle_answers_with_the_serial() {
    let mut world = World::new();
    let _window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    assert!(!toplevel.is_ping_pending());
    let serial = toplevel.ping();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Ping(sent)] if *sent == u32::from(serial)),
        "{heard:?}"
    );
    assert!(toplevel.is_ping_pending());
    // A second ping replaces the first: the answer to the first answers
    // nothing, the answer to the second clears it.
    let second = toplevel.ping();
    assert_ne!(second, serial);
    world.wm_base.pong(serial.into());
    world.pump();
    assert!(toplevel.is_ping_pending());
    world.wm_base.pong(second.into());
    world.pump();
    assert!(!toplevel.is_ping_pending());
    world.assert_served();
}

#[test]
fn a_window_whose_role_object_is_destroyed_is_no_longer_mapped() {
    let mut world = World::new();
    let window = world.configured_window();
    world.show(&window.surface);
    let toplevel = world.server.toplevels[0].clone();
    assert!(toplevel.is_mapped());
    window.toplevel.destroy();
    world.pump();
    assert!(!toplevel.is_mapped());
    world.assert_served();
}

#[test]
fn an_application_id_past_its_bound_is_not_kept() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    let longest = "a".repeat(quota::APP_ID_BYTES);
    window.toplevel.set_app_id(common::wire(&longest));
    world.pump();
    assert_eq!(toplevel.app_id(), Some(common::wire(&longest)));
    window
        .toplevel
        .set_app_id(common::wire(&"a".repeat(quota::APP_ID_BYTES + 1)));
    world.pump();
    assert_eq!(toplevel.app_id(), None);
    world.assert_served();
}

#[test]
fn a_parent_is_kept_and_taken_away() {
    let mut world = World::new();
    let parent = world.window();
    let child = world.window();
    let toplevel = world.server.toplevels[1].clone();
    child.toplevel.set_parent(Some(&parent.toplevel));
    world.pump();
    assert_eq!(toplevel.parent(), Some(world.on_server(&parent.surface)));
    child.toplevel.set_parent(None);
    world.pump();
    assert_eq!(toplevel.parent(), None);
    world.assert_served();
}

#[test]
fn a_window_cannot_be_its_own_parent() {
    let mut world = World::new();
    let window = world.window();
    window.toplevel.set_parent(Some(&window.toplevel));
    assert_eq!(
        world.assert_refused("xdg_toplevel", INVALID_PARENT),
        "a window cannot be its own ancestor"
    );
}

#[test]
fn a_window_cannot_be_its_own_ancestor() {
    let mut world = World::new();
    let [a, b, c] = [world.window(), world.window(), world.window()];
    b.toplevel.set_parent(Some(&a.toplevel));
    c.toplevel.set_parent(Some(&b.toplevel));
    world.assert_served();
    a.toplevel.set_parent(Some(&c.toplevel));
    world.assert_refused("xdg_toplevel", INVALID_PARENT);
}

#[test]
fn a_chain_of_parents_ends_at_a_window_being_remade() {
    let mut world = World::new();
    let [a, b] = [world.window(), world.window()];
    a.toplevel.set_parent(Some(&b.toplevel));
    // b's window goes, and its surface begins an xdg_surface again: the
    // chain from a ends there.
    b.toplevel.destroy();
    b.xdg_surface.destroy();
    world.pump();
    let wm_base = world.wm_base.clone();
    let _remade = world.xdg_surface(&wm_base, &b.surface);
    let c = world.window();
    c.toplevel.set_parent(Some(&a.toplevel));
    world.assert_served();
}

#[test]
fn a_negative_size_limit_is_invalid_size() {
    for smallest in [true, false] {
        let mut world = World::new();
        let window = world.window();
        if smallest {
            window.toplevel.set_min_size(-1, 0);
        } else {
            window.toplevel.set_max_size(0, -1);
        }
        assert_eq!(
            world.assert_refused("xdg_toplevel", INVALID_SIZE),
            "a window's size limit must not be negative"
        );
    }
}

#[test]
fn a_smallest_size_above_the_largest_is_invalid_size_at_the_commit() {
    let mut world = World::new();
    let window = world.window();
    window.toplevel.set_min_size(200, 100);
    window.toplevel.set_max_size(100, 100);
    world.assert_served();
    window.surface.commit();
    assert_eq!(
        world.assert_refused("xdg_toplevel", INVALID_SIZE),
        "a window's smallest size is larger than its largest"
    );
}

#[test]
fn size_limits_apply_with_the_commit() {
    let mut world = World::new();
    let window = world.window();
    let held: WlSurface = world.on_server(&window.surface);
    // A limit of nought in one dimension says none there.
    window.toplevel.set_min_size(50, 0);
    window.toplevel.set_max_size(40, 300);
    window.surface.commit();
    world.pump();
    assert_eq!(
        compositor::with_state(&held, |state| (state.min_size, state.max_size)),
        Some((Size::new(50, 0), Size::new(40, 300)))
    );
    window.toplevel.set_min_size(10, 20);
    window.surface.commit();
    world.pump();
    assert_eq!(
        compositor::with_state(&held, |state| state.min_size),
        Some(Size::new(10, 20))
    );
    world.assert_served();
}

#[test]
fn what_a_window_asks_for_reaches_the_compositor() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = &window.toplevel;
    toplevel.set_maximized();
    toplevel.unset_maximized();
    toplevel.set_fullscreen(None);
    toplevel.unset_fullscreen();
    toplevel.set_minimized();
    toplevel.move_(&world.seat, 5);
    toplevel.resize(&world.seat, 6, xdg_toplevel::ResizeEdge::BottomRight);
    toplevel.show_window_menu(&world.seat, 7, 1, 2);
    world.pump();
    assert_eq!(
        world.server.requests,
        [
            WindowRequest::Maximise,
            WindowRequest::Unmaximise,
            WindowRequest::Fullscreen,
            WindowRequest::Unfullscreen,
            WindowRequest::Minimise,
            WindowRequest::Move(Serial::from(5)),
            WindowRequest::Resize(Serial::from(6), ResizeEdge::BottomRight),
            WindowRequest::WindowMenu(Serial::from(7), 1, 2),
        ]
    );
    world.assert_served();
}

#[test]
fn a_resize_from_no_edge_of_the_protocol_s_is_invalid_resize_edge() {
    let mut world = World::new();
    let window = world.window();
    world.send_raw(
        &window.toplevel,
        RESIZE,
        vec![
            Argument::Object(world.seat.id()),
            Argument::Uint(1),
            Argument::Uint(99),
        ],
    );
    world.assert_refused("xdg_toplevel", INVALID_RESIZE_EDGE);
}

#[test]
fn a_window_asked_to_close_is_told_so() {
    let mut world = World::new();
    let window = world.window();
    world.server.toplevels[0].send_close();
    let heard = world.heard();
    assert_eq!(window_heard(&heard, &window.toplevel), ["Close"]);
}

#[test]
fn a_destroyed_window_is_announced_and_told_nothing_more() {
    let mut world = World::new();
    let window = world.configured_window();
    world.show(&window.surface);
    // What the handshake said is heard and passed over.
    let _ = world.heard();
    let toplevel = world.server.toplevels[0].clone();
    window.toplevel.destroy();
    world.pump();
    assert_eq!(
        world.server.toplevels_destroyed,
        std::slice::from_ref(&toplevel)
    );
    assert!(!toplevel.is_alive());
    assert_eq!(toplevel.send_configure(), None);
    toplevel.send_close();
    let heard = world.heard();
    assert!(heard.is_empty(), "{heard:?}");
    // Its surface gone too, it is no more alive than before.
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    assert!(!toplevel.is_alive());
    world.assert_served();
}

/// A window of `world`'s client, configured and shown, and a weak
/// reference to its surface's data on the server: gone once nothing holds
/// the window any more.
fn shown_window(
    world: &mut World,
) -> (
    common::Window,
    std::sync::Weak<dyn std::any::Any + Send + Sync>,
) {
    let window = world.configured_window();
    world.show(&window.surface);
    let held: WlSurface = world.on_server(&window.surface);
    let data = Arc::downgrade(held.object_data().expect("the surface's data"));
    (window, data)
}

/// The test's compositor lets go of every handle it kept of the clients'
/// surfaces and windows, as the desktop lets go of a window that is gone.
fn let_go(world: &mut World) {
    let server = &mut world.server;
    server.surfaces.clear();
    server.committed.clear();
    server.destroyed.clear();
    server.toplevels.clear();
    server.toplevels_destroyed.clear();
}

#[test]
fn a_window_whose_objects_are_destroyed_leaves_nothing_of_it_held() {
    // State transition: a window's objects destroyed, role object first,
    // as xdg-shell orders it; and the compositor's handles of it let go.
    // Oracle: Rust's ownership -- nothing holds the surface's data, so it
    // is freed. The xdg_surface's data and its role state held each other,
    // and every window a client made stayed in the compositor's memory
    // (found by atomos_testkit::retained under memcheck, 2026-12-24).
    let mut world = World::new();
    let (window, data) = shown_window(&mut world);
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    let_go(&mut world);
    assert!(
        data.upgrade().is_none(),
        "the window's surface is still held"
    );
    world.assert_served();
}

#[test]
fn a_window_whose_client_is_gone_leaves_nothing_of_it_held() {
    // The same window with its client ended, every object alive: the
    // display destroys them in its own order.
    let mut world = World::new();
    let (_window, data) = shown_window(&mut world);
    world
        .handle()
        .backend_handle()
        .kill_client(&world.client.id(), DisconnectReason::ConnectionClosed);
    let _callback = world.connection.display().sync(&world.queue(), ());
    world.pump();
    let_go(&mut world);
    assert!(
        data.upgrade().is_none(),
        "the window's surface is still held"
    );
}

#[test]
fn configures_awaiting_an_answer_are_bounded_and_the_oldest_forgotten() {
    let mut world = World::new();
    let window = world.window();
    let toplevel = world.server.toplevels[0].clone();
    let serials: Vec<u32> = (0..=quota::PENDING_CONFIGURES)
        .map(|_| toplevel.send_configure().expect("a configure sent").into())
        .collect();
    world.pump();
    // The second is the oldest kept, and answers; the first was forgotten.
    world.acknowledge(&window.xdg_surface, serials[1]);
    world.assert_served();
    window.xdg_surface.ack_configure(serials[0]);
    world.assert_refused("xdg_surface", INVALID_SERIAL);
}

#[test]
fn a_compositor_with_the_default_handlers_serves_its_windows_and_popups() {
    let mut world = World::<Quiet>::served();
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    window.toplevel.set_maximized();
    popup.xdg_popup.destroy();
    popup.xdg_surface.destroy();
    popup.surface.destroy();
    window.toplevel.destroy();
    world.pump();
    assert_eq!(world.server.committed, 2);
    world.assert_served();
}
