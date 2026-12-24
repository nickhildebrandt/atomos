// SPDX-License-Identifier: Apache-2.0

//! wlr-layer-shell over the wire: who sees the global, the handshake of a
//! layer surface, its double-buffered state, every protocol error, its
//! configures, its closing and its destruction, and the popups it parents.

mod common;

use std::sync::Arc;

use atomos_wayland::access::{Access, SandboxIdentity};
use atomos_wayland::geometry::Size;
use atomos_wayland::layer_shell::{
    KeyboardInteractivity, LAYER_SHELL_VERSION, Layer, LayerShellHandler, Margins,
};
use atomos_wayland::quota;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wlr_layer_shell::client::zwlr_layer_shell_v1::{
    self, ZwlrLayerShellV1,
};
use atomos_wayland_protocols::wlr_layer_shell::client::zwlr_layer_surface_v1::{
    self, ZwlrLayerSurfaceV1,
};
use atomos_wayland_protocols::wlr_layer_shell::server::zwlr_layer_surface_v1::Anchor;
use wayland_client::Proxy;
use wayland_client::backend::ObjectId;
use wayland_client::backend::protocol::{Argument, Message};
use wayland_client::protocol::wl_output::WlOutput;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::Event;
use common::server::{Quiet, Served};

/// `zwlr_layer_shell_v1.error`'s codes.
const ROLE: u32 = 0;
const INVALID_LAYER: u32 = 1;
const ALREADY_CONSTRUCTED: u32 = 2;

/// `zwlr_layer_surface_v1.error`'s codes.
const INVALID_SURFACE_STATE: u32 = 0;
const INVALID_SIZE: u32 = 1;
const INVALID_ANCHOR: u32 = 2;
const INVALID_KEYBOARD_INTERACTIVITY: u32 = 3;
const INVALID_EXCLUSIVE_EDGE: u32 = 4;

/// `wl_display.error.invalid_object`: what the backend ends a client with
/// that binds a global it may not see.
const INVALID_OBJECT: u32 = 0;

/// `zwlr_layer_surface_v1`'s opcodes, for requests no typed call can make.
const SET_ANCHOR: u16 = 1;
const SET_KEYBOARD_INTERACTIVITY: u16 = 4;
const SET_LAYER: u16 = 8;
const SET_EXCLUSIVE_EDGE: u16 = 9;

/// A layer surface, as its client holds it.
struct Layered {
    surface: WlSurface,
    layer: ZwlrLayerSurfaceV1,
}

/// A world whose client is the panel: the role that sees layer-shell.
fn panel() -> World {
    World::served_as(Access::Shell(ShellRole::Panel))
}

/// The layer-shell global bound at `version`.
fn bound_shell<S: Served>(world: &mut World<S>, version: u32) -> ZwlrLayerShellV1 {
    world.bind::<ZwlrLayerShellV1>(version)
}

/// A layer surface on the top layer, made of a new surface, its state not
/// yet committed.
fn new_layered<S: Served>(world: &mut World<S>, shell: &ZwlrLayerShellV1) -> Layered {
    let surface = world.surface();
    let layer = shell.get_layer_surface(
        &surface,
        None,
        zwlr_layer_shell_v1::Layer::Top,
        common::wire("panel"),
        &world.queue(),
        (),
    );
    world.pump();
    Layered { surface, layer }
}

/// A bar along the top: anchored to the top and both sides, 32 high, its
/// zone 32, committed once without a buffer.
fn bar(world: &mut World, shell: &ZwlrLayerShellV1) -> Layered {
    let layered = new_layered(world, shell);
    layered.layer.set_size(0, 32);
    layered.layer.set_anchor(
        zwlr_layer_surface_v1::Anchor::TOP
            | zwlr_layer_surface_v1::Anchor::LEFT
            | zwlr_layer_surface_v1::Anchor::RIGHT,
    );
    layered.layer.set_exclusive_zone(32);
    layered.surface.commit();
    world.pump();
    layered
}

/// The configures `layer` heard: their serials and sizes.
fn layer_configures(events: &[Event], layer: &ZwlrLayerSurfaceV1) -> Vec<(u32, u32, u32)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::LayerSurface(
                id,
                zwlr_layer_surface_v1::Event::Configure {
                    serial,
                    width,
                    height,
                },
            ) if *id == layer.id() => Some((*serial, *width, *height)),
            _ => None,
        })
        .collect()
}

/// `opcode` sent on `layer` with one `uint`: a value no typed call sends.
fn send_uint<S: Served>(world: &World<S>, layer: &ZwlrLayerSurfaceV1, opcode: u16, value: u32) {
    world.send_raw(layer, opcode, vec![Argument::Uint(value)]);
}

/// The client ended for binding the layer-shell global by `name`, which it
/// was never shown.
fn assert_bind_refused<S: Served>(world: &mut World<S>, name: u32) {
    assert!(
        world
            .heard
            .globals
            .iter()
            .all(|global| global.interface != "zwlr_layer_shell_v1"),
        "the global was shown"
    );
    let _shell: ZwlrLayerShellV1 = world.registry.bind::<ZwlrLayerShellV1, (), _>(
        name,
        LAYER_SHELL_VERSION,
        &world.queue(),
        (),
    );
    world.assert_refused("wl_display", INVALID_OBJECT);
}

/// The name the panel's registry gives the layer-shell global: the same in
/// every world, whose globals are made in one order.
fn global_name() -> u32 {
    let world = panel();
    world
        .heard
        .globals
        .iter()
        .find(|global| global.interface == "zwlr_layer_shell_v1")
        .expect("the panel is shown the global")
        .name
}

#[test]
fn only_the_roles_given_layer_shell_see_it_and_no_other_client_binds_it() {
    let name = global_name();
    assert_bind_refused(&mut World::<common::server::Server>::new(), name);
    assert_bind_refused(
        &mut World::<common::server::Server>::served_as(Access::Shell(ShellRole::Lock)),
        name,
    );
    assert_bind_refused(
        &mut World::<common::server::Server>::served_as(Access::Sandboxed(
            SandboxIdentity::default(),
        )),
        name,
    );
    for role in [
        ShellRole::Panel,
        ShellRole::Overview,
        ShellRole::Notifications,
    ] {
        let mut world: World = World::served_as(Access::Shell(role));
        let global = world
            .heard
            .globals
            .iter()
            .find(|global| global.interface == "zwlr_layer_shell_v1")
            .cloned()
            .expect("the role is shown the global");
        assert_eq!(global.version, LAYER_SHELL_VERSION);
        let _shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
        world.assert_served();
    }
}

#[test]
fn a_bar_is_made_configured_acknowledged_and_shown() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let output: WlOutput = world.bind(4);
    let surface = world.surface();
    let layer = shell.get_layer_surface(
        &surface,
        Some(&output),
        zwlr_layer_shell_v1::Layer::Top,
        common::wire("panel"),
        &world.queue(),
        (),
    );
    world.pump();
    let held = world.server.layer_surfaces.last().expect("told").clone();
    assert_eq!(held.namespace(), "panel");
    assert!(held.output().is_some());
    assert_eq!(
        held.wl_surface(),
        &world.on_server::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>(
            &surface
        )
    );
    assert!(!held.is_configure_sent());
    assert_eq!(
        world.server.layer_shell.surfaces(),
        std::slice::from_ref(&held)
    );
    assert_eq!(
        world
            .server
            .layer_shell
            .layer_surface(held.wl_surface())
            .as_ref(),
        Some(&held)
    );
    assert_eq!(
        world.server.layer_shell.global(),
        world.server.layer_shell.global()
    );
    layer.set_size(0, 32);
    layer.set_anchor(
        zwlr_layer_surface_v1::Anchor::TOP
            | zwlr_layer_surface_v1::Anchor::LEFT
            | zwlr_layer_surface_v1::Anchor::RIGHT,
    );
    layer.set_exclusive_zone(32);
    layer.set_margin(1, 2, 3, 4);
    layer.set_keyboard_interactivity(zwlr_layer_surface_v1::KeyboardInteractivity::OnDemand);
    layer.set_exclusive_edge(zwlr_layer_surface_v1::Anchor::TOP);
    world.pump();
    // Double-buffered: nothing applies before the commit.
    assert_eq!(held.current().anchor, Anchor::empty());
    surface.commit();
    world.pump();
    let current = held.current();
    assert_eq!(current.layer, Layer::Top);
    assert_eq!(current.anchor, Anchor::TOP | Anchor::LEFT | Anchor::RIGHT);
    assert_eq!(current.size, Size::new(0, 32));
    assert_eq!(current.exclusive_zone, 32);
    assert_eq!(current.exclusive_edge, Some(Anchor::TOP));
    assert_eq!(
        current.margins,
        Margins {
            top: 1,
            right: 2,
            bottom: 3,
            left: 4
        }
    );
    assert_eq!(
        current.keyboard_interactivity,
        KeyboardInteractivity::OnDemand
    );
    let arrangement = current.arrangement();
    assert_eq!(arrangement.exclusive_zone, 32);
    let serial = held
        .send_configure(Size::new(1920, 32))
        .expect("a configure sent");
    assert!(held.is_configure_sent());
    assert_eq!(
        layer_configures(&world.heard(), &layer),
        [(u32::from(serial), 1920, 32)]
    );
    layer.ack_configure(serial.into());
    world.show(&surface);
    assert!(held.is_mapped());
    assert_eq!(held.acknowledged(), Some(Size::new(1920, 32)));
    // A negative size is configured as nought.
    let serial = held.send_configure(Size::new(-5, 32)).expect("sent");
    assert_eq!(
        layer_configures(&world.heard(), &layer),
        [(u32::from(serial), 0, 32)]
    );
    world.assert_served();
}

#[test]
fn a_layer_moves_and_the_keyboard_interactivity_changes_at_the_next_commit() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let held = world.server.layer_surfaces[0].clone();
    for (layer, expected) in [
        (zwlr_layer_shell_v1::Layer::Background, Layer::Background),
        (zwlr_layer_shell_v1::Layer::Bottom, Layer::Bottom),
        (zwlr_layer_shell_v1::Layer::Overlay, Layer::Overlay),
        (zwlr_layer_shell_v1::Layer::Top, Layer::Top),
    ] {
        layered.layer.set_layer(layer);
        layered.surface.commit();
        world.pump();
        assert_eq!(held.current().layer, expected);
    }
    for (interactivity, expected) in [
        (
            zwlr_layer_surface_v1::KeyboardInteractivity::Exclusive,
            KeyboardInteractivity::Exclusive,
        ),
        (
            zwlr_layer_surface_v1::KeyboardInteractivity::None,
            KeyboardInteractivity::None,
        ),
    ] {
        layered.layer.set_keyboard_interactivity(interactivity);
        layered.surface.commit();
        world.pump();
        assert_eq!(held.current().keyboard_interactivity, expected);
    }
    // An edge of nought takes the edge back.
    layered
        .layer
        .set_exclusive_edge(zwlr_layer_surface_v1::Anchor::LEFT);
    layered.surface.commit();
    world.pump();
    assert_eq!(held.current().exclusive_edge, Some(Anchor::LEFT));
    send_uint(&world, &layered.layer, SET_EXCLUSIVE_EDGE, 0);
    layered.surface.commit();
    world.pump();
    assert_eq!(held.current().exclusive_edge, None);
    world.assert_served();
}

#[test]
fn a_surface_that_removes_its_buffer_starts_again() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let held = world.server.layer_surfaces[0].clone();
    let serial = held.send_configure(Size::new(1920, 32)).expect("sent");
    layered.layer.ack_configure(serial.into());
    world.show(&layered.surface);
    assert!(held.is_mapped());
    layered.surface.attach(None, 0, 0);
    layered.surface.commit();
    world.pump();
    assert!(!held.is_mapped());
    assert!(!held.is_configure_sent());
    // A buffer now, before a new configure is acknowledged, is refused.
    world.show(&layered.surface);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}

#[test]
fn a_buffer_before_the_first_acknowledged_configure_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let mut neighbour = world.neighbour();
    world.show(&layered.surface);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
    world.assert_neighbour_served(&mut neighbour);
}

#[test]
fn an_acknowledgement_of_a_serial_never_sent_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    layered.layer.ack_configure(12_345);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}

#[test]
fn configures_awaiting_an_answer_are_bounded() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let held = world.server.layer_surfaces[0].clone();
    let first = held.send_configure(Size::new(10, 32)).expect("sent");
    for _ in 0..quota::PENDING_CONFIGURES {
        let _ = held.send_configure(Size::new(20, 32)).expect("sent");
    }
    world.pump();
    // The oldest was forgotten: its acknowledgement names no configure.
    layered.layer.ack_configure(first.into());
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}

#[test]
fn an_older_acknowledgement_takes_its_size_and_forgets_the_older_ones() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let held = world.server.layer_surfaces[0].clone();
    let first = held.send_configure(Size::new(10, 32)).expect("sent");
    let second = held.send_configure(Size::new(20, 32)).expect("sent");
    let _third = held.send_configure(Size::new(30, 32)).expect("sent");
    world.pump();
    layered.layer.ack_configure(second.into());
    world.pump();
    assert_eq!(held.acknowledged(), Some(Size::new(20, 32)));
    layered.layer.ack_configure(first.into());
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}

#[test]
fn a_size_of_nought_needs_both_anchors_of_its_axis() {
    for (anchor, width, height) in [
        (zwlr_layer_surface_v1::Anchor::LEFT, 0, 10),
        (zwlr_layer_surface_v1::Anchor::TOP, 10, 0),
    ] {
        let mut world = panel();
        let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
        let layered = new_layered(&mut world, &shell);
        layered.layer.set_anchor(anchor);
        layered.layer.set_size(width, height);
        layered.surface.commit();
        world.assert_refused("zwlr_layer_surface_v1", INVALID_SIZE);
    }
    // Both anchors: the compositor chooses, and the size passes.
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    layered
        .layer
        .set_anchor(zwlr_layer_surface_v1::Anchor::all());
    layered.layer.set_size(0, 0);
    layered.surface.commit();
    world.assert_served();
    let held = world.server.layer_surfaces[0].clone();
    assert_eq!(held.current().size, Size::new(0, 0));
    // A size past the logical space is held to it.
    layered.layer.set_size(u32::MAX, 5);
    layered.surface.commit();
    world.pump();
    assert_eq!(held.current().size, Size::new(i32::MAX, 5));
}

#[test]
fn an_anchor_or_an_edge_the_protocol_does_not_have_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    send_uint(&world, &layered.layer, SET_ANCHOR, 16);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_ANCHOR);

    for edge in [3, 16] {
        let mut world = panel();
        let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
        let layered = new_layered(&mut world, &shell);
        send_uint(&world, &layered.layer, SET_EXCLUSIVE_EDGE, edge);
        world.assert_refused("zwlr_layer_surface_v1", INVALID_EXCLUSIVE_EDGE);
    }
}

#[test]
fn an_exclusive_edge_the_surface_is_not_anchored_to_is_refused_at_the_commit() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    layered.layer.set_size(10, 10);
    layered.layer.set_anchor(zwlr_layer_surface_v1::Anchor::TOP);
    layered
        .layer
        .set_exclusive_edge(zwlr_layer_surface_v1::Anchor::LEFT);
    world.assert_served();
    layered.surface.commit();
    world.assert_refused("zwlr_layer_surface_v1", INVALID_EXCLUSIVE_EDGE);
}

#[test]
fn a_keyboard_interactivity_the_bound_version_does_not_have_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    send_uint(&world, &layered.layer, SET_KEYBOARD_INTERACTIVITY, 3);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_KEYBOARD_INTERACTIVITY);

    // On demand came with version 4.
    let mut world = panel();
    let shell = bound_shell(&mut world, 3);
    let layered = new_layered(&mut world, &shell);
    layered
        .layer
        .set_keyboard_interactivity(zwlr_layer_surface_v1::KeyboardInteractivity::OnDemand);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_KEYBOARD_INTERACTIVITY);
}

#[test]
fn a_layer_none_of_the_four_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    send_uint(&world, &layered.layer, SET_LAYER, 4);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);

    // get_layer_surface with such a layer: no typed call sends it.
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let surface = world.surface();
    world
        .connection
        .backend()
        .send_request(
            Message {
                sender_id: shell.id(),
                opcode: 0,
                args: [
                    Argument::NewId(ObjectId::null()),
                    Argument::Object(surface.id()),
                    Argument::Object(ObjectId::null()),
                    Argument::Uint(7),
                    Argument::Str(Some(Box::new(c"panel".to_owned()))),
                ]
                .into_iter()
                .collect(),
            },
            Some(Arc::new(Inert)),
            Some((ZwlrLayerSurfaceV1::interface(), LAYER_SHELL_VERSION)),
        )
        .expect("the request sent");
    world.assert_refused("zwlr_layer_shell_v1", INVALID_LAYER);
}

/// The data of an object a raw request made, which hears nothing.
struct Inert;

impl wayland_client::backend::ObjectData for Inert {
    fn event(
        self: Arc<Self>,
        _backend: &wayland_client::backend::Backend,
        _message: Message<ObjectId, std::os::fd::OwnedFd>,
    ) -> Option<Arc<dyn wayland_client::backend::ObjectData>> {
        None
    }

    fn destroyed(&self, _object_id: ObjectId) {}
}

#[test]
fn a_surface_of_another_role_or_one_with_a_buffer_is_refused() {
    // An xdg_surface.
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let window = world.window();
    let _layer = shell.get_layer_surface(
        &window.surface,
        None,
        zwlr_layer_shell_v1::Layer::Top,
        common::wire(""),
        &world.queue(),
        (),
    );
    world.assert_refused("zwlr_layer_shell_v1", ROLE);

    // A subsurface.
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let (parent, child) = (world.surface(), world.surface());
    let _subsurface = world.subsurface(&child, &parent);
    let _layer = shell.get_layer_surface(
        &child,
        None,
        zwlr_layer_shell_v1::Layer::Top,
        common::wire(""),
        &world.queue(),
        (),
    );
    world.assert_refused("zwlr_layer_shell_v1", ROLE);

    // A layer surface whose role object lives.
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    let _again = shell.get_layer_surface(
        &layered.surface,
        None,
        zwlr_layer_shell_v1::Layer::Top,
        common::wire(""),
        &world.queue(),
        (),
    );
    world.assert_refused("zwlr_layer_shell_v1", ROLE);

    // A surface with a buffer attached.
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    let _layer = shell.get_layer_surface(
        &surface,
        None,
        zwlr_layer_shell_v1::Layer::Top,
        common::wire(""),
        &world.queue(),
        (),
    );
    world.assert_refused("zwlr_layer_shell_v1", ALREADY_CONSTRUCTED);
}

#[test]
fn a_long_namespace_is_cut() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let surface = world.surface();
    let _layer = shell.get_layer_surface(
        &surface,
        None,
        zwlr_layer_shell_v1::Layer::Background,
        common::wire(&"n".repeat(quota::LAYER_NAMESPACE_BYTES + 10)),
        &world.queue(),
        (),
    );
    world.pump();
    let held = world.server.layer_surfaces[0].clone();
    assert_eq!(held.namespace().len(), quota::LAYER_NAMESPACE_BYTES);
    assert_eq!(held.current().layer, Layer::Background);
    assert!(held.output().is_none());
}

#[test]
fn a_closed_surface_is_told_once_and_configured_no_more() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let held = world.server.layer_surfaces[0].clone();
    assert!(!held.is_closed());
    held.send_closed();
    held.send_closed();
    assert!(held.is_closed());
    assert_eq!(held.send_configure(Size::new(1, 1)), None);
    let closed = world
        .heard()
        .iter()
        .filter(|event| {
            matches!(event, Event::LayerSurface(id, zwlr_layer_surface_v1::Event::Closed)
                if *id == layered.layer.id())
        })
        .count();
    assert_eq!(closed, 1);
    world.assert_served();
}

#[test]
fn a_destroyed_layer_surface_is_told_and_its_surface_may_be_one_again() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let held = world.server.layer_surfaces[0].clone();
    assert!(held.is_alive());
    layered.layer.destroy();
    world.pump();
    assert!(!held.is_alive());
    assert_eq!(
        world.server.layer_surfaces_destroyed,
        std::slice::from_ref(&held)
    );
    assert_eq!(world.server.layer_shell.surfaces(), []);
    assert!(
        world
            .server
            .layer_shell
            .layer_surface(held.wl_surface())
            .is_none()
    );
    assert_eq!(held.send_configure(Size::new(1, 1)), None);
    held.send_closed();
    assert!(!held.is_closed());
    // The surface's commits are a plain surface's again.
    layered.surface.commit();
    world.assert_served();
    // And it may be made a layer surface again.
    let _again = shell.get_layer_surface(
        &layered.surface,
        None,
        zwlr_layer_shell_v1::Layer::Top,
        common::wire(""),
        &world.queue(),
        (),
    );
    world.pump();
    assert_eq!(world.server.layer_surfaces.len(), 2);
    // The shell object goes, its surfaces stay.
    shell.destroy();
    world.assert_served();
    assert_eq!(world.server.layer_shell.surfaces().len(), 1);
}

#[test]
fn a_popup_made_without_a_parent_is_given_the_layer_surface() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let popup = world.popup(None);
    layered.layer.get_popup(&popup.xdg_popup);
    world.pump();
    let (parent, adopted) = world.server.layer_popups.last().expect("told").clone();
    assert_eq!(
        parent.wl_surface(),
        &world.on_server::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>(
            &layered.surface
        )
    );
    assert_eq!(adopted.parent().as_ref(), Some(parent.wl_surface()));
    // Once configured, the popup is shown against it.
    let serial = adopted.send_configure().expect("sent");
    world.acknowledge(&popup.xdg_surface, serial.into());
    world.show(&popup.surface);
    assert!(adopted.is_mapped());
    // A popup that has a parent already is refused.
    layered.layer.get_popup(&popup.xdg_popup);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}

#[test]
fn a_popup_configured_before_it_is_given_the_layer_surface_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let popup = world.popup(None);
    let held = world.server.popups.last().expect("a popup").clone();
    let _serial = held.send_configure().expect("sent");
    world.pump();
    layered.layer.get_popup(&popup.xdg_popup);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}

#[test]
fn a_compositor_told_only_what_it_must_still_serves_every_request() {
    let mut world = World::<Quiet>::served_as(Access::Shell(ShellRole::Panel));
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = new_layered(&mut world, &shell);
    let popup = world.popup(None);
    layered.layer.get_popup(&popup.xdg_popup);
    world.pump();
    assert_eq!(world.server.layer_shell_state().surfaces().len(), 1);
    layered.layer.destroy();
    world.assert_served();
    assert_eq!(world.server.layer_shell_state().surfaces(), []);
}

#[test]
fn a_popup_with_a_parent_of_its_own_is_refused() {
    let mut world = panel();
    let shell = bound_shell(&mut world, LAYER_SHELL_VERSION);
    let layered = bar(&mut world, &shell);
    let window = world.window();
    let popup = world.popup(Some(&window.xdg_surface));
    layered.layer.get_popup(&popup.xdg_popup);
    world.assert_refused("zwlr_layer_surface_v1", INVALID_SURFACE_STATE);
}
